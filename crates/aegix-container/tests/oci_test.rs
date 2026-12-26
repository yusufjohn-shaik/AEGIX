// Copyright 2026 Aegix Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use aegix_container::oci::OciInspector;
use std::io::Cursor;

/// Helper to create a minimal 512-byte POSIX tar header
fn create_tar_entry(path: &str, content: &[u8]) -> Vec<u8> {
    let mut header = vec![0u8; 512];
    let path_bytes = path.as_bytes();
    header[..path_bytes.len().min(100)].copy_from_slice(&path_bytes[..path_bytes.len().min(100)]);

    // Size in octal ASCII at bytes 124..136
    let size_str = format!("{:011o} ", content.len());
    header[124..136].copy_from_slice(size_str.as_bytes());

    // Typeflag '0' at byte 156
    header[156] = b'0';

    // Magic "ustar\0" at bytes 257..263
    header[257..263].copy_from_slice(b"ustar\0");

    let mut data = Vec::new();
    data.extend_from_slice(&header);
    data.extend_from_slice(content);

    // Pad data to multiple of 512
    let remainder = content.len() % 512;
    if remainder != 0 {
        data.extend_from_slice(&vec![0u8; 512 - remainder]);
    }

    data
}

#[test]
fn test_inspect_alpine_layer_packages() {
    let apk_db = "\
P:musl
V:1.2.5-r0
A:x86_64
o:musl

P:libssl3
V:3.3.1-r0
A:x86_64
o:openssl
";
    let mut tar_bytes = create_tar_entry("lib/apk/db/installed", apk_db.as_bytes());
    // Append two 512-byte zero blocks for end of archive
    tar_bytes.extend_from_slice(&vec![0u8; 1024]);

    let inspector = OciInspector::new();
    let packages = inspector
        .inspect_tar_stream(Cursor::new(tar_bytes))
        .expect("Tar inspection succeeds");

    assert_eq!(
        packages.len(),
        2,
        "Expected 2 packages, got: {:?}",
        packages
    );

    let musl = packages.iter().find(|p| p.name == "musl").unwrap();
    assert_eq!(musl.version, "1.2.5-r0");
    assert_eq!(musl.package_manager, "apk");
    assert_eq!(musl.origin.as_deref(), Some("musl"));

    let libssl = packages.iter().find(|p| p.name == "libssl3").unwrap();
    assert_eq!(libssl.version, "3.3.1-r0");
    assert_eq!(libssl.origin.as_deref(), Some("openssl"));
}

#[test]
fn test_inspect_debian_layer_packages() {
    let dpkg_status = "\
Package: libc6
Status: install ok installed
Architecture: amd64
Version: 2.36-9+deb12u7
Source: glibc

Package: old-uninstalled-pkg
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0.0
";
    let mut tar_bytes = create_tar_entry("var/lib/dpkg/status", dpkg_status.as_bytes());
    tar_bytes.extend_from_slice(&vec![0u8; 1024]);

    let inspector = OciInspector::new();
    let packages = inspector
        .inspect_tar_stream(Cursor::new(tar_bytes))
        .expect("Tar inspection succeeds");

    assert_eq!(packages.len(), 1, "Must only extract installed packages");
    let libc = &packages[0];
    assert_eq!(libc.name, "libc6");
    assert_eq!(libc.version, "2.36-9+deb12u7");
    assert_eq!(libc.package_manager, "dpkg");
    assert_eq!(libc.origin.as_deref(), Some("glibc"));
}

#[test]
fn test_zip_slip_security_rejection() {
    let mut malicious_tar = create_tar_entry("../../etc/shadow", b"root:secret");
    malicious_tar.extend_from_slice(&vec![0u8; 1024]);

    let inspector = OciInspector::new();
    let result = inspector.inspect_tar_stream(Cursor::new(malicious_tar));

    assert!(result.is_err(), "Zip-Slip path must be rejected with error");
    let err = result.unwrap_err();
    assert!(
        err.to_string().contains("Zip-Slip"),
        "Error message must specify Zip-Slip: {}",
        err
    );
}

#[test]
fn test_corrupt_nested_layer_returns_error() {
    // Valid 10-byte gzip header followed by garbage deflate payload so the
    // nested layer inspector must fail decompression loudly.
    let bad_gzip = [
        0x1F_u8, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xFF, 0xFF, 0xFF, 0xFF,
    ];
    let mut outer_tar = create_tar_entry("layer.tar.gz", &bad_gzip);
    outer_tar.extend_from_slice(&vec![0u8; 1024]);

    let inspector = OciInspector::new();
    let err = inspector
        .inspect_tar_stream_with_warnings(Cursor::new(outer_tar))
        .expect_err("corrupt nested layer must fail instead of being silently swallowed");
    assert!(
        err.to_string().contains("layer.tar.gz"),
        "error should name failing nested layer: {err}"
    );
}

struct RepeatingZeroReader {
    prefix: Vec<u8>,
    prefix_pos: usize,
    zero_remaining: usize,
    suffix: Vec<u8>,
    suffix_pos: usize,
}

impl std::io::Read for RepeatingZeroReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.prefix_pos < self.prefix.len() {
            let n = buf.len().min(self.prefix.len() - self.prefix_pos);
            buf[..n].copy_from_slice(&self.prefix[self.prefix_pos..self.prefix_pos + n]);
            self.prefix_pos += n;
            return Ok(n);
        }
        if self.zero_remaining > 0 {
            let n = buf.len().min(self.zero_remaining);
            buf[..n].fill(0);
            self.zero_remaining -= n;
            return Ok(n);
        }
        if self.suffix_pos < self.suffix.len() {
            let n = buf.len().min(self.suffix.len() - self.suffix_pos);
            buf[..n].copy_from_slice(&self.suffix[self.suffix_pos..self.suffix_pos + n]);
            self.suffix_pos += n;
            return Ok(n);
        }
        Ok(0)
    }
}

#[test]
fn test_oversized_nested_layer_emits_coverage_warning() {
    let layer_size: usize = 64 * 1024 * 1024 + 512; // 1 block over MAX_NESTED_LAYER_BYTES
    let mut header = vec![0u8; 512];
    let path = b"oversized.tar";
    header[..path.len()].copy_from_slice(path);
    let size_str = format!("{:011o} ", layer_size);
    header[124..136].copy_from_slice(size_str.as_bytes());
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");

    let reader = RepeatingZeroReader {
        prefix: header,
        prefix_pos: 0,
        zero_remaining: layer_size,
        suffix: vec![0u8; 1024],
        suffix_pos: 0,
    };

    let inspector = OciInspector::new();
    let (packages, warnings) = inspector
        .inspect_tar_stream_with_warnings(reader)
        .expect("oversized layer should be skipped with a warning, not panic");
    assert!(packages.is_empty());
    assert_eq!(warnings.len(), 1, "expected 1 warning, got: {warnings:?}");
    assert!(warnings[0].contains("oversized.tar"));
}

#[test]
fn test_invalid_manifest_and_non_utf8_pkg_db_emit_warnings() {
    let mut tar_bytes = create_tar_entry("manifest.json", b"{not valid json");
    tar_bytes.extend_from_slice(&create_tar_entry(
        "lib/apk/db/installed",
        &[0xFF, 0xFE, 0xFD],
    ));
    tar_bytes.extend_from_slice(&vec![0u8; 1024]);

    let inspector = OciInspector::new();
    let (packages, warnings) = inspector
        .inspect_tar_stream_with_warnings(Cursor::new(tar_bytes))
        .expect("metadata/UTF-8 issues should report explicit warnings");
    assert!(packages.is_empty());
    assert_eq!(warnings.len(), 2, "expected 2 warnings, got: {warnings:?}");
    assert!(warnings.iter().any(|w| w.contains("manifest.json")));
    assert!(warnings.iter().any(|w| w.contains("lib/apk/db/installed")));
}

#[test]
fn test_invalid_octal_size_returns_error() {
    let mut header = vec![0u8; 512];
    header[..8].copy_from_slice(b"file.txt");
    header[124..136].copy_from_slice(b"00000000999\0");
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header.extend_from_slice(&vec![0u8; 1024]);

    let inspector = OciInspector::new();
    let err = inspector
        .inspect_tar_stream_with_warnings(Cursor::new(header))
        .expect_err("invalid octal tar size must fail closed");
    assert!(err.to_string().contains("invalid octal tar size"));
}

#[test]
fn test_nested_layer_beyond_max_depth_emits_warning() {
    let mut inner = create_tar_entry("deep.tar", b"placeholder");
    inner.extend_from_slice(&vec![0u8; 1024]);
    let mut mid = create_tar_entry("mid.tar", &inner);
    mid.extend_from_slice(&vec![0u8; 1024]);
    let mut outer = create_tar_entry("outer.tar", &mid);
    outer.extend_from_slice(&vec![0u8; 1024]);

    let inspector = OciInspector::new();
    let (_packages, warnings) = inspector
        .inspect_tar_stream_with_warnings(Cursor::new(outer))
        .expect("max depth should warn, not panic");
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("deep.tar") && w.contains("max layer recursion depth")),
        "expected depth-limit warning for deep.tar, got: {warnings:?}"
    );
}
