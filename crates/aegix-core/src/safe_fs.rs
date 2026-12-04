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

//! Bounded, symlink-safe filesystem reads shared by every scanning engine.
//!
//! Scanners must never follow a symlink out of the scan root, block forever on
//! a FIFO, or read an unbounded file into memory. Every direct file read goes
//! through this module:
//!
//! - `O_NOFOLLOW` on Unix (with a metadata fallback elsewhere) rejects symlinks.
//! - Only regular files are accepted; devices, sockets, and FIFOs are rejected.
//! - Reads are capped at the caller's limit even if the file grows after the
//!   initial metadata check.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::path::Path;

/// Default ceiling for a single source/config file (10 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;

fn invalid_data(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Open a file for reading without following a final-component symlink.
///
/// The returned handle is guaranteed to refer to a regular file. On Unix the
/// file is opened with `O_NOFOLLOW | O_NONBLOCK`, so symlinks and FIFOs are
/// rejected atomically instead of after a racy `symlink_metadata` check.
pub fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }

    #[cfg(not(unix))]
    {
        // Best-effort on platforms without O_NOFOLLOW: reject symlinks before
        // opening. The post-open metadata check below still validates the type.
        let link_meta = std::fs::symlink_metadata(path)?;
        if link_meta.file_type().is_symlink() {
            return Err(invalid_data(format!(
                "refusing to follow symlink: {}",
                path.display()
            )));
        }
    }

    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() {
        return Err(invalid_data(format!(
            "refusing to read non-regular file: {}",
            path.display()
        )));
    }

    Ok(file)
}

/// Read a file as bytes with a hard size ceiling.
pub fn read_bytes_bounded(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = open_regular_nofollow(path)?;
    let declared = file.metadata()?.len();
    if declared > max_bytes {
        return Err(invalid_data(format!(
            "file '{}' is {} bytes, exceeding the {} byte limit",
            path.display(),
            declared,
            max_bytes
        )));
    }

    // Read at most max_bytes + 1 so a growing file cannot bypass the cap and
    // so we can distinguish an exact-limit file from an oversize one.
    let mut buffer = Vec::with_capacity(declared.min(max_bytes) as usize);
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut buffer)?;

    if buffer.len() as u64 > max_bytes {
        return Err(invalid_data(format!(
            "file '{}' exceeded the {} byte limit while reading",
            path.display(),
            max_bytes
        )));
    }

    Ok(buffer)
}

/// Read a file as UTF-8 text with a hard size ceiling.
pub fn read_to_string_bounded(path: &Path, max_bytes: u64) -> io::Result<String> {
    let bytes = read_bytes_bounded(path, max_bytes)?;
    String::from_utf8(bytes)
        .map_err(|_| invalid_data(format!("file '{}' is not valid UTF-8", path.display())))
}

/// Returns true only for a regular file that is not a symlink.
pub fn is_regular_file_no_follow(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_file())
        .unwrap_or(false)
}

/// Returns the size of a regular, non-symlink file.
pub fn regular_file_len_no_follow(path: &Path) -> Option<u64> {
    std::fs::symlink_metadata(path)
        .ok()
        .filter(|meta| meta.file_type().is_file())
        .map(|meta| meta.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("aegix-safe-fs-{}-{}", name, nanos));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn reads_regular_file_within_limit() {
        let dir = temp_dir("ok");
        let path = dir.join("a.txt");
        std::fs::write(&path, "hello").unwrap();
        assert_eq!(read_to_string_bounded(&path, 64).unwrap(), "hello");
        assert!(is_regular_file_no_follow(&path));
        assert_eq!(regular_file_len_no_follow(&path), Some(5));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_file_over_limit() {
        let dir = temp_dir("large");
        let path = dir.join("a.txt");
        let mut file = File::create(&path).unwrap();
        file.write_all(&[b'x'; 128]).unwrap();
        drop(file);

        let err = read_to_string_bounded(&path, 32).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_to_readable_file() {
        let dir = temp_dir("symlink");
        let target = dir.join("target.txt");
        std::fs::write(&target, "secret").unwrap();
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(!is_regular_file_no_follow(&link));
        let err = read_to_string_bounded(&link, 64).unwrap_err();
        assert!(
            err.raw_os_error().is_some(),
            "symlink must be rejected: {err}"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rejects_character_device() {
        let err = read_bytes_bounded(Path::new("/dev/null"), 64).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn rejects_non_utf8_content() {
        let dir = temp_dir("utf8");
        let path = dir.join("a.bin");
        std::fs::write(&path, [0xff, 0xfe, 0x00]).unwrap();
        let err = read_to_string_bounded(&path, 64).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
