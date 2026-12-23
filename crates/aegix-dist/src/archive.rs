//! Pure-Rust deterministic POSIX 1003.1 ustar archive packaging with gzip compression.

#![deny(unsafe_code)]

use crate::error::DistError;
use crate::manifest::DefaultManifestEngine;
use crate::models::{ReleaseAsset, TargetTriple};
use crate::traits::ArchivePackager;
use flate2::write::GzEncoder;
use flate2::Compression;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Component, Path};

/// Deterministic tar.gz archive packager emitting POSIX ustar entries with normalized mtime and ownership.
pub struct DeterministicTarGzPackager {
    pub target_triple: TargetTriple,
}

impl DeterministicTarGzPackager {
    /// Creates a packager for a specific target triple.
    pub fn new(target_triple: TargetTriple) -> Self {
        Self { target_triple }
    }

    /// Emits a deterministic 512-byte POSIX 1003.1 ustar header and padded data block.
    pub fn write_ustar_entry<W: Write>(
        writer: &mut W,
        filename: &str,
        data: &[u8],
        mode: u32,
    ) -> Result<(), DistError> {
        let name_bytes = filename.as_bytes();
        if filename.is_empty() || name_bytes.len() > 100 {
            return Err(DistError::InvalidManifest(format!(
                "Archive entry name '{filename}' must be between 1 and 100 UTF-8 bytes"
            )));
        }
        if filename.contains('\\')
            || Path::new(filename)
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(DistError::InvalidManifest(format!(
                "Archive entry name '{filename}' must be a relative path without traversal or root prefix"
            )));
        }
        if (data.len() as u64) > 0o77_777_777_777 {
            return Err(DistError::InvalidManifest(format!(
                "Archive entry '{filename}' exceeds POSIX ustar 8 GiB size limit"
            )));
        }

        let mut header = [0u8; 512];
        header[..name_bytes.len()].copy_from_slice(name_bytes);

        // File mode (8 bytes: 7 octal digits + null: e.g. "0000755\0")
        let mode_str = format!("{:07o}\0", mode & 0o7777);
        header[100..108].copy_from_slice(mode_str.as_bytes());

        // UID and GID (8 bytes: normalized to 0 root)
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");

        // Size in octal (12 bytes: 11 octal digits + null)
        let size_str = format!("{:011o}\0", data.len());
        header[124..136].copy_from_slice(size_str.as_bytes());

        // Deterministic mtime (12 bytes: fixed epoch 1700000000: "14526620000\0")
        header[136..148].copy_from_slice(b"14526620000\0");

        // Typeflag: regular file ('0')
        header[156] = b'0';

        // Magic and version ("ustar\0" + "00")
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");

        // User and group names (root)
        header[265..270].copy_from_slice(b"root\0");
        header[297..302].copy_from_slice(b"root\0");

        // Checksum calculation: sum of all 512 bytes with chksum field filled with spaces (0x20)
        header[148..156].fill(b' ');
        let sum: u32 = header.iter().map(|&b| b as u32).sum();
        let chksum_str = format!("{:06o}\0 ", sum);
        header[148..156].copy_from_slice(chksum_str.as_bytes());

        // Write 512-byte header followed by entry payload
        writer.write_all(&header)?;
        writer.write_all(data)?;

        // Pad data to 512-byte boundary
        let pad_len = (512 - (data.len() % 512)) % 512;
        if pad_len > 0 {
            writer.write_all(&vec![0u8; pad_len])?;
        }

        Ok(())
    }
}

impl ArchivePackager for DeterministicTarGzPackager {
    fn package_tar_gz(
        &self,
        binary_path: &Path,
        additional_files: &[(&str, &[u8])],
        out_archive: &Path,
    ) -> Result<ReleaseAsset, DistError> {
        DefaultManifestEngine::ensure_regular_file(binary_path)?;
        let mut bin_data = Vec::new();
        File::open(binary_path)?.read_to_end(&mut bin_data)?;

        let tar_gz_file = File::create(out_archive)?;
        let mut gz = GzEncoder::new(tar_gz_file, Compression::best());

        let bin_name = binary_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("aegix");

        // Executable mode 0o755
        Self::write_ustar_entry(&mut gz, bin_name, &bin_data, 0o755)?;

        // Pack additional documentation, config, licenses with mode 0o644
        for (name, content) in additional_files {
            Self::write_ustar_entry(&mut gz, name, content, 0o644)?;
        }

        // Two 512-byte zero blocks signal EOF in standard POSIX tar archives
        gz.write_all(&[0u8; 1024])?;
        gz.finish()?;

        let sha256 = DefaultManifestEngine::compute_sha256(out_archive)?;
        let sha512 = DefaultManifestEngine::compute_sha512(out_archive)?;
        let size_bytes = out_archive.metadata()?.len();
        let file_name = out_archive
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("release.tar.gz")
            .to_string();

        Ok(ReleaseAsset {
            file_name,
            target_triple: self.target_triple,
            sha256,
            sha512,
            size_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;

    #[test]
    fn test_package_tar_gz_and_unpack_validation() {
        let temp_dir = std::env::temp_dir().join(format!("aegix_test_pack_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);

        let bin_path = temp_dir.join("aegix");
        std::fs::write(&bin_path, b"mock-executable-binary-contents").unwrap();

        let archive_path = temp_dir.join("aegix-v0.9.0-x86_64-musl.tar.gz");
        let packager = DeterministicTarGzPackager::new(TargetTriple::X86_64UnknownLinuxMusl);

        let additional = [
            ("README.md", b"# Aegix Security Scanner\n".as_slice()),
            ("LICENSE", b"Apache License 2.0\n".as_slice()),
        ];

        let asset = packager
            .package_tar_gz(&bin_path, &additional, &archive_path)
            .expect("package tar.gz");

        assert_eq!(asset.target_triple, TargetTriple::X86_64UnknownLinuxMusl);
        assert_eq!(asset.file_name, "aegix-v0.9.0-x86_64-musl.tar.gz");
        assert_eq!(asset.sha256.len(), 64);
        assert_eq!(asset.sha512.len(), 128);
        assert!(asset.size_bytes > 0);

        // Decompress and verify ustar headers
        let archive_file = File::open(&archive_path).expect("open archive");
        let mut decoder = GzDecoder::new(archive_file);
        let mut tar_bytes = Vec::new();
        decoder
            .read_to_end(&mut tar_bytes)
            .expect("decompress gzip");

        // Must contain at least header (512) + payload padded (512)
        assert!(tar_bytes.len() >= 1024);

        // Check magic of first entry
        assert_eq!(&tar_bytes[257..262], b"ustar");
        assert_eq!(&tar_bytes[..5], b"aegix");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
