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

//! Daemonless OCI / Docker image layer inspector and OS package parsers.

use crate::error::ContainerError;
use crate::models::ContainerPackage;
use flate2::read::GzDecoder;
use std::io::Read;

const BLOCK_SIZE: usize = 512;
const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024; // 16 MB max
const MAX_NESTED_LAYER_BYTES: u64 = 64 * 1024 * 1024; // 64 MB per nested layer tarball
const MAX_NESTED_LAYERS_TOTAL_BYTES: u64 = 256 * 1024 * 1024; // 256 MB total buffered nested layers
const MAX_LAYER_DEPTH: usize = 2;
/// Total decompressed tar payload bytes accepted from one archive. Bounds
/// gzip bombs and absurd tar size fields while allowing real image layers.
const MAX_TOTAL_TAR_DATA_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB
/// Largest single tar entry we will skip over or retain metadata from.
const MAX_TAR_ENTRY_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB

/// Daemonless OCI / Docker layer inspector.
#[derive(Clone, Debug, Default)]
pub struct OciInspector;

impl OciInspector {
    pub fn new() -> Self {
        Self
    }

    /// Validates an entry path against Zip-Slip and directory traversal vectors.
    fn validate_path(path: &str) -> Result<(), ContainerError> {
        let trimmed = path.trim();
        if trimmed.starts_with('/')
            || trimmed.starts_with('\\')
            || (trimmed.len() >= 2 && trimmed.chars().nth(1) == Some(':'))
            || trimmed.split(&['/', '\\'][..]).any(|part| part == "..")
        {
            return Err(ContainerError::ZipSlipViolation(path.to_string()));
        }
        Ok(())
    }

    /// Extracts a null-terminated string from a byte slice.
    fn extract_null_terminated_str(bytes: &[u8]) -> String {
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).trim().to_string()
    }

    /// Parses a POSIX octal ASCII number from a tar header slice, failing closed
    /// on invalid octal digits or unsupported GNU base-256 size encodings.
    fn parse_octal(bytes: &[u8]) -> Result<u64, ContainerError> {
        if bytes.first().is_some_and(|b| b & 0x80 != 0) {
            return Err(ContainerError::ArchiveError(
                "unsupported binary (base-256) tar size field".to_string(),
            ));
        }
        let s = Self::extract_null_terminated_str(bytes);
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok(0);
        }
        u64::from_str_radix(trimmed, 8).map_err(|err| {
            ContainerError::ArchiveError(format!("invalid octal tar size '{trimmed}': {err}"))
        })
    }

    /// Parses Alpine package database format (`/lib/apk/db/installed`).
    pub fn parse_apk_db(content: &str, layer_id: Option<&str>) -> Vec<ContainerPackage> {
        let mut packages = Vec::new();

        for block in content.split("\n\n") {
            let mut name = None;
            let mut version = None;
            let mut arch = None;
            let mut origin = None;

            for line in block.lines() {
                let trimmed = line.trim();
                if let Some(val) = trimmed.strip_prefix("P:") {
                    name = Some(val.trim().to_string());
                } else if let Some(val) = trimmed.strip_prefix("V:") {
                    version = Some(val.trim().to_string());
                } else if let Some(val) = trimmed.strip_prefix("A:") {
                    arch = Some(val.trim().to_string());
                } else if let Some(val) = trimmed.strip_prefix("o:") {
                    origin = Some(val.trim().to_string());
                }
            }

            if let (Some(n), Some(v)) = (name, version) {
                packages.push(ContainerPackage {
                    name: n,
                    version: v,
                    architecture: arch,
                    package_manager: "apk".to_string(),
                    origin,
                    layer_id: layer_id.map(ToString::to_string),
                });
            }
        }

        packages
    }

    /// Parses Debian/Ubuntu package status format (`/var/lib/dpkg/status`).
    pub fn parse_dpkg_status(content: &str, layer_id: Option<&str>) -> Vec<ContainerPackage> {
        let mut packages = Vec::new();

        for block in content.split("\n\n") {
            let mut name = None;
            let mut version = None;
            let mut arch = None;
            let mut origin = None;
            let mut is_installed = false;

            for line in block.lines() {
                let trimmed = line.trim();
                if let Some(val) = trimmed.strip_prefix("Package:") {
                    name = Some(val.trim().to_string());
                } else if let Some(val) = trimmed.strip_prefix("Status:") {
                    if val.contains("install ok installed") {
                        is_installed = true;
                    }
                } else if let Some(val) = trimmed.strip_prefix("Version:") {
                    version = Some(val.trim().to_string());
                } else if let Some(val) = trimmed.strip_prefix("Architecture:") {
                    arch = Some(val.trim().to_string());
                } else if let Some(val) = trimmed.strip_prefix("Source:") {
                    let src = val.split_whitespace().next().unwrap_or(val).trim();
                    origin = Some(src.to_string());
                }
            }

            if is_installed {
                if let (Some(n), Some(v)) = (name, version) {
                    packages.push(ContainerPackage {
                        name: n,
                        version: v,
                        architecture: arch,
                        package_manager: "dpkg".to_string(),
                        origin,
                        layer_id: layer_id.map(ToString::to_string),
                    });
                }
            }
        }

        packages
    }

    /// Inspects an uncompressed or gzip-compressed tar archive stream without writing to disk.
    ///
    /// Supports both direct rootfs tarballs and nested `docker save` / OCI image layout archives
    /// containing `manifest.json`, `index.json`, `layer.tar`, or `blobs/sha256/*` layers.
    pub fn inspect_tar_stream<R: Read>(
        &self,
        reader: R,
    ) -> Result<Vec<ContainerPackage>, ContainerError> {
        let (packages, warnings) = self.inspect_tar_stream_with_warnings(reader)?;
        for warning in warnings {
            tracing::warn!(%warning, "Container OCI inspection coverage warning");
        }
        Ok(packages)
    }

    /// Inspects a tar archive stream and returns both discovered OS packages and
    /// explicit coverage warnings for any skipped layers (for example oversized layers).
    pub fn inspect_tar_stream_with_warnings<R: Read>(
        &self,
        reader: R,
    ) -> Result<(Vec<ContainerPackage>, Vec<String>), ContainerError> {
        let mut warnings = Vec::new();
        let packages = self.inspect_tar_stream_at_depth(reader, 0, None, &mut warnings)?;
        Ok((packages, warnings))
    }

    fn inspect_tar_stream_at_depth<R: Read>(
        &self,
        mut reader: R,
        depth: usize,
        layer_id: Option<&str>,
        warnings: &mut Vec<String>,
    ) -> Result<Vec<ContainerPackage>, ContainerError> {
        let mut magic = [0u8; 2];
        let bytes_read = reader.read(&mut magic)?;
        if bytes_read == 0 {
            return Ok(Vec::new());
        }

        if bytes_read == 2 && magic == [0x1F, 0x8B] {
            let chained = (&magic[..]).chain(reader);
            let decoder = GzDecoder::new(chained);
            self.inspect_raw_tar_stream(decoder, depth, layer_id, warnings)
        } else {
            let chained = (&magic[..bytes_read]).chain(reader);
            self.inspect_raw_tar_stream(chained, depth, layer_id, warnings)
        }
    }

    /// Reads raw 512-byte POSIX tar blocks in a single streaming pass.
    fn inspect_raw_tar_stream<R: Read>(
        &self,
        mut reader: R,
        depth: usize,
        layer_id: Option<&str>,
        warnings: &mut Vec<String>,
    ) -> Result<Vec<ContainerPackage>, ContainerError> {
        let mut packages = Vec::new();
        let mut header = [0u8; BLOCK_SIZE];
        let mut total_data_bytes: u64 = 0;
        let mut nested_buffered_bytes: u64 = 0;
        let mut declared_layers: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let mut candidate_layers: Vec<(String, Vec<u8>)> = Vec::new();
        let mut is_image_archive = false;

        loop {
            let has_header = Self::read_header_block(&mut reader, &mut header)?;
            if !has_header || header.iter().all(|&b| b == 0) {
                break;
            }

            let name = Self::extract_null_terminated_str(&header[..100]);
            let prefix = Self::extract_null_terminated_str(&header[345..500]);
            let full_path = if !prefix.is_empty() {
                format!("{}/{}", prefix, name)
            } else {
                name
            };

            // Enforce Zip-Slip check immediately
            Self::validate_path(&full_path)?;

            let size = Self::parse_octal(&header[124..136])?;
            let typeflag = header[156];

            if size > MAX_TAR_ENTRY_BYTES {
                return Err(ContainerError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "tar entry '{}' declares {} bytes, exceeding the per-entry limit",
                        full_path, size
                    ),
                )));
            }

            let data_blocks_len = size
                .div_ceil(BLOCK_SIZE as u64)
                .checked_mul(BLOCK_SIZE as u64)
                .ok_or_else(|| {
                    ContainerError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "tar entry size overflow",
                    ))
                })?;

            total_data_bytes = total_data_bytes
                .checked_add(data_blocks_len)
                .ok_or_else(|| {
                    ContainerError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "tar archive data size overflow",
                    ))
                })?;
            if total_data_bytes > MAX_TOTAL_TAR_DATA_BYTES {
                return Err(ContainerError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "tar archive exceeds the total decompressed data limit",
                )));
            }

            let norm_path = full_path.trim_start_matches("./");
            let is_regular = typeflag == b'0' || typeflag == 0;

            let is_apk =
                norm_path == "lib/apk/db/installed" || norm_path.ends_with("/lib/apk/db/installed");
            let is_dpkg =
                norm_path == "var/lib/dpkg/status" || norm_path.ends_with("/var/lib/dpkg/status");
            let is_manifest = depth == 0 && norm_path == "manifest.json";
            let is_index = depth == 0 && norm_path == "index.json";
            let is_tar_like = norm_path.ends_with(".tar")
                || norm_path.ends_with(".tar.gz")
                || norm_path.ends_with(".tgz")
                || norm_path.starts_with("blobs/sha256/");
            let is_nested_tar = depth < MAX_LAYER_DEPTH && is_tar_like;

            if (is_apk || is_dpkg) && is_regular {
                if size > MAX_MANIFEST_BYTES as u64 {
                    warnings.push(format!(
                        "skipped package database '{}' ({} bytes exceeds {} byte limit)",
                        norm_path, size, MAX_MANIFEST_BYTES
                    ));
                    Self::discard_bytes(&mut reader, data_blocks_len)?;
                } else {
                    let data_buf =
                        Self::read_entry_with_padding(&mut reader, size, data_blocks_len)?;
                    match std::str::from_utf8(&data_buf) {
                        Ok(content_str) => {
                            if is_apk {
                                packages.extend(Self::parse_apk_db(content_str, layer_id));
                            } else {
                                packages.extend(Self::parse_dpkg_status(content_str, layer_id));
                            }
                        }
                        Err(err) => {
                            warnings.push(format!(
                                "skipped non-UTF-8 package database '{}': {}",
                                norm_path, err
                            ));
                        }
                    }
                }
            } else if (is_manifest || is_index) && is_regular {
                is_image_archive = true;
                if size > MAX_MANIFEST_BYTES as u64 {
                    warnings.push(format!(
                        "skipped container metadata '{}' ({} bytes exceeds {} byte limit)",
                        norm_path, size, MAX_MANIFEST_BYTES
                    ));
                    Self::discard_bytes(&mut reader, data_blocks_len)?;
                } else {
                    let data_buf =
                        Self::read_entry_with_padding(&mut reader, size, data_blocks_len)?;
                    match serde_json::from_slice::<serde_json::Value>(&data_buf) {
                        Ok(val) => {
                            if is_manifest {
                                if let Some(arr) = val.as_array() {
                                    for item in arr {
                                        if let Some(layers) =
                                            item.get("Layers").and_then(|l| l.as_array())
                                        {
                                            for l in layers {
                                                if let Some(lp) = l.as_str() {
                                                    declared_layers.insert(
                                                        lp.trim_start_matches("./").to_string(),
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            } else if let Some(manifests) =
                                val.get("manifests").and_then(|m| m.as_array())
                            {
                                for m in manifests {
                                    if let Some(digest) = m.get("digest").and_then(|d| d.as_str()) {
                                        if let Some(hex) = digest.strip_prefix("sha256:") {
                                            declared_layers.insert(format!("blobs/sha256/{hex}"));
                                        }
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            warnings.push(format!(
                                "failed to parse container metadata '{}': {}",
                                norm_path, err
                            ));
                        }
                    }
                }
            } else if is_nested_tar && is_regular && size > 0 {
                if size > MAX_NESTED_LAYER_BYTES {
                    warnings.push(format!(
                        "skipped nested layer '{}' ({} bytes exceeds per-layer limit of {} bytes)",
                        norm_path, size, MAX_NESTED_LAYER_BYTES
                    ));
                    Self::discard_bytes(&mut reader, data_blocks_len)?;
                } else if nested_buffered_bytes.saturating_add(size) > MAX_NESTED_LAYERS_TOTAL_BYTES
                {
                    warnings.push(format!(
                        "skipped nested layer '{}' ({} bytes would exceed total nested-layer buffer limit of {} bytes)",
                        norm_path, size, MAX_NESTED_LAYERS_TOTAL_BYTES
                    ));
                    Self::discard_bytes(&mut reader, data_blocks_len)?;
                } else {
                    let data_buf =
                        Self::read_entry_with_padding(&mut reader, size, data_blocks_len)?;
                    nested_buffered_bytes += size;
                    candidate_layers.push((norm_path.to_string(), data_buf));
                }
            } else {
                if is_tar_like && is_regular && size > 0 && depth >= MAX_LAYER_DEPTH {
                    warnings.push(format!(
                        "skipped nested layer '{}' (exceeds max layer recursion depth of {})",
                        norm_path, MAX_LAYER_DEPTH
                    ));
                }
                // Discard data blocks without storing in memory
                Self::discard_bytes(&mut reader, data_blocks_len)?;
            }
        }

        // First expand any OCI manifest blobs discovered via index.json to learn layer digests.
        if depth == 0 && !candidate_layers.is_empty() {
            for (path, data) in &candidate_layers {
                if declared_layers.contains(path) && data.starts_with(b"{") {
                    match serde_json::from_slice::<serde_json::Value>(data) {
                        Ok(val) => {
                            if let Some(layers) = val.get("layers").and_then(|l| l.as_array()) {
                                for l in layers {
                                    if let Some(digest) = l.get("digest").and_then(|d| d.as_str()) {
                                        if let Some(hex) = digest.strip_prefix("sha256:") {
                                            declared_layers.insert(format!("blobs/sha256/{hex}"));
                                        }
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            warnings.push(format!(
                                "failed to parse OCI manifest blob '{}': {}",
                                path, err
                            ));
                        }
                    }
                }
            }
        }

        // Inspect nested layer tarballs (either explicitly referenced in manifest/index,
        // or any `.tar`/`.tar.gz`/`.tgz` layer archive when no index was present).
        for (path, data) in candidate_layers {
            let is_tar_or_gz = path.ends_with(".tar")
                || path.ends_with(".tar.gz")
                || path.ends_with(".tgz")
                || (data.len() >= 2 && data[..2] == [0x1F, 0x8B])
                || (data.len() >= 262 && &data[257..262] == b"ustar");
            if !is_tar_or_gz {
                continue;
            }
            if is_image_archive && !declared_layers.is_empty() && !declared_layers.contains(&path) {
                continue;
            }
            let layer_pkgs = self
                .inspect_tar_stream_at_depth(
                    std::io::Cursor::new(data),
                    depth + 1,
                    Some(&path),
                    warnings,
                )
                .map_err(|err| {
                    ContainerError::ArchiveError(format!(
                        "failed to inspect nested layer '{path}': {err}"
                    ))
                })?;
            packages.extend(layer_pkgs);
        }

        Ok(packages)
    }

    fn read_header_block<R: Read>(
        reader: &mut R,
        header: &mut [u8; BLOCK_SIZE],
    ) -> Result<bool, ContainerError> {
        let mut filled = 0;
        while filled < BLOCK_SIZE {
            match reader.read(&mut header[filled..]) {
                Ok(0) => {
                    if filled == 0 {
                        return Ok(false);
                    }
                    return Err(ContainerError::ArchiveError(format!(
                        "truncated tar header ({filled}/{BLOCK_SIZE} bytes)"
                    )));
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(ContainerError::Io(e)),
            }
        }
        Ok(true)
    }

    fn discard_bytes<R: Read>(reader: &mut R, len: u64) -> Result<(), ContainerError> {
        let mut discarded: u64 = 0;
        let mut discard_buf = [0u8; 4096];
        while discarded < len {
            let to_read = (len - discarded).min(4096) as usize;
            reader.read_exact(&mut discard_buf[..to_read])?;
            discarded += to_read as u64;
        }
        Ok(())
    }

    fn read_entry_with_padding<R: Read>(
        reader: &mut R,
        size: u64,
        data_blocks_len: u64,
    ) -> Result<Vec<u8>, ContainerError> {
        let mut data_buf = vec![0u8; size as usize];
        reader.read_exact(&mut data_buf)?;
        let padding = (data_blocks_len - size) as usize;
        if padding > 0 {
            let mut pad_buf = vec![0u8; padding];
            reader.read_exact(&mut pad_buf)?;
        }
        Ok(data_buf)
    }
}
