//! Cross-platform atomic self-updater with pre-swap canary verification,
//! Windows rename-away semantics, cross-device link (EXDEV) mitigation, and automatic rollback.

#![deny(unsafe_code)]

use crate::error::DistError;
use crate::manifest::DefaultManifestEngine;
use crate::models::{ReleaseManifest, TargetTriple, UpdatePlan, UpdateResult};
use crate::traits::{ReleaseVerifier, UpdateManager};
use std::fs;
use std::path::Path;
use std::process::Command;

/// Atomic self-update engine providing resilient binary replacement with automatic rollback.
#[derive(Debug, Default, Clone, Copy)]
pub struct AtomicUpdateEngine;

impl AtomicUpdateEngine {
    /// Checks whether the binary is running in a managed package manager or container environment.
    pub fn check_managed_environment(exe_path: &Path) -> Result<(), DistError> {
        if Path::new("/.dockerenv").exists() {
            return Err(DistError::ManagedEnvironment(
                "Aegix is running inside a container environment (/.dockerenv detected); self-update disabled in immutable containers"
                    .to_string(),
            ));
        }

        let path_str = exe_path.to_string_lossy();
        if path_str.starts_with("/usr/bin")
            || path_str.starts_with("/usr/local/bin") && path_str.contains("brew")
            || path_str.starts_with("/opt/homebrew")
        {
            tracing::warn!(
                "Executable appears to be installed via system package manager: {}",
                path_str
            );
        }

        Ok(())
    }

    #[cfg(unix)]
    pub fn set_executable_permissions(path: &Path) -> Result<(), DistError> {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms)?;
        Ok(())
    }

    #[cfg(not(unix))]
    pub fn set_executable_permissions(_path: &Path) -> Result<(), DistError> {
        Ok(())
    }

    /// Executes canary smoke test on candidate binary prior to swapping active binary.
    pub fn verify_canary(candidate_path: &Path) -> Result<(), DistError> {
        Self::verify_canary_for_version(candidate_path, None)
    }

    /// Executes canary smoke test and optionally validates that `--version` reports `expected_version`.
    pub fn verify_canary_for_version(
        candidate_path: &Path,
        expected_version: Option<&str>,
    ) -> Result<(), DistError> {
        Self::set_executable_permissions(candidate_path)?;

        let output = Command::new(candidate_path)
            .arg("--version")
            .output()
            .map_err(|e| DistError::SelfTestFailed {
                exit_code: None,
                stderr: format!("Failed to spawn canary process: {}", e),
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            return Err(DistError::SelfTestFailed {
                exit_code: output.status.code(),
                stderr,
            });
        }

        if let Some(expected) = expected_version {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if !version_output_matches(&stdout, expected) {
                return Err(DistError::SelfTestFailed {
                    exit_code: output.status.code(),
                    stderr: format!(
                        "Canary --version output '{}' did not report expected version '{}'",
                        stdout.trim(),
                        expected
                    ),
                });
            }
        }

        Ok(())
    }

    /// Verify staged binary regularity, size, SHA-256, and SHA-512 against the update plan.
    fn verify_staged_integrity(plan: &UpdatePlan) -> Result<(), DistError> {
        let meta = DefaultManifestEngine::ensure_regular_file(&plan.staged_binary_path)?;
        if let Some(expected_size) = plan.expected_size_bytes {
            if meta.len() != expected_size {
                return Err(DistError::SizeMismatch {
                    asset: plan.staged_binary_path.display().to_string(),
                    expected: expected_size,
                    actual: meta.len(),
                });
            }
        }
        let verifier = DefaultManifestEngine;
        verifier.verify_checksum(&plan.staged_binary_path, &plan.expected_sha256)?;
        if let Some(ref expected_sha512) = plan.expected_sha512 {
            DefaultManifestEngine::verify_sha512(&plan.staged_binary_path, expected_sha512)?;
        }
        Ok(())
    }

    /// Move a file, falling back to an atomic same-directory copy+rename on POSIX EXDEV.
    fn move_file_with_exdev_fallback(src: &Path, dst: &Path) -> Result<(), DistError> {
        match fs::rename(src, dst) {
            Ok(()) => Ok(()),
            // POSIX EXDEV (18): cross-device link requires copy into destination dir then rename.
            Err(e) if e.raw_os_error() == Some(18) => {
                let parent = dst.parent().ok_or_else(|| {
                    DistError::CrossDeviceFailure(format!(
                        "Destination '{}' has no parent directory",
                        dst.display()
                    ))
                })?;
                let file_name = dst.file_name().and_then(|n| n.to_str()).unwrap_or("aegix");
                let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

                let copy_result = (|| -> Result<(), std::io::Error> {
                    let mut input = fs::File::open(src)?;
                    let mut output = fs::File::create(&tmp_path)?;
                    std::io::copy(&mut input, &mut output)?;
                    output.sync_all()?;
                    Ok(())
                })();
                if let Err(copy_err) = copy_result {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(DistError::CrossDeviceFailure(format!(
                        "Failed copying '{}' to '{}': {copy_err}",
                        src.display(),
                        tmp_path.display()
                    )));
                }

                if let Err(perm_err) = Self::set_executable_permissions(&tmp_path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(perm_err);
                }

                if let Err(rename_err) = fs::rename(&tmp_path, dst) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(DistError::CrossDeviceFailure(format!(
                        "Failed renaming '{}' to '{}': {rename_err}",
                        tmp_path.display(),
                        dst.display()
                    )));
                }

                if let Err(rm_err) = fs::remove_file(src) {
                    tracing::warn!(
                        "Cross-device move completed, but failed removing source '{}': {}",
                        src.display(),
                        rm_err
                    );
                }
                Ok(())
            }
            Err(e) => Err(DistError::Io(e)),
        }
    }

    /// Safely performs atomic replacement of active binary with cross-device link mitigation.
    fn execute_atomic_swap(plan: &UpdatePlan) -> Result<(), DistError> {
        Self::set_executable_permissions(&plan.staged_binary_path)?;

        // Phase 1: Rename active executable away to backup location
        if plan.active_binary_path.exists() {
            Self::move_file_with_exdev_fallback(
                &plan.active_binary_path,
                &plan.backup_binary_path,
            )?;
        }

        // Phase 2: Move staged executable into active path (with EXDEV fallback + rollback)
        if let Err(e) =
            Self::move_file_with_exdev_fallback(&plan.staged_binary_path, &plan.active_binary_path)
        {
            if plan.backup_binary_path.exists() {
                if let Err(rb_err) = Self::move_file_with_exdev_fallback(
                    &plan.backup_binary_path,
                    &plan.active_binary_path,
                ) {
                    return Err(DistError::RollbackFailed {
                        primary_error: e.to_string(),
                        rollback_error: rb_err.to_string(),
                    });
                }
            }
            return Err(e);
        }

        Ok(())
    }
}

/// Check that `--version` stdout reports `expected` as a standalone version token
/// (with optional leading `v`).
fn version_output_matches(stdout: &str, expected: &str) -> bool {
    let expected = expected.trim();
    if expected.is_empty() {
        return false;
    }
    stdout.split_whitespace().any(|tok| {
        let stripped = tok
            .trim_matches(|c: char| matches!(c, ',' | ';' | ')' | '('))
            .strip_prefix('v')
            .unwrap_or_else(|| tok.trim_matches(|c: char| matches!(c, ',' | ';' | ')' | '(')));
        stripped == expected
    })
}

impl UpdateManager for AtomicUpdateEngine {
    fn plan_update(
        &self,
        current_version: &str,
        manifest: &ReleaseManifest,
        target_triple: TargetTriple,
        staged_binary: &Path,
    ) -> Result<UpdatePlan, DistError> {
        let verifier = DefaultManifestEngine;
        verifier.check_version_monotonicity(current_version, &manifest.platform_version)?;

        let asset = manifest
            .assets
            .iter()
            .find(|a| a.target_triple == target_triple)
            .ok_or_else(|| DistError::UnsupportedTarget(target_triple.to_string()))?;

        // Pre-validate staged binary regularity, size, SHA-256, and SHA-512
        let meta = DefaultManifestEngine::ensure_regular_file(staged_binary)?;
        if meta.len() != asset.size_bytes {
            return Err(DistError::SizeMismatch {
                asset: staged_binary.display().to_string(),
                expected: asset.size_bytes,
                actual: meta.len(),
            });
        }
        verifier.verify_checksum(staged_binary, &asset.sha256)?;
        DefaultManifestEngine::verify_sha512(staged_binary, &asset.sha512)?;

        let active_binary_path = std::env::current_exe()?;
        Self::check_managed_environment(&active_binary_path)?;

        let parent_dir = active_binary_path
            .parent()
            .ok_or_else(|| DistError::NotFound(active_binary_path.clone()))?;

        let pid = std::process::id();
        let backup_binary_path = parent_dir.join(format!(".aegix.bak.{}", pid));

        Ok(UpdatePlan {
            current_version: current_version.to_string(),
            target_version: manifest.platform_version.clone(),
            target_triple,
            staged_binary_path: staged_binary.to_path_buf(),
            active_binary_path,
            backup_binary_path,
            expected_sha256: asset.sha256.clone(),
            expected_sha512: Some(asset.sha512.clone()),
            expected_size_bytes: Some(asset.size_bytes),
        })
    }

    fn apply_atomic_update(&self, plan: &UpdatePlan) -> Result<UpdateResult, DistError> {
        // Re-verify staged binary digests before canary execution to narrow plan->apply TOCTOU.
        Self::verify_staged_integrity(plan)?;

        // Pre-swap Canary Verification: smoke test and confirm expected version output.
        Self::verify_canary_for_version(&plan.staged_binary_path, Some(&plan.target_version))?;

        // Re-verify once more immediately before swapping in case the staged file changed during canary.
        Self::verify_staged_integrity(plan)?;

        // Execute atomic replacement
        Self::execute_atomic_swap(plan)?;

        // Post-swap smoke test on the active binary path
        let healthy =
            Self::verify_canary_for_version(&plan.active_binary_path, Some(&plan.target_version))
                .is_ok();

        if !healthy {
            // Trigger automatic rollback!
            if let Err(rollback_err) = self.rollback_update(plan) {
                return Err(DistError::RollbackFailed {
                    primary_error: "Post-swap verification failed".into(),
                    rollback_error: rollback_err.to_string(),
                });
            }
            return Err(DistError::SelfTestFailed {
                exit_code: None,
                stderr: "Active binary failed post-update health check; automatically reverted to backup"
                    .into(),
            });
        }

        // Clean up backup on successful execution
        if plan.backup_binary_path.exists() {
            let _ = fs::remove_file(&plan.backup_binary_path);
        }

        Ok(UpdateResult {
            previous_version: plan.current_version.clone(),
            updated_version: plan.target_version.clone(),
            active_path: plan.active_binary_path.clone(),
            success: true,
            message: format!("Successfully updated Aegix to v{}", plan.target_version),
        })
    }

    fn rollback_update(&self, plan: &UpdatePlan) -> Result<(), DistError> {
        if !plan.backup_binary_path.exists() {
            return Err(DistError::NotFound(plan.backup_binary_path.clone()));
        }
        Self::move_file_with_exdev_fallback(&plan.backup_binary_path, &plan.active_binary_path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_canary_failure_on_non_executable() {
        let temp_dir =
            std::env::temp_dir().join(format!("aegix_test_canary_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);

        let invalid_binary = temp_dir.join("broken.bin");
        std::fs::write(&invalid_binary, b"this is not an executable elf/pe file").unwrap();

        let res = AtomicUpdateEngine::verify_canary(&invalid_binary);
        assert!(res.is_err());
        assert!(matches!(res.unwrap_err(), DistError::SelfTestFailed { .. }));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_plan_update_and_atomic_swap_flow() {
        let temp_dir = std::env::temp_dir().join(format!("aegix_test_swap_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);

        let active_path = temp_dir.join("aegix_active");
        let staged_path = temp_dir.join("aegix_staged");
        let backup_path = temp_dir.join("aegix_backup");

        std::fs::write(&active_path, b"active_v0.9.0").unwrap();
        std::fs::write(&staged_path, b"staged_v0.9.1").unwrap();

        let plan = UpdatePlan {
            current_version: "0.9.0".to_string(),
            target_version: "0.9.1".to_string(),
            target_triple: TargetTriple::X86_64UnknownLinuxMusl,
            staged_binary_path: staged_path.clone(),
            active_binary_path: active_path.clone(),
            backup_binary_path: backup_path.clone(),
            expected_sha256: "dummy".to_string(),
            expected_sha512: None,
            expected_size_bytes: None,
        };

        // Test atomic swap execution directly
        AtomicUpdateEngine::execute_atomic_swap(&plan).expect("execute swap");

        assert!(active_path.exists());
        assert_eq!(std::fs::read(&active_path).unwrap(), b"staged_v0.9.1");
        assert!(!staged_path.exists());
        assert!(backup_path.exists());
        assert_eq!(std::fs::read(&backup_path).unwrap(), b"active_v0.9.0");

        // Test rollback
        let engine = AtomicUpdateEngine;
        engine.rollback_update(&plan).expect("rollback");

        assert_eq!(std::fs::read(&active_path).unwrap(), b"active_v0.9.0");
        assert!(!backup_path.exists());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
