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

        Ok(())
    }

    /// Safely performs atomic replacement of active binary with cross-device link mitigation.
    fn execute_atomic_swap(plan: &UpdatePlan) -> Result<(), DistError> {
        Self::set_executable_permissions(&plan.staged_binary_path)?;

        // Phase 1: Rename active executable away to backup location
        if plan.active_binary_path.exists() {
            if let Err(e) = fs::rename(&plan.active_binary_path, &plan.backup_binary_path) {
                // If rename fails with EXDEV (cross-device link), fallback to copy + unlink
                if e.raw_os_error() == Some(18) {
                    fs::copy(&plan.active_binary_path, &plan.backup_binary_path)?;
                    let _ = fs::remove_file(&plan.active_binary_path);
                } else {
                    return Err(DistError::Io(e));
                }
            }
        }

        // Phase 2: Move staged executable into active path
        if let Err(e) = fs::rename(&plan.staged_binary_path, &plan.active_binary_path) {
            // Rollback active from backup immediately on swap failure
            if plan.backup_binary_path.exists() {
                let _ = fs::rename(&plan.backup_binary_path, &plan.active_binary_path);
            }
            return Err(DistError::Io(e));
        }

        Ok(())
    }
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

        // Pre-validate staged binary digest
        verifier.verify_checksum(staged_binary, &asset.sha256)?;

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
        })
    }

    fn apply_atomic_update(&self, plan: &UpdatePlan) -> Result<UpdateResult, DistError> {
        // Pre-swap Canary Verification: smoke test the staged binary before touching active
        Self::verify_canary(&plan.staged_binary_path)?;

        // Execute atomic replacement
        Self::execute_atomic_swap(plan)?;

        // Post-swap smoke test on the active binary path
        let post_swap_status = Command::new(&plan.active_binary_path)
            .arg("--version")
            .output();

        let healthy = match post_swap_status {
            Ok(out) => out.status.success(),
            Err(_) => false,
        };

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
        if plan.backup_binary_path.exists() {
            fs::rename(&plan.backup_binary_path, &plan.active_binary_path)?;
        }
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
