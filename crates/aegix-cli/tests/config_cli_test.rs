//! Integration tests for configuration loading behavior at the CLI boundary.

use std::fs;
use std::process::Command;

fn unique_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "aegix_config_cli_{}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        name
    ))
}

#[test]
fn test_missing_explicit_config_fails_loudly() {
    let missing = unique_path("missing.yaml");
    let _ = fs::remove_file(&missing);

    let output = Command::new(env!("CARGO_BIN_EXE_aegix"))
        .args(["--config", missing.to_str().unwrap(), "scan", "."])
        .output()
        .expect("aegix binary should run");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed to load configuration"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn test_malformed_explicit_config_fails_loudly() {
    let path = unique_path("malformed.yaml");
    fs::write(&path, "general: [unclosed").expect("write malformed config");

    let output = Command::new(env!("CARGO_BIN_EXE_aegix"))
        .args(["--config", path.to_str().unwrap(), "scan", "."])
        .output()
        .expect("aegix binary should run");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed to load configuration"),
        "unexpected stderr: {stderr}"
    );

    let _ = fs::remove_file(&path);
}
