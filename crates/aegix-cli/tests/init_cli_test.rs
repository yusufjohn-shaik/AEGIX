use aegix_core::config::AegixConfig;
use aegix_core::AegixBaseline;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after the epoch")
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("aegix-init-{name}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&path).expect("create test directory");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn init(dir: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegix"))
        .arg("init")
        .arg(dir)
        .args(extra)
        .output()
        .expect("aegix init should run")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn init_creates_config_baseline_workflow_and_gitignore() {
    let dir = TestDir::new("creates");
    let output = init(dir.path(), &[]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));

    let config = AegixConfig::load_from_path(&dir.path().join("aegix.yaml"))
        .expect("generated config must load");
    assert_eq!(config, AegixConfig::default());

    let baseline = AegixBaseline::load_from_path(dir.path().join(".aegix-baseline.json"))
        .expect("generated baseline must load");
    assert_eq!(baseline.total_findings, 0);
    assert_eq!(baseline.version, "2.0.0");

    let workflow = fs::read_to_string(dir.path().join(".github/workflows/aegix.yml"))
        .expect("generated workflow must exist");
    assert!(workflow
        .contains("github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934"));
    assert!(workflow
        .contains("sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab"));
    assert!(workflow.contains("--baseline .aegix-baseline.json"));

    let gitignore =
        fs::read_to_string(dir.path().join(".gitignore")).expect("generated gitignore must exist");
    assert!(gitignore.contains("aegix.sarif"));
    assert_eq!(
        gitignore
            .matches("# Aegix generated artifacts (begin)")
            .count(),
        1
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Next steps"));
}

#[test]
fn init_refuses_to_overwrite_without_force_and_writes_nothing() {
    let dir = TestDir::new("conflict");
    let config_path = dir.path().join("aegix.yaml");
    fs::write(&config_path, "sentinel: true\n").expect("seed config");

    let output = init(dir.path(), &[]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("--force"));
    assert_eq!(
        fs::read_to_string(&config_path).expect("config remains readable"),
        "sentinel: true\n"
    );
    assert!(!dir.path().join(".aegix-baseline.json").exists());
    assert!(!dir.path().join(".github/workflows/aegix.yml").exists());
}

#[test]
fn init_force_overwrites_generated_files() {
    let dir = TestDir::new("force");
    fs::write(dir.path().join("aegix.yaml"), "sentinel: true\n").expect("seed config");

    let output = init(dir.path(), &["--force"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));

    let config = AegixConfig::load_from_path(&dir.path().join("aegix.yaml"))
        .expect("overwritten config must load");
    assert_eq!(config, AegixConfig::default());
    assert!(dir.path().join(".aegix-baseline.json").is_file());
    assert!(dir.path().join(".github/workflows/aegix.yml").is_file());
}

#[test]
fn init_no_ci_skips_the_workflow() {
    let dir = TestDir::new("no-ci");
    let output = init(dir.path(), &["--no-ci"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));

    assert!(dir.path().join("aegix.yaml").is_file());
    assert!(dir.path().join(".aegix-baseline.json").is_file());
    assert!(!dir.path().join(".github/workflows/aegix.yml").exists());
}

#[test]
fn init_preserves_existing_gitignore_and_is_idempotent() {
    let dir = TestDir::new("gitignore");
    let gitignore_path = dir.path().join(".gitignore");
    fs::write(&gitignore_path, "target/\n").expect("seed gitignore");

    assert!(init(dir.path(), &["--force"]).status.success());
    assert!(init(dir.path(), &["--force"]).status.success());

    let gitignore = fs::read_to_string(&gitignore_path).expect("gitignore remains readable");
    assert!(gitignore.starts_with("target/\n"));
    assert_eq!(gitignore.matches("aegix.sarif").count(), 1);
    assert_eq!(
        gitignore
            .matches("# Aegix generated artifacts (begin)")
            .count(),
        1
    );
}

#[cfg(unix)]
#[test]
fn init_refuses_to_write_through_a_symlink() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new("symlink");
    let outside = TestDir::new("outside");
    let victim = outside.path().join("victim.txt");
    fs::write(&victim, "do not touch\n").expect("seed victim file");
    symlink(&victim, dir.path().join("aegix.yaml")).expect("create symlink");

    let output = init(dir.path(), &["--force"]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("symlink"));
    assert_eq!(
        fs::read_to_string(&victim).expect("victim remains readable"),
        "do not touch\n"
    );
    assert!(!dir.path().join(".aegix-baseline.json").exists());
}
