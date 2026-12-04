use aegix_iac::{IacEngine, IacScanner};

#[cfg(unix)]
#[tokio::test]
async fn test_iac_rejects_symlink_target() {
    let dir = std::env::temp_dir().join(format!(
        "aegix_iac_symlink_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("pod.yaml");
    std::fs::write(&target, "apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\n").unwrap();
    let link = dir.join("link.yaml");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let engine = IacEngine::new();
    engine
        .scan_file(&link)
        .await
        .expect_err("symlink IaC target must be rejected");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_iac_rejects_oversized_target() {
    let dir = std::env::temp_dir().join(format!(
        "aegix_iac_oversize_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("pod.yaml");
    let file = std::fs::File::create(&target).unwrap();
    file.set_len(10 * 1024 * 1024 + 1).unwrap();
    drop(file);

    let engine = IacEngine::new();
    engine
        .scan_file(&target)
        .await
        .expect_err("oversized IaC target must fail closed");
    let _ = std::fs::remove_dir_all(&dir);
}
