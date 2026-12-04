use aegix_cloud::{CloudEngine, CloudScanner};

#[cfg(unix)]
#[tokio::test]
async fn test_cloud_rejects_symlink_target() {
    let dir = std::env::temp_dir().join(format!(
        "aegix_cloud_symlink_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("config.json");
    std::fs::write(&target, "{}").unwrap();
    let link = dir.join("link.json");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let engine = CloudEngine::default();
    engine
        .scan_file(&link)
        .await
        .expect_err("symlink cloud target must be rejected");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_cloud_rejects_oversized_target() {
    let dir = std::env::temp_dir().join(format!(
        "aegix_cloud_oversize_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("config.json");
    let file = std::fs::File::create(&target).unwrap();
    file.set_len(10 * 1024 * 1024 + 1).unwrap();
    drop(file);

    let engine = CloudEngine::default();
    engine
        .scan_file(&target)
        .await
        .expect_err("oversized cloud target must fail closed");
    let _ = std::fs::remove_dir_all(&dir);
}
