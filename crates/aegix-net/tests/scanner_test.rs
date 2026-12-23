use aegix_net::models::{PinnedTarget, PortStatus};
use aegix_net::scanner::{probe_banner, sanitize_banner, TcpScanner};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn test_sanitize_banner_strips_ansi_and_control_chars() {
    let dirty = b"\x1b[31;1mCompromised Host\x1b[0m\x00\x07\x08 SSH-2.0-OpenSSH\r\n";
    let clean = sanitize_banner(dirty);
    assert_eq!(clean, "Compromised Host SSH-2.0-OpenSSH\r\n");
}

#[tokio::test]
async fn test_tcp_scanner_detects_open_and_closed_ports() {
    // 1. Bind an ephemeral mock TCP listener
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_addr = listener.local_addr().unwrap();
    let open_port = local_addr.port();
    // Reserve a second ephemeral port, then drop the listener so the port is
    // unbound without assuming that open_port + 1 happens to be free.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    // Accept connections in background task
    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let _ = socket.write_all(b"SSH-2.0-TestSSH_1.0\r\n").await;
        }
    });

    let target = PinnedTarget::new("localhost", local_addr.ip(), open_port);
    let scanner = TcpScanner {
        concurrency: 10,
        timeout: Duration::from_millis(500),
    };

    let findings = scanner
        .scan_ports(&target, &[open_port, closed_port])
        .await
        .expect("Scan succeeds");

    assert_eq!(findings.len(), 2);

    let open_finding = findings.iter().find(|f| f.port == open_port).unwrap();
    assert_eq!(open_finding.status, PortStatus::Open);

    let closed_finding = findings.iter().find(|f| f.port == closed_port).unwrap();
    assert!(
        closed_finding.status == PortStatus::Closed
            || closed_finding.status == PortStatus::Filtered
    );
}

#[tokio::test]
async fn test_probe_banner_passive_service() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream
                .write_all(b"220 mail.example.org ESMTP Postfix\r\n")
                .await;
        }
    });

    let target = PinnedTarget::new("mail.example.org", addr.ip(), addr.port());
    let banner = probe_banner(&target, Duration::from_millis(500))
        .await
        .expect("Banner returned");

    assert!(banner.contains("220 mail.example.org ESMTP Postfix"));
}

#[tokio::test]
async fn test_probe_banner_active_http() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 128];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nServer: TestHTTP/1.0\r\n\r\n")
                .await;
        }
    });

    // Designate port 80 or 8080 or pass active probe
    let target = PinnedTarget::new("web.internal", addr.ip(), 80);
    // Directly target the ephemeral socket addr
    let mut http_target = target.clone();
    http_target.port = addr.port();

    let banner = probe_banner(&http_target, Duration::from_millis(500))
        .await
        .expect("HTTP banner returned");

    assert!(banner.contains("HTTP/1.1") || banner.contains("TestHTTP"));
}

#[test]
fn test_sanitize_banner_preserves_utf8_strips_osc_dcs_and_caps_len() {
    let mut raw = Vec::new();
    raw.extend_from_slice(b"\x1b]0;evil-title\x07");
    raw.extend_from_slice(b"\x1bP1$rhidden\x1b\\");
    raw.extend_from_slice("café 🚀 ".as_bytes());
    raw.extend(std::iter::repeat_n(b'A', 1500));

    let clean = sanitize_banner(&raw);
    assert!(
        clean.starts_with("café 🚀 "),
        "UTF-8 banner content must be preserved after stripping OSC/DCS: {clean:?}"
    );
    assert!(!clean.contains("evil-title"));
    assert!(!clean.contains("hidden"));
    assert!(
        clean.len() <= 1024,
        "sanitized banner must be capped at 1024 bytes, got {}",
        clean.len()
    );
}

#[tokio::test]
async fn test_tcp_scanner_zero_concurrency_does_not_deadlock() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let _ = socket.write_all(b"READY\r\n").await;
        }
    });

    let target = PinnedTarget::new("localhost", addr.ip(), addr.port());
    let scanner = TcpScanner {
        concurrency: 0,
        timeout: Duration::from_millis(300),
    };

    let findings = tokio::time::timeout(
        Duration::from_secs(2),
        scanner.scan_ports(&target, &[addr.port()]),
    )
    .await
    .expect("zero concurrency must clamp to 1 instead of deadlocking")
    .expect("scan succeeds");

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, PortStatus::Open);
}
