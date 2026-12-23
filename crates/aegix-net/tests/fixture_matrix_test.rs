//! Fixture matrix and bounded-scanner integration tests for `aegix-net`.

#![deny(unsafe_code)]

use aegix_net::cidr::canonicalize_ipv4_forms;
use aegix_net::nmap::parse_grepable_nmap;
use aegix_net::scanner::{sanitize_banner, TcpScanner};
use aegix_net::scope::strip_ipv6_brackets;
use aegix_net::{PinnedTarget, PortStatus};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use tokio::net::TcpListener;

#[tokio::test]
async fn net_joinset_bounded_scan_discovers_open_loopback_port() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open_port = listener.local_addr().unwrap().port();
    let target = PinnedTarget {
        hostname: "127.0.0.1".to_string(),
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: open_port,
    };

    let scanner = TcpScanner::new(2, Duration::from_millis(500));
    let ports = vec![open_port, open_port.saturating_add(1), 1];
    let findings = scanner.scan_ports(&target, &ports).await.unwrap();
    assert_eq!(findings.len(), 3);
    assert!(findings
        .iter()
        .any(|f| f.port == open_port && f.status == PortStatus::Open));
    drop(listener);
}

#[test]
fn net_canonicalization_brackets_nmap_and_banner_sanitization() {
    assert_eq!(
        canonicalize_ipv4_forms(IpAddr::V6("::ffff:169.254.169.254".parse().unwrap())),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))
    );
    assert_eq!(strip_ipv6_brackets("[::1]"), "::1");
    assert_eq!(strip_ipv6_brackets("[not-an-ip]"), "[not-an-ip]");

    let grep = "Host: 127.0.0.1 (localhost)\tPorts: 80/open/tcp//http//Apache\x1b]0;pwn\x07/, 443/closed/tcp//https///\n";
    let parsed = parse_grepable_nmap(grep, "localhost");
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].port, 80);
    assert_eq!(parsed[0].status, PortStatus::Open);
    assert_eq!(parsed[0].banner.as_deref(), Some("Apache"));
    assert_eq!(parsed[1].status, PortStatus::Closed);

    let cleaned = sanitize_banner(b"SSH-2.0\x1b[31m\x1bP1$r\x1b\\OK \xF0\x9F\x9B\xA1");
    assert!(cleaned.contains("SSH-2.0"));
    assert!(cleaned.contains("OK "));
    assert!(!cleaned.contains('\x1b'));
}
