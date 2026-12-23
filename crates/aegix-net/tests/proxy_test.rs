//! Tests for the loopback scope-enforcing proxy used by external scanners.

#![deny(unsafe_code)]

use aegix_net::proxy::ScopeProxy;
use aegix_net::ScopeGate;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn start_http_server() -> (u16, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = socket.read(&mut buf).await.unwrap();
        let request = String::from_utf8_lossy(&buf[..n]).to_string();
        let body = "proxied";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        socket.write_all(response.as_bytes()).await.unwrap();
        request
    });
    (port, handle)
}

#[tokio::test]
async fn test_proxy_forwards_authorized_http_request() {
    let (target_port, server) = start_http_server().await;
    let proxy = ScopeProxy::start(ScopeGate::localhost_unverified())
        .await
        .expect("proxy starts for loopback scope");

    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let request = format!(
        "GET http://127.0.0.1:{target_port}/probe?x=1 HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nProxy-Connection: keep-alive\r\nConnection: close\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.unwrap();

    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.contains("200 OK"),
        "unexpected response: {response}"
    );
    assert!(response.ends_with("proxied"));

    let seen = server.await.unwrap();
    assert!(
        seen.starts_with("GET /probe?x=1 HTTP/1.1"),
        "proxy must rewrite the request target to origin form: {seen}"
    );
    assert!(
        !seen.to_ascii_lowercase().contains("proxy-connection"),
        "hop-by-hop proxy headers must not be forwarded: {seen}"
    );
    assert!(
        seen.ends_with("\r\n\r\n") && !seen.contains("\r\n\r\n\r\n"),
        "the forwarded head must end with exactly one header terminator: {seen:?}"
    );
}

#[tokio::test]
async fn test_proxy_rejects_out_of_scope_host() {
    let proxy = ScopeProxy::start(ScopeGate::localhost_unverified())
        .await
        .expect("proxy starts");

    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    client
        .write_all(
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();

    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.contains("403 Forbidden"),
        "out-of-scope host must be refused: {response}"
    );
}

#[tokio::test]
async fn test_proxy_rejects_cloud_metadata_target() {
    let proxy = ScopeProxy::start(ScopeGate::localhost_unverified())
        .await
        .expect("proxy starts");

    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    client
        .write_all(
            b"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();

    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.contains("403 Forbidden"),
        "cloud metadata target must be refused: {response}"
    );
}

#[tokio::test]
async fn test_proxy_tunnels_connect_requests() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        let (mut socket, _) = echo.accept().await.unwrap();
        let mut buf = [0u8; 5];
        socket.read_exact(&mut buf).await.unwrap();
        socket.write_all(&buf).await.unwrap();
    });

    let proxy = ScopeProxy::start(ScopeGate::localhost_unverified())
        .await
        .expect("proxy starts");
    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let connect =
        format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n");
    client.write_all(connect.as_bytes()).await.unwrap();

    let mut head = vec![0u8; 39];
    client.read_exact(&mut head).await.unwrap();
    assert!(
        String::from_utf8_lossy(&head).contains("200 Connection Established"),
        "unexpected CONNECT response: {}",
        String::from_utf8_lossy(&head)
    );

    client.write_all(b"hello").await.unwrap();
    let mut echoed = [0u8; 5];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"hello");

    echo_task.await.unwrap();
}

#[tokio::test]
async fn test_proxy_forces_connection_close_and_strips_dynamic_hop_headers() {
    let (target_port, server) = start_http_server().await;
    let proxy = ScopeProxy::start(ScopeGate::localhost_unverified())
        .await
        .expect("proxy starts for loopback scope");

    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let request = format!(
        "GET http://127.0.0.1:{target_port}/hop HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: keep-alive, X-Custom-Hop\r\nX-Custom-Hop: drop-me\r\nX-Keep: preserve\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.unwrap();

    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(String::from_utf8_lossy(&response).contains("200 OK"));

    let seen = server.await.unwrap();
    let seen_lower = seen.to_ascii_lowercase();
    assert!(
        seen_lower.contains("\r\nconnection: close\r\n\r\n"),
        "proxy must force Connection: close on forwarded requests: {seen:?}"
    );
    assert!(
        !seen_lower.contains("keep-alive"),
        "keep-alive must not be forwarded: {seen:?}"
    );
    assert!(
        !seen_lower.contains("x-custom-hop"),
        "dynamic Connection-listed hop-by-hop header must be stripped: {seen:?}"
    );
    assert!(
        seen.contains("X-Keep: preserve"),
        "ordinary end-to-end headers must be preserved: {seen:?}"
    );
}

#[tokio::test]
async fn test_proxy_rejects_connect_with_path_query_or_fragment() {
    let proxy = ScopeProxy::start(ScopeGate::localhost_unverified())
        .await
        .expect("proxy starts");

    for target in [
        "127.0.0.1:8080/evil",
        "127.0.0.1:8080?x=1",
        "127.0.0.1:8080#frag",
    ] {
        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        client.write_all(req.as_bytes()).await.unwrap();

        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(
            response.contains("400 Bad Request"),
            "malformed CONNECT target '{target}' must return 400: {response}"
        );
    }
}

#[tokio::test]
async fn test_proxy_forwards_bracketed_ipv6_loopback() {
    let Ok(listener) = TcpListener::bind("[::1]:0").await else {
        // Skip cleanly on hosts without IPv6 loopback enabled.
        return;
    };
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = socket.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nv6")
            .await
            .unwrap();
        req
    });

    let proxy = ScopeProxy::start(ScopeGate::localhost_unverified())
        .await
        .expect("proxy starts");
    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let req = format!("GET http://[::1]:{port}/v6 HTTP/1.1\r\nHost: [::1]:{port}\r\n\r\n");
    client.write_all(req.as_bytes()).await.unwrap();

    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.contains("200 OK") && response.ends_with("v6"),
        "bracketed IPv6 loopback request failed: {response}"
    );
    let seen = server.await.unwrap();
    assert!(seen.starts_with("GET /v6 HTTP/1.1"));
}
