use aegix_dast::client::DastClient;
use aegix_dast::error::DastError;
use aegix_dast::models::DastTarget;
use aegix_net::models::SecurityScope;
use aegix_net::ScopeGate;
use reqwest::Method;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

#[tokio::test]
async fn test_redirect_to_cloud_metadata_blocked() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = socket.read(&mut buf).await;
                    // Return 302 Found redirecting to AWS IMDS metadata IP
                    let response = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nConnection: close\r\n\r\n";
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    let target_url = Url::parse(&format!("http://127.0.0.1:{}/vuln-redirect", port)).unwrap();
    let target = DastTarget::new(target_url.clone());
    let client = DastClient::new(&target, 2000).unwrap();

    let scope = ScopeGate::new(SecurityScope {
        engagement_id: "test-redirect".to_string(),
        valid_from: None,
        valid_until: None,
        authorized_cidrs: vec!["127.0.0.1/32".to_string()],
        excluded_cidrs: vec![],
        authorized_domains: vec![],
        authorized_ports: vec![],
        signature: None,
    });

    let res = client
        .send_request(Method::GET, &target_url, None, &scope)
        .await;

    assert!(
        res.is_err(),
        "Expected redirect to 169.254.169.254 to be rejected"
    );
    match res.unwrap_err() {
        DastError::ScopeViolation(msg) => {
            assert!(
                msg.contains("169.254.169.254")
                    || msg.contains("not authorized")
                    || msg.contains("Bogon"),
                "Expected scope violation mentioning target IP or bogon, got: {}",
                msg
            );
        }
        DastError::SsrfBlocked(ip) => {
            assert_eq!(ip.to_string(), "169.254.169.254");
        }
        other => panic!("Unexpected error variant: {:?}", other),
    }
}

#[tokio::test]
async fn test_infinite_redirect_loop_bounded() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                let p = port;
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = socket.read(&mut buf).await;
                    // Infinite redirect loop back to self
                    let response = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/loop\r\nConnection: close\r\n\r\n",
                        p
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    let target_url = Url::parse(&format!("http://127.0.0.1:{}/loop", port)).unwrap();
    let target = DastTarget::new(target_url.clone());
    let client = DastClient::new(&target, 2000).unwrap();

    let scope = ScopeGate::new(SecurityScope {
        engagement_id: "test-loop".to_string(),
        valid_from: None,
        valid_until: None,
        authorized_cidrs: vec!["127.0.0.1/32".to_string()],
        excluded_cidrs: vec![],
        authorized_domains: vec![],
        authorized_ports: vec![],
        signature: None,
    });

    let res = client
        .send_request(Method::GET, &target_url, None, &scope)
        .await;

    assert!(res.is_err());
    match res.unwrap_err() {
        DastError::RedirectLimitExceeded { max_hops } => {
            assert_eq!(max_hops, 5);
        }
        other => panic!("Expected RedirectLimitExceeded, got: {:?}", other),
    }
}

#[tokio::test]
async fn test_redirect_to_unauthorized_domain_blocked() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = socket.read(&mut buf).await;
                    // Return 302 Found redirecting to an unauthorized domain
                    let response = "HTTP/1.1 302 Found\r\nLocation: http://unauthorized-external-domain.example/steal\r\nConnection: close\r\n\r\n";
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    let target_url =
        Url::parse(&format!("http://127.0.0.1:{}/redirect-out-of-scope", port)).unwrap();
    let target = DastTarget::new(target_url.clone());
    let client = DastClient::new(&target, 2000).unwrap();

    let scope = ScopeGate::new(SecurityScope {
        engagement_id: "test-domain-boundary".to_string(),
        valid_from: None,
        valid_until: None,
        authorized_cidrs: vec!["127.0.0.1/32".to_string()],
        excluded_cidrs: vec![],
        authorized_domains: vec!["authorized-app.example".to_string()],
        authorized_ports: vec![],
        signature: None,
    });

    let res = client
        .send_request(Method::GET, &target_url, None, &scope)
        .await;

    assert!(
        res.is_err(),
        "Expected redirect to out-of-scope domain to be blocked"
    );
    match res.unwrap_err() {
        DastError::ScopeViolation(msg) => {
            assert!(
                msg.contains("unauthorized-external-domain.example")
                    || msg.contains("not authorized"),
                "Expected scope violation message for unauthorized domain, got: {}",
                msg
            );
        }
        other => panic!("Expected ScopeViolation, got: {:?}", other),
    }
}

#[tokio::test]
async fn test_cross_origin_redirect_does_not_replay_body_or_credentials() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    // Destination origin that must never receive the redirected request.
    let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination_port = destination.local_addr().unwrap().port();
    let destination_hit = Arc::new(AtomicBool::new(false));
    let destination_hit_clone = Arc::clone(&destination_hit);

    tokio::spawn(async move {
        if let Ok(Ok((mut socket, _))) =
            tokio::time::timeout(Duration::from_millis(800), destination.accept()).await
        {
            destination_hit_clone.store(true, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source_port = source.local_addr().unwrap().port();

    tokio::spawn(async move {
        if let Ok((mut socket, _)) = source.accept().await {
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/collect\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                destination_port
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    });

    let target_url = Url::parse(&format!("http://127.0.0.1:{}/start", source_port)).unwrap();
    let target = DastTarget::new(target_url.clone());
    let client = DastClient::new(&target, 2000).unwrap();

    let scope = ScopeGate::new(SecurityScope {
        engagement_id: "test-cross-origin-redirect".to_string(),
        valid_from: None,
        valid_until: None,
        authorized_cidrs: vec!["127.0.0.1/32".to_string()],
        excluded_cidrs: vec![],
        authorized_domains: vec![],
        authorized_ports: vec![],
        signature: None,
    });

    let mut headers = std::collections::HashMap::new();
    headers.insert("X-API-Key".to_string(), "super-secret-key".to_string());
    headers.insert("Authorization".to_string(), "Bearer secret".to_string());

    let (status, _, _) = client
        .send_request_with_body(
            Method::POST,
            &target_url,
            Some(&headers),
            Some(b"top-secret-body".to_vec()),
            &scope,
        )
        .await
        .expect("cross-origin redirect must return the 3xx response, not follow it");

    assert_eq!(status, reqwest::StatusCode::FOUND);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !destination_hit.load(Ordering::SeqCst),
        "cross-origin redirect destination must not receive the request body or headers"
    );
}

#[tokio::test]
async fn test_same_origin_303_converts_post_to_get_without_body() {
    use std::sync::{Arc, Mutex};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen_second_req = Arc::new(Mutex::new(String::new()));
    let seen_clone = Arc::clone(&seen_second_req);

    tokio::spawn(async move {
        for i in 0..2 {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                if i == 0 {
                    let response = format!(
                        "HTTP/1.1 303 See Other\r\nLocation: http://127.0.0.1:{}/done\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        port
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                } else {
                    *seen_clone.lock().unwrap() = req;
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                }
            }
        }
    });

    let target_url = Url::parse(&format!("http://127.0.0.1:{}/submit", port)).unwrap();
    let target = DastTarget::new(target_url.clone());
    let client = DastClient::new(&target, 2000).unwrap();

    let scope = ScopeGate::new(SecurityScope {
        engagement_id: "test-303-redirect".to_string(),
        valid_from: None,
        valid_until: None,
        authorized_cidrs: vec!["127.0.0.1/32".to_string()],
        excluded_cidrs: vec![],
        authorized_domains: vec![],
        authorized_ports: vec![],
        signature: None,
    });

    let (status, _, body) = client
        .send_request_with_body(
            Method::POST,
            &target_url,
            None,
            Some(b"secret-post-body".to_vec()),
            &scope,
        )
        .await
        .expect("same-origin 303 must be followed");

    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(body, b"ok");
    let second = seen_second_req.lock().unwrap().clone();
    assert!(
        second.starts_with("GET /done "),
        "303 redirect must switch POST to GET, got: {second}"
    );
    assert!(
        !second.contains("secret-post-body"),
        "303 redirect must drop POST body, got: {second}"
    );
}
