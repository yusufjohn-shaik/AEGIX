//! Loopback HTTP proxy that applies the [`ScopeGate`] to every connection.
//!
//! External scanners such as Nuclei and Schemathesis resolve target hostnames
//! themselves. Validating a hostname before starting the process does not bind
//! the tool to the addresses that were checked, so a DNS answer can change
//! between validation and connection (a rebinding TOCTOU).
//!
//! Pointing the tool at this proxy moves resolution into Aegix. Every plain
//! HTTP request or `CONNECT` tunnel is resolved, checked against the scope gate
//! (including the bogon and cloud-metadata blacklist), and then tunnelled to the
//! address that was validated. The proxy binds to loopback only and lives for
//! the duration of the supervised process.

use crate::error::NetError;
use crate::scope::ScopeGate;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use url::Url;

/// Maximum size of a proxy request header block.
pub const MAX_PROXY_HEADER_BYTES: usize = 16 * 1024;

/// Time allowed to read a proxy header or open the upstream connection.
pub const PROXY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// A loopback proxy whose lifetime is tied to a supervised external tool.
pub struct ScopeProxy {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl ScopeProxy {
    /// Start a proxy for `scope` on an ephemeral loopback port.
    pub async fn start(scope: ScopeGate) -> Result<Self, NetError> {
        scope.require_authorized()?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let scope = Arc::new(scope);

        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let scope = Arc::clone(&scope);
                tokio::spawn(async move {
                    let _ = serve(socket, scope).await;
                });
            }
        });

        Ok(Self { addr, task })
    }

    /// URL to hand to an external tool's `--proxy` option.
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Local address the proxy is listening on.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for ScopeProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Parsed proxy request.
struct ProxyRequest {
    host: String,
    port: u16,
    is_connect: bool,
    forwarded_head: Option<Vec<u8>>,
}

/// Parse the proxy request head into a [`ProxyRequest`].
fn parse_proxy_request(head: &[u8]) -> Result<ProxyRequest, NetError> {
    let head = std::str::from_utf8(head)
        .map_err(|_| NetError::InvalidTarget("Proxy request header is not UTF-8".to_string()))?;
    let mut lines = head.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| NetError::InvalidTarget("Empty proxy request".to_string()))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| NetError::InvalidTarget("Missing proxy request method".to_string()))?;
    let target = parts
        .next()
        .ok_or_else(|| NetError::InvalidTarget("Missing proxy request target".to_string()))?;
    let version = parts
        .next()
        .ok_or_else(|| NetError::InvalidTarget("Missing proxy HTTP version".to_string()))?;

    if method.eq_ignore_ascii_case("CONNECT") {
        let url = Url::parse(&format!("http://{target}")).map_err(|e| {
            NetError::InvalidTarget(format!("Invalid CONNECT authority '{target}': {e}"))
        })?;
        let host = url
            .host_str()
            .ok_or_else(|| NetError::InvalidTarget("CONNECT target has no host".to_string()))?
            .to_string();
        let port = url.port().unwrap_or(443);
        return Ok(ProxyRequest {
            host,
            port,
            is_connect: true,
            forwarded_head: None,
        });
    }

    // Plain HTTP proxy requests use the absolute form: GET http://host/path HTTP/1.1
    let url = Url::parse(target).map_err(|e| {
        NetError::InvalidTarget(format!(
            "Proxy target '{target}' is not an absolute URL: {e}"
        ))
    })?;
    if url.scheme() != "http" {
        return Err(NetError::InvalidTarget(format!(
            "Proxy only accepts http:// requests; '{}' must use CONNECT",
            url.scheme()
        )));
    }
    let host = url
        .host_str()
        .ok_or_else(|| NetError::InvalidTarget("Proxy target has no host".to_string()))?
        .to_string();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| NetError::InvalidTarget("Proxy target has no known port".to_string()))?;
    let origin_form = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    };

    // Rewrite the absolute request target to origin form and drop hop-by-hop
    // proxy headers so they are not forwarded to the target.
    let mut forwarded = format!("{method} {origin_form} {version}\r\n");
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:") || lower.starts_with("proxy-authorization:") {
            continue;
        }
        forwarded.push_str(line);
        forwarded.push_str("\r\n");
    }
    forwarded.push_str("\r\n");

    Ok(ProxyRequest {
        host,
        port,
        is_connect: false,
        forwarded_head: Some(forwarded.into_bytes()),
    })
}

/// Resolve `host`, validate every address, and connect to the first one.
async fn connect_validated(
    host: &str,
    port: u16,
    scope: &ScopeGate,
) -> Result<TcpStream, NetError> {
    scope.validate_host(host, port)?;

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| NetError::DnsResolutionFailed {
            host: host.to_string(),
            reason: e.to_string(),
        })?
        .collect();

    if addrs.is_empty() {
        return Err(NetError::DnsResolutionFailed {
            host: host.to_string(),
            reason: "DNS resolution returned 0 IP records".to_string(),
        });
    }

    // Reject the whole host if any answer is out of scope, matching the
    // pre-flight resolver's multi-A rebinding defense.
    for addr in &addrs {
        scope.validate_ip(addr.ip(), port)?;
    }

    tokio::time::timeout(PROXY_HANDSHAKE_TIMEOUT, TcpStream::connect(addrs[0]))
        .await
        .map_err(|_| NetError::Timeout(format!("Connecting to {host}:{port} timed out")))?
        .map_err(NetError::Io)
}

async fn serve(mut client: TcpStream, scope: Arc<ScopeGate>) -> Result<(), NetError> {
    let (buffer, header_end) = match read_header(&mut client).await {
        Ok(value) => value,
        Err(e) => {
            let _ = write_status(&mut client, "400 Bad Request").await;
            return Err(e);
        }
    };

    let parsed = match parse_proxy_request(&buffer[..header_end]) {
        Ok(value) => value,
        Err(e) => {
            let _ = write_status(&mut client, "400 Bad Request").await;
            return Err(e);
        }
    };
    let upstream = match connect_validated(&parsed.host, parsed.port, &scope).await {
        Ok(stream) => stream,
        Err(e) => {
            let _ = write_status(&mut client, "403 Forbidden").await;
            return Err(e);
        }
    };
    let mut upstream = upstream;
    let trailing = &buffer[header_end..];

    if parsed.is_connect {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if !trailing.is_empty() {
            upstream.write_all(trailing).await?;
        }
    } else {
        let head = parsed.forwarded_head.unwrap_or_default();
        upstream.write_all(&head).await?;
        if !trailing.is_empty() {
            upstream.write_all(trailing).await?;
        }
    }

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

async fn read_header(client: &mut TcpStream) -> Result<(Vec<u8>, usize), NetError> {
    let deadline = tokio::time::Instant::now() + PROXY_HANDSHAKE_TIMEOUT;
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    loop {
        if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            return Ok((buffer, pos + 4));
        }
        let read = tokio::time::timeout_at(deadline, client.read(&mut chunk))
            .await
            .map_err(|_| NetError::Timeout("Proxy request header timed out".to_string()))??;
        if read == 0 {
            return Err(NetError::InvalidTarget(
                "Connection closed before proxy request header".to_string(),
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > MAX_PROXY_HEADER_BYTES {
            return Err(NetError::InvalidTarget(
                "Proxy request header exceeded the size limit".to_string(),
            ));
        }
    }
}

async fn write_status(client: &mut TcpStream, status: &str) -> Result<(), NetError> {
    let response = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    client.write_all(response.as_bytes()).await?;
    Ok(())
}
