//! Asynchronous streaming JSON-RPC 2.0 transport implementations for MCP.

#![deny(unsafe_code)]

use crate::error::McpError;
use crate::protocol::{JsonRpcRequest, JsonRpcResponse};
use crate::traits::McpTransport;
use async_trait::async_trait;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub const DEFAULT_MAX_FRAME_BYTES: usize = 8 * 1024 * 1024; // 8 MB

/// Generic transport implementation wrapping any async reader and writer.
pub struct GenericTransport<R, W> {
    reader: BufReader<R>,
    writer: W,
    max_frame_bytes: usize,
}

impl<R, W> GenericTransport<R, W>
where
    R: tokio::io::AsyncRead + Unpin + Send + Sync,
    W: tokio::io::AsyncWrite + Unpin + Send + Sync,
{
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader: BufReader::new(reader),
            writer,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        }
    }

    pub fn with_max_frame_bytes(mut self, max: usize) -> Self {
        self.max_frame_bytes = max;
        self
    }

    /// Read one newline-delimited frame without buffering more than the
    /// configured limit. `read_line` would happily allocate an arbitrarily
    /// large line before the old size check ran.
    async fn read_frame(&mut self) -> Result<Option<Vec<u8>>, McpError> {
        let mut frame = Vec::new();

        loop {
            let available = self
                .reader
                .fill_buf()
                .await
                .map_err(|e| McpError::TransportError(e.to_string()))?;

            if available.is_empty() {
                return if frame.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(frame))
                };
            }

            let newline = available.iter().position(|byte| *byte == b'\n');
            let take = newline.map(|pos| pos + 1).unwrap_or(available.len());

            if frame.len().saturating_add(take) > self.max_frame_bytes {
                return Err(McpError::InvalidRequest(format!(
                    "Frame exceeded maximum allowed limit of {} bytes",
                    self.max_frame_bytes
                )));
            }

            frame.extend_from_slice(&available[..take]);
            self.reader.consume(take);

            if newline.is_some() {
                return Ok(Some(frame));
            }
        }
    }
}

#[async_trait]
impl<R, W> McpTransport for GenericTransport<R, W>
where
    R: tokio::io::AsyncRead + Unpin + Send + Sync,
    W: tokio::io::AsyncWrite + Unpin + Send + Sync,
{
    async fn read_request(&mut self) -> Result<Option<JsonRpcRequest>, McpError> {
        loop {
            let frame = match self.read_frame().await? {
                Some(frame) => frame,
                None => return Ok(None),
            };

            let line = String::from_utf8(frame).map_err(|_| {
                McpError::ParseError("JSON-RPC frame is not valid UTF-8".to_string())
            })?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                // Skip empty newline frames
                continue;
            }

            let request: JsonRpcRequest = serde_json::from_str(trimmed).map_err(|e| {
                McpError::ParseError(format!("Malformed JSON-RPC request frame: {}", e))
            })?;

            return Ok(Some(request));
        }
    }

    async fn write_response(&mut self, response: &JsonRpcResponse) -> Result<(), McpError> {
        let mut serialized = serde_json::to_string(response)
            .map_err(|e| McpError::InternalError(format!("Serialization failure: {}", e)))?;
        serialized.push('\n');

        self.writer
            .write_all(serialized.as_bytes())
            .await
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::BrokenPipe => {
                    McpError::TransportError("Client closed pipe (Broken pipe)".to_string())
                }
                _ => McpError::TransportError(e.to_string()),
            })?;

        self.writer
            .flush()
            .await
            .map_err(|e| McpError::TransportError(e.to_string()))?;

        Ok(())
    }
}

/// Standard I/O (stdin/stdout) transport for production MCP server execution.
pub type StdioTransport = GenericTransport<tokio::io::Stdin, tokio::io::Stdout>;

impl StdioTransport {
    /// Creates a new StdioTransport connected to standard input and standard output.
    pub fn stdio() -> Self {
        GenericTransport::new(tokio::io::stdin(), tokio::io::stdout())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transport_for(input: &[u8], max: usize) -> GenericTransport<&[u8], tokio::io::Sink> {
        GenericTransport::new(input, tokio::io::sink()).with_max_frame_bytes(max)
    }

    #[tokio::test]
    async fn reads_a_normal_frame() {
        let mut transport = transport_for(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n",
            1024,
        );
        let request = transport.read_request().await.unwrap().expect("frame");
        assert_eq!(request.method, "ping");
        assert!(transport.read_request().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn rejects_oversize_frame_without_buffering_it() {
        let mut frame = vec![b' '; 128];
        frame.push(b'\n');
        let mut transport = transport_for(&frame, 16);
        let err = transport.read_request().await.unwrap_err();
        assert!(matches!(err, McpError::InvalidRequest(_)));
    }

    #[tokio::test]
    async fn rejects_invalid_utf8() {
        let mut transport = transport_for(&[0xff, 0xfe, b'\n'], 64);
        let err = transport.read_request().await.unwrap_err();
        assert!(matches!(err, McpError::ParseError(_)));
    }

    #[tokio::test]
    async fn skips_blank_frames_and_returns_clean_eof() {
        let mut transport = transport_for(b"\n  \n", 64);
        assert!(transport.read_request().await.unwrap().is_none());
    }
}
