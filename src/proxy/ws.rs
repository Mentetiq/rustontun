//! WebSocket transport (VLESS-WS / Trojan-WS) with a transparent byte-stream bridge.

use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::net::BoxStream;

/// Perform a client WebSocket upgrade over an existing (optionally TLS) stream.
pub async fn client_ws(stream: BoxStream, host_header: &str, path: &str) -> Result<BoxStream> {
    let path = if path.is_empty() { "/" } else { path };
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    // Tungstenite derives the Host header from the URI authority and requires a ws:// URI.
    // The actual TCP/TLS connection is already established, so the scheme is only cosmetic.
    let uri = format!("ws://{host_header}{path}");
    let (ws, _resp) = tokio::time::timeout(
        Duration::from_secs(15),
        tokio_tungstenite::client_async(uri, stream),
    )
    .await
    .map_err(|_| anyhow!("таймаут WebSocket-рукопожатия"))?
    .context("WebSocket-рукопожатие не удалось")?;
    Ok(bridge(ws))
}

/// Accept an incoming WebSocket connection and expose it as a byte stream.
pub async fn accept_ws(stream: BoxStream) -> Result<BoxStream> {
    let ws = tokio::time::timeout(
        Duration::from_secs(15),
        tokio_tungstenite::accept_async(stream),
    )
    .await
    .map_err(|_| anyhow!("таймаут WebSocket-рукопожатия"))?
    .context("WebSocket-рукопожатие не удалось")?;
    Ok(bridge(ws))
}

fn bridge<S>(ws: WebSocketStream<S>) -> BoxStream
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (app, mut bridge) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let (mut sink, mut source) = ws.split();
        let (mut br, mut bw) = tokio::io::split(&mut bridge);
        let mut buf = vec![0u8; 32 * 1024];
        let mut app_eof = false;
        loop {
            tokio::select! {
                r = br.read(&mut buf), if !app_eof => {
                    match r {
                        Ok(0) => {
                            app_eof = true;
                            let _ = sink.close().await;
                        }
                        Ok(n) => {
                            if sink.send(Message::Binary(Bytes::copy_from_slice(&buf[..n]))).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                msg = source.next() => {
                    match msg {
                        Some(Ok(Message::Binary(b))) => {
                            if bw.write_all(&b).await.is_err() {
                                break;
                            }
                            let _ = bw.flush().await;
                        }
                        Some(Ok(Message::Text(t))) => {
                            if bw.write_all(t.as_bytes()).await.is_err() {
                                break;
                            }
                            let _ = bw.flush().await;
                        }
                        Some(Ok(Message::Ping(p))) => {
                            let _ = sink.send(Message::Pong(p)).await;
                        }
                        Some(Ok(Message::Close(_))) | None => {
                            break;
                        }
                        Some(Ok(_)) => {}
                        Some(Err(_)) => break,
                    }
                }
            }
        }
        let _ = bw.shutdown().await;
    });
    Box::new(app)
}

#[allow(dead_code)]
fn _assert_duplex(_: DuplexStream) {}
