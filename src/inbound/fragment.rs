//! Optional TLS ClientHello fragmentation for direct connections (basic DPI bypass).
//!
//! When enabled, the first client bytes of an HTTPS `CONNECT` tunnel are written
//! to the remote side in two TCP segments with a short pause. Naive DPI that
//! inspects the SNI in the first segment can no longer see the whole ClientHello.

use crate::net::AsyncStream;
use crate::stats::Traffic;
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, Duration};

/// Bytes sent in the first TCP segment before the pause.
const SPLIT_FIRST: usize = 16;
/// Default pause between the two ClientHello segments.
pub const DEFAULT_DELAY_MS: u64 = 18;
/// Minimum and maximum configurable pause between the segments.
pub const MIN_DELAY_MS: u64 = 1;
pub const MAX_DELAY_MS: u64 = 250;

/// TLS handshake record carrying a ClientHello (content type 0x16, TLS 1.x).
pub fn looks_like_tls_client_hello(data: &[u8]) -> bool {
    data.len() >= 6 && data[0] == 0x16 && data[1] == 0x03 && (0x00..=0x04).contains(&data[2])
}

/// Copy client <-> remote. With `fragment`, the first client bytes (usually a
/// TLS ClientHello) are split into two segments with a pause (`delay_ms`)
/// between them.
pub async fn relay(
    client: &mut TcpStream,
    remote: &mut dyn AsyncStream,
    leftover: &[u8],
    fragment: bool,
    delay_ms: u64,
    traffic: &Arc<Traffic>,
) -> io::Result<()> {
    if !fragment {
        if !leftover.is_empty() {
            traffic.add_up(leftover.len() as u64);
            remote.write_all(leftover).await?;
            remote.flush().await?;
        }
        return crate::net::relay(client, remote, Some(traffic))
            .await
            .map(|_| ());
    }

    let mut first = leftover.to_vec();
    if first.is_empty() {
        let mut buf = vec![0u8; 16 * 1024];
        let n = client.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        first.extend_from_slice(&buf[..n]);
    }
    traffic.add_up(first.len() as u64);
    if first.len() > SPLIT_FIRST && looks_like_tls_client_hello(&first) {
        remote.write_all(&first[..SPLIT_FIRST]).await?;
        remote.flush().await?;
        sleep(Duration::from_millis(
            delay_ms.clamp(MIN_DELAY_MS, MAX_DELAY_MS),
        ))
        .await;
        remote.write_all(&first[SPLIT_FIRST..]).await?;
        remote.flush().await?;
    } else {
        remote.write_all(&first).await?;
        remote.flush().await?;
    }
    drop(first);
    crate::net::relay(client, remote, Some(traffic))
        .await
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_tls_client_hello() {
        assert!(looks_like_tls_client_hello(&[
            0x16, 0x03, 0x01, 0x00, 0x10, 0x01
        ]));
        assert!(looks_like_tls_client_hello(&[
            0x16, 0x03, 0x03, 0x02, 0x00, 0x01
        ]));
        assert!(!looks_like_tls_client_hello(&[
            0x47, 0x45, 0x54, 0x20, 0x2f, 0x20
        ]));
        assert!(!looks_like_tls_client_hello(&[0x16, 0x03]));
        assert!(!looks_like_tls_client_hello(&[
            0x17, 0x03, 0x03, 0x00, 0x10, 0x01
        ]));
    }
}
