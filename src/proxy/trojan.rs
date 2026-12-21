//! Trojan protocol — client and server (TCP CONNECT).

use super::Result;
use crate::model::{Protocol, ServerConfig};
use crate::net::{read_addr, BoxStream, TargetAddr};
use anyhow::{bail, Context};
use sha2::{Digest, Sha224};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub fn password_hash_hex(password: &str) -> String {
    let digest = Sha224::digest(password.as_bytes());
    hex::encode(digest)
}

/// Client: send the Trojan request header over an established (usually TLS) transport.
pub async fn connect(
    mut stream: BoxStream,
    server: &ServerConfig,
    target: &TargetAddr,
) -> Result<BoxStream> {
    let password = match &server.protocol {
        Protocol::Trojan { password } => password.as_str(),
        _ => bail!("ожидался Trojan-сервер"),
    };
    let hash = password_hash_hex(password);
    let mut req = Vec::with_capacity(56 + 2 + 1 + 1 + target.host.len() + 2 + 2);
    req.extend_from_slice(hash.as_bytes());
    req.extend_from_slice(b"\r\n");
    req.push(1u8); // command: TCP connect
    req.extend_from_slice(&target.encoded_socks());
    req.extend_from_slice(b"\r\n");
    stream.write_all(&req).await?;
    stream.flush().await?;
    Ok(stream)
}

pub struct Accepted {
    pub target: TargetAddr,
}

/// Server: verify the hashed password, parse the target and return it.
pub async fn accept(stream: &mut BoxStream, users: &[String]) -> Result<Accepted> {
    let mut hash = [0u8; 56];
    stream.read_exact(&mut hash).await?;
    let hash = std::str::from_utf8(&hash)
        .context("Trojan: пароль не ASCII")?
        .to_ascii_lowercase();
    let authorized = users.iter().any(|p| {
        let expected = password_hash_hex(p);
        bool::from(expected.as_bytes().ct_eq(hash.as_bytes()))
    });
    if !authorized {
        bail!("Trojan: неверный пароль");
    }
    let mut crlf = [0u8; 2];
    stream.read_exact(&mut crlf).await?;
    if &crlf != b"\r\n" {
        bail!("Trojan: ожидался CRLF после пароля");
    }
    let command = stream.read_u8().await?;
    if command != 1 {
        bail!("Trojan: поддерживается только команда TCP (получено {command})");
    }
    let target = read_addr(stream).await?;
    stream.read_exact(&mut crlf).await?;
    if &crlf != b"\r\n" {
        bail!("Trojan: ожидался CRLF после адреса");
    }
    Ok(Accepted { target })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trojan_hash_is_sha224_hex() {
        let h = password_hash_hex("password");
        assert_eq!(h.len(), 56);
        assert_eq!(
            h,
            "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01"
        );
    }
}
