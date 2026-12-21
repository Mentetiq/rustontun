//! TLS helpers built on rustls + ring (no native-tls, no OpenSSL).
#![allow(deprecated)]

use anyhow::{anyhow, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme};
use std::fs::File;
use std::io::BufReader;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use tokio_rustls::client::TlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| Arc::new(rustls::crypto::ring::default_provider()))
        .clone()
}

/// Install the process-wide rustls crypto provider. Safe to call many times.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

#[derive(Debug)]
struct NoCertificateVerification(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub fn server_name_from_host(host: &str) -> Result<ServerName<'static>> {
    let host = host.trim().trim_end_matches('.');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_string())
        .map_err(|_| anyhow!("некорректное имя сервера для TLS (SNI): «{host}»"))
}

pub fn build_tls_client_config(
    alpn: &[String],
    allow_insecure: bool,
) -> Result<Arc<rustls::ClientConfig>> {
    let provider = crypto_provider();
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("TLS: {e}"))?;
    let mut cfg = if allow_insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification(provider)))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    if !alpn.is_empty() {
        cfg.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    Ok(Arc::new(cfg))
}

/// Wrap a stream into a TLS client session.
pub async fn tls_connect<S>(
    stream: S,
    sni: &str,
    alpn: &[String],
    allow_insecure: bool,
) -> Result<TlsStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let cfg = build_tls_client_config(alpn, allow_insecure)?;
    let connector = TlsConnector::from(cfg);
    let name = server_name_from_host(sni)?;
    let stream = connector
        .connect(name, stream)
        .await
        .map_err(|e| anyhow!("TLS-рукопожатие с {sni} не удалось: {e}"))?;
    Ok(stream)
}

/// Read a private key PEM. Tolerates keys mislabeled by some tools (for example
/// `xray tls cert` writes a SEC1 EC key under a `RSA PRIVATE KEY` header).
fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    const EC_PUBLIC_KEY_OID: [u8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    let data = std::fs::read(path)
        .with_context(|| format!("не удалось открыть ключ {}", path.display()))?;
    let mut reader = BufReader::new(&data[..]);
    for item in rustls_pemfile::read_all(&mut reader) {
        match item.context("не удалось разобрать PEM-ключ")? {
            rustls_pemfile::Item::Pkcs1Key(k) => {
                let der = k.secret_pkcs1_der();
                // A real PKCS#1 RSA key never contains the id-ecPublicKey OID.
                if der
                    .windows(EC_PUBLIC_KEY_OID.len())
                    .any(|w| w == EC_PUBLIC_KEY_OID)
                {
                    // Some tools (notably `xray tls cert`) emit a PKCS#8 or SEC1 EC key
                    // under an "RSA PRIVATE KEY" header. Tell the encodings apart by the
                    // element following the version INTEGER: SEQUENCE => PKCS#8, OCTET STRING => SEC1.
                    let after_version = (|| -> Option<u8> {
                        let mut i = 1usize;
                        let l = *der.get(i)?;
                        i += 1;
                        if l & 0x80 != 0 {
                            i += (l & 0x7f) as usize;
                        }
                        if der.get(i) != Some(&0x02) {
                            return None;
                        }
                        i += 3; // INTEGER, length 1, version byte
                        der.get(i).copied()
                    })();
                    if after_version == Some(0x30) {
                        return Ok(PrivateKeyDer::Pkcs8(
                            rustls::pki_types::PrivatePkcs8KeyDer::from(der.to_vec()),
                        ));
                    }
                    return Ok(PrivateKeyDer::Sec1(
                        rustls::pki_types::PrivateSec1KeyDer::from(der.to_vec()),
                    ));
                }
                return Ok(PrivateKeyDer::Pkcs1(k));
            }
            rustls_pemfile::Item::Sec1Key(k) => return Ok(PrivateKeyDer::Sec1(k)),
            rustls_pemfile::Item::Pkcs8Key(k) => return Ok(PrivateKeyDer::Pkcs8(k)),
            _ => {}
        }
    }
    Err(anyhow!(
        "в {} нет приватного ключа (ожидается PEM: PKCS#8, SEC1 или PKCS#1)",
        path.display()
    ))
}

pub fn load_tls_server_config(
    cert_path: &Path,
    key_path: &Path,
    alpn: &[String],
) -> Result<Arc<rustls::ServerConfig>> {
    let cert_file = File::open(cert_path)
        .with_context(|| format!("не удалось открыть сертификат {}", cert_path.display()))?;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(cert_file))
        .collect::<Result<Vec<_>, _>>()
        .context("не удалось прочитать сертификаты (ожидается PEM)")?;
    if certs.is_empty() {
        return Err(anyhow!("в {} нет сертификатов", cert_path.display()));
    }
    let key = load_private_key(key_path)?;

    let provider = crypto_provider();
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("TLS server: {e}"))?
        .with_no_client_auth();
    let mut cfg = builder
        .with_single_cert(certs, key)
        .context("сертификат и ключ не подходят друг другу")?;
    if !alpn.is_empty() {
        cfg.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    Ok(Arc::new(cfg))
}

pub fn tls_acceptor(cfg: Arc<rustls::ServerConfig>) -> TlsAcceptor {
    TlsAcceptor::from(cfg)
}

/// Generate a self-signed certificate (PEM) for tests and local development.
pub fn generate_self_signed(names: &[String]) -> Result<(String, String)> {
    let params = rcgen::CertificateParams::new(names.to_vec())
        .map_err(|e| anyhow!("генерация сертификата: {e}"))?;
    let key_pair = rcgen::KeyPair::generate().map_err(|e| anyhow!("генерация ключа: {e}"))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| anyhow!("подпись сертификата: {e}"))?;
    Ok((cert.pem(), key_pair.serialize_pem()))
}
