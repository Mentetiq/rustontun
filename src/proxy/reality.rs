//! VLESS REALITY client transport.
//!
//! Implements the client half of XTLS REALITY on top of a compact TLS 1.3 client:
//! the ClientHello carries the REALITY auth token sealed into the session ID, the
//! server authenticates itself with a temporary Ed25519 certificate whose
//! "signature" is HMAC-SHA512(auth_key, public_key), and the rest of the
//! connection is a normal TLS 1.3 record stream.
//!
//! Only TLS_AES_128_GCM_SHA256 + X25519 is offered, which is all REALITY needs.

use crate::link::base64_decode_loose;
use crate::net::BoxStream;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as AesNonce};
use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use mlkem_tls::{Ciphertext768Hybrid, X25519MlKem768};
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};
use std::io;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
const HASH_LEN: usize = 32;
const KEY_LEN: usize = 16;
const IV_LEN: usize = 12;
const REALITY_VERSION: [u8; 3] = [26, 11, 9];
const MAX_PLAINTEXT: usize = 16384;

type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

// ---------------------------------------------------------------------------
// HKDF / TLS 1.3 key schedule helpers
// ---------------------------------------------------------------------------

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; HASH_LEN] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(if salt.is_empty() {
        &[0u8; HASH_LEN]
    } else {
        salt
    })
    .expect("HMAC accepts any key length");
    mac.update(ikm);
    mac.finalize().into_bytes().into()
}

fn hkdf_expand(prk: &[u8], info: &[u8], out: &mut [u8]) {
    let hk = Hkdf::<Sha256>::from_prk(prk).expect("32-byte PRK");
    hk.expand(info, out).expect("HKDF-Expand output length");
}

fn expand_label(secret: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) {
    let full_label = [b"tls13 ".as_slice(), label].concat();
    let mut info = Vec::with_capacity(2 + 1 + full_label.len() + 1 + context.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_label.len() as u8);
    info.extend_from_slice(&full_label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(secret, &info, out);
}

fn derive_secret(secret: &[u8; HASH_LEN], label: &[u8], transcript_hash: &[u8]) -> [u8; HASH_LEN] {
    let mut out = [0u8; HASH_LEN];
    expand_label(secret, label, transcript_hash, &mut out);
    out
}

fn empty_hash() -> [u8; HASH_LEN] {
    Sha256::digest([]).into()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; HASH_LEN] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC key");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

// ---------------------------------------------------------------------------
// TLS record encryption (AES-128-GCM)
// ---------------------------------------------------------------------------

struct RecordKeys {
    key: [u8; KEY_LEN],
    iv: [u8; IV_LEN],
}

impl RecordKeys {
    fn from_secret(secret: &[u8; HASH_LEN]) -> Self {
        let mut key = [0u8; KEY_LEN];
        let mut iv = [0u8; IV_LEN];
        expand_label(secret, b"key", b"", &mut key);
        expand_label(secret, b"iv", b"", &mut iv);
        Self { key, iv }
    }
}

struct RecordCipher {
    cipher: Aes128Gcm,
    iv: [u8; IV_LEN],
    seq: u64,
}

impl RecordCipher {
    fn new(keys: &RecordKeys) -> Self {
        Self {
            cipher: Aes128Gcm::new_from_slice(&keys.key).expect("16-byte AES key"),
            iv: keys.iv,
            seq: 0,
        }
    }

    fn nonce(&self) -> [u8; IV_LEN] {
        let mut nonce = self.iv;
        let seq = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq[i];
        }
        nonce
    }

    /// Encrypt one record. Returns the complete TLS record (header + ciphertext).
    fn seal(&mut self, content_type: u8, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        if plaintext.len() > MAX_PLAINTEXT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS record too large",
            ));
        }
        let mut inner = Vec::with_capacity(plaintext.len() + 1);
        inner.extend_from_slice(plaintext);
        inner.push(content_type);
        let ct_len = inner.len() + 16;
        let aad = [0x17u8, 0x03, 0x03, (ct_len >> 8) as u8, ct_len as u8];
        let ciphertext = self
            .cipher
            .encrypt(
                AesNonce::from_slice(&self.nonce()),
                Payload {
                    msg: &inner,
                    aad: &aad,
                },
            )
            .map_err(|_| io::Error::other("TLS seal failed"))?;
        self.seq = self.seq.wrapping_add(1);
        let mut out = Vec::with_capacity(5 + ciphertext.len());
        out.extend_from_slice(&aad);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypt one record given its 5-byte header and ciphertext. Returns (inner content type, plaintext).
    fn open(&mut self, header: &[u8; 5], ciphertext: &[u8]) -> io::Result<(u8, Vec<u8>)> {
        let mut pt = self
            .cipher
            .decrypt(
                AesNonce::from_slice(&self.nonce()),
                Payload {
                    msg: ciphertext,
                    aad: header,
                },
            )
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "TLS decrypt failed"))?;
        self.seq = self.seq.wrapping_add(1);
        while pt.last() == Some(&0) {
            pt.pop();
        }
        let content_type = pt
            .pop()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "пустой TLS-рекорд"))?;
        Ok((content_type, pt))
    }
}

async fn read_record<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<([u8; 5], Vec<u8>)> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > 16640 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("слишком большой TLS-рекорд: {len}"),
        ));
    }
    let mut data = vec![0u8; len];
    stream.read_exact(&mut data).await?;
    Ok((header, data))
}

async fn write_record<S: AsyncWrite + Unpin>(
    stream: &mut S,
    typ: u8,
    version: [u8; 2],
    data: &[u8],
) -> io::Result<()> {
    let len = data.len() as u16;
    let mut out = Vec::with_capacity(5 + data.len());
    out.extend_from_slice(&[typ, version[0], version[1], (len >> 8) as u8, len as u8]);
    out.extend_from_slice(data);
    stream.write_all(&out).await
}

// ---------------------------------------------------------------------------
// Handshake message building / parsing
// ---------------------------------------------------------------------------

fn handshake_message(typ: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(typ);
    out.push((len >> 16) as u8);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.extend_from_slice(body);
    out
}

fn extension(typ: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&typ.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn take_handshake_message(buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    if buf.len() < 4 {
        return None;
    }
    let len = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | (buf[3] as usize);
    if buf.len() < 4 + len {
        return None;
    }
    let msg = buf[..4 + len].to_vec();
    buf.drain(..4 + len);
    Some(msg)
}

fn now_unix() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32
}

fn decode_key32(s: &str) -> Result<[u8; 32]> {
    let bytes = base64_decode_loose(s.trim())
        .map_err(|e| anyhow!("REALITY: publicKey не base64url: {e}"))?;
    bytes.try_into().map_err(|v: Vec<u8>| {
        anyhow!(
            "REALITY: publicKey должен быть 32 байта, получено {}",
            v.len()
        )
    })
}
type ClientHelloBuild = (Vec<u8>, [u8; 32], [u8; 32], [u8; 32]);

fn build_client_hello_with_secret(
    sni: &str,
    public_key: &[u8; 32],
    short_id: &[u8],
    client_secret: &StaticSecret,
    hybrid_ek: &[u8],
) -> Result<ClientHelloBuild> {
    if hybrid_ek.len() != X25519MlKem768::ENCAPSULATION_KEY_SIZE {
        bail!("REALITY: гибридный ключ X25519MLKEM768 должен быть 1216 байт");
    }
    let client_pub = X25519PublicKey::from(client_secret);
    // The X25519 half of the hybrid key share must match the REALITY auth key pair.
    debug_assert_eq!(&hybrid_ek[hybrid_ek.len() - 32..], client_pub.as_bytes());
    let mut random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut random);

    let host = sni.as_bytes();
    let mut sni_data = Vec::new();
    sni_data.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
    sni_data.push(0);
    sni_data.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_data.extend_from_slice(host);

    // Modern Xray REALITY (26.x) requires the hybrid X25519MLKEM768 group (0x11ec).
    let groups_data = [0x00u8, 0x04, 0x11, 0xec, 0x00, 0x1d];

    let sig_algs: [u16; 5] = [0x0403, 0x0804, 0x0807, 0x0808, 0x0401];
    let mut sig_data = Vec::new();
    sig_data.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for a in sig_algs {
        sig_data.extend_from_slice(&a.to_be_bytes());
    }

    // Offer the hybrid share first (Xray 26.x prefers/requires it) and a classic
    // X25519 share second so older REALITY servers can still negotiate without HRR.
    let mut key_share_data = Vec::new();
    let hybrid_entry_len = 2 + 2 + hybrid_ek.len();
    let x25519_entry_len = 2 + 2 + 32;
    key_share_data.extend_from_slice(&((hybrid_entry_len + x25519_entry_len) as u16).to_be_bytes());
    key_share_data.extend_from_slice(&0x11ecu16.to_be_bytes());
    key_share_data.extend_from_slice(&(hybrid_ek.len() as u16).to_be_bytes());
    key_share_data.extend_from_slice(hybrid_ek);
    key_share_data.extend_from_slice(&0x001du16.to_be_bytes());
    key_share_data.extend_from_slice(&32u16.to_be_bytes());
    key_share_data.extend_from_slice(client_pub.as_bytes());

    let supported_versions = [0x02u8, 0x03, 0x04];

    let protos: [&[u8]; 2] = [b"h2", b"http/1.1"];
    let alpn_len: usize = protos.iter().map(|p| 1 + p.len()).sum();
    let mut alpn_data = Vec::new();
    alpn_data.extend_from_slice(&(alpn_len as u16).to_be_bytes());
    for p in protos {
        alpn_data.push(p.len() as u8);
        alpn_data.extend_from_slice(p);
    }

    let mut exts = Vec::new();
    exts.extend_from_slice(&extension(0x0000, &sni_data));
    exts.extend_from_slice(&extension(0x000b, &[0x01, 0x00]));
    exts.extend_from_slice(&extension(0x000a, &groups_data));
    exts.extend_from_slice(&extension(0x0033, &key_share_data));
    exts.extend_from_slice(&extension(0x002b, &supported_versions));
    exts.extend_from_slice(&extension(0x000d, &sig_data));
    exts.extend_from_slice(&extension(0x0010, &alpn_data));

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&[0u8; 32]);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&TLS_AES_128_GCM_SHA256.to_be_bytes());
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = handshake_message(0x01, &body);
    const SID_OFFSET: usize = 39;
    debug_assert_eq!(hs[SID_OFFSET - 1], 32);

    // REALITY auth token.
    let server_pk = X25519PublicKey::from(*public_key);
    let shared = client_secret.diffie_hellman(&server_pk);
    let mut auth_key = [0u8; 32];
    let hk = Hkdf::<Sha256>::new(Some(&random[..20]), shared.as_bytes());
    hk.expand(b"REALITY", &mut auth_key)
        .map_err(|_| anyhow!("REALITY: HKDF expand failed"))?;

    let mut plain = [0u8; 16];
    plain[0..3].copy_from_slice(&REALITY_VERSION);
    plain[3] = 0;
    plain[4..8].copy_from_slice(&now_unix().to_be_bytes());
    let sid_len = short_id.len().min(8);
    plain[8..8 + sid_len].copy_from_slice(&short_id[..sid_len]);

    let aead = Aes256Gcm::new_from_slice(&auth_key).map_err(|_| anyhow!("REALITY: AES-256 key"))?;
    // AAD = ClientHello handshake message with the session ID field zeroed (it is zero now).
    let sealed = aead
        .encrypt(
            AesNonce::from_slice(&random[20..32]),
            Payload {
                msg: &plain,
                aad: &hs,
            },
        )
        .map_err(|_| anyhow!("REALITY: не удалось зашифровать session id"))?;
    if sealed.len() != 32 {
        bail!("REALITY: неожиданная длина зашифрованного session id");
    }
    hs[SID_OFFSET..SID_OFFSET + 32].copy_from_slice(&sealed);
    let sealed_sid: [u8; 32] = sealed.try_into().unwrap();
    Ok((hs, random, sealed_sid, auth_key))
}

enum ServerShare {
    /// X25519MLKEM768: ML-KEM-768 ciphertext (1088) || X25519 public key (32).
    Hybrid(Vec<u8>),
    X25519([u8; 32]),
}

fn parse_server_hello(msg: &[u8], expected_sid: &[u8; 32]) -> Result<([u8; 32], ServerShare)> {
    if msg.len() < 4 || msg[0] != 0x02 {
        bail!("REALITY: ожидался ServerHello");
    }
    let body = &msg[4..];
    if body.len() < 2 + 32 + 1 {
        bail!("REALITY: слишком короткий ServerHello");
    }
    let random: [u8; 32] = body[2..34].try_into().unwrap();
    // HelloRetryRequest sentinel.
    if random
        == [
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
            0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
            0xc8, 0xa8, 0x33, 0x9c,
        ]
    {
        bail!("REALITY: сервер запросил HelloRetryRequest — не поддерживается");
    }
    let mut pos = 34;
    let sid_len = body[pos] as usize;
    pos += 1;
    if body.len() < pos + sid_len + 3 {
        bail!("REALITY: обрезанный ServerHello");
    }
    let sid = &body[pos..pos + sid_len];
    if sid != expected_sid.as_slice() {
        bail!("REALITY: ServerHello не вернул наш session id (сервер не принял REALITY-аутентификацию?)");
    }
    pos += sid_len;
    let suite = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 2;
    if suite != TLS_AES_128_GCM_SHA256 {
        bail!("REALITY: сервер выбрал неподдерживаемый cipher suite 0x{suite:04x}");
    }
    if body[pos] != 0 {
        bail!("REALITY: неожиданный метод сжатия");
    }
    pos += 1;
    if body.len() < pos + 2 {
        bail!("REALITY: нет расширений в ServerHello");
    }
    let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(body.len());
    let mut server_share: Option<ServerShare> = None;
    let mut version_ok = false;
    while pos + 4 <= ext_end {
        let typ = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + len > ext_end {
            break;
        }
        let ext = &body[pos..pos + len];
        pos += len;
        match typ {
            0x002b if ext.len() == 2 => {
                let v = u16::from_be_bytes([ext[0], ext[1]]);
                if v != 0x0304 {
                    bail!("REALITY: сервер не выбрал TLS 1.3 (0x{v:04x})");
                }
                version_ok = true;
            }
            0x0033 if ext.len() >= 4 => {
                let group = u16::from_be_bytes([ext[0], ext[1]]);
                let klen = u16::from_be_bytes([ext[2], ext[3]]) as usize;
                if group == 0x11ec && klen == 1120 && ext.len() >= 4 + klen {
                    server_share = Some(ServerShare::Hybrid(ext[4..4 + klen].to_vec()));
                } else if group == 0x001d && klen == 32 && ext.len() >= 4 + klen {
                    server_share = Some(ServerShare::X25519(ext[4..36].try_into().unwrap()));
                } else {
                    bail!("REALITY: сервер выбрал неподдерживаемую группу key_share 0x{group:04x} ({klen} байт)");
                }
            }
            _ => {}
        }
    }
    if !version_ok {
        bail!("REALITY: в ServerHello нет supported_versions = TLS 1.3");
    }
    let share = server_share.ok_or_else(|| anyhow!("REALITY: в ServerHello нет key_share"))?;
    Ok((random, share))
}

// ---------------------------------------------------------------------------
// Minimal DER parsing for the temporary Ed25519 certificate
// ---------------------------------------------------------------------------

fn der_tlv(buf: &[u8]) -> Option<(u8, &[u8], usize)> {
    let tag = *buf.first()?;
    let first_len = *buf.get(1)?;
    let (len, hdr_len) = if first_len & 0x80 == 0 {
        (first_len as usize, 2)
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 || n > 4 || buf.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | buf[2 + i] as usize;
        }
        (len, 2 + n)
    };
    if buf.len() < hdr_len + len {
        return None;
    }
    Some((tag, &buf[hdr_len..hdr_len + len], hdr_len + len))
}

struct ParsedCert {
    pubkey: [u8; 32],
    signature: Vec<u8>,
}

fn parse_reality_cert(cert_der: &[u8]) -> Result<ParsedCert> {
    let (tag, cert_body, _) =
        der_tlv(cert_der).ok_or_else(|| anyhow!("REALITY: некорректный DER сертификата"))?;
    if tag != 0x30 {
        bail!("REALITY: сертификат не SEQUENCE");
    }
    let (tbs_tag, tbs, used) =
        der_tlv(cert_body).ok_or_else(|| anyhow!("REALITY: нет tbsCertificate"))?;
    if tbs_tag != 0x30 {
        bail!("REALITY: tbsCertificate не SEQUENCE");
    }
    let after_tbs = &cert_body[used..];
    let (_alg_tag, _alg, used) =
        der_tlv(after_tbs).ok_or_else(|| anyhow!("REALITY: нет signatureAlgorithm"))?;
    let (sig_tag, sig_bits, _) =
        der_tlv(&after_tbs[used..]).ok_or_else(|| anyhow!("REALITY: нет signatureValue"))?;
    if sig_tag != 0x03 || sig_bits.is_empty() || sig_bits[0] != 0 {
        bail!("REALITY: некорректная подпись сертификата");
    }
    let signature = sig_bits[1..].to_vec();

    // Collect tbsCertificate fields to locate subjectPublicKeyInfo.
    let mut fields: Vec<(u8, &[u8])> = Vec::new();
    let mut rest = tbs;
    while !rest.is_empty() {
        let (tag, content, used) =
            der_tlv(rest).ok_or_else(|| anyhow!("REALITY: обрезанный tbsCertificate"))?;
        fields.push((tag, content));
        rest = &rest[used..];
        if fields.len() > 12 {
            break;
        }
    }
    let spki_idx = if fields.first().map(|f| f.0) == Some(0xa0) {
        6
    } else {
        5
    };
    let &(spki_tag, spki) = fields
        .get(spki_idx)
        .ok_or_else(|| anyhow!("REALITY: не найден subjectPublicKeyInfo"))?;
    if spki_tag != 0x30 {
        bail!("REALITY: subjectPublicKeyInfo не SEQUENCE");
    }
    // SPKI = algorithm SEQUENCE, subjectPublicKey BIT STRING
    let (alg_tag, alg, used) =
        der_tlv(spki).ok_or_else(|| anyhow!("REALITY: нет algorithm в SPKI"))?;
    if alg_tag != 0x30 {
        bail!("REALITY: algorithm в SPKI не SEQUENCE");
    }
    let (oid_tag, oid, _) = der_tlv(alg).ok_or_else(|| anyhow!("REALITY: нет OID в SPKI"))?;
    if oid_tag != 0x06 || oid != [0x2b, 0x65, 0x70] {
        bail!(
            "REALITY: временный сертификат не Ed25519 (OID tag {oid_tag:#x}, bytes {:02x?}, spki_idx {spki_idx}, tbs fields {:02x?})",
            oid,
            fields.iter().map(|f| f.0).collect::<Vec<_>>()
        );
    }
    let (bit_tag, bit, _) =
        der_tlv(&spki[used..]).ok_or_else(|| anyhow!("REALITY: нет ключа в SPKI"))?;
    if bit_tag != 0x03 || bit.len() != 33 || bit[0] != 0 {
        bail!("REALITY: некорректный Ed25519-ключ в сертификате");
    }
    let pubkey: [u8; 32] = bit[1..].try_into().unwrap();
    Ok(ParsedCert { pubkey, signature })
}

/// Verify the REALITY temporary certificate: Ed25519 key, signature = HMAC-SHA512(auth_key, pubkey).
fn verify_reality_cert(cert_der: &[u8], auth_key: &[u8; 32]) -> Result<VerifyingKey> {
    let cert = parse_reality_cert(cert_der)?;
    let mut mac = <HmacSha512 as Mac>::new_from_slice(auth_key).expect("HMAC key");
    mac.update(&cert.pubkey);
    let expected = mac.finalize().into_bytes();
    if expected.len() != cert.signature.len()
        || !bool::from(expected.as_slice().ct_eq(&cert.signature))
    {
        bail!(
            "REALITY: сервер не подтвердил ключ (получен обычный сертификат — MITM/редирект или неверный publicKey/shortId)"
        );
    }
    VerifyingKey::from_bytes(&cert.pubkey)
        .map_err(|e| anyhow!("REALITY: некорректный Ed25519-ключ: {e}"))
}

fn parse_certificate_message(body: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0;
    if body.is_empty() {
        bail!("REALITY: пустое сообщение Certificate");
    }
    let ctx_len = body[pos] as usize;
    pos += 1 + ctx_len;
    if body.len() < pos + 3 {
        bail!("REALITY: обрезанный Certificate");
    }
    let list_len =
        ((body[pos] as usize) << 16) | ((body[pos + 1] as usize) << 8) | (body[pos + 2] as usize);
    pos += 3;
    let list_end = (pos + list_len).min(body.len());
    if pos + 3 > list_end {
        bail!("REALITY: пустой список сертификатов");
    }
    let cert_len =
        ((body[pos] as usize) << 16) | ((body[pos + 1] as usize) << 8) | (body[pos + 2] as usize);
    pos += 3;
    if pos + cert_len > list_end {
        bail!("REALITY: обрезанный сертификат");
    }
    Ok(body[pos..pos + cert_len].to_vec())
}

// ---------------------------------------------------------------------------
// Handshake driver
// ---------------------------------------------------------------------------

struct HandshakeOutput {
    stream: TcpStream,
    client_app: RecordCipher,
    server_app: RecordCipher,
}

async fn handshake(
    mut stream: TcpStream,
    sni: &str,
    public_key: &[u8; 32],
    short_id: &[u8],
) -> Result<HandshakeOutput> {
    // Hybrid X25519MLKEM768 key pair: the X25519 tail of the decapsulation key is
    // also our REALITY auth key pair, matching how Xray derives the auth token
    // from the X25519 share embedded in the hybrid key share.
    let (client_ek, client_dk) = {
        let mut rng = rand::thread_rng();
        X25519MlKem768::keygen(&mut rng)
    };
    let dk_bytes = client_dk.as_bytes();
    let mut xsk = [0u8; 32];
    xsk.copy_from_slice(&dk_bytes[dk_bytes.len() - 32..]);
    let client_secret = StaticSecret::from(xsk);
    let (client_hello_hs, _random, sealed_sid, auth_key) = build_client_hello_with_secret(
        sni,
        public_key,
        short_id,
        &client_secret,
        client_ek.as_bytes(),
    )?;

    // Send ClientHello (record legacy version 0x0301, as browsers do).
    write_record(&mut stream, 0x16, [0x03, 0x01], &client_hello_hs).await?;
    stream.flush().await?;

    // --- Read ServerHello (plaintext) ---
    let mut plain_pending: Vec<u8> = Vec::new();
    let mut server_hello_msg: Option<Vec<u8>> = None;
    while server_hello_msg.is_none() {
        let (header, data) = read_record(&mut stream)
            .await
            .context("чтение ServerHello")?;
        match header[0] {
            0x14 => continue, // ChangeCipherSpec
            0x15 => {
                let desc = data.get(1).copied().unwrap_or(0);
                bail!("REALITY: TLS alert от сервера (описание {desc})");
            }
            0x16 => {
                plain_pending.extend_from_slice(&data);
                if let Some(msg) = take_handshake_message(&mut plain_pending) {
                    if msg[0] != 0x02 {
                        bail!(
                            "REALITY: первое сообщение сервера — не ServerHello (тип {})",
                            msg[0]
                        );
                    }
                    server_hello_msg = Some(msg);
                }
            }
            other => bail!("REALITY: неожиданный тип TLS-рекорда {other} до ServerHello"),
        }
    }
    let server_hello_hs = server_hello_msg.unwrap();
    let (_server_random, server_share) = parse_server_hello(&server_hello_hs, &sealed_sid)?;

    // --- Handshake key schedule ---
    let mut transcript = Sha256::new();
    transcript.update(&client_hello_hs);
    transcript.update(&server_hello_hs);
    let th_sh: [u8; HASH_LEN] = transcript.clone().finalize().into();

    let early_secret = hkdf_extract(&[0u8; HASH_LEN], &[0u8; HASH_LEN]);
    let derived_early = derive_secret(&early_secret, b"derived", &empty_hash());
    let shared: Vec<u8> = match server_share {
        ServerShare::Hybrid(data) => {
            let ct = Ciphertext768Hybrid::try_from(data.as_slice())
                .map_err(|e| anyhow!("REALITY: некорректный гибридный key_share сервера: {e:?}"))?;
            let ss = X25519MlKem768::decapsulate(&client_dk, &ct);
            ss.as_bytes().to_vec()
        }
        ServerShare::X25519(pk) => client_secret
            .diffie_hellman(&X25519PublicKey::from(pk))
            .as_bytes()
            .to_vec(),
    };
    let handshake_secret = hkdf_extract(&derived_early, &shared);
    let c_hs_secret = derive_secret(&handshake_secret, b"c hs traffic", &th_sh);
    let s_hs_secret = derive_secret(&handshake_secret, b"s hs traffic", &th_sh);

    let mut server_hs_cipher = RecordCipher::new(&RecordKeys::from_secret(&s_hs_secret));
    let mut client_hs_cipher = RecordCipher::new(&RecordKeys::from_secret(&c_hs_secret));

    // --- Read encrypted server flight ---
    let mut hs_pending: Vec<u8> = Vec::new();
    let mut cert_vk: Option<VerifyingKey> = None;
    let mut saw_encrypted_extensions = false;
    let mut saw_certificate = false;
    let mut saw_cert_verify = false;
    let mut server_finished = false;

    while !server_finished {
        let (header, data) = read_record(&mut stream)
            .await
            .context("чтение handshake-потока сервера")?;
        match header[0] {
            0x14 => continue, // middlebox-compat ChangeCipherSpec
            0x15 => {
                let desc = data.get(1).copied().unwrap_or(0);
                bail!("REALITY: TLS alert от сервера (описание {desc})");
            }
            0x17 => {
                let (ctype, plain) = server_hs_cipher.open(&header, &data).map_err(|e| {
                    anyhow!("REALITY: не удалось расшифровать handshake-запись: {e}")
                })?;
                match ctype {
                    0x16 => hs_pending.extend_from_slice(&plain),
                    0x15 => {
                        let desc = plain.get(1).copied().unwrap_or(0);
                        bail!("REALITY: TLS alert (описание {desc})");
                    }
                    other => {
                        bail!("REALITY: неожиданный внутренний тип {other} в handshake-потоке")
                    }
                }
            }
            other => bail!("REALITY: неожиданный тип TLS-рекорда {other} в handshake-потоке"),
        }

        while let Some(msg) = take_handshake_message(&mut hs_pending) {
            if msg.is_empty() {
                continue;
            }
            let typ = msg[0];
            let body = &msg[4..];
            match typ {
                0x08 => {
                    // EncryptedExtensions
                    saw_encrypted_extensions = true;
                    transcript.update(&msg);
                }
                0x0b => {
                    // Certificate
                    if !saw_encrypted_extensions {
                        bail!("REALITY: Certificate пришёл раньше EncryptedExtensions");
                    }
                    let cert_der = parse_certificate_message(body)?;
                    cert_vk = Some(verify_reality_cert(&cert_der, &auth_key)?);
                    saw_certificate = true;
                    transcript.update(&msg);
                }
                0x0f => {
                    // CertificateVerify
                    let vk = cert_vk
                        .ok_or_else(|| anyhow!("REALITY: CertificateVerify без сертификата"))?;
                    if body.len() < 4 {
                        bail!("REALITY: короткий CertificateVerify");
                    }
                    let scheme = u16::from_be_bytes([body[0], body[1]]);
                    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
                    if body.len() < 4 + sig_len {
                        bail!("REALITY: обрезанная подпись CertificateVerify");
                    }
                    if scheme != 0x0807 {
                        bail!("REALITY: неожиданная схема подписи CertificateVerify 0x{scheme:04x} (ожидается Ed25519)");
                    }
                    let sig = Signature::from_slice(&body[4..4 + sig_len]).map_err(|e| {
                        anyhow!("REALITY: некорректная подпись CertificateVerify: {e}")
                    })?;
                    let th_cert: [u8; HASH_LEN] = transcript.clone().finalize().into();
                    let mut signed = Vec::with_capacity(64 + 33 + 1 + HASH_LEN);
                    signed.extend_from_slice(&[0x20u8; 64]);
                    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
                    signed.push(0);
                    signed.extend_from_slice(&th_cert);
                    vk.verify(&signed, &sig)
                        .map_err(|_| anyhow!("REALITY: подпись CertificateVerify неверна"))?;
                    saw_cert_verify = true;
                    transcript.update(&msg);
                }
                0x14 => {
                    // Finished
                    let th_cv: [u8; HASH_LEN] = transcript.clone().finalize().into();
                    let mut finished_key = [0u8; HASH_LEN];
                    expand_label(&s_hs_secret, b"finished", b"", &mut finished_key);
                    let expected = hmac_sha256(&finished_key, &th_cv);
                    if body.len() != HASH_LEN || !bool::from(expected.ct_eq(body)) {
                        bail!("REALITY: неверный server Finished");
                    }
                    transcript.update(&msg);
                    server_finished = true;
                }
                other => bail!("REALITY: неожиданное handshake-сообщение сервера (тип {other})"),
            }
        }
    }
    if !(saw_certificate && saw_cert_verify) {
        bail!("REALITY: сервер не прислал сертификат/CertificateVerify");
    }
    let th_sf: [u8; HASH_LEN] = transcript.clone().finalize().into();

    // --- Application traffic secrets ---
    let derived_hs = derive_secret(&handshake_secret, b"derived", &empty_hash());
    let master_secret = hkdf_extract(&derived_hs, &[0u8; HASH_LEN]);
    let c_ap_secret = derive_secret(&master_secret, b"c ap traffic", &th_sf);
    let s_ap_secret = derive_secret(&master_secret, b"s ap traffic", &th_sf);

    // --- Client Finished ---
    let mut c_finished_key = [0u8; HASH_LEN];
    expand_label(&c_hs_secret, b"finished", b"", &mut c_finished_key);
    let verify_data = hmac_sha256(&c_finished_key, &th_sf);
    let client_finished = handshake_message(0x14, &verify_data);
    let record = client_hs_cipher.seal(0x16, &client_finished)?;
    stream.write_all(&record).await?;
    stream.flush().await?;

    Ok(HandshakeOutput {
        stream,
        client_app: RecordCipher::new(&RecordKeys::from_secret(&c_ap_secret)),
        server_app: RecordCipher::new(&RecordKeys::from_secret(&s_ap_secret)),
    })
}

async fn app_bridge(out: HandshakeOutput) -> BoxStream {
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let (mut app_r, mut app_w) = tokio::io::split(bridge);
        let (mut tcp_r, mut tcp_w) = tokio::io::split(out.stream);
        let mut c_cipher = out.client_app;
        let mut s_cipher = out.server_app;

        let upload = async {
            let mut buf = vec![0u8; MAX_PLAINTEXT];
            loop {
                let n = app_r.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let record = c_cipher.seal(0x17, &buf[..n])?;
                tcp_w.write_all(&record).await?;
                tcp_w.flush().await?;
            }
            let _ = tcp_w.shutdown().await;
            Ok::<(), io::Error>(())
        };

        let download = async {
            loop {
                let (header, data) = match read_record(&mut tcp_r).await {
                    Ok(r) => r,
                    Err(_) => break,
                };
                match header[0] {
                    0x14 => continue,
                    0x15 => {
                        let desc = data.get(1).copied().unwrap_or(0);
                        if desc == 0 {
                            break;
                        }
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            format!("TLS alert {desc}"),
                        ));
                    }
                    0x17 => {
                        let (ctype, plain) = s_cipher.open(&header, &data)?;
                        match ctype {
                            0x17 => {
                                if !plain.is_empty() {
                                    app_w.write_all(&plain).await?;
                                    app_w.flush().await?;
                                }
                            }
                            0x15 => {
                                let desc = plain.get(1).copied().unwrap_or(0);
                                if desc == 0 {
                                    break;
                                }
                                return Err(io::Error::new(
                                    io::ErrorKind::ConnectionAborted,
                                    format!("TLS alert {desc}"),
                                ));
                            }
                            // Post-handshake messages (NewSessionTicket, KeyUpdate). Tickets are safe
                            // to ignore; KeyUpdate is not supported by this minimal client.
                            0x16 if plain.first() == Some(&24) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::Unsupported,
                                    "TLS KeyUpdate не поддерживается",
                                ));
                            }
                            _ => {}
                        }
                    }
                    _ => continue,
                }
            }
            let _ = app_w.shutdown().await;
            Ok::<(), io::Error>(())
        };

        let (u, d) = tokio::join!(upload, download);
        if let Err(e) = u {
            tracing::debug!("reality upload: {e}");
        }
        if let Err(e) = d {
            tracing::debug!("reality download: {e}");
        }
    });
    Box::new(app)
}

/// Connect through a REALITY-enabled server: performs the TLS 1.3 + REALITY handshake.
pub async fn connect(
    tcp: TcpStream,
    sni: &str,
    public_key: &str,
    short_id_hex: &str,
    timeout: Duration,
) -> Result<BoxStream> {
    let _ = tcp.set_nodelay(true);
    let pk = decode_key32(public_key)?;
    let short_id = if short_id_hex.trim().is_empty() {
        Vec::new()
    } else {
        let bytes = hex::decode(short_id_hex.trim())
            .map_err(|_| anyhow!("REALITY: shortId должен быть hex-строкой"))?;
        if bytes.len() > 8 {
            bail!("REALITY: shortId длиннее 8 байт");
        }
        bytes
    };
    let out = tokio::time::timeout(timeout, handshake(tcp, sni, &pk, &short_id))
        .await
        .map_err(|_| anyhow!("REALITY: таймаут TLS-рукопожатия"))??;
    Ok(app_bridge(out).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_label_layout() {
        // Simple sanity check: expand_label is deterministic and labels differ.
        let secret = [7u8; 32];
        let mut a = [0u8; 16];
        let mut b = [0u8; 16];
        expand_label(&secret, b"key", b"", &mut a);
        expand_label(&secret, b"iv", b"", &mut b);
        assert_ne!(a, b);
        // First 2 bytes of HKDF-Expand info are the output length (big endian).
        assert_ne!(a, [0u8; 16]);
    }

    #[test]
    fn parses_ed25519_certificate() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let der = cert.der().as_ref();
        let parsed = parse_reality_cert(der).unwrap();
        assert_eq!(parsed.pubkey.len(), 32);
        assert!(!parsed.signature.is_empty());
    }

    #[test]
    fn record_cipher_roundtrip() {
        let keys = RecordKeys::from_secret(&[3u8; 32]);
        let mut a = RecordCipher::new(&keys);
        let mut b = RecordCipher::new(&keys);
        let rec = a.seal(0x17, b"hello reality").unwrap();
        let header: [u8; 5] = rec[..5].try_into().unwrap();
        let (ctype, plain) = b.open(&header, &rec[5..]).unwrap();
        assert_eq!(ctype, 0x17);
        assert_eq!(plain, b"hello reality");
    }

    #[test]
    fn client_hello_contains_sealed_sid() {
        let mut rng = rand::thread_rng();
        let (ek, dk) = X25519MlKem768::keygen(&mut rng);
        let dk_bytes = dk.as_bytes();
        let secret =
            StaticSecret::from(<[u8; 32]>::try_from(&dk_bytes[dk_bytes.len() - 32..]).unwrap());
        let client_pub_check = X25519PublicKey::from(&secret);
        assert_eq!(
            &ek.as_bytes()[ek.as_bytes().len() - 32..],
            client_pub_check.as_bytes()
        );

        let mut server_seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut server_seed);
        let server_secret = StaticSecret::from(server_seed);
        let server_pub = X25519PublicKey::from(&server_secret);
        let (hs, random, sealed_sid, auth_key) = build_client_hello_with_secret(
            "example.com",
            server_pub.as_bytes(),
            &[1, 2, 3, 4],
            &secret,
            ek.as_bytes(),
        )
        .unwrap();
        assert_eq!(hs[0], 1);
        assert_eq!(&hs[39..71], &sealed_sid);
        assert!(hs.windows(16).any(|w| w == &ek.as_bytes()[..16]));
        // Server side decrypts the session id using its own private key.
        let client_pub = X25519PublicKey::from(&secret);
        let shared = server_secret.diffie_hellman(&client_pub);
        let mut server_auth_key = [0u8; 32];
        Hkdf::<Sha256>::new(Some(&random[..20]), shared.as_bytes())
            .expand(b"REALITY", &mut server_auth_key)
            .unwrap();
        assert_eq!(server_auth_key, auth_key);
        let mut aad = hs.clone();
        aad[39..71].fill(0);
        let aead = Aes256Gcm::new_from_slice(&server_auth_key).unwrap();
        let plain = aead
            .decrypt(
                AesNonce::from_slice(&random[20..32]),
                Payload {
                    msg: &sealed_sid,
                    aad: &aad,
                },
            )
            .unwrap();
        assert_eq!(plain.len(), 16);
        assert_eq!(&plain[8..12], &[1, 2, 3, 4]);
    }
}
