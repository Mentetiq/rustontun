//! Shadowsocks client & server: legacy AEAD (SIP004) and AEAD-2022 (SIP022) TCP,
//! plus the unencrypted `none`/`plain` method.

use super::Result;
use crate::model::{Protocol, ServerConfig};
use crate::net::{decode_addr_slice, read_addr, BoxStream, TargetAddr};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as AesNonce};
use anyhow::{anyhow, bail};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use hkdf::Hkdf;
use rand::{Rng, RngCore};
use sha1::Sha1;
use sha2::Digest;
use std::collections::HashMap;
use std::io;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf,
};

const MAX_PACKET: usize = 0x3FFF;
const TAG_LEN: usize = 16;
const V2_CONTEXT: &str = "shadowsocks 2022 session subkey";
const V2_TIMESTAMP_MAX_DIFF: u64 = 30;
const V2_MAX_PADDING: usize = 900;
/// How long an accepted stream salt is remembered for replay detection.
const REPLAY_TTL_SECS: u64 = 600;
const REPLAY_MAX_ENTRIES: usize = 32_768;

fn replay_cache() -> &'static Mutex<HashMap<Vec<u8>, u64>> {
    static CACHE: OnceLock<Mutex<HashMap<Vec<u8>, u64>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Remember an authenticated stream salt; returns `false` if the same salt was
/// already accepted recently (a replay). It is called only after the first
/// frame authenticates, so unauthenticated peers cannot fill the cache.
fn accept_fresh_salt(method: &Method, salt: &[u8]) -> bool {
    let now = now_unix();
    let mut key = Vec::with_capacity(1 + method.key.len() + salt.len());
    key.push(match method.kind {
        Kind::Plain => 0,
        Kind::Legacy => 1,
        Kind::V2 => 2,
    });
    key.extend_from_slice(&method.key);
    key.extend_from_slice(salt);
    let mut cache = replay_cache().lock().unwrap_or_else(|p| p.into_inner());
    if cache.len() >= REPLAY_MAX_ENTRIES {
        cache.retain(|_, seen| now.saturating_sub(*seen) < REPLAY_TTL_SECS);
        if cache.len() >= REPLAY_MAX_ENTRIES {
            return false;
        }
    }
    if let Some(seen) = cache.get(&key) {
        if now.saturating_sub(*seen) < REPLAY_TTL_SECS {
            return false;
        }
    }
    cache.insert(key, now);
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Plain,
    Legacy,
    V2,
}

#[derive(Clone, Debug)]
struct Method {
    kind: Kind,
    cipher_kind: CipherKind,
    /// Master key (legacy) or decoded PSK (v2).
    key: Vec<u8>,
    salt_len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl CipherKind {
    fn key_len(self) -> usize {
        match self {
            CipherKind::Aes128Gcm => 16,
            CipherKind::Aes256Gcm => 32,
            CipherKind::ChaCha20Poly1305 => 32,
        }
    }
}

enum CipherImpl {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

struct SsCipher {
    inner: CipherImpl,
    counter: u64,
}

impl SsCipher {
    fn new(kind: CipherKind, key: &[u8]) -> io::Result<Self> {
        let inner = match kind {
            CipherKind::Aes128Gcm => CipherImpl::Aes128(Box::new(
                Aes128Gcm::new_from_slice(key)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "AES-128 key"))?,
            )),
            CipherKind::Aes256Gcm => CipherImpl::Aes256(Box::new(
                Aes256Gcm::new_from_slice(key)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "AES-256 key"))?,
            )),
            CipherKind::ChaCha20Poly1305 => CipherImpl::ChaCha(Box::new(
                ChaCha20Poly1305::new_from_slice(key)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ChaCha20 key"))?,
            )),
        };
        Ok(Self { inner, counter: 0 })
    }

    fn nonce(&mut self) -> [u8; 12] {
        let c = self.counter;
        self.counter = self.counter.wrapping_add(1);
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&c.to_le_bytes());
        nonce
    }

    fn encrypt(&mut self, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let nonce = self.nonce();
        let res = match &self.inner {
            CipherImpl::Aes128(c) => c.encrypt(AesNonce::from_slice(&nonce), plaintext),
            CipherImpl::Aes256(c) => c.encrypt(AesNonce::from_slice(&nonce), plaintext),
            CipherImpl::ChaCha(c) => c.encrypt(ChaChaNonce::from_slice(&nonce), plaintext),
        };
        res.map_err(|_| io::Error::other("ошибка шифрования Shadowsocks"))
    }

    fn decrypt(&mut self, ciphertext: &[u8]) -> io::Result<Vec<u8>> {
        let nonce = self.nonce();
        let res = match &self.inner {
            CipherImpl::Aes128(c) => c.decrypt(AesNonce::from_slice(&nonce), ciphertext),
            CipherImpl::Aes256(c) => c.decrypt(AesNonce::from_slice(&nonce), ciphertext),
            CipherImpl::ChaCha(c) => c.decrypt(ChaChaNonce::from_slice(&nonce), ciphertext),
        };
        res.map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "не удалось расшифровать Shadowsocks-пакет",
            )
        })
    }
}

fn method_from_protocol(server: &ServerConfig) -> Result<Method> {
    match &server.protocol {
        Protocol::Shadowsocks {
            method,
            password,
            plugin,
        } => {
            if plugin.as_deref().map(|p| !p.is_empty()).unwrap_or(false) {
                bail!("Shadowsocks-плагины не поддерживаются");
            }
            parse_method(method, password)
        }
        _ => bail!("ожидался Shadowsocks-сервер"),
    }
}

fn parse_method(method: &str, password: &str) -> Result<Method> {
    let m = method.to_ascii_lowercase();
    match m.as_str() {
        "plain" | "none" => Ok(Method {
            kind: Kind::Plain,
            cipher_kind: CipherKind::Aes128Gcm,
            key: Vec::new(),
            salt_len: 0,
        }),
        "aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305" => {
            let cipher_kind = match m.as_str() {
                "aes-128-gcm" => CipherKind::Aes128Gcm,
                "aes-256-gcm" => CipherKind::Aes256Gcm,
                _ => CipherKind::ChaCha20Poly1305,
            };
            let key_len = cipher_kind.key_len();
            let mut key = vec![0u8; key_len];
            openssl_bytes_to_key(password.as_bytes(), &mut key);
            Ok(Method {
                kind: Kind::Legacy,
                cipher_kind,
                key,
                salt_len: key_len,
            })
        }
        "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => {
            let cipher_kind = match m.as_str() {
                "2022-blake3-aes-128-gcm" => CipherKind::Aes128Gcm,
                "2022-blake3-aes-256-gcm" => CipherKind::Aes256Gcm,
                _ => CipherKind::ChaCha20Poly1305,
            };
            let key_len = cipher_kind.key_len();
            let key = crate::link::base64_decode_loose(password)
                .map_err(|e| anyhow!("Shadowsocks-2022: пароль не base64: {e}"))?;
            if key.len() != key_len {
                bail!(
                    "Shadowsocks-2022: для {method} ключ должен быть {key_len} байт (получилось {})",
                    key.len()
                );
            }
            Ok(Method {
                kind: Kind::V2,
                cipher_kind,
                key,
                salt_len: key_len,
            })
        }
        other => bail!("шифр Shadowsocks «{other}» не поддерживается"),
    }
}

/// EVP_BytesToKey (MD5) from the original Shadowsocks spec.
fn openssl_bytes_to_key(password: &[u8], key: &mut [u8]) {
    let mut prev: Vec<u8> = Vec::new();
    let mut filled = 0;
    while filled < key.len() {
        let mut hasher = md5::Md5::new();
        hasher.update(&prev);
        hasher.update(password);
        prev = hasher.finalize().to_vec();
        let take = (key.len() - filled).min(prev.len());
        key[filled..filled + take].copy_from_slice(&prev[..take]);
        filled += take;
    }
}

fn subkey_for(method: &Method, salt: &[u8]) -> io::Result<Vec<u8>> {
    match method.kind {
        Kind::Legacy => {
            let hk = Hkdf::<Sha1>::new(Some(salt), &method.key);
            let mut sub = vec![0u8; method.cipher_kind.key_len()];
            hk.expand(b"ss-subkey", &mut sub)
                .map_err(|_| io::Error::other("HKDF"))?;
            Ok(sub)
        }
        Kind::V2 => {
            let mut material = Vec::with_capacity(method.key.len() + salt.len());
            material.extend_from_slice(&method.key);
            material.extend_from_slice(salt);
            let derived = blake3::derive_key(V2_CONTEXT, &material);
            Ok(derived[..method.cipher_kind.key_len()].to_vec())
        }
        Kind::Plain => Ok(Vec::new()),
    }
}

fn new_cipher(method: &Method, salt: &[u8]) -> io::Result<SsCipher> {
    let sub = subkey_for(method, salt)?;
    SsCipher::new(method.cipher_kind, &sub)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn read_exact_or_eof<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut first = [0u8; 1];
    let n = r.read(&mut first).await?;
    if n == 0 {
        return Ok(false);
    }
    buf[0] = first[0];
    if buf.len() > 1 {
        r.read_exact(&mut buf[1..]).await?;
    }
    Ok(true)
}

async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    cipher: &mut SsCipher,
    data: &[u8],
) -> io::Result<()> {
    for chunk in data.chunks(MAX_PACKET) {
        let enc_len = cipher.encrypt(&(chunk.len() as u16).to_be_bytes())?;
        let enc_data = cipher.encrypt(chunk)?;
        w.write_all(&enc_len).await?;
        w.write_all(&enc_data).await?;
    }
    w.flush().await
}

async fn read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    cipher: &mut SsCipher,
) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 2 + TAG_LEN];
    if !read_exact_or_eof(r, &mut len_buf).await? {
        return Ok(None);
    }
    let plain_len = cipher.decrypt(&len_buf)?;
    if plain_len.len() != 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "некорректная длина чанка",
        ));
    }
    let len = u16::from_be_bytes([plain_len[0], plain_len[1]]) as usize;
    if len > MAX_PACKET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "чанк Shadowsocks слишком большой",
        ));
    }
    let mut data = vec![0u8; len + TAG_LEN];
    r.read_exact(&mut data).await?;
    let plain = cipher.decrypt(&data)?;
    Ok(Some(plain))
}

type TcpRead = ReadHalf<BoxStream>;
type TcpWrite = WriteHalf<BoxStream>;

/// app -> encrypt -> tcp
async fn upload_loop(
    mut app_r: ReadHalf<DuplexStream>,
    mut tcp_w: TcpWrite,
    mut enc: SsCipher,
) -> io::Result<()> {
    let mut buf = vec![0u8; MAX_PACKET];
    loop {
        let n = app_r.read(&mut buf).await?;
        if n == 0 {
            let _ = tcp_w.shutdown().await;
            return Ok(());
        }
        write_frame(&mut tcp_w, &mut enc, &buf[..n]).await?;
    }
}

/// tcp -> decrypt -> app (frames only, cipher already initialised)
async fn download_frames(
    mut tcp_r: TcpRead,
    mut app_w: WriteHalf<DuplexStream>,
    mut dec: SsCipher,
) -> io::Result<()> {
    loop {
        match read_frame(&mut tcp_r, &mut dec).await {
            Ok(Some(data)) => {
                if !data.is_empty() {
                    app_w.write_all(&data).await?;
                    app_w.flush().await?;
                }
            }
            Ok(None) => break,
            Err(e) => return Err(e),
        }
    }
    let _ = app_w.shutdown().await;
    Ok(())
}

/// tcp -> (server salt + optional SS-2022 response header) -> decrypt -> app
async fn download_client(
    mut tcp_r: TcpRead,
    mut app_w: WriteHalf<DuplexStream>,
    method: Method,
    request_salt: Option<Vec<u8>>,
) -> io::Result<()> {
    let mut salt = vec![0u8; method.salt_len];
    tcp_r.read_exact(&mut salt).await?;
    let mut dec = new_cipher(&method, &salt)?;
    if method.kind == Kind::V2 {
        let salt_len = method.salt_len;
        let header_plain_len = 1 + 8 + salt_len + 2;
        let mut header = vec![0u8; header_plain_len + TAG_LEN];
        tcp_r.read_exact(&mut header).await?;
        let plain = dec.decrypt(&header)?;
        if plain[0] != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022: неверный тип ответного потока",
            ));
        }
        let ts = u64::from_be_bytes(plain[1..9].try_into().unwrap());
        if now_unix().abs_diff(ts) > V2_TIMESTAMP_MAX_DIFF {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022: метка времени сервера вне допуска",
            ));
        }
        let resp_salt = &plain[9..9 + salt_len];
        if let Some(ref req_salt) = request_salt {
            if resp_salt != req_salt.as_slice() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SS-2022: сервер вернул чужой request salt",
                ));
            }
        }
        let data_len = u16::from_be_bytes([plain[9 + salt_len], plain[10 + salt_len]]) as usize;
        // Xray/Go-compatible servers omit the initial payload chunk entirely when its length is 0.
        if data_len > 0 {
            let mut payload = vec![0u8; data_len + TAG_LEN];
            tcp_r.read_exact(&mut payload).await?;
            let plain_payload = dec.decrypt(&payload)?;
            if !plain_payload.is_empty() {
                app_w.write_all(&plain_payload).await?;
                app_w.flush().await?;
            }
        }
    }
    loop {
        match read_frame(&mut tcp_r, &mut dec).await {
            Ok(Some(data)) => {
                if !data.is_empty() {
                    app_w.write_all(&data).await?;
                    app_w.flush().await?;
                }
            }
            Ok(None) => break,
            Err(e) => return Err(e),
        }
    }
    let _ = app_w.shutdown().await;
    Ok(())
}

/// SS-2022 server -> client: response header is emitted together with the first data chunk.
async fn upload_server_v2(
    mut app_r: ReadHalf<DuplexStream>,
    mut tcp_w: TcpWrite,
    mut enc: SsCipher,
    response_salt: Vec<u8>,
    request_salt: Vec<u8>,
) -> io::Result<()> {
    let mut buf = vec![0u8; MAX_PACKET];
    let mut header_sent = false;
    loop {
        let n = app_r.read(&mut buf).await?;
        if n == 0 {
            let _ = tcp_w.shutdown().await;
            return Ok(());
        }
        let data = &buf[..n];
        if !header_sent {
            let mut header = Vec::with_capacity(1 + 8 + request_salt.len() + 2);
            header.push(1u8);
            header.extend_from_slice(&now_unix().to_be_bytes());
            header.extend_from_slice(&request_salt);
            header.extend_from_slice(&(data.len() as u16).to_be_bytes());
            let enc_header = enc.encrypt(&header)?;
            let enc_payload = enc.encrypt(data)?;
            let mut first =
                Vec::with_capacity(response_salt.len() + enc_header.len() + enc_payload.len());
            first.extend_from_slice(&response_salt);
            first.extend_from_slice(&enc_header);
            first.extend_from_slice(&enc_payload);
            tcp_w.write_all(&first).await?;
            tcp_w.flush().await?;
            header_sent = true;
        } else {
            write_frame(&mut tcp_w, &mut enc, data).await?;
        }
    }
}

/// Dial a Shadowsocks server and open a stream to `target`.
pub async fn connect(
    stream: BoxStream,
    server: &ServerConfig,
    target: &TargetAddr,
) -> Result<BoxStream> {
    let method = method_from_protocol(server)?;
    match method.kind {
        Kind::Plain => {
            let mut stream = stream;
            stream.write_all(&target.encoded_socks()).await?;
            stream.flush().await?;
            Ok(stream)
        }
        Kind::Legacy => {
            let mut stream = stream;
            let mut salt = vec![0u8; method.salt_len];
            rand::thread_rng().fill_bytes(&mut salt);
            let mut cipher = new_cipher(&method, &salt)?;
            stream.write_all(&salt).await?;
            write_frame(&mut stream, &mut cipher, &target.encoded_socks()).await?;
            let (app, bridge) = tokio::io::duplex(64 * 1024);
            let reader_method = method.clone();
            tokio::spawn(async move {
                let (app_r, app_w) = tokio::io::split(bridge);
                let (tcp_r, tcp_w) = tokio::io::split(stream);
                let (up, down) = tokio::join!(
                    upload_loop(app_r, tcp_w, cipher),
                    download_client(tcp_r, app_w, reader_method, None)
                );
                if let Err(e) = up {
                    tracing::debug!("shadowsocks up: {e}");
                }
                if let Err(e) = down {
                    tracing::debug!("shadowsocks down: {e}");
                }
            });
            Ok(Box::new(app))
        }
        Kind::V2 => {
            let mut stream = stream;
            let mut salt = vec![0u8; method.salt_len];
            rand::thread_rng().fill_bytes(&mut salt);
            let mut cipher = new_cipher(&method, &salt)?;
            // SIP022: a request with zero padding and no early payload must be rejected,
            // so always send at least one byte of padding.
            let padding_len = rand::thread_rng().gen_range(1..=V2_MAX_PADDING);
            let mut payload = target.encoded_socks();
            payload.extend_from_slice(&(padding_len as u16).to_be_bytes());
            payload.extend(std::iter::repeat_n(0u8, padding_len));
            let mut header = Vec::with_capacity(1 + 8 + 2);
            header.push(0u8);
            header.extend_from_slice(&now_unix().to_be_bytes());
            header.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            let enc_header = cipher.encrypt(&header)?;
            let enc_payload = cipher.encrypt(&payload)?;
            // SIP022 servers (Xray) read salt + fixed header chunk in one read call,
            // so send everything as a single write.
            let mut first_write =
                Vec::with_capacity(salt.len() + enc_header.len() + enc_payload.len());
            first_write.extend_from_slice(&salt);
            first_write.extend_from_slice(&enc_header);
            first_write.extend_from_slice(&enc_payload);
            stream.write_all(&first_write).await?;
            stream.flush().await?;
            let (app, bridge) = tokio::io::duplex(64 * 1024);
            let reader_method = method.clone();
            let request_salt = salt;
            tokio::spawn(async move {
                let (app_r, app_w) = tokio::io::split(bridge);
                let (tcp_r, tcp_w) = tokio::io::split(stream);
                let (up, down) = tokio::join!(
                    upload_loop(app_r, tcp_w, cipher),
                    download_client(tcp_r, app_w, reader_method, Some(request_salt))
                );
                if let Err(e) = up {
                    tracing::debug!("shadowsocks-2022 up: {e}");
                }
                if let Err(e) = down {
                    tracing::debug!("shadowsocks-2022 down: {e}");
                }
            });
            Ok(Box::new(app))
        }
    }
}

pub struct Accepted {
    pub target: TargetAddr,
    pub leftover: Vec<u8>,
    pub stream: BoxStream,
}

/// Server side: authenticate/decrypt the incoming Shadowsocks stream and learn the target.
pub async fn accept(stream: BoxStream, server: &ServerConfig) -> Result<Accepted> {
    let method = method_from_protocol(server)?;
    match method.kind {
        Kind::Plain => {
            let mut stream = stream;
            let target = read_addr(&mut stream).await?;
            Ok(Accepted {
                target,
                leftover: Vec::new(),
                stream,
            })
        }
        Kind::Legacy => {
            let mut stream = stream;
            let mut salt = vec![0u8; method.salt_len];
            stream.read_exact(&mut salt).await?;
            let mut dec = new_cipher(&method, &salt)?;
            let mut buf = Vec::new();
            let (target, used) = loop {
                if let Some((t, u)) = decode_addr_slice(&buf) {
                    break (t, u);
                }
                match read_frame(&mut stream, &mut dec).await? {
                    Some(d) => buf.extend_from_slice(&d),
                    None => bail!("поток Shadowsocks закрыт до получения адреса"),
                }
                if buf.len() > 4096 {
                    bail!("не удалось разобрать адрес назначения Shadowsocks");
                }
            };
            if !accept_fresh_salt(&method, &salt) {
                bail!("Shadowsocks: повторный salt потока (replay)");
            }
            let leftover = buf[used..].to_vec();
            let mut resp_salt = vec![0u8; method.salt_len];
            rand::thread_rng().fill_bytes(&mut resp_salt);
            let enc = new_cipher(&method, &resp_salt)?;
            stream.write_all(&resp_salt).await?;
            stream.flush().await?;
            let (app, bridge) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let (app_r, app_w) = tokio::io::split(bridge);
                let (tcp_r, tcp_w) = tokio::io::split(stream);
                let (up, down) = tokio::join!(
                    upload_loop(app_r, tcp_w, enc),
                    download_frames(tcp_r, app_w, dec)
                );
                if let Err(e) = up {
                    tracing::debug!("ss server up: {e}");
                }
                if let Err(e) = down {
                    tracing::debug!("ss server down: {e}");
                }
            });
            Ok(Accepted {
                target,
                leftover,
                stream: Box::new(app),
            })
        }
        Kind::V2 => {
            let mut stream = stream;
            let salt_len = method.salt_len;
            let mut request_salt = vec![0u8; salt_len];
            stream.read_exact(&mut request_salt).await?;
            let mut dec = new_cipher(&method, &request_salt)?;
            // Header packet: TYPE(1) | TIMESTAMP(8) | LENGTH(2) + TAG
            let mut header = vec![0u8; 1 + 8 + 2 + TAG_LEN];
            stream.read_exact(&mut header).await?;
            let plain_header = dec.decrypt(&header)?;
            if plain_header[0] != 0 {
                bail!("SS-2022: неверный тип потока запроса");
            }
            let ts = u64::from_be_bytes(plain_header[1..9].try_into().unwrap());
            if now_unix().abs_diff(ts) > V2_TIMESTAMP_MAX_DIFF {
                bail!("SS-2022: метка времени клиента вне допуска");
            }
            let data_len = u16::from_be_bytes([plain_header[9], plain_header[10]]) as usize;
            let mut payload = vec![0u8; data_len + TAG_LEN];
            stream.read_exact(&mut payload).await?;
            let plain = dec.decrypt(&payload)?;
            if !accept_fresh_salt(&method, &request_salt) {
                bail!("Shadowsocks-2022: повторный salt потока (replay)");
            }
            if plain.len() < 3 {
                bail!("SS-2022: слишком короткий заголовок запроса");
            }
            let (target, used) = decode_addr_slice(&plain)
                .ok_or_else(|| anyhow!("SS-2022: не удалось разобрать адрес назначения"))?;
            if plain.len() < used + 2 {
                bail!("SS-2022: отсутствует длина padding");
            }
            let padding_len = u16::from_be_bytes([plain[used], plain[used + 1]]) as usize;
            let data_start = used + 2 + padding_len;
            if plain.len() < data_start {
                bail!("SS-2022: padding выходит за границы чанка");
            }
            let leftover = plain[data_start..].to_vec();

            let mut response_salt = vec![0u8; salt_len];
            rand::thread_rng().fill_bytes(&mut response_salt);
            let enc = new_cipher(&method, &response_salt)?;
            let (app, bridge) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let (app_r, app_w) = tokio::io::split(bridge);
                let (tcp_r, tcp_w) = tokio::io::split(stream);
                let (up, down) = tokio::join!(
                    upload_server_v2(app_r, tcp_w, enc, response_salt, request_salt),
                    download_frames(tcp_r, app_w, dec)
                );
                if let Err(e) = up {
                    tracing::debug!("ss-2022 server up: {e}");
                }
                if let Err(e) = down {
                    tracing::debug!("ss-2022 server down: {e}");
                }
            });
            Ok(Accepted {
                target,
                leftover,
                stream: Box::new(app),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evp_key_matches_reference() {
        // EVP_BytesToKey without salt: D1 = MD5(password), D2 = MD5(D1 || password).
        let mut key16 = [0u8; 16];
        openssl_bytes_to_key(b"secret", &mut key16);
        let d1 = md5::Md5::digest(b"secret");
        assert_eq!(&key16[..], &d1[..]);

        let mut key32 = [0u8; 32];
        openssl_bytes_to_key(b"secret", &mut key32);
        let mut h2 = md5::Md5::new();
        h2.update(d1);
        h2.update(b"secret");
        let d2 = h2.finalize();
        assert_eq!(&key32[..16], &d1[..]);
        assert_eq!(&key32[16..], &d2[..]);
    }

    #[test]
    fn v2_subkey_is_deterministic() {
        let psk = vec![7u8; 16];
        let method = Method {
            kind: Kind::V2,
            cipher_kind: CipherKind::Aes128Gcm,
            key: psk,
            salt_len: 16,
        };
        let k1 = subkey_for(&method, &[1u8; 16]).unwrap();
        let k2 = subkey_for(&method, &[1u8; 16]).unwrap();
        assert_eq!(k1, k2);
        assert_eq!(k1.len(), 16);
    }

    #[test]
    fn replay_cache_rejects_duplicate_salts() {
        let method = Method {
            kind: Kind::V2,
            cipher_kind: CipherKind::Aes128Gcm,
            key: vec![3u8; 16],
            salt_len: 16,
        };
        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);
        assert!(accept_fresh_salt(&method, &salt));
        assert!(!accept_fresh_salt(&method, &salt));
        let mut other_salt = salt;
        other_salt[0] ^= 0xff;
        assert!(accept_fresh_salt(&method, &other_salt));
        // The same salt under another key (another inbound) is a different scope.
        let other_key = Method {
            key: vec![4u8; 16],
            ..method.clone()
        };
        assert!(accept_fresh_salt(&other_key, &salt));
    }
}
