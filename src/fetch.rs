//! Minimal HTTP client for subscriptions, plus external-IP check through the tunnel.

use crate::config::ClientConfig;
use crate::link::{base64_decode_loose, parse_subscription_content};
use crate::model::{format_host_port, ServerConfig};
use crate::net::{connect_tcp, BoxStream, TargetAddr};
use crate::proxy;
use crate::tls;
use anyhow::{anyhow, bail, Context, Result};
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use url::Url;

const MAX_BODY: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow!("chunked: missing line break"))?;
        let line = std::str::from_utf8(&data[..line_end]).context("chunked: line is not UTF-8")?;
        let hex_part = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| anyhow!("chunked: invalid size “{hex_part}”"))?;
        data = &data[line_end + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            bail!("chunked: unexpected end of data");
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
        if out.len() > MAX_BODY {
            bail!("response is too large");
        }
    }
    Ok(out)
}

fn parse_response(raw: &[u8]) -> Result<HttpResponse> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("invalid HTTP response (no headers)"))?;
    let head = std::str::from_utf8(&raw[..sep]).context("HTTP headers are not UTF-8")?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or_else(|| anyhow!("empty HTTP response"))?;
    let mut parts = status_line.split_whitespace();
    let _version = parts.next();
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("invalid status line: “{status_line}”"))?;
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let mut body = raw[sep + 4..].to_vec();
    if headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        body = decode_chunked(&body)?;
    } else if let Some(len) = headers
        .get("content-length")
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        body.truncate(len.min(body.len()));
    }
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

async fn read_limited<S: AsyncRead + Unpin>(stream: &mut S, limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| anyhow!("failed to read response: {}", io_en(&e)))?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() > limit {
            bail!("response exceeds the {limit} byte limit");
        }
    }
    Ok(out)
}

/// Language-neutral description of an OS/network error (Windows localizes `io::Error` text).
fn io_en(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(code) => format!("network error {code}"),
        None => e.to_string(),
    }
}

fn header_value(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Extra request headers for subscription fetches (HWID-enabled panels).
fn subscription_headers(cfg: &ClientConfig) -> Vec<(String, String)> {
    let hwid = header_value(&cfg.hwid, 64);
    if hwid.is_empty() {
        return Vec::new();
    }
    let os = header_value(&cfg.device_os, 32);
    let ver = header_value(&cfg.device_ver, 32);
    let model = header_value(&cfg.device_model, 48);
    vec![
        ("x-hwid".to_string(), hwid),
        (
            "x-device-os".to_string(),
            if os.is_empty() { "Windows".into() } else { os },
        ),
        (
            "x-ver-os".to_string(),
            if ver.is_empty() { "10".into() } else { ver },
        ),
        (
            "x-device-model".to_string(),
            if model.is_empty() { "PC".into() } else { model },
        ),
    ]
}

async fn http_get_once(
    url: &Url,
    user_agent: &str,
    extra_headers: &[(String, String)],
    timeout: Duration,
) -> Result<HttpResponse> {
    let scheme = url.scheme();
    let https = match scheme {
        "http" => false,
        "https" => true,
        other => bail!("unsupported scheme “{other}”"),
    };
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("URL has no host"))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = url.port().unwrap_or(if https { 443 } else { 80 });
    let tcp = connect_tcp(&host, port, timeout)
        .await
        .map_err(|e| anyhow!("failed to connect to {host}:{port} ({})", io_en(&e)))?;
    let mut stream: BoxStream = if https {
        let sni = url
            .host_str()
            .unwrap_or(&host)
            .trim_matches(['[', ']'])
            .to_string();
        Box::new(
            tls::tls_connect(tcp, &sni, &["http/1.1".to_string()], false)
                .await
                .with_context(|| format!("TLS with {host} failed"))?,
        )
    } else {
        Box::new(tcp)
    };
    let path = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };
    let path = if path.is_empty() {
        "/".to_string()
    } else {
        path
    };
    let host_header = if (https && port == 443) || (!https && port == 80) {
        host.clone()
    } else {
        format_host_port(&host, port)
    };
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        header_value(user_agent, 200)
    );
    for (k, v) in extra_headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| anyhow!("failed to send request: {}", io_en(&e)))?;
    stream
        .flush()
        .await
        .map_err(|e| anyhow!("failed to send request: {}", io_en(&e)))?;
    let raw = read_limited(&mut stream, MAX_BODY).await?;
    parse_response(&raw)
}

/// Perform an HTTP(S) GET request directly (no proxy), following redirects.
pub async fn http_get(
    url: &str,
    user_agent: &str,
    extra_headers: &[(String, String)],
    timeout: Duration,
) -> Result<HttpResponse> {
    let mut current = Url::parse(url).with_context(|| format!("invalid URL “{url}”"))?;
    for _ in 0..6 {
        let resp = tokio::time::timeout(
            timeout,
            http_get_once(&current, user_agent, extra_headers, timeout),
        )
        .await
        .map_err(|_| anyhow!("request to {current} timed out"))??;
        if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = resp.headers.get("location") {
                current = current
                    .join(loc)
                    .with_context(|| format!("invalid redirect “{loc}”"))?;
                continue;
            }
        }
        return Ok(resp);
    }
    bail!("too many redirects")
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct SubscriptionInfo {
    pub source: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub upload: Option<u64>,
    #[serde(default)]
    pub download: Option<u64>,
    #[serde(default)]
    pub total: Option<u64>,
    #[serde(default)]
    pub expire: Option<u64>,
    #[serde(default)]
    pub updated_at: Option<u64>,
    #[serde(default)]
    pub server_count: usize,
    #[serde(default)]
    pub errors: Vec<String>,
    #[serde(default)]
    pub error: Option<String>,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn parse_userinfo(value: &str) -> (Option<u64>, Option<u64>, Option<u64>, Option<u64>) {
    let mut upload = None;
    let mut download = None;
    let mut total = None;
    let mut expire = None;
    for part in value.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            let v = v.trim().parse::<u64>().ok();
            match k.trim().to_ascii_lowercase().as_str() {
                "upload" => upload = v,
                "download" => download = v,
                "total" => total = v,
                "expire" => expire = v,
                _ => {}
            }
        }
    }
    (upload, download, total, expire)
}

/// Fetch and parse one subscription (HTTP(S) URL or local file).
pub async fn fetch_subscription(
    source: &str,
    cfg: &ClientConfig,
    timeout: Duration,
) -> (Vec<ServerConfig>, SubscriptionInfo) {
    let mut info = SubscriptionInfo {
        source: source.to_string(),
        updated_at: Some(unix_now()),
        ..Default::default()
    };
    let content = if source.starts_with("http://") || source.starts_with("https://") {
        let headers = subscription_headers(cfg);
        match http_get(source, &cfg.user_agent, &headers, timeout).await {
            Ok(resp) => {
                if let Some(v) = resp.headers.get("subscription-userinfo") {
                    let (u, d, t, e) = parse_userinfo(v);
                    info.upload = u;
                    info.download = d;
                    info.total = t;
                    info.expire = e;
                }
                if let Some(title) = resp.headers.get("profile-title") {
                    info.title = Some(if let Some(b64) = title.strip_prefix("base64:") {
                        base64_decode_loose(b64)
                            .ok()
                            .and_then(|b| String::from_utf8(b).ok())
                            .unwrap_or_else(|| title.clone())
                    } else {
                        title.clone()
                    });
                }
                if !(200..300).contains(&resp.status) {
                    info.error = Some(format!("HTTP {}", resp.status));
                    return (Vec::new(), info);
                }
                match String::from_utf8(resp.body) {
                    Ok(s) => s,
                    Err(_) => {
                        info.error = Some("subscription response is not UTF-8 text".into());
                        return (Vec::new(), info);
                    }
                }
            }
            Err(e) => {
                info.error = Some(format!("{e:#}"));
                return (Vec::new(), info);
            }
        }
    } else {
        let path = if let Some(rest) = source.strip_prefix("file://") {
            percent_encoding::percent_decode_str(rest)
                .decode_utf8_lossy()
                .to_string()
        } else {
            source.to_string()
        };
        match tokio::fs::read(&path).await {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(s) => s,
                Err(_) => {
                    info.error = Some(format!("file {path} is not UTF-8 text"));
                    return (Vec::new(), info);
                }
            },
            Err(e) => {
                info.error = Some(format!("failed to read {path}: {e}"));
                return (Vec::new(), info);
            }
        }
    };

    let (servers, errors) = parse_subscription_content(&content);
    info.server_count = servers.len();
    if servers.is_empty() && info.error.is_none() && !errors.is_empty() {
        info.error = Some(errors.join("; "));
    }
    info.errors = errors;
    (servers, info)
}

/// Fetch the external IP by sending an HTTP(S) request through the tunnel.
pub async fn check_external_ip(
    server: &ServerConfig,
    url: &str,
    timeout: Duration,
) -> Result<String> {
    let parsed = Url::parse(url).with_context(|| format!("invalid check URL “{url}”"))?;
    let https = match parsed.scheme() {
        "http" => false,
        "https" => true,
        other => bail!("unsupported scheme “{other}”"),
    };
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("URL has no host"))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = parsed.port().unwrap_or(if https { 443 } else { 80 });
    let target = TargetAddr::new(host.clone(), port);
    let mut stream: BoxStream = proxy::open_stream(server, &target, timeout).await?;
    if https {
        stream = Box::new(
            tls::tls_connect(stream, &host, &["http/1.1".to_string()], false)
                .await
                .context("TLS for external IP check")?,
        );
    }
    let path = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };
    let path = if path.is_empty() {
        "/".to_string()
    } else {
        path
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: RustonTun/0.1\r\nAccept: text/plain, */*\r\nConnection: close\r\n\r\n",
        if (https && port == 443) || (!https && port == 80) {
            host.clone()
        } else {
            format_host_port(&host, port)
        }
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| anyhow!("failed to send request: {}", io_en(&e)))?;
    stream
        .flush()
        .await
        .map_err(|e| anyhow!("failed to send request: {}", io_en(&e)))?;
    let raw = tokio::time::timeout(timeout, read_limited(&mut stream, 64 * 1024))
        .await
        .map_err(|_| anyhow!("external IP check timed out"))??;
    let resp = parse_response(&raw)?;
    if !(200..300).contains(&resp.status) {
        bail!("IP check service responded with HTTP {}", resp.status);
    }
    let text = String::from_utf8_lossy(&resp.body).trim().to_string();
    if text.is_empty() {
        bail!("IP check service returned an empty response");
    }
    Ok(text.chars().take(200).collect())
}
