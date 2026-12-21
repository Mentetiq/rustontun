//! End-to-end tests: our proxy client → our rtund server → local HTTP target,
//! over every protocol/transport we support.

use base64::Engine;
use rustonos_tunnel::config::{ClientConfig, DaemonConfig, InboundConfig};
use rustonos_tunnel::inbound;
use rustonos_tunnel::route::RouteMode;
use rustonos_tunnel::state::AppState;
use rustonos_tunnel::{server, tls};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const UUID: &str = "11111111-2222-3333-4444-555555555555";

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("rustic-tunnel-test-{tag}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn wait_port(port: u16) {
    let addr = format!("127.0.0.1:{port}");
    for _ in 0..100 {
        if TcpStream::connect(&addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("порт {port} так и не открылся");
}

async fn spawn_http_target() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let n = match socket.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let body = b"hello-from-rustic-tunnel";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.write_all(body).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (port, handle)
}

fn b64(s: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
}

async fn socks5_get(proxy_port: u16, target_port: u16) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut rep = [0u8; 2];
    stream.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep, [5, 0]);
    // CONNECT 127.0.0.1:target_port
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&[127, 0, 0, 1]);
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0..2], [5, 0], "socks5 connect failed: {:?}", head);

    stream
        .write_all(b"GET /socks HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(8), stream.read_to_end(&mut resp))
        .await
        .expect("таймаут socks5-ответа")
        .unwrap();
    String::from_utf8_lossy(&resp).to_string()
}

async fn http_connect_get(proxy_port: u16, target_port: u16) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let req = format!(
        "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "соединение закрыто до ответа на CONNECT");
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf);
    assert!(head.starts_with("HTTP/1.1 200"), "CONNECT failed: {head}");
    stream
        .write_all(b"GET /connect HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(8), stream.read_to_end(&mut resp))
        .await
        .expect("таймаут http-connect-ответа")
        .unwrap();
    String::from_utf8_lossy(&resp).to_string()
}

async fn http_plain_get(proxy_port: u16, target_port: u16) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let req = format!(
        "GET http://127.0.0.1:{target_port}/plain HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(8), stream.read_to_end(&mut resp))
        .await
        .expect("таймаут plain-http-ответа")
        .unwrap();
    String::from_utf8_lossy(&resp).to_string()
}

fn base_config(
    proxy_port: u16,
    link: &str,
    dir: &Path,
    target_port: u16,
) -> (ClientConfig, PathBuf) {
    let cfg = ClientConfig {
        listen: format!("127.0.0.1:{proxy_port}"),
        api: "off".into(),
        mode: RouteMode::Global,
        subscriptions: vec![],
        links: vec![link.to_string()],
        timeout_secs: 6,
        probe_target: format!("127.0.0.1:{target_port}"),
        ..Default::default()
    };
    let cfg_path = dir.join("config.toml");
    (cfg, cfg_path)
}

async fn check_link(link: &str, proxy_port: u16, target_port: u16, dir: &Path) -> Option<String> {
    let (cfg, cfg_path) = base_config(proxy_port, link, dir, target_port);
    let state = AppState::new(cfg, Some(&cfg_path)).unwrap();
    state.refresh_servers(false).await;
    state.connect(None);
    if let Err(e) = state.current_server() {
        return Some(format!("нет сервера: {e}"));
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let st = state.clone();
    let listener_task = tokio::spawn(async move {
        let _ = inbound::run_mixed(st, shutdown_rx).await;
    });
    wait_port(proxy_port).await;

    let socks = socks5_get(proxy_port, target_port).await;
    assert!(
        socks.contains("hello-from-rustic-tunnel"),
        "socks5: {socks}"
    );
    let connect = http_connect_get(proxy_port, target_port).await;
    assert!(
        connect.contains("hello-from-rustic-tunnel"),
        "http connect: {connect}"
    );
    let plain = http_plain_get(proxy_port, target_port).await;
    assert!(
        plain.contains("hello-from-rustic-tunnel"),
        "http plain: {plain}"
    );

    let traffic = state.traffic.snapshot();
    assert!(
        traffic.up > 0 && traffic.down > 0,
        "трафик не учтён: {traffic:?}"
    );
    assert!(traffic.total >= 3, "счётчик соединений: {traffic:?}");

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), listener_task).await;
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_all_protocols_against_rustic_server() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    tls::install_crypto_provider();
    let dir = temp_dir("e2e");
    let (cert_pem, key_pem) = tls::generate_self_signed(&["localhost".to_string()]).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert_pem).unwrap();
    std::fs::write(&key_path, key_pem).unwrap();
    let cert = cert_path.to_string_lossy().to_string();
    let key = key_path.to_string_lossy().to_string();

    let (target_port, _target_task) = spawn_http_target().await;

    let ss2022_key128 = base64::engine::general_purpose::STANDARD.encode([7u8; 16]);
    let ss2022_key256 = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
    let ss_user_legacy = b64("aes-256-gcm:legacy-password");
    let ss_user_chacha = b64("chacha20-ietf-poly1305:legacy-password");
    let ss_user_aes128 = b64("aes-128-gcm:legacy-password");
    let ss2022_user128 = b64(&format!("2022-blake3-aes-128-gcm:{ss2022_key128}"));
    let ss2022_user256 = b64(&format!("2022-blake3-aes-256-gcm:{ss2022_key256}"));
    let ss2022_userchacha = b64(&format!("2022-blake3-chacha20-poly1305:{ss2022_key256}"));

    let plans: Vec<(InboundConfig, &'static str)> = vec![
        (
            InboundConfig {
                name: Some("vless-tcp".into()),
                listen: "127.0.0.1:0".into(),
                protocol: "vless".into(),
                users: vec![UUID.into()],
                method: None,
                transport: None,
                ws_path: None,
                tls_cert: None,
                tls_key: None,
                alpn: vec![],
            },
            "vless-tcp",
        ),
        (
            InboundConfig {
                name: Some("vless-ws".into()),
                listen: "127.0.0.1:0".into(),
                protocol: "vless".into(),
                users: vec![UUID.into()],
                method: None,
                transport: Some("ws".into()),
                ws_path: Some("/ws".into()),
                tls_cert: None,
                tls_key: None,
                alpn: vec![],
            },
            "vless-ws",
        ),
        (
            InboundConfig {
                name: Some("vless-tls".into()),
                listen: "127.0.0.1:0".into(),
                protocol: "vless".into(),
                users: vec![UUID.into()],
                method: None,
                transport: None,
                ws_path: None,
                tls_cert: Some(cert.clone()),
                tls_key: Some(key.clone()),
                alpn: vec![],
            },
            "vless-tls",
        ),
        (
            InboundConfig {
                name: Some("vless-ws-tls".into()),
                listen: "127.0.0.1:0".into(),
                protocol: "vless".into(),
                users: vec![UUID.into()],
                method: None,
                transport: Some("ws".into()),
                ws_path: Some("/ws".into()),
                tls_cert: Some(cert.clone()),
                tls_key: Some(key.clone()),
                alpn: vec![],
            },
            "vless-ws-tls",
        ),
        (
            InboundConfig {
                name: Some("vless-tls-vision".into()),
                listen: "127.0.0.1:0".into(),
                protocol: "vless".into(),
                users: vec![UUID.into()],
                method: None,
                transport: None,
                ws_path: None,
                tls_cert: Some(cert.clone()),
                tls_key: Some(key.clone()),
                alpn: vec![],
            },
            "vless-tls-vision",
        ),
        (
            InboundConfig {
                name: Some("trojan-tls".into()),
                listen: "127.0.0.1:0".into(),
                protocol: "trojan".into(),
                users: vec!["trojan-password".into()],
                method: None,
                transport: None,
                ws_path: None,
                tls_cert: Some(cert.clone()),
                tls_key: Some(key.clone()),
                alpn: vec![],
            },
            "trojan-tls",
        ),
        (
            InboundConfig {
                name: Some("trojan-ws-tls".into()),
                listen: "127.0.0.1:0".into(),
                protocol: "trojan".into(),
                users: vec!["trojan-password".into()],
                method: None,
                transport: Some("ws".into()),
                ws_path: Some("/ws".into()),
                tls_cert: Some(cert.clone()),
                tls_key: Some(key.clone()),
                alpn: vec![],
            },
            "trojan-ws-tls",
        ),
        (
            InboundConfig {
                name: Some("ss-aes256".into()),
                listen: "127.0.0.1:0".into(),
                protocol: "shadowsocks".into(),
                users: vec!["legacy-password".into()],
                method: Some("aes-256-gcm".into()),
                transport: None,
                ws_path: None,
                tls_cert: None,
                tls_key: None,
                alpn: vec![],
            },
            "ss-aes256",
        ),
        (
            InboundConfig {
                name: Some("ss-chacha".into()),
                listen: "127.0.0.1:0".into(),
                protocol: "shadowsocks".into(),
                users: vec!["legacy-password".into()],
                method: Some("chacha20-ietf-poly1305".into()),
                transport: None,
                ws_path: None,
                tls_cert: None,
                tls_key: None,
                alpn: vec![],
            },
            "ss-chacha",
        ),
        (
            InboundConfig {
                name: Some("ss-aes128".into()),
                listen: "127.0.0.1:0".into(),
                protocol: "shadowsocks".into(),
                users: vec!["legacy-password".into()],
                method: Some("aes-128-gcm".into()),
                transport: None,
                ws_path: None,
                tls_cert: None,
                tls_key: None,
                alpn: vec![],
            },
            "ss-aes128",
        ),
        (
            InboundConfig {
                name: Some("ss2022-aes128".into()),
                listen: "127.0.0.1:0".into(),
                protocol: "shadowsocks".into(),
                users: vec![ss2022_key128.clone()],
                method: Some("2022-blake3-aes-128-gcm".into()),
                transport: None,
                ws_path: None,
                tls_cert: None,
                tls_key: None,
                alpn: vec![],
            },
            "ss2022-aes128",
        ),
        (
            InboundConfig {
                name: Some("ss2022-aes256".into()),
                listen: "127.0.0.1:0".into(),
                protocol: "shadowsocks".into(),
                users: vec![ss2022_key256.clone()],
                method: Some("2022-blake3-aes-256-gcm".into()),
                transport: None,
                ws_path: None,
                tls_cert: None,
                tls_key: None,
                alpn: vec![],
            },
            "ss2022-aes256",
        ),
        (
            InboundConfig {
                name: Some("ss2022-chacha".into()),
                listen: "127.0.0.1:0".into(),
                protocol: "shadowsocks".into(),
                users: vec![ss2022_key256.clone()],
                method: Some("2022-blake3-chacha20-poly1305".into()),
                transport: None,
                ws_path: None,
                tls_cert: None,
                tls_key: None,
                alpn: vec![],
            },
            "ss2022-chacha",
        ),
    ];

    let mut inbounds = Vec::new();
    let mut ports: Vec<u16> = Vec::new();
    for (cfg, _) in &plans {
        let port = free_port();
        let mut c = cfg.clone();
        c.listen = format!("127.0.0.1:{port}");
        inbounds.push(c);
        ports.push(port);
    }

    let daemon_cfg = DaemonConfig {
        inbounds: inbounds.clone(),
    };
    server::validate(&daemon_cfg).unwrap();
    let (srv_tx, srv_rx) = watch::channel(false);
    let srv_task = tokio::spawn(server::run(daemon_cfg, srv_rx));
    for &p in &ports {
        wait_port(p).await;
    }

    let mut failures: Vec<String> = Vec::new();
    for ((_plan, kind), &p) in plans.iter().zip(ports.iter()) {
        let kind = *kind;
        let link = match kind {
            "vless-tcp" => format!(
                "vless://{UUID}@127.0.0.1:{p}?encryption=none&security=none&type=tcp#vless-tcp"
            ),
            "vless-ws" => format!(
                "vless://{UUID}@127.0.0.1:{p}?encryption=none&security=none&type=ws&path=%2Fws#vless-ws"
            ),
            "vless-tls" => format!(
                "vless://{UUID}@127.0.0.1:{p}?encryption=none&security=tls&sni=localhost&allowInsecure=1&type=tcp#vless-tls"
            ),
            "vless-ws-tls" => format!(
                "vless://{UUID}@127.0.0.1:{p}?encryption=none&security=tls&sni=localhost&allowInsecure=1&type=ws&path=%2Fws&host=localhost#vless-ws-tls"
            ),
            "vless-tls-vision" => format!(
                "vless://{UUID}@127.0.0.1:{p}?encryption=none&flow=xtls-rprx-vision&security=tls&sni=localhost&allowInsecure=1&type=tcp#vless-tls-vision"
            ),
            "trojan-tls" => format!(
                "trojan://trojan-password@127.0.0.1:{p}?security=tls&sni=localhost&allowInsecure=1&type=tcp#trojan-tls"
            ),
            "trojan-ws-tls" => format!(
                "trojan://trojan-password@127.0.0.1:{p}?security=tls&sni=localhost&allowInsecure=1&type=ws&path=%2Fws&host=localhost#trojan-ws-tls"
            ),
            "ss-aes256" => format!("ss://{ss_user_legacy}@127.0.0.1:{p}#ss-aes256"),
            "ss-chacha" => format!("ss://{ss_user_chacha}@127.0.0.1:{p}#ss-chacha"),
            "ss-aes128" => format!("ss://{ss_user_aes128}@127.0.0.1:{p}#ss-aes128"),
            "ss2022-aes128" => format!("ss://{ss2022_user128}@127.0.0.1:{p}#ss2022-aes128"),
            "ss2022-aes256" => format!("ss://{ss2022_user256}@127.0.0.1:{p}#ss2022-aes256"),
            "ss2022-chacha" => format!("ss://{ss2022_userchacha}@127.0.0.1:{p}#ss2022-chacha"),
            other => unreachable!("{other}"),
        };
        let proxy_port = free_port();
        let case_dir = dir.join(kind);
        std::fs::create_dir_all(&case_dir).unwrap();
        let res = tokio::time::timeout(
            Duration::from_secs(25),
            check_link(&link, proxy_port, target_port, &case_dir),
        )
        .await;
        match res {
            Ok(None) => println!("OK   {kind}"),
            Ok(Some(err)) => failures.push(format!("{kind}: {err}")),
            Err(_) => failures.push(format!("{kind}: таймаут (25с)")),
        }
    }

    let _ = srv_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    let _ = std::fs::remove_dir_all(&dir);
    if !failures.is_empty() {
        panic!("проваленные протоколы:\n{}", failures.join("\n"));
    }
}
