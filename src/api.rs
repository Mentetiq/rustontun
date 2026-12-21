//! Local control API + embedded web dashboard ("RustonTun").

use crate::fetch::SubscriptionInfo;
use crate::route;
use crate::state::{AppState, ConnectError, ServerEntry};
use crate::stats::TrafficSnapshot;
use crate::system_proxy;
use anyhow::{Context, Result};
use axum::extract::State;
use axum::http::{Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::watch;

pub const DASHBOARD_HTML: &str = include_str!("dashboard.html");

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Serialize)]
struct ServerDto {
    name: String,
    protocol: String,
    protocol_label: String,
    address: String,
    port: u16,
    endpoint: String,
    transport: String,
    security: String,
    supported: bool,
    unsupported_reason: Option<String>,
    latency_ms: Option<u64>,
    error: Option<String>,
    group: Option<String>,
    group_title: Option<String>,
}

#[derive(Serialize)]
struct SubscriptionDto {
    source: String,
    title: String,
    server_count: usize,
    upload: Option<u64>,
    download: Option<u64>,
    total: Option<u64>,
    expire: Option<u64>,
    updated_at: Option<u64>,
    error: Option<String>,
    errors: Vec<String>,
}

#[derive(Serialize)]
struct SystemProxyDto {
    supported: bool,
    active: bool,
    configured: bool,
}

#[derive(Serialize)]
struct StateDto {
    version: &'static str,
    connected: bool,
    auto: bool,
    selected: Option<String>,
    effective: Option<String>,
    servers: Vec<ServerDto>,
    subscriptions: Vec<SubscriptionDto>,
    traffic: TrafficSnapshot,
    external_ip: Option<String>,
    local_listen: String,
    mode: String,
    system_proxy: SystemProxyDto,
    check_url: Option<String>,
    probe_target: String,
    uptime_secs: u64,
    last_error: Option<String>,
}

fn subscription_title(info: &SubscriptionInfo) -> String {
    if let Some(t) = info.title.as_ref().filter(|t| !t.trim().is_empty()) {
        return t.clone();
    }
    if info.source.starts_with("http://") || info.source.starts_with("https://") {
        if let Ok(u) = url::Url::parse(&info.source) {
            if let Some(h) = u.host_str() {
                return h.to_string();
            }
        }
    }
    std::path::Path::new(&info.source)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| info.source.clone())
}

fn build_state(state: &AppState) -> StateDto {
    let subs = state.subscriptions.read().unwrap().clone();
    let subs_dto: Vec<SubscriptionDto> = subs
        .iter()
        .map(|s| SubscriptionDto {
            source: s.source.clone(),
            title: subscription_title(s),
            server_count: s.server_count,
            upload: s.upload,
            download: s.download,
            total: s.total,
            expire: s.expire,
            updated_at: s.updated_at,
            error: s.error.clone(),
            errors: s.errors.clone(),
        })
        .collect();
    let title_of = |source: &str| -> Option<String> {
        subs.iter()
            .find(|s| s.source == source)
            .map(subscription_title)
    };
    let entries: Vec<ServerEntry> = state.servers_snapshot();
    let servers: Vec<ServerDto> = entries
        .iter()
        .map(|e| {
            let c = &e.config;
            ServerDto {
                name: c.name.clone(),
                protocol: c.protocol.kind().to_string(),
                protocol_label: c.protocol.display_name().to_string(),
                address: c.address.clone(),
                port: c.port,
                endpoint: c.endpoint(),
                transport: c.transport.kind().to_string(),
                security: c.security.kind().to_string(),
                supported: c.is_supported(),
                unsupported_reason: c.unsupported_reason(),
                latency_ms: e.latency_ms,
                error: e.error.clone(),
                group: c.group.clone(),
                group_title: c.group.as_deref().and_then(title_of),
            }
        })
        .collect();
    StateDto {
        version: env!("CARGO_PKG_VERSION"),
        connected: state.enabled.load(Ordering::Relaxed),
        auto: state.auto.load(Ordering::Relaxed),
        selected: state.active_server.read().unwrap().clone(),
        effective: state.effective_server_name(),
        servers,
        subscriptions: subs_dto,
        traffic: state.traffic.snapshot(),
        external_ip: state.external_ip.read().unwrap().clone(),
        local_listen: state.local_listen.clone(),
        mode: format!("{:?}", *state.mode.read().unwrap()).to_ascii_lowercase(),
        system_proxy: SystemProxyDto {
            supported: system_proxy::is_supported(),
            active: state.system_proxy_active.load(Ordering::Relaxed),
            configured: state.config.system_proxy,
        },
        check_url: state.config.check_url.clone(),
        probe_target: state.probe_target.display(),
        uptime_secs: unix_now().saturating_sub(state.start_time),
        last_error: state.last_error.read().unwrap().clone(),
    }
}

fn parse_body<T: for<'de> Deserialize<'de> + Default>(body: &str) -> T {
    if body.trim().is_empty() {
        return T::default();
    }
    serde_json::from_str(body).unwrap_or_default()
}

fn set_system_proxy(state: &AppState, enabled: bool) -> Result<()> {
    if !system_proxy::is_supported() {
        anyhow::bail!("системный прокси поддерживается только в Windows");
    }
    if enabled {
        let proxy_server = system_proxy::proxy_server_value(&state.local_listen);
        system_proxy::enable(&state.backup_path, &proxy_server, None)?;
        state.system_proxy_active.store(true, Ordering::Relaxed);
    } else {
        system_proxy::disable(&state.backup_path)?;
        state.system_proxy_active.store(false, Ordering::Relaxed);
    }
    Ok(())
}

async fn index() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn api_state(State(state): State<Arc<AppState>>) -> Json<StateDto> {
    Json(build_state(&state))
}

#[derive(Deserialize, Default)]
struct ConnectReq {
    #[serde(default)]
    server: Option<String>,
    #[serde(default)]
    auto: Option<bool>,
    #[serde(default)]
    system_proxy: Option<bool>,
}

async fn api_connect(State(state): State<Arc<AppState>>, body: String) -> Json<StateDto> {
    let req: ConnectReq = parse_body(&body);
    if let Some(name) = req.server.as_ref().filter(|s| !s.trim().is_empty()) {
        state.select(Some(name.clone()));
    } else if req.auto == Some(true) {
        state.select(None);
    } else if req.auto == Some(false) {
        // keep current explicit selection
    } else if state.effective_server_name().is_none() {
        state.select(None);
    }
    state.connect(None);
    let mut err: Option<String> = None;
    if let Err(e) = CheckConnect::check(&state) {
        err = Some(e);
    }
    if let Some(flag) = req.system_proxy {
        if let Err(e) = set_system_proxy(&state, flag) {
            err = Some(format!("{e:#}"));
        }
    }
    *state.last_error.write().unwrap() = err;
    Json(build_state(&state))
}

struct CheckConnect;
impl CheckConnect {
    fn check(state: &AppState) -> std::result::Result<(), String> {
        match state.current_server() {
            Ok(_) => Ok(()),
            Err(ConnectError::NotConnected(m)) => Err(m),
            Err(e) => Err(e.to_string()),
        }
    }
}

async fn api_disconnect(State(state): State<Arc<AppState>>) -> Json<StateDto> {
    state.disconnect();
    if state.system_proxy_active.load(Ordering::Relaxed) || state.backup_path.exists() {
        if let Err(e) = set_system_proxy(&state, false) {
            *state.last_error.write().unwrap() = Some(format!("{e:#}"));
        }
    }
    Json(build_state(&state))
}

#[derive(Deserialize, Default)]
struct SelectReq {
    #[serde(default)]
    name: Option<String>,
}

async fn api_select(State(state): State<Arc<AppState>>, body: String) -> Json<StateDto> {
    let req: SelectReq = parse_body(&body);
    state.select(req.name);
    *state.external_ip.write().unwrap() = None;
    Json(build_state(&state))
}

async fn api_ping(State(state): State<Arc<AppState>>) -> Json<StateDto> {
    state.ping_servers().await;
    Json(build_state(&state))
}

async fn api_refresh(State(state): State<Arc<AppState>>) -> Json<StateDto> {
    state.refresh_servers(false).await;
    let st = state.clone();
    tokio::spawn(async move { st.ping_servers().await });
    Json(build_state(&state))
}

#[derive(Deserialize, Default)]
struct SubReq {
    #[serde(default)]
    url: String,
}

async fn api_add_sub(State(state): State<Arc<AppState>>, body: String) -> Json<StateDto> {
    let req: SubReq = parse_body(&body);
    let url = req.url.trim().to_string();
    if url.is_empty() {
        *state.last_error.write().unwrap() = Some("укажите ссылку на подписку".into());
        return Json(build_state(&state));
    }
    state.add_subscription(&url);
    *state.last_error.write().unwrap() = None;
    state.refresh_servers(false).await;
    let st = state.clone();
    tokio::spawn(async move { st.ping_servers().await });
    Json(build_state(&state))
}

async fn api_remove_sub(State(state): State<Arc<AppState>>, body: String) -> Json<StateDto> {
    let req: SubReq = parse_body(&body);
    if state.remove_subscription(req.url.trim()) {
        state.refresh_servers(false).await;
    }
    Json(build_state(&state))
}

#[derive(Deserialize, Default)]
struct SysProxyReq {
    #[serde(default)]
    enabled: bool,
}

async fn api_system_proxy(State(state): State<Arc<AppState>>, body: String) -> Json<StateDto> {
    let req: SysProxyReq = parse_body(&body);
    if let Err(e) = set_system_proxy(&state, req.enabled) {
        *state.last_error.write().unwrap() = Some(format!("{e:#}"));
    } else {
        *state.last_error.write().unwrap() = None;
    }
    Json(build_state(&state))
}

async fn api_check(State(state): State<Arc<AppState>>) -> Json<StateDto> {
    match state.update_external_ip().await {
        Ok(_) => *state.last_error.write().unwrap() = None,
        Err(e) => *state.last_error.write().unwrap() = Some(format!("{e:#}")),
    }
    Json(build_state(&state))
}

async fn cors_middleware(req: Request<axum::body::Body>, next: Next) -> Response {
    if req.method() == Method::OPTIONS {
        let mut res = StatusCode::NO_CONTENT.into_response();
        add_cors(res.headers_mut());
        return res;
    }
    let mut res = next.run(req).await;
    add_cors(res.headers_mut());
    res
}

fn add_cors(headers: &mut axum::http::HeaderMap) {
    headers.insert("Access-Control-Allow-Origin", "*".parse().unwrap());
    headers.insert(
        "Access-Control-Allow-Methods",
        "GET, POST, OPTIONS".parse().unwrap(),
    );
    headers.insert(
        "Access-Control-Allow-Headers",
        "Content-Type".parse().unwrap(),
    );
    headers.insert("Cache-Control", "no-store".parse().unwrap());
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/state", get(api_state))
        .route("/api/connect", post(api_connect))
        .route("/api/disconnect", post(api_disconnect))
        .route("/api/select", post(api_select))
        .route("/api/ping", post(api_ping))
        .route("/api/refresh", post(api_refresh))
        .route("/api/subscriptions", post(api_add_sub))
        .route("/api/subscriptions/remove", post(api_remove_sub))
        .route("/api/system_proxy", post(api_system_proxy))
        .route("/api/check", post(api_check))
        .layer(middleware::from_fn(cors_middleware))
        .with_state(state)
}

/// Start the dashboard/API server until shutdown.
pub async fn run_api(state: Arc<AppState>, mut shutdown: watch::Receiver<bool>) -> Result<()> {
    let addr = route::parse_listen(&state.config.api, 9090).map_err(|e| anyhow::anyhow!(e))?;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("не удалось занять адрес API {addr}"))?;
    tracing::info!("панель управления: http://{addr}");
    println!("Панель управления: http://{addr}");
    let app = router(state);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            loop {
                if *shutdown.borrow() {
                    break;
                }
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .context("ошибка API-сервера")?;
    Ok(())
}
