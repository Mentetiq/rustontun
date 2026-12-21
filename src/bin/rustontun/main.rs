#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod backend;
mod flags;

use backend::{Backend, UserEvent};
use std::sync::Arc;
use std::time::Duration;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::{Icon, WindowBuilder};
use wry::{http::Request, WebContext, WebViewBuilder};

const ICON_PNG: &[u8] = include_bytes!("../../../assets/app_icon.png");
const HTML_TEMPLATE: &str = include_str!("../../../assets/ui/index.html");
const FONTS_CSS: &str = include_str!("../../../assets/ui/fonts.css");
const FLAGS_CSS: &str = include_str!("../../../assets/ui/flags.css");
const I18N_JSON: &str = include_str!("../../../assets/ui/i18n.json");

fn load_icon() -> Option<Icon> {
    let img = image::load_from_memory(ICON_PNG).ok()?.to_rgba8();
    let (w, h) = img.dimensions();
    Icon::from_rgba(img.into_raw(), w, h).ok()
}

fn build_html() -> String {
    HTML_TEMPLATE
        .replace("/*__FONTS_CSS__*/", FONTS_CSS)
        .replace("/*__FLAGS_CSS__*/", FLAGS_CSS)
        .replace("/*__I18N_JSON__*/", I18N_JSON)
}

fn install_panic_log() {
    let dir = backend::data_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("crash.log");
    let backup = dir.join("system_proxy_backup.json");
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = std::fs::write(&path, format!("RustonTun crash\n{info}\n"));
        if backup.exists() {
            let _ = rustonos_tunnel::system_proxy::disable(&backup);
        }
        default_hook(info);
    }));
}

/// Refuse to start a second copy: two instances would fight over the system
/// proxy settings and the proxy port. Windows uses a named mutex; Unix uses a
/// listening socket in the data directory (stale sockets after a crash are
/// detected and replaced).
#[cfg(windows)]
fn ensure_single_instance_impl() {
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateMutexW(
            attrs: *mut core::ffi::c_void,
            initial_owner: i32,
            name: *const u16,
        ) -> *mut core::ffi::c_void;
        fn GetLastError() -> u32;
        fn SetLastError(code: u32);
        fn MessageBoxW(
            hwnd: *mut core::ffi::c_void,
            text: *const u16,
            caption: *const u16,
            flags: u32,
        ) -> i32;
    }
    const ERROR_ALREADY_EXISTS: u32 = 183;
    const MB_OK: u32 = 0;
    const MB_ICONINFORMATION: u32 = 0x40;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    let name = wide("Local\\RustonTun.SingleInstance");
    unsafe {
        SetLastError(0);
        let handle = CreateMutexW(std::ptr::null_mut(), 0, name.as_ptr());
        if handle.is_null() {
            return;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let text = wide("RustonTun is already running. Switch to the open app window.");
            let caption = wide("RustonTun");
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                caption.as_ptr(),
                MB_OK | MB_ICONINFORMATION,
            );
            std::process::exit(0);
        }
        // The handle is intentionally kept until the process exits.
    }
}

#[cfg(unix)]
struct InstanceGuard {
    _listener: std::os::unix::net::UnixListener,
    path: std::path::PathBuf,
}

#[cfg(unix)]
impl Drop for InstanceGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(unix)]
fn ensure_single_instance() -> InstanceGuard {
    use std::os::unix::net::{UnixListener, UnixStream};
    let dir = backend::data_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("instance.sock");
    if path.exists() {
        if UnixStream::connect(&path).is_ok() {
            eprintln!("RustonTun is already running. Switch to the open app window.");
            std::process::exit(0);
        }
        // Stale socket from a previous crash.
        let _ = std::fs::remove_file(&path);
    }
    match UnixListener::bind(&path) {
        Ok(listener) => InstanceGuard {
            _listener: listener,
            path,
        },
        Err(e) => {
            eprintln!("RustonTun: cannot create the single-instance socket: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(windows)]
fn apply_dark_titlebar(window: &tao::window::Window) {
    use tao::platform::windows::WindowExtWindows;
    let hwnd = window.hwnd() as *mut core::ffi::c_void;
    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: *mut core::ffi::c_void,
            attribute: u32,
            value: *const core::ffi::c_void,
            size: u32,
        ) -> i32;
    }
    unsafe {
        let dark: i32 = 1;
        let _ = DwmSetWindowAttribute(hwnd, 20, &dark as *const i32 as _, 4);
        // COLORREF is 0x00BBGGRR: caption #1C1526, border #2E2238, text #F6F0F8.
        let caption: u32 = 0x0026_151C;
        let border: u32 = 0x0038_222E;
        let text: u32 = 0x00F8_F0F6;
        let _ = DwmSetWindowAttribute(hwnd, 35, &caption as *const u32 as _, 4);
        let _ = DwmSetWindowAttribute(hwnd, 34, &border as *const u32 as _, 4);
        let _ = DwmSetWindowAttribute(hwnd, 36, &text as *const u32 as _, 4);
    }
}

#[cfg(windows)]
struct InstanceGuard;

#[cfg(windows)]
fn ensure_single_instance() -> InstanceGuard {
    ensure_single_instance_impl();
    InstanceGuard
}

fn main() -> wry::Result<()> {
    let _instance_guard = ensure_single_instance();
    rustonos_tunnel::tls::install_crypto_provider();
    install_panic_log();

    let mut builder = EventLoopBuilder::<UserEvent>::with_user_event();
    let event_loop = builder.build();
    let proxy = event_loop.create_proxy();

    let window = WindowBuilder::new()
        .with_title("RustonTun")
        .with_inner_size(LogicalSize::new(1140.0, 760.0))
        .with_min_inner_size(LogicalSize::new(1020.0, 700.0))
        .with_window_icon(load_icon())
        .with_theme(Some(tao::window::Theme::Dark))
        .build(&event_loop)
        .expect("failed to create the application window");
    #[cfg(windows)]
    apply_dark_titlebar(&window);

    let backend = Backend::new(proxy.clone());
    let html = build_html();

    let ipc_backend: Arc<Backend> = backend.clone();
    let data_dir = backend::webview_data_dir();
    let _ = std::fs::create_dir_all(&data_dir);
    let mut web_context = WebContext::new(Some(data_dir));
    let webview = WebViewBuilder::new_with_web_context(&mut web_context)
        .with_html(html)
        .with_background_color((11, 14, 20, 255))
        .with_hotkeys_zoom(false)
        .with_devtools(cfg!(debug_assertions))
        .with_ipc_handler(move |request: Request<String>| {
            ipc_backend.handle_ipc(request.body());
        })
        .build(&window)?;

    // Keep the live counters/timers ticking while the event loop is idle.
    let tick_proxy = event_loop.create_proxy();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(200));
        if tick_proxy.send_event(UserEvent::Tick).is_err() {
            break;
        }
    });

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                backend.shutdown();
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(UserEvent::Js(js)) => {
                let _ = webview.evaluate_script(&js);
            }
            Event::UserEvent(UserEvent::Tick) | Event::UserEvent(UserEvent::Push) => {
                let snapshot = backend.snapshot_json();
                let _ = webview.evaluate_script(&format!(
                    "window.__pushState && window.__pushState({snapshot})"
                ));
            }
            _ => {}
        }
    });
}
