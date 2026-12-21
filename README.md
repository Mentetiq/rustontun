<div align="center">
  <img src="assets/banner.png" alt="RustonTun — glass banner" width="100%" />
</div>

<p align="center">
  <strong>English</strong> · <a href="README.ru.md">Русский</a>
</p>

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=Inter&weight=600&size=19&pause=1400&color=FFA476&center=true&vCenter=true&width=760&lines=Pure-Rust%20tunnel%20client%20and%20server.;VLESS%20REALITY%2C%20Vision%2C%20Hysteria2%2C%20Trojan%2C%20Shadowsocks.;One%20exe.%20WebView2%20UI.%2018%20languages.;One%20tunnel%2C%20visible%20results." alt="Typing SVG" />
</p>

<p align="center">
  <a href="https://github.com/Mentetiq/rustontun/releases/latest"><img src="https://img.shields.io/badge/release-v0.1.0-252335?style=for-the-badge&logo=github&logoColor=FFA476" alt="Latest release" /></a>
  <img src="https://img.shields.io/badge/platform-Windows_%7C_Linux_%7C_macOS-252335?style=for-the-badge&logo=linux&logoColor=72D9FF" alt="Windows, Linux, macOS" />
  <img src="https://img.shields.io/badge/Rust-1.85+-252335?style=for-the-badge&logo=rust&logoColor=FFA476" alt="Rust 1.85+" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-252335?style=for-the-badge&logo=opensourceinitiative&logoColor=D7A1FF" alt="MIT License" /></a>
</p>

## { About }

**RustonTun** is a pure-Rust VPN/proxy client and server for Windows, Linux and macOS from [Mentetiq](https://github.com/Mentetiq): a single native binary with its own tunnel core (no Xray/sing-box binaries, no runtime folders) and a glassy webview interface in the warm RustonOS style.

- **One file to run** — paste a subscription or a share link, pick a server, press the big power button.
- **Happ / Remnawave subscriptions just work** — Xray JSON payloads with HWID headers (`x-hwid`, device info, compatible user agent) and a stable per-install `device_id`, plus the classic base64 and plain link lists.
- **Real protocols, no wrappers** — VLESS REALITY with `xtls-rprx-vision`, Trojan, Shadowsocks (AEAD and 2022) and Hysteria2 over QUIC with certificate pinning.
- **Built for flaky provider pools** — multi-address dial racing, remembered working IPs, end-to-end ping with retry, honest error badges with the exact reason on hover.
- **A UI that feels native** — flat glass shell without a window-in-a-window, 18 languages including RTL Arabic and Persian, draggable sidebar, four-tab settings page.

## { Screenshots }

<p align="center">
  <img src="assets/screenshot-main.png" alt="RustonTun main window — connected" width="100%" />
</p>

<p align="center">
  <img src="assets/screenshot-settings.png" alt="Settings — Connection" width="49%" />
  <img src="assets/screenshot-routing.png" alt="Settings — Routing & rules" width="49%" />
</p>

## { Features }

| Area | What it does |
| :--- | :--- |
| **Protocols** | VLESS (TCP/WS, TLS 1.3, REALITY with X25519MLKEM768, `xtls-rprx-vision`), Trojan, Shadowsocks AEAD / AEAD-2022, Hysteria2 (QUIC, Salamander, `pinSHA256`). VMess links are parsed and shown, traffic is not carried. |
| **Subscriptions** | HTTP(S), `file://` and local files; base64, plain link lists and **Happ / Remnawave Xray JSON**; `profile-title` and `subscription-userinfo` headers; auto-refresh every 1–24 h; last good server list is kept when a provider fails. |
| **Routing** | `Rules` / `Global` / `Direct` switched live; custom rules `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `DST-PORT`, `MATCH` with `DIRECT`, `PROXY`, `BLOCK`; new rules go first; localhost/private IPs bypass the tunnel (toggleable). |
| **DPI bypass** | TLS ClientHello fragmentation for direct `CONNECT` with configurable delay (1–250 ms), REALITY + Vision for the tunnel itself, extra WinINET bypass list. |
| **Connectivity** | End-to-end latency probe (real HTTP answer through the server) with one retry; auto-select the lowest working ping; auto-connect on launch; auto-ping every 30 s / 1 / 2 / 5 min; address racing across multi-A domains with the winning IP remembered. |
| **Desktop integration** | System proxy with backup and restore: WinINET registry on Windows (in-process via `advapi32`/`wininet`, no `reg.exe`, PowerShell or child processes), `networksetup` on macOS, GNOME `gsettings` on Linux (manual-proxy hint on other desktops). Start at login: `HKCU\...\Run` on Windows, LaunchAgent plist on macOS, XDG autostart `.desktop` on Linux. Local mixed SOCKS5 + HTTP proxy (default `127.0.0.1:1080`, optional LAN listening). |
| **Interface** | Single native binary with embedded HTML/CSS/JS rendered by the system webview (WebView2 on Windows, WKWebView on macOS, WebKitGTK on Linux); flat shell, 18 languages, RTL for Arabic and Persian, draggable sidebar (left/right), keyboard-accessible modals and toasts. |
| **Extras** | `rtun.exe` — CLI client and local web dashboard/REST API; `rtund.exe` — standalone server (VLESS, Trojan, Shadowsocks inbounds). |

## { Protocol support }

| Protocol / transport | Client (GUI / `rtun`) | Server `rtund` |
| :--- | :--- | :--- |
| VLESS TCP (none / TLS / REALITY) | ✅ | ✅ (none / TLS) |
| VLESS WS (none / TLS) | ✅ | ✅ |
| VLESS flow `xtls-rprx-vision` | ✅ | ✅ (accepts Vision) |
| Trojan TCP / WS (TLS) | ✅ | ✅ |
| Shadowsocks AEAD (3 ciphers) | ✅ | ✅ |
| Shadowsocks AEAD-2022 (3 ciphers) | ✅ | ✅ |
| Shadowsocks `none` / `plain` | ✅ | ✅ |
| Hysteria2 (QUIC) | ✅ (no UDP relay / port hopping) | ❌ |
| VMess | ❌ (link parsing only) | ❌ |
| gRPC / XHTTP / KCP / HTTP-header Trojan | ❌ | ❌ |
| TUN mode (all system traffic without a proxy) | ❌ | — |
| UDP over SOCKS5 / VLESS UDP | ❌ | ❌ |
| Browser-grade uTLS fingerprint for REALITY | ⚠️ own TLS 1.3 ClientHello (hybrid + X25519), not byte-identical to Chrome | — |

## { Settings }

Everything below is real and wired to the core; options that are not implemented are shown in the UI with an honest **Unavailable** badge.

| Tab | What you can tune |
| :--- | :--- |
| **Connection** | System proxy · Auto-connect on launch · Auto-ping servers and interval (30 s / 1 / 2 / 5 min) · Auto-refresh subscriptions (off / 1 / 3 / 6 / 12 / 24 h) · Auto-select · Local proxy port (1024–65535, next launch) · Allow LAN connections (`0.0.0.0`, next launch) · Extra system-proxy bypass |
| **Routing & rules** | `Rules` / `Global` / `Direct` · Bypass local networks · Custom rules list with parser validation, add/remove |
| **Bypass & DPI** | TLS fragmentation · Fragment delay 1–250 ms · TUN, per-app split tunnelling and Fake DNS are marked as unavailable |
| **Interface** | 18 languages · Start at login · About/version · Reset settings (keeps subscriptions, links and servers) |

## { Download }

Grab the latest build from **[Releases](https://github.com/Mentetiq/rustontun/releases/latest)**:

- **Windows x64:** **`RustonTun.exe`** — portable GUI client (~8 MB, one file) and **`rustontun-0.1.0-windows-x64.zip`** (`RustonTun.exe`, `rtun.exe`, `rtund.exe`, READMEs and example configs).
- **Linux x64:** **`rustontun-0.1.0-linux-x64.tar.gz`** — `RustonTun`, `rtun`, `rtund` and docs (built on Ubuntu in CI; needs GTK 3 + WebKitGTK 4.1 at runtime).
- **macOS (Apple Silicon):** **`rustontun-0.1.0-macos-arm64.tar.gz`** — `RustonTun`, `rtun`, `rtund` and docs (built on macOS arm64 in CI; Intel Macs: build from source, see below).

| Platform | Runtime requirement | App data | WebView profile |
| :--- | :--- | :--- | :--- |
| Windows 10/11 x64 | WebView2 Runtime (ships with Windows 11 / current Windows 10) | `%APPDATA%\RustonTun` | `%LOCALAPPDATA%\RustonTun\WebView2` |
| macOS 11+ | built-in WKWebView | `~/Library/Application Support/RustonTun` | `~/Library/Caches/RustonTun/WebView` |
| Linux (X11/Wayland) | GTK 3 + WebKitGTK 4.1 (`libwebkit2gtk-4.1-0`) | `$XDG_CONFIG_HOME/RustonTun` or `~/.config/RustonTun` | `$XDG_CACHE_HOME/RustonTun/WebView` or `~/.cache/RustonTun/WebView` |

On every platform the same files live in the app data folder (`cache.json`, `prefs.json`, `device_id`, `system_proxy_backup.json`). Nothing is written next to the executable.

## { Build }

```powershell
# Windows
cargo build --release --bin RustonTun
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings

python scripts\gen-i18n.py        # assets/ui/i18n/*.json -> assets/ui/i18n.json
python scripts\gen-ui-assets.py   # fonts.css / flags.css (needs Pillow)
```

```bash
# Debian / Ubuntu: WebKitGTK + GTK development packages, then build
sudo apt install build-essential pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev
cargo build --release --bin RustonTun        # -> target/release/RustonTun

# macOS (Xcode command line tools + Rust toolchain)
cargo build --release --bin RustonTun        # -> target/release/RustonTun
```

The interface is `assets/ui/index.html`; `main.rs` embeds HTML, fonts, flags and translations with `include_str!`. After editing `scripts/banner.html`, render it at 1200×380 with a 2× device scale into `assets/banner.png`.

## { Stack }

<p align="center">
  <img src="https://img.shields.io/badge/Rust-252335?style=for-the-badge&logo=rust&logoColor=FFA476" alt="Rust" />
  <img src="https://img.shields.io/badge/Tokio-252335?style=for-the-badge&logoColor=FFD27D" alt="Tokio" />
  <img src="https://img.shields.io/badge/rustls-252335?style=for-the-badge&logoColor=72DFAA" alt="rustls" />
  <img src="https://img.shields.io/badge/WebView2-252335?style=for-the-badge&logo=microsoftedge&logoColor=72DFAA" alt="WebView2" />
  <br />
  <img src="https://img.shields.io/badge/HTML-252335?style=for-the-badge&logo=html5&logoColor=FF8A5B" alt="HTML" />
  <img src="https://img.shields.io/badge/CSS-252335?style=for-the-badge&logo=css&logoColor=D7A1FF" alt="CSS" />
  <img src="https://img.shields.io/badge/Windows_API-252335?style=for-the-badge&logo=windows&logoColor=72D9FF" alt="Windows API" />
</p>

<details>
<summary><b>Repository layout</b></summary>

```
src/
  model.rs        protocols, transports, security layers, ServerConfig
  link.rs         vless/trojan/ss/vmess/hysteria2 links, Xray JSON subscriptions
  config.rs       TOML client/server config, user agent, HWID/device fields
  autostart.rs    autostart at login: HKCU Run (Windows), LaunchAgent (macOS), XDG .desktop (Linux)
  net.rs          SOCKS-style addressing, dialing with address racing, relay
  route.rs        routing rules and modes
  state.rs        servers, subscriptions, selection, traffic, ping
  fetch.rs        subscription HTTP client (HWID headers), external IP check
  tls.rs          rustls + ring client/server TLS
  system_proxy.rs system proxy with backup/restore: WinINET (Windows), networksetup (macOS), gsettings (Linux)
  inbound/        local SOCKS5 + HTTP proxy, TLS ClientHello fragmentation
  proxy/          VLESS, Vision, REALITY, Trojan, Shadowsocks, Hysteria2, WebSocket
  server.rs       rtund inbounds
  api.rs          local REST API + embedded web dashboard for rtun (same-origin)
  bin/rustontun/  RustonTun.exe GUI (backend.rs, flags.rs, main.rs)
  bin/rtun.rs     CLI client + web dashboard
  bin/rtund.rs    server daemon
tests/e2e.rs      end-to-end tests across protocols/transports
assets/           icons, banner, screenshots, fonts, flags, UI, i18n
scripts/          Xray interop checks, UI/i18n generators, banner.html
```

</details>

## { Security & limits }

- **Local API: no authentication, same-origin browser access only.** The `rtun` dashboard/API (`127.0.0.1:9090`) sends **no CORS headers**, rejects foreign `Origin` / `Sec-Fetch-Site` and non-IP, non-`localhost` `Host` headers (DNS rebinding), and requires `Content-Type: application/json` for `POST` requests — so arbitrary websites cannot read or change tunnel state through your browser. Keep it bound to localhost and never expose it to the network; `rtun` warns when `api` is not a loopback address.
- **Subscription fetches are hardened.** Cross-origin redirects drop HWID/device headers, HTTPS→HTTP redirects are refused, and malformed chunked responses are rejected instead of crashing the client.
- **Local proxy has no authentication.** SOCKS5/HTTP listens on `127.0.0.1:1080` by default; enable **Allow LAN connections** only on networks you trust.
- **Secrets are stored in clear text, but private on disk.** `cache.json` (subscription URLs/tokens, UUIDs and passwords), `prefs.json` and `device_id` live under the per-user data directory listed above; files created by the app get mode `0600` on Unix and the GUI data directory is `0700`. Links with `allowInsecure=1` disable certificate validation for that server — prefer TLS/REALITY or `pinSHA256` for Hysteria2.
- **Honest limitations:** no TUN mode, per-app split tunnelling or Fake DNS (shown as unavailable in settings); TCP proxying only, no UDP over SOCKS5; VLESS/REALITY uses its own TLS 1.3 ClientHello rather than a byte-identical browser fingerprint; Hysteria2 has no UDP relay or port hopping; provider nodes can be temporarily dead — such servers are shown with an error badge and reason instead of a fake low ping.
- **Third-party licenses:** Onest and IBM Plex Mono fonts — SIL OFL 1.1 (see `assets/fonts/`); flags — flagcdn.com; `vendor/mlkem-tls` — MIT OR Apache-2.0 (patch noted in `vendor/mlkem-tls/PATCH.md`); project code — MIT.

## { Links }

- **Author** — [Yaroslav (synt2x)](https://github.com/synt2x)
- **Organization** — [@Mentetiq](https://github.com/Mentetiq)
- **Releases** — [Mentetiq/rustontun/releases](https://github.com/Mentetiq/rustontun/releases)
- **Русская страница** — [README.ru.md](README.ru.md)
- **License** — [MIT](LICENSE)

---

<p align="center">
  <sub>{ RustonTun · pure-Rust tunnel for RustonOS · small tools, visible results. }</sub>
</p>
