<div align="center">
  <img src="assets/banner.png" alt="RustonTun — стеклянный баннер" width="100%" />
</div>

<p align="center">
  <a href="README.md">English</a> · <strong>Русский</strong>
</p>

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=Inter&weight=600&size=19&pause=1400&color=FFA476&center=true&vCenter=true&width=760&lines=%D0%A7%D0%B8%D1%81%D1%82%D1%8B%D0%B9%20Rust%3A%20%D0%BA%D0%BB%D0%B8%D0%B5%D0%BD%D1%82%20%D0%B8%20%D1%81%D0%B5%D1%80%D0%B2%D0%B5%D1%80%20%D1%82%D1%83%D0%BD%D0%BD%D0%B5%D0%BB%D1%8F.;VLESS%20REALITY%2C%20Vision%2C%20Hysteria2%2C%20Trojan%2C%20Shadowsocks.;%D0%9E%D0%B4%D0%B8%D0%BD%20exe.%20WebView2.%2018%20%D1%8F%D0%B7%D1%8B%D0%BA%D0%BE%D0%B2.;%D0%9E%D0%B4%D0%B8%D0%BD%20%D1%82%D1%83%D0%BD%D0%BD%D0%B5%D0%BB%D1%8C%20%E2%80%94%20%D0%B2%D0%B8%D0%B4%D0%B8%D0%BC%D1%8B%D0%B9%20%D1%80%D0%B5%D0%B7%D1%83%D0%BB%D1%8C%D1%82%D0%B0%D1%82." alt="Typing SVG" />
</p>

<p align="center">
  <a href="https://github.com/Mentetiq/rustontun/releases/latest"><img src="https://img.shields.io/badge/release-v0.1.0-252335?style=for-the-badge&logo=github&logoColor=FFA476" alt="Последний релиз" /></a>
  <img src="https://img.shields.io/badge/platform-Windows_%7C_Linux_%7C_macOS-252335?style=for-the-badge&logo=linux&logoColor=72D9FF" alt="Windows, Linux, macOS" />
  <img src="https://img.shields.io/badge/Rust-1.85+-252335?style=for-the-badge&logo=rust&logoColor=FFA476" alt="Rust 1.85+" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-252335?style=for-the-badge&logo=opensourceinitiative&logoColor=D7A1FF" alt="Лицензия MIT" /></a>
</p>

## { О проекте }

**RustonTun** — VPN/proxy-клиент и сервер на чистом Rust для Windows, Linux и macOS от [Mentetiq](https://github.com/Mentetiq): один нативный бинарник с собственным ядром туннелей (без бинарников Xray/sing-box и runtime-папок) и стеклянным интерфейсом на системном webview в тёплом стиле RustonOS.

- **Один файл для запуска** — вставил подписку или ссылку, выбрал сервер, нажал большую кнопку питания.
- **Подписки Happ / Remnawave работают из коробки** — Xray JSON с HWID-заголовками (`x-hwid`, данные устройства, совместимый user agent) и стабильным `device_id` на установку, плюс классические base64- и plain-списки ссылок.
- **Настоящие протоколы, без обёрток** — VLESS REALITY с `xtls-rprx-vision`, Trojan, Shadowsocks (AEAD и 2022) и Hysteria2 поверх QUIC с проверкой сертификата по отпечатку.
- **Устойчивость к нестабильным пулам провайдеров** — гонка адресов при подключении, запоминание рабочего IP, сквозной пинг с повтором, честный статус ошибки с причиной по наведению.
- **Интерфейс, который ощущается нативным** — плоское стеклянное окно без «окна в окне», 18 языков (включая RTL для арабского и персидского), перетаскиваемая боковая панель, настройки на четырёх вкладках.

## { Скриншоты }

<p align="center">
  <img src="assets/screenshot-main.png" alt="Главное окно RustonTun — подключено" width="100%" />
</p>

<p align="center">
  <img src="assets/screenshot-settings.png" alt="Настройки — Подключение" width="49%" />
  <img src="assets/screenshot-routing.png" alt="Настройки — Маршрутизация и правила" width="49%" />
</p>

## { Возможности }

| Раздел | Что умеет |
| :--- | :--- |
| **Протоколы** | VLESS (TCP/WS, TLS 1.3, REALITY с X25519MLKEM768, `xtls-rprx-vision`), Trojan, Shadowsocks AEAD / AEAD-2022, Hysteria2 (QUIC, Salamander, `pinSHA256`). Ссылки VMess разбираются и показываются, трафик через них не передаётся. |
| **Подписки** | HTTP(S), `file://` и локальные файлы; base64, обычные списки ссылок и **Xray JSON (Happ / Remnawave)**; заголовки `profile-title` и `subscription-userinfo`; автообновление каждые 1–24 ч; при сбое провайдера сохраняется последний удачный список серверов. |
| **Маршрутизация** | Режимы `Rules` / `Global` / `Direct` на лету; свои правила `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `DST-PORT`, `MATCH` с действиями `DIRECT`, `PROXY`, `BLOCK`; новые правила идут первыми; localhost и приватные IP идут напрямую (можно отключить). |
| **Обход DPI** | Фрагментация TLS ClientHello для прямых `CONNECT` с настраиваемой задержкой (1–250 мс), REALITY + Vision для самого туннеля, дополнительный список обхода WinINET. |
| **Сеть** | Сквозной замер задержки (реальный HTTP-ответ через сервер) с повтором; автовыбор самого быстрого рабочего сервера; автоподключение при запуске; автопинг каждые 30 с / 1 / 2 / 5 мин; гонка адресов при нескольких A-записях с запоминанием удачного IP. |
| **Интеграция с ОС** | Системный прокси с бэкапом и восстановлением: реестр WinINET в Windows (в процессе через `advapi32`/`wininet`, без `reg.exe`, PowerShell и дочерних процессов), `networksetup` в macOS, GNOME `gsettings` в Linux (в остальных DE — подсказка настроить прокси вручную). Автозапуск при входе: `HKCU\...\Run` в Windows, LaunchAgent plist в macOS, XDG autostart `.desktop` в Linux. Локальный смешанный SOCKS5 + HTTP прокси (по умолчанию `127.0.0.1:1080`, опционально прослушивание LAN). |
| **Интерфейс** | Один нативный бинарник со встроенными HTML/CSS/JS, отрисовка системным webview (WebView2 в Windows, WKWebView в macOS, WebKitGTK в Linux); плоское окно, 18 языков, RTL для арабского и персидского, перетаскиваемая боковая панель (влево/вправо), доступные с клавиатуры модалки и уведомления. |
| **Дополнительно** | `rtun.exe` — консольный клиент и локальная веб-панель/REST API; `rtund.exe` — отдельный сервер (VLESS, Trojan, Shadowsocks). |

## { Поддержка протоколов }

| Протокол / транспорт | Клиент (GUI / `rtun`) | Сервер `rtund` |
| :--- | :--- | :--- |
| VLESS TCP (none / TLS / REALITY) | ✅ | ✅ (none / TLS) |
| VLESS WS (none / TLS) | ✅ | ✅ |
| VLESS flow `xtls-rprx-vision` | ✅ | ✅ (принимает Vision) |
| Trojan TCP / WS (TLS) | ✅ | ✅ |
| Shadowsocks AEAD (3 шифра) | ✅ | ✅ |
| Shadowsocks AEAD-2022 (3 шифра) | ✅ | ✅ |
| Shadowsocks `none` / `plain` | ✅ | ✅ |
| Hysteria2 (QUIC) | ✅ (без UDP-релея и port hopping) | ❌ |
| VMess | ❌ (только разбор ссылок) | ❌ |
| gRPC / XHTTP / KCP / HTTP-заголовок Trojan | ❌ | ❌ |
| TUN-режим (весь системный трафик без прокси) | ❌ | — |
| UDP через SOCKS5 / VLESS UDP | ❌ | ❌ |
| Браузерный uTLS-отпечаток для REALITY | ⚠️ свой TLS 1.3 ClientHello (гибрид + X25519), не побайтно как Chrome | — |

## { Настройки }

Всё перечисленное реально работает и подключено к ядру; то, чего нет, честно помечено в интерфейсе как **Недоступно**.

| Вкладка | Что можно настроить |
| :--- | :--- |
| **Подключение** | Системный прокси · Автоподключение при запуске · Автопинг серверов и интервал (30 с / 1 / 2 / 5 мин) · Автообновление подписок (выкл / 1 / 3 / 6 / 12 / 24 ч) · Автовыбор · Порт локального прокси (1024–65535, со следующего запуска) · Разрешить подключения из LAN (`0.0.0.0`, со следующего запуска) · Доп. обход системного прокси |
| **Маршрутизация и правила** | `Rules` / `Global` / `Direct` · Обход локальных сетей · Список своих правил с проверкой парсером, добавление и удаление |
| **Обходы и DPI** | Фрагментация TLS · Задержка фрагментации 1–250 мс · TUN, раздельное туннелирование приложений и Fake DNS помечены как недоступные |
| **Интерфейс** | 18 языков · Запускать при входе в систему · О приложении/версия · Сбросить настройки (подписки, ссылки и серверы сохраняются) |

## { Скачать }

Актуальная сборка — в **[Releases](https://github.com/Mentetiq/rustontun/releases/latest)**:

- **Windows x64:** **`RustonTun.exe`** — портативный GUI-клиент (~8 МБ, один файл) и **`rustontun-0.1.0-windows-x64.zip`** (`RustonTun.exe`, `rtun.exe`, `rtund.exe`, README и примеры конфигов).
- **Linux x64:** **`rustontun-0.1.0-linux-x64.tar.gz`** — `RustonTun`, `rtun`, `rtund` и документация (сборка Ubuntu в CI; для запуска нужны GTK 3 и WebKitGTK 4.1).
- **macOS (Apple Silicon):** **`rustontun-0.1.0-macos-arm64.tar.gz`** — `RustonTun`, `rtun`, `rtund` и документация (сборка macOS arm64 в CI; для Intel Mac — сборка из исходников, см. ниже).

| Платформа | Что нужно для запуска | Данные приложения | Профиль WebView |
| :--- | :--- | :--- | :--- |
| Windows 10/11 x64 | WebView2 Runtime (есть в Windows 11 и актуальной Windows 10) | `%APPDATA%\RustonTun` | `%LOCALAPPDATA%\RustonTun\WebView2` |
| macOS 11+ | встроенный WKWebView | `~/Library/Application Support/RustonTun` | `~/Library/Caches/RustonTun/WebView` |
| Linux (X11/Wayland) | GTK 3 + WebKitGTK 4.1 (`libwebkit2gtk-4.1-0`) | `$XDG_CONFIG_HOME/RustonTun` или `~/.config/RustonTun` | `$XDG_CACHE_HOME/RustonTun/WebView` или `~/.cache/RustonTun/WebView` |

На всех платформах в папке данных лежат одни и те же файлы (`cache.json`, `prefs.json`, `device_id`, `system_proxy_backup.json`). Рядом с исполняемым файлом ничего не создаётся.

## { Сборка }

```powershell
# Windows
cargo build --release --bin RustonTun
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings

python scripts\gen-i18n.py        # assets/ui/i18n/*.json -> assets/ui/i18n.json
python scripts\gen-ui-assets.py   # fonts.css / flags.css (нужен Pillow)
```

```bash
# Debian / Ubuntu: пакеты разработки WebKitGTK + GTK, затем сборка
sudo apt install build-essential pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev
cargo build --release --bin RustonTun        # -> target/release/RustonTun

# macOS (Xcode command line tools + Rust toolchain)
cargo build --release --bin RustonTun        # -> target/release/RustonTun
```

Интерфейс — это `assets/ui/index.html`; `main.rs` вшивает HTML, шрифты, флаги и переводы через `include_str!`. После правки `scripts/banner.html` отрендерьте его 1200×380 с масштабом 2× в `assets/banner.png`.

## { Стек }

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
<summary><b>Структура репозитория</b></summary>

```
src/
  model.rs        протоколы, транспорты, безопасность, ServerConfig
  link.rs         разбор ссылок vless/trojan/ss/vmess/hysteria2 и Xray JSON-подписок
  config.rs       TOML-конфиги клиента/сервера, user agent, HWID/данные устройства
  autostart.rs    автозапуск при входе: HKCU Run (Windows), LaunchAgent (macOS), XDG .desktop (Linux)
  net.rs          адресация в стиле SOCKS, диал с гонкой адресов, релей
  route.rs        правила и режимы маршрутизации
  state.rs        серверы, подписки, выбор, трафик, пинг
  fetch.rs        HTTP-клиент подписок (HWID-заголовки), проверка внешнего IP
  tls.rs          клиентский/серверный TLS на rustls + ring
  system_proxy.rs системный прокси с бэкапом/восстановлением: WinINET (Windows), networksetup (macOS), gsettings (Linux)
  inbound/        локальный SOCKS5 + HTTP прокси, фрагментация TLS ClientHello
  proxy/          VLESS, Vision, REALITY, Trojan, Shadowsocks, Hysteria2, WebSocket
  server.rs       входящие rtund
  api.rs          локальный REST API + встроенная веб-панель rtun (same-origin)
  bin/rustontun/  GUI RustonTun.exe (backend.rs, flags.rs, main.rs)
  bin/rtun.rs     консольный клиент + веб-панель
  bin/rtund.rs    сервер
tests/e2e.rs      сквозные тесты по протоколам и транспортам
assets/           иконки, баннер, скриншоты, шрифты, флаги, UI, i18n
scripts/          проверки совместимости с Xray, генераторы UI/i18n, banner.html
```

</details>

## { Безопасность и ограничения }

- **Локальный API: без аутентификации, доступ из браузера только с того же origin.** Веб-панель/API `rtun` (`127.0.0.1:9090`) **не отправляет CORS-заголовки**, отклоняет чужие `Origin` / `Sec-Fetch-Site` и `Host`, не являющийся IP или `localhost` (защита от DNS rebinding), а для `POST` требует `Content-Type: application/json` — поэтому произвольные сайты не могут читать или менять состояние туннеля через браузер. Держите API привязанным к localhost и не выставляйте его в сеть; `rtun` предупреждает, если `api` указывает не на loopback.
- **Загрузка подписок защищена.** При cross-origin редиректах HWID/device-заголовки отбрасываются, редиректы HTTPS→HTTP запрещены, а некорректные chunked-ответы отклоняются без падения клиента.
- **У локального прокси нет аутентификации.** SOCKS5/HTTP по умолчанию слушает `127.0.0.1:1080`; включайте **Разрешить подключения из LAN** только в доверенных сетях.
- **Секреты хранятся в открытом виде, но с приватными правами.** `cache.json` (ссылки/токены подписок, UUID и пароли), `prefs.json` и `device_id` лежат в пользовательской папке данных (см. таблицу выше); на Unix создаваемые приложением файлы получают права `0600`, а папка данных GUI — `0700`. Ссылки с `allowInsecure=1` отключают проверку сертификата для этого сервера — предпочитайте TLS/REALITY или `pinSHA256` для Hysteria2.
- **Честные ограничения:** нет TUN-режима, раздельного туннелирования по приложениям и Fake DNS (в настройках помечены как недоступные); проксируется только TCP, UDP через SOCKS5 не поддерживается; VLESS/REALITY использует собственный TLS 1.3 ClientHello, а не побайтную имитацию браузера; у Hysteria2 нет UDP-релея и port hopping; узлы провайдера могут быть временно недоступны — такие серверы показываются с ошибкой и причиной, а не с фальшиво низким пингом.
- **Сторонние лицензии:** шрифты Onest и IBM Plex Mono — SIL OFL 1.1 (см. `assets/fonts/`); флаги — flagcdn.com; `vendor/mlkem-tls` — MIT OR Apache-2.0 (патч описан в `vendor/mlkem-tls/PATCH.md`); код проекта — MIT.

## { Ссылки }

- **Автор** — [Ярослав (synt2x)](https://github.com/synt2x)
- **Организация** — [@Mentetiq](https://github.com/Mentetiq)
- **Релизы** — [Mentetiq/rustontun/releases](https://github.com/Mentetiq/rustontun/releases)
- **English page** — [README.md](README.md)
- **Лицензия** — [MIT](LICENSE)

---

<p align="center">
  <sub>{ RustonTun · туннель на чистом Rust для RustonOS · маленькие инструменты, видимый результат. }</sub>
</p>
