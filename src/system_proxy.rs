//! System proxy management with backup/restore of previous settings.
//!
//! - **Windows**: WinINET via `advapi32` (registry) and `wininet` (refresh) —
//!   fully in-process, no `reg.exe` or child processes.
//! - **macOS**: `networksetup` (web/secure/socks proxy on every active service).
//! - **Linux**: GNOME `gsettings` (`org.gnome.system.proxy`); other desktops
//!   fall back to the manual-proxy hint in the UI.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[cfg(windows)]
const DEFAULT_BYPASS: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

#[cfg(windows)]
#[derive(Debug, Default, Serialize, Deserialize)]
struct ProxyBackup {
    enable: Option<u32>,
    server: Option<String>,
    override_: Option<String>,
}

pub fn is_supported() -> bool {
    if cfg!(windows) {
        true
    } else if cfg!(target_os = "macos") {
        cli_proxy::macos_supported()
    } else {
        cli_proxy::linux_supported()
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use anyhow::Context;
    use core::ffi::c_void;
    use std::sync::Mutex;

    /// Serializes enable/disable calls: disconnect and window shutdown may run concurrently.
    static PROXY_LOCK: Mutex<()> = Mutex::new(());

    type Hkey = *mut c_void;
    type Lstatus = i32;

    // ((HKEY)(ULONG_PTR)((LONG)0x80000001)) — sign-extended on 64-bit Windows.
    const HKEY_CURRENT_USER: Hkey = 0x8000_0001u32 as i32 as isize as Hkey;
    const SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    const KEY_SET_VALUE: u32 = 0x0002;
    const KEY_READ: u32 = 0x20019;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_DWORD: u32 = 4;
    const ERROR_SUCCESS: Lstatus = 0;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: Hkey,
            sub_key: *const u16,
            options: u32,
            sam_desired: u32,
            result: *mut Hkey,
        ) -> Lstatus;
        fn RegQueryValueExW(
            hkey: Hkey,
            value_name: *const u16,
            reserved: *mut u32,
            ty: *mut u32,
            data: *mut u8,
            cb_data: *mut u32,
        ) -> Lstatus;
        fn RegSetValueExW(
            hkey: Hkey,
            value_name: *const u16,
            reserved: u32,
            ty: u32,
            data: *const u8,
            cb_data: u32,
        ) -> Lstatus;
        fn RegDeleteValueW(hkey: Hkey, value_name: *const u16) -> Lstatus;
        fn RegCloseKey(hkey: Hkey) -> Lstatus;
    }

    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            h_internet: *mut c_void,
            dw_option: u32,
            lp_buffer: *mut c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Owned registry key handle; closed on drop.
    struct Key(Hkey);

    impl Drop for Key {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    fn open_key(access: u32) -> Result<Key> {
        let sub = wide(SUBKEY);
        let mut handle: Hkey = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, access, &mut handle) };
        if rc != ERROR_SUCCESS {
            anyhow::bail!("failed to open WinINET settings in the registry (code {rc})");
        }
        Ok(Key(handle))
    }

    fn query_raw(key: &Key, name: &str) -> Option<(u32, Vec<u8>)> {
        let value = wide(name);
        let mut ty = 0u32;
        let mut size = 0u32;
        let rc = unsafe {
            RegQueryValueExW(
                key.0,
                value.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                std::ptr::null_mut(),
                &mut size,
            )
        };
        if rc != ERROR_SUCCESS {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        if size > 0 {
            let rc = unsafe {
                RegQueryValueExW(
                    key.0,
                    value.as_ptr(),
                    std::ptr::null_mut(),
                    &mut ty,
                    buf.as_mut_ptr(),
                    &mut size,
                )
            };
            if rc != ERROR_SUCCESS {
                return None;
            }
            buf.truncate(size as usize);
        }
        Some((ty, buf))
    }

    fn query_dword(key: &Key, name: &str) -> Option<u32> {
        match query_raw(key, name) {
            Some((REG_DWORD, bytes)) if bytes.len() >= 4 => {
                Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            }
            _ => None,
        }
    }

    fn query_sz(key: &Key, name: &str) -> Option<String> {
        match query_raw(key, name) {
            Some((REG_SZ, bytes)) | Some((REG_EXPAND_SZ, bytes)) => {
                let units: Vec<u16> = bytes
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|&c| c != 0)
                    .collect();
                Some(String::from_utf16_lossy(&units))
            }
            _ => None,
        }
    }

    fn set_dword(key: &Key, name: &str, value: u32) -> Result<()> {
        let value_name = wide(name);
        let data = value.to_le_bytes();
        let rc = unsafe {
            RegSetValueExW(
                key.0,
                value_name.as_ptr(),
                0,
                REG_DWORD,
                data.as_ptr(),
                data.len() as u32,
            )
        };
        if rc != ERROR_SUCCESS {
            anyhow::bail!("RegSetValueExW({name}) failed with code {rc}");
        }
        Ok(())
    }

    fn set_sz(key: &Key, name: &str, value: &str) -> Result<()> {
        let value_name = wide(name);
        let data = wide(value);
        let rc = unsafe {
            RegSetValueExW(
                key.0,
                value_name.as_ptr(),
                0,
                REG_SZ,
                data.as_ptr() as *const u8,
                (data.len() * std::mem::size_of::<u16>()) as u32,
            )
        };
        if rc != ERROR_SUCCESS {
            anyhow::bail!("RegSetValueExW({name}) failed with code {rc}");
        }
        Ok(())
    }

    fn delete_value(key: &Key, name: &str) {
        let value_name = wide(name);
        // Missing value or missing key is fine: there is nothing to restore.
        let _ = unsafe { RegDeleteValueW(key.0, value_name.as_ptr()) };
    }

    /// Tell WinINET and the running Win32 apps that proxy settings changed.
    fn notify() {
        const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
        const INTERNET_OPTION_REFRESH: u32 = 37;
        unsafe {
            let _ = InternetSetOptionW(
                std::ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                std::ptr::null_mut(),
                0,
            );
            let _ = InternetSetOptionW(
                std::ptr::null_mut(),
                INTERNET_OPTION_REFRESH,
                std::ptr::null_mut(),
                0,
            );
        }
    }

    pub fn enable(backup_path: &Path, proxy_server: &str, bypass: Option<&str>) -> Result<()> {
        let _guard = PROXY_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let key = open_key(KEY_READ | KEY_SET_VALUE)?;
        if !backup_path.exists() {
            let backup = ProxyBackup {
                enable: query_dword(&key, "ProxyEnable"),
                server: query_sz(&key, "ProxyServer"),
                override_: query_sz(&key, "ProxyOverride"),
            };
            if let Some(parent) = backup_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let json = serde_json::to_vec_pretty(&backup)?;
            crate::fsutil::write_private(backup_path, &json)
                .with_context(|| format!("failed to save backup {}", backup_path.display()))?;
        }
        set_dword(&key, "ProxyEnable", 1)?;
        set_sz(&key, "ProxyServer", proxy_server)?;
        let bypass_val = match bypass {
            Some(extra) if !extra.trim().is_empty() => format!("{DEFAULT_BYPASS};{extra}"),
            _ => DEFAULT_BYPASS.to_string(),
        };
        set_sz(&key, "ProxyOverride", &bypass_val)?;
        notify();
        Ok(())
    }

    pub fn disable(backup_path: &Path) -> Result<()> {
        let _guard = PROXY_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let key = open_key(KEY_READ | KEY_SET_VALUE)?;
        let backup: ProxyBackup = match std::fs::read(backup_path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
            Err(_) => {
                // Nothing to restore; make sure the proxy is off if we can.
                let _ = set_dword(&key, "ProxyEnable", 0);
                notify();
                return Ok(());
            }
        };
        match backup.enable {
            Some(v) => set_dword(&key, "ProxyEnable", v)?,
            None => delete_value(&key, "ProxyEnable"),
        }
        match backup.server {
            Some(v) => set_sz(&key, "ProxyServer", &v)?,
            None => delete_value(&key, "ProxyServer"),
        }
        match backup.override_ {
            Some(v) => set_sz(&key, "ProxyOverride", &v)?,
            None => delete_value(&key, "ProxyOverride"),
        }
        let _ = std::fs::remove_file(backup_path);
        notify();
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn enable(_backup_path: &Path, _proxy_server: &str, _bypass: Option<&str>) -> Result<()> {
        anyhow::bail!("system proxy backend is not available on this platform")
    }

    pub fn disable(_backup_path: &Path) -> Result<()> {
        Ok(())
    }
}

/// Enable the system proxy. Windows uses the WinINET registry (in-process);
/// macOS uses `networksetup`, Linux uses GNOME `gsettings`.
pub fn enable(backup_path: &Path, proxy_server: &str, bypass: Option<&str>) -> Result<()> {
    if cfg!(windows) {
        imp::enable(backup_path, proxy_server, bypass)
    } else if cfg!(target_os = "macos") {
        cli_proxy::enable_macos(backup_path, proxy_server, bypass)
    } else {
        cli_proxy::enable_linux(backup_path, proxy_server, bypass)
    }
}

/// Restore the settings saved before `enable` (or turn the proxy off when no
/// backup exists).
pub fn disable(backup_path: &Path) -> Result<()> {
    if cfg!(windows) {
        imp::disable(backup_path)
    } else if cfg!(target_os = "macos") {
        cli_proxy::disable_macos(backup_path)
    } else {
        cli_proxy::disable_linux(backup_path)
    }
}

/// Cross-platform command-line backends (macOS `networksetup`, Linux GNOME
/// `gsettings`). The module is compiled on every platform so it stays
/// type-checked and unit-tested, but it is only invoked on Unix systems.
mod cli_proxy {
    use super::*;
    use anyhow::{anyhow, Context};
    use std::process::Command;
    use std::sync::{Mutex, OnceLock};

    static CLI_PROXY_LOCK: Mutex<()> = Mutex::new(());
    const NETWORKSETUP: &str = "/usr/sbin/networksetup";
    const GSETTINGS_SCHEMA: &str = "org.gnome.system.proxy";

    fn run(program: &str, args: &[&str]) -> Result<String> {
        let out = Command::new(program)
            .args(args)
            .output()
            .with_context(|| format!("failed to run {program}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            anyhow::bail!(
                "{program} {} failed: {detail}",
                args.first().copied().unwrap_or("")
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    fn split_server(proxy_server: &str) -> Result<(String, u16)> {
        let (host, port) = proxy_server
            .rsplit_once(':')
            .ok_or_else(|| anyhow!("invalid proxy address “{proxy_server}”"))?;
        let port: u16 = port.parse().context("invalid proxy port")?;
        Ok((host.trim_matches(['[', ']']).to_string(), port))
    }

    /// Split the optional extra bypass list into normalized entries.
    fn bypass_entries(bypass: Option<&str>) -> Vec<String> {
        bypass
            .unwrap_or("")
            .split([',', ';', ' ', '\t', '\n', '\r'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()
    }

    fn gvariant_string_array(items: &[String]) -> String {
        let quoted: Vec<String> = items
            .iter()
            .map(|s| format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'")))
            .collect();
        format!("[{}]", quoted.join(", "))
    }

    // ------------------------------ Linux / GNOME ------------------------------

    pub fn linux_supported() -> bool {
        static SUPPORTED: OnceLock<bool> = OnceLock::new();
        *SUPPORTED.get_or_init(|| {
            Command::new("gsettings")
                .arg("list-schemas")
                .output()
                .map(|out| {
                    out.status.success()
                        && String::from_utf8_lossy(&out.stdout)
                            .lines()
                            .any(|line| line.trim() == GSETTINGS_SCHEMA)
                })
                .unwrap_or(false)
        })
    }

    const GSETTINGS_KEYS: &[(&str, &str)] = &[
        (GSETTINGS_SCHEMA, "mode"),
        ("org.gnome.system.proxy.http", "host"),
        ("org.gnome.system.proxy.http", "port"),
        ("org.gnome.system.proxy.https", "host"),
        ("org.gnome.system.proxy.https", "port"),
        ("org.gnome.system.proxy.socks", "host"),
        ("org.gnome.system.proxy.socks", "port"),
        (GSETTINGS_SCHEMA, "ignore-hosts"),
    ];

    #[derive(Debug, Default, Serialize, Deserialize)]
    struct GsettingsBackup {
        entries: Vec<(String, String, String)>,
    }

    fn gsettings_get(schema: &str, key: &str) -> Result<String> {
        run("gsettings", &["get", schema, key])
    }

    fn gsettings_set(schema: &str, key: &str, value: &str) -> Result<()> {
        run("gsettings", &["set", schema, key, value]).map(|_| ())
    }

    fn linux_ignore_hosts(bypass: Option<&str>) -> String {
        let mut hosts = vec![
            "localhost".to_string(),
            "127.0.0.0/8".to_string(),
            "10.0.0.0/8".to_string(),
            "172.16.0.0/12".to_string(),
            "192.168.0.0/16".to_string(),
            "::1".to_string(),
        ];
        for entry in bypass_entries(bypass) {
            if !hosts.iter().any(|h| h.eq_ignore_ascii_case(&entry)) {
                hosts.push(entry);
            }
        }
        gvariant_string_array(&hosts)
    }

    pub fn enable_linux(
        backup_path: &Path,
        proxy_server: &str,
        bypass: Option<&str>,
    ) -> Result<()> {
        let _guard = CLI_PROXY_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        if !linux_supported() {
            anyhow::bail!("GNOME proxy settings (gsettings) are not available");
        }
        let (host, port) = split_server(proxy_server)?;
        if !backup_path.exists() {
            let mut entries = Vec::new();
            for (schema, key) in GSETTINGS_KEYS {
                if let Ok(value) = gsettings_get(schema, key) {
                    entries.push(((*schema).to_string(), (*key).to_string(), value));
                }
            }
            if let Some(parent) = backup_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let json = serde_json::to_vec_pretty(&GsettingsBackup { entries })?;
            crate::fsutil::write_private(backup_path, &json)
                .with_context(|| format!("failed to save backup {}", backup_path.display()))?;
        }
        let port_s = port.to_string();
        for schema in [
            "org.gnome.system.proxy.http",
            "org.gnome.system.proxy.https",
            "org.gnome.system.proxy.socks",
        ] {
            gsettings_set(schema, "host", &host)?;
            gsettings_set(schema, "port", &port_s)?;
        }
        gsettings_set(
            GSETTINGS_SCHEMA,
            "ignore-hosts",
            &linux_ignore_hosts(bypass),
        )?;
        gsettings_set(GSETTINGS_SCHEMA, "mode", "manual")?;
        Ok(())
    }

    pub fn disable_linux(backup_path: &Path) -> Result<()> {
        let _guard = CLI_PROXY_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        if !linux_supported() {
            return Ok(());
        }
        let Ok(bytes) = std::fs::read(backup_path) else {
            // No backup: best effort, leave manual mode so traffic is not blackholed.
            let _ = gsettings_set(GSETTINGS_SCHEMA, "mode", "none");
            return Ok(());
        };
        let backup: GsettingsBackup = serde_json::from_slice(&bytes).unwrap_or_default();
        let mut last_err: Option<anyhow::Error> = None;
        for (schema, key, value) in &backup.entries {
            if key == "mode" {
                continue;
            }
            if let Err(e) = gsettings_set(schema, key, value) {
                last_err = Some(e);
            }
        }
        if let Some((_, _, mode)) = backup
            .entries
            .iter()
            .find(|(schema, key, _)| schema == GSETTINGS_SCHEMA && key == "mode")
        {
            if let Err(e) = gsettings_set(GSETTINGS_SCHEMA, "mode", mode) {
                last_err = Some(e);
            }
        } else {
            let _ = gsettings_set(GSETTINGS_SCHEMA, "mode", "none");
        }
        let _ = std::fs::remove_file(backup_path);
        match last_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    // --------------------------------- macOS ---------------------------------

    pub fn macos_supported() -> bool {
        static SUPPORTED: OnceLock<bool> = OnceLock::new();
        *SUPPORTED.get_or_init(|| Path::new(NETWORKSETUP).is_file())
    }

    #[derive(Debug, Default, Serialize, Deserialize)]
    struct MacProxyState {
        enabled: bool,
        server: String,
        port: u16,
    }

    #[derive(Debug, Default, Serialize, Deserialize)]
    struct MacBackup {
        services: Vec<MacServiceBackup>,
    }

    #[derive(Debug, Default, Serialize, Deserialize)]
    struct MacServiceBackup {
        service: String,
        web: MacProxyState,
        secure: MacProxyState,
        socks: MacProxyState,
        bypass: Vec<String>,
    }

    fn parse_networksetup_proxy(text: &str) -> MacProxyState {
        let mut state = MacProxyState::default();
        for line in text.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match key.trim().to_ascii_lowercase().as_str() {
                "enabled" => state.enabled = value == "1",
                "server" => state.server = value.to_string(),
                "port" => state.port = value.parse().unwrap_or(0),
                _ => {}
            }
        }
        state
    }

    fn parse_mac_bypass(text: &str) -> Vec<String> {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.to_ascii_lowercase().starts_with("there aren"))
            .map(String::from)
            .collect()
    }

    fn macos_services() -> Result<Vec<String>> {
        let out = run(NETWORKSETUP, &["-listallnetworkservices"])?;
        Ok(out
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('*'))
            .map(String::from)
            .collect())
    }

    fn networksetup_proxy(flag: &str, service: &str) -> MacProxyState {
        parse_networksetup_proxy(&run(NETWORKSETUP, &[flag, service]).unwrap_or_default())
    }

    fn restore_mac_proxy(
        service: &str,
        set_flag: &str,
        state_flag: &str,
        state: &MacProxyState,
    ) -> Result<()> {
        if state.enabled && !state.server.is_empty() && state.server != "0.0.0.0" && state.port > 0
        {
            let port = state.port.to_string();
            let args: [&str; 4] = [set_flag, service, &state.server, &port];
            run(NETWORKSETUP, &args)?;
            run(NETWORKSETUP, &[state_flag, service, "on"])?;
        } else {
            run(NETWORKSETUP, &[state_flag, service, "off"])?;
        }
        Ok(())
    }

    fn macos_bypass_hosts(bypass: Option<&str>) -> Vec<String> {
        let mut hosts = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "*.local".to_string(),
            "169.254.0.0/16".to_string(),
        ];
        for entry in bypass_entries(bypass) {
            if !hosts.iter().any(|h| h.eq_ignore_ascii_case(&entry)) {
                hosts.push(entry);
            }
        }
        hosts
    }

    pub fn enable_macos(
        backup_path: &Path,
        proxy_server: &str,
        bypass: Option<&str>,
    ) -> Result<()> {
        let _guard = CLI_PROXY_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        if !macos_supported() {
            anyhow::bail!("networksetup is not available on this system");
        }
        let (host, port) = split_server(proxy_server)?;
        let services = macos_services()?;
        if services.is_empty() {
            anyhow::bail!("no active network services found");
        }
        if !backup_path.exists() {
            let mut backups = Vec::new();
            for service in &services {
                backups.push(MacServiceBackup {
                    service: service.clone(),
                    web: networksetup_proxy("-getwebproxy", service),
                    secure: networksetup_proxy("-getsecurewebproxy", service),
                    socks: networksetup_proxy("-getsocksfirewallproxy", service),
                    bypass: parse_mac_bypass(
                        &run(NETWORKSETUP, &["-getproxybypassdomains", service])
                            .unwrap_or_default(),
                    ),
                });
            }
            if let Some(parent) = backup_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let json = serde_json::to_vec_pretty(&MacBackup { services: backups })?;
            crate::fsutil::write_private(backup_path, &json)
                .with_context(|| format!("failed to save backup {}", backup_path.display()))?;
        }
        let port_s = port.to_string();
        let bypass_hosts = macos_bypass_hosts(bypass);
        for service in &services {
            run(NETWORKSETUP, &["-setwebproxy", service, &host, &port_s])?;
            run(NETWORKSETUP, &["-setwebproxystate", service, "on"])?;
            run(
                NETWORKSETUP,
                &["-setsecurewebproxy", service, &host, &port_s],
            )?;
            run(NETWORKSETUP, &["-setsecurewebproxystate", service, "on"])?;
            run(
                NETWORKSETUP,
                &["-setsocksfirewallproxy", service, &host, &port_s],
            )?;
            run(
                NETWORKSETUP,
                &["-setsocksfirewallproxystate", service, "on"],
            )?;
            let mut args: Vec<&str> = vec!["-setproxybypassdomains", service];
            args.extend(bypass_hosts.iter().map(String::as_str));
            // Bypass domains are cosmetic; never fail the whole toggle on them.
            let _ = run(NETWORKSETUP, &args);
        }
        Ok(())
    }

    pub fn disable_macos(backup_path: &Path) -> Result<()> {
        let _guard = CLI_PROXY_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        if !macos_supported() {
            return Ok(());
        }
        let Ok(bytes) = std::fs::read(backup_path) else {
            if let Ok(services) = macos_services() {
                for service in services {
                    let _ = run(NETWORKSETUP, &["-setwebproxystate", &service, "off"]);
                    let _ = run(NETWORKSETUP, &["-setsecurewebproxystate", &service, "off"]);
                    let _ = run(
                        NETWORKSETUP,
                        &["-setsocksfirewallproxystate", &service, "off"],
                    );
                }
            }
            return Ok(());
        };
        let backup: MacBackup = serde_json::from_slice(&bytes).unwrap_or_default();
        let mut last_err: Option<anyhow::Error> = None;
        for svc in &backup.services {
            for (set_flag, state_flag, state) in [
                ("-setwebproxy", "-setwebproxystate", &svc.web),
                ("-setsecurewebproxy", "-setsecurewebproxystate", &svc.secure),
                (
                    "-setsocksfirewallproxy",
                    "-setsocksfirewallproxystate",
                    &svc.socks,
                ),
            ] {
                if let Err(e) = restore_mac_proxy(&svc.service, set_flag, state_flag, state) {
                    last_err = Some(e);
                }
            }
            if !svc.bypass.is_empty() {
                let mut args: Vec<&str> = vec!["-setproxybypassdomains", &svc.service];
                args.extend(svc.bypass.iter().map(String::as_str));
                let _ = run(NETWORKSETUP, &args);
            }
        }
        let _ = std::fs::remove_file(backup_path);
        match last_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn splits_proxy_server() {
            assert_eq!(
                split_server("127.0.0.1:1080").unwrap(),
                ("127.0.0.1".to_string(), 1080)
            );
            assert_eq!(
                split_server("[::1]:1081").unwrap(),
                ("::1".to_string(), 1081)
            );
            assert!(split_server("bad").is_err());
        }

        #[test]
        fn normalizes_bypass_lists() {
            assert_eq!(
                bypass_entries(Some("foo.bar, *.local; 10.*  localhost")),
                vec!["foo.bar", "*.local", "10.*", "localhost"]
            );
            assert!(bypass_entries(None).is_empty());
        }

        #[test]
        fn formats_gvariant_string_array() {
            assert_eq!(
                gvariant_string_array(&["localhost".into(), "o'k".into(), "a\\b".into()]),
                "['localhost', 'o\\'k', 'a\\\\b']"
            );
            assert!(linux_ignore_hosts(Some("foo.bar")).contains("'foo.bar'"));
        }

        #[test]
        fn parses_networksetup_proxy_output() {
            let text = "Enabled: 1\nServer: 10.0.0.1\nPort: 3128\nAuthenticated: 0\n";
            let st = parse_networksetup_proxy(text);
            assert!(st.enabled);
            assert_eq!(st.server, "10.0.0.1");
            assert_eq!(st.port, 3128);
            let off = parse_networksetup_proxy("Enabled: 0\nServer: 0.0.0.0\nPort: 0\n");
            assert!(!off.enabled);
            assert_eq!(off.port, 0);
        }

        #[test]
        fn parses_macos_bypass_list() {
            assert_eq!(
                parse_mac_bypass("*.local\n169.254.0.0/16\n"),
                vec!["*.local", "169.254.0.0/16"]
            );
            assert!(parse_mac_bypass("There aren't any bypass domains set on Wi-Fi.\n").is_empty());
        }
    }
}

/// Build the `host:port` value for the WinINET `ProxyServer` setting.
pub fn proxy_server_value(listen_host_port: &str) -> String {
    // WinINET accepts `host:port` and treats it as an HTTP proxy.
    listen_host_port
        .replace("0.0.0.0:", "127.0.0.1:")
        .replace("[::]:", "127.0.0.1:")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_server_value_maps_wildcard_binds() {
        assert_eq!(proxy_server_value("127.0.0.1:1080"), "127.0.0.1:1080");
        assert_eq!(proxy_server_value("0.0.0.0:1081"), "127.0.0.1:1081");
        assert_eq!(proxy_server_value("[::]:1082"), "127.0.0.1:1082");
    }
}
