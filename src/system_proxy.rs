//! Windows system proxy (WinINET) management with backup/restore of previous settings.
//!
//! Everything is done in-process through `advapi32` (registry) and `wininet`
//! (settings refresh): the GUI never spawns `reg.exe`, PowerShell, cmd or any
//! other child process when the system proxy is toggled.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

const DEFAULT_BYPASS: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

#[derive(Debug, Default, Serialize, Deserialize)]
struct ProxyBackup {
    enable: Option<u32>,
    server: Option<String>,
    override_: Option<String>,
}

pub fn is_supported() -> bool {
    cfg!(windows)
}

#[cfg(windows)]
mod imp {
    use super::*;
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
            std::fs::write(backup_path, json)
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
        anyhow::bail!("system proxy is supported on Windows only")
    }

    pub fn disable(_backup_path: &Path) -> Result<()> {
        Ok(())
    }
}

pub use imp::{disable, enable};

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
