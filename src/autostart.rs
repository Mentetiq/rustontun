//! Run-at-login entry:
//! - Windows: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` via `advapi32`
//!   (no `reg.exe` or child processes);
//! - macOS: `~/Library/LaunchAgents/com.mentetiq.rustontun.plist`;
//! - Linux: `~/.config/autostart/rustontun.desktop` (XDG autostart).

use anyhow::Result;
use std::path::Path;

pub fn is_supported() -> bool {
    true
}

#[cfg(windows)]
mod imp {
    use super::*;
    use core::ffi::c_void;

    type Hkey = *mut c_void;
    type Lstatus = i32;

    // ((HKEY)(ULONG_PTR)((LONG)0x80000001)) — sign-extended on 64-bit Windows.
    const HKEY_CURRENT_USER: Hkey = 0x8000_0001u32 as i32 as isize as Hkey;
    const SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const VALUE_NAME: &str = "RustonTun";
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_SZ: u32 = 1;
    const ERROR_SUCCESS: Lstatus = 0;
    const ERROR_FILE_NOT_FOUND: Lstatus = 2;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: Hkey,
            sub_key: *const u16,
            options: u32,
            sam_desired: u32,
            result: *mut Hkey,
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

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn set_enabled(enabled: bool, exe: &Path) -> Result<()> {
        let mut key: Hkey = std::ptr::null_mut();
        let sub = wide(SUBKEY);
        let rc =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_SET_VALUE, &mut key) };
        if rc != ERROR_SUCCESS {
            anyhow::bail!("cannot open the Run registry key (error {rc})");
        }
        let name = wide(VALUE_NAME);
        let res = unsafe {
            if enabled {
                let quoted = format!("\"{}\"", exe.display());
                let data = wide(&quoted);
                let bytes = u32::try_from(data.len() * 2).unwrap_or(u32::MAX);
                RegSetValueExW(
                    key,
                    name.as_ptr(),
                    0,
                    REG_SZ,
                    data.as_ptr() as *const u8,
                    bytes,
                )
            } else {
                let rc = RegDeleteValueW(key, name.as_ptr());
                if rc == ERROR_FILE_NOT_FOUND {
                    ERROR_SUCCESS
                } else {
                    rc
                }
            }
        };
        unsafe {
            RegCloseKey(key);
        }
        if res != ERROR_SUCCESS {
            anyhow::bail!("cannot update the Run registry value (error {res})");
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn set_enabled(_enabled: bool, _exe: &Path) -> Result<()> {
        anyhow::bail!("autostart backend is not available on this platform")
    }
}

/// Enable or disable autostart for the current executable.
pub fn set_enabled(enabled: bool, exe: &Path) -> Result<()> {
    if cfg!(windows) {
        imp::set_enabled(enabled, exe)
    } else if cfg!(target_os = "macos") {
        cli::set_enabled_macos(enabled, exe)
    } else {
        cli::set_enabled_linux(enabled, exe)
    }
}

/// File-based Unix autostart backends, compiled and unit-tested on every
/// platform and used at runtime on macOS / Linux.
mod cli {
    use super::*;
    use anyhow::Context;
    use std::path::PathBuf;

    const LAUNCH_AGENT_LABEL: &str = "com.mentetiq.rustontun";

    fn home_dir() -> Result<PathBuf> {
        std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| anyhow::anyhow!("HOME is not set"))
    }

    fn linux_desktop_path() -> Result<PathBuf> {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|h| !h.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir().map(|h| h.join(".config")).unwrap_or_default());
        if base.as_os_str().is_empty() {
            home_dir().map(|h| {
                h.join(".config")
                    .join("autostart")
                    .join("rustontun.desktop")
            })
        } else {
            Ok(base.join("autostart").join("rustontun.desktop"))
        }
    }

    fn macos_plist_path() -> Result<PathBuf> {
        Ok(home_dir()?
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{LAUNCH_AGENT_LABEL}.plist")))
    }

    /// Quote an executable path for the freedesktop `Exec=` key.
    fn desktop_exec_quote(path: &Path) -> String {
        let raw = path.to_string_lossy();
        let mut out = String::with_capacity(raw.len() + 2);
        out.push('"');
        for ch in raw.chars() {
            match ch {
                '\\' | '"' | '`' | '$' => {
                    out.push('\\');
                    out.push(ch);
                }
                '%' => out.push_str("%%"),
                other => out.push(other),
            }
        }
        out.push('"');
        out
    }

    fn desktop_entry(exe: &Path) -> String {
        format!(
            "[Desktop Entry]\nType=Application\nVersion=1.0\nName=RustonTun\nComment=Pure-Rust tunnel client for RustonOS\nExec={}\nTerminal=false\nStartupNotify=false\nX-GNOME-Autostart-enabled=true\n",
            desktop_exec_quote(exe)
        )
    }

    fn xml_escape(text: &str) -> String {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;")
    }

    fn launch_agent_plist(exe: &Path) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n    <key>Label</key>\n    <string>{label}</string>\n    <key>ProgramArguments</key>\n    <array>\n        <string>{exe}</string>\n    </array>\n    <key>RunAtLoad</key>\n    <true/>\n    <key>ProcessType</key>\n    <string>Interactive</string>\n</dict>\n</plist>\n",
            label = LAUNCH_AGENT_LABEL,
            exe = xml_escape(&exe.to_string_lossy())
        )
    }

    fn write_or_remove(path: &Path, content: Option<String>) -> Result<()> {
        match content {
            Some(text) => {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)
                        .with_context(|| format!("failed to create {}", parent.display()))?;
                }
                std::fs::write(path, text)
                    .with_context(|| format!("failed to write {}", path.display()))
            }
            None => match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e).with_context(|| format!("failed to remove {}", path.display())),
            },
        }
    }

    pub fn set_enabled_linux(enabled: bool, exe: &Path) -> Result<()> {
        let path = linux_desktop_path()?;
        write_or_remove(
            &path,
            if enabled {
                Some(desktop_entry(exe))
            } else {
                None
            },
        )
    }

    pub fn set_enabled_macos(enabled: bool, exe: &Path) -> Result<()> {
        let path = macos_plist_path()?;
        write_or_remove(
            &path,
            if enabled {
                Some(launch_agent_plist(exe))
            } else {
                None
            },
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn quotes_desktop_exec_paths() {
            assert_eq!(
                desktop_exec_quote(Path::new("/opt/Ruston Tun/RustonTun")),
                "\"/opt/Ruston Tun/RustonTun\""
            );
            assert_eq!(
                desktop_exec_quote(Path::new("/tmp/a$b%c\"d")),
                "\"/tmp/a\\$b%%c\\\"d\""
            );
        }

        #[test]
        fn renders_desktop_entry() {
            let text = desktop_entry(Path::new("/usr/bin/RustonTun"));
            assert!(text.starts_with("[Desktop Entry]\n"));
            assert!(text.contains("Exec=\"/usr/bin/RustonTun\"\n"));
            assert!(text.contains("X-GNOME-Autostart-enabled=true"));
        }

        #[test]
        fn renders_launch_agent_plist() {
            let text = launch_agent_plist(Path::new("/Applications/Ruston & Co/RustonTun"));
            assert!(text.contains("<string>com.mentetiq.rustontun</string>"));
            assert!(text.contains("<string>/Applications/Ruston &amp; Co/RustonTun</string>"));
            assert!(text.contains("<key>RunAtLoad</key>\n    <true/>"));
        }
    }
}
