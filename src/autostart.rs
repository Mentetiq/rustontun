//! Run-at-login entry (HKCU\Software\Microsoft\Windows\CurrentVersion\Run)
//! managed in-process through `advapi32` — no `reg.exe` or child processes.

use anyhow::Result;
use std::path::Path;

pub fn is_supported() -> bool {
    cfg!(windows)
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

#[cfg(windows)]
pub fn set_enabled(enabled: bool, exe: &Path) -> Result<()> {
    imp::set_enabled(enabled, exe)
}

#[cfg(not(windows))]
pub fn set_enabled(_enabled: bool, _exe: &Path) -> Result<()> {
    anyhow::bail!("autostart is only supported on Windows")
}
