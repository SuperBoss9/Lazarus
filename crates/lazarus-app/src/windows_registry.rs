//! Read-only Windows registry helpers for client discovery. No credential stores.
#![cfg(windows)]

use std::{
    ffi::{OsString, c_void},
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::PathBuf,
};

type Hkey = *mut c_void;
const HKEY_LOCAL_MACHINE: Hkey = 0x8000_0002u32 as usize as Hkey;
const HKEY_CURRENT_USER: Hkey = 0x8000_0001u32 as usize as Hkey;
const KEY_READ: u32 = 0x20019;
const ERROR_SUCCESS: i32 = 0;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(key: Hkey, sub: *const u16, options: u32, sam: u32, result: *mut Hkey) -> i32;
    fn RegQueryValueExW(
        key: Hkey,
        name: *const u16,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        size: *mut u32,
    ) -> i32;
    fn RegEnumKeyExW(
        key: Hkey,
        index: u32,
        name: *mut u16,
        name_len: *mut u32,
        reserved: *mut u32,
        class: *mut u16,
        class_len: *mut u32,
        written: *mut u64,
    ) -> i32;
    fn RegCloseKey(key: Hkey) -> i32;
}

pub fn app_path(exe: &str) -> Option<PathBuf> {
    let sub = format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe}");
    read_string(HKEY_LOCAL_MACHINE, &sub, "")
        .or_else(|| read_string(HKEY_CURRENT_USER, &sub, ""))
        .map(PathBuf::from)
        .filter(|path| path.is_file())
}

pub fn rdp_mru() -> Vec<crate::rdp_import::MruEntry> {
    let mut entries = Vec::new();
    let root = HKEY_CURRENT_USER;
    let base = r"Software\Microsoft\Terminal Server Client\Default";
    for index in 0..50 {
        let name = format!("MRU{index}");
        let Some(host) = read_string(root, base, &name) else {
            break;
        };
        if host.trim().is_empty() {
            continue;
        }
        let server_key = format!(
            r"Software\Microsoft\Terminal Server Client\Servers\{}",
            host.split(':').next().unwrap_or(&host)
        );
        let username = read_string(root, &server_key, "UsernameHint").unwrap_or_default();
        entries.push(crate::rdp_import::MruEntry { host, username });
    }
    entries
}

pub fn uninstall_installs(needles: &[&str], exe_names: &[&str]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for root in [
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
    ] {
        for sub in enum_subkeys(root.0, root.1) {
            let key = format!(r"{}\{}", root.1, sub);
            let display = read_string(root.0, &key, "DisplayName").unwrap_or_default();
            let display_lower = display.to_lowercase();
            if !needles
                .iter()
                .any(|needle| display_lower.contains(&needle.to_lowercase()))
            {
                continue;
            }
            if let Some(icon) = read_string(root.0, &key, "DisplayIcon") {
                let cleaned = icon.split(',').next().unwrap_or("").trim_matches('"');
                let path = PathBuf::from(cleaned);
                if path.is_file() {
                    found.push(path);
                }
            }
            if let Some(location) = read_string(root.0, &key, "InstallLocation") {
                let dir = PathBuf::from(location.trim_matches('"'));
                for exe in exe_names {
                    let path = dir.join(exe);
                    if path.is_file() {
                        found.push(path);
                    }
                }
            }
        }
    }
    found
}

fn enum_subkeys(root: Hkey, sub: &str) -> Vec<String> {
    let Some(key) = open(root, sub) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    let mut index = 0;
    loop {
        let mut buf = [0u16; 256];
        let mut len = buf.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                key,
                index,
                buf.as_mut_ptr(),
                &mut len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            break;
        }
        names.push(String::from_utf16_lossy(&buf[..len as usize]));
        index += 1;
    }
    unsafe {
        RegCloseKey(key);
    }
    names
}

fn read_string(root: Hkey, sub: &str, name: &str) -> Option<String> {
    let key = open(root, sub)?;
    let wide_name = wide(name);
    let mut kind = 0u32;
    let mut size = 0u32;
    let status = unsafe {
        RegQueryValueExW(
            key,
            wide_name.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if status != ERROR_SUCCESS || (kind != REG_SZ && kind != REG_EXPAND_SZ) || size < 2 {
        unsafe {
            RegCloseKey(key);
        }
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let status = unsafe {
        RegQueryValueExW(
            key,
            wide_name.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            buf.as_mut_ptr(),
            &mut size,
        )
    };
    unsafe {
        RegCloseKey(key);
    }
    if status != ERROR_SUCCESS {
        return None;
    }
    let wide: Vec<u16> = buf
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_le_bytes(*chunk))
        .take_while(|unit| *unit != 0)
        .collect();
    Some(OsString::from_wide(&wide).to_string_lossy().into_owned())
}

fn open(root: Hkey, sub: &str) -> Option<Hkey> {
    let mut key: Hkey = std::ptr::null_mut();
    let wide = wide(sub);
    let status = unsafe { RegOpenKeyExW(root, wide.as_ptr(), 0, KEY_READ, &mut key) };
    (status == ERROR_SUCCESS).then_some(key)
}

fn wide(value: &str) -> Vec<u16> {
    std::ffi::OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}
