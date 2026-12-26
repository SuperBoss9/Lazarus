//! Local shell helpers: open a folder and copy a path. No network use.
use std::path::Path;

pub fn open_folder(path: &Path) -> Result<(), String> {
    if !path.exists() {
        std::fs::create_dir_all(path).map_err(|error| error.to_string())?;
    }
    std::process::Command::new("explorer")
        .arg(path)
        .spawn()
        .map(|_| ())
        .map_err(|error| error.to_string())
}

pub fn copy_text(text: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows_copy_text(text)
    }
    #[cfg(not(windows))]
    {
        let _ = text;
        Err("Clipboard copy is available on Windows.".into())
    }
}

#[cfg(windows)]
fn windows_copy_text(text: &str) -> Result<(), String> {
    use std::ffi::c_void;
    type Handle = *mut c_void;
    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn OpenClipboard(hwnd: Handle) -> i32;
        fn CloseClipboard() -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(format: u32, mem: Handle) -> Handle;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalAlloc(flags: u32, bytes: usize) -> Handle;
        fn GlobalLock(mem: Handle) -> *mut u16;
        fn GlobalUnlock(mem: Handle) -> i32;
        fn GlobalFree(mem: Handle) -> Handle;
    }

    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    let bytes = wide.len() * 2;
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return Err("Could not open the clipboard.".into());
        }
        if EmptyClipboard() == 0 {
            CloseClipboard();
            return Err("Could not clear the clipboard.".into());
        }
        let memory = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if memory.is_null() {
            CloseClipboard();
            return Err("Could not allocate clipboard memory.".into());
        }
        let locked = GlobalLock(memory);
        if locked.is_null() {
            GlobalFree(memory);
            CloseClipboard();
            return Err("Could not lock clipboard memory.".into());
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), locked, wide.len());
        GlobalUnlock(memory);
        if SetClipboardData(CF_UNICODETEXT, memory).is_null() {
            GlobalFree(memory);
            CloseClipboard();
            return Err("Could not write the clipboard.".into());
        }
        CloseClipboard();
    }
    Ok(())
}

pub fn current_machine_id() -> String {
    #[cfg(windows)]
    if let Some(guid) = windows_machine_guid() {
        return guid;
    }
    fallback_machine_id()
}

#[cfg(windows)]
fn windows_machine_guid() -> Option<String> {
    use std::ffi::c_void;
    type Hkey = *mut c_void;
    const HKEY_LOCAL_MACHINE: Hkey = 0x8000_0002u32 as usize as Hkey;
    const KEY_READ: u32 = 0x20019;
    const KEY_WOW64_64KEY: u32 = 0x0100;
    const ERROR_SUCCESS: i32 = 0;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            key: Hkey,
            sub: *const u16,
            options: u32,
            sam: u32,
            result: *mut Hkey,
        ) -> i32;
        fn RegQueryValueExW(
            key: Hkey,
            name: *const u16,
            reserved: *mut u32,
            kind: *mut u32,
            data: *mut u8,
            data_len: *mut u32,
        ) -> i32;
        fn RegCloseKey(key: Hkey) -> i32;
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    let sub = wide(r"SOFTWARE\Microsoft\Cryptography");
    let name = wide("MachineGuid");
    unsafe {
        let mut key: Hkey = std::ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            sub.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut key,
        ) != ERROR_SUCCESS
        {
            return None;
        }
        let mut kind = 0u32;
        let mut len = 0u32;
        let status = RegQueryValueExW(
            key,
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            std::ptr::null_mut(),
            &mut len,
        );
        if status != ERROR_SUCCESS || len < 2 {
            RegCloseKey(key);
            return None;
        }
        let mut buffer = vec![0u8; len as usize];
        let status = RegQueryValueExW(
            key,
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            buffer.as_mut_ptr(),
            &mut len,
        );
        RegCloseKey(key);
        if status != ERROR_SUCCESS {
            return None;
        }
        let utf16: Vec<u16> = buffer
            .as_chunks::<2>()
            .0
            .iter()
            .map(|chunk| u16::from_le_bytes(*chunk))
            .take_while(|unit| *unit != 0)
            .collect();
        let guid = String::from_utf16(&utf16).ok()?;
        let trimmed = guid.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_ascii_lowercase())
        }
    }
}

fn fallback_machine_id() -> String {
    let dir = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("Lazarus");
    let path = dir.join("machine-id");
    if let Ok(existing) = std::fs::read_to_string(&path) {
        let trimmed = existing.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    let generated = uuid::Uuid::new_v4().to_string();
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(&path, generated.as_bytes());
    generated
}

pub fn machine_file_stem(machine_id: &str) -> String {
    let mut out = String::new();
    for ch in machine_id.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        }
    }
    if out.is_empty() {
        "machine".into()
    } else {
        out.chars().take(32).collect()
    }
}
