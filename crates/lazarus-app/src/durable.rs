//! Crash-safe local file replacement. Multi-file updates use a journal in `local/`.
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[cfg(test)]
thread_local! {
    static FAULT: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub fn set_fault(step: Option<&str>) {
    FAULT.with(|fault| *fault.borrow_mut() = step.map(ToOwned::to_owned));
}

pub fn check_fault(step: &str) -> Result<(), String> {
    #[cfg(test)]
    {
        let hit = FAULT.with(|fault| fault.borrow().as_deref() == Some(step));
        if hit {
            return Err(format!("injected fault at {step}"));
        }
    }
    let _ = step;
    Ok(())
}

pub fn bounded_read(path: &Path, max_bytes: usize) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|error| error.to_string())?;
    if meta.len() > max_bytes as u64 {
        return Err("configuration file is too large".into());
    }
    let mut file = File::open(path).map_err(|error| error.to_string())?;
    let mut buf = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|error| error.to_string())?;
    if buf.len() > max_bytes {
        return Err("configuration file is too large".into());
    }
    String::from_utf8(buf).map_err(|error| error.to_string())
}

pub fn atomic_replace(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let tmp = unique_tmp(path);
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|error| error.to_string())?;
        file.write_all(bytes).map_err(|error| error.to_string())?;
        file.sync_all().map_err(|error| error.to_string())?;
    }
    check_fault("after-flush")?;
    replace_existing(&tmp, path)?;
    check_fault("after-replace")?;
    Ok(())
}

fn unique_tmp(path: &Path) -> PathBuf {
    PathBuf::from(format!(
        "{}.{}.tmp",
        path.display(),
        Uuid::new_v4().as_simple()
    ))
}

fn replace_existing(tmp: &Path, dest: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows_replace(tmp, dest)
    }
    #[cfg(not(windows))]
    {
        fs::rename(tmp, dest).map_err(|error| error.to_string())
    }
}

#[cfg(windows)]
fn windows_replace(tmp: &Path, dest: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    }
    let from: Vec<u16> = tmp.as_os_str().encode_wide().chain([0]).collect();
    let to: Vec<u16> = dest.as_os_str().encode_wide().chain([0]).collect();
    let ok = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        let _ = fs::remove_file(tmp);
        Err(std::io::Error::last_os_error().to_string())
    } else {
        Ok(())
    }
}

pub struct WriteLock {
    file: File,
}

impl WriteLock {
    pub fn acquire(local_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(local_dir).map_err(|error| error.to_string())?;
        let path = local_dir.join("write.lock");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|error| error.to_string())?;
        lock_exclusive(&file)?;
        file.set_len(0).map_err(|error| error.to_string())?;
        writeln!(file, "{}", std::process::id()).map_err(|error| error.to_string())?;
        file.sync_all().map_err(|error| error.to_string())?;
        Ok(Self { file })
    }
}

impl Drop for WriteLock {
    fn drop(&mut self) {
        unlock_exclusive(&self.file);
    }
}

fn lock_exclusive(file: &File) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows_lock(file, true)
    }
    #[cfg(not(windows))]
    {
        unix_lock(file, true)
    }
}

fn unlock_exclusive(file: &File) {
    #[cfg(windows)]
    {
        let _ = windows_lock(file, false);
    }
    #[cfg(not(windows))]
    {
        let _ = unix_lock(file, false);
    }
}

#[cfg(windows)]
fn windows_lock(file: &File, exclusive: bool) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: isize,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LockFileEx(
            handle: isize,
            flags: u32,
            reserved: u32,
            length_low: u32,
            length_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn UnlockFileEx(
            handle: isize,
            reserved: u32,
            length_low: u32,
            length_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
    }
    let mut overlapped = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        event: 0,
    };
    let handle = file.as_raw_handle() as isize;
    let ok = unsafe {
        if exclusive {
            LockFileEx(
                handle,
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut overlapped,
            )
        } else {
            UnlockFileEx(handle, 0, 1, 0, &mut overlapped)
        }
    };
    if ok == 0 {
        Err("Another Lazarus instance is writing this folder.".into())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn unix_lock(file: &File, exclusive: bool) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    const LOCK_UN: i32 = 8;
    unsafe extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    let operation = if exclusive {
        LOCK_EX | LOCK_NB
    } else {
        LOCK_UN
    };
    let ok = unsafe { flock(file.as_raw_fd(), operation) };
    if ok == 0 {
        Ok(())
    } else {
        Err("Another Lazarus instance is writing this folder.".into())
    }
}

pub fn journal_path(local_dir: &Path) -> PathBuf {
    local_dir.join("storage-journal.json")
}

pub fn write_journal(local_dir: &Path, body: &str) -> Result<(), String> {
    atomic_replace(&journal_path(local_dir), body.as_bytes())
}

pub fn clear_journal(local_dir: &Path) {
    let _ = fs::remove_file(journal_path(local_dir));
}

pub fn read_journal(local_dir: &Path) -> Option<String> {
    fs::read_to_string(journal_path(local_dir)).ok()
}
