//! OpenSSH askpass helper. The password travels through a local pipe, never argv.
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use zeroize::Zeroize;

pub const PIPE_ENV: &str = "LAZARUS_ASKPASS_PIPE";
const MAX_SECRET_BYTES: usize = 4096;
const FRAME_MAGIC: &[u8; 4] = b"LAZ1";

pub fn prompt_requests_secret(prompt: &str) -> bool {
    let prompt = prompt.to_ascii_lowercase();
    if prompt.contains("yes/no")
        || prompt.contains("fingerprint")
        || prompt.contains("authenticity")
        || prompt.contains("continue connecting")
        || prompt.contains("passphrase")
    {
        return false;
    }
    prompt.contains("password")
}

pub fn helper_requested() -> bool {
    std::env::var_os(PIPE_ENV).is_some()
}

pub fn run_helper() -> i32 {
    let prompt = std::env::args().nth(1).unwrap_or_default();
    if !prompt_requests_secret(&prompt) {
        return 1;
    }
    let Some(pipe) = std::env::var_os(PIPE_ENV) else {
        return 1;
    };
    match read_secret(&pipe.to_string_lossy()) {
        Ok(mut secret) => {
            let printed = writeln_secret(&secret);
            secret.zeroize();
            if printed { 0 } else { 1 }
        }
        Err(_) => 1,
    }
}

fn writeln_secret(secret: &str) -> bool {
    use std::io::Write;
    let mut stdout = std::io::stdout();
    stdout.write_all(secret.as_bytes()).is_ok() && stdout.write_all(b"\n").is_ok()
}

pub fn pipe_name() -> String {
    format!(
        r"\\.\pipe\lazarus-askpass-{}",
        uuid::Uuid::new_v4().as_simple()
    )
}

pub struct AskpassSession {
    pipe: String,
    cancel: Arc<AtomicBool>,
    parent: Arc<std::sync::atomic::AtomicU32>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl AskpassSession {
    pub fn start(secret: &str, timeout: Duration) -> Result<Self, String> {
        if secret.len() > MAX_SECRET_BYTES {
            return Err("saved secret is too long for askpass".into());
        }
        let pipe = pipe_name();
        let worker_pipe = pipe.clone();
        let mut secret = secret.to_owned();
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let ready = Arc::new(AtomicBool::new(false));
        let worker_ready = Arc::clone(&ready);
        let parent = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let worker_parent = Arc::clone(&parent);
        let worker = std::thread::spawn(move || {
            let _ = serve_secret(
                &worker_pipe,
                &secret,
                timeout,
                &worker_cancel,
                &worker_ready,
                &worker_parent,
            );
            secret.zeroize();
        });
        let started = std::time::Instant::now();
        while !ready.load(Ordering::SeqCst) {
            if started.elapsed() >= Duration::from_secs(2) {
                cancel.store(true, Ordering::SeqCst);
                let _ = worker.join();
                return Err("askpass pipe was not ready".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(Self {
            pipe,
            cancel,
            parent,
            worker: Some(worker),
        })
    }

    pub fn pipe(&self) -> &str {
        &self.pipe
    }

    pub fn bind_parent(&self, pid: u32) {
        self.parent.store(pid, Ordering::SeqCst);
    }
}

impl Drop for AskpassSession {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
        unblock(&self.pipe);
        if let Some(worker) = self.worker.take() {
            let started = std::time::Instant::now();
            while !worker.is_finished() && started.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(10));
            }
            if worker.is_finished() {
                let _ = worker.join();
            }
            // If the worker is still running, the secret stays in that thread
            // until the cancelled I/O completes. Drop does not claim success.
        }
    }
}

pub fn apply_askpass_env(process: &mut std::process::Command, session: &AskpassSession) {
    if let Ok(helper) = std::env::current_exe() {
        process.env("SSH_ASKPASS", helper);
        process.env("SSH_ASKPASS_REQUIRE", "force");
        process.env("DISPLAY", "localhost:0");
        process.env(PIPE_ENV, session.pipe());
    }
}

fn serve_secret(
    pipe: &str,
    secret: &str,
    timeout: Duration,
    cancel: &AtomicBool,
    ready: &AtomicBool,
    parent: &std::sync::atomic::AtomicU32,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows_pipe::write(pipe, secret, timeout, cancel, ready, parent)
    }
    #[cfg(not(windows))]
    {
        let _ = (pipe, secret, timeout, cancel, ready, parent);
        Err("askpass pipe is only implemented on Windows".into())
    }
}

fn read_secret(pipe: &str) -> Result<String, String> {
    #[cfg(windows)]
    {
        windows_pipe::read(pipe)
    }
    #[cfg(not(windows))]
    {
        let _ = pipe;
        Err("askpass pipe is only implemented on Windows".into())
    }
}

fn unblock(pipe: &str) {
    #[cfg(windows)]
    windows_pipe::unblock(pipe);
    #[cfg(not(windows))]
    let _ = pipe;
}

#[cfg(windows)]
mod windows_pipe {
    use super::*;
    use std::{ffi::OsStr, os::windows::ffi::OsStrExt, ptr, time::Instant};

    const PIPE_ACCESS_OUTBOUND: u32 = 0x0000_0002;
    const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const PIPE_TYPE_BYTE: u32 = 0;
    const PIPE_WAIT: u32 = 0;
    const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
    const GENERIC_READ: u32 = 0x8000_0000;
    const OPEN_EXISTING: u32 = 3;
    const INVALID_HANDLE_VALUE: isize = -1;
    const ERROR_PIPE_CONNECTED: u32 = 535;
    const ERROR_IO_PENDING: u32 = 997;
    const ERROR_BROKEN_PIPE: u32 = 109;
    const ERROR_NO_DATA: u32 = 232;
    const ERROR_PIPE_NOT_CONNECTED: u32 = 233;
    const WAIT_OBJECT_0: u32 = 0;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER: u32 = 1;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: *mut std::ffi::c_void,
        inherit: i32,
    }

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: isize,
    }

    #[repr(C)]
    struct ProcessEntry32W {
        size: u32,
        usage: u32,
        process_id: u32,
        default_heap: usize,
        module_id: u32,
        threads: u32,
        parent_process_id: u32,
        pri_class_base: i32,
        flags: u32,
        exe_file: [u16; 260],
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateNamedPipeW(
            name: *const u16,
            open_mode: u32,
            pipe_mode: u32,
            max_instances: u32,
            out_buffer: u32,
            in_buffer: u32,
            default_timeout: u32,
            security: *mut std::ffi::c_void,
        ) -> isize;
        fn ConnectNamedPipe(pipe: isize, overlapped: *mut Overlapped) -> i32;
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *mut std::ffi::c_void,
            creation: u32,
            flags: u32,
            template: isize,
        ) -> isize;
        fn WaitNamedPipeW(name: *const u16, timeout: u32) -> i32;
        fn WriteFile(
            handle: isize,
            buffer: *const u8,
            length: u32,
            written: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn ReadFile(
            handle: isize,
            buffer: *mut u8,
            length: u32,
            read: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn GetOverlappedResult(
            handle: isize,
            overlapped: *mut Overlapped,
            transferred: *mut u32,
            wait: i32,
        ) -> i32;
        fn CreateEventW(
            attributes: *mut std::ffi::c_void,
            manual: i32,
            initial: i32,
            name: *const u16,
        ) -> isize;
        fn WaitForSingleObject(handle: isize, timeout_ms: u32) -> u32;
        fn CancelIoEx(handle: isize, overlapped: *mut Overlapped) -> i32;
        fn PeekNamedPipe(
            handle: isize,
            buffer: *mut u8,
            buffer_size: u32,
            bytes_read: *mut u32,
            total_avail: *mut u32,
            bytes_left: *mut u32,
        ) -> i32;
        fn DisconnectNamedPipe(handle: isize) -> i32;
        fn CloseHandle(handle: isize) -> i32;
        fn GetLastError() -> u32;
        fn GetNamedPipeClientProcessId(pipe: isize, client_pid: *mut u32) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn QueryFullProcessImageNameW(
            process: isize,
            flags: u32,
            name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> isize;
        fn Process32FirstW(snapshot: isize, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: isize, entry: *mut ProcessEntry32W) -> i32;
        fn GetCurrentProcess() -> isize;
        fn LocalFree(mem: isize) -> isize;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            descriptor: *mut *mut std::ffi::c_void,
            size: *mut u32,
        ) -> i32;
        fn OpenProcessToken(process: isize, access: u32, token: *mut isize) -> i32;
        fn GetTokenInformation(
            token: isize,
            class: u32,
            info: *mut u8,
            length: u32,
            needed: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut std::ffi::c_void, string: *mut *mut u16) -> i32;
    }

    fn wide(value: &str) -> Vec<u16> {
        OsStr::new(value).encode_wide().chain([0]).collect()
    }

    fn current_user_sddl() -> Result<String, String> {
        unsafe {
            let mut token = 0;
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err("askpass token failed".into());
            }
            let mut needed = 0;
            GetTokenInformation(token, TOKEN_USER, ptr::null_mut(), 0, &mut needed);
            let mut buffer = vec![0u8; needed as usize];
            let ok =
                GetTokenInformation(token, TOKEN_USER, buffer.as_mut_ptr(), needed, &mut needed);
            CloseHandle(token);
            if ok == 0 {
                return Err("askpass user sid failed".into());
            }
            let sid = *(buffer.as_ptr() as *const *mut std::ffi::c_void);
            let mut sid_text = ptr::null_mut();
            if ConvertSidToStringSidW(sid, &mut sid_text) == 0 {
                return Err("askpass sid text failed".into());
            }
            let mut len = 0;
            while *sid_text.add(len) != 0 {
                len += 1;
            }
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(sid_text, len));
            LocalFree(sid_text as isize);
            Ok(format!("D:P(A;;GA;;;{text})"))
        }
    }

    fn security_attributes() -> Result<(SecurityAttributes, *mut std::ffi::c_void), String> {
        let sddl = wide(&current_user_sddl()?);
        let mut descriptor = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err("askpass security descriptor failed".into());
        }
        Ok((
            SecurityAttributes {
                length: std::mem::size_of::<SecurityAttributes>() as u32,
                descriptor,
                inherit: 0,
            },
            descriptor,
        ))
    }

    fn wait_overlapped(
        handle: isize,
        overlapped: &mut Overlapped,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<u32, String> {
        let started = Instant::now();
        loop {
            if cancel.load(Ordering::SeqCst) {
                return cancel_overlapped(handle, overlapped, "askpass cancelled");
            }
            let wait = unsafe { WaitForSingleObject(overlapped.event, 50) };
            if wait == WAIT_OBJECT_0 {
                let mut transferred = 0;
                let ok = unsafe { GetOverlappedResult(handle, overlapped, &mut transferred, 0) };
                return if ok == 0 {
                    Err("askpass overlapped failed".into())
                } else {
                    Ok(transferred)
                };
            }
            if started.elapsed() >= timeout {
                return cancel_overlapped(handle, overlapped, "askpass timeout");
            }
        }
    }

    fn cancel_overlapped(
        handle: isize,
        overlapped: &mut Overlapped,
        message: &str,
    ) -> Result<u32, String> {
        unsafe {
            CancelIoEx(handle, overlapped);
            let _ = WaitForSingleObject(overlapped.event, 2000);
            let mut transferred = 0;
            let _ = GetOverlappedResult(handle, overlapped, &mut transferred, 0);
        }
        Err(message.into())
    }

    fn normalize_image(path: &str) -> String {
        let trimmed = path.trim().trim_start_matches(r"\\?\");
        std::fs::canonicalize(trimmed)
            .unwrap_or_else(|_| std::path::PathBuf::from(trimmed))
            .to_string_lossy()
            .trim_start_matches(r"\\?\")
            .replace('/', "\\")
            .to_ascii_lowercase()
    }

    fn parent_process_id(pid: u32) -> Option<u32> {
        const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snapshot == 0 || snapshot == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut entry = ProcessEntry32W {
                size: std::mem::size_of::<ProcessEntry32W>() as u32,
                usage: 0,
                process_id: 0,
                default_heap: 0,
                module_id: 0,
                threads: 0,
                parent_process_id: 0,
                pri_class_base: 0,
                flags: 0,
                exe_file: [0; 260],
            };
            let mut found = None;
            if Process32FirstW(snapshot, &mut entry) != 0 {
                loop {
                    if entry.process_id == pid {
                        found = Some(entry.parent_process_id);
                        break;
                    }
                    if Process32NextW(snapshot, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snapshot);
            found
        }
    }

    fn wait_for_parent(parent: &std::sync::atomic::AtomicU32, timeout: Duration) -> Option<u32> {
        let started = Instant::now();
        loop {
            let pid = parent.load(Ordering::SeqCst);
            if pid != 0 {
                return Some(pid);
            }
            if started.elapsed() >= timeout {
                return None;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn client_allowed(pipe: isize, parent: &std::sync::atomic::AtomicU32) -> bool {
        unsafe {
            let mut pid = 0;
            if GetNamedPipeClientProcessId(pipe, &mut pid) == 0 || pid == 0 {
                return false;
            }
            let Some(expected_parent) = wait_for_parent(parent, Duration::from_secs(5)) else {
                return false;
            };
            if pid != expected_parent && parent_process_id(pid) != Some(expected_parent) {
                return false;
            }
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if process == 0 {
                return false;
            }
            let mut buf = [0u16; 512];
            let mut size = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(process, 0, buf.as_mut_ptr(), &mut size);
            CloseHandle(process);
            if ok == 0 {
                return false;
            }
            let client = String::from_utf16_lossy(&buf[..size as usize]);
            match std::env::current_exe() {
                Ok(path) => normalize_image(&client) == normalize_image(&path.to_string_lossy()),
                Err(_) => false,
            }
        }
    }

    pub fn write(
        pipe: &str,
        secret: &str,
        timeout: Duration,
        cancel: &AtomicBool,
        ready: &AtomicBool,
        parent: &std::sync::atomic::AtomicU32,
    ) -> Result<(), String> {
        let name = wide(pipe);
        let (mut attrs, descriptor) = security_attributes()?;
        let handle = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                512,
                512,
                timeout.as_millis() as u32,
                (&mut attrs as *mut SecurityAttributes).cast(),
            )
        };
        unsafe {
            LocalFree(descriptor as isize);
        }
        if handle == INVALID_HANDLE_VALUE {
            return Err("askpass pipe failed".into());
        }
        ready.store(true, Ordering::SeqCst);
        let event = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
        let mut overlapped = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            event,
        };
        let connected = unsafe { ConnectNamedPipe(handle, &mut overlapped) };
        let connect_result = if connected != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED
        {
            Ok(())
        } else if unsafe { GetLastError() } == ERROR_IO_PENDING {
            wait_overlapped(handle, &mut overlapped, timeout, cancel).map(|_| ())
        } else {
            Err("askpass client missing".into())
        };
        if connect_result.is_err() || !client_allowed(handle, parent) {
            unsafe {
                CloseHandle(event);
                DisconnectNamedPipe(handle);
                CloseHandle(handle);
            }
            return Err("askpass client rejected".into());
        }
        let mut payload = Vec::with_capacity(8 + secret.len());
        payload.extend_from_slice(FRAME_MAGIC);
        payload.extend_from_slice(&(secret.len() as u32).to_le_bytes());
        payload.extend_from_slice(secret.as_bytes());
        let write_event = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
        let mut write_ov = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            event: write_event,
        };
        let mut written = 0;
        let started = unsafe {
            WriteFile(
                handle,
                payload.as_ptr(),
                payload.len() as u32,
                &mut written,
                &mut write_ov,
            )
        };
        let write_result = if started != 0 {
            Ok(written)
        } else if unsafe { GetLastError() } == ERROR_IO_PENDING {
            wait_overlapped(handle, &mut write_ov, timeout, cancel)
        } else {
            Err("askpass write failed".into())
        };
        payload.zeroize();
        match write_result {
            Ok(count) if count > 0 => {
                let flushed = wait_until_consumed(handle, timeout, cancel);
                unsafe {
                    CloseHandle(event);
                    CloseHandle(write_event);
                    DisconnectNamedPipe(handle);
                    CloseHandle(handle);
                }
                flushed
            }
            Ok(_) => {
                unsafe {
                    CloseHandle(event);
                    CloseHandle(write_event);
                    DisconnectNamedPipe(handle);
                    CloseHandle(handle);
                }
                Err("askpass write failed".into())
            }
            Err(error) => {
                unsafe {
                    CloseHandle(event);
                    CloseHandle(write_event);
                    DisconnectNamedPipe(handle);
                    CloseHandle(handle);
                }
                Err(error)
            }
        }
    }

    fn wait_until_consumed(
        handle: isize,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<(), String> {
        let started = Instant::now();
        loop {
            if cancel.load(Ordering::SeqCst) {
                return Err("askpass cancelled".into());
            }
            let mut avail = 0;
            let ok = unsafe {
                PeekNamedPipe(
                    handle,
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    &mut avail,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                let error = unsafe { GetLastError() };
                if error == ERROR_BROKEN_PIPE
                    || error == ERROR_NO_DATA
                    || error == ERROR_PIPE_NOT_CONNECTED
                {
                    return Ok(());
                }
            } else if avail == 0 {
                return Ok(());
            }
            if started.elapsed() >= timeout {
                return Err("askpass flush timeout".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn read_exact(handle: isize, buf: &mut [u8], timeout: Duration) -> Result<(), String> {
        let started = Instant::now();
        let mut filled = 0;
        while filled < buf.len() {
            if started.elapsed() >= timeout {
                return Err("askpass read timeout".into());
            }
            let event = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
            let mut overlapped = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                event,
            };
            let mut read = 0;
            let started_read = unsafe {
                ReadFile(
                    handle,
                    buf[filled..].as_mut_ptr(),
                    (buf.len() - filled) as u32,
                    &mut read,
                    &mut overlapped,
                )
            };
            let result = if started_read != 0 {
                Ok(read)
            } else if unsafe { GetLastError() } == ERROR_IO_PENDING {
                let never_cancel = AtomicBool::new(false);
                wait_overlapped(
                    handle,
                    &mut overlapped,
                    timeout.saturating_sub(started.elapsed()),
                    &never_cancel,
                )
            } else {
                Err("askpass read failed".into())
            };
            unsafe {
                CloseHandle(event);
            }
            match result {
                Ok(0) | Err(_) => return Err("askpass read failed".into()),
                Ok(count) => filled += count as usize,
            }
        }
        Ok(())
    }

    pub fn read(pipe: &str) -> Result<String, String> {
        let name = wide(pipe);
        let started = Instant::now();
        let handle = loop {
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ,
                    0,
                    ptr::null_mut(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    0,
                )
            };
            if handle != INVALID_HANDLE_VALUE {
                break handle;
            }
            if started.elapsed() >= Duration::from_secs(8) {
                return Err("askpass pipe timeout".into());
            }
            unsafe {
                WaitNamedPipeW(name.as_ptr(), 200);
            }
        };
        let mut header = [0u8; 8];
        if read_exact(handle, &mut header, Duration::from_secs(8)).is_err()
            || &header[..4] != FRAME_MAGIC
        {
            unsafe {
                CloseHandle(handle);
            }
            return Err("askpass frame rejected".into());
        }
        let len = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
        if len == 0 || len > MAX_SECRET_BYTES {
            unsafe {
                CloseHandle(handle);
            }
            return Err("askpass secret missing".into());
        }
        let mut buffer = vec![0u8; len];
        let read_ok = read_exact(handle, &mut buffer, Duration::from_secs(8));
        unsafe {
            CloseHandle(handle);
        }
        read_ok?;
        String::from_utf8(buffer).map_err(|_| "askpass secret missing".into())
    }

    pub fn unblock(pipe: &str) {
        let name = wide(pipe);
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ,
                0,
                ptr::null_mut(),
                OPEN_EXISTING,
                0,
                0,
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(handle);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_key_prompts_are_not_treated_as_passwords() {
        assert!(prompt_requests_secret("admin@router.example's password:"));
        assert!(!prompt_requests_secret("Enter passphrase for key"));
        assert!(!prompt_requests_secret(
            "The authenticity of host 'router.example' can't be established."
        ));
        assert!(!prompt_requests_secret(
            "Are you sure you want to continue connecting (yes/no)?"
        ));
        assert!(!prompt_requests_secret("SHA256 fingerprint"));
    }

    #[cfg(windows)]
    #[test]
    fn named_pipe_delivers_secret_without_command_line() {
        let session = AskpassSession::start("synthetic-secret", Duration::from_secs(5)).unwrap();
        session.bind_parent(std::process::id());
        let mut secret = read_secret(session.pipe()).expect("pipe secret");
        assert_eq!(secret, "synthetic-secret");
        secret.zeroize();
        drop(session);
    }

    #[cfg(windows)]
    #[test]
    fn long_secret_and_trailing_newline_roundtrip() {
        let secret = format!("{}!\n", "a".repeat(512));
        let session = AskpassSession::start(&secret, Duration::from_secs(5)).unwrap();
        session.bind_parent(std::process::id());
        let got = read_secret(session.pipe()).expect("pipe secret");
        assert_eq!(got, secret);
        drop(session);
    }

    #[cfg(windows)]
    #[test]
    fn drop_without_reader_finishes_quickly() {
        let started = std::time::Instant::now();
        let session = AskpassSession::start("synthetic-secret", Duration::from_secs(20)).unwrap();
        session.bind_parent(std::process::id());
        drop(session);
        assert!(started.elapsed() < Duration::from_secs(6));
    }

    #[cfg(windows)]
    #[test]
    fn unread_client_does_not_block_cancel_forever() {
        let session = AskpassSession::start("synthetic-secret", Duration::from_secs(8)).unwrap();
        session.bind_parent(std::process::id());
        let pipe = session.pipe().to_owned();
        let started = std::time::Instant::now();
        let reader = std::thread::spawn(move || {
            let name: Vec<u16> = pipe.encode_utf16().chain([0]).collect();
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn CreateFileW(
                    name: *const u16,
                    access: u32,
                    share: u32,
                    security: *mut std::ffi::c_void,
                    creation: u32,
                    flags: u32,
                    template: isize,
                ) -> isize;
                fn CloseHandle(handle: isize) -> i32;
            }
            let handle = unsafe {
                CreateFileW(name.as_ptr(), 0x8000_0000, 0, std::ptr::null_mut(), 3, 0, 0)
            };
            std::thread::sleep(Duration::from_secs(3));
            if handle != -1 {
                unsafe {
                    CloseHandle(handle);
                }
            }
        });
        drop(session);
        let _ = reader.join();
        assert!(started.elapsed() < Duration::from_secs(7));
    }
}
