//! Windows Credential Manager helpers for RDP. Passwords are never read back.
#![cfg(windows)]

use std::{ffi::OsStr, os::windows::ffi::OsStrExt, ptr};
use zeroize::Zeroize;

const CRED_TYPE_DOMAIN_PASSWORD: u32 = 2;
const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;

#[repr(C)]
struct FileTime {
    low: u32,
    high: u32,
}

#[repr(C)]
struct CredentialW {
    flags: u32,
    cred_type: u32,
    target_name: *mut u16,
    comment: *mut u16,
    last_written: FileTime,
    blob_size: u32,
    blob: *mut u8,
    persist: u32,
    attribute_count: u32,
    attributes: *mut core::ffi::c_void,
    target_alias: *mut u16,
    user_name: *mut u16,
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn CredWriteW(credential: *const CredentialW, flags: u32) -> i32;
    fn CredReadW(
        target: *const u16,
        cred_type: u32,
        flags: u32,
        credential: *mut *mut CredentialW,
    ) -> i32;
    fn CredFree(buffer: *mut core::ffi::c_void);
    #[cfg(test)]
    fn CredDeleteW(target: *const u16, cred_type: u32, flags: u32) -> i32;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WinCredError {
    EmptyUser,
    EmptyPassword,
    Exists,
    WriteFailed,
    ReadFailed,
    UserMismatch,
}

impl WinCredError {
    pub fn message(self) -> &'static str {
        match self {
            Self::EmptyUser => "A username is required before saving Windows credentials.",
            Self::EmptyPassword => "A saved Lazarus password is required for this action.",
            Self::Exists => {
                "Windows already has credentials for this destination. Confirm overwrite to replace them."
            }
            Self::WriteFailed => "Windows Credential Manager rejected the write.",
            Self::ReadFailed => "Windows Credential Manager could not be read.",
            Self::UserMismatch => {
                "Windows already has credentials for this destination with a different user name."
            }
        }
    }
}

pub fn termsrv_target(host: &str, port: u16) -> String {
    if port == 3389 {
        format!("TERMSRV/{host}")
    } else {
        format!("TERMSRV/{host}:{port}")
    }
}

/// Exact CredWriteW target and username for an RDP destination.
pub fn rdp_credwrite_preview(
    host: &str,
    port: u16,
    domain: &str,
    username: &str,
) -> (String, String) {
    (termsrv_target(host, port), domain_user(domain, username))
}

pub fn domain_user(domain: &str, username: &str) -> String {
    let username = username.trim();
    let domain = domain.trim();
    if username.is_empty() {
        String::new()
    } else if domain.is_empty() || username.contains('\\') || username.contains('@') {
        username.to_owned()
    } else {
        format!("{domain}\\{username}")
    }
}

/// Existence check only. DOMAIN_PASSWORD blobs are not copied into Lazarus.
pub fn rdp_credential_exists(host: &str, port: u16) -> bool {
    cred_exists(&termsrv_target(host, port), CRED_TYPE_DOMAIN_PASSWORD)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredTargetState {
    Missing,
    SameUser,
    OtherUser,
}

pub fn inspect_rdp_credential(
    host: &str,
    port: u16,
    domain: &str,
    username: &str,
) -> Result<CredTargetState, WinCredError> {
    let user = domain_user(domain, username);
    match read_username(&termsrv_target(host, port), CRED_TYPE_DOMAIN_PASSWORD)? {
        None => Ok(CredTargetState::Missing),
        Some(existing) if existing == user => Ok(CredTargetState::SameUser),
        Some(_) => Ok(CredTargetState::OtherUser),
    }
}

pub fn save_rdp_credential(
    host: &str,
    port: u16,
    domain: &str,
    username: &str,
    password: &str,
    overwrite: bool,
) -> Result<(), WinCredError> {
    let user = domain_user(domain, username);
    if user.is_empty() {
        return Err(WinCredError::EmptyUser);
    }
    if password.is_empty() {
        return Err(WinCredError::EmptyPassword);
    }
    let target = termsrv_target(host, port);
    match read_username(&target, CRED_TYPE_DOMAIN_PASSWORD)? {
        Some(existing) if existing != user && !overwrite => return Err(WinCredError::UserMismatch),
        Some(_) if !overwrite => return Err(WinCredError::Exists),
        _ => {}
    }
    write_domain_password(&target, &user, password)
}

fn cred_exists(target: &str, cred_type: u32) -> bool {
    read_username(target, cred_type).ok().flatten().is_some()
}

fn read_username(target: &str, cred_type: u32) -> Result<Option<String>, WinCredError> {
    const ERROR_NOT_FOUND: u32 = 1168;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLastError() -> u32;
    }
    let wide = wide(target);
    let mut raw = ptr::null_mut();
    let ok = unsafe { CredReadW(wide.as_ptr(), cred_type, 0, &mut raw) };
    if ok == 0 || raw.is_null() {
        let code = unsafe { GetLastError() };
        return if code == ERROR_NOT_FOUND {
            Ok(None)
        } else {
            Err(WinCredError::ReadFailed)
        };
    }
    let username = unsafe {
        let cred = &*raw;
        if cred.user_name.is_null() {
            String::new()
        } else {
            let mut len = 0;
            while *cred.user_name.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(cred.user_name, len))
        }
    };
    unsafe {
        CredFree(raw.cast());
    }
    Ok(Some(username))
}

fn write_domain_password(target: &str, user: &str, password: &str) -> Result<(), WinCredError> {
    let mut target_w = wide(target);
    let mut user_w = wide(user);
    let mut blob: Vec<u16> = OsStr::new(password).encode_wide().collect();
    let blob_bytes = blob.len().saturating_mul(2);
    if blob_bytes == 0 || blob_bytes > 5 * 512 {
        blob.zeroize();
        return Err(WinCredError::EmptyPassword);
    }
    let credential = CredentialW {
        flags: 0,
        cred_type: CRED_TYPE_DOMAIN_PASSWORD,
        target_name: target_w.as_mut_ptr(),
        comment: ptr::null_mut(),
        last_written: FileTime { low: 0, high: 0 },
        blob_size: blob_bytes as u32,
        blob: blob.as_mut_ptr().cast(),
        persist: CRED_PERSIST_LOCAL_MACHINE,
        attribute_count: 0,
        attributes: ptr::null_mut(),
        target_alias: ptr::null_mut(),
        user_name: user_w.as_mut_ptr(),
    };
    let ok = unsafe { CredWriteW(&credential, 0) };
    blob.zeroize();
    if ok == 0 {
        Err(WinCredError::WriteFailed)
    } else {
        Ok(())
    }
}

#[cfg(test)]
pub fn delete_probe_credential(target: &str) {
    let wide = wide(target);
    unsafe {
        let _ = CredDeleteW(wide.as_ptr(), CRED_TYPE_DOMAIN_PASSWORD, 0);
    }
}

fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value).encode_wide().chain(Some(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn termsrv_target_includes_non_default_port() {
        assert_eq!(termsrv_target("192.0.2.10", 3389), "TERMSRV/192.0.2.10");
        assert_eq!(
            termsrv_target("192.0.2.10", 3390),
            "TERMSRV/192.0.2.10:3390"
        );
        assert_eq!(domain_user("EXAMPLE", "alex"), "EXAMPLE\\alex");
        assert_eq!(domain_user("", "alex"), "alex");
        assert_eq!(
            domain_user("EXAMPLE", "alex@example.test"),
            "alex@example.test"
        );
        assert_eq!(domain_user("EXAMPLE", "EXAMPLE\\alex"), "EXAMPLE\\alex");
        assert_eq!(
            rdp_credwrite_preview("192.0.2.10", 3389, "EXAMPLE", "alex"),
            ("TERMSRV/192.0.2.10".into(), "EXAMPLE\\alex".into())
        );
        assert_eq!(
            rdp_credwrite_preview("192.0.2.10", 3390, "", "alex"),
            ("TERMSRV/192.0.2.10:3390".into(), "alex".into())
        );
        assert_eq!(
            rdp_credwrite_preview("2001:db8::10", 3389, "", "alex"),
            ("TERMSRV/2001:db8::10".into(), "alex".into())
        );
        assert_eq!(
            rdp_credwrite_preview("host.example", 3389, "EXAMPLE", "alex@example.test"),
            ("TERMSRV/host.example".into(), "alex@example.test".into())
        );
    }

    #[test]
    fn credwrite_roundtrip_does_not_keep_probe_entry() {
        struct ProbeGuard(String);
        impl Drop for ProbeGuard {
            fn drop(&mut self) {
                delete_probe_credential(&self.0);
            }
        }
        let target = format!(
            "TERMSRV/lazarus-credwrite-probe-{}.example",
            uuid::Uuid::new_v4().as_simple()
        );
        let _guard = ProbeGuard(target.clone());
        delete_probe_credential(&target);
        assert!(!cred_exists(&target, CRED_TYPE_DOMAIN_PASSWORD));
        write_domain_password(&target, "EXAMPLE\\alex", "synthetic-probe-secret").unwrap();
        assert!(cred_exists(&target, CRED_TYPE_DOMAIN_PASSWORD));
        assert_eq!(
            save_rdp_credential(
                target.trim_start_matches("TERMSRV/"),
                3389,
                "EXAMPLE",
                "alex",
                "synthetic-probe-secret",
                false
            ),
            Err(WinCredError::Exists)
        );
        delete_probe_credential(&target);
        assert!(!cred_exists(&target, CRED_TYPE_DOMAIN_PASSWORD));
    }
}
