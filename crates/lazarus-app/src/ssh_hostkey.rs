//! SSH host-key checks for internal operations. Secrets are not sent first.
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostKeyStatus {
    Trusted,
    Unknown {
        fingerprint: String,
        lines: Vec<String>,
    },
    Changed {
        fingerprint: String,
    },
    Unavailable(String),
}

pub fn known_hosts_path(local_dir: &Path) -> PathBuf {
    local_dir.join("ssh").join("known_hosts")
}

pub fn inspect_host_key(local_dir: &Path, host: &str, port: u16) -> HostKeyStatus {
    if !safe_host(host) {
        return HostKeyStatus::Unavailable("unsafe ssh host".into());
    }
    let scanned = match scan_host_keys(host, port) {
        Ok(value) => value
            .into_iter()
            .map(|line| normalize_host_key_line(host, port, &line))
            .collect::<Vec<_>>(),
        Err(error) => return HostKeyStatus::Unavailable(error),
    };
    let fingerprint = fingerprints_of(&scanned);
    let path = known_hosts_path(local_dir);
    let stored = stored_keys(&path, host, port);
    if stored.is_empty() {
        return HostKeyStatus::Unknown {
            fingerprint,
            lines: scanned,
        };
    }
    let mut missing = false;
    for line in &scanned {
        let Some(kind) = key_kind(line) else {
            continue;
        };
        match stored.iter().find(|item| key_kind(item) == Some(kind)) {
            Some(existing) if keys_match(existing, line) => {}
            Some(_) => return HostKeyStatus::Changed { fingerprint },
            None => missing = true,
        }
    }
    if missing {
        HostKeyStatus::Unknown {
            fingerprint,
            lines: scanned,
        }
    } else {
        HostKeyStatus::Trusted
    }
}

pub fn trust_host_keys(local_dir: &Path, lines: &[String]) -> Result<(), String> {
    let valid: Vec<_> = lines
        .iter()
        .map(|line| line.trim())
        .filter(|line| is_host_key_line(line))
        .collect();
    if valid.is_empty() {
        return Err("invalid host key".into());
    }
    let path = known_hosts_path(local_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|error| error.to_string())?;
    for line in valid {
        if existing.lines().any(|stored| stored.trim() == line) {
            continue;
        }
        writeln!(file, "{line}").map_err(|error| error.to_string())?;
    }
    Ok(())
}

pub fn ssh_hostkey_args(local_dir: &Path) -> Vec<String> {
    let path = known_hosts_file_arg(&known_hosts_path(local_dir));
    vec![
        "-o".into(),
        "StrictHostKeyChecking=yes".into(),
        "-o".into(),
        format!("UserKnownHostsFile={path}"),
        "-o".into(),
        "GlobalKnownHostsFile=NUL".into(),
    ]
}

fn known_hosts_file_arg(path: &Path) -> String {
    let value = path.display().to_string().replace('\\', "/");
    if value.contains(' ') {
        format!("\"{value}\"")
    } else {
        value
    }
}

fn scan_host_keys(host: &str, port: u16) -> Result<Vec<String>, String> {
    let mut lines = scan_host_keys_with_keyscan(host, port).unwrap_or_default();
    if lines.is_empty() {
        lines = scan_host_keys_with_ssh(host, port)?;
    }
    if lines.is_empty() {
        Err("could not read the SSH host key".into())
    } else {
        Ok(lines)
    }
}

fn scan_host_keys_with_keyscan(host: &str, port: u16) -> Result<Vec<String>, String> {
    let keyscan = keyscan_path();
    if !keyscan.exists() {
        return Err("ssh-keyscan was not found".into());
    }
    let mut command = hidden_command(keyscan);
    let output = command
        .args(["-p", &port.to_string(), "-T", "5", host])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|error| error.to_string())?;
    Ok(collect_host_key_lines(&output.stdout, &output.stderr))
}

fn scan_host_keys_with_ssh(host: &str, port: u16) -> Result<Vec<String>, String> {
    let ssh = ssh_path();
    if !ssh.exists() {
        return Err("ssh client missing".into());
    }
    let dir = std::env::temp_dir().join(format!("lazarus-hostscan-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    let known = dir.join("known_hosts");
    let mut command = hidden_command(ssh);
    let output = command
        .args([
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "HashKnownHosts=no",
            "-o",
            &format!("UserKnownHostsFile={}", known_hosts_file_arg(&known)),
            "-o",
            "GlobalKnownHostsFile=NUL",
            "-o",
            "ConnectTimeout=8",
            "-p",
            &port.to_string(),
            host,
            "exit",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();
    let lines = fs::read_to_string(&known)
        .ok()
        .map(|text| {
            text.lines()
                .map(str::trim)
                .filter(|line| is_host_key_line(line))
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let _ = fs::remove_dir_all(&dir);
    output.map_err(|error| error.to_string())?;
    if lines.is_empty() {
        Err("could not read the SSH host key".into())
    } else {
        Ok(lines)
    }
}

fn collect_host_key_lines(stdout: &[u8], stderr: &[u8]) -> Vec<String> {
    let mut text = String::from_utf8_lossy(stdout).into_owned();
    text.push('\n');
    text.push_str(&String::from_utf8_lossy(stderr));
    text.lines()
        .map(str::trim)
        .filter(|line| is_host_key_line(line))
        .map(ToOwned::to_owned)
        .collect()
}

fn fingerprints_of(lines: &[String]) -> String {
    let prints: Vec<_> = lines
        .iter()
        .map(|line| fingerprint_of(line).unwrap_or_else(|_| line.clone()))
        .collect();
    prints.join("\n")
}

fn fingerprint_of(line: &str) -> Result<String, String> {
    let dir = std::env::temp_dir().join(format!("lazarus-hostkey-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    let path = dir.join("scan.pub");
    fs::write(&path, format!("{line}\n")).map_err(|error| error.to_string())?;
    let mut command = hidden_command(keygen_path());
    let output = command
        .args(["-lf", &path.to_string_lossy()])
        .stdin(Stdio::null())
        .output()
        .map_err(|error| error.to_string());
    let _ = fs::remove_dir_all(&dir);
    let output = output?;
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines()
        .next()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| "could not fingerprint the SSH host key".into())
}

fn stored_keys(path: &Path, host: &str, port: u16) -> Vec<String> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let names = host_aliases(host, port);
    text.lines()
        .map(str::trim)
        .filter(|line| is_host_key_line(line))
        .filter(|line| {
            line.split_whitespace()
                .next()
                .is_some_and(|name| names.iter().any(|alias| alias == name))
        })
        .map(ToOwned::to_owned)
        .collect()
}

fn keys_match(stored: &str, scanned: &str) -> bool {
    let stored_key = stored.split_whitespace().nth(2);
    let scanned_key = scanned.split_whitespace().nth(2);
    stored_key.is_some() && stored_key == scanned_key
}

fn normalize_host_key_line(host: &str, port: u16, line: &str) -> String {
    let mut parts = line.split_whitespace();
    let _ = parts.next();
    let kind = parts.next().unwrap_or_default();
    let material = parts.next().unwrap_or_default();
    if port == 22 {
        format!("{host} {kind} {material}")
    } else {
        format!("[{host}]:{port} {kind} {material}")
    }
}

fn key_kind(line: &str) -> Option<&str> {
    line.split_whitespace().nth(1)
}

fn is_host_key_line(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    let Some(name) = parts.next() else {
        return false;
    };
    let Some(kind) = parts.next() else {
        return false;
    };
    let Some(material) = parts.next() else {
        return false;
    };
    !name.is_empty()
        && !name.ends_with(':')
        && (kind.starts_with("ssh-") || kind.starts_with("ecdsa-"))
        && material.len() > 16
        && material
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
}

fn host_aliases(host: &str, port: u16) -> Vec<String> {
    if port == 22 {
        vec![host.to_owned(), format!("[{host}]:{port}")]
    } else {
        vec![format!("[{host}]:{port}")]
    }
}

fn safe_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'_'))
}

fn hidden_command(program: PathBuf) -> Command {
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

fn ssh_path() -> PathBuf {
    openssh_tool("ssh.exe")
}

fn keyscan_path() -> PathBuf {
    openssh_tool("ssh-keyscan.exe")
}

fn keygen_path() -> PathBuf {
    openssh_tool("ssh-keygen.exe")
}

fn openssh_tool(name: &str) -> PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    PathBuf::from(root).join(r"System32\OpenSSH").join(name)
}

pub fn host_key_error(status: &HostKeyStatus) -> Option<String> {
    match status {
        HostKeyStatus::Trusted => None,
        HostKeyStatus::Unknown { fingerprint, .. } => Some(format!(
            "Confirm the SSH host key before sending a password. Fingerprint: {fingerprint}"
        )),
        HostKeyStatus::Changed { fingerprint } => Some(format!(
            "The SSH host key changed. The operation was blocked. Fingerprint: {fingerprint}"
        )),
        HostKeyStatus::Unavailable(error) => Some(error.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_aliases_and_key_compare_stay_local() {
        assert!(host_aliases("router.example", 22).contains(&"router.example".into()));
        assert!(host_aliases("router.example", 2222).contains(&"[router.example]:2222".into()));
        assert!(!host_aliases("router.example", 2222).contains(&"router.example".into()));
        assert!(keys_match(
            "router.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyMaterialForTestsOnly",
            "[router.example]:22 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyMaterialForTestsOnly"
        ));
        assert!(!keys_match(
            "router.example ssh-ed25519 AAAAold",
            "router.example ssh-ed25519 AAAAnew"
        ));
        assert!(!safe_host("router.example;reboot"));
    }

    #[test]
    fn keyscan_noise_is_not_treated_as_a_host_key() {
        assert!(!is_host_key_line(
            "192.168.1.1: Connection closed by remote host"
        ));
        assert!(!is_host_key_line("# 192.168.1.1:22 SSH-2.0-server"));
        assert!(is_host_key_line(
            "router.example ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyMaterialForTestsOnly"
        ));
        assert!(is_host_key_line(
            "router.example ecdsa-sha2-nistp521 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyMaterialForTestsOnly"
        ));
    }

    #[test]
    fn changed_or_unknown_keys_do_not_look_trusted() {
        let unknown = HostKeyStatus::Unknown {
            fingerprint: "SHA256:example".into(),
            lines: vec!["router.example ssh-ed25519 AAAA".into()],
        };
        let changed = HostKeyStatus::Changed {
            fingerprint: "SHA256:other".into(),
        };
        assert!(host_key_error(&unknown).unwrap().contains("Confirm"));
        assert!(host_key_error(&changed).unwrap().contains("blocked"));
        assert!(host_key_error(&HostKeyStatus::Trusted).is_none());
    }
}
