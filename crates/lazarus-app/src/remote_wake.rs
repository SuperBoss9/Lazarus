//! Remote wake commands from confirmed interfaces. No password arguments.
use crate::storage::LocalSettings;
use lazarus_core::{Endpoint, MacAddress, WakeKind};
use std::{
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteCommand {
    pub program: PathBuf,
    pub args: Vec<String>,
}

pub trait CommandRunner {
    fn run(&self, command: &RemoteCommand) -> Result<String, String>;

    fn run_secret(
        &self,
        command: &RemoteCommand,
        password: Option<&str>,
    ) -> Result<String, String> {
        let _ = password;
        self.run(command)
    }

    fn cancelled(&self) -> bool {
        false
    }
}

pub struct StdCommandRunner {
    pub local_dir: PathBuf,
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl StdCommandRunner {
    pub fn new(local_dir: impl Into<PathBuf>) -> Self {
        Self {
            local_dir: local_dir.into(),
            cancel: None,
        }
    }

    pub fn with_cancel(
        local_dir: impl Into<PathBuf>,
        cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        Self {
            local_dir: local_dir.into(),
            cancel: Some(cancel),
        }
    }
}

impl CommandRunner for StdCommandRunner {
    fn run(&self, command: &RemoteCommand) -> Result<String, String> {
        run_command(
            command,
            Duration::from_secs(20),
            None,
            false,
            Some(&self.local_dir),
            self.cancel.as_deref(),
        )
    }

    fn run_secret(
        &self,
        command: &RemoteCommand,
        password: Option<&str>,
    ) -> Result<String, String> {
        match password.filter(|value| !value.is_empty()) {
            Some(secret) => run_command(
                command,
                Duration::from_secs(20),
                Some(secret),
                false,
                Some(&self.local_dir),
                self.cancel.as_deref(),
            ),
            None => run_command(
                command,
                Duration::from_secs(20),
                None,
                false,
                Some(&self.local_dir),
                self.cancel.as_deref(),
            ),
        }
    }

    fn cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::SeqCst))
    }
}

pub fn ssh_program(local: &LocalSettings) -> PathBuf {
    if !local.ssh_client.trim().is_empty() {
        return PathBuf::from(local.ssh_client.trim());
    }
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    PathBuf::from(root).join(r"System32\OpenSSH\ssh.exe")
}

pub fn safe_login(login: &str) -> bool {
    let login = login.trim();
    login.is_empty()
        || (login.len() <= 128
            && login.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'\\')
            }))
}

pub fn keenetic_wake_command(
    ssh: PathBuf,
    endpoint: &Endpoint,
    login: &str,
    mac: MacAddress,
) -> Result<RemoteCommand, String> {
    command(
        ssh,
        endpoint,
        login,
        &["ip", "hotspot", "wake", &mac.to_string()],
    )
}

pub fn keenetic_hotspot_command(
    ssh: PathBuf,
    endpoint: &Endpoint,
    login: &str,
) -> Result<RemoteCommand, String> {
    command(ssh, endpoint, login, &["show", "ip", "hotspot"])
}

pub fn linux_relay_command(
    ssh: PathBuf,
    endpoint: &Endpoint,
    login: &str,
    mac: MacAddress,
    broadcast: Ipv4Addr,
    port: u16,
) -> Result<RemoteCommand, String> {
    if broadcast.is_unspecified() || broadcast.is_multicast() {
        return Err("invalid broadcast".into());
    }
    command(
        ssh,
        endpoint,
        login,
        &[
            "wakeonlan",
            "-i",
            &broadcast.to_string(),
            "-p",
            &port.to_string(),
            &mac.to_string(),
        ],
    )
}

fn command(
    ssh: PathBuf,
    endpoint: &Endpoint,
    login: &str,
    remote: &[&str],
) -> Result<RemoteCommand, String> {
    if !safe_login(login) {
        return Err("unsafe login".into());
    }
    if remote.iter().any(|item| !safe_remote_arg(item)) {
        return Err("unsafe remote argument".into());
    }
    Ok(RemoteCommand {
        program: ssh,
        args: ssh_args(endpoint, login, remote),
    })
}

fn safe_remote_arg(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':'))
}

fn ssh_args(endpoint: &Endpoint, login: &str, remote: &[&str]) -> Vec<String> {
    let mut args = vec![
        "-p".into(),
        endpoint.port.get().to_string(),
        "-o".into(),
        "ConnectTimeout=8".into(),
    ];
    let destination = if login.trim().is_empty() {
        endpoint.host.as_str().to_owned()
    } else {
        format!("{}@{}", login.trim(), endpoint.host.as_str())
    };
    args.push(destination);
    args.extend(remote.iter().map(|item| (*item).to_owned()));
    args
}

pub fn decode_cli_output(bytes: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return text.to_owned();
    }
    #[cfg(windows)]
    {
        let cp1251 = decode_windows_code_page(bytes, 1251);
        let cp866 = decode_windows_code_page(bytes, 866);
        match (cp1251, cp866) {
            (Some(left), Some(right)) => {
                if cyrillic_count(&left) >= cyrillic_count(&right) {
                    left
                } else {
                    right
                }
            }
            (Some(left), None) => left,
            (None, Some(right)) => right,
            (None, None) => String::from_utf8_lossy(bytes).into_owned(),
        }
    }
    #[cfg(not(windows))]
    {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

#[cfg(windows)]
fn decode_windows_code_page(bytes: &[u8], code_page: u32) -> Option<String> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MultiByteToWideChar(
            code_page: u32,
            flags: u32,
            input: *const u8,
            input_len: i32,
            output: *mut u16,
            output_len: i32,
        ) -> i32;
    }
    if bytes.is_empty() {
        return Some(String::new());
    }
    let needed = unsafe {
        MultiByteToWideChar(
            code_page,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            std::ptr::null_mut(),
            0,
        )
    };
    if needed <= 0 {
        return None;
    }
    let mut wide = vec![0u16; needed as usize];
    let written = unsafe {
        MultiByteToWideChar(
            code_page,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            wide.as_mut_ptr(),
            needed,
        )
    };
    (written > 0).then(|| String::from_utf16_lossy(&wide[..written as usize]))
}

fn cyrillic_count(text: &str) -> usize {
    text.chars()
        .filter(|ch| ('\u{0400}'..='\u{04FF}').contains(ch))
        .count()
}

pub fn run_command(
    command: &RemoteCommand,
    timeout: Duration,
    password: Option<&str>,
    interactive_console: bool,
    local_dir: Option<&Path>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<String, String> {
    if !command.program.exists() {
        return Err("ssh client missing".into());
    }
    if command
        .args
        .iter()
        .any(|item| item.contains([';', '|', '&', '`', '\n', '\r']))
    {
        return Err("unsafe ssh argument".into());
    }
    let mut command = command.clone();
    if let Some(local_dir) = local_dir {
        if let Some((host, port)) = destination_host_port(&command.args) {
            let status = crate::ssh_hostkey::inspect_host_key(local_dir, &host, port);
            if let Some(error) = crate::ssh_hostkey::host_key_error(&status) {
                return Err(error);
            }
        }
        let mut pinned = crate::ssh_hostkey::ssh_hostkey_args(local_dir);
        pinned.append(&mut command.args);
        command.args = pinned;
    }
    if password.is_none() && !command.args.iter().any(|item| item == "BatchMode=yes") {
        command.args.insert(0, "BatchMode=yes".into());
        command.args.insert(0, "-o".into());
    }
    if password.is_some()
        && !command
            .args
            .iter()
            .any(|item| item == "NumberOfPasswordPrompts=1")
    {
        command.args.insert(0, "NumberOfPasswordPrompts=1".into());
        command.args.insert(0, "-o".into());
    }
    run_command_once(
        &command,
        timeout,
        password,
        interactive_console && password.is_none(),
        cancel,
    )
}

fn destination_host_port(args: &[String]) -> Option<(String, u16)> {
    let mut port = 22;
    let mut destination = None;
    let mut index = 0;
    while index < args.len() {
        if args[index] == "-p" {
            port = args.get(index + 1)?.parse().ok()?;
            index += 2;
            continue;
        }
        if args[index] == "-o" {
            index += 2;
            continue;
        }
        if !args[index].starts_with('-') {
            destination = Some(args[index].clone());
            break;
        }
        index += 1;
    }
    let destination = destination?;
    let host = destination
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(&destination);
    Some((host.to_owned(), port))
}

fn run_command_once(
    command: &RemoteCommand,
    timeout: Duration,
    password: Option<&str>,
    interactive_console: bool,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<String, String> {
    let mut process = Command::new(&command.program);
    process
        .args(&command.args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::SeqCst)) {
        return Err("ssh command cancelled".into());
    }
    let askpass = match password {
        Some(secret) => Some(crate::ssh_askpass::AskpassSession::start(secret, timeout)?),
        None => None,
    };
    if let Some(session) = askpass.as_ref() {
        crate::ssh_askpass::apply_askpass_env(&mut process, session);
        process.stdin(Stdio::null());
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        process.creation_flags(if interactive_console {
            CREATE_NEW_CONSOLE
        } else {
            CREATE_NO_WINDOW
        });
    }
    let mut child = process.spawn().map_err(|error| error.to_string())?;
    if let Some(session) = askpass.as_ref() {
        session.bind_parent(child.id());
    }
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let stdout_thread = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(pipe) = stdout.as_mut() {
            let _ = std::io::Read::read_to_end(pipe, &mut buffer);
        }
        buffer
    });
    let stderr_thread = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(pipe) = stderr.as_mut() {
            let _ = std::io::Read::read_to_end(pipe, &mut buffer);
        }
        buffer
    });
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = stdout_thread.join().unwrap_or_default();
                let stderr = stderr_thread.join().unwrap_or_default();
                if status.success() {
                    return Ok(decode_cli_output(&stdout));
                }
                let stderr = String::from_utf8_lossy(&stderr);
                return Err(if stderr.trim().is_empty() {
                    "ssh command failed".into()
                } else {
                    stderr.into_owned()
                });
            }
            Ok(None)
                if cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::SeqCst)) =>
            {
                let _ = child.kill();
                let _ = child.wait();
                return Err("ssh command cancelled".into());
            }
            Ok(None) if started.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("ssh command timed out".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(error) => return Err(error.to_string()),
        }
    }
}

pub fn linux_iface_command(
    ssh: PathBuf,
    endpoint: &Endpoint,
    login: &str,
) -> Result<RemoteCommand, String> {
    command(ssh, endpoint, login, &["ip", "-4", "-o", "addr", "show"])
}

pub fn parse_linux_ipv4_addrs(output: &str) -> Vec<lazarus_core::Ipv4Subnet> {
    let mut found = Vec::new();
    for line in output.lines() {
        let Some(rest) = line.split(" inet ").nth(1) else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let Some(cidr) = parts.next() else {
            continue;
        };
        let Some((addr, prefix)) = cidr.split_once('/') else {
            continue;
        };
        let Ok(address) = addr.parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(prefix) = prefix.parse::<u8>() else {
            continue;
        };
        if address.is_loopback() || address.is_unspecified() || prefix > 32 {
            continue;
        }
        let mut broadcast = lazarus_core::directed_broadcast(address, prefix);
        while let Some(token) = parts.next() {
            if token == "brd"
                && let Some(value) = parts.next()
                && let Ok(parsed) = value.parse::<Ipv4Addr>()
                && !parsed.is_unspecified()
                && !parsed.is_multicast()
            {
                broadcast = Some(parsed);
            }
        }
        if let (Some(broadcast), Some(mut subnet)) =
            (broadcast, lazarus_core::ipv4_subnet(address, prefix))
        {
            subnet.broadcast = broadcast;
            found.push(subnet);
        }
    }
    found
}

pub fn linux_relay_wake(
    ssh: PathBuf,
    method: &lazarus_core::WakeMethod,
    mac: MacAddress,
    target: Option<Ipv4Addr>,
    runner: &dyn CommandRunner,
    password: Option<&str>,
) -> Result<(), crate::wol::WakeError> {
    let WakeKind::LinuxSshRelay {
        endpoint,
        udp_port,
        broadcast,
    } = &method.kind
    else {
        return Err(crate::wol::WakeError::NoLocalMethod);
    };
    let dest = match broadcast {
        lazarus_core::BroadcastTarget::Manual(address) => *address,
        lazarus_core::BroadcastTarget::Auto => {
            let list = linux_iface_command(ssh.clone(), endpoint, &method.login)
                .map_err(crate::wol::WakeError::Send)?;
            let output = runner
                .run_secret(&list, password)
                .map_err(crate::wol::WakeError::RelayInterfaces)?;
            let interfaces = parse_linux_ipv4_addrs(&output);
            lazarus_core::select_broadcast_for_target(target, &interfaces)
                .map_err(|error| match error {
                    lazarus_core::BroadcastSelectError::NoTargetIpv4 => {
                        crate::wol::WakeError::NoTargetIpv4
                    }
                    lazarus_core::BroadcastSelectError::NoMatchingInterface => {
                        crate::wol::WakeError::NoLocalInterface
                    }
                    lazarus_core::BroadcastSelectError::AmbiguousInterfaces => {
                        crate::wol::WakeError::AmbiguousInterface
                    }
                })?
                .broadcast
        }
    };
    let wake = linux_relay_command(ssh, endpoint, &method.login, mac, dest, udp_port.get())
        .map_err(crate::wol::WakeError::Send)?;
    runner
        .run_secret(&wake, password)
        .map(|_| ())
        .map_err(crate::wol::WakeError::Send)
}

pub fn remote_from_kind(
    ssh: PathBuf,
    kind: &WakeKind,
    login: &str,
    mac: MacAddress,
) -> Option<RemoteCommand> {
    match kind {
        WakeKind::Keenetic {
            endpoint,
            transport: lazarus_core::RouterTransport::Ssh,
        } => keenetic_wake_command(ssh, endpoint, login, mac).ok(),
        WakeKind::LinuxSshRelay {
            endpoint,
            udp_port,
            broadcast: lazarus_core::BroadcastTarget::Manual(dest),
        } => linux_relay_command(ssh, endpoint, login, mac, *dest, udp_port.get()).ok(),
        _ => None,
    }
}

pub fn lookup_command(ssh: PathBuf, kind: &WakeKind, login: &str) -> Option<RemoteCommand> {
    match kind {
        WakeKind::Keenetic {
            endpoint,
            transport: lazarus_core::RouterTransport::Ssh,
        } => keenetic_hotspot_command(ssh, endpoint, login).ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lazarus_core::{Host, Port};

    fn endpoint() -> Endpoint {
        Endpoint {
            host: Host::parse("router.example").unwrap(),
            port: Port::new(22).unwrap(),
        }
    }

    #[test]
    fn keenetic_and_linux_commands_are_argv_not_shell() {
        let mac = MacAddress::parse("02:00:00:00:00:10").unwrap();
        let ssh = PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh.exe");
        let keenetic = keenetic_wake_command(ssh.clone(), &endpoint(), "admin", mac).unwrap();
        assert_eq!(
            keenetic.args,
            vec![
                "-p",
                "22",
                "-o",
                "ConnectTimeout=8",
                "admin@router.example",
                "ip",
                "hotspot",
                "wake",
                "02:00:00:00:00:10"
            ]
        );
        assert!(!keenetic.args.iter().any(|item| item.contains(';')));
        let relay = linux_relay_command(
            ssh,
            &endpoint(),
            "wake",
            mac,
            Ipv4Addr::new(192, 0, 2, 255),
            9,
        )
        .unwrap();
        assert_eq!(
            relay.args,
            vec![
                "-p",
                "22",
                "-o",
                "ConnectTimeout=8",
                "wake@router.example",
                "wakeonlan",
                "-i",
                "192.0.2.255",
                "-p",
                "9",
                "02:00:00:00:00:10"
            ]
        );
        assert!(
            !relay
                .args
                .iter()
                .any(|item| item.contains("StrictHostKeyChecking=no"))
        );
        let cp1251 = [0xCD, 0xEE, 0xF3, 0xF2]; // "Ноут" in Windows-1251
        assert!(
            decode_cli_output(&cp1251).contains('Н') || decode_cli_output(&cp1251).contains('н')
        );
        let lookup = keenetic_hotspot_command(PathBuf::from("ssh"), &endpoint(), "admin").unwrap();
        assert_eq!(
            lookup.args,
            vec![
                "-p",
                "22",
                "-o",
                "ConnectTimeout=8",
                "admin@router.example",
                "show",
                "ip",
                "hotspot"
            ]
        );
        assert!(
            keenetic_wake_command(PathBuf::from("ssh"), &endpoint(), "admin;reboot", mac).is_err()
        );
        assert!(!safe_login("wake user"));
    }

    #[test]
    fn linux_iface_parser_keeps_safe_ipv4_and_broadcast() {
        let parsed = parse_linux_ipv4_addrs(
            "1: lo    inet 127.0.0.1/8 scope host lo\n\
             2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\n\
             3: eth1    inet 198.51.100.8/24 brd 198.51.100.255 scope global eth1\n\
             bad line without inet\n\
             4: eth2    inet not-an-ip/24 brd 1.2.3.4\n",
        );
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].address, Ipv4Addr::new(192, 0, 2, 10));
        assert_eq!(parsed[0].broadcast, Ipv4Addr::new(192, 0, 2, 255));
        let command = linux_iface_command(PathBuf::from("ssh"), &endpoint(), "wake").unwrap();
        assert_eq!(command.args[5..], ["ip", "-4", "-o", "addr", "show"]);
        assert!(linux_iface_command(PathBuf::from("ssh"), &endpoint(), "wake;id").is_err());
    }
}
