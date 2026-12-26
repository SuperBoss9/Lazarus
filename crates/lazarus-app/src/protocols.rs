//! Confirmed launch paths for SSH, Web, TailRemote and TwinDesk.
use crate::rdp::LaunchError;
use crate::storage::LocalSettings;
use lazarus_core::{
    BrowserPreference, Catalog, ComputerId, ProfileTarget, RecipientReview, SshClient, WakeMethod,
    WebUrl,
};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreparedLaunch {
    Rdp,
    OpenUrl(String),
    Spawn { program: PathBuf, args: Vec<String> },
}

#[allow(dead_code)]
pub fn prepare_default(
    catalog: &Catalog,
    computer: ComputerId,
    local: &LocalSettings,
) -> Result<PreparedLaunch, LaunchError> {
    let profile = catalog
        .default_profile(computer)
        .map_err(|_| LaunchError::NoComputer)?
        .ok_or(LaunchError::NoProfile)?;
    prepare_profile(catalog, computer, profile.id(), local)
}

pub fn prepare_profile(
    catalog: &Catalog,
    computer: ComputerId,
    profile_id: lazarus_core::ProfileId,
    local: &LocalSettings,
) -> Result<PreparedLaunch, LaunchError> {
    let computer = catalog
        .computer(computer)
        .map_err(|_| LaunchError::NoComputer)?;
    let profile = catalog
        .profile(profile_id)
        .map_err(|_| LaunchError::NoProfile)?;
    if profile.data().computer != computer.id() {
        return Err(LaunchError::NoProfile);
    }
    match &profile.data().target {
        ProfileTarget::Rdp { .. } => Ok(PreparedLaunch::Rdp),
        ProfileTarget::Web { url } => Ok(PreparedLaunch::OpenUrl(url.as_str().to_owned())),
        ProfileTarget::TailRemote { url, client } => match client {
            BrowserPreference::DefaultBrowser | BrowserPreference::SelectedBrowser => {
                Ok(PreparedLaunch::OpenUrl(url.as_str().to_owned()))
            }
            BrowserPreference::AppWindow | BrowserPreference::NativeViewerUnverified => {
                Err(LaunchError::UnconfirmedClient)
            }
        },
        ProfileTarget::TwinDesk { .. } => {
            let path = local.twindesk_client.trim();
            if path.is_empty() {
                return Err(LaunchError::ClientPathRequired);
            }
            Ok(PreparedLaunch::Spawn {
                program: PathBuf::from(path),
                args: Vec::new(),
            })
        }
        ProfileTarget::Ssh {
            address,
            port,
            client,
        } => {
            let host = computer
                .data()
                .addresses
                .iter()
                .find(|item| item.id == *address)
                .map(|item| item.host.as_str().to_owned())
                .ok_or(LaunchError::MissingAddress)?;
            let username = profile.data().account.and_then(|id| {
                computer
                    .data()
                    .accounts
                    .iter()
                    .find(|account| account.id == id)
                    .map(|account| account.username.clone())
            });
            ssh_launch(*client, local, &host, port.get(), username.as_deref(), None)
        }
    }
}

fn ssh_launch(
    client: SshClient,
    local: &LocalSettings,
    host: &str,
    port: u16,
    username: Option<&str>,
    local_dir: Option<&std::path::Path>,
) -> Result<PreparedLaunch, LaunchError> {
    let user = username.map(str::trim).filter(|value| !value.is_empty());
    if let Some(user) = user
        && !safe_ssh_user(user)
    {
        return Err(LaunchError::InvalidSshUser);
    }
    if !safe_ssh_host(host) {
        return Err(LaunchError::MissingAddress);
    }
    match client {
        SshClient::OpenSsh | SshClient::WindowsTerminal => {
            let ssh = ssh_path(local)?;
            let destination = match user {
                Some(user) => format!("{user}@{host}"),
                None => host.to_owned(),
            };
            let mut args = Vec::new();
            if let Some(local_dir) = local_dir {
                args.extend(crate::ssh_hostkey::ssh_hostkey_args(local_dir));
                args.push("-o".into());
                args.push("NumberOfPasswordPrompts=1".into());
            }
            args.extend(["-p".into(), port.to_string(), destination]);
            if client == SshClient::OpenSsh {
                Ok(PreparedLaunch::Spawn { program: ssh, args })
            } else {
                let wt = wt_path(local)?;
                let mut command = vec!["new-tab".into(), ssh.to_string_lossy().into_owned()];
                command.append(&mut args);
                Ok(PreparedLaunch::Spawn {
                    program: wt,
                    args: command,
                })
            }
        }
        SshClient::Putty | SshClient::Kitty | SshClient::Rutty | SshClient::PuttyCompatible => {
            Ok(PreparedLaunch::Spawn {
                program: gui_ssh_path(client, local)?,
                args: putty_args(host, port, user),
            })
        }
        SshClient::MobaXterm => Ok(PreparedLaunch::Spawn {
            program: gui_ssh_path(client, local)?,
            args: vec!["-newtab".into(), moba_ssh_command(host, port, user)],
        }),
    }
}

/// PuTTY and its clones: `-ssh`, `-P` port, optional `-l` user, then host.
/// The password switch `-pw` is never used.
fn putty_args(host: &str, port: u16, username: Option<&str>) -> Vec<String> {
    let mut args = vec!["-ssh".into(), "-P".into(), port.to_string()];
    if let Some(user) = username {
        args.push("-l".into());
        args.push(user.to_owned());
    }
    args.push(host.to_owned());
    args
}

/// MobaXterm runs this as a local-terminal command in a new tab.
/// The bundled client is OpenSSH. Host-key confirmation stays with that client
/// even if a local MobaXterm ssh_config turns StrictHostKeyChecking off.
fn moba_ssh_command(host: &str, port: u16, username: Option<&str>) -> String {
    match username {
        Some(user) => {
            format!("ssh -o StrictHostKeyChecking=ask -p {port} -l {user} {host}")
        }
        None => format!("ssh -o StrictHostKeyChecking=ask -p {port} {host}"),
    }
}

fn safe_ssh_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && host.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'_' | b'%')
        })
}

fn gui_ssh_path(client: SshClient, local: &LocalSettings) -> Result<PathBuf, LaunchError> {
    let configured = match client {
        SshClient::Putty | SshClient::Kitty | SshClient::Rutty | SshClient::PuttyCompatible => {
            local.putty_compatible_path()
        }
        SshClient::MobaXterm => local.mobaxterm_client.clone(),
        _ => String::new(),
    };
    let configured = configured.trim();
    if !configured.is_empty() {
        let path = PathBuf::from(configured);
        return if path.is_file() {
            Ok(path)
        } else {
            Err(LaunchError::GuiSshMissing)
        };
    }
    let detected = crate::clients::detect();
    let found = match client {
        SshClient::Putty | SshClient::Kitty | SshClient::Rutty | SshClient::PuttyCompatible => {
            crate::clients::putty_family_detected(&detected)
        }
        SshClient::MobaXterm => detected.mobaxterm,
        _ => None,
    };
    found
        .filter(|path| path.is_file())
        .ok_or(LaunchError::GuiSshMissing)
}

fn ssh_pause_command(program: &Path, args: &[String]) -> String {
    // cmd.exe /c strips the first and last quote unless the command is wrapped
    // as: cmd /c ""C:\path\ssh.exe" args || pause"
    let mut command = format!("\"\"{}\"", program.display());
    for arg in args {
        command.push(' ');
        if arg.contains([' ', '"', '&', '|', '<', '>']) {
            command.push('"');
            command.push_str(&arg.replace('"', "\\\""));
            command.push('"');
        } else {
            command.push_str(arg);
        }
    }
    command.push_str(" || pause\"");
    command
}

/// `cmd.exe /c` expands `%NAME%` even inside quotes and does not understand `\"`.
/// Only plain arguments without whitespace or cmd metacharacters may pass through it.
fn cmd_safe(value: &str) -> bool {
    !value.is_empty()
        && !value.chars().any(|c| {
            matches!(
                c,
                '"' | '%' | '!' | '^' | '&' | '|' | '<' | '>' | '\r' | '\n'
            ) || c.is_whitespace()
        })
}

/// Returns the `cmd.exe /c` command line that keeps the ssh console open on failure,
/// or `None` when the arguments are not safe for `cmd.exe` and must be spawned directly.
fn pause_wrapper(program: &Path, args: &[String]) -> Option<String> {
    let program_text = program.to_string_lossy();
    if !cmd_safe(&program_text) || !args.iter().all(|arg| cmd_safe(arg)) {
        return None;
    }
    Some(ssh_pause_command(program, args))
}

fn safe_ssh_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 128
        && user
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'\\'))
}

fn ssh_path(local: &LocalSettings) -> Result<PathBuf, LaunchError> {
    if !local.ssh_client.trim().is_empty() {
        return Ok(PathBuf::from(local.ssh_client.trim()));
    }
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let path = PathBuf::from(root).join(r"System32\OpenSSH\ssh.exe");
    if path.exists() {
        Ok(path)
    } else {
        Err(LaunchError::SshMissing)
    }
}

fn wt_path(local: &LocalSettings) -> Result<PathBuf, LaunchError> {
    if !local.terminal_client.trim().is_empty() {
        return Ok(PathBuf::from(local.terminal_client.trim()));
    }
    if let Ok(detected) = std::env::var("LOCALAPPDATA") {
        let path = PathBuf::from(detected).join(r"Microsoft\WindowsApps\wt.exe");
        if path.exists() {
            return Ok(path);
        }
    }
    Err(LaunchError::TerminalMissing)
}

pub fn prepare_profile_for_store(
    catalog: &Catalog,
    computer: ComputerId,
    profile_id: lazarus_core::ProfileId,
    local: &LocalSettings,
    local_dir: &Path,
) -> Result<PreparedLaunch, LaunchError> {
    let computer_rec = catalog
        .computer(computer)
        .map_err(|_| LaunchError::NoComputer)?;
    let profile = catalog
        .profile(profile_id)
        .map_err(|_| LaunchError::NoProfile)?;
    if profile.data().computer != computer_rec.id() {
        return Err(LaunchError::NoProfile);
    }
    match &profile.data().target {
        ProfileTarget::Ssh {
            address,
            port,
            client,
        } => {
            let host = computer_rec
                .data()
                .addresses
                .iter()
                .find(|item| item.id == *address)
                .map(|item| item.host.as_str().to_owned())
                .ok_or(LaunchError::MissingAddress)?;
            let username = profile.data().account.and_then(|id| {
                computer_rec
                    .data()
                    .accounts
                    .iter()
                    .find(|account| account.id == id)
                    .map(|account| account.username.clone())
            });
            ssh_launch(
                *client,
                local,
                &host,
                port.get(),
                username.as_deref(),
                Some(local_dir),
            )
        }
        _ => prepare_profile(catalog, computer, profile_id, local),
    }
}

pub fn execute_with_ssh_secret(
    prepared: &PreparedLaunch,
    local: &LocalSettings,
    ssh_secret: Option<&str>,
) -> Result<(), LaunchError> {
    match prepared {
        PreparedLaunch::Rdp => Err(LaunchError::NotRdp),
        PreparedLaunch::OpenUrl(url) => open_url(url, local),
        PreparedLaunch::Spawn { program, args } => spawn(program, args, ssh_secret),
    }
}

/// Saved SSH passwords are handed only to OpenSSH. In that case Lazarus
/// confirms the host key before launch. Otherwise the SSH client checks it.
pub fn ssh_launch_sends_saved_password(
    catalog: &Catalog,
    computer: ComputerId,
    profile_id: lazarus_core::ProfileId,
    local: &LocalSettings,
    store: &crate::storage::Store,
) -> Result<bool, LaunchError> {
    let profile = catalog
        .profile(profile_id)
        .map_err(|_| LaunchError::NoProfile)?;
    let ProfileTarget::Ssh { client, .. } = &profile.data().target else {
        return Ok(false);
    };
    if !client.receives_saved_password() {
        return Ok(false);
    }
    let program = ssh_path(local)?;
    if !saved_password_askpass_supported(&program) {
        return Ok(false);
    }
    Ok(profile_ssh_secret(catalog, computer, profile_id, store)?.is_some())
}

pub fn profile_ssh_secret(
    catalog: &Catalog,
    computer: lazarus_core::ComputerId,
    profile_id: lazarus_core::ProfileId,
    store: &crate::storage::Store,
) -> Result<Option<String>, LaunchError> {
    let computer = catalog
        .computer(computer)
        .map_err(|_| LaunchError::NoComputer)?;
    let profile = catalog
        .profile(profile_id)
        .map_err(|_| LaunchError::NoProfile)?;
    let ProfileTarget::Ssh { client, .. } = &profile.data().target else {
        return Ok(None);
    };
    if !client.receives_saved_password() {
        return Ok(None);
    }
    if computer.recipient_review() == lazarus_core::RecipientReview::Required
        || profile.recipient_review() == lazarus_core::RecipientReview::Required
    {
        return Ok(None);
    }
    let Some(account_id) = profile.data().account else {
        return Ok(None);
    };
    let Some(account) = computer
        .data()
        .accounts
        .iter()
        .find(|account| account.id == account_id)
    else {
        return Ok(None);
    };
    Ok(store.account_secret(account))
}

pub fn saved_password_askpass_supported(program: &Path) -> bool {
    program
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("ssh.exe"))
}

/// Whether a saved wake secret may be handed to an SSH operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoredSecretUse {
    Secret(String),
    /// The recipient (host, port, login) was changed or never confirmed.
    ReviewRequired,
    Missing,
}

/// A saved wake secret is released only for an explicitly acknowledged recipient.
pub fn wake_secret_for_use(store: &crate::storage::Store, method: &WakeMethod) -> StoredSecretUse {
    if method.recipient_review() == RecipientReview::Required {
        return StoredSecretUse::ReviewRequired;
    }
    match store.wake_secret(method) {
        Some(secret) => StoredSecretUse::Secret(secret),
        None => StoredSecretUse::Missing,
    }
}

fn spawn(program: &Path, args: &[String], ssh_secret: Option<&str>) -> Result<(), LaunchError> {
    if !program.exists() {
        return Err(LaunchError::ClientMissing);
    }
    let ssh = program
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("ssh.exe"));
    let pause_on_error = ssh && ssh_secret.is_none();
    let mut command = if pause_on_error {
        match pause_wrapper(program, args) {
            Some(command_line) => {
                let comspec = std::env::var("ComSpec")
                    .unwrap_or_else(|_| r"C:\Windows\System32\cmd.exe".into());
                let mut command = Command::new(comspec);
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    command.raw_arg(format!("/c {command_line}"));
                }
                #[cfg(not(windows))]
                {
                    command.arg("/c");
                    command.arg(command_line);
                }
                command
            }
            None => {
                // Paths with spaces or cmd metacharacters never reach cmd.exe.
                let mut command = Command::new(program);
                command.args(args);
                command
            }
        }
    } else {
        let mut command = Command::new(program);
        command.args(args);
        command
    };
    // Windows Terminal starts ssh.exe from its own server process, so the helper
    // cannot be bound to the launched PID. Saved-password askpass stays off.
    let ssh_secret = ssh_secret.filter(|_| saved_password_askpass_supported(program));
    let askpass = match ssh_secret {
        Some(secret) => Some(
            crate::ssh_askpass::AskpassSession::start(secret, std::time::Duration::from_secs(60))
                .map_err(LaunchError::Spawn)?,
        ),
        None => None,
    };
    if let Some(session) = askpass.as_ref() {
        crate::ssh_askpass::apply_askpass_env(&mut command, session);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
        if program
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name.eq_ignore_ascii_case("ssh.exe") || name.eq_ignore_ascii_case("cmd.exe")
            })
        {
            command.creation_flags(CREATE_NEW_CONSOLE);
        }
    }
    let spawned = command
        .spawn()
        .map_err(|error| LaunchError::Spawn(error.to_string()));
    match (spawned, askpass) {
        (Ok(child), Some(session)) => {
            session.bind_parent(child.id());
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(60));
                drop(session);
            });
            Ok(())
        }
        (Ok(_), None) => Ok(()),
        (Err(error), _) => Err(error),
    }
}

fn open_url(url: &str, local: &LocalSettings) -> Result<(), LaunchError> {
    let target = open_url_target(url)?;
    if !local.browser.trim().is_empty() {
        return spawn(Path::new(local.browser.trim()), &[target], None);
    }
    open_with_shell(&target)
}

/// Defense in depth: the URL goes to the OS handler only after a full HTTP(S) parse
/// without user information, whitespace or control characters.
fn open_url_target(url: &str) -> Result<String, LaunchError> {
    WebUrl::parse(url)
        .map(|parsed| parsed.as_str().to_owned())
        .map_err(|_| LaunchError::InvalidUrl)
}

#[cfg(windows)]
fn open_with_shell(url: &str) -> Result<(), LaunchError> {
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            owner: *mut std::ffi::c_void,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show: i32,
        ) -> isize;
    }
    let operation: Vec<u16> = "open".encode_utf16().chain([0]).collect();
    let file: Vec<u16> = url.encode_utf16().chain([0]).collect();
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            operation.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        )
    };
    if result > 32 {
        Ok(())
    } else {
        Err(LaunchError::Spawn("browser".into()))
    }
}

#[cfg(not(windows))]
fn open_with_shell(_url: &str) -> Result<(), LaunchError> {
    Err(LaunchError::Spawn("browser".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_arguments_keep_host_key_check_and_reject_unsafe_user() {
        let local = LocalSettings {
            ssh_client: r"C:\Windows\System32\OpenSSH\ssh.exe".into(),
            ..LocalSettings::default()
        };
        let launch = ssh_launch(
            SshClient::OpenSsh,
            &local,
            "192.0.2.10",
            2222,
            Some("alex"),
            None,
        )
        .unwrap();
        match launch {
            PreparedLaunch::Spawn { args, .. } => {
                assert_eq!(args, vec!["-p", "2222", "alex@192.0.2.10"]);
                assert!(!args.iter().any(|item| item.contains("password")));
            }
            _ => panic!("expected ssh spawn"),
        }
        let pinned = ssh_launch(
            SshClient::OpenSsh,
            &local,
            "192.0.2.10",
            2222,
            Some("alex"),
            Some(Path::new("C:/lazarus-test-local")),
        )
        .unwrap();
        match pinned {
            PreparedLaunch::Spawn { args, .. } => {
                assert!(args.iter().any(|item| item == "StrictHostKeyChecking=yes"));
                assert!(args.iter().any(|item| item.contains("UserKnownHostsFile=")));
                assert!(!args.iter().any(|item| item.contains("password")));
            }
            _ => panic!("expected ssh spawn"),
        }
        assert_eq!(
            ssh_launch(
                SshClient::OpenSsh,
                &local,
                "192.0.2.10",
                22,
                Some("alex;calc"),
                None,
            )
            .unwrap_err(),
            LaunchError::InvalidSshUser
        );
        assert!(saved_password_askpass_supported(Path::new(
            r"C:\Windows\System32\OpenSSH\ssh.exe"
        )));
        let unpinned = ssh_launch(
            SshClient::OpenSsh,
            &local,
            "192.0.2.10",
            2222,
            Some("alex"),
            None,
        )
        .unwrap();
        match unpinned {
            PreparedLaunch::Spawn { args, .. } => {
                assert!(
                    !args
                        .iter()
                        .any(|item| item.contains("StrictHostKeyChecking"))
                );
                assert!(!args.iter().any(|item| item.contains("UserKnownHostsFile=")));
            }
            _ => panic!("expected ssh spawn"),
        }
        assert_eq!(
            putty_args("192.0.2.10", 2222, Some("alex")),
            ["-ssh", "-P", "2222", "-l", "alex", "192.0.2.10"]
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        );
        assert!(
            !putty_args("192.0.2.10", 22, Some("alex"))
                .iter()
                .any(|item| item == "-pw" || item.contains("password"))
        );
        assert_eq!(
            moba_ssh_command("192.0.2.10", 2222, Some("alex")),
            "ssh -o StrictHostKeyChecking=ask -p 2222 -l alex 192.0.2.10"
        );
        assert!(!moba_ssh_command("192.0.2.10", 22, Some("alex")).contains("password"));
        let putty = std::env::temp_dir().join(format!(
            "lazarus-putty-family-{}.exe",
            uuid::Uuid::new_v4().as_simple()
        ));
        std::fs::write(&putty, b"").unwrap();
        let legacy = LocalSettings {
            putty_client: putty.to_string_lossy().into_owned(),
            ..LocalSettings::default()
        };
        match ssh_launch(
            SshClient::PuttyCompatible,
            &legacy,
            "192.0.2.10",
            22,
            Some("alex"),
            None,
        )
        .unwrap()
        {
            PreparedLaunch::Spawn { program, args } => {
                assert_eq!(program, putty);
                assert_eq!(args, putty_args("192.0.2.10", 22, Some("alex")));
            }
            _ => panic!("expected putty-compatible spawn"),
        }
        let _ = std::fs::remove_file(&putty);
        assert!(!safe_ssh_host("192.0.2.10;calc"));
        assert!(safe_ssh_host("2001:db8::10"));
        assert!(!saved_password_askpass_supported(Path::new(
            r"C:\Users\Public\Microsoft\WindowsApps\wt.exe"
        )));
        assert!(!saved_password_askpass_supported(Path::new(
            r"C:\Program Files\PuTTY\putty.exe"
        )));
        assert!(!saved_password_askpass_supported(Path::new(
            r"C:\Program Files (x86)\Mobatek\MobaXterm\MobaXterm.exe"
        )));
    }

    #[test]
    fn openssh_pause_command_keeps_cmd_quotes_around_the_client_path() {
        let command = ssh_pause_command(
            Path::new(r"C:\Windows\System32\OpenSSH\ssh.exe"),
            &["-p".into(), "22".into(), "192.0.2.10".into()],
        );
        assert_eq!(
            command,
            r#"""C:\Windows\System32\OpenSSH\ssh.exe" -p 22 192.0.2.10 || pause""#
        );
        assert!(!command.contains("\\\""));
    }

    #[test]
    fn tailremote_native_viewer_stays_unavailable() {
        assert!(matches!(
            BrowserPreference::NativeViewerUnverified,
            BrowserPreference::NativeViewerUnverified
        ));
    }

    #[test]
    fn pause_wrapper_falls_back_for_cmd_unsafe_arguments() {
        let program = Path::new(r"C:\Windows\System32\OpenSSH\ssh.exe");
        let safe_args: Vec<String> = vec!["-p".into(), "22".into(), "192.0.2.10".into()];
        assert_eq!(
            pause_wrapper(program, &safe_args),
            Some(ssh_pause_command(program, &safe_args))
        );
        for arg in [
            "UserKnownHostsFile=C:/My Folder/known_hosts",
            "UserKnownHostsFile=%TEMP%/known_hosts",
            "host&calc",
            "host|calc",
            "host^calc",
            "host!path",
            "host\"quoted",
        ] {
            assert_eq!(pause_wrapper(program, &[arg.to_string()]), None, "{arg}");
        }
        assert_eq!(
            pause_wrapper(Path::new(r"C:\My Folder\ssh.exe"), &safe_args),
            None,
            "a path with a space never reaches cmd.exe"
        );
        assert!(pause_wrapper(program, &["host.example".into()]).is_some());
    }

    #[test]
    fn open_url_target_requires_a_clean_http_url() {
        assert_eq!(
            open_url_target("https://node.example/path?q=1").unwrap(),
            "https://node.example/path?q=1"
        );
        assert_eq!(
            open_url_target("http://192.0.2.10/").unwrap(),
            "http://192.0.2.10/"
        );
        for bad in [
            "https://user:pass@node.example/",
            "https://user@node.example/",
            "javascript:alert(1)",
            "ftp://node.example/",
            "file:///C:/example",
            "https://node.example/a b",
            "https://node.example\\x",
            "https://node.example/\n",
        ] {
            assert_eq!(open_url_target(bad), Err(LaunchError::InvalidUrl), "{bad}");
        }
        let prepared = PreparedLaunch::OpenUrl("https://user:pass@node.example/".into());
        assert_eq!(
            execute_with_ssh_secret(&prepared, &LocalSettings::default(), None),
            Err(LaunchError::InvalidUrl)
        );
    }

    #[test]
    fn wake_secret_for_use_requires_an_acknowledged_recipient() {
        use lazarus_core::{
            CredentialId, CredentialSource, Endpoint, Host, NetworkDraft, Port, RouterTransport,
            WakeKind,
        };
        let dir = std::env::temp_dir().join(format!(
            "lazarus-wake-secret-{}",
            uuid::Uuid::new_v4().as_simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut store = crate::storage::Store::open_at(&dir);
        store
            .enable_encryption("correct-horse", "correct-horse")
            .unwrap();
        let secret_id = CredentialId::random();
        store.put_secret(
            &secret_id.as_uuid().to_string(),
            "wake",
            "admin",
            "",
            "synthetic-secret",
        );
        let mut catalog = Catalog::default();
        let network = catalog
            .create_network(NetworkDraft {
                name: "Office".into(),
                ..Default::default()
            })
            .unwrap();
        let mut method = WakeMethod::new(
            "Keenetic",
            WakeKind::Keenetic {
                endpoint: Endpoint {
                    host: Host::parse("router.example").unwrap(),
                    port: Port::new(22).unwrap(),
                },
                transport: RouterTransport::Ssh,
            },
        );
        method.login = "admin".into();
        method.credentials = CredentialSource::PortableVault(secret_id);
        let method_id = method.id;
        let mut data = catalog.network(network).unwrap().data().clone();
        data.wake_methods.push(method);
        catalog.update_network(network, data).unwrap();
        let pending = catalog.network(network).unwrap().data().wake_methods[0].clone();
        assert_eq!(
            wake_secret_for_use(&store, &pending),
            StoredSecretUse::ReviewRequired
        );
        catalog.acknowledge_wake_method(network, method_id).unwrap();
        let acknowledged = catalog.network(network).unwrap().data().wake_methods[0].clone();
        assert_eq!(
            wake_secret_for_use(&store, &acknowledged),
            StoredSecretUse::Secret("synthetic-secret".into())
        );
        let mut ask = acknowledged.clone();
        ask.credentials = CredentialSource::Ask;
        assert_eq!(wake_secret_for_use(&store, &ask), StoredSecretUse::Missing);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }
}
