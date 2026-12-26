//! Documented mstsc/.rdp launch description. No passwords or identity bypass.
use lazarus_core::{
    Account, Catalog, ComputerId, CredentialSource, DisplayMode, Host, Port, ProfileTarget,
};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RdpLaunch {
    pub file_body: String,
    pub prompt: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LaunchError {
    NoComputer,
    NoProfile,
    NotRdp,
    MissingAddress,
    MonitorIds,
    ClientMissing,
    Spawn(String),
    UnconfirmedClient,
    ClientPathRequired,
    SshMissing,
    TerminalMissing,
    GuiSshMissing,
    InvalidSshUser,
    InvalidUrl,
}

impl LaunchError {
    pub fn message(self) -> &'static str {
        match self {
            Self::NoComputer => "Select a computer before connecting.",
            Self::NoProfile => "The computer has no default connection profile.",
            Self::NotRdp => "The default profile is not an RDP profile.",
            Self::MissingAddress => "The RDP profile address is missing.",
            Self::MonitorIds => {
                "Selected RDP monitors must be numeric IDs from mstsc /l on this computer."
            }
            Self::ClientMissing => "The Windows RDP client mstsc.exe was not found.",
            Self::Spawn(_) => "Could not start the external client.",
            Self::UnconfirmedClient => {
                "This client mode has no confirmed launch method and stays unavailable."
            }
            Self::ClientPathRequired => {
                "Set the local path to the installed client before connecting."
            }
            Self::SshMissing => "The OpenSSH client ssh.exe was not found.",
            Self::TerminalMissing => "Windows Terminal wt.exe was not found.",
            Self::GuiSshMissing => "The selected SSH client was not found.",
            Self::InvalidSshUser => "The SSH username contains unsupported characters.",
            Self::InvalidUrl => "Only HTTP(S) URLs without secrets can be opened.",
        }
    }
}

pub fn prepare_default_rdp(
    catalog: &Catalog,
    computer: ComputerId,
) -> Result<RdpLaunch, LaunchError> {
    let profile = catalog
        .default_profile(computer)
        .map_err(|_| LaunchError::NoComputer)?
        .ok_or(LaunchError::NoProfile)?;
    prepare_profile_rdp(catalog, computer, profile.id())
}

pub fn prepare_profile_rdp(
    catalog: &Catalog,
    computer: ComputerId,
    profile_id: lazarus_core::ProfileId,
) -> Result<RdpLaunch, LaunchError> {
    let computer = catalog
        .computer(computer)
        .map_err(|_| LaunchError::NoComputer)?;
    let profile = catalog
        .profile(profile_id)
        .map_err(|_| LaunchError::NoProfile)?;
    if profile.data().computer != computer.id() {
        return Err(LaunchError::NoProfile);
    }
    let ProfileTarget::Rdp {
        address,
        port,
        settings,
    } = &profile.data().target
    else {
        return Err(LaunchError::NotRdp);
    };
    let host = computer
        .data()
        .addresses
        .iter()
        .find(|item| item.id == *address)
        .map(|item| item.host.clone())
        .ok_or(LaunchError::MissingAddress)?;
    let account = profile.data().account.and_then(|id| {
        computer
            .data()
            .accounts
            .iter()
            .find(|account| account.id == id)
    });
    build_rdp(&host, *port, settings, account)
}

pub fn build_rdp(
    host: &Host,
    port: Port,
    settings: &lazarus_core::RdpSettings,
    account: Option<&Account>,
) -> Result<RdpLaunch, LaunchError> {
    let mut lines = vec![
        format!("full address:s:{}", host.as_str()),
        format!("server port:i:{}", port.get()),
        "authentication level:i:2".into(),
        "enablecredsspsupport:i:1".into(),
        format!("audiomode:i:{}", if settings.audio { 0 } else { 2 }),
        format!("redirectclipboard:i:{}", i32::from(settings.clipboard)),
        format!("redirectprinters:i:{}", i32::from(settings.printers)),
        format!(
            "drivestoredirect:s:{}",
            if settings.drives { "*" } else { "" }
        ),
        format!("redirectsmartcards:i:{}", i32::from(settings.smart_cards)),
    ];
    match &settings.display {
        DisplayMode::Fullscreen => {
            lines.push("screen mode id:i:2".into());
            lines.push("use multimon:i:0".into());
        }
        DisplayMode::WindowedAuto { dynamic_resolution } => {
            lines.push("screen mode id:i:1".into());
            lines.push("use multimon:i:0".into());
            lines.push(format!(
                "dynamic resolution:i:{}",
                i32::from(*dynamic_resolution)
            ));
        }
        DisplayMode::Windowed {
            width,
            height,
            dynamic_resolution,
        } => {
            lines.push("screen mode id:i:1".into());
            lines.push("use multimon:i:0".into());
            lines.push(format!("desktopwidth:i:{width}"));
            lines.push(format!("desktopheight:i:{height}"));
            lines.push(format!(
                "dynamic resolution:i:{}",
                i32::from(*dynamic_resolution)
            ));
        }
        DisplayMode::AllMonitors => {
            lines.push("screen mode id:i:2".into());
            lines.push("use multimon:i:1".into());
        }
        DisplayMode::SelectedMonitors(labels) => {
            if labels.iter().any(|label| label.parse::<u32>().is_err()) {
                return Err(LaunchError::MonitorIds);
            }
            lines.push("screen mode id:i:2".into());
            lines.push("use multimon:i:1".into());
            lines.push(format!("selectedmonitors:s:{}", labels.join(",")));
        }
    }
    if let Some(account) = account {
        if !account.username.is_empty() {
            lines.push(format!("username:s:{}", account.username));
        }
        if !account.domain.is_empty() {
            lines.push(format!("domain:s:{}", account.domain));
        }
    }
    // Saved Lazarus passwords are never written to .rdp files, argv or cmdkey.
    // Windows saved credentials can be reused by omitting /prompt.
    // LazarusSaved reuses TERMSRV credentials only after they already exist.
    let windows_ready = windows_credentials_ready(host, port, settings.auth, account);
    let prompt = !windows_ready;
    let body = lines.join("\r\n") + "\r\n";
    if body.to_ascii_lowercase().contains("password") {
        return Err(LaunchError::Spawn(
            "refusing to write a password field".into(),
        ));
    }
    Ok(RdpLaunch {
        file_body: body,
        prompt,
    })
}

fn windows_credentials_ready(
    host: &Host,
    port: Port,
    auth: lazarus_core::RdpAuth,
    account: Option<&Account>,
) -> bool {
    if matches!(auth, lazarus_core::RdpAuth::WindowsSaved)
        || matches!(
            account.map(|item| item.source),
            Some(CredentialSource::WindowsExisting(_))
        )
    {
        return true;
    }
    if matches!(auth, lazarus_core::RdpAuth::LazarusSaved) {
        #[cfg(windows)]
        {
            return crate::wincred::rdp_credential_exists(host.as_str(), port.get());
        }
    }
    let _ = (host, port);
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use lazarus_core::{DisplayMode, RdpSettings};

    fn settings(display: DisplayMode) -> RdpSettings {
        RdpSettings {
            display,
            slow_link: false,
            audio: false,
            clipboard: false,
            printers: false,
            drives: false,
            smart_cards: false,
            auth: lazarus_core::RdpAuth::Ask,
        }
    }

    #[test]
    fn rdp_file_uses_documented_fields_without_password_or_auth_bypass() {
        let host = Host::parse("192.0.2.10").unwrap();
        let port = Port::new(3390).unwrap();
        let mut account = Account::new("Admin", CredentialSource::Ask);
        account.username = "alex".into();
        account.domain = "EXAMPLE".into();
        let launch = build_rdp(
            &host,
            port,
            &settings(DisplayMode::Windowed {
                width: 1280,
                height: 720,
                dynamic_resolution: true,
            }),
            Some(&account),
        )
        .unwrap();
        assert!(launch.file_body.contains("full address:s:192.0.2.10"));
        assert!(launch.file_body.contains("server port:i:3390"));
        assert!(launch.file_body.contains("username:s:alex"));
        assert!(launch.file_body.contains("domain:s:EXAMPLE"));
        assert!(launch.file_body.contains("screen mode id:i:1"));
        assert!(launch.file_body.contains("desktopwidth:i:1280"));
        assert!(launch.file_body.contains("desktopheight:i:720"));
        assert!(launch.file_body.contains("dynamic resolution:i:1"));
        assert!(launch.file_body.contains("authentication level:i:2"));
        assert!(launch.file_body.contains("enablecredsspsupport:i:1"));
        assert!(!launch.file_body.to_ascii_lowercase().contains("password"));
        assert!(!launch.file_body.contains("authentication level:i:0"));
        assert!(launch.prompt);
        account.source = CredentialSource::PortableVault(lazarus_core::CredentialId::random());
        let vaulted = build_rdp(
            &host,
            port,
            &settings(DisplayMode::Fullscreen),
            Some(&account),
        )
        .unwrap();
        assert!(vaulted.prompt);
        assert!(!vaulted.file_body.to_ascii_lowercase().contains("password"));
        let mut windows = settings(DisplayMode::Fullscreen);
        windows.auth = lazarus_core::RdpAuth::WindowsSaved;
        let saved = build_rdp(&host, port, &windows, Some(&account)).unwrap();
        assert!(!saved.prompt);
        account.source = CredentialSource::WindowsExisting(lazarus_core::LocalBindingId::random());
        let existing = build_rdp(
            &host,
            port,
            &settings(DisplayMode::Fullscreen),
            Some(&account),
        )
        .unwrap();
        assert!(!existing.prompt);
        let mut lazarus = settings(DisplayMode::Fullscreen);
        lazarus.auth = lazarus_core::RdpAuth::LazarusSaved;
        account.source = CredentialSource::PortableVault(lazarus_core::CredentialId::random());
        let pending = build_rdp(&host, port, &lazarus, Some(&account)).unwrap();
        assert!(pending.prompt);
        assert!(!pending.file_body.to_ascii_lowercase().contains("password"));
    }

    #[test]
    fn fullscreen_and_auto_window_modes_are_distinct() {
        let host = Host::parse("node.example").unwrap();
        let port = Port::new(3389).unwrap();
        let full = build_rdp(&host, port, &settings(DisplayMode::Fullscreen), None).unwrap();
        assert!(full.file_body.contains("screen mode id:i:2"));
        let auto = build_rdp(
            &host,
            port,
            &settings(DisplayMode::WindowedAuto {
                dynamic_resolution: true,
            }),
            None,
        )
        .unwrap();
        assert!(auto.file_body.contains("screen mode id:i:1"));
        assert!(!auto.file_body.contains("desktopwidth:"));
        assert!(auto.prompt);
    }
}
