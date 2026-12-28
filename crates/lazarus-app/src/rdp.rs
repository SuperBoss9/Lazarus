//! Documented mstsc/.rdp launch description. No passwords or identity bypass.
use lazarus_core::{
    Account, Catalog, ComputerId, CredentialSource, DisplayMode, Host, Port, ProfileTarget,
};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RdpLaunch {
    pub file_body: String,
    pub prompt: bool,
    /// The window size is left open until launch resolves the local work area.
    pub auto_size: bool,
}

/// Local monitor work area in physical pixels and the title bar height.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkArea {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
    pub caption: i32,
}

impl RdpLaunch {
    /// Size an automatic windowed session to the client area of a maximized window.
    pub fn resolve_auto_size(&mut self, area: WorkArea) -> Result<(), LaunchError> {
        if !self.auto_size {
            return Ok(());
        }
        let width = area.right - area.left;
        let height = area.bottom - area.top - area.caption.max(0);
        if width < 200 || height < 200 {
            return Err(LaunchError::WorkArea);
        }
        // mstsc prefers an even session width.
        let width = width.min(8192) & !1;
        let height = height.min(8192);
        self.file_body.push_str(&format!(
            "desktopwidth:i:{width}\r\ndesktopheight:i:{height}\r\nwinposstr:s:0,3,{},{},{},{}\r\n",
            area.left, area.top, area.right, area.bottom
        ));
        self.auto_size = false;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LaunchError {
    NoComputer,
    NoProfile,
    NotRdp,
    MissingAddress,
    MonitorIds,
    WorkArea,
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
            Self::WorkArea => "Could not determine the local work area for the RDP window.",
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

pub const DISABLED_REDIRECTIONS: &[&str] = &[
    "redirectwebauthn:i:0",
    "redirectcomports:i:0",
    "redirectposdevices:i:0",
    "redirectlocation:i:0",
    "audiocapturemode:i:0",
    "devicestoredirect:s:",
    "camerastoredirect:s:",
    "usbdevicestoredirect:s:",
];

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
    // Redirections without a Lazarus option stay off; mstsc enables some by default.
    lines.extend(DISABLED_REDIRECTIONS.iter().map(|line| (*line).to_owned()));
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
    if matches!(
        settings.display,
        DisplayMode::WindowedAuto { .. } | DisplayMode::Windowed { .. }
    ) {
        lines.push(format!(
            "smart sizing:i:{}",
            i32::from(settings.smart_sizing)
        ));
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
        auto_size: matches!(settings.display, DisplayMode::WindowedAuto { .. }),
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
            smart_sizing: false,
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
        assert!(auto.auto_size);
        assert!(!full.auto_size);
    }

    #[test]
    fn auto_window_fills_the_maximized_work_area() {
        let host = Host::parse("node.example").unwrap();
        let port = Port::new(3389).unwrap();
        let area = WorkArea {
            left: -1920,
            top: 0,
            right: 0,
            bottom: 1040,
            caption: 23,
        };
        let mut auto = build_rdp(
            &host,
            port,
            &settings(DisplayMode::WindowedAuto {
                dynamic_resolution: false,
            }),
            None,
        )
        .unwrap();
        auto.resolve_auto_size(area).unwrap();
        assert!(auto.file_body.contains("desktopwidth:i:1920\r\n"));
        assert!(auto.file_body.contains("desktopheight:i:1017\r\n"));
        assert!(
            auto.file_body
                .contains("winposstr:s:0,3,-1920,0,0,1040\r\n")
        );
        assert!(auto.file_body.contains("dynamic resolution:i:0"));
        let resolved = auto.clone();
        auto.resolve_auto_size(area).unwrap();
        assert_eq!(auto, resolved);

        let mut fixed = build_rdp(
            &host,
            port,
            &settings(DisplayMode::Windowed {
                width: 1280,
                height: 720,
                dynamic_resolution: false,
            }),
            None,
        )
        .unwrap();
        let before = fixed.clone();
        fixed.resolve_auto_size(area).unwrap();
        assert_eq!(fixed, before);

        let mut empty = build_rdp(
            &host,
            port,
            &settings(DisplayMode::WindowedAuto {
                dynamic_resolution: true,
            }),
            None,
        )
        .unwrap();
        let tiny = WorkArea {
            right: -1900,
            ..area
        };
        assert_eq!(empty.resolve_auto_size(tiny), Err(LaunchError::WorkArea));
    }

    #[test]
    fn smart_sizing_is_written_for_windowed_sessions() {
        let host = Host::parse("node.example").unwrap();
        let port = Port::new(3389).unwrap();
        for display in [
            DisplayMode::WindowedAuto {
                dynamic_resolution: false,
            },
            DisplayMode::Windowed {
                width: 1920,
                height: 1080,
                dynamic_resolution: false,
            },
        ] {
            let mut chosen = settings(display);
            let off = build_rdp(&host, port, &chosen, None).unwrap();
            assert!(off.file_body.contains("smart sizing:i:0\r\n"));
            chosen.smart_sizing = true;
            let on = build_rdp(&host, port, &chosen, None).unwrap();
            assert!(on.file_body.contains("smart sizing:i:1\r\n"));
        }
        let mut full = settings(DisplayMode::Fullscreen);
        full.smart_sizing = true;
        let launch = build_rdp(&host, port, &full, None).unwrap();
        assert!(!launch.file_body.contains("smart sizing:"));
    }

    #[test]
    fn unconfigured_redirections_are_disabled() {
        let host = Host::parse("node.example").unwrap();
        let port = Port::new(3389).unwrap();
        let mut chosen = settings(DisplayMode::Fullscreen);
        chosen.clipboard = true;
        chosen.smart_cards = true;
        let launch = build_rdp(&host, port, &chosen, None).unwrap();
        assert!(launch.file_body.contains("redirectclipboard:i:1\r\n"));
        assert!(launch.file_body.contains("redirectsmartcards:i:1\r\n"));
        assert!(launch.file_body.contains("redirectwebauthn:i:0\r\n"));
        assert!(launch.file_body.contains("redirectcomports:i:0\r\n"));
        assert!(launch.file_body.contains("devicestoredirect:s:\r\n"));
    }
}
