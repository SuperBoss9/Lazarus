//! Detect installed external clients. Never downloads or invents missing apps.
use std::{
    env,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DetectedClients {
    pub mstsc: Option<PathBuf>,
    pub openssh: Option<PathBuf>,
    pub windows_terminal: Option<PathBuf>,
    pub putty: Option<PathBuf>,
    pub kitty: Option<PathBuf>,
    pub rutty: Option<PathBuf>,
    pub mobaxterm: Option<PathBuf>,
    pub twindesk: Option<PathBuf>,
    pub tailremote: Option<PathBuf>,
}

pub fn detect() -> DetectedClients {
    DetectedClients {
        mstsc: first_existing(mstsc_candidates()),
        openssh: first_existing(openssh_candidates()),
        windows_terminal: first_existing(terminal_candidates()),
        putty: find_named_app(&["putty.exe"], &["putty"]),
        kitty: find_named_app(&["kitty.exe", "KiTTY.exe"], &["kitty"]),
        rutty: find_named_app(&["rutty.exe", "RuTTY.exe"], &["rutty"]),
        mobaxterm: find_named_app(
            &[
                "MobaXterm.exe",
                "MobaXterm_Personal.exe",
                "MobaXterm_Personal_Custom.exe",
            ],
            &["mobaxterm"],
        )
        .or_else(|| first_existing(mobaxterm_candidates())),
        twindesk: find_named_app(&["twindesk.exe", "TwinDesk.exe"], &["twindesk"]),
        tailremote: find_named_app(
            &["tailremote.exe", "TailRemote.exe", "tailremote-viewer.exe"],
            &["tailremote"],
        ),
    }
}

fn first_existing(paths: Vec<PathBuf>) -> Option<PathBuf> {
    paths.into_iter().find(|path| path.is_file())
}

fn mstsc_candidates() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(root) = system_root() {
        paths.push(root.join(r"System32\mstsc.exe"));
        paths.push(root.join(r"SysWOW64\mstsc.exe"));
    }
    paths.extend(path_hits("mstsc.exe"));
    paths.extend(app_paths("mstsc.exe"));
    paths
}

fn openssh_candidates() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(root) = system_root() {
        paths.push(root.join(r"System32\OpenSSH\ssh.exe"));
    }
    paths.extend(path_hits("ssh.exe"));
    paths.extend(app_paths("ssh.exe"));
    paths
}

fn terminal_candidates() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(local) = env::var("LOCALAPPDATA") {
        paths.push(PathBuf::from(local).join(r"Microsoft\WindowsApps\wt.exe"));
    }
    paths.extend(path_hits("wt.exe"));
    paths.extend(app_paths("wt.exe"));
    paths
}

fn mobaxterm_candidates() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for root_name in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Ok(root) = env::var(root_name) {
            paths.push(
                PathBuf::from(root)
                    .join("Mobatek")
                    .join("MobaXterm")
                    .join("MobaXterm.exe"),
            );
        }
    }
    paths
}

fn find_named_app(exe_names: &[&str], needles: &[&str]) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    for name in exe_names {
        candidates.extend(path_hits(name));
        candidates.extend(app_paths(name));
    }
    candidates.extend(uninstall_hits(needles, exe_names));
    first_existing(candidates)
}

fn system_root() -> Option<PathBuf> {
    env::var_os("SystemRoot").map(PathBuf::from)
}

fn path_hits(exe: &str) -> Vec<PathBuf> {
    env::var_os("PATH")
        .map(|paths| {
            env::split_paths(&paths)
                .map(|dir| dir.join(exe))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
}

fn app_paths(exe: &str) -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        crate::windows_registry::app_path(exe).into_iter().collect()
    }
    #[cfg(not(windows))]
    {
        let _ = exe;
        Vec::new()
    }
}

fn uninstall_hits(needles: &[&str], exe_names: &[&str]) -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        crate::windows_registry::uninstall_installs(needles, exe_names)
    }
    #[cfg(not(windows))]
    {
        let _ = (needles, exe_names);
        Vec::new()
    }
}

pub fn existing_file(path: &str) -> bool {
    let trimmed = path.trim();
    !trimmed.is_empty() && Path::new(trimmed).is_file()
}

pub fn putty_family_detected(detected: &DetectedClients) -> Option<PathBuf> {
    detected
        .putty
        .clone()
        .or_else(|| detected.kitty.clone())
        .or_else(|| detected.rutty.clone())
}

pub fn readable_status(configured: &str, detected: &Option<PathBuf>) -> &'static str {
    if existing_file(configured) {
        "Configured path is available."
    } else if !configured.trim().is_empty() {
        "Configured path was not found."
    } else if detected.as_ref().is_some_and(|path| path.is_file()) {
        "Detected automatically. The saved setting is still empty."
    } else {
        "Not found. Lazarus will not download or install this client."
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection_never_invents_missing_optional_clients() {
        let detected = detect();
        if let Some(path) = &detected.twindesk {
            assert!(path.is_file());
        }
        if let Some(path) = &detected.tailremote {
            assert!(path.is_file());
        }
        for path in [
            detected.putty.as_ref(),
            detected.kitty.as_ref(),
            detected.rutty.as_ref(),
            detected.mobaxterm.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            assert!(path.is_file());
        }
        if let Some(root) = system_root() {
            let mstsc = root.join(r"System32\mstsc.exe");
            if mstsc.is_file() {
                assert_eq!(detected.mstsc.as_ref(), Some(&mstsc));
            }
        }
    }

    #[test]
    fn empty_configured_path_is_not_treated_as_available() {
        assert!(!existing_file(""));
        assert!(!existing_file("C:\\definitely-missing-lazarus-client.exe"));
    }
}
