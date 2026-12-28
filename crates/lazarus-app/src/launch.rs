//! Starts documented external clients. Does not extract stored secrets.
use crate::rdp::{LaunchError, RdpLaunch};
use crate::storage::LocalSettings;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

pub fn mstsc_path(local: &LocalSettings) -> PathBuf {
    if !local.rdp_client.trim().is_empty() {
        return PathBuf::from(local.rdp_client.trim());
    }
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    PathBuf::from(root).join(r"System32\mstsc.exe")
}

pub fn launch_rdp(
    data_dir: &Path,
    local: &LocalSettings,
    launch: &RdpLaunch,
) -> Result<(), LaunchError> {
    launch_rdp_with(data_dir, &mstsc_path(local), launch, |program, args| {
        Command::new(program)
            .args(args)
            .spawn()
            .map(|_| ())
            .map_err(|error| error.to_string())
    })
}

pub fn launch_rdp_with(
    data_dir: &Path,
    client: &Path,
    launch: &RdpLaunch,
    spawn: impl FnOnce(&Path, &[String]) -> Result<(), String>,
) -> Result<(), LaunchError> {
    if !client.exists() {
        return Err(LaunchError::ClientMissing);
    }
    let dir = data_dir.join("rdp-temp");
    fs::create_dir_all(&dir).map_err(|error| LaunchError::Spawn(error.to_string()))?;
    cleanup_old_rdp(&dir);
    let path = dir.join(format!("session-{}.rdp", uuid::Uuid::new_v4().as_simple()));
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|error| LaunchError::Spawn(error.to_string()))?;
        use std::io::Write;
        if let Err(error) = file.write_all(launch.file_body.as_bytes()) {
            drop(file);
            let _ = fs::remove_file(&path);
            return Err(LaunchError::Spawn(error.to_string()));
        }
    }
    let mut args = vec![path.to_string_lossy().into_owned()];
    if launch.prompt {
        args.push("/prompt".into());
    }
    let spawned = spawn(client, &args);
    if spawned.is_err() {
        let _ = fs::remove_file(&path);
    }
    spawned.map_err(LaunchError::Spawn)
}

fn cleanup_old_rdp(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let cutoff = SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(24 * 60 * 60))
        .unwrap_or(UNIX_EPOCH);
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("rdp") {
            continue;
        }
        if entry
            .metadata()
            .and_then(|meta| meta.modified())
            .ok()
            .is_some_and(|modified| modified < cutoff)
        {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rdp::RdpLaunch;

    #[test]
    fn mock_launch_writes_rdp_and_never_puts_password_on_command_line() {
        let dir = std::env::temp_dir().join(format!("lazarus-rdp-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let client = dir.join("mstsc.exe");
        fs::write(&client, b"mock").unwrap();
        let launch = RdpLaunch {
            file_body: "full address:s:192.0.2.10\r\nusername:s:alex\r\n".into(),
            prompt: true,
            auto_size: false,
        };
        let mut seen = Vec::new();
        launch_rdp_with(&dir, &client, &launch, |program, args| {
            seen.push(program.to_path_buf());
            seen.extend(args.iter().map(PathBuf::from));
            Ok(())
        })
        .unwrap();
        assert_eq!(seen[0], client);
        assert!(seen[1].to_string_lossy().ends_with(".rdp"));
        assert_eq!(seen[2], PathBuf::from("/prompt"));
        let body = fs::read_to_string(&seen[1]).unwrap();
        assert!(body.contains("192.0.2.10"));
        assert!(!body.to_ascii_lowercase().contains("password"));
        assert!(
            !seen
                .iter()
                .any(|item| item.to_string_lossy().contains("password"))
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_client_is_an_error() {
        let dir = std::env::temp_dir().join(format!("lazarus-rdp-miss-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let error = launch_rdp_with(
            &dir,
            &dir.join("missing-mstsc.exe"),
            &RdpLaunch {
                file_body: "full address:s:192.0.2.10\r\n".into(),
                prompt: false,
                auto_size: false,
            },
            |_, _| Ok(()),
        )
        .unwrap_err();
        assert_eq!(error, LaunchError::ClientMissing);
        let _ = fs::remove_dir_all(dir);
    }
}
