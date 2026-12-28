//! Import and export of documented RDP settings. Secrets and unsafe keys are skipped.
use lazarus_core::{DisplayMode, Host, Port, RdpAuth, RdpSettings};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportedRdp {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub domain: String,
    pub settings: RdpSettings,
    pub skipped: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MruEntry {
    pub host: String,
    pub username: String,
}

const BLOCKED: &[&str] = &[
    "password",
    "password 51",
    "gatewaycredentialssource",
    "gatewayprofileusagemethod",
    "alternate shell",
    "shell working directory",
    "remoteapplicationprogram",
    "remoteapplicationcmdline",
    "kdcproxyname",
];

pub fn decode_rdp_bytes(bytes: &[u8]) -> Result<String, String> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return decode_utf16(&bytes[2..], true);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return decode_utf16(&bytes[2..], false);
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8(bytes[3..].to_vec()).map_err(|e| e.to_string());
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        return Ok(text.to_owned());
    }
    decode_utf16(bytes, true).map_err(|_| "The RDP file encoding is not UTF-8 or UTF-16.".into())
}

fn decode_utf16(bytes: &[u8], little: bool) -> Result<String, String> {
    if !bytes.len().is_multiple_of(2) {
        return Err("The RDP file encoding is not UTF-8 or UTF-16.".into());
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| {
            if little {
                u16::from_le_bytes(*chunk)
            } else {
                u16::from_be_bytes(*chunk)
            }
        })
        .collect();
    String::from_utf16(&units).map_err(|e| e.to_string())
}

pub fn parse_rdp(text: &str) -> ImportedRdp {
    let mut values = BTreeMap::new();
    let mut skipped = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, ':');
        let Some(key) = parts.next() else { continue };
        let Some(_kind) = parts.next() else {
            skipped.push(key.to_owned());
            continue;
        };
        let value = parts.next().unwrap_or("").to_owned();
        let key_lower = key.trim().to_ascii_lowercase();
        if BLOCKED.iter().any(|blocked| key_lower.contains(blocked)) {
            skipped.push(key.trim().to_owned());
            continue;
        }
        values.insert(key_lower, value);
    }
    let mut imported = ImportedRdp {
        port: 3389,
        settings: RdpSettings::default(),
        skipped,
        ..ImportedRdp::default()
    };
    if let Some(address) = values.remove("full address") {
        if let Some((host, port)) = split_host_port(&address) {
            imported.host = host;
            imported.port = port;
        } else {
            imported.host = address;
        }
    }
    if let Some(port) = values.remove("server port")
        && let Ok(parsed) = port.parse::<u16>()
        && parsed != 0
    {
        imported.port = parsed;
    }
    imported.username = values.remove("username").unwrap_or_default();
    imported.domain = values.remove("domain").unwrap_or_default();
    imported.settings.audio = values.remove("audiomode").is_some_and(|value| value == "0");
    imported.settings.clipboard = flag(&mut values, "redirectclipboard");
    imported.settings.printers = flag(&mut values, "redirectprinters");
    imported.settings.drives = values
        .remove("drivestoredirect")
        .is_some_and(|value| !value.is_empty());
    imported.settings.smart_cards = flag(&mut values, "redirectsmartcards");
    imported.settings.slow_link = values
        .remove("connection type")
        .is_some_and(|value| value == "1" || value == "2");
    let screen = values
        .remove("screen mode id")
        .unwrap_or_else(|| "2".into());
    let multimon = flag(&mut values, "use multimon");
    let dynamic = flag(&mut values, "dynamic resolution");
    imported.settings.display = if multimon {
        if let Some(selected) = values.remove("selectedmonitors") {
            DisplayMode::SelectedMonitors(
                selected
                    .split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(ToOwned::to_owned)
                    .collect(),
            )
        } else {
            DisplayMode::AllMonitors
        }
    } else if screen == "1" {
        let width = values
            .remove("desktopwidth")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let height = values
            .remove("desktopheight")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        if width >= 320 && height >= 200 {
            DisplayMode::Windowed {
                width,
                height,
                dynamic_resolution: dynamic,
            }
        } else {
            DisplayMode::WindowedAuto {
                dynamic_resolution: dynamic,
            }
        }
    } else {
        DisplayMode::Fullscreen
    };
    if matches!(
        imported.settings.display,
        DisplayMode::WindowedAuto { .. } | DisplayMode::Windowed { .. }
    ) {
        imported.settings.smart_sizing = flag(&mut values, "smart sizing");
    }
    imported.settings.auth = RdpAuth::Ask;
    for line in crate::rdp::DISABLED_REDIRECTIONS {
        let mut parts = line.splitn(3, ':');
        if let (Some(key), Some(_), Some(off)) = (parts.next(), parts.next(), parts.next())
            && values.get(key).is_some_and(|value| value == off)
        {
            values.remove(key);
        }
    }
    for key in values.keys() {
        imported.skipped.push(key.clone());
    }
    imported
}

pub fn export_rdp(
    host: &Host,
    port: Port,
    settings: &RdpSettings,
    username: &str,
    domain: &str,
) -> String {
    let launch = crate::rdp::build_rdp(host, port, settings, None).expect("validated export");
    let mut body = launch.file_body;
    if !username.is_empty() {
        body.push_str(&format!("username:s:{username}\r\n"));
    }
    if !domain.is_empty() {
        body.push_str(&format!("domain:s:{domain}\r\n"));
    }
    body
}

pub fn matching_address<'a>(
    host: &str,
    addresses: impl IntoIterator<Item = &'a str>,
) -> Option<&'a str> {
    let needle = host.trim().trim_end_matches('.').to_ascii_lowercase();
    addresses.into_iter().find(|item| {
        item.trim()
            .trim_end_matches('.')
            .eq_ignore_ascii_case(&needle)
    })
}

fn flag(values: &mut BTreeMap<String, String>, key: &str) -> bool {
    values.remove(key).is_some_and(|value| value == "1")
}

fn split_host_port(value: &str) -> Option<(String, u16)> {
    if let Some(rest) = value.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        return Some((host.to_owned(), port.parse().ok()?));
    }
    let (host, port) = value.rsplit_once(':')?;
    if host.contains(':') {
        return None;
    }
    Some((host.to_owned(), port.parse().ok()?))
}

pub fn read_windows_mru() -> Vec<MruEntry> {
    #[cfg(windows)]
    {
        crate::windows_registry::rdp_mru()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_imports_supported_fields_and_skips_secrets() {
        let text = "\
full address:s:192.0.2.10:3390\r\n\
username:s:alex\r\n\
domain:s:EXAMPLE\r\n\
screen mode id:i:1\r\n\
desktopwidth:i:1280\r\n\
desktopheight:i:720\r\n\
audiomode:i:0\r\n\
redirectclipboard:i:1\r\n\
password 51:b:01000000\r\n\
alternate shell:s:cmd.exe\r\n\
gatewayhostname:s:gw.example\r\n";
        let imported = parse_rdp(text);
        assert_eq!(imported.host, "192.0.2.10");
        assert_eq!(imported.port, 3390);
        assert_eq!(imported.username, "alex");
        assert!(imported.settings.audio);
        assert!(imported.settings.clipboard);
        assert!(
            imported
                .skipped
                .iter()
                .any(|item| item.contains("password"))
        );
        assert!(
            imported
                .skipped
                .iter()
                .any(|item| item.contains("alternate shell"))
        );
        assert!(
            imported
                .skipped
                .iter()
                .any(|item| item.contains("gatewayhostname"))
        );
    }

    #[test]
    fn utf16_rdp_file_is_decoded() {
        let text = "full address:s:host.example\r\nserver port:i:3389\r\n";
        let mut bytes = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            bytes.extend(unit.to_le_bytes());
        }
        let decoded = decode_rdp_bytes(&bytes).unwrap();
        let imported = parse_rdp(&decoded);
        assert_eq!(imported.host, "host.example");
    }

    #[test]
    fn export_never_contains_password_fields() {
        let host = Host::parse("192.0.2.10").unwrap();
        let body = export_rdp(
            &host,
            Port::new(3389).unwrap(),
            &RdpSettings::default(),
            "alex",
            "EXAMPLE",
        );
        assert!(body.contains("full address:s:192.0.2.10"));
        assert!(!body.to_ascii_lowercase().contains("password"));
        let imported = parse_rdp(&body);
        assert!(!imported.skipped.iter().any(|key| key == "redirectwebauthn"));
        let enabled = parse_rdp("full address:s:192.0.2.10\r\nredirectwebauthn:i:1\r\n");
        assert!(enabled.skipped.iter().any(|key| key == "redirectwebauthn"));
    }

    #[test]
    fn smart_sizing_roundtrips_for_windowed_profiles() {
        let host = Host::parse("192.0.2.10").unwrap();
        let settings = RdpSettings {
            display: DisplayMode::Windowed {
                width: 1920,
                height: 1080,
                dynamic_resolution: false,
            },
            smart_sizing: true,
            ..RdpSettings::default()
        };
        let body = export_rdp(&host, Port::new(3389).unwrap(), &settings, "", "");
        let imported = parse_rdp(&body);
        assert!(imported.settings.smart_sizing);
        assert_eq!(imported.settings.display, settings.display);
        assert!(!imported.skipped.iter().any(|key| key == "smart sizing"));
    }
}
