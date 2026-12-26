//! Profile readiness probes. A failed ping is never treated as power-off.
use lazarus_core::{Catalog, ComputerId, ProfileTarget};
use std::{
    net::{TcpStream, ToSocketAddrs},
    time::Duration,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeResult {
    Available,
    Unavailable,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeTarget {
    Tcp { host: String, port: u16 },
    Unknown,
}

pub trait Probe {
    fn check(&self, target: &ProbeTarget) -> ProbeResult;
}

pub struct TcpProbe {
    pub timeout: Duration,
}

impl Probe for TcpProbe {
    fn check(&self, target: &ProbeTarget) -> ProbeResult {
        self.check_detail(target).0
    }
}

impl TcpProbe {
    pub fn check_detail(&self, target: &ProbeTarget) -> (ProbeResult, String) {
        match target {
            ProbeTarget::Unknown => (
                ProbeResult::Unknown,
                "TCP check skipped: this profile has no TCP endpoint.".into(),
            ),
            ProbeTarget::Tcp { host, port } => tcp_detail(host, *port, self.timeout),
        }
    }
}

pub fn target_for(catalog: &Catalog, computer: ComputerId) -> Result<ProbeTarget, &'static str> {
    let profile = catalog
        .default_profile(computer)
        .map_err(|_| "Select a computer before connecting.")?
        .ok_or("The selected computer has no default connection profile.")?;
    target_for_profile(catalog, computer, profile.id())
}

pub fn target_for_profile(
    catalog: &Catalog,
    computer: ComputerId,
    profile_id: lazarus_core::ProfileId,
) -> Result<ProbeTarget, &'static str> {
    let computer = catalog
        .computer(computer)
        .map_err(|_| "Select a computer before connecting.")?;
    let profile = catalog
        .profile(profile_id)
        .map_err(|_| "The selected computer has no default connection profile.")?;
    if profile.data().computer != computer.id() {
        return Err("The selected computer has no default connection profile.");
    }
    match &profile.data().target {
        ProfileTarget::Rdp { address, port, .. } | ProfileTarget::Ssh { address, port, .. } => {
            let host = computer
                .data()
                .addresses
                .iter()
                .find(|item| item.id == *address)
                .map(|item| item.host.as_str().to_owned())
                .ok_or("The selected computer has no default connection profile.")?;
            Ok(ProbeTarget::Tcp {
                host,
                port: port.get(),
            })
        }
        ProfileTarget::Web { url } | ProfileTarget::TailRemote { url, .. } => {
            url_target(url.as_str()).ok_or("Only HTTP(S) URLs without secrets can be opened.")
        }
        ProfileTarget::TwinDesk { .. } => Ok(ProbeTarget::Unknown),
    }
}

fn url_target(url: &str) -> Option<ProbeTarget> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let default_port = if scheme == "https" {
        443
    } else if scheme == "http" {
        80
    } else {
        return None;
    };
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let (host, tail) = inner.split_once(']')?;
        let port = tail
            .strip_prefix(':')
            .and_then(|value| value.parse().ok())
            .unwrap_or(default_port);
        (host.to_owned(), port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        (host.to_owned(), port.parse().ok()?)
    } else {
        (authority.to_owned(), default_port)
    };
    Some(ProbeTarget::Tcp { host, port })
}

fn tcp_detail(host: &str, port: u16, timeout: Duration) -> (ProbeResult, String) {
    let target = format!("{host}:{port}");
    let Ok(addresses) = (host, port).to_socket_addrs() else {
        return (
            ProbeResult::Unavailable,
            format!("TCP {target}: name resolution failed."),
        );
    };
    let mut last = format!("TCP {target}: no address answered.");
    for address in addresses {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(_) => {
                return (ProbeResult::Available, format!("TCP {target}: connected."));
            }
            Err(error) => {
                last = format!("TCP {target}: {}.", describe_io_error(&error));
            }
        }
    }
    (ProbeResult::Unavailable, last)
}

fn describe_io_error(error: &std::io::Error) -> String {
    match error.kind() {
        std::io::ErrorKind::TimedOut => "timed out".into(),
        std::io::ErrorKind::ConnectionRefused => "connection refused".into(),
        std::io::ErrorKind::ConnectionReset => "connection reset".into(),
        std::io::ErrorKind::AddrNotAvailable => "address not available".into(),
        std::io::ErrorKind::NetworkUnreachable => "network unreachable".into(),
        std::io::ErrorKind::HostUnreachable => "host unreachable".into(),
        _ => match error.raw_os_error() {
            Some(code) => format!("os error {code}"),
            None => error.kind().to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn tcp_probe_uses_a_local_listener_and_does_not_treat_silence_as_power_off() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let probe = TcpProbe {
            timeout: Duration::from_millis(300),
        };
        assert_eq!(
            probe.check(&ProbeTarget::Tcp {
                host: "127.0.0.1".into(),
                port,
            }),
            ProbeResult::Available
        );
        assert_eq!(
            probe.check(&ProbeTarget::Tcp {
                host: "127.0.0.1".into(),
                port: 1,
            }),
            ProbeResult::Unavailable
        );
        assert_eq!(probe.check(&ProbeTarget::Unknown), ProbeResult::Unknown);
        let (result, detail) = probe.check_detail(&ProbeTarget::Tcp {
            host: "127.0.0.1".into(),
            port: 1,
        });
        assert_eq!(result, ProbeResult::Unavailable);
        assert!(detail.contains("127.0.0.1:1"), "{detail}");
        drop(listener);
    }
}
