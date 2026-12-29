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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouterTarget {
    Tcp { host: String, port: u16 },
    Ping(std::net::Ipv4Addr),
}

impl RouterTarget {
    pub fn address(&self) -> String {
        match self {
            Self::Tcp { host, port } => format!("{host}:{port}"),
            Self::Ping(address) => address.to_string(),
        }
    }

    pub fn check(&self, timeout: Duration) -> ProbeResult {
        match self {
            Self::Tcp { host, port } => tcp_detail(host, *port, timeout).0,
            Self::Ping(address) => ping(*address, timeout),
        }
    }
}

/// The Keenetic / Netcraze endpoint of a network, otherwise the first host of
/// its IPv4 subnet. IPv6 networks use any remote wake method endpoint.
pub fn router_for(network: &lazarus_core::NetworkDraft) -> Option<RouterTarget> {
    use lazarus_core::WakeKind;
    let endpoint = |relay: bool| {
        let found = || {
            network
                .wake_methods
                .iter()
                .filter_map(move |method| match &method.kind {
                    WakeKind::Keenetic { endpoint, .. } => Some((method.enabled, endpoint)),
                    WakeKind::LinuxSshRelay { endpoint, .. } if relay => {
                        Some((method.enabled, endpoint))
                    }
                    _ => None,
                })
        };
        let (_, endpoint) = found()
            .find(|(enabled, _)| *enabled)
            .or_else(|| found().next())?;
        Some(RouterTarget::Tcp {
            host: endpoint.host.as_str().to_owned(),
            port: endpoint.port.get(),
        })
    };
    endpoint(false)
        .or_else(|| {
            network
                .subnets
                .iter()
                .find_map(|subnet| subnet.first_ipv4_host())
                .map(RouterTarget::Ping)
        })
        .or_else(|| endpoint(true))
}

#[cfg(windows)]
fn ping(address: std::net::Ipv4Addr, timeout: Duration) -> ProbeResult {
    use std::ffi::c_void;
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn IcmpCreateFile() -> *mut c_void;
        fn IcmpCloseHandle(handle: *mut c_void) -> i32;
        fn IcmpSendEcho(
            handle: *mut c_void,
            destination: u32,
            request: *const c_void,
            request_size: u16,
            options: *const c_void,
            reply: *mut c_void,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
    }
    let payload = [0u8; 8];
    // Room for ICMP_ECHO_REPLY, the payload and an ICMP error.
    let mut reply = [0u64; 16];
    // SAFETY: the handle is checked before use and closed once. Both buffers
    // live for the whole call and their sizes are passed unchanged.
    unsafe {
        let handle = IcmpCreateFile();
        if handle.is_null() || handle as isize == -1 {
            return ProbeResult::Unknown;
        }
        let count = IcmpSendEcho(
            handle,
            u32::from_ne_bytes(address.octets()),
            payload.as_ptr().cast(),
            payload.len() as u16,
            std::ptr::null(),
            reply.as_mut_ptr().cast(),
            std::mem::size_of_val(&reply) as u32,
            u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX),
        );
        IcmpCloseHandle(handle);
        let status = *reply.as_ptr().cast::<u32>().add(1);
        if count > 0 && status == 0 {
            ProbeResult::Available
        } else {
            ProbeResult::Unavailable
        }
    }
}

#[cfg(not(windows))]
fn ping(_address: std::net::Ipv4Addr, _timeout: Duration) -> ProbeResult {
    ProbeResult::Unknown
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

    #[cfg(windows)]
    #[test]
    fn ping_reaches_the_loopback_address() {
        let target = RouterTarget::Ping(std::net::Ipv4Addr::LOCALHOST);
        assert_eq!(target.check(Duration::from_secs(1)), ProbeResult::Available);
    }

    #[test]
    fn router_falls_back_to_the_subnet_gateway_and_ipv6_uses_wake_methods() {
        use lazarus_core::{Cidr, Endpoint, Host, NetworkDraft, Port, WakeKind, WakeMethod};
        let mut network = NetworkDraft {
            name: "Lab".into(),
            subnets: vec![
                Cidr::parse("2001:db8::/64").unwrap(),
                Cidr::parse("192.0.2.0/24").unwrap(),
            ],
            ..Default::default()
        };
        network.wake_methods.push(WakeMethod::new(
            "Relay",
            WakeKind::linux_relay(Endpoint {
                host: Host::parse("relay.example").unwrap(),
                port: Port::new(22).unwrap(),
            }),
        ));
        assert_eq!(
            router_for(&network),
            Some(RouterTarget::Ping("192.0.2.1".parse().unwrap()))
        );
        network.subnets.pop();
        assert_eq!(router_for(&network).unwrap().address(), "relay.example:22");
        network.wake_methods.clear();
        assert_eq!(router_for(&network), None);
    }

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
