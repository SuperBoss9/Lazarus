//! Local UDP Wake-on-LAN. Broadcast is not assumed to cross routed networks.
use lazarus_core::{
    BroadcastSelectError, BroadcastTarget, Catalog, ComputerId, Ipv4Subnet, WakeKind, magic_packet,
    select_broadcast_for_target,
};
use std::{
    net::{Ipv4Addr, SocketAddrV4, UdpSocket},
    time::Duration,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WakeError {
    NoComputer,
    WakeDisabled,
    MissingMac,
    NoLocalMethod,
    NoLocalInterface,
    NoTargetIpv4,
    AmbiguousInterface,
    RelayInterfaces(String),
    Send(String),
}

impl WakeError {
    pub fn message(self) -> String {
        match self {
            Self::NoComputer => "Select a computer before waking.".into(),
            Self::WakeDisabled => "Wake-on-LAN is disabled for this computer.".into(),
            Self::MissingMac => "A MAC address is required to wake this computer.".into(),
            Self::NoLocalMethod => "No enabled local UDP wake method is configured.".into(),
            Self::NoLocalInterface => {
                "No local IPv4 interface is on the wake method subnet. Broadcast is not sent across routed networks.".into()
            }
            Self::NoTargetIpv4 => {
                "Automatic broadcast needs an IPv4 address of the target computer.".into()
            }
            Self::AmbiguousInterface => {
                "Several network interfaces match the target. Set a manual broadcast instead of sending to every network.".into()
            }
            Self::RelayInterfaces(error) if error.contains("host key") => error,
            Self::RelayInterfaces(_) => {
                "Could not read IPv4 interfaces from the Linux relay. Set a manual broadcast.".into()
            }
            Self::Send(error) if error.contains("host key") || error.contains("Permission denied") => {
                error
            }
            Self::Send(_) => "Could not send the Magic Packet.".into(),
        }
    }
}

pub trait UdpSender {
    fn send(&self, packet: &[u8], dest: SocketAddrV4, bind: Ipv4Addr) -> Result<(), String>;
}

pub struct StdUdpSender;

impl UdpSender for StdUdpSender {
    fn send(&self, packet: &[u8], dest: SocketAddrV4, bind: Ipv4Addr) -> Result<(), String> {
        let socket = UdpSocket::bind(SocketAddrV4::new(bind, 0)).map_err(|e| e.to_string())?;
        socket.set_broadcast(true).map_err(|e| e.to_string())?;
        socket
            .set_write_timeout(Some(Duration::from_secs(2)))
            .map_err(|e| e.to_string())?;
        socket
            .send_to(packet, dest)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

fn send_local_method(
    mac: lazarus_core::MacAddress,
    method: &lazarus_core::WakeMethod,
    target: Option<Ipv4Addr>,
    interfaces: &[Ipv4Subnet],
    sender: &dyn UdpSender,
) -> Result<(), WakeError> {
    let WakeKind::LocalUdp { broadcast, port } = method.kind else {
        return Err(WakeError::NoLocalMethod);
    };
    let (dest, bind) = match broadcast {
        BroadcastTarget::Manual(address) => {
            let bind = local_bind_for(address, interfaces).ok_or(WakeError::NoLocalInterface)?;
            (address, bind)
        }
        BroadcastTarget::Auto => {
            let chosen = select_broadcast_for_target(target, interfaces).map_err(map_select)?;
            (chosen.broadcast, chosen.address)
        }
    };
    let packet = magic_packet(mac);
    sender
        .send(&packet, SocketAddrV4::new(dest, port.get()), bind)
        .map_err(WakeError::Send)
}

fn map_select(error: BroadcastSelectError) -> WakeError {
    match error {
        BroadcastSelectError::NoTargetIpv4 => WakeError::NoTargetIpv4,
        BroadcastSelectError::NoMatchingInterface => WakeError::NoLocalInterface,
        BroadcastSelectError::AmbiguousInterfaces => WakeError::AmbiguousInterface,
    }
}

pub fn computer_ipv4(catalog: &Catalog, computer: ComputerId) -> Option<Ipv4Addr> {
    let computer = catalog.computer(computer).ok()?;
    let preferred = computer.data().addresses.iter().find(|item| {
        matches!(item.purpose, lazarus_core::AddressPurpose::Preferred)
            && item.host.as_str().parse::<Ipv4Addr>().is_ok()
    });
    preferred
        .or_else(|| {
            computer
                .data()
                .addresses
                .iter()
                .find(|item| item.host.as_str().parse::<Ipv4Addr>().is_ok())
        })
        .and_then(|item| item.host.as_str().parse().ok())
}

pub fn wake_computer(
    catalog: &Catalog,
    computer: ComputerId,
    interfaces: &[Ipv4Subnet],
    sender: &dyn UdpSender,
    ssh: std::path::PathBuf,
    runner: &dyn crate::remote_wake::CommandRunner,
    password_for: &dyn Fn(&lazarus_core::WakeMethod) -> Option<String>,
) -> Result<(), WakeError> {
    let computer = catalog
        .computer(computer)
        .map_err(|_| WakeError::NoComputer)?;
    if !computer.data().wake_enabled {
        return Err(WakeError::WakeDisabled);
    }
    let mac = computer.data().mac.ok_or(WakeError::MissingMac)?;
    let target = computer_ipv4(catalog, computer.id());
    let network = catalog
        .network(computer.data().network)
        .map_err(|_| WakeError::NoLocalMethod)?;
    let mut last = WakeError::NoLocalMethod;
    let mut attempted = false;
    for method in network
        .data()
        .wake_methods
        .iter()
        .filter(|method| method.enabled)
    {
        if runner.cancelled() {
            return Err(WakeError::Send("wake cancelled".into()));
        }
        match &method.kind {
            WakeKind::LocalUdp { .. } => {
                attempted = true;
                match send_local_method(mac, method, target, interfaces, sender) {
                    Ok(()) => return Ok(()),
                    Err(error) => last = error,
                }
            }
            WakeKind::Keenetic { .. } => {
                if let Some(command) = crate::remote_wake::remote_from_kind(
                    ssh.clone(),
                    &method.kind,
                    &method.login,
                    mac,
                ) {
                    attempted = true;
                    let password = password_for(method);
                    match runner.run_secret(&command, password.as_deref()) {
                        Ok(_) => return Ok(()),
                        Err(error) => last = WakeError::Send(error),
                    }
                }
            }
            WakeKind::LinuxSshRelay { .. } => {
                attempted = true;
                let password = password_for(method);
                match crate::remote_wake::linux_relay_wake(
                    ssh.clone(),
                    method,
                    mac,
                    target,
                    runner,
                    password.as_deref(),
                ) {
                    Ok(()) => return Ok(()),
                    Err(error) => last = error,
                }
            }
        }
    }
    if attempted {
        Err(last)
    } else {
        Err(WakeError::NoLocalMethod)
    }
}

pub fn local_bind_for(broadcast: Ipv4Addr, interfaces: &[Ipv4Subnet]) -> Option<Ipv4Addr> {
    interfaces.iter().find_map(|item| {
        if item.broadcast == broadcast && item.address != broadcast {
            Some(item.address)
        } else {
            let mask = inferred_mask(broadcast);
            if (u32::from(item.address) & mask) == (u32::from(broadcast) & mask)
                && item.address != broadcast
            {
                Some(item.address)
            } else {
                None
            }
        }
    })
}

fn inferred_mask(broadcast: Ipv4Addr) -> u32 {
    if broadcast.octets()[3] == 255 && broadcast.octets()[2] == 255 {
        0xffff_0000
    } else if broadcast.octets()[3] == 255 {
        0xffff_ff00
    } else {
        0xffff_ffff
    }
}

#[cfg(windows)]
pub fn local_ipv4_interfaces() -> Vec<Ipv4Subnet> {
    windows_ipv4_subnets()
}

#[cfg(not(windows))]
pub fn local_ipv4_interfaces() -> Vec<Ipv4Subnet> {
    lazarus_core::ipv4_subnet(Ipv4Addr::LOCALHOST, 8)
        .into_iter()
        .collect()
}

#[cfg(windows)]
fn windows_ipv4_subnets() -> Vec<Ipv4Subnet> {
    #[repr(C)]
    struct SocketAddress {
        sa_family: u16,
        sa_data: [u8; 14],
    }
    #[repr(C)]
    struct IpAdapterUnicastAddress {
        length: u32,
        flags: u32,
        next: *mut IpAdapterUnicastAddress,
        address: *mut SocketAddress,
        address_length: i32,
        prefix_origin: i32,
        suffix_origin: i32,
        dad_state: i32,
        valid_lifetime: u32,
        preferred_lifetime: u32,
        lease_lifetime: u32,
        on_link_prefix_length: u8,
    }
    #[repr(C)]
    struct IpAdapterAddresses {
        length: u32,
        if_index: u32,
        next: *mut IpAdapterAddresses,
        adapter_name: *mut i8,
        first_unicast: *mut IpAdapterUnicastAddress,
    }
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetAdaptersAddresses(
            family: u32,
            flags: u32,
            reserved: *mut core::ffi::c_void,
            addresses: *mut IpAdapterAddresses,
            size: *mut u32,
        ) -> u32;
    }
    const AF_INET: u32 = 2;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    let mut size = 16_384u32;
    let mut buffer = vec![0u8; size as usize];
    let mut result = unsafe {
        GetAdaptersAddresses(
            AF_INET,
            0,
            std::ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if result == ERROR_BUFFER_OVERFLOW {
        buffer.resize(size as usize, 0);
        result = unsafe {
            GetAdaptersAddresses(
                AF_INET,
                0,
                std::ptr::null_mut(),
                buffer.as_mut_ptr().cast(),
                &mut size,
            )
        };
    }
    if result != 0 {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut adapter = buffer.as_mut_ptr().cast::<IpAdapterAddresses>();
    while !adapter.is_null() {
        let mut unicast = unsafe { (*adapter).first_unicast };
        while !unicast.is_null() {
            let sockaddr = unsafe { (*unicast).address };
            if !sockaddr.is_null() && unsafe { (*sockaddr).sa_family } == 2 {
                let data = unsafe { (*sockaddr).sa_data };
                let address = Ipv4Addr::new(data[2], data[3], data[4], data[5]);
                let prefix = unsafe { (*unicast).on_link_prefix_length };
                if !address.is_loopback()
                    && let Some(subnet) = lazarus_core::ipv4_subnet(address, prefix)
                {
                    found.push(subnet);
                }
            }
            unicast = unsafe { (*unicast).next };
        }
        adapter = unsafe { (*adapter).next };
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use lazarus_core::{
        BroadcastTarget, ComputerDraft, MacAddress, NetworkDraft, Port, WakeKind, WakeMethod,
        ipv4_subnet,
    };
    use std::cell::RefCell;

    struct MockSender {
        sent: RefCell<Vec<(Vec<u8>, SocketAddrV4, Ipv4Addr)>>,
    }
    impl UdpSender for MockSender {
        fn send(&self, packet: &[u8], dest: SocketAddrV4, bind: Ipv4Addr) -> Result<(), String> {
            self.sent.borrow_mut().push((packet.to_vec(), dest, bind));
            Ok(())
        }
    }

    #[test]
    fn local_wake_uses_mac_and_matching_interface_without_real_network() {
        let mut catalog = Catalog::default();
        let mut network = NetworkDraft {
            name: "Lab".into(),
            ..Default::default()
        };
        network.wake_methods.push(WakeMethod::new(
            "UDP",
            WakeKind::LocalUdp {
                broadcast: BroadcastTarget::manual(Ipv4Addr::new(192, 0, 2, 255)),
                port: Port::new(9).unwrap(),
            },
        ));
        let network_id = catalog.create_network(network).unwrap();
        let mut computer = ComputerDraft::new("PC", network_id);
        computer.mac = Some(MacAddress::parse("02:00:00:00:00:10").unwrap());
        computer.wake_enabled = true;
        computer.addresses.push(lazarus_core::Address::new(
            lazarus_core::Host::parse("192.0.2.20").unwrap(),
            lazarus_core::AddressPurpose::Preferred,
        ));
        let computer_id = catalog.create_computer(computer).unwrap();
        let sender = MockSender {
            sent: RefCell::new(Vec::new()),
        };
        let runner = MockRunner {
            ran: RefCell::new(Vec::new()),
        };
        let local = ipv4_subnet(Ipv4Addr::new(192, 0, 2, 10), 24).unwrap();
        wake_computer(
            &catalog,
            computer_id,
            &[local],
            &sender,
            std::path::PathBuf::from("ssh"),
            &runner,
            &|_| None,
        )
        .unwrap();
        let sent = sender.sent.borrow();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0.len(), 102);
        assert_eq!(
            sent[0].1,
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 255), 9)
        );
        assert_eq!(
            wake_computer(
                &catalog,
                computer_id,
                &[ipv4_subnet(Ipv4Addr::new(198, 51, 100, 10), 24).unwrap()],
                &sender,
                std::path::PathBuf::from("ssh"),
                &runner,
                &|_| None,
            )
            .unwrap_err(),
            WakeError::NoLocalInterface
        );
    }

    struct MockRunner {
        ran: RefCell<Vec<Vec<String>>>,
    }
    impl crate::remote_wake::CommandRunner for MockRunner {
        fn run(&self, command: &crate::remote_wake::RemoteCommand) -> Result<String, String> {
            self.ran.borrow_mut().push(command.args.clone());
            Ok(String::new())
        }
    }

    #[test]
    fn remote_wake_uses_priority_and_does_not_open_a_real_ssh_session() {
        let mut catalog = Catalog::default();
        let mut network = NetworkDraft {
            name: "Lab".into(),
            ..Default::default()
        };
        let mut router = WakeMethod::new(
            "Router",
            WakeKind::Keenetic {
                endpoint: lazarus_core::Endpoint {
                    host: lazarus_core::Host::parse("router.example").unwrap(),
                    port: Port::new(22).unwrap(),
                },
                transport: lazarus_core::RouterTransport::Ssh,
            },
        );
        router.login = "admin".into();
        network.wake_methods.push(router);
        let network_id = catalog.create_network(network).unwrap();
        let mut computer = ComputerDraft::new("PC", network_id);
        computer.mac = Some(MacAddress::parse("02:00:00:00:00:10").unwrap());
        computer.wake_enabled = true;
        let computer_id = catalog.create_computer(computer).unwrap();
        let sender = MockSender {
            sent: RefCell::new(Vec::new()),
        };
        let runner = MockRunner {
            ran: RefCell::new(Vec::new()),
        };
        wake_computer(
            &catalog,
            computer_id,
            &[],
            &sender,
            std::path::PathBuf::from("ssh"),
            &runner,
            &|_| None,
        )
        .unwrap();
        assert!(sender.sent.borrow().is_empty());
        let ran = runner.ran.borrow();
        assert_eq!(ran.len(), 1);
        assert!(ran[0].windows(2).any(|pair| pair == ["ip", "hotspot"]));
        assert!(
            !ran[0]
                .iter()
                .any(|item| item.contains("StrictHostKeyChecking=no"))
        );
    }

    #[test]
    fn auto_local_broadcast_uses_matching_prefix_and_rejects_ambiguity() {
        let mut catalog = Catalog::default();
        let mut network = NetworkDraft {
            name: "Lab".into(),
            ..Default::default()
        };
        network
            .wake_methods
            .push(WakeMethod::new("UDP", WakeKind::local_udp_auto()));
        let network_id = catalog.create_network(network).unwrap();
        let mut computer = ComputerDraft::new("PC", network_id);
        computer.mac = Some(MacAddress::parse("02:00:00:00:00:10").unwrap());
        computer.wake_enabled = true;
        computer.addresses.push(lazarus_core::Address::new(
            lazarus_core::Host::parse("192.0.2.20").unwrap(),
            lazarus_core::AddressPurpose::Preferred,
        ));
        let computer_id = catalog.create_computer(computer).unwrap();
        let sender = MockSender {
            sent: RefCell::new(Vec::new()),
        };
        let runner = MockRunner {
            ran: RefCell::new(Vec::new()),
        };
        wake_computer(
            &catalog,
            computer_id,
            &[ipv4_subnet(Ipv4Addr::new(192, 0, 2, 10), 24).unwrap()],
            &sender,
            std::path::PathBuf::from("ssh"),
            &runner,
            &|_| None,
        )
        .unwrap();
        assert_eq!(
            sender.sent.borrow()[0].1,
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 255), 9)
        );
        assert_eq!(
            wake_computer(
                &catalog,
                computer_id,
                &[
                    ipv4_subnet(Ipv4Addr::new(192, 0, 2, 10), 24).unwrap(),
                    ipv4_subnet(Ipv4Addr::new(192, 0, 2, 11), 24).unwrap(),
                ],
                &sender,
                std::path::PathBuf::from("ssh"),
                &runner,
                &|_| None,
            )
            .unwrap_err(),
            WakeError::AmbiguousInterface
        );
    }
}
