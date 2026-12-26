//! Magic Packet construction. Sending is a platform adapter concern.
use crate::MacAddress;
use std::net::Ipv4Addr;

pub const MAGIC_PACKET_LEN: usize = 102;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Subnet {
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub broadcast: Ipv4Addr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BroadcastSelectError {
    NoTargetIpv4,
    NoMatchingInterface,
    AmbiguousInterfaces,
}

pub fn prefix_mask(prefix: u8) -> Option<u32> {
    if prefix > 32 {
        return None;
    }
    Some(if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    })
}

pub fn directed_broadcast(address: Ipv4Addr, prefix: u8) -> Option<Ipv4Addr> {
    let mask = prefix_mask(prefix)?;
    Some(Ipv4Addr::from((u32::from(address) & mask) | !mask))
}

pub fn subnet_contains(address: Ipv4Addr, prefix: u8, target: Ipv4Addr) -> bool {
    let Some(mask) = prefix_mask(prefix) else {
        return false;
    };
    (u32::from(address) & mask) == (u32::from(target) & mask)
}

pub fn ipv4_subnet(address: Ipv4Addr, prefix: u8) -> Option<Ipv4Subnet> {
    Some(Ipv4Subnet {
        address,
        prefix,
        broadcast: directed_broadcast(address, prefix)?,
    })
}

/// Choose the unique interface whose subnet contains the target IPv4.
/// Never falls back to sending into every attached network.
pub fn select_broadcast_for_target(
    target: Option<Ipv4Addr>,
    interfaces: &[Ipv4Subnet],
) -> Result<Ipv4Subnet, BroadcastSelectError> {
    let target = target.ok_or(BroadcastSelectError::NoTargetIpv4)?;
    let matches: Vec<_> = interfaces
        .iter()
        .copied()
        .filter(|item| {
            !item.address.is_loopback()
                && !item.address.is_unspecified()
                && subnet_contains(item.address, item.prefix, target)
        })
        .collect();
    match matches.as_slice() {
        [] => Err(BroadcastSelectError::NoMatchingInterface),
        [one] => Ok(*one),
        _ => Err(BroadcastSelectError::AmbiguousInterfaces),
    }
}

pub fn magic_packet(mac: MacAddress) -> [u8; MAGIC_PACKET_LEN] {
    let mut packet = [0xff; MAGIC_PACKET_LEN];
    let octets = mac.octets();
    for chunk in 0..16 {
        let start = 6 + chunk * 6;
        packet[start..start + 6].copy_from_slice(&octets);
    }
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directed_broadcast_uses_ipv4_and_prefix() {
        assert_eq!(
            directed_broadcast(Ipv4Addr::new(192, 168, 1, 20), 24),
            Some(Ipv4Addr::new(192, 168, 1, 255))
        );
        assert_eq!(
            directed_broadcast(Ipv4Addr::new(10, 1, 2, 3), 16),
            Some(Ipv4Addr::new(10, 1, 255, 255))
        );
        assert!(directed_broadcast(Ipv4Addr::new(192, 0, 2, 1), 33).is_none());
    }

    #[test]
    fn select_broadcast_requires_unique_matching_subnet() {
        let lan = ipv4_subnet(Ipv4Addr::new(192, 168, 1, 10), 24).unwrap();
        let other = ipv4_subnet(Ipv4Addr::new(10, 0, 0, 5), 24).unwrap();
        let overlap = ipv4_subnet(Ipv4Addr::new(192, 168, 1, 11), 24).unwrap();
        assert_eq!(
            select_broadcast_for_target(Some(Ipv4Addr::new(192, 168, 1, 50)), &[lan, other])
                .unwrap()
                .broadcast,
            Ipv4Addr::new(192, 168, 1, 255)
        );
        assert_eq!(
            select_broadcast_for_target(Some(Ipv4Addr::new(192, 168, 1, 50)), &[lan, overlap]),
            Err(BroadcastSelectError::AmbiguousInterfaces)
        );
        assert_eq!(
            select_broadcast_for_target(Some(Ipv4Addr::new(203, 0, 113, 10)), &[lan]),
            Err(BroadcastSelectError::NoMatchingInterface)
        );
        assert_eq!(
            select_broadcast_for_target(None, &[lan]),
            Err(BroadcastSelectError::NoTargetIpv4)
        );
    }

    #[test]
    fn magic_packet_repeats_mac_sixteen_times_after_sync_stream() {
        let mac = MacAddress::parse("02:00:00:00:00:10").unwrap();
        let packet = magic_packet(mac);
        assert_eq!(packet.len(), 102);
        assert!(packet[..6].iter().all(|byte| *byte == 0xff));
        for chunk in packet[6..].chunks(6) {
            assert_eq!(chunk, &[0x02, 0x00, 0x00, 0x00, 0x00, 0x10]);
        }
    }
}
