//! Router client lookup UI helpers. Live SSH is performed only on explicit action.
use lazarus_core::{HotspotClient, MacAddress, parse_show_ip_hotspot};

#[cfg(test)]
const SAMPLE_HOTSPOT: &str = "\
host:
    mac: 02:00:00:00:00:10
    hostname: atlas.example
    name: Atlas sample
    ip: 192.0.2.10
    registered: yes
host:
    mac: 02:00:00:00:00:11
    hostname: archive.example
    name: Archive sample
    ip: 192.0.2.11
    registered: yes
";

pub fn clients_from_cli(output: &str, query: &str) -> Vec<HotspotClient> {
    parse_show_ip_hotspot(output)
        .into_iter()
        .filter(|client| client.matches_query(query))
        .collect()
}

pub fn labels(clients: &[HotspotClient]) -> Vec<String> {
    clients.iter().map(HotspotClient::label).collect()
}

pub fn mac_at(clients: &[HotspotClient], index: i32) -> Option<MacAddress> {
    client_at(clients, index).map(|client| client.mac)
}

pub fn ip_at(clients: &[HotspotClient], index: i32) -> Option<String> {
    client_at(clients, index)
        .map(|client| client.ip.trim().to_owned())
        .filter(|ip| !ip.is_empty())
}

fn client_at(clients: &[HotspotClient], index: i32) -> Option<&HotspotClient> {
    usize::try_from(index).ok().and_then(|i| clients.get(i))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_filters_by_name_but_selects_mac() {
        let clients = clients_from_cli(SAMPLE_HOTSPOT, "atlas");
        assert_eq!(clients.len(), 1);
        assert_eq!(
            mac_at(&clients, 0).unwrap().to_string(),
            "02:00:00:00:00:10"
        );
        assert_eq!(ip_at(&clients, 0).as_deref(), Some("192.0.2.10"));
        assert!(labels(&clients)[0].contains("02:00:00:00:00:10"));
        assert!(
            clients_from_cli(SAMPLE_HOTSPOT, "192.0.2.11")[0]
                .label()
                .contains("02:00:00:00:00:11")
        );
    }
}
