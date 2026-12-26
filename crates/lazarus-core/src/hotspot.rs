//! Parse Keenetic/Netcraze `show ip hotspot` CLI text. MAC is the identity.
use crate::{MacAddress, Result};

/// One router-known client. Name, hostname and IP are display hints only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HotspotClient {
    pub mac: MacAddress,
    pub name: String,
    pub hostname: String,
    pub ip: String,
    pub registered: bool,
}

impl HotspotClient {
    pub fn label(&self) -> String {
        let title = if !self.name.is_empty() {
            self.name.as_str()
        } else if !self.hostname.is_empty() {
            self.hostname.as_str()
        } else {
            "unnamed"
        };
        let ip = if self.ip.is_empty() {
            String::new()
        } else {
            format!(" · {}", self.ip)
        };
        format!("{title} · {}{ip}", self.mac)
    }

    pub fn matches_query(&self, query: &str) -> bool {
        let query = query.trim();
        if query.is_empty() {
            return true;
        }
        let query_lower = query.to_lowercase();
        let query_mac = normalize_mac(query);
        if !query_mac.is_empty() && normalize_mac(&self.mac.to_string()).contains(&query_mac) {
            return true;
        }
        [
            self.name.as_str(),
            self.hostname.as_str(),
            self.ip.as_str(),
            &self.mac.to_string(),
        ]
        .iter()
        .any(|value| value.to_lowercase().contains(&query_lower))
    }
}

/// Documented CLI form: repeating `host:` blocks with `mac:` as the stable key.
/// Invalid or incomplete MAC rows are skipped; names and IPs never become IDs.
pub fn parse_show_ip_hotspot(output: &str) -> Vec<HotspotClient> {
    let mut clients = Vec::new();
    let mut current: Option<PartialHost> = None;
    for raw in output.lines() {
        let line = raw.trim();
        if line.eq_ignore_ascii_case("host:") {
            if let Some(host) = current.take().and_then(PartialHost::finish) {
                clients.push(host);
            }
            current = Some(PartialHost::default());
            continue;
        }
        let Some(host) = current.as_mut() else {
            continue;
        };
        if nested_section(line) {
            host.nested = true;
            continue;
        }
        if let Some(value) = field(line, "registered:")
            && !host.registered_seen
        {
            host.registered = matches!(value, "yes" | "true" | "1");
            host.registered_seen = true;
            continue;
        }
        if host.nested {
            continue;
        }
        if let Some(value) = field(line, "mac:") {
            if host.mac.is_none() {
                host.mac = MacAddress::parse(value).ok();
            }
        } else if let Some(value) = field(line, "name:") {
            if host.name.is_empty() {
                host.name = value.to_owned();
            }
        } else if let Some(value) = field(line, "hostname:") {
            if host.hostname.is_empty() {
                host.hostname = value.to_owned();
            }
        } else if let Some(value) = field(line, "ip:")
            && host.ip.is_empty()
        {
            host.ip = value.to_owned();
        }
    }
    if let Some(host) = current.and_then(PartialHost::finish) {
        clients.push(host);
    }
    clients
}

pub fn select_hotspot_client(clients: &[HotspotClient], mac: MacAddress) -> Result<&HotspotClient> {
    clients
        .iter()
        .find(|client| client.mac == mac)
        .ok_or_else(|| crate::DomainError::new(crate::ErrorCode::NotFound, "hotspot.mac"))
}

fn nested_section(line: &str) -> bool {
    let Some(name) = line.strip_suffix(':') else {
        return false;
    };
    !name.is_empty()
        && !name.contains(':')
        && !matches!(
            name.to_ascii_lowercase().as_str(),
            "host" | "mac" | "name" | "hostname" | "ip" | "registered"
        )
}

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let lower = line.to_ascii_lowercase();
    let key = key.to_ascii_lowercase();
    (line.len() >= key.len() && lower.starts_with(&key)).then(|| line[key.len()..].trim())
}

fn normalize_mac(value: &str) -> String {
    value
        .chars()
        .filter(|ch| ch.is_ascii_hexdigit())
        .map(|ch| ch.to_ascii_lowercase())
        .collect()
}

#[derive(Default)]
struct PartialHost {
    mac: Option<MacAddress>,
    name: String,
    hostname: String,
    ip: String,
    registered: bool,
    registered_seen: bool,
    nested: bool,
}

impl PartialHost {
    fn finish(self) -> Option<HotspotClient> {
        Some(HotspotClient {
            mac: self.mac?,
            name: self.name,
            hostname: self.hostname,
            ip: self.ip,
            registered: self.registered,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
host:
    mac: 02:00:00:00:00:10
    hostname: atlas.example
    name: Atlas
    ip: 192.0.2.10
    registered: yes
host:
    mac: 02:00:00:00:00:11
    hostname: archive.example
    name:
    ip: 192.0.2.11
    registered: no
host:
    mac: not-a-mac
    name: Broken
";

    #[test]
    fn parser_keeps_mac_identity_and_skips_invalid_rows() {
        let clients = parse_show_ip_hotspot(SAMPLE);
        assert_eq!(clients.len(), 2);
        assert_eq!(clients[0].mac.to_string(), "02:00:00:00:00:10");
        assert_eq!(clients[0].name, "Atlas");
        assert!(clients[0].registered);
        assert_eq!(clients[1].hostname, "archive.example");
        assert!(!clients[1].registered);
        assert!(clients[0].label().contains("02:00:00:00:00:10"));
        assert!(clients[0].matches_query("atlas"));
        assert!(clients[1].matches_query("192.0.2.11"));
        assert!(!clients[0].matches_query("missing"));
        assert!(clients[0].matches_query("02-00-00-00-00-10"));
        assert!(clients[0].matches_query("020000000010"));
        let mac = MacAddress::parse("02:00:00:00:00:10").unwrap();
        assert_eq!(select_hotspot_client(&clients, mac).unwrap().name, "Atlas");
        assert!(
            select_hotspot_client(&clients, MacAddress::parse("02:00:00:00:00:99").unwrap())
                .is_err()
        );
    }

    #[test]
    fn duplicate_names_remain_distinct_by_mac() {
        let output = "\
host:
    mac: 02:00:00:00:00:21
    name: PC
    ip: 192.0.2.21
host:
    mac: 02:00:00:00:00:22
    name: PC
    ip: 192.0.2.22
";
        let clients = parse_show_ip_hotspot(output);
        assert_eq!(clients.len(), 2);
        assert_ne!(clients[0].mac, clients[1].mac);
        assert_eq!(clients.iter().filter(|c| c.matches_query("PC")).count(), 2);
    }

    #[test]
    fn nested_interface_fields_do_not_replace_host_identity() {
        let output = "\
host:
    mac: 02:00:00:00:00:41
    ip: 192.0.2.41
    hostname: atlas.example
    name: Atlas
    interface:
        name: Home
        description: LAN
    registered: yes
";
        let clients = parse_show_ip_hotspot(output);
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].name, "Atlas");
        assert_eq!(clients[0].hostname, "atlas.example");
        assert_eq!(clients[0].ip, "192.0.2.41");
        assert!(clients[0].registered);
    }

    #[test]
    fn search_matches_cyrillic_names_ip_and_mac_formats() {
        let output = "\
HOST:
    MAC: 02:00:00:00:00:31
    NAME: Ноутбук
    HOSTNAME: atlas.example
    IP: 192.0.2.31
";
        let clients = parse_show_ip_hotspot(output);
        assert_eq!(clients.len(), 1);
        assert!(clients[0].matches_query("ноут"));
        assert!(clients[0].matches_query("192.0.2.31"));
        assert!(clients[0].matches_query("02-00-00-00-00-31"));
    }
}
