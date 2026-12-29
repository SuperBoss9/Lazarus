use std::{fmt, net::IpAddr, str::FromStr};

use crate::{DomainError, ErrorCode, Result};
use ipnet::IpNet;

/// IP (including scoped IPv6) or ASCII DNS, including a single local label.
/// Host and port are separate; no lookup or WHATWG numeric-host coercion.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Host(String);

impl Host {
    pub fn parse(input: &str) -> Result<Self> {
        let invalid = || DomainError::new(ErrorCode::InvalidHost, "host");
        if input.is_empty() || input.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(invalid());
        }
        let input = if input.starts_with('[') && input.ends_with(']') {
            let inside = &input[1..input.len() - 1];
            if !inside.contains(':') {
                return Err(invalid());
            }
            inside
        } else {
            input
        };
        if let Ok(ip) = input.parse::<IpAddr>() {
            return Ok(Self(ip.to_string()));
        }
        if let Some((ip, scope)) = input.split_once('%') {
            let ip = ip.parse::<std::net::Ipv6Addr>().map_err(|_| invalid())?;
            if scope.is_empty()
                || scope.len() > 64
                || !scope
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
            {
                return Err(invalid());
            }
            return Ok(Self(format!("{ip}%{scope}")));
        }
        let dns = input.strip_suffix('.').unwrap_or(input);
        if dns.is_empty()
            || dns.len() > 253
            || !dns.is_ascii()
            || dns.bytes().all(|c| c.is_ascii_digit() || c == b'.')
        {
            return Err(invalid());
        }
        for label in dns.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            {
                return Err(invalid());
            }
        }
        Ok(Self(dns.to_ascii_lowercase()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Port(u16);
impl Port {
    pub fn new(value: u16) -> Result<Self> {
        if value == 0 {
            return Err(DomainError::new(ErrorCode::InvalidPort, "port"));
        }
        Ok(Self(value))
    }
    pub fn get(self) -> u16 {
        self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub host: Host,
    pub port: Port,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr(IpNet);
impl Cidr {
    pub fn parse(value: &str) -> Result<Self> {
        IpNet::from_str(value)
            .map(|v| Self(v.trunc()))
            .map_err(|_| DomainError::new(ErrorCode::InvalidCidr, "cidr"))
    }
    /// The first host address of an IPv4 subnet, such as `192.0.2.1` for `192.0.2.0/24`.
    pub fn first_ipv4_host(self) -> Option<std::net::Ipv4Addr> {
        match self.0 {
            IpNet::V4(net) if (1..=30).contains(&net.prefix_len()) => {
                Some(std::net::Ipv4Addr::from(u32::from(net.network()) + 1))
            }
            _ => None,
        }
    }
    pub fn contains(self, ip: IpAddr) -> bool {
        self.0.contains(&ip)
    }
    pub fn overlaps(self, other: Self) -> bool {
        self.0.contains(&other.0.network()) || other.0.contains(&self.0.network())
    }
}
impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacAddress([u8; 6]);
impl MacAddress {
    pub fn parse(value: &str) -> Result<Self> {
        let invalid = || DomainError::new(ErrorCode::InvalidMac, "mac");
        let separator = if value.contains(':') { ':' } else { '-' };
        let parts: Vec<_> = value.split(separator).collect();
        if parts.len() != 6 {
            return Err(invalid());
        }
        let mut bytes = [0; 6];
        for (i, part) in parts.iter().enumerate() {
            if part.len() != 2 || !part.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(invalid());
            }
            bytes[i] = u8::from_str_radix(part, 16).map_err(|_| invalid())?;
        }
        if bytes == [0; 6] || bytes[0] & 1 != 0 {
            return Err(invalid());
        }
        Ok(Self(bytes))
    }
    pub fn octets(self) -> [u8; 6] {
        self.0
    }
}
impl fmt::Display for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

/// Validated shape, NOT proof that arbitrary path/query contains no secrets.
/// Debug intentionally omits URL content. No HTTP requests are performed.
#[derive(Clone, PartialEq, Eq)]
pub struct WebUrl(url::Url);
impl WebUrl {
    pub fn parse(value: &str) -> Result<Self> {
        let invalid = || DomainError::new(ErrorCode::InvalidUrl, "url");
        if value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
            || !(value.starts_with("http://") || value.starts_with("https://"))
        {
            return Err(invalid());
        }
        let authority = value
            .split_once("://")
            .ok_or_else(invalid)?
            .1
            .split(['/', '?', '#'])
            .next()
            .ok_or_else(invalid)?;
        if authority.is_empty() || authority.contains('@') {
            return Err(invalid());
        }
        let (raw_host, raw_port) = if authority.starts_with('[') {
            let end = authority.find(']').ok_or_else(invalid)?;
            let tail = &authority[end + 1..];
            let port = if tail.is_empty() {
                None
            } else {
                Some(tail.strip_prefix(':').ok_or_else(invalid)?)
            };
            (&authority[..=end], port)
        } else if let Some((host, port)) = authority.rsplit_once(':') {
            if host.contains(':') {
                return Err(invalid());
            }
            (host, Some(port))
        } else {
            (authority, None)
        };
        let host = Host::parse(raw_host).map_err(|_| invalid())?;
        if let Some(port) = raw_port
            && (port.is_empty()
                || !port.bytes().all(|c| c.is_ascii_digit())
                || port.parse::<u16>().ok().filter(|p| *p > 0).is_none())
        {
            return Err(invalid());
        }
        let parsed = url::Url::parse(value).map_err(|_| invalid())?;
        let normalized =
            Host::parse(parsed.host_str().ok_or_else(invalid)?).map_err(|_| invalid())?;
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.port() == Some(0)
            || normalized != host
        {
            return Err(invalid());
        }
        Ok(Self(parsed))
    }
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}
impl fmt::Debug for WebUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebUrl(<redacted>)")
    }
}
