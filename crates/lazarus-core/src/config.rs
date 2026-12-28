//! Versioned open configuration. No passwords, tokens or private keys.
use crate::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::result::Result as StdResult;
use uuid::Uuid;

pub const SCHEMA_VERSION: u32 = 1;
pub const FORMAT_NAME: &str = "lazarus-config";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ConfigDocument {
    pub(crate) format: String,
    pub(crate) schema_version: u32,
    pub(crate) workspace_id: String,
    pub(crate) revision_id: String,
    pub(crate) parent_ids: Vec<String>,
    pub(crate) origin_id: String,
    pub(crate) origin_name: String,
    pub(crate) revision_counter: u64,
    pub(crate) saved_at_unix: u64,
    pub(crate) preferences: PreferencesDto,
    pub(crate) networks: Vec<NetworkDto>,
    pub(crate) computers: Vec<ComputerDto>,
    pub(crate) profiles: Vec<ProfileDto>,
    pub(crate) integrity: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreferencesDto {
    pub language: String,
    pub theme: String,
    pub table: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedConfig {
    pub catalog: Catalog,
    pub preferences: PreferencesDto,
    pub workspace_id: Uuid,
    pub revision_id: Uuid,
    pub parent_ids: Vec<Uuid>,
    pub origin_id: Uuid,
    pub origin_name: String,
    pub revision_counter: u64,
    pub saved_at_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    Corrupt(String),
    UnsupportedSchema(u32),
    Integrity,
    Secrets,
    Domain(DomainError),
}

impl From<DomainError> for ConfigError {
    fn from(value: DomainError) -> Self {
        Self::Domain(value)
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Corrupt(message) => write!(f, "corrupt configuration: {message}"),
            Self::UnsupportedSchema(version) => {
                write!(f, "unsupported configuration schema {version}")
            }
            Self::Integrity => write!(f, "configuration integrity check failed"),
            Self::Secrets => write!(f, "configuration contains forbidden secret fields"),
            Self::Domain(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ConfigError {}

pub struct SaveRequest<'a> {
    pub catalog: &'a Catalog,
    pub preferences: PreferencesDto,
    pub workspace_id: Uuid,
    pub origin_id: Uuid,
    pub origin_name: &'a str,
    pub parent_ids: &'a [Uuid],
    pub revision_counter: u64,
    pub saved_at_unix: u64,
}

pub fn encode_config(request: SaveRequest<'_>) -> StdResult<String, ConfigError> {
    let mut document = ConfigDocument {
        format: FORMAT_NAME.into(),
        schema_version: SCHEMA_VERSION,
        workspace_id: request.workspace_id.to_string(),
        revision_id: Uuid::new_v4().to_string(),
        parent_ids: request.parent_ids.iter().map(ToString::to_string).collect(),
        origin_id: request.origin_id.to_string(),
        origin_name: request.origin_name.to_owned(),
        revision_counter: request.revision_counter,
        saved_at_unix: request.saved_at_unix,
        preferences: request.preferences,
        networks: request
            .catalog
            .networks()
            .map(NetworkDto::from_record)
            .collect(),
        computers: request
            .catalog
            .computers()
            .map(ComputerDto::from_record)
            .collect(),
        profiles: request
            .catalog
            .profiles()
            .map(ProfileDto::from_record)
            .collect(),
        integrity: String::new(),
    };
    document.integrity = digest_document(&document)?;
    serde_json::to_string_pretty(&document).map_err(|e| ConfigError::Corrupt(e.to_string()))
}

pub fn decode_config(text: &str) -> StdResult<LoadedConfig, ConfigError> {
    if text.len() > crate::MAX_OPEN_CONFIG_BYTES {
        return Err(ConfigError::Corrupt("configuration is too large".into()));
    }
    reject_secret_keys(text)?;
    let mut document: ConfigDocument =
        serde_json::from_str(text).map_err(|e| ConfigError::Corrupt(e.to_string()))?;
    if document.format != FORMAT_NAME {
        return Err(ConfigError::Corrupt("unknown format".into()));
    }
    document = migrate(document)?;
    let expected = document.integrity.clone();
    document.integrity.clear();
    if digest_document(&document)? != expected {
        return Err(ConfigError::Integrity);
    }
    document.integrity = expected;
    load_document(document)
}

fn migrate(document: ConfigDocument) -> StdResult<ConfigDocument, ConfigError> {
    match document.schema_version {
        SCHEMA_VERSION => Ok(document),
        0 => Err(ConfigError::UnsupportedSchema(0)),
        version if version > SCHEMA_VERSION => Err(ConfigError::UnsupportedSchema(version)),
        version => Err(ConfigError::UnsupportedSchema(version)),
    }
}

fn load_document(document: ConfigDocument) -> StdResult<LoadedConfig, ConfigError> {
    let mut networks = Vec::new();
    for network in document.networks {
        networks.push(network.into_record()?);
    }
    let mut computers = Vec::new();
    for computer in document.computers {
        computers.push(computer.into_record()?);
    }
    let mut profiles = Vec::new();
    for profile in document.profiles {
        profiles.push(profile.into_record()?);
    }
    let catalog = Catalog::from_stored(networks, computers, profiles)?;
    Ok(LoadedConfig {
        catalog,
        preferences: document.preferences,
        workspace_id: parse_uuid(&document.workspace_id)?,
        revision_id: parse_uuid(&document.revision_id)?,
        parent_ids: document
            .parent_ids
            .iter()
            .map(|id| parse_uuid(id))
            .collect::<StdResult<_, _>>()?,
        origin_id: parse_uuid(&document.origin_id)?,
        origin_name: document.origin_name,
        revision_counter: document.revision_counter,
        saved_at_unix: document.saved_at_unix,
    })
}

fn digest_document(document: &ConfigDocument) -> StdResult<String, ConfigError> {
    let mut clone = document.clone();
    clone.integrity.clear();
    let bytes = serde_json::to_vec(&clone).map_err(|e| ConfigError::Corrupt(e.to_string()))?;
    Ok(hex_sha256(&bytes))
}

fn hex_sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn reject_secret_keys(text: &str) -> StdResult<(), ConfigError> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| ConfigError::Corrupt(e.to_string()))?;
    let mut keys = BTreeSet::new();
    collect_keys(&value, &mut keys);
    const FORBIDDEN: &[&str] = &[
        "password",
        "passwd",
        "secret",
        "token",
        "private_key",
        "privatekey",
        "passphrase",
    ];
    if keys.iter().any(|key| {
        let lower = key.to_ascii_lowercase();
        FORBIDDEN.iter().any(|item| lower.contains(item))
    }) {
        return Err(ConfigError::Secrets);
    }
    Ok(())
}

fn collect_keys(value: &serde_json::Value, keys: &mut BTreeSet<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                keys.insert(key.clone());
                collect_keys(child, keys);
            }
        }
        serde_json::Value::Array(items) => {
            for child in items {
                collect_keys(child, keys);
            }
        }
        _ => {}
    }
}

fn parse_uuid(value: &str) -> StdResult<Uuid, ConfigError> {
    Uuid::parse_str(value).map_err(|_| ConfigError::Corrupt("invalid uuid".into()))
}

fn parse_id<T>(
    value: &str,
    parse: impl FnOnce(Uuid) -> crate::Result<T>,
) -> StdResult<T, ConfigError> {
    parse(parse_uuid(value)?).map_err(ConfigError::from)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct NetworkDto {
    id: String,
    review: String,
    name: String,
    description: String,
    subnets: Vec<String>,
    locality: Vec<LocalityDto>,
    routes: Vec<RouteDto>,
    wake_methods: Vec<WakeDto>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct LocalityDto {
    kind: String,
    label: Option<String>,
    cidr: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RouteDto {
    destination: String,
    via: Option<String>,
    label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WakeDto {
    id: String,
    review: String,
    name: String,
    enabled: bool,
    timeout_seconds: u32,
    applicability: String,
    login: String,
    credentials: CredentialDto,
    kind: WakeKindDto,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
enum WakeKindDto {
    LocalUdp {
        broadcast: String,
        port: u16,
        #[serde(default, skip_serializing_if = "is_false")]
        auto_broadcast: bool,
    },
    Keenetic {
        host: String,
        port: u16,
        transport: String,
    },
    LinuxSshRelay {
        host: String,
        port: u16,
        #[serde(
            default = "default_udp_port",
            skip_serializing_if = "is_default_udp_port"
        )]
        udp_port: u16,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        broadcast: String,
        #[serde(default = "default_true", skip_serializing_if = "is_true")]
        auto_broadcast: bool,
    },
}

fn is_false(value: &bool) -> bool {
    !*value
}
fn is_true(value: &bool) -> bool {
    *value
}
fn default_true() -> bool {
    true
}
fn default_udp_port() -> u16 {
    9
}
fn is_default_udp_port(value: &u16) -> bool {
    *value == 9
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CredentialDto {
    mode: String,
    id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ComputerDto {
    id: String,
    review: String,
    name: String,
    network: String,
    os: String,
    addresses: Vec<AddressDto>,
    mac: Option<String>,
    wake_enabled: bool,
    notes: String,
    favorite: bool,
    accounts: Vec<AccountDto>,
    default_profile: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct AddressDto {
    id: String,
    host: String,
    purpose: String,
    label: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct AccountDto {
    id: String,
    label: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    domain: String,
    credentials: CredentialDto,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ProfileDto {
    id: String,
    review: String,
    name: String,
    computer: String,
    account: Option<String>,
    target: TargetDto,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol")]
enum TargetDto {
    Rdp {
        address: String,
        port: u16,
        display: DisplayDto,
        #[serde(default, skip_serializing_if = "is_false")]
        smart_sizing: bool,
        slow_link: bool,
        audio: bool,
        clipboard: bool,
        printers: bool,
        drives: bool,
        smart_cards: bool,
        #[serde(default)]
        auth: String,
    },
    Ssh {
        address: String,
        port: u16,
        client: String,
    },
    Web {
        url: String,
    },
    TailRemote {
        url: String,
        client: String,
    },
    TwinDesk {
        peer: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode")]
enum DisplayDto {
    Fullscreen,
    WindowedAuto {
        dynamic_resolution: bool,
    },
    Windowed {
        width: u32,
        height: u32,
        dynamic_resolution: bool,
    },
    AllMonitors,
    SelectedMonitors {
        labels: Vec<String>,
    },
}

impl NetworkDto {
    fn from_record(record: &Network) -> Self {
        let data = record.data();
        Self {
            id: record.id().to_string(),
            review: review_text(record.recipient_review()),
            name: data.name.clone(),
            description: data.description.clone(),
            subnets: data.subnets.iter().map(ToString::to_string).collect(),
            locality: data.locality.iter().map(LocalityDto::from_value).collect(),
            routes: data
                .routes
                .iter()
                .map(|route| RouteDto {
                    destination: route.destination.to_string(),
                    via: route.via.as_ref().map(ToString::to_string),
                    label: route.label.clone(),
                })
                .collect(),
            wake_methods: data.wake_methods.iter().map(WakeDto::from_method).collect(),
        }
    }

    fn into_record(self) -> StdResult<(NetworkId, NetworkDraft, RecipientReview), ConfigError> {
        let mut methods = Vec::new();
        for method in self.wake_methods {
            methods.push(method.into_method()?);
        }
        Ok((
            parse_id(&self.id, NetworkId::from_uuid)?,
            NetworkDraft {
                name: self.name,
                description: self.description,
                subnets: self
                    .subnets
                    .iter()
                    .map(|value| Cidr::parse(value))
                    .collect::<StdResult<_, _>>()?,
                locality: self
                    .locality
                    .into_iter()
                    .map(LocalityDto::into_value)
                    .collect::<StdResult<_, _>>()?,
                routes: self
                    .routes
                    .into_iter()
                    .map(RouteDto::into_value)
                    .collect::<StdResult<_, _>>()?,
                wake_methods: methods,
            },
            parse_review(&self.review)?,
        ))
    }
}

impl LocalityDto {
    fn from_value(value: &LocalityCriterion) -> Self {
        match value {
            LocalityCriterion::ActiveInterface { label } => Self {
                kind: "interface".into(),
                label: Some(label.clone()),
                cidr: None,
            },
            LocalityCriterion::OnLinkSubnet(cidr) => Self {
                kind: "on-link".into(),
                label: None,
                cidr: Some(cidr.to_string()),
            },
            LocalityCriterion::Route(cidr) => Self {
                kind: "route".into(),
                label: None,
                cidr: Some(cidr.to_string()),
            },
        }
    }

    fn into_value(self) -> StdResult<LocalityCriterion, ConfigError> {
        match self.kind.as_str() {
            "interface" => Ok(LocalityCriterion::ActiveInterface {
                label: self.label.unwrap_or_default(),
            }),
            "on-link" => Ok(LocalityCriterion::OnLinkSubnet(Cidr::parse(
                self.cidr.as_deref().unwrap_or_default(),
            )?)),
            "route" => Ok(LocalityCriterion::Route(Cidr::parse(
                self.cidr.as_deref().unwrap_or_default(),
            )?)),
            _ => Err(ConfigError::Corrupt("unknown locality kind".into())),
        }
    }
}

impl RouteDto {
    fn into_value(self) -> StdResult<RouteDescription, ConfigError> {
        Ok(RouteDescription {
            destination: Cidr::parse(&self.destination)?,
            via: match self.via {
                Some(value) if !value.is_empty() => Some(Host::parse(&value)?),
                _ => None,
            },
            label: self.label,
        })
    }
}

impl WakeDto {
    fn from_method(method: &WakeMethod) -> Self {
        Self {
            id: method.id.to_string(),
            review: review_text(method.recipient_review()),
            name: method.name.clone(),
            enabled: method.enabled,
            timeout_seconds: method.timeout_seconds,
            applicability: match method.applicability {
                Applicability::Local => "local",
                Applicability::Remote => "remote",
                Applicability::Both => "both",
            }
            .into(),
            login: method.login.clone(),
            credentials: CredentialDto::from_source(method.credentials),
            kind: WakeKindDto::from_kind(&method.kind),
        }
    }

    fn into_method(self) -> StdResult<WakeMethod, ConfigError> {
        let mut method = WakeMethod::new(self.name, self.kind.into_kind()?);
        method.id = parse_id(&self.id, WakeMethodId::from_uuid)?;
        method.enabled = self.enabled;
        method.timeout_seconds = self.timeout_seconds;
        method.applicability = match self.applicability.as_str() {
            "local" => Applicability::Local,
            "remote" => Applicability::Remote,
            "both" => Applicability::Both,
            _ => return Err(ConfigError::Corrupt("unknown applicability".into())),
        };
        method.login = self.login;
        method.credentials = self.credentials.into_source()?;
        method.review = parse_review(&self.review)?;
        Ok(method)
    }
}

impl WakeKindDto {
    fn from_kind(kind: &WakeKind) -> Self {
        match kind {
            WakeKind::LocalUdp { broadcast, port } => Self::LocalUdp {
                broadcast: broadcast
                    .manual_addr()
                    .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED)
                    .to_string(),
                port: port.get(),
                auto_broadcast: matches!(broadcast, BroadcastTarget::Auto),
            },
            WakeKind::Keenetic {
                endpoint,
                transport,
            } => Self::Keenetic {
                host: endpoint.host.to_string(),
                port: endpoint.port.get(),
                transport: match transport {
                    RouterTransport::Ssh => "ssh",
                    RouterTransport::Https => "https",
                }
                .into(),
            },
            WakeKind::LinuxSshRelay {
                endpoint,
                udp_port,
                broadcast,
            } => Self::LinuxSshRelay {
                host: endpoint.host.to_string(),
                port: endpoint.port.get(),
                udp_port: udp_port.get(),
                broadcast: broadcast
                    .manual_addr()
                    .map(|address| address.to_string())
                    .unwrap_or_default(),
                auto_broadcast: matches!(broadcast, BroadcastTarget::Auto),
            },
        }
    }

    fn into_kind(self) -> StdResult<WakeKind, ConfigError> {
        Ok(match self {
            Self::LocalUdp {
                broadcast,
                port,
                auto_broadcast,
            } => WakeKind::LocalUdp {
                broadcast: if auto_broadcast {
                    BroadcastTarget::Auto
                } else {
                    BroadcastTarget::Manual(
                        broadcast
                            .parse()
                            .map_err(|_| ConfigError::Corrupt("invalid udp destination".into()))?,
                    )
                },
                port: Port::new(port)?,
            },
            Self::Keenetic {
                host,
                port,
                transport,
            } => WakeKind::Keenetic {
                endpoint: Endpoint {
                    host: Host::parse(&host)?,
                    port: Port::new(port)?,
                },
                transport: match transport.as_str() {
                    "ssh" => RouterTransport::Ssh,
                    "https" => RouterTransport::Https,
                    _ => return Err(ConfigError::Corrupt("unknown router transport".into())),
                },
            },
            Self::LinuxSshRelay {
                host,
                port,
                udp_port,
                broadcast,
                auto_broadcast,
            } => WakeKind::LinuxSshRelay {
                endpoint: Endpoint {
                    host: Host::parse(&host)?,
                    port: Port::new(port)?,
                },
                udp_port: Port::new(udp_port)?,
                broadcast: if auto_broadcast {
                    BroadcastTarget::Auto
                } else {
                    BroadcastTarget::Manual(broadcast.parse().map_err(|_| {
                        ConfigError::Corrupt("invalid relay udp destination".into())
                    })?)
                },
            },
        })
    }
}

impl CredentialDto {
    fn from_source(source: CredentialSource) -> Self {
        match source {
            CredentialSource::Ask => Self {
                mode: "ask".into(),
                id: None,
            },
            CredentialSource::WindowsExisting(id) => Self {
                mode: "windows".into(),
                id: Some(id.to_string()),
            },
            CredentialSource::PortableVault(id) => Self {
                mode: "vault".into(),
                id: Some(id.to_string()),
            },
        }
    }

    fn into_source(self) -> StdResult<CredentialSource, ConfigError> {
        Ok(match self.mode.as_str() {
            "ask" => CredentialSource::Ask,
            "windows" => CredentialSource::WindowsExisting(parse_id(
                self.id.as_deref().unwrap_or_default(),
                LocalBindingId::from_uuid,
            )?),
            "vault" => CredentialSource::PortableVault(parse_id(
                self.id.as_deref().unwrap_or_default(),
                CredentialId::from_uuid,
            )?),
            _ => return Err(ConfigError::Corrupt("unknown credential mode".into())),
        })
    }
}

impl ComputerDto {
    fn from_record(record: &Computer) -> Self {
        let data = record.data();
        Self {
            id: record.id().to_string(),
            review: review_text(record.recipient_review()),
            name: data.name.clone(),
            network: data.network.to_string(),
            os: match data.os {
                OperatingSystem::Windows => "windows",
                OperatingSystem::Linux => "linux",
                OperatingSystem::MacOs => "macos",
                OperatingSystem::Other => "other",
            }
            .into(),
            addresses: data
                .addresses
                .iter()
                .map(|address| AddressDto {
                    id: address.id.to_string(),
                    host: address.host.to_string(),
                    purpose: match &address.purpose {
                        AddressPurpose::Preferred => "preferred".into(),
                        AddressPurpose::Local => "local".into(),
                        AddressPurpose::Remote => "remote".into(),
                        AddressPurpose::Other(label) => format!("other:{label}"),
                    },
                    label: if !address.title.is_empty() {
                        Some(address.title.clone())
                    } else {
                        match &address.purpose {
                            AddressPurpose::Other(label) => Some(label.clone()),
                            _ => None,
                        }
                    },
                })
                .collect(),
            mac: data.mac.map(|mac| mac.to_string()),
            wake_enabled: data.wake_enabled,
            notes: data.notes.clone(),
            favorite: data.favorite,
            accounts: data
                .accounts
                .iter()
                .map(|account| AccountDto {
                    id: account.id.to_string(),
                    label: account.label.clone(),
                    username: account.username.clone(),
                    domain: account.domain.clone(),
                    credentials: CredentialDto::from_source(account.source),
                })
                .collect(),
            default_profile: data.default_profile.map(|id| id.to_string()),
        }
    }

    fn into_record(
        self,
    ) -> StdResult<
        (
            ComputerId,
            ComputerDraft,
            RecipientReview,
            Option<ProfileId>,
        ),
        ConfigError,
    > {
        let default_profile = self
            .default_profile
            .as_deref()
            .map(|id| parse_id(id, ProfileId::from_uuid))
            .transpose()?;
        Ok((
            parse_id(&self.id, ComputerId::from_uuid)?,
            ComputerDraft {
                name: self.name,
                network: parse_id(&self.network, NetworkId::from_uuid)?,
                os: match self.os.as_str() {
                    "windows" => OperatingSystem::Windows,
                    "linux" => OperatingSystem::Linux,
                    "macos" => OperatingSystem::MacOs,
                    "other" => OperatingSystem::Other,
                    _ => return Err(ConfigError::Corrupt("unknown os".into())),
                },
                addresses: self
                    .addresses
                    .into_iter()
                    .map(AddressDto::into_value)
                    .collect::<StdResult<_, _>>()?,
                mac: self.mac.as_deref().map(MacAddress::parse).transpose()?,
                wake_enabled: self.wake_enabled,
                notes: self.notes,
                favorite: self.favorite,
                accounts: self
                    .accounts
                    .into_iter()
                    .map(AccountDto::into_value)
                    .collect::<StdResult<_, _>>()?,
                default_profile,
            },
            parse_review(&self.review)?,
            default_profile,
        ))
    }
}

impl AddressDto {
    fn into_value(self) -> StdResult<Address, ConfigError> {
        let purpose = if let Some(label) = self.purpose.strip_prefix("other:") {
            AddressPurpose::Other(label.to_owned())
        } else {
            match self.purpose.as_str() {
                "preferred" => AddressPurpose::Preferred,
                "local" => AddressPurpose::Local,
                "remote" => AddressPurpose::Remote,
                _ => return Err(ConfigError::Corrupt("unknown address purpose".into())),
            }
        };
        let title = self.label.clone().unwrap_or_else(|| match &purpose {
            AddressPurpose::Other(label) => label.clone(),
            _ => String::new(),
        });
        Ok(Address {
            id: parse_id(&self.id, AddressId::from_uuid)?,
            host: Host::parse(&self.host)?,
            purpose,
            title,
        })
    }
}

impl AccountDto {
    fn into_value(self) -> StdResult<Account, ConfigError> {
        Ok(Account {
            id: parse_id(&self.id, AccountId::from_uuid)?,
            label: self.label,
            username: self.username,
            domain: self.domain,
            source: self.credentials.into_source()?,
        })
    }
}

impl ProfileDto {
    fn from_record(record: &ConnectionProfile) -> Self {
        let data = record.data();
        Self {
            id: record.id().to_string(),
            review: review_text(record.recipient_review()),
            name: data.name.clone(),
            computer: data.computer.to_string(),
            account: data.account.map(|id| id.to_string()),
            target: TargetDto::from_target(&data.target),
        }
    }

    fn into_record(self) -> StdResult<(ProfileId, ProfileDraft, RecipientReview), ConfigError> {
        Ok((
            parse_id(&self.id, ProfileId::from_uuid)?,
            ProfileDraft {
                name: self.name,
                computer: parse_id(&self.computer, ComputerId::from_uuid)?,
                target: self.target.into_target()?,
                account: self
                    .account
                    .as_deref()
                    .map(|id| parse_id(id, AccountId::from_uuid))
                    .transpose()?,
            },
            parse_review(&self.review)?,
        ))
    }
}

impl TargetDto {
    fn from_target(target: &ProfileTarget) -> Self {
        match target {
            ProfileTarget::Rdp {
                address,
                port,
                settings,
            } => Self::Rdp {
                address: address.to_string(),
                port: port.get(),
                display: DisplayDto::from_mode(&settings.display),
                smart_sizing: settings.smart_sizing,
                slow_link: settings.slow_link,
                audio: settings.audio,
                clipboard: settings.clipboard,
                printers: settings.printers,
                drives: settings.drives,
                smart_cards: settings.smart_cards,
                auth: match settings.auth {
                    RdpAuth::WindowsSaved => "windows-saved",
                    RdpAuth::Ask => "ask",
                    RdpAuth::LazarusSaved => "lazarus-saved",
                }
                .into(),
            },
            ProfileTarget::Ssh {
                address,
                port,
                client,
            } => Self::Ssh {
                address: address.to_string(),
                port: port.get(),
                client: client.config_name().into(),
            },
            ProfileTarget::Web { url } => Self::Web {
                url: url.as_str().to_owned(),
            },
            ProfileTarget::TailRemote { url, client } => Self::TailRemote {
                url: url.as_str().to_owned(),
                client: match client {
                    BrowserPreference::DefaultBrowser => "default-browser",
                    BrowserPreference::SelectedBrowser => "selected-browser",
                    BrowserPreference::AppWindow => "app-window",
                    BrowserPreference::NativeViewerUnverified => "native-viewer-unverified",
                }
                .into(),
            },
            ProfileTarget::TwinDesk { peer } => Self::TwinDesk { peer: peer.clone() },
        }
    }

    fn into_target(self) -> StdResult<ProfileTarget, ConfigError> {
        Ok(match self {
            Self::Rdp {
                address,
                port,
                display,
                smart_sizing,
                slow_link,
                audio,
                clipboard,
                printers,
                drives,
                smart_cards,
                auth,
            } => ProfileTarget::Rdp {
                address: parse_id(&address, AddressId::from_uuid)?,
                port: Port::new(port)?,
                settings: RdpSettings {
                    display: display.into_mode()?,
                    smart_sizing,
                    slow_link,
                    audio,
                    clipboard,
                    printers,
                    drives,
                    smart_cards,
                    auth: match auth.as_str() {
                        "windows-saved" => RdpAuth::WindowsSaved,
                        "lazarus-saved" => RdpAuth::LazarusSaved,
                        _ => RdpAuth::Ask,
                    },
                },
            },
            Self::Ssh {
                address,
                port,
                client,
            } => ProfileTarget::Ssh {
                address: parse_id(&address, AddressId::from_uuid)?,
                port: Port::new(port)?,
                client: SshClient::from_config_name(&client)
                    .ok_or_else(|| ConfigError::Corrupt("unknown ssh client".into()))?,
            },
            Self::Web { url } => ProfileTarget::Web {
                url: WebUrl::parse(&url)?,
            },
            Self::TailRemote { url, client } => ProfileTarget::TailRemote {
                url: WebUrl::parse(&url)?,
                client: match client.as_str() {
                    "default-browser" => BrowserPreference::DefaultBrowser,
                    "selected-browser" => BrowserPreference::SelectedBrowser,
                    "app-window" => BrowserPreference::AppWindow,
                    "native-viewer-unverified" => BrowserPreference::NativeViewerUnverified,
                    _ => return Err(ConfigError::Corrupt("unknown tailremote client".into())),
                },
            },
            Self::TwinDesk { peer } => ProfileTarget::TwinDesk { peer },
        })
    }
}

impl DisplayDto {
    fn from_mode(mode: &DisplayMode) -> Self {
        match mode {
            DisplayMode::Fullscreen => Self::Fullscreen,
            DisplayMode::WindowedAuto { dynamic_resolution } => Self::WindowedAuto {
                dynamic_resolution: *dynamic_resolution,
            },
            DisplayMode::Windowed {
                width,
                height,
                dynamic_resolution,
            } => Self::Windowed {
                width: *width,
                height: *height,
                dynamic_resolution: *dynamic_resolution,
            },
            DisplayMode::AllMonitors => Self::AllMonitors,
            DisplayMode::SelectedMonitors(labels) => Self::SelectedMonitors {
                labels: labels.clone(),
            },
        }
    }

    fn into_mode(self) -> StdResult<DisplayMode, ConfigError> {
        Ok(match self {
            Self::Fullscreen => DisplayMode::Fullscreen,
            Self::WindowedAuto { dynamic_resolution } => {
                DisplayMode::WindowedAuto { dynamic_resolution }
            }
            Self::Windowed {
                width,
                height,
                dynamic_resolution,
            } => DisplayMode::Windowed {
                width,
                height,
                dynamic_resolution,
            },
            Self::AllMonitors => DisplayMode::AllMonitors,
            Self::SelectedMonitors { labels } => DisplayMode::SelectedMonitors(labels),
        })
    }
}

fn review_text(review: RecipientReview) -> String {
    match review {
        RecipientReview::Required => "required",
        RecipientReview::Acknowledged => "acknowledged",
    }
    .into()
}

fn parse_review(value: &str) -> StdResult<RecipientReview, ConfigError> {
    match value {
        "required" => Ok(RecipientReview::Required),
        "acknowledged" => Ok(RecipientReview::Acknowledged),
        _ => Err(ConfigError::Corrupt("unknown review".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> (Catalog, Uuid, Uuid) {
        let mut catalog = Catalog::default();
        let network = catalog
            .create_network(NetworkDraft {
                name: "Офис Юг".into(),
                description: "Юникод и заметки".into(),
                subnets: vec![Cidr::parse("192.0.2.0/24").unwrap()],
                locality: vec![LocalityCriterion::OnLinkSubnet(
                    Cidr::parse("192.0.2.0/24").unwrap(),
                )],
                routes: vec![RouteDescription {
                    destination: Cidr::parse("203.0.113.0/24").unwrap(),
                    via: Some(Host::parse("192.0.2.1").unwrap()),
                    label: "шлюз".into(),
                }],
                wake_methods: vec![{
                    let mut method = WakeMethod::new(
                        "Роутер",
                        WakeKind::Keenetic {
                            endpoint: Endpoint {
                                host: Host::parse("router.example").unwrap(),
                                port: Port::new(22).unwrap(),
                            },
                            transport: RouterTransport::Ssh,
                        },
                    );
                    method.login = "admin".into();
                    method
                }],
            })
            .unwrap();
        let mut computer = ComputerDraft::new("Рабочая станция", network);
        computer.addresses.push(Address::new(
            Host::parse("node.example").unwrap(),
            AddressPurpose::Preferred,
        ));
        computer.mac = Some(MacAddress::parse("02:00:00:00:00:10").unwrap());
        let computer_id = catalog.create_computer(computer).unwrap();
        let address = catalog.computer(computer_id).unwrap().data().addresses[0].id;
        catalog
            .create_profile(ProfileDraft {
                name: "RDP".into(),
                computer: computer_id,
                target: ProfileTarget::Rdp {
                    address,
                    port: Port::new(3389).unwrap(),
                    settings: RdpSettings::default(),
                },
                account: None,
            })
            .unwrap();
        (catalog, Uuid::new_v4(), Uuid::new_v4())
    }

    #[test]
    fn roundtrip_preserves_ids_unicode_and_login() {
        let (catalog, workspace, origin) = sample();
        let network_id = catalog.networks().next().unwrap().id();
        let computer_id = catalog.computers().next().unwrap().id();
        let profile_id = catalog.profiles().next().unwrap().id();
        let text = encode_config(SaveRequest {
            catalog: &catalog,
            preferences: PreferencesDto {
                language: "ru".into(),
                theme: "dark".into(),
                table: true,
            },
            workspace_id: workspace,
            origin_id: origin,
            origin_name: "Тест-ПК",
            parent_ids: &[],
            revision_counter: 1,
            saved_at_unix: 1_700_000_000,
        })
        .unwrap();
        assert!(text.contains("Офис Юг"));
        assert!(!text.to_ascii_lowercase().contains("password"));
        let loaded = decode_config(&text).unwrap();
        assert_eq!(
            loaded.catalog.network(network_id).unwrap().data().name,
            "Офис Юг"
        );
        assert_eq!(
            loaded.catalog.computer(computer_id).unwrap().data().mac,
            catalog.computer(computer_id).unwrap().data().mac
        );
        assert_eq!(
            loaded.catalog.profile(profile_id).unwrap().data().name,
            "RDP"
        );
        assert_eq!(
            loaded
                .catalog
                .network(network_id)
                .unwrap()
                .data()
                .wake_methods[0]
                .login,
            "admin"
        );
        assert_eq!(loaded.preferences.language, "ru");
        assert_eq!(loaded.origin_name, "Тест-ПК");
    }

    #[test]
    fn ssh_client_names_roundtrip_and_unknown_names_are_corrupt() {
        for client in [
            SshClient::OpenSsh,
            SshClient::WindowsTerminal,
            SshClient::PuttyCompatible,
            SshClient::MobaXterm,
        ] {
            let (mut catalog, workspace, origin) = sample();
            let computer_id = catalog.computers().next().unwrap().id();
            let address = catalog.computer(computer_id).unwrap().data().addresses[0].id;
            let profile_id = catalog
                .create_profile(ProfileDraft {
                    name: "SSH".into(),
                    computer: computer_id,
                    target: ProfileTarget::Ssh {
                        address,
                        port: Port::new(2222).unwrap(),
                        client,
                    },
                    account: None,
                })
                .unwrap();
            let text = encode_config(SaveRequest {
                catalog: &catalog,
                preferences: PreferencesDto::default(),
                workspace_id: workspace,
                origin_id: origin,
                origin_name: "pc",
                parent_ids: &[],
                revision_counter: 1,
                saved_at_unix: 1,
            })
            .unwrap();
            assert!(text.contains(client.config_name()));
            let loaded = decode_config(&text).unwrap();
            match &loaded.catalog.profile(profile_id).unwrap().data().target {
                ProfileTarget::Ssh {
                    client: loaded_client,
                    ..
                } => assert_eq!(*loaded_client, client),
                _ => panic!("expected ssh profile"),
            }
            let broken = text.replacen(client.config_name(), "unknown-ssh-client", 1);
            assert!(matches!(
                decode_config(&broken),
                Err(ConfigError::Corrupt(_)) | Err(ConfigError::Integrity)
            ));
        }
        for legacy in ["putty", "kitty", "rutty", "putty-compatible"] {
            assert_eq!(
                SshClient::from_config_name(legacy),
                Some(SshClient::PuttyCompatible)
            );
        }
    }

    #[test]
    fn rejects_corruption_secrets_and_future_schema() {
        let (catalog, workspace, origin) = sample();
        let text = encode_config(SaveRequest {
            catalog: &catalog,
            preferences: PreferencesDto::default(),
            workspace_id: workspace,
            origin_id: origin,
            origin_name: "pc",
            parent_ids: &[],
            revision_counter: 1,
            saved_at_unix: 1,
        })
        .unwrap();
        let mut broken = text.clone();
        broken = broken.replacen("Офис Юг", "Офис Север", 1);
        assert!(matches!(
            decode_config(&broken),
            Err(ConfigError::Integrity)
        ));
        assert!(matches!(
            decode_config("{not json"),
            Err(ConfigError::Corrupt(_))
        ));
        let secret = text.replacen("\"login\": \"admin\"", "\"password\": \"nope\"", 1);
        assert!(matches!(decode_config(&secret), Err(ConfigError::Secrets)));
        let future = text.replacen("\"schema_version\": 1", "\"schema_version\": 99", 1);
        assert!(matches!(
            decode_config(&future),
            Err(ConfigError::UnsupportedSchema(99) | ConfigError::Integrity)
        ));
    }

    #[test]
    fn rdp_smart_sizing_roundtrips_and_defaults_off() {
        let target = |smart_sizing| ProfileTarget::Rdp {
            address: AddressId::random(),
            port: Port::new(3389).unwrap(),
            settings: RdpSettings {
                display: DisplayMode::WindowedAuto {
                    dynamic_resolution: false,
                },
                smart_sizing,
                ..RdpSettings::default()
            },
        };
        for smart_sizing in [false, true] {
            let original = target(smart_sizing);
            let json = serde_json::to_string(&TargetDto::from_target(&original)).unwrap();
            assert_eq!(json.contains("smart_sizing"), smart_sizing);
            let dto: TargetDto = serde_json::from_str(&json).unwrap();
            assert_eq!(dto.into_target().unwrap(), original);
        }
    }

    #[test]
    fn legacy_wake_json_without_auto_fields_still_loads() {
        let mut catalog = Catalog::default();
        let network = catalog
            .create_network(NetworkDraft {
                name: "Lab".into(),
                wake_methods: vec![
                    WakeMethod::new(
                        "UDP",
                        WakeKind::LocalUdp {
                            broadcast: BroadcastTarget::manual("192.0.2.255".parse().unwrap()),
                            port: Port::new(9).unwrap(),
                        },
                    ),
                    WakeMethod::new(
                        "Relay",
                        WakeKind::linux_relay(Endpoint {
                            host: Host::parse("relay.example").unwrap(),
                            port: Port::new(22).unwrap(),
                        }),
                    ),
                ],
                ..Default::default()
            })
            .unwrap();
        let text = encode_config(SaveRequest {
            catalog: &catalog,
            preferences: PreferencesDto::default(),
            workspace_id: Uuid::new_v4(),
            origin_id: Uuid::new_v4(),
            origin_name: "pc",
            parent_ids: &[],
            revision_counter: 1,
            saved_at_unix: 1,
        })
        .unwrap();
        assert!(!text.contains("auto_broadcast"));
        assert!(!text.contains("udp_port"));
        let loaded = decode_config(&text).unwrap();
        let methods = &loaded.catalog.network(network).unwrap().data().wake_methods;
        assert_eq!(
            methods[0].kind,
            WakeKind::LocalUdp {
                broadcast: BroadcastTarget::manual("192.0.2.255".parse().unwrap()),
                port: Port::new(9).unwrap(),
            }
        );
        match &methods[1].kind {
            WakeKind::LinuxSshRelay {
                udp_port,
                broadcast,
                ..
            } => {
                assert_eq!(udp_port.get(), 9);
                assert_eq!(*broadcast, BroadcastTarget::Auto);
            }
            other => panic!("{other:?}"),
        }
    }
}
