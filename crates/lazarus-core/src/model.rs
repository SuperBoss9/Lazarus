use crate::*;

/// Owned drafts may be incomplete. Only Catalog commands commit validated data.
/// Records expose shared data only; editing a cloned draft cannot mutate Catalog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record<I, D> {
    pub(crate) id: I,
    pub(crate) data: D,
    pub(crate) review: RecipientReview,
}
impl<I: Copy, D> Record<I, D> {
    pub fn id(&self) -> I {
        self.id
    }
    pub fn data(&self) -> &D {
        &self.data
    }
    pub fn recipient_review(&self) -> RecipientReview {
        self.review
    }
}
pub type Network = Record<NetworkId, NetworkDraft>;
pub type Computer = Record<ComputerId, ComputerDraft>;
pub type ConnectionProfile = Record<ProfileId, ProfileDraft>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkDraft {
    pub name: String,
    pub description: String,
    pub subnets: Vec<Cidr>,
    pub locality: Vec<LocalityCriterion>,
    pub routes: Vec<RouteDescription>,
    /// Vector position is the ONLY priority. No interface/route detection.
    pub wake_methods: Vec<WakeMethod>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalityCriterion {
    ActiveInterface {
        label: String,
    },
    OnLinkSubnet(Cidr),
    /// A route alone is NOT proof of local L2. Kept as configuration only.
    Route(Cidr),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteDescription {
    pub destination: Cidr,
    pub via: Option<Host>,
    pub label: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Applicability {
    Local,
    Remote,
    #[default]
    Both,
}

/// Directed broadcast for UDP Wake-on-LAN. Auto uses the matching local subnet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BroadcastTarget {
    Auto,
    Manual(std::net::Ipv4Addr),
}

impl BroadcastTarget {
    pub fn manual(address: std::net::Ipv4Addr) -> Self {
        Self::Manual(address)
    }

    pub fn manual_addr(self) -> Option<std::net::Ipv4Addr> {
        match self {
            Self::Auto => None,
            Self::Manual(address) => Some(address),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WakeKind {
    LocalUdp {
        broadcast: BroadcastTarget,
        port: Port,
    },
    /// No guessed firmware CLI; transport and target are declarative only.
    Keenetic {
        endpoint: Endpoint,
        transport: RouterTransport,
    },
    LinuxSshRelay {
        endpoint: Endpoint,
        udp_port: Port,
        broadcast: BroadcastTarget,
    },
}

impl WakeKind {
    pub fn local_udp_auto() -> Self {
        Self::LocalUdp {
            broadcast: BroadcastTarget::Auto,
            port: Port::new(9).expect("UDP port 9"),
        }
    }

    pub fn linux_relay(endpoint: Endpoint) -> Self {
        Self::LinuxSshRelay {
            endpoint,
            udp_port: Port::new(9).expect("UDP port 9"),
            broadcast: BroadcastTarget::Auto,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouterTransport {
    Ssh,
    Https,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WakeMethod {
    pub id: WakeMethodId,
    pub name: String,
    pub enabled: bool,
    pub timeout_seconds: u32,
    pub applicability: Applicability,
    pub kind: WakeKind,
    /// Non-secret login for the method endpoint. Empty for Local UDP.
    pub login: String,
    /// Future secret reference only. Passwords are never stored here.
    pub credentials: CredentialSource,
    pub(crate) review: RecipientReview,
}
impl WakeMethod {
    pub fn new(name: impl Into<String>, kind: WakeKind) -> Self {
        Self {
            id: WakeMethodId::random(),
            name: name.into(),
            enabled: true,
            timeout_seconds: 90,
            applicability: Applicability::Both,
            kind,
            login: String::new(),
            credentials: CredentialSource::Ask,
            review: RecipientReview::Required,
        }
    }
    pub fn recipient_review(&self) -> RecipientReview {
        self.review
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum OperatingSystem {
    Windows,
    Linux,
    MacOs,
    #[default]
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressPurpose {
    Preferred,
    Local,
    Remote,
    Other(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub id: AddressId,
    pub host: Host,
    /// Internal routing hint kept for compatibility. WoL prefers Preferred IPv4.
    pub purpose: AddressPurpose,
    /// Optional user-facing name, for example "WireGuard" or "DNS name".
    pub title: String,
}
impl Address {
    pub fn new(host: Host, purpose: AddressPurpose) -> Self {
        Self {
            id: AddressId::random(),
            host,
            purpose,
            title: String::new(),
        }
    }

    pub fn display_name(&self) -> &str {
        if !self.title.is_empty() {
            &self.title
        } else if let AddressPurpose::Other(label) = &self.purpose {
            label
        } else {
            ""
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub id: AccountId,
    /// A non-secret display label, not username/password or vault metadata.
    pub label: String,
    /// Optional RDP/SSH login name. Never a password.
    pub username: String,
    /// Optional Windows domain for RDP. Never a password.
    pub domain: String,
    pub source: CredentialSource,
}
impl Account {
    pub fn new(label: impl Into<String>, source: CredentialSource) -> Self {
        Self {
            id: AccountId::random(),
            label: label.into(),
            username: String::new(),
            domain: String::new(),
            source,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputerDraft {
    pub name: String,
    pub network: NetworkId,
    pub os: OperatingSystem,
    pub addresses: Vec<Address>,
    pub mac: Option<MacAddress>,
    pub wake_enabled: bool,
    pub notes: String,
    pub favorite: bool,
    pub accounts: Vec<Account>,
    pub default_profile: Option<ProfileId>,
}
impl ComputerDraft {
    pub fn new(name: impl Into<String>, network: NetworkId) -> Self {
        Self {
            name: name.into(),
            network,
            os: OperatingSystem::Other,
            addresses: Vec::new(),
            mac: None,
            wake_enabled: false,
            notes: String::new(),
            favorite: false,
            accounts: Vec::new(),
            default_profile: None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum DisplayMode {
    #[default]
    Fullscreen,
    /// Windowed with the largest available local work area. Resolved at launch.
    WindowedAuto {
        dynamic_resolution: bool,
    },
    Windowed {
        width: u32,
        height: u32,
        dynamic_resolution: bool,
    },
    AllMonitors,
    /// Portable labels/preferences, not physical indices of the current PC.
    SelectedMonitors(Vec<String>),
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RdpAuth {
    /// Use credentials already stored by Windows for this destination.
    WindowsSaved,
    /// Ask at connection. Default for manually created profiles.
    #[default]
    Ask,
    /// Lazarus has a saved password, but mstsc is still prompted until a safe
    /// transfer method is confirmed.
    LazarusSaved,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RdpSettings {
    pub display: DisplayMode,
    /// Scale the session image to fit a windowed RDP client.
    pub smart_sizing: bool,
    pub slow_link: bool,
    pub audio: bool,
    pub clipboard: bool,
    pub printers: bool,
    pub drives: bool,
    pub smart_cards: bool,
    pub auth: RdpAuth,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SshClient {
    #[default]
    OpenSsh,
    WindowsTerminal,
    Putty,
    Kitty,
    Rutty,
    PuttyCompatible,
    MobaXterm,
}

impl SshClient {
    pub fn config_name(self) -> &'static str {
        match self {
            Self::OpenSsh => "openssh",
            Self::WindowsTerminal => "windows-terminal",
            Self::Putty => "putty",
            Self::Kitty => "kitty",
            Self::Rutty => "rutty",
            Self::PuttyCompatible => "putty-compatible",
            Self::MobaXterm => "mobaxterm",
        }
    }

    pub fn from_config_name(value: &str) -> Option<Self> {
        Some(match value {
            "openssh" => Self::OpenSsh,
            "windows-terminal" => Self::WindowsTerminal,
            "putty" | "kitty" | "rutty" | "putty-compatible" => Self::PuttyCompatible,
            "mobaxterm" => Self::MobaXterm,
            _ => return None,
        })
    }

    pub fn profile_index(self) -> i32 {
        match self {
            Self::OpenSsh => 0,
            Self::WindowsTerminal => 1,
            Self::Putty | Self::Kitty | Self::Rutty | Self::PuttyCompatible => 2,
            Self::MobaXterm => 3,
        }
    }

    pub fn from_profile_index(index: i32) -> Self {
        match index {
            1 => Self::WindowsTerminal,
            2 => Self::PuttyCompatible,
            3 => Self::MobaXterm,
            _ => Self::OpenSsh,
        }
    }

    /// Saved Lazarus passwords are handed only to OpenSSH.
    pub fn receives_saved_password(self) -> bool {
        matches!(self, Self::OpenSsh)
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum BrowserPreference {
    #[default]
    DefaultBrowser,
    /// Symbolic local selection, never a synchronized executable path.
    SelectedBrowser,
    AppWindow,
    NativeViewerUnverified,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProfileTarget {
    Rdp {
        address: AddressId,
        port: Port,
        settings: RdpSettings,
    },
    Ssh {
        address: AddressId,
        port: Port,
        client: SshClient,
    },
    Web {
        url: WebUrl,
    },
    TailRemote {
        url: WebUrl,
        client: BrowserPreference,
    },
    /// Peer-directed launch support is explicitly not established.
    TwinDesk {
        peer: String,
    },
}
impl ProfileTarget {
    pub fn address(&self) -> Option<AddressId> {
        match self {
            Self::Rdp { address, .. } | Self::Ssh { address, .. } => Some(*address),
            _ => None,
        }
    }
    pub(crate) fn remap_address(&mut self, id: AddressId) {
        match self {
            Self::Rdp { address, .. } | Self::Ssh { address, .. } => *address = id,
            _ => {}
        }
    }
    pub(crate) fn protocol(&self) -> u8 {
        match self {
            Self::Rdp { .. } => 0,
            Self::Ssh { .. } => 1,
            Self::Web { .. } => 2,
            Self::TailRemote { .. } => 3,
            Self::TwinDesk { .. } => 4,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileDraft {
    pub name: String,
    pub computer: ComputerId,
    pub target: ProfileTarget,
    pub account: Option<AccountId>,
}
