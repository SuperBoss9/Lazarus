//! Core-backed catalog commands and presentation. All data is session-only.
use crate::localization::Language;
use lazarus_core::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Section {
    #[default]
    All,
    Favorites,
    Network(NetworkId),
}

#[derive(Default)]
pub struct Browser {
    pub(crate) catalog: Catalog,
    pub dirty: bool,
    pub dirty_since: Option<std::time::Instant>,
    pub section: Section,
    pub search: String,
    pub sort: ComputerSort,
    pub table: bool,
    /// A connection attempt that the user can still cancel.
    pub wait_active: bool,
    pub operation_stage: &'static str,
    pub operation_target: String,
    pub operation_method: String,
    pub connecting_key: String,
    pub operation_connect: bool,
    pub error: String,
    pub language: Language,
    pub store_status: String,
    pub save_status: String,
    /// A background save is writing configuration files right now.
    pub save_in_flight: bool,
    /// The cancel button for the running save is still meaningful.
    pub save_cancel_visible: bool,
    /// The conflict dialog was postponed; Save opens it again.
    pub conflict_postponed: bool,
    pub pending_profile: Option<ProfileId>,
    pub pending_host_fingerprint: String,
    pub pending_host_lines: Vec<String>,
    pub pending_ssh_host: String,
    pub pending_ssh_port: u16,
    pub pending_dialog_kind: i32,
    pub pending_retry_connect: bool,
    selected: Option<ComputerId>,
    presence: std::collections::HashMap<ComputerId, Presence>,
    network_presence: std::collections::HashMap<NetworkId, (crate::probe::RouterTarget, Presence)>,
}

pub struct NetworkRow {
    pub key: String,
    pub name: String,
    pub count: usize,
    pub selected: bool,
    pub status: Presence,
    pub status_label: String,
}

pub struct ProfileChip {
    pub key: String,
    pub name: String,
    pub protocol: String,
    pub is_default: bool,
}

pub struct ComputerRow {
    pub key: String,
    pub name: String,
    pub os: &'static str,
    pub network: String,
    pub addresses: String,
    pub profile: String,
    pub profiles: Vec<ProfileChip>,
    pub wake: String,
    pub favorite: bool,
    pub selected: bool,
    pub status: Presence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    Unknown,
    Available,
    Unavailable,
    Waking,
    Checking,
}

impl Presence {
    pub fn label(self, language: Language) -> &'static str {
        language.tr(match self {
            Self::Unknown => "Unknown",
            Self::Available => "Available",
            Self::Unavailable => "Unavailable",
            Self::Waking => "Waking up",
            Self::Checking => "Checking",
        })
    }

    pub fn code(self) -> i32 {
        match self {
            Self::Unknown => 0,
            Self::Available => 1,
            Self::Unavailable => 2,
            Self::Waking => 3,
            Self::Checking => 4,
        }
    }
}

/// Messages that report an expected outcome rather than a failure.
pub fn is_notice(message: &str) -> bool {
    matches!(
        message,
        "Wait cancelled. The client was not started."
            | "Magic Packet was sent. This does not confirm that the computer woke."
            | "The client was started."
    )
}

pub fn is_warning(message: &str) -> bool {
    matches!(
        message,
        "No reply from the selected profile. This does not prove the computer is powered off."
            | "The computer did not become ready before the timeout."
    )
}

impl Browser {
    #[cfg(test)]
    pub fn with_sample_catalog() -> Self {
        Self {
            catalog: crate::sample_catalog::catalog().expect("valid sample catalog"),
            ..Self::default()
        }
    }

    pub fn navigate(&mut self, section: Section) {
        self.section = section;
        self.selected = None;
    }

    /// Keep the current section and computer when they still exist in the working catalog.
    pub fn ensure_selection(&mut self) {
        if let Section::Network(id) = self.section
            && self.catalog.network(id).is_err()
        {
            self.section = Section::All;
            self.selected = None;
            return;
        }
        if let Some(id) = self.selected
            && self.catalog.computer(id).is_err()
        {
            self.selected = None;
        }
    }

    pub fn navigate_network(&mut self, key: &str) {
        let id = self.network_id(key);
        if let Some(id) = id {
            self.navigate(Section::Network(id));
        }
    }

    pub fn reset_filters(&mut self) {
        self.search.clear();
        self.sort = ComputerSort::Name;
        self.selected = None;
    }

    fn query(&self) -> ComputerQuery {
        ComputerQuery {
            network: match self.section {
                Section::Network(id) => Some(id),
                _ => None,
            },
            favorites_only: self.section == Section::Favorites,
            search: self.search.clone(),
            sort: self.sort,
        }
    }

    pub fn networks(&self) -> Vec<NetworkRow> {
        let mut networks: Vec<_> = self
            .catalog
            .networks()
            .map(|n| {
                let (status, status_label) = self.network_status(n.id(), n.data());
                NetworkRow {
                    key: n.id().as_uuid().to_string(),
                    name: n.data().name.clone(),
                    count: self
                        .catalog
                        .computers()
                        .filter(|c| c.data().network == n.id())
                        .count(),
                    selected: self.section == Section::Network(n.id()),
                    status,
                    status_label,
                }
            })
            .collect();
        networks.sort_by_cached_key(|n| (n.name.to_lowercase(), n.key.clone()));
        networks
    }

    pub fn computers(&self) -> Vec<ComputerRow> {
        self.catalog
            .query_computers(&self.query())
            .into_iter()
            .map(|c| {
                let data = c.data();
                ComputerRow {
                    key: c.id().as_uuid().to_string(),
                    name: data.name.clone(),
                    os: match data.os {
                        OperatingSystem::Windows => "Windows",
                        OperatingSystem::Linux => "Linux",
                        OperatingSystem::MacOs => "macOS",
                        OperatingSystem::Other => self.language.tr("Other OS"),
                    },
                    network: self
                        .catalog
                        .network(data.network)
                        .expect("validated network")
                        .data()
                        .name
                        .clone(),
                    addresses: if data.addresses.is_empty() {
                        self.language.tr("No addresses").into()
                    } else {
                        data.addresses
                            .iter()
                            .map(|a| a.host.as_str())
                            .collect::<Vec<_>>()
                            .join(" · ")
                    },
                    profile: match self
                        .catalog
                        .default_profile(c.id())
                        .expect("validated profile")
                    {
                        Some(p) => format!("{} · {}", p.data().name, protocol(&p.data().target)),
                        None => self.language.tr("No profile").into(),
                    },
                    profiles: {
                        let default = c.data().default_profile;
                        let mut chips: Vec<_> = self
                            .catalog
                            .profiles_for(c.id())
                            .expect("validated computer")
                            .into_iter()
                            .map(|p| ProfileChip {
                                key: p.id().as_uuid().to_string(),
                                name: p.data().name.clone(),
                                protocol: protocol(&p.data().target).into(),
                                is_default: default == Some(p.id()),
                            })
                            .collect();
                        chips.sort_by(|a, b| {
                            b.is_default.cmp(&a.is_default).then(a.name.cmp(&b.name))
                        });
                        chips
                    },
                    favorite: data.favorite,
                    wake: self.wake_summary(c.id()),
                    selected: self.selected == Some(c.id()),
                    status: self
                        .presence
                        .get(&c.id())
                        .copied()
                        .unwrap_or(Presence::Unknown),
                }
            })
            .collect()
    }

    pub fn select(&mut self, key: &str) {
        // Only visible records may be selected; indices never identify domain records.
        self.selected = self
            .catalog
            .query_computers(&self.query())
            .into_iter()
            .find(|c| c.id().as_uuid().to_string() == key)
            .map(|c| c.id());
    }

    pub fn clear_selection(&mut self) {
        self.selected = None;
    }

    pub fn selected_id(&self) -> Option<ComputerId> {
        self.selected
    }

    pub fn profile_id(&self, key: &str) -> Option<ProfileId> {
        self.catalog
            .profiles()
            .find(|profile| profile.id().as_uuid().to_string() == key)
            .map(|profile| profile.id())
    }

    pub fn active_profile(&self, computer: ComputerId) -> Option<ProfileId> {
        self.pending_profile
            .filter(|id| {
                self.catalog
                    .profile(*id)
                    .ok()
                    .is_some_and(|profile| profile.data().computer == computer)
            })
            .or_else(|| {
                self.catalog
                    .default_profile(computer)
                    .ok()
                    .flatten()
                    .map(|profile| profile.id())
            })
    }

    pub fn set_presence(&mut self, id: ComputerId, status: Presence) -> bool {
        self.presence.insert(id, status) != Some(status)
    }

    pub fn set_network_presence(
        &mut self,
        id: NetworkId,
        router: crate::probe::RouterTarget,
        status: Presence,
    ) -> bool {
        let value = (router, status);
        self.network_presence.insert(id, value.clone()) != Some(value)
    }

    fn network_status(&self, id: NetworkId, data: &NetworkDraft) -> (Presence, String) {
        let Some(router) = crate::probe::router_for(data) else {
            return (
                Presence::Unknown,
                self.language
                    .tr("Add an IPv4 subnet or a remote wake method to check the network router.")
                    .to_owned(),
            );
        };
        let status = self
            .network_presence
            .get(&id)
            .filter(|(checked, _)| *checked == router)
            .map_or(Presence::Unknown, |(_, status)| *status);
        let address = router.address();
        (
            status,
            format!(
                "{} {address} · {}",
                self.language.tr("Router"),
                status.label(self.language)
            ),
        )
    }

    pub fn wake_enabled(&self, id: ComputerId) -> bool {
        self.catalog
            .computer(id)
            .map(|computer| computer.data().wake_enabled)
            .unwrap_or(false)
    }

    pub fn details(&self) -> String {
        let groups = self.detail_groups();
        if groups.is_empty() {
            return String::new();
        }
        // Preserve the existing plain-text projection for callers; the GUI uses groups.
        let Some(computer) = self.selected.and_then(|id| self.catalog.computer(id).ok()) else {
            return String::new();
        };
        let mut text = computer.data().name.clone();
        for (title, body) in groups {
            text.push('\n');
            text.push_str(&title);
            text.push('\n');
            text.push_str(&body);
        }
        text
    }

    /// Presentation groups only; selection and catalog commands are unchanged.
    pub fn detail_groups(&self) -> Vec<(String, String)> {
        let Some(c) = self.selected.and_then(|id| self.catalog.computer(id).ok()) else {
            return Vec::new();
        };
        if !self
            .catalog
            .query_computers(&self.query())
            .iter()
            .any(|visible| visible.id() == c.id())
        {
            return Vec::new();
        }
        let Some(row) = self.computers().into_iter().find(|row| row.selected) else {
            return Vec::new();
        };
        vec![
            (self.language.tr("Operating system").into(), row.os.into()),
            (self.language.tr("Network").into(), row.network),
            (self.language.tr("Addresses").into(), row.addresses),
            (
                self.language.tr("MAC address").into(),
                c.data()
                    .mac
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| self.language.tr("not specified").into()),
            ),
            (
                self.language.tr("Notes").into(),
                if c.data().notes.is_empty() {
                    self.language.tr("none").into()
                } else {
                    c.data().notes.clone()
                },
            ),
            ("Wake-on-LAN".into(), self.wake_readiness(c.id())),
        ]
    }

    pub fn wake_readiness(&self, id: ComputerId) -> String {
        let diagnostics = self
            .catalog
            .computer_diagnostics(id)
            .expect("validated computer");
        let computer = self
            .catalog
            .computer(id)
            .expect("validated computer")
            .data();
        let methods = &self
            .catalog
            .network(computer.network)
            .expect("validated network")
            .data()
            .wake_methods;
        let mut lines = Vec::new();
        if diagnostics.contains(&Diagnostic::WakeDisabled) {
            lines.push(
                self.language
                    .tr("Waking is turned off for this computer.")
                    .into(),
            );
        } else if diagnostics.contains(&Diagnostic::MissingMac) {
            lines.push(self.language.tr("Wake-on-LAN needs a MAC address.").into());
            lines.push(self.language.tr("MAC required for wake").into());
        } else if diagnostics.contains(&Diagnostic::NoEnabledWakeMethod) {
            lines.push(self.language.tr("No enabled network wake methods").into());
        } else {
            lines.push(
                self.language
                    .tr("Wake can be started with an explicit action.")
                    .into(),
            );
        }
        for (index, method) in methods.iter().enumerate() {
            let reason = if !method.enabled {
                self.language.tr("method disabled")
            } else if diagnostics.contains(&Diagnostic::WakeDisabled) {
                self.language.tr("waking is not allowed for this computer")
            } else if diagnostics.contains(&Diagnostic::MissingMac) {
                self.language.tr("MAC required for wake")
            } else if matches!(
                method.kind,
                WakeKind::Keenetic {
                    transport: RouterTransport::Https,
                    ..
                }
            ) {
                self.language
                    .tr("HTTPS is not a confirmed management interface")
            } else {
                self.language.tr("available after an explicit wake action")
            };
            lines.push(format!("{}. {} — {}", index + 1, method.name, reason));
        }
        lines.join("\n")
    }

    pub fn title(&self) -> String {
        match self.section {
            Section::All => self.language.tr("All computers").into(),
            Section::Favorites => self.language.tr("Favorites").into(),
            Section::Network(id) => self
                .catalog
                .network(id)
                .map(|network| network.data().name.clone())
                .unwrap_or_else(|_| self.language.tr("All computers").into()),
        }
    }

    pub fn wake_summary(&self, id: ComputerId) -> String {
        let c = self
            .catalog
            .computer(id)
            .expect("validated computer")
            .data();
        let methods = &self
            .catalog
            .network(c.network)
            .expect("validated network")
            .data()
            .wake_methods;
        let diagnostics = self
            .catalog
            .computer_diagnostics(id)
            .expect("validated computer");
        let mut parts = vec![format!(
            "WoL: {}",
            self.language
                .tr(if diagnostics.contains(&Diagnostic::WakeDisabled) {
                    "disabled"
                } else {
                    "enabled"
                })
        )];
        if diagnostics.contains(&Diagnostic::MissingMac) {
            parts.push(self.language.tr("MAC required for wake").into());
        }
        if diagnostics.contains(&Diagnostic::NoEnabledWakeMethod) {
            parts.push(self.language.tr("No enabled network wake methods").into());
        }
        parts.extend(methods.iter().enumerate().map(|(i, m)| {
            let reason = if !m.enabled {
                self.language.tr("method disabled")
            } else if diagnostics.contains(&Diagnostic::WakeDisabled) {
                self.language.tr("waking is not allowed for this computer")
            } else if diagnostics.contains(&Diagnostic::MissingMac) {
                self.language.tr("MAC required for wake")
            } else if matches!(
                m.kind,
                WakeKind::Keenetic {
                    transport: RouterTransport::Https,
                    ..
                }
            ) {
                self.language
                    .tr("HTTPS is not a confirmed management interface")
            } else {
                self.language.tr("available after an explicit wake action")
            };
            format!(
                "{}. {} ({}, {}, {})",
                i + 1,
                m.name,
                self.language
                    .tr(if m.enabled { "enabled" } else { "disabled" }),
                self.language.tr(crate::wake_editor::kind_label(&m.kind)),
                reason
            )
        }));
        parts.join(" · ")
    }

    pub fn network_description(&self) -> String {
        let Section::Network(id) = self.section else {
            return String::new();
        };
        let Ok(network) = self.catalog.network(id) else {
            return String::new();
        };
        let data = network.data();
        let subnets = data
            .subnets
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let description = data.description.trim();
        if description.is_empty() && subnets.is_empty() {
            return String::new();
        }
        if subnets.is_empty() {
            return description.to_string();
        }
        let subnets = format!("{}{subnets}", self.language.tr("Subnets: "));
        if description.is_empty() {
            subnets
        } else {
            format!("{description} · {subnets}")
        }
    }

    pub fn empty_message(&self) -> &'static str {
        self.language.tr(if self.catalog.computers().next().is_none() {
            "No computers yet. Create a network and add a computer. Apply keeps edits in the working configuration until you save."
        } else if !self.search.trim().is_empty() {
            "No matches. Change your search or reset filters."
        } else if self.section == Section::Favorites {
            "No favorite computers yet."
        } else {
            "No computers in this network yet."
        })
    }

    pub fn empty_add_actions(&self) -> bool {
        self.search.trim().is_empty()
            && (self.catalog.computers().next().is_none()
                || self.section == Section::Favorites
                || matches!(self.section, Section::Network(_)))
            && self.computers().is_empty()
    }

    pub fn filters_active(&self) -> bool {
        !self.search.trim().is_empty() || self.sort != ComputerSort::Name
    }
}

fn protocol(target: &ProfileTarget) -> &'static str {
    match target {
        ProfileTarget::Rdp { .. } => "RDP",
        ProfileTarget::Ssh { .. } => "SSH",
        ProfileTarget::Web { .. } => "Web",
        ProfileTarget::TailRemote { .. } => "TailRemote",
        ProfileTarget::TwinDesk { .. } => "TwinDesk",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Browser {
        Browser::with_sample_catalog()
    }

    #[test]
    fn starts_empty_and_sample_catalog_is_valid() {
        let browser = Browser::default();
        assert!(browser.computers().is_empty());
        assert!(browser.networks().is_empty());
        assert!(browser.empty_message().starts_with("No computers yet"));
        let browser = sample();
        assert_eq!(browser.computers().len(), 6);
        assert_eq!(browser.networks().len(), 3);
        assert!(
            browser
                .catalog
                .computers()
                .flat_map(|c| &c.data().accounts)
                .all(|a| a.source == lazarus_core::CredentialSource::Ask)
        );
    }

    #[test]
    fn network_description_has_no_dangling_separator() {
        let mut browser = Browser::default();
        let id = browser
            .catalog
            .create_network(NetworkDraft {
                name: "Office".into(),
                ..Default::default()
            })
            .unwrap();
        browser.navigate(Section::Network(id));
        assert_eq!(browser.network_description(), "");
        let mut draft = browser.catalog.network(id).unwrap().data().clone();
        draft.description = "Second floor".into();
        draft.subnets = vec![Cidr::parse("192.0.2.0/24").unwrap()];
        browser.catalog.update_network(id, draft).unwrap();
        assert_eq!(
            browser.network_description(),
            "Second floor · Subnets: 192.0.2.0/24"
        );
        let mut empty = browser.catalog.network(id).unwrap().data().clone();
        empty.description.clear();
        empty.subnets.clear();
        browser.catalog.update_network(id, empty).unwrap();
        assert_eq!(browser.network_description(), "");
    }

    #[test]
    fn empty_actions_and_reset_follow_search_and_sort() {
        let mut browser = Browser::default();
        assert!(browser.empty_add_actions());
        assert!(!browser.filters_active());
        browser.search = "office".into();
        assert!(!browser.empty_add_actions());
        assert!(browser.filters_active());
        browser.reset_filters();
        assert!(!browser.filters_active());
    }

    #[test]
    fn only_expected_outcomes_are_notices() {
        assert!(is_notice("Wait cancelled. The client was not started."));
        assert!(is_notice(
            "Magic Packet was sent. This does not confirm that the computer woke."
        ));
        assert!(is_notice("The client was started."));
        for message in ["", "Could not save the configuration."] {
            assert!(!is_notice(message));
        }
        assert!(is_warning(
            "No reply from the selected profile. This does not prove the computer is powered off."
        ));
        assert!(!is_warning("Could not save the configuration."));
        assert!(!is_notice(
            "No reply from the selected profile. This does not prove the computer is powered off."
        ));
    }

    #[test]
    fn search_uses_core_unicode_network_notes_dns_ipv4_ipv6() {
        let mut browser = sample();
        for (search, count) in [
            ("  аТлАс  ", 1),
            ("дизайнера", 1),
            ("atlas.example", 1),
            ("192.0.2.20", 1),
            ("2001:db8::10", 1),
            ("лаборатория", 3),
            ("нет совпадений", 0),
        ] {
            browser.search = search.into();
            assert_eq!(browser.computers().len(), count, "{search}");
        }
    }

    #[test]
    fn filters_compose_and_empty_network_is_navigable() {
        let mut browser = sample();
        browser.navigate(Section::Favorites);
        assert_eq!(browser.computers().len(), 2);
        browser.search = "офис".into();
        assert_eq!(browser.computers().len(), 1);
        browser.reset_filters();
        let empty = browser
            .networks()
            .into_iter()
            .find(|n| n.count == 0)
            .unwrap();
        browser.navigate_network(&empty.key);
        assert!(browser.computers().is_empty());
        assert!(browser.network_description().contains("203.0.113.0/24"));
        let section = browser.section;
        browser.navigate_network("invalid");
        assert_eq!(browser.section, section);
    }

    #[test]
    fn sort_and_view_do_not_mutate_catalog_or_selection_identity() {
        let mut browser = sample();
        let original = browser.catalog.clone();
        let key = browser.computers()[0].key.clone();
        browser.select(&key);
        for sort in [
            ComputerSort::Name,
            ComputerSort::Network,
            ComputerSort::FavoriteFirst,
        ] {
            browser.sort = sort;
            let rows = browser.computers();
            assert_eq!(rows.iter().find(|r| r.selected).unwrap().key, key);
            let ordering: Vec<_> = rows
                .iter()
                .map(|r| {
                    (
                        match sort {
                            ComputerSort::Name => String::new(),
                            ComputerSort::Network => r.network.to_lowercase(),
                            ComputerSort::FavoriteFirst => {
                                if r.favorite { "0" } else { "1" }.into()
                            }
                        },
                        r.name.to_lowercase(),
                    )
                })
                .collect();
            assert!(ordering.windows(2).all(|pair| pair[0] <= pair[1]));
        }
        browser.table = true;
        browser.reset_filters();
        assert!(browser.table);
        assert_eq!(browser.catalog, original);
    }

    #[test]
    fn selection_does_not_leak_across_filters_or_navigation() {
        let mut browser = sample();
        browser.search = "Атлас".into();
        browser.select(&browser.computers()[0].key);
        assert!(browser.computers()[0].profile.contains("Учебный RDP"));
        assert!(browser.details().contains("Атлас"));
        browser.search = "Архив".into();
        assert!(browser.details().is_empty());
        browser.select("invalid");
        assert!(browser.details().is_empty());
        browser.select(&browser.computers()[0].key);
        browser.navigate(Section::All);
        assert!(browser.details().is_empty());
        assert_eq!(browser.search, "Архив");
    }

    #[test]
    fn presence_is_unknown_until_checked_and_stable_across_sorting() {
        let mut browser = sample();
        assert!(
            browser
                .computers()
                .iter()
                .all(|row| row.status == Presence::Unknown)
        );
        let ids: Vec<_> = browser.catalog.computers().map(|c| c.id()).collect();
        let states = [
            Presence::Available,
            Presence::Unavailable,
            Presence::Waking,
            Presence::Checking,
        ];
        for (id, status) in ids.iter().zip(states) {
            browser.set_presence(*id, status);
            assert!(!status.label(Language::English).is_empty());
        }
        let expected: Vec<_> = browser
            .computers()
            .into_iter()
            .map(|row| (row.key, row.status))
            .collect();
        for status in states {
            assert!(expected.iter().any(|(_, value)| *value == status));
        }
        browser.sort = ComputerSort::FavoriteFirst;
        for row in browser.computers() {
            assert!(expected.contains(&(row.key, row.status)));
        }
    }

    #[test]
    fn details_follow_selection_and_clear_without_mutating_catalog() {
        let mut browser = sample();
        let catalog = browser.catalog.clone();
        for name in ["Атлас", "Архив", "Веб-панель", "Атлас"] {
            let row = browser
                .computers()
                .into_iter()
                .find(|row| row.name == name)
                .unwrap();
            browser.select(&row.key);
            assert!(browser.details().starts_with(name));
            let groups = browser.detail_groups();
            assert_eq!(groups.len(), 6);
            assert_eq!(groups[0].1, row.os);
            assert_eq!(groups[1].1, row.network);
            assert_eq!(groups[2].1, row.addresses);
            assert!(!groups.iter().any(|(_, body)| body.contains(name)));
            assert_eq!(
                groups
                    .iter()
                    .filter(|(title, _)| title == "MAC address" || title == "MAC-адрес")
                    .count(),
                1
            );
            assert_eq!(
                browser
                    .computers()
                    .iter()
                    .filter(|row| row.selected)
                    .count(),
                1
            );
        }
        browser.clear_selection();
        assert!(browser.details().is_empty());
        assert!(browser.detail_groups().is_empty());
        assert_eq!(browser.catalog, catalog);
    }

    #[test]
    fn language_changes_only_presentation_and_preserves_user_data_and_state() {
        let mut browser = sample();
        let catalog = browser.catalog.clone();
        browser.navigate(Section::Favorites);
        browser.search = "Атлас".into();
        browser.sort = ComputerSort::FavoriteFirst;
        browser.table = true;
        let row = browser.computers().remove(0);
        browser.select(&row.key);
        let english = browser.details();
        for language in [Language::Russian, Language::English] {
            browser.language = language;
            let translated = browser.computers().remove(0);
            assert_eq!(translated.key, row.key);
            assert_eq!(translated.name, row.name);
            assert_eq!(translated.network, row.network);
            assert_eq!(translated.addresses, row.addresses);
            assert_eq!(translated.profile, row.profile);
            assert!(translated.selected);
            assert_eq!(browser.section, Section::Favorites);
            assert_eq!(browser.search, "Атлас");
            assert_eq!(browser.sort, ComputerSort::FavoriteFirst);
            assert!(browser.table);
            assert!(browser.details().contains(language.tr("Operating system")));
            assert!(browser.details().contains("Рабочая станция дизайнера"));
            assert_eq!(browser.title(), language.tr("Favorites"));
            assert_eq!(browser.catalog, catalog);
        }
        assert_eq!(browser.details(), english);
        browser.clear_selection();
        browser.search = "no-match".into();
        browser.language = Language::Russian;
        assert!(browser.empty_message().starts_with("Совпадений нет"));
        browser.language = Language::English;
        assert!(browser.empty_message().starts_with("No matches"));
    }

    #[test]
    fn missing_selected_network_or_computer_does_not_panic() {
        let mut browser = sample();
        let computer = browser.catalog.computers().next().unwrap();
        let network = computer.data().network;
        let computer = computer.id();
        browser.navigate(Section::Network(network));
        browser.select(&computer.as_uuid().to_string());
        browser.ensure_selection();
        assert_eq!(browser.section, Section::Network(network));
        assert_eq!(browser.selected_id(), Some(computer));

        browser.catalog = Catalog::default();
        assert_eq!(browser.title(), "All computers");
        assert!(browser.network_description().is_empty());
        assert!(browser.details().is_empty());
        browser.ensure_selection();
        assert_eq!(browser.section, Section::All);
        assert_eq!(browser.selected_id(), None);
        assert_eq!(browser.title(), "All computers");
    }
}
