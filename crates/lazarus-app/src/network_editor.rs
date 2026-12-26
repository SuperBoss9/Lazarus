//! Text controls adapt directly to NetworkDraft; Catalog remains the only model.
use crate::{
    browser::{Browser, Section},
    localization::Language,
};
use lazarus_core::*;

pub fn error(language: Language, error: &DomainError) -> String {
    if error.field.starts_with("wake.") {
        return crate::wake_editor::error(language, error);
    }
    let message = match error.code {
        ErrorCode::InvalidText => {
            "Invalid text: check required name, length and control characters."
        }
        ErrorCode::InvalidCidr => "Invalid subnet: enter an IPv4 or IPv6 CIDR.",
        ErrorCode::InvalidHost => {
            "Invalid gateway: enter an IP address or DNS name without a port."
        }
        ErrorCode::InUse => {
            "This network contains computers. Deletion is blocked; no computers were deleted."
        }
        _ => "The operation was rejected by core validation.",
    };
    format!("{} [{}]", language.tr(message), error.field)
}

pub fn locality_text(data: &NetworkDraft) -> String {
    data.locality
        .iter()
        .map(|item| match item {
            LocalityCriterion::ActiveInterface { label } => format!("interface|{label}"),
            LocalityCriterion::OnLinkSubnet(cidr) => format!("on-link|{cidr}"),
            LocalityCriterion::Route(cidr) => format!("route|{cidr}"),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn routes_text(data: &NetworkDraft) -> String {
    data.routes
        .iter()
        .map(|route| {
            format!(
                "{}|{}|{}",
                route.destination,
                route
                    .via
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default(),
                route.label
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn syntax(field: &'static str) -> DomainError {
    DomainError {
        code: ErrorCode::InvalidText,
        field,
        object: None,
        related: Vec::new(),
    }
}

pub fn apply_fields(
    mut draft: NetworkDraft,
    name: String,
    description: String,
    subnets: &str,
    locality: &str,
    routes: &str,
) -> Result<NetworkDraft> {
    draft.name = name;
    draft.description = description;
    draft.subnets = subnets
        .split_whitespace()
        .map(Cidr::parse)
        .collect::<Result<_>>()?;
    draft.locality = locality
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let (kind, value) = line.split_once('|').ok_or_else(|| syntax("locality"))?;
            match kind.trim() {
                "interface" => Ok(LocalityCriterion::ActiveInterface {
                    label: value.into(),
                }),
                "on-link" => Ok(LocalityCriterion::OnLinkSubnet(Cidr::parse(value.trim())?)),
                "route" => Ok(LocalityCriterion::Route(Cidr::parse(value.trim())?)),
                _ => Err(syntax("locality")),
            }
        })
        .collect::<Result<_>>()?;
    draft.routes = routes
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let mut parts = line.splitn(3, '|');
            let destination = Cidr::parse(parts.next().unwrap_or_default().trim())?;
            let via = parts.next().ok_or_else(|| syntax("routes"))?.trim();
            let label = parts.next().ok_or_else(|| syntax("routes"))?.to_owned();
            Ok(RouteDescription {
                destination,
                via: if via.is_empty() {
                    None
                } else {
                    Some(Host::parse(via)?)
                },
                label,
            })
        })
        .collect::<Result<_>>()?;
    Ok(draft)
}

impl Browser {
    pub fn network_id(&self, key: &str) -> Option<NetworkId> {
        self.catalog
            .networks()
            .find(|n| n.id().as_uuid().to_string() == key)
            .map(|n| n.id())
    }

    pub fn save_network(&mut self, id: Option<NetworkId>, draft: NetworkDraft) -> Result<()> {
        let (id, change) = if let Some(id) = id {
            (id, self.catalog.update_network(id, draft)?)
        } else {
            (self.catalog.create_network(draft)?, Change::Changed)
        };
        self.dirty |= change == Change::Changed;
        if self.section != Section::Network(id) {
            self.navigate(Section::Network(id));
        }
        Ok(())
    }

    pub fn copy_network(
        &mut self,
        id: NetworkId,
        name: String,
        include_computers: bool,
    ) -> Result<()> {
        let map = self.catalog.duplicate_network(
            id,
            NetworkCopy {
                name,
                include_computers,
                ..NetworkCopy::default()
            },
        )?;
        self.dirty = true;
        self.navigate(Section::Network(map.networks[&id]));
        Ok(())
    }

    pub fn remove_network(&mut self, id: NetworkId) -> Result<()> {
        self.catalog.delete_network(id, DeleteNetwork::Restrict)?;
        self.dirty = true;
        if self.section == Section::Network(id) {
            self.navigate(Section::All);
        }
        Ok(())
    }

    pub fn network_summary(&self, id: NetworkId) -> String {
        let data = self.catalog.network(id).expect("resolved network").data();
        let computers: Vec<_> = self
            .catalog
            .computers()
            .filter(|c| c.data().network == id)
            .collect();
        let profiles = self
            .catalog
            .profiles()
            .filter(|p| computers.iter().any(|c| c.id() == p.data().computer))
            .count();
        format!(
            "{}\n{} {} · {} {} · {} {}\n{}",
            data.name,
            data.wake_methods.len(),
            self.language.tr("wake methods"),
            computers.len(),
            self.language.tr("computers"),
            profiles,
            self.language.tr("profiles"),
            computers
                .iter()
                .map(|c| c.data().name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crud_and_validation() {
        let mut b = Browser::default();
        assert!(b.save_network(None, NetworkDraft::default()).is_err());
        assert!(!b.dirty);
        b.save_network(
            None,
            NetworkDraft {
                name: "Обычная".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let original = b.catalog.clone();
        let id = b.network_id(&b.networks()[0].key).unwrap();
        b.copy_network(id, "Копия".into(), false).unwrap();
        assert_eq!(b.networks().len(), 2);
        assert_eq!(b.catalog.network(id).unwrap().data().name, "Обычная");
        let Section::Network(copy) = b.section else {
            panic!()
        };
        assert_ne!(id, copy);
        b.save_network(
            Some(copy),
            NetworkDraft {
                name: "Изменена".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(b.title(), "Изменена");
        b.remove_network(copy).unwrap();
        assert_eq!(b.section, Section::All);
        assert_eq!(b.catalog, original);
    }

    #[test]
    fn core_copy_graph_and_restrict_are_used() {
        let mut b = Browser::with_sample_catalog();
        let id = b.catalog.computers().next().unwrap().data().network;
        let original = b.catalog.clone();
        assert_eq!(b.remove_network(id).unwrap_err().code, ErrorCode::InUse);
        assert_eq!(b.catalog, original);
        b.copy_network(id, "With computers".into(), true).unwrap();
        let Section::Network(copy) = b.section else {
            panic!()
        };
        let source: Vec<_> = b
            .catalog
            .computers()
            .filter(|c| c.data().network == id)
            .collect();
        let copied: Vec<_> = b
            .catalog
            .computers()
            .filter(|c| c.data().network == copy)
            .collect();
        assert_eq!(source.len(), copied.len());
        assert!(
            copied
                .iter()
                .all(|c| source.iter().all(|s| s.id() != c.id()))
        );
        assert_eq!(
            b.networks().iter().find(|n| n.selected).unwrap().count,
            copied.len()
        );
    }

    #[test]
    fn draft_roundtrip_and_invalid_input_preserve_methods() {
        let b = crate::sample_catalog::catalog().unwrap();
        for network in b.networks() {
            let data = network.data();
            let subnets = data
                .subnets
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n");
            let draft = apply_fields(
                data.clone(),
                data.name.clone(),
                data.description.clone(),
                &subnets,
                &locality_text(data),
                &routes_text(data),
            )
            .unwrap();
            assert_eq!(&draft, data);
        }
        assert!(
            apply_fields(
                NetworkDraft::default(),
                "n".into(),
                "".into(),
                "bad",
                "",
                ""
            )
            .is_err()
        );
        assert!(
            apply_fields(
                NetworkDraft::default(),
                "n".into(),
                "".into(),
                "",
                "unknown|x",
                ""
            )
            .is_err()
        );
        assert!(
            apply_fields(
                NetworkDraft::default(),
                "n".into(),
                "".into(),
                "",
                "",
                "192.0.2.0/24|bad host|test"
            )
            .is_err()
        );
    }

    #[test]
    fn editing_preserves_wake_methods_and_noop_is_not_dirty() {
        let mut b = Browser::default();
        let method = WakeMethod::new(
            "Synthetic UDP",
            WakeKind::LocalUdp {
                broadcast: BroadcastTarget::manual("192.0.2.255".parse().unwrap()),
                port: Port::new(9).unwrap(),
            },
        );
        let draft = NetworkDraft {
            name: "Network".into(),
            wake_methods: vec![method.clone()],
            ..Default::default()
        };
        b.save_network(None, draft.clone()).unwrap();
        let Section::Network(id) = b.section else {
            panic!()
        };
        b.dirty = false;
        b.save_network(Some(id), draft.clone()).unwrap();
        assert!(!b.dirty);
        let edited = apply_fields(
            draft,
            "Edited".into(),
            "notes".into(),
            "192.0.2.0/24",
            "interface|Synthetic",
            "203.0.113.0/24||Optional gateway",
        )
        .unwrap();
        b.save_network(Some(id), edited).unwrap();
        assert_eq!(
            b.catalog.network(id).unwrap().data().wake_methods,
            vec![method.clone()]
        );
        let original = b.catalog.clone();
        assert!(b.copy_network(id, "".into(), false).is_err());
        assert_eq!(b.catalog, original);
        b.copy_network(id, "Copy".into(), false).unwrap();
        let Section::Network(copy) = b.section else {
            panic!()
        };
        let copied = &b.catalog.network(copy).unwrap().data().wake_methods[0];
        assert_ne!(copied.id, method.id);
        assert_eq!(copied.kind, method.kind);
        assert_eq!(copied.credentials, CredentialSource::Ask);
    }
}
