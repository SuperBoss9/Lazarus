//! Detached network-owned WoL configuration. No transport or credential access.
use crate::{browser::Browser, localization::Language};
use lazarus_core::*;
use slint::{ComponentHandle, ModelRc, VecModel};
use std::{cell::RefCell, rc::Rc};

pub fn invalid(code: ErrorCode, field: &'static str) -> DomainError {
    DomainError {
        code,
        field,
        object: None,
        related: Vec::new(),
    }
}

pub fn error(language: Language, e: &DomainError) -> String {
    format!("{} [{}]", language.tr("Invalid wake settings: name required; use IPv4 for UDP, IP/DNS for relay, port 1..65535 and timeout 1..3600 seconds."), e.field)
}

pub fn kind_label(kind: &WakeKind) -> &'static str {
    match kind {
        WakeKind::LocalUdp { .. } => "Local UDP Magic Packet",
        WakeKind::Keenetic { .. } => "Keenetic / Netcraze",
        WakeKind::LinuxSshRelay { .. } => "Linux SSH relay",
    }
}

pub fn method_summary(m: &WakeMethod, language: Language) -> String {
    let endpoint = match &m.kind {
        WakeKind::LocalUdp { broadcast, port } => match broadcast {
            BroadcastTarget::Auto => format!("auto:{}", port.get()),
            BroadcastTarget::Manual(address) => format!("{address}:{}", port.get()),
        },
        WakeKind::Keenetic {
            endpoint,
            transport,
        } => format!(
            "{:?} {} : {}",
            transport,
            endpoint.host,
            endpoint.port.get()
        ),
        WakeKind::LinuxSshRelay {
            endpoint,
            udp_port,
            broadcast,
        } => {
            let dest = match broadcast {
                BroadcastTarget::Auto => "auto".into(),
                BroadcastTarget::Manual(address) => address.to_string(),
            };
            format!(
                "SSH {} : {} · UDP {dest}:{}",
                endpoint.host,
                endpoint.port.get(),
                udp_port.get()
            )
        }
    };
    let login = if m.login.is_empty() {
        String::new()
    } else {
        format!(" · {}", m.login)
    };
    format!(
        "{} · {}{} · {} · {} s",
        language.tr(kind_label(&m.kind)),
        endpoint,
        login,
        language.tr(match m.applicability {
            Applicability::Local => "Local",
            Applicability::Remote => "Remote",
            Applicability::Both => "Local and remote",
        }),
        m.timeout_seconds
    )
}

pub fn duplicate(m: &WakeMethod, language: Language) -> WakeMethod {
    let mut copy = WakeMethod::new(
        format!("{}{}", m.name, language.tr(" — copy")),
        m.kind.clone(),
    );
    copy.enabled = m.enabled;
    copy.timeout_seconds = m.timeout_seconds;
    copy.applicability = m.applicability;
    copy.login = m.login.clone();
    copy
}

// Validate with the existing aggregate, including disabled methods. The real
// network save additionally checks ID uniqueness against the entire graph.
pub fn validate(methods: &[WakeMethod]) -> Result<()> {
    Catalog::default()
        .create_network(NetworkDraft {
            name: "WoL draft validation".into(),
            wake_methods: methods.to_vec(),
            ..Default::default()
        })
        .map(|_| ())
}

pub fn change(methods: &mut Vec<WakeMethod>, kind: i32, index: usize) {
    if index >= methods.len() {
        return;
    }
    match kind {
        4 => {
            methods.remove(index);
        }
        5 => methods[index].enabled = !methods[index].enabled,
        6 if index > 0 => methods.swap(index, index - 1),
        7 if index + 1 < methods.len() => methods.swap(index, index + 1),
        _ => (),
    }
}

pub fn refresh(w: &crate::AppWindow, methods: &[WakeMethod], language: Language) {
    w.set_wake_methods(ModelRc::new(VecModel::from(
        methods
            .iter()
            .map(|m| crate::WakeItem {
                name: m.name.clone().into(),
                enabled: m.enabled,
                summary: method_summary(m, language).into(),
            })
            .collect::<Vec<_>>(),
    )));
}

fn load(w: &crate::AppWindow, m: Option<&WakeMethod>) {
    w.set_wake_name(m.map(|m| m.name.clone()).unwrap_or_default().into());
    w.set_wake_enabled(m.is_none_or(|m| m.enabled));
    w.set_wake_timeout(m.map_or(90, |m| m.timeout_seconds).to_string().into());
    w.set_wake_applicability(m.map_or(0, |m| match m.applicability {
        Applicability::Local => 0,
        Applicability::Remote => 1,
        Applicability::Both => 2,
    }));
    let (kind, host, port, transport, auto, udp_port, manual_broadcast) = match m.map(|m| &m.kind) {
        Some(WakeKind::LocalUdp { broadcast, port }) => (
            0,
            String::new(),
            port.get(),
            0,
            matches!(broadcast, BroadcastTarget::Auto),
            port.get(),
            broadcast
                .manual_addr()
                .map(|address| address.to_string())
                .unwrap_or_default(),
        ),
        Some(WakeKind::Keenetic {
            endpoint,
            transport,
        }) => (
            1,
            endpoint.host.to_string(),
            endpoint.port.get(),
            i32::from(*transport == RouterTransport::Https),
            true,
            9,
            String::new(),
        ),
        Some(WakeKind::LinuxSshRelay {
            endpoint,
            udp_port,
            broadcast,
        }) => (
            2,
            endpoint.host.to_string(),
            endpoint.port.get(),
            0,
            matches!(broadcast, BroadcastTarget::Auto),
            udp_port.get(),
            broadcast
                .manual_addr()
                .map(|address| address.to_string())
                .unwrap_or_default(),
        ),
        None => (0, String::new(), 9, 0, true, 9, String::new()),
    };
    w.set_wake_kind(kind);
    w.set_wake_host(host.into());
    w.set_wake_port(port.to_string().into());
    w.set_wake_transport(transport);
    w.set_wake_auto_broadcast(auto);
    w.set_wake_udp_port(udp_port.to_string().into());
    w.set_wake_broadcast(manual_broadcast.into());
    w.set_wake_source(m.map_or(0, |m| match m.credentials {
        CredentialSource::Ask => 0,
        CredentialSource::WindowsExisting(_) => 1,
        CredentialSource::PortableVault(_) => 2,
    }));
    w.set_wake_login(m.map(|m| m.login.clone()).unwrap_or_default().into());
    let has_secret =
        m.is_some_and(|method| matches!(method.credentials, CredentialSource::PortableVault(_)));
    let mask = if has_secret {
        crate::secret_mask::random_mask()
    } else {
        String::new()
    };
    w.set_wake_password(mask.clone().into());
    w.set_wake_password_mask(mask.into());
    w.set_wake_password_reveal(false);
    w.set_wake_has_secret(has_secret);
}

fn fields(w: &crate::AppWindow, base: Option<&WakeMethod>) -> Result<WakeMethod> {
    let port = w
        .get_wake_port()
        .trim()
        .parse::<u16>()
        .map_err(|_| invalid(ErrorCode::InvalidPort, "wake.port"))
        .and_then(Port::new)?;
    let host = w.get_wake_host();
    let parse_manual = |value: &str| {
        value
            .trim()
            .parse()
            .map(BroadcastTarget::Manual)
            .map_err(|_| invalid(ErrorCode::InvalidHost, "wake.broadcast"))
    };
    let kind = match w.get_wake_kind() {
        0 => WakeKind::LocalUdp {
            broadcast: if w.get_wake_auto_broadcast() {
                BroadcastTarget::Auto
            } else {
                parse_manual(&w.get_wake_broadcast())?
            },
            port,
        },
        1 => WakeKind::Keenetic {
            endpoint: Endpoint {
                host: Host::parse(host.trim())?,
                port,
            },
            transport: if w.get_wake_transport() == 1 {
                RouterTransport::Https
            } else {
                RouterTransport::Ssh
            },
        },
        _ => {
            let udp_port = w
                .get_wake_udp_port()
                .trim()
                .parse::<u16>()
                .ok()
                .and_then(|value| Port::new(value).ok())
                .unwrap_or(Port::new(9).expect("UDP port 9"));
            WakeKind::LinuxSshRelay {
                endpoint: Endpoint {
                    host: Host::parse(host.trim())?,
                    port: if port.get() == 0 {
                        Port::new(22).expect("SSH port 22")
                    } else {
                        port
                    },
                },
                udp_port,
                broadcast: if w.get_wake_auto_broadcast() {
                    BroadcastTarget::Auto
                } else {
                    parse_manual(&w.get_wake_broadcast())?
                },
            }
        }
    };
    let mut m = base
        .cloned()
        .unwrap_or_else(|| WakeMethod::new("", kind.clone()));
    m.name = w.get_wake_name().to_string();
    m.kind = kind;
    m.enabled = w.get_wake_enabled();
    m.timeout_seconds = w
        .get_wake_timeout()
        .trim()
        .parse()
        .map_err(|_| invalid(ErrorCode::OutOfRange, "wake.timeout"))?;
    m.applicability = match w.get_wake_applicability() {
        0 => Applicability::Local,
        1 => Applicability::Remote,
        _ => Applicability::Both,
    };
    if matches!(m.kind, WakeKind::LocalUdp { .. }) {
        m.credentials = CredentialSource::Ask;
        m.login.clear();
    } else {
        m.login = w.get_wake_login().to_string();
        if w.get_encrypted_mode() {
            let password = w.get_wake_password();
            let mask = w.get_wake_password_mask();
            let typed = crate::secret_mask::typed_secret(password.as_str(), mask.as_str());
            if !w.get_wake_has_secret() && typed.is_none() {
                m.credentials = CredentialSource::Ask;
            } else if typed.is_some()
                && !matches!(m.credentials, CredentialSource::PortableVault(_))
            {
                m.credentials = CredentialSource::PortableVault(CredentialId::random());
            }
        }
    }
    Ok(m)
}

pub fn install(
    w: &crate::AppWindow,
    browser: &Rc<RefCell<Browser>>,
    methods: &Rc<RefCell<Vec<WakeMethod>>>,
    store: &Rc<RefCell<crate::storage::Store>>,
) {
    let pending = Rc::new(RefCell::new(None::<WakeMethod>));
    let weak = w.as_weak();
    let data = Rc::clone(browser);
    let draft = Rc::clone(methods);
    let base = Rc::clone(&pending);
    w.on_wake_action(move |kind, index| {
        let Some(w) = weak.upgrade() else { return };
        if !matches!(w.get_dialog_kind(), 1 | 2) {
            return;
        }
        let language = data.borrow().language;
        let mut methods = draft.borrow_mut();
        let item = usize::try_from(index)
            .ok()
            .and_then(|i| methods.get(i))
            .cloned();
        if kind != 0 && item.is_none() {
            return;
        }
        w.set_editor_error("".into());
        if kind <= 2 {
            *base.borrow_mut() = if kind == 2 {
                item.as_ref().map(|m| duplicate(m, language))
            } else {
                item
            };
            w.set_wake_index(if kind == 1 { index } else { -1 });
            load(&w, base.borrow().as_ref());
            w.set_wake_removal(-1);
            w.set_wake_open(true);
        } else if kind == 3 {
            w.set_wake_removal(index);
        } else {
            if kind == 4 && w.get_wake_removal() != index {
                return;
            }
            change(&mut methods, kind, index as usize);
            w.set_wake_removal(-1);
            refresh(&w, &methods, language);
        }
    });
    let weak = w.as_weak();
    let data = Rc::clone(browser);
    let draft = Rc::clone(methods);
    let store = Rc::clone(store);
    w.on_commit_wake(move || {
        let Some(w) = weak.upgrade() else { return };
        if !w.get_wake_open() || !matches!(w.get_dialog_kind(), 1 | 2) {
            return;
        }
        let language = data.borrow().language;
        let result = fields(&w, pending.borrow().as_ref()).and_then(|m| {
            let mut next = draft.borrow().clone();
            if let Ok(i) = usize::try_from(w.get_wake_index()) {
                next[i] = m.clone();
            } else {
                next.push(m.clone());
            }
            validate(&next)?;
            if let CredentialSource::PortableVault(id) = m.credentials {
                let mut store = store.borrow_mut();
                let password = w.get_wake_password();
                let mask = w.get_wake_password_mask();
                let typed = crate::secret_mask::typed_secret(password.as_str(), mask.as_str());
                if typed.is_none() && !w.get_wake_has_secret() {
                    store.remove_secret(&id.as_uuid().to_string());
                } else if let Some(secret) = typed {
                    store.put_secret(&id.as_uuid().to_string(), "wake", &m.login, "", secret);
                }
            }
            *draft.borrow_mut() = next;
            Ok(())
        });
        match result {
            Ok(()) => {
                refresh(&w, &draft.borrow(), language);
                w.set_wake_open(false);
                w.set_editor_error("".into());
            }
            Err(e) => w.set_editor_error(error(language, &e).into()),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::Section;

    fn methods() -> Vec<WakeMethod> {
        vec![
            WakeMethod::new(
                "UDP",
                WakeKind::LocalUdp {
                    broadcast: BroadcastTarget::manual("192.0.2.255".parse().unwrap()),
                    port: Port::new(9).unwrap(),
                },
            ),
            WakeMethod::new(
                "Router",
                WakeKind::Keenetic {
                    endpoint: Endpoint {
                        host: Host::parse("router.example").unwrap(),
                        port: Port::new(443).unwrap(),
                    },
                    transport: RouterTransport::Https,
                },
            ),
            WakeMethod::new(
                "Linux",
                WakeKind::linux_relay(Endpoint {
                    host: Host::parse("2001:db8::20").unwrap(),
                    port: Port::new(22).unwrap(),
                }),
            ),
        ]
    }

    #[test]
    fn crud_priority_cancel_validation_and_noop() {
        let mut b = Browser::default();
        b.save_network(
            None,
            NetworkDraft {
                name: "Synthetic".into(),
                wake_methods: methods(),
                ..Default::default()
            },
        )
        .unwrap();
        let Section::Network(id) = b.section else {
            panic!()
        };
        let original = b.catalog.clone();
        let mut draft = original.network(id).unwrap().data().clone();
        let ids: Vec<_> = draft.wake_methods.iter().map(|m| m.id).collect();
        change(&mut draft.wake_methods, 6, 0);
        change(&mut draft.wake_methods, 7, 2);
        assert_eq!(&draft, original.network(id).unwrap().data());
        change(&mut draft.wake_methods, 6, 2);
        change(&mut draft.wake_methods, 5, 0);
        draft.wake_methods[1].name = "Edited Linux".into();
        draft.wake_methods[1].timeout_seconds = 180;
        draft.wake_methods[1].applicability = Applicability::Remote;
        let copy = duplicate(&draft.wake_methods[1], Language::English);
        assert_ne!(copy.id, draft.wake_methods[1].id);
        draft.wake_methods.push(copy);
        change(&mut draft.wake_methods, 4, 2);
        assert_eq!(b.catalog, original); // detached/cancelled form
        b.save_network(Some(id), draft.clone()).unwrap();
        let saved = b.catalog.clone();
        assert_eq!(saved.network(id).unwrap().data().wake_methods[1].id, ids[2]);
        assert!(!saved.network(id).unwrap().data().wake_methods[0].enabled);
        b.dirty = false;
        b.save_network(Some(id), draft.clone()).unwrap();
        assert!(!b.dirty);
        for timeout in [0, 3601] {
            let mut bad = draft.clone();
            bad.wake_methods[0].timeout_seconds = timeout;
            assert!(b.save_network(Some(id), bad).is_err());
            assert_eq!(b.catalog, saved);
        }
        for ip in ["0.0.0.0", "224.0.0.1"] {
            let mut bad = draft.clone();
            bad.wake_methods[0].kind = WakeKind::LocalUdp {
                broadcast: BroadcastTarget::manual(ip.parse().unwrap()),
                port: Port::new(9).unwrap(),
            };
            assert!(b.save_network(Some(id), bad).is_err());
            assert_eq!(b.catalog, saved);
        }
        draft.wake_methods[0].name.clear();
        assert!(b.save_network(Some(id), draft).is_err());
        assert_eq!(b.catalog, saved);
        let mut empty = saved.network(id).unwrap().data().clone();
        empty.wake_methods.clear();
        b.save_network(Some(id), empty).unwrap();
        assert!(
            b.catalog
                .network(id)
                .unwrap()
                .data()
                .wake_methods
                .is_empty()
        );
    }

    #[test]
    fn sources_copy_and_recipient_review_are_network_owned() {
        let mut c = Catalog::default();
        let mut items = methods();
        items[1].credentials = CredentialSource::PortableVault(CredentialId::random());
        items[2].credentials = CredentialSource::WindowsExisting(LocalBindingId::random());
        let n = c
            .create_network(NetworkDraft {
                name: "Synthetic".into(),
                wake_methods: items.clone(),
                ..Default::default()
            })
            .unwrap();
        for item in &items {
            c.acknowledge_wake_method(n, item.id).unwrap();
        }
        let mut draft = c.network(n).unwrap().data().clone();
        draft.wake_methods.swap(0, 2);
        c.update_network(n, draft).unwrap();
        assert!(
            c.network(n)
                .unwrap()
                .data()
                .wake_methods
                .iter()
                .all(|m| m.recipient_review() == RecipientReview::Acknowledged)
        );
        let mut draft = c.network(n).unwrap().data().clone();
        draft.wake_methods[1].kind = WakeKind::Keenetic {
            endpoint: Endpoint {
                host: Host::parse("changed.example").unwrap(),
                port: Port::new(22).unwrap(),
            },
            transport: RouterTransport::Ssh,
        };
        c.update_network(n, draft).unwrap();
        assert_eq!(
            c.network(n).unwrap().data().wake_methods[1].recipient_review(),
            RecipientReview::Required
        );
        for item in &items {
            let copy = duplicate(item, Language::English);
            assert_ne!(copy.id, item.id);
            assert_eq!(copy.credentials, CredentialSource::Ask);
            assert_eq!(copy.recipient_review(), RecipientReview::Required);
            assert_eq!(copy.kind, item.kind);
        }
        let original = c.clone();
        let pc = c.create_computer(ComputerDraft::new("PC", n)).unwrap();
        let map = c
            .duplicate_network(
                n,
                NetworkCopy {
                    name: "Copy".into(),
                    include_computers: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let copied = c.network(map.networks[&n]).unwrap();
        for m in &copied.data().wake_methods {
            assert!(map.methods.values().any(|id| *id == m.id));
            assert_eq!(m.credentials, CredentialSource::Ask);
        }
        assert_eq!(
            c.computer(map.computers[&pc]).unwrap().data().network,
            copied.id()
        );
        assert_eq!(c.network(n).unwrap(), original.network(n).unwrap());
        let count = c.network(n).unwrap().data().wake_methods.len();
        c.duplicate_computer(
            pc,
            ComputerCopy {
                name: "PC copy".into(),
                network: n,
                credentials: CredentialCopy::Clear,
            },
        )
        .unwrap();
        assert_eq!(c.network(n).unwrap().data().wake_methods.len(), count);
    }

    #[test]
    fn cards_table_details_refresh_missing_mac_and_methods() {
        let mut b = Browser::default();
        b.save_network(
            None,
            NetworkDraft {
                name: "Synthetic".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let Section::Network(n) = b.section else {
            panic!()
        };
        let mut draft = ComputerDraft::new("PC", n);
        draft.wake_enabled = true;
        let pc = b.catalog.create_computer(draft.clone()).unwrap();
        b.select(&pc.to_string());
        assert!(b.details().contains("MAC required"));
        assert!(b.computers()[0].wake.contains("No enabled"));
        b.save_network(
            Some(n),
            NetworkDraft {
                name: "Synthetic".into(),
                wake_methods: methods(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(b.details().contains("Router")); // selected panel survives network edit
        for table in [true, false] {
            b.table = table;
            assert!(b.computers()[0].wake.contains("Linux"));
        }
        draft.mac = Some(MacAddress::parse("02:00:00:00:00:10").unwrap());
        b.catalog.update_computer(pc, draft).unwrap();
        assert!(!b.details().contains("MAC required"));
        b.language = Language::Russian;
        assert!(b.wake_summary(pc).contains("Локальный UDP"));
    }
}
