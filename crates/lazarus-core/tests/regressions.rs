mod common;
use common::*;
use lazarus_core::*;

#[test]
fn stale_draft_cannot_restore_acknowledgement_after_relay_endpoint_changed_back() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let mut data = c.network(n).unwrap().data().clone();
    let method = ssh_wake();
    let id = method.id;
    data.wake_methods.push(method);
    c.update_network(n, data).unwrap();
    c.acknowledge_wake_method(n, id).unwrap();
    let stale = c.network(n).unwrap().data().clone();
    let mut changed = stale.clone();
    if let WakeKind::LinuxSshRelay { endpoint, .. } = &mut changed.wake_methods[0].kind {
        endpoint.host = Host::parse("new-relay.example").unwrap();
    }
    c.update_network(n, changed).unwrap();
    c.update_network(n, stale).unwrap();
    assert_eq!(
        c.network(n).unwrap().data().wake_methods[0].recipient_review(),
        RecipientReview::Required
    );
}

#[test]
fn web_parser_does_not_coerce_short_integer_hex_hosts_or_ignore_empty_port() {
    for value in [
        "http://127.1/",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://0177.0.0.1/",
        "https://node:/",
        "https://node:abc/",
        "https://node:65536/",
        "https:///node",
        "https://%6eode/",
    ] {
        assert!(WebUrl::parse(value).is_err(), "{value}");
    }
}

#[test]
fn wake_transport_and_local_udp_destination_changes_invalidate_review() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let mut data = c.network(n).unwrap().data().clone();
    let method = WakeMethod::new(
        "Роутер",
        WakeKind::Keenetic {
            endpoint: Endpoint {
                host: Host::parse("router").unwrap(),
                port: Port::new(443).unwrap(),
            },
            transport: RouterTransport::Https,
        },
    );
    let id = method.id;
    data.wake_methods.push(method);
    c.update_network(n, data).unwrap();
    c.acknowledge_wake_method(n, id).unwrap();
    let mut data = c.network(n).unwrap().data().clone();
    if let WakeKind::Keenetic { transport, .. } = &mut data.wake_methods[0].kind {
        *transport = RouterTransport::Ssh;
    }
    c.update_network(n, data).unwrap();
    assert_eq!(
        c.network(n).unwrap().data().wake_methods[0].recipient_review(),
        RecipientReview::Required
    );
    let mut data = c.network(n).unwrap().data().clone();
    data.wake_methods[0].kind = WakeKind::LocalUdp {
        broadcast: BroadcastTarget::manual("192.0.2.255".parse().unwrap()),
        port: Port::new(9).unwrap(),
    };
    c.update_network(n, data).unwrap();
    c.acknowledge_wake_method(n, id).unwrap();
    let mut data = c.network(n).unwrap().data().clone();
    data.wake_methods[0].kind = WakeKind::LocalUdp {
        broadcast: BroadcastTarget::manual("198.51.100.255".parse().unwrap()),
        port: Port::new(9).unwrap(),
    };
    c.update_network(n, data).unwrap();
    assert_eq!(
        c.network(n).unwrap().data().wake_methods[0].recipient_review(),
        RecipientReview::Required
    );
}

#[test]
fn account_removal_can_atomically_clear_profile_link_without_deleting_profile() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let pc = computer(&mut c, n, "ПК", 1);
    let p = c.create_profile(rdp(&c, pc)).unwrap();
    let mut data = c.computer(pc).unwrap().data().clone();
    data.accounts.clear();
    let mut profile = c.profile(p).unwrap().data().clone();
    profile.account = None;
    c.edit_computer_with_profiles(pc, data, vec![(p, profile)])
        .unwrap();
    assert_eq!(c.default_profile(pc).unwrap().unwrap().id(), p);
    assert!(c.computer(pc).unwrap().data().accounts.is_empty());
}

#[test]
fn child_editing_retains_child_ids_and_duplicate_batch_edits_are_rejected() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let pc = computer(&mut c, n, "ПК", 1);
    let p = c.create_profile(rdp(&c, pc)).unwrap();
    let mut data = c.computer(pc).unwrap().data().clone();
    let account = data.accounts[0].id;
    let address = data.addresses[0].id;
    data.accounts[0].label = "Другая метка".into();
    data.addresses[0].purpose = AddressPurpose::Local;
    c.update_computer(pc, data).unwrap();
    assert_eq!(c.computer(pc).unwrap().data().accounts[0].id, account);
    assert_eq!(c.computer(pc).unwrap().data().addresses[0].id, address);
    let before = c.clone();
    let data = c.computer(pc).unwrap().data().clone();
    let profile = c.profile(p).unwrap().data().clone();
    assert_code(
        c.edit_computer_with_profiles(pc, data, vec![(p, profile.clone()), (p, profile)]),
        ErrorCode::DuplicateId,
    );
    assert_eq!(c, before);
}

#[test]
fn local_udp_cannot_carry_credential_reference_and_invalid_monitors_roll_back() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let before = c.clone();
    let mut data = c.network(n).unwrap().data().clone();
    let mut method = WakeMethod::new(
        "UDP",
        WakeKind::LocalUdp {
            broadcast: BroadcastTarget::manual("192.0.2.255".parse().unwrap()),
            port: Port::new(9).unwrap(),
        },
    );
    method.credentials = CredentialSource::PortableVault(CredentialId::random());
    data.wake_methods.push(method);
    assert_code(c.update_network(n, data), ErrorCode::ForeignReference);
    assert_eq!(c, before);
    let pc = computer(&mut c, n, "ПК", 1);
    for monitors in [vec![], vec!["one".into(), " one ".into()]] {
        let mut p = rdp(&c, pc);
        if let ProfileTarget::Rdp { settings, .. } = &mut p.target {
            settings.display = DisplayMode::SelectedMonitors(monitors);
        }
        assert!(c.create_profile(p).is_err());
    }
    assert_eq!(c.profiles().count(), 0);
}
