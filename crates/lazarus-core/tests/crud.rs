mod common;
use common::*;
use lazarus_core::*;
use uuid::Uuid;

#[test]
fn empty_catalog_and_incomplete_inventory_are_valid() {
    let mut c = Catalog::default();
    assert_eq!(c.networks().count(), 0);
    let n = network(&mut c, "  Сеть  ");
    assert_eq!(c.network(n).unwrap().data().name, "Сеть");
    let pc = c
        .create_computer(ComputerDraft::new("Сервер без WoL", n))
        .unwrap();
    assert!(c.default_profile(pc).unwrap().is_none());
    let issues = c.computer_diagnostics(pc).unwrap();
    for issue in [
        Diagnostic::NoAddresses,
        Diagnostic::NoProfiles,
        Diagnostic::MissingMac,
        Diagnostic::WakeDisabled,
        Diagnostic::NoEnabledWakeMethod,
    ] {
        assert!(issues.contains(&issue));
    }
}

#[test]
fn crud_preserves_ids_and_normalized_noop_is_unchanged() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Лаборатория");
    let mut data = c.network(n).unwrap().data().clone();
    data.name = "  Лаборатория ".into();
    assert_eq!(
        c.update_network(n, data.clone()).unwrap(),
        Change::Unchanged
    );
    data.name = "Новая сеть".into();
    assert_eq!(c.update_network(n, data).unwrap(), Change::Changed);
    let pc = computer(&mut c, n, "ПК", 1);
    let p = c.create_profile(rdp(&c, pc)).unwrap();
    assert_eq!(c.default_profile(pc).unwrap().unwrap().id(), p);
    let mut profile = c.profile(p).unwrap().data().clone();
    profile.name = "Рабочий стол".into();
    c.update_profile(p, profile).unwrap();
    assert_eq!(c.profile(p).unwrap().id(), p);
    let mut pc_data = c.computer(pc).unwrap().data().clone();
    pc_data.favorite = true;
    c.update_computer(pc, pc_data).unwrap();
    assert_eq!(c.computer(pc).unwrap().id(), pc);
    c.delete_profile(p, None).unwrap();
    assert!(c.default_profile(pc).unwrap().is_none());
    c.delete_computer(pc).unwrap();
    c.delete_network(n, DeleteNetwork::Restrict).unwrap();
    assert_eq!(c.networks().count(), 0);
}

#[test]
fn duplicate_names_are_not_identity_and_duplicate_ids_are_atomic_errors() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Имя");
    let second = network(&mut c, "Имя");
    assert_ne!(n, second);
    let pc = computer(&mut c, n, "ПК", 1);
    let before = c.clone();
    assert_code(
        c.insert_network(
            n,
            NetworkDraft {
                name: "Иное".into(),
                ..Default::default()
            },
        ),
        ErrorCode::DuplicateId,
    );
    assert_eq!(c, before);
    assert_code(
        c.insert_computer(pc, ComputerDraft::new("Иной", n)),
        ErrorCode::DuplicateId,
    );
    let cross = NetworkId::from_uuid(pc.as_uuid()).unwrap();
    assert_code(
        c.insert_network(
            cross,
            NetworkDraft {
                name: "Коллизия".into(),
                ..Default::default()
            },
        ),
        ErrorCode::DuplicateId,
    );
    assert_eq!(c, before);
}

#[test]
fn invalid_names_controls_limits_and_foreign_network_leave_state_untouched() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let pc = computer(&mut c, n, "ПК", 1);
    let before = c.clone();
    for name in [String::new(), " \t".into(), "a\0b".into(), "x".repeat(129)] {
        let mut d = c.computer(pc).unwrap().data().clone();
        d.name = name;
        assert_code(c.update_computer(pc, d), ErrorCode::InvalidText);
        assert_eq!(c, before);
    }
    let mut d = c.computer(pc).unwrap().data().clone();
    d.network = NetworkId::from_uuid(Uuid::from_u128(777)).unwrap();
    assert_code(c.update_computer(pc, d), ErrorCode::ForeignReference);
    assert_eq!(c, before);
}

#[test]
fn draft_edit_or_cancel_does_not_mutate_catalog() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let pc = computer(&mut c, n, "ПК", 1);
    let before = c.clone();
    let mut draft = c.computer(pc).unwrap().data().clone();
    draft.notes = "Несохранено".into();
    drop(draft);
    assert_eq!(c, before);
}

#[test]
fn network_delete_restrict_reports_dependencies_and_cascade_is_explicit() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let pc = computer(&mut c, n, "ПК", 1);
    let p = c.create_profile(rdp(&c, pc)).unwrap();
    let before = c.clone();
    let dependencies = c.network_dependencies(n).unwrap();
    assert_eq!(dependencies.computers, vec![pc]);
    assert_eq!(dependencies.profiles, vec![p]);
    let e = c.delete_network(n, DeleteNetwork::Restrict).unwrap_err();
    assert_eq!(e.code, ErrorCode::InUse);
    assert_eq!(e.related, vec![pc.as_uuid()]);
    assert_eq!(c, before);
    c.delete_network(n, DeleteNetwork::Cascade).unwrap();
    assert_eq!(c.computers().count(), 0);
    assert_eq!(c.profiles().count(), 0);
}

#[test]
fn default_deletion_requires_explicit_valid_replacement() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let pc = computer(&mut c, n, "ПК", 1);
    let p = c.create_profile(rdp(&c, pc)).unwrap();
    let q = c.create_profile(rdp(&c, pc)).unwrap();
    assert_eq!(c.default_profile(pc).unwrap().unwrap().id(), p);
    let before = c.clone();
    assert_code(c.delete_profile(p, None), ErrorCode::InvalidDefault);
    assert_eq!(c, before);
    assert_code(c.delete_profile(p, Some(p)), ErrorCode::InvalidDefault);
    assert_eq!(c, before);
    let other = computer(&mut c, n, "Другой", 2);
    let foreign = c.create_profile(rdp(&c, other)).unwrap();
    assert_code(c.set_default(pc, foreign), ErrorCode::InvalidDefault);
    c.delete_profile(p, Some(q)).unwrap();
    assert_eq!(c.default_profile(pc).unwrap().unwrap().id(), q);
    c.delete_profile(q, None).unwrap();
    assert!(c.default_profile(pc).unwrap().is_none());
}

#[test]
fn used_address_account_deletion_is_restricted_and_batch_reassignment_is_atomic() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let pc = computer(&mut c, n, "ПК", 1);
    let p = c.create_profile(rdp(&c, pc)).unwrap();
    let before = c.clone();
    let mut data = c.computer(pc).unwrap().data().clone();
    let address = data.addresses[0].id;
    let account = data.accounts[0].id;
    assert_eq!(c.address_users(pc, address).unwrap(), vec![p]);
    assert_eq!(c.account_users(pc, account).unwrap(), vec![p]);
    data.addresses.clear();
    assert_code(c.update_computer(pc, data), ErrorCode::ForeignReference);
    assert_eq!(c, before);
    let mut data = c.computer(pc).unwrap().data().clone();
    data.accounts.clear();
    assert_code(c.update_computer(pc, data), ErrorCode::ForeignReference);
    assert_eq!(c, before);
    let mut data = c.computer(pc).unwrap().data().clone();
    data.addresses = vec![Address::new(
        Host::parse("2001:db8::5").unwrap(),
        AddressPurpose::Remote,
    )];
    data.accounts.clear();
    let mut profile = c.profile(p).unwrap().data().clone();
    profile.account = None;
    profile.target = ProfileTarget::Ssh {
        address: data.addresses[0].id,
        port: Port::new(22).unwrap(),
        client: SshClient::default(),
    };
    c.edit_computer_with_profiles(pc, data, vec![(p, profile)])
        .unwrap();
    assert_eq!(c.profile(p).unwrap().data().account, None);
}

#[test]
fn duplicate_child_ids_or_foreign_profile_ownership_are_rejected() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let a = computer(&mut c, n, "A", 1);
    let b = computer(&mut c, n, "B", 2);
    let p = c.create_profile(rdp(&c, a)).unwrap();
    let before = c.clone();
    let mut draft = c.computer(b).unwrap().data().clone();
    draft.addresses[0].id = c.computer(a).unwrap().data().addresses[0].id;
    assert_code(c.update_computer(b, draft), ErrorCode::DuplicateId);
    let mut profile = rdp(&c, a);
    profile.computer = b;
    assert_code(c.create_profile(profile), ErrorCode::ForeignReference);
    let mut profile = c.profile(p).unwrap().data().clone();
    profile.computer = b;
    assert_code(
        c.update_profile(p, profile),
        ErrorCode::ExplicitRemapRequired,
    );
    assert_eq!(c, before);
}

#[test]
fn network_methods_are_editable_ordered_and_validated_without_execution() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let mut data = c.network(n).unwrap().data().clone();
    let a = ssh_wake();
    let b = WakeMethod::new(
        "Роутер",
        WakeKind::Keenetic {
            endpoint: Endpoint {
                host: Host::parse("router").unwrap(),
                port: Port::new(443).unwrap(),
            },
            transport: RouterTransport::Https,
        },
    );
    let ids = [a.id, b.id];
    data.wake_methods = vec![a, b];
    c.update_network(n, data).unwrap();
    let mut data = c.network(n).unwrap().data().clone();
    data.wake_methods.reverse();
    c.update_network(n, data).unwrap();
    assert_eq!(c.network(n).unwrap().data().wake_methods[0].id, ids[1]);
    let before = c.clone();
    let mut data = c.network(n).unwrap().data().clone();
    data.wake_methods[0].timeout_seconds = 0;
    assert_code(c.update_network(n, data), ErrorCode::OutOfRange);
    assert_eq!(c, before);
    let mut data = c.network(n).unwrap().data().clone();
    data.wake_methods.pop();
    c.update_network(n, data).unwrap();
    assert_eq!(c.network(n).unwrap().data().wake_methods.len(), 1);
    let mut data = c.network(n).unwrap().data().clone();
    data.wake_methods[0].login = "relay-user".into();
    c.update_network(n, data).unwrap();
    assert_eq!(
        c.network(n).unwrap().data().wake_methods[0].login,
        "relay-user"
    );
    let mut data = c.network(n).unwrap().data().clone();
    data.wake_methods[0].kind = WakeKind::LocalUdp {
        broadcast: BroadcastTarget::manual("192.0.2.255".parse().unwrap()),
        port: Port::new(9).unwrap(),
    };
    data.wake_methods[0].credentials = CredentialSource::Ask;
    assert_code(c.update_network(n, data), ErrorCode::ForeignReference);
}

#[test]
fn rdp_sensitive_redirections_default_off_and_window_bounds_are_checked() {
    let settings = RdpSettings::default();
    assert!(
        !settings.audio
            && !settings.clipboard
            && !settings.printers
            && !settings.drives
            && !settings.smart_cards
    );
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let pc = computer(&mut c, n, "ПК", 1);
    let mut p = rdp(&c, pc);
    if let ProfileTarget::Rdp { settings, .. } = &mut p.target {
        settings.display = DisplayMode::Windowed {
            width: 0,
            height: 600,
            dynamic_resolution: true,
        };
    }
    let before = c.clone();
    assert_code(c.create_profile(p), ErrorCode::OutOfRange);
    assert_eq!(c, before);
}

#[test]
fn all_profile_variants_are_configuration_only() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let pc = computer(&mut c, n, "ПК", 1);
    let address = c.computer(pc).unwrap().data().addresses[0].id;
    for target in [
        ProfileTarget::Ssh {
            address,
            port: Port::new(22).unwrap(),
            client: SshClient::WindowsTerminal,
        },
        ProfileTarget::Web {
            url: WebUrl::parse("http://node").unwrap(),
        },
        ProfileTarget::TailRemote {
            url: WebUrl::parse("https://viewer.example/pc/demo").unwrap(),
            client: BrowserPreference::NativeViewerUnverified,
        },
        ProfileTarget::TwinDesk {
            peer: "synthetic-peer".into(),
        },
    ] {
        c.create_profile(ProfileDraft {
            name: "Профиль".into(),
            computer: pc,
            target,
            account: None,
        })
        .unwrap();
    }
    assert_eq!(c.profiles_for(pc).unwrap().len(), 4);
}
