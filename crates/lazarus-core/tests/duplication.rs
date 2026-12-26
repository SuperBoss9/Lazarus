mod common;
use common::*;
use lazarus_core::*;

#[test]
fn network_copy_defaults_to_no_computers_and_cleared_method_credentials() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let mut data = c.network(n).unwrap().data().clone();
    let mut wake = ssh_wake();
    wake.credentials = CredentialSource::WindowsExisting(LocalBindingId::random());
    let method = wake.id;
    data.wake_methods.push(wake);
    c.update_network(n, data).unwrap();
    let pc = computer(&mut c, n, "ПК", 1);
    c.create_profile(rdp(&c, pc)).unwrap();
    let original = c.network(n).unwrap().clone();
    let map = c
        .duplicate_network(
            n,
            NetworkCopy {
                name: "Копия".into(),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(map.computers.is_empty());
    assert!(map.profiles.is_empty());
    let copy = c.network(map.networks[&n]).unwrap();
    assert_ne!(copy.id(), n);
    assert_eq!(copy.data().wake_methods[0].id, map.methods[&method]);
    assert_ne!(copy.data().wake_methods[0].id, method);
    assert_eq!(
        copy.data().wake_methods[0].credentials,
        CredentialSource::Ask
    );
    assert_eq!(
        copy.data().wake_methods[0].recipient_review(),
        RecipientReview::Required
    );
    assert_eq!(c.network(n).unwrap(), &original);
    assert_eq!(c.computers().count(), 1);
}

#[test]
fn deep_network_copy_remaps_every_child_and_default_without_original_links() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let a = computer(&mut c, n, "A", 1);
    let b = computer(&mut c, n, "B", 2);
    let p = c.create_profile(rdp(&c, a)).unwrap();
    let q = c.create_profile(rdp(&c, a)).unwrap();
    let r = c.create_profile(rdp(&c, b)).unwrap();
    c.set_default(a, q).unwrap();
    c.acknowledge_computer(a).unwrap();
    c.acknowledge_profile(p).unwrap();
    let before = c.clone();
    let map = c
        .duplicate_network(
            n,
            NetworkCopy {
                name: "Копия".into(),
                include_computers: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(map.computers.len(), 2);
    assert_eq!(map.profiles.len(), 3);
    assert_eq!(map.addresses.len(), 2);
    assert_eq!(map.accounts.len(), 2);
    for id in [a, b] {
        assert_eq!(c.computer(id).unwrap(), before.computer(id).unwrap());
        let copy = c.computer(map.computers[&id]).unwrap();
        assert_eq!(copy.data().network, map.networks[&n]);
        assert_eq!(copy.recipient_review(), RecipientReview::Required);
        let original = before.computer(id).unwrap().data();
        assert_eq!(
            copy.data().addresses[0].id,
            map.addresses[&original.addresses[0].id]
        );
        assert_eq!(
            copy.data().accounts[0].id,
            map.accounts[&original.accounts[0].id]
        );
        assert_eq!(copy.data().accounts[0].source, CredentialSource::Ask);
    }
    assert_eq!(
        c.default_profile(map.computers[&a]).unwrap().unwrap().id(),
        map.profiles[&q]
    );
    for id in [p, q, r] {
        assert_eq!(c.profile(id).unwrap(), before.profile(id).unwrap());
        let original = before.profile(id).unwrap().data();
        let copy = c.profile(map.profiles[&id]).unwrap();
        assert_eq!(copy.data().computer, map.computers[&original.computer]);
        assert_eq!(
            copy.data().target.address(),
            Some(map.addresses[&original.target.address().unwrap()])
        );
        assert_eq!(
            copy.data().account,
            Some(map.accounts[&original.account.unwrap()])
        );
        assert_eq!(copy.recipient_review(), RecipientReview::Required);
    }
}

#[test]
fn computer_copy_can_choose_network_and_explicitly_retain_only_references() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let to = network(&mut c, "Другая");
    let pc = computer(&mut c, n, "ПК", 1);
    let p = c.create_profile(rdp(&c, pc)).unwrap();
    c.acknowledge_computer(pc).unwrap();
    c.acknowledge_profile(p).unwrap();
    let map = c
        .duplicate_computer(
            pc,
            ComputerCopy {
                name: "Копия".into(),
                network: to,
                credentials: CredentialCopy::RetainReferencesRequiringAuthorization,
            },
        )
        .unwrap();
    let copy = c.computer(map.computers[&pc]).unwrap();
    assert_eq!(copy.data().network, to);
    assert_eq!(copy.recipient_review(), RecipientReview::Required);
    assert_eq!(
        copy.data().accounts[0].source,
        c.computer(pc).unwrap().data().accounts[0].source
    );
    assert!(
        c.profile_diagnostics(map.profiles[&p])
            .unwrap()
            .contains(&Diagnostic::ExternalCredentialProviderRequired)
    );
}

#[test]
fn invalid_copy_is_fully_atomic() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let pc = computer(&mut c, n, "ПК", 1);
    c.create_profile(rdp(&c, pc)).unwrap();
    let before = c.clone();
    assert_code(
        c.duplicate_network(
            n,
            NetworkCopy {
                name: " ".into(),
                include_computers: true,
                ..Default::default()
            },
        ),
        ErrorCode::InvalidText,
    );
    assert_eq!(c, before);
    assert_code(
        c.duplicate_computer(
            pc,
            ComputerCopy {
                name: "Копия".into(),
                network: NetworkId::random(),
                credentials: CredentialCopy::Clear,
            },
        ),
        ErrorCode::NotFound,
    );
    assert_eq!(c, before);
}

#[test]
fn profile_same_computer_defaults_clear_account_and_preserve_default() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let pc = computer(&mut c, n, "ПК", 1);
    let p = c.create_profile(rdp(&c, pc)).unwrap();
    c.acknowledge_profile(p).unwrap();
    let q = c
        .duplicate_profile(
            p,
            ProfileCopy {
                name: "Копия".into(),
                placement: ProfilePlacement::SameComputer,
                credentials: CredentialCopy::Clear,
                make_default: false,
            },
        )
        .unwrap();
    assert_eq!(c.profile(q).unwrap().data().account, None);
    assert_eq!(
        c.profile(q).unwrap().data().target,
        c.profile(p).unwrap().data().target
    );
    assert_eq!(
        c.profile(q).unwrap().recipient_review(),
        RecipientReview::Required
    );
    assert_eq!(c.default_profile(pc).unwrap().unwrap().id(), p);
    let r = c
        .duplicate_profile(
            p,
            ProfileCopy {
                name: "Иная".into(),
                placement: ProfilePlacement::SameComputer,
                credentials: CredentialCopy::RetainReferencesRequiringAuthorization,
                make_default: true,
            },
        )
        .unwrap();
    assert_eq!(
        c.profile(r).unwrap().data().account,
        c.profile(p).unwrap().data().account
    );
    assert_eq!(c.default_profile(pc).unwrap().unwrap().id(), r);
}

#[test]
fn cross_computer_profile_copy_requires_explicit_destination_address_and_account() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let a = computer(&mut c, n, "A", 1);
    let b = computer(&mut c, n, "B", 2);
    let p = c.create_profile(rdp(&c, a)).unwrap();
    let target_address = c.computer(b).unwrap().data().addresses[0].id;
    let target_account = c.computer(b).unwrap().data().accounts[0].id;
    let original = c.profile(p).unwrap().clone();
    let q = c
        .duplicate_profile(
            p,
            ProfileCopy {
                name: "На B".into(),
                placement: ProfilePlacement::OtherComputer {
                    computer: b,
                    target: TargetRemap::Address(target_address),
                    account: AccountRemap::Use(target_account),
                },
                credentials: CredentialCopy::RetainReferencesRequiringAuthorization,
                make_default: false,
            },
        )
        .unwrap();
    let copy = c.profile(q).unwrap();
    assert_eq!(copy.data().computer, b);
    assert_eq!(copy.data().target.address(), Some(target_address));
    assert_eq!(copy.data().account, Some(target_account));
    assert_eq!(copy.recipient_review(), RecipientReview::Required);
    assert_eq!(c.default_profile(b).unwrap().unwrap().id(), q);
    assert_eq!(c.profile(p).unwrap(), &original);
}

#[test]
fn cross_copy_rejects_source_child_ids_and_unapproved_account_reuse_atomically() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let a = computer(&mut c, n, "A", 1);
    let b = computer(&mut c, n, "B", 2);
    let p = c.create_profile(rdp(&c, a)).unwrap();
    let source = c.computer(a).unwrap().data();
    let addr_a = source.addresses[0].id;
    let account_a = source.accounts[0].id;
    let dest = c.computer(b).unwrap().data();
    let addr_b = dest.addresses[0].id;
    let account_b = dest.accounts[0].id;
    let before = c.clone();
    for (address, account, policy, expected) in [
        (
            addr_a,
            AccountRemap::Clear,
            CredentialCopy::Clear,
            ErrorCode::ForeignReference,
        ),
        (
            addr_b,
            AccountRemap::Use(account_a),
            CredentialCopy::RetainReferencesRequiringAuthorization,
            ErrorCode::ForeignReference,
        ),
        (
            addr_b,
            AccountRemap::Use(account_b),
            CredentialCopy::Clear,
            ErrorCode::ExplicitRemapRequired,
        ),
    ] {
        assert_code(
            c.duplicate_profile(
                p,
                ProfileCopy {
                    name: "Копия".into(),
                    placement: ProfilePlacement::OtherComputer {
                        computer: b,
                        target: TargetRemap::Address(address),
                        account,
                    },
                    credentials: policy,
                    make_default: false,
                },
            ),
            expected,
        );
        assert_eq!(c, before);
    }
    let q = c
        .duplicate_profile(
            p,
            ProfileCopy {
                name: "Без аккаунта".into(),
                placement: ProfilePlacement::OtherComputer {
                    computer: b,
                    target: TargetRemap::Address(addr_b),
                    account: AccountRemap::Clear,
                },
                credentials: CredentialCopy::Clear,
                make_default: false,
            },
        )
        .unwrap();
    assert_eq!(c.profile(q).unwrap().data().account, None);
}

#[test]
fn standalone_target_copy_requires_explicit_same_protocol_target() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let a = computer(&mut c, n, "A", 1);
    let b = computer(&mut c, n, "B", 2);
    let p = c
        .create_profile(ProfileDraft {
            name: "Web".into(),
            computer: a,
            target: ProfileTarget::Web {
                url: WebUrl::parse("https://a.example").unwrap(),
            },
            account: None,
        })
        .unwrap();
    let before = c.clone();
    assert_code(
        c.duplicate_profile(
            p,
            ProfileCopy {
                name: "Копия".into(),
                placement: ProfilePlacement::OtherComputer {
                    computer: b,
                    target: TargetRemap::Standalone(ProfileTarget::TwinDesk {
                        peer: "synthetic".into(),
                    }),
                    account: AccountRemap::Clear,
                },
                credentials: CredentialCopy::Clear,
                make_default: false,
            },
        ),
        ErrorCode::ExplicitRemapRequired,
    );
    assert_eq!(c, before);
    let target = ProfileTarget::Web {
        url: WebUrl::parse("https://b.example").unwrap(),
    };
    let q = c
        .duplicate_profile(
            p,
            ProfileCopy {
                name: "Web B".into(),
                placement: ProfilePlacement::OtherComputer {
                    computer: b,
                    target: TargetRemap::Standalone(target.clone()),
                    account: AccountRemap::Clear,
                },
                credentials: CredentialCopy::Clear,
                make_default: false,
            },
        )
        .unwrap();
    assert_eq!(c.profile(q).unwrap().data().target, target);
}
