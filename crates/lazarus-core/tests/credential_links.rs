mod common;
use common::*;
use lazarus_core::*;

#[test]
fn acknowledging_recipient_does_not_remove_provider_requirement() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let pc = computer(&mut c, n, "ПК", 1);
    let p = c.create_profile(rdp(&c, pc)).unwrap();
    c.acknowledge_profile(p).unwrap();
    c.acknowledge_computer(pc).unwrap();
    assert_eq!(
        c.profile(p).unwrap().recipient_review(),
        RecipientReview::Acknowledged
    );
    let issues = c.profile_diagnostics(p).unwrap();
    assert!(!issues.contains(&Diagnostic::RecipientReviewRequired));
    assert!(issues.contains(&Diagnostic::ExternalCredentialProviderRequired));
    // No provider exists here and there is no domain authorization token.
}

#[test]
fn renaming_does_not_reset_binding_but_endpoint_port_protocol_and_account_do() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let pc = computer(&mut c, n, "ПК", 1);
    let p = c.create_profile(rdp(&c, pc)).unwrap();
    c.acknowledge_profile(p).unwrap();
    let mut profile = c.profile(p).unwrap().data().clone();
    profile.name = "Переименован".into();
    c.update_profile(p, profile).unwrap();
    assert_eq!(
        c.profile(p).unwrap().recipient_review(),
        RecipientReview::Acknowledged
    );
    let mut data = c.computer(pc).unwrap().data().clone();
    data.addresses[0].host = Host::parse("2001:db8::123").unwrap();
    c.update_computer(pc, data).unwrap();
    assert_eq!(
        c.profile(p).unwrap().recipient_review(),
        RecipientReview::Required
    );
    c.acknowledge_profile(p).unwrap();
    let mut profile = c.profile(p).unwrap().data().clone();
    if let ProfileTarget::Rdp { port, .. } = &mut profile.target {
        *port = Port::new(3390).unwrap();
    }
    c.update_profile(p, profile).unwrap();
    assert_eq!(
        c.profile(p).unwrap().recipient_review(),
        RecipientReview::Required
    );
    c.acknowledge_profile(p).unwrap();
    let mut profile = c.profile(p).unwrap().data().clone();
    profile.target = ProfileTarget::Ssh {
        address: profile.target.address().unwrap(),
        port: Port::new(3390).unwrap(),
        client: SshClient::OpenSsh,
    };
    c.update_profile(p, profile).unwrap();
    assert_eq!(
        c.profile(p).unwrap().recipient_review(),
        RecipientReview::Required
    );
    c.acknowledge_profile(p).unwrap();
    let mut data = c.computer(pc).unwrap().data().clone();
    data.accounts[0].source = CredentialSource::WindowsExisting(LocalBindingId::random());
    c.update_computer(pc, data).unwrap();
    assert_eq!(
        c.profile(p).unwrap().recipient_review(),
        RecipientReview::Required
    );
    c.acknowledge_profile(p).unwrap();
    let mut profile = c.profile(p).unwrap().data().clone();
    profile.account = None;
    c.update_profile(p, profile).unwrap();
    assert_eq!(
        c.profile(p).unwrap().recipient_review(),
        RecipientReview::Required
    );
}

#[test]
fn computer_network_mac_address_changes_invalidate_review_but_favorite_does_not() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let other = network(&mut c, "Другая");
    let pc = computer(&mut c, n, "ПК", 1);
    let p = c.create_profile(rdp(&c, pc)).unwrap();
    c.acknowledge_profile(p).unwrap();
    c.acknowledge_computer(pc).unwrap();
    let mut data = c.computer(pc).unwrap().data().clone();
    data.favorite = true;
    c.update_computer(pc, data).unwrap();
    assert_eq!(
        c.computer(pc).unwrap().recipient_review(),
        RecipientReview::Acknowledged
    );
    assert_eq!(
        c.profile(p).unwrap().recipient_review(),
        RecipientReview::Acknowledged
    );
    let mut data = c.computer(pc).unwrap().data().clone();
    data.network = other;
    c.update_computer(pc, data).unwrap();
    assert_eq!(
        c.computer(pc).unwrap().recipient_review(),
        RecipientReview::Required
    );
    assert_eq!(
        c.profile(p).unwrap().recipient_review(),
        RecipientReview::Required
    );
    c.acknowledge_computer(pc).unwrap();
    let mut data = c.computer(pc).unwrap().data().clone();
    data.mac = None;
    c.update_computer(pc, data).unwrap();
    assert_eq!(
        c.computer(pc).unwrap().recipient_review(),
        RecipientReview::Required
    );
}

#[test]
fn relay_and_router_endpoint_changes_reset_review_and_never_authorize_secrets() {
    for kind in [
        WakeKind::linux_relay(Endpoint {
            host: Host::parse("relay").unwrap(),
            port: Port::new(22).unwrap(),
        }),
        WakeKind::Keenetic {
            endpoint: Endpoint {
                host: Host::parse("2001:db8::1").unwrap(),
                port: Port::new(443).unwrap(),
            },
            transport: RouterTransport::Https,
        },
    ] {
        let mut c = Catalog::default();
        let n = network(&mut c, "Сеть");
        let mut data = c.network(n).unwrap().data().clone();
        let mut m = WakeMethod::new("Метод", kind);
        let id = m.id;
        m.credentials = CredentialSource::PortableVault(CredentialId::random());
        data.wake_methods.push(m);
        c.update_network(n, data).unwrap();
        c.acknowledge_wake_method(n, id).unwrap();
        assert!(
            c.wake_diagnostics(n, id)
                .unwrap()
                .contains(&Diagnostic::ExternalCredentialProviderRequired)
        );
        for change_port in [false, true] {
            let mut data = c.network(n).unwrap().data().clone();
            match &mut data.wake_methods[0].kind {
                WakeKind::LinuxSshRelay { endpoint, .. } | WakeKind::Keenetic { endpoint, .. } => {
                    if change_port {
                        endpoint.port = Port::new(2222).unwrap();
                    } else {
                        endpoint.host = Host::parse("2001:db8::99").unwrap();
                    }
                }
                _ => unreachable!(),
            }
            c.update_network(n, data).unwrap();
            assert_eq!(
                c.network(n).unwrap().data().wake_methods[0].recipient_review(),
                RecipientReview::Required
            );
            c.acknowledge_wake_method(n, id).unwrap();
        }
        let mut data = c.network(n).unwrap().data().clone();
        data.wake_methods[0].credentials = CredentialSource::Ask;
        c.update_network(n, data).unwrap();
        assert_eq!(
            c.network(n).unwrap().data().wake_methods[0].recipient_review(),
            RecipientReview::Required
        );
    }
}

#[test]
fn wake_route_change_resets_review_and_copy_cannot_smuggle_acknowledgement() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let mut data = c.network(n).unwrap().data().clone();
    let method = ssh_wake();
    let id = method.id;
    data.wake_methods.push(method);
    c.update_network(n, data).unwrap();
    c.acknowledge_wake_method(n, id).unwrap();
    let mut data = c.network(n).unwrap().data().clone();
    data.name = "Переименована".into();
    c.update_network(n, data).unwrap();
    assert_eq!(
        c.network(n).unwrap().data().wake_methods[0].recipient_review(),
        RecipientReview::Acknowledged
    );
    let mut data = c.network(n).unwrap().data().clone();
    data.subnets.push(Cidr::parse("2001:db8::/64").unwrap());
    c.update_network(n, data).unwrap();
    assert_eq!(
        c.network(n).unwrap().data().wake_methods[0].recipient_review(),
        RecipientReview::Required
    );
    c.acknowledge_wake_method(n, id).unwrap();
    let mut data = c.network(n).unwrap().data().clone();
    data.wake_methods[0].id = WakeMethodId::random();
    c.update_network(n, data).unwrap();
    assert_eq!(
        c.network(n).unwrap().data().wake_methods[0].recipient_review(),
        RecipientReview::Required
    );
}

#[test]
fn web_target_change_and_same_host_different_path_require_review() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let pc = computer(&mut c, n, "ПК", 1);
    let p = c
        .create_profile(ProfileDraft {
            name: "Web".into(),
            computer: pc,
            target: ProfileTarget::Web {
                url: WebUrl::parse("https://node.example/a").unwrap(),
            },
            account: None,
        })
        .unwrap();
    c.acknowledge_profile(p).unwrap();
    let mut data = c.profile(p).unwrap().data().clone();
    data.target = ProfileTarget::Web {
        url: WebUrl::parse("https://node.example/b").unwrap(),
    };
    c.update_profile(p, data).unwrap();
    assert_eq!(
        c.profile(p).unwrap().recipient_review(),
        RecipientReview::Required
    );
}
