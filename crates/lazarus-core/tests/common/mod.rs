#![allow(dead_code)]
use lazarus_core::*;
use uuid::Uuid;

pub fn network(c: &mut Catalog, name: &str) -> NetworkId {
    c.create_network(NetworkDraft {
        name: name.into(),
        ..Default::default()
    })
    .unwrap()
}

pub fn computer(c: &mut Catalog, network: NetworkId, name: &str, n: u128) -> ComputerId {
    let id = ComputerId::from_uuid(Uuid::from_u128(n)).unwrap();
    let mut data = ComputerDraft::new(name, network);
    data.addresses.push(Address {
        id: AddressId::from_uuid(Uuid::from_u128(n + 1000)).unwrap(),
        host: Host::parse("node.example").unwrap(),
        purpose: AddressPurpose::Preferred,
        title: String::new(),
    });
    data.accounts.push(Account {
        id: AccountId::from_uuid(Uuid::from_u128(n + 2000)).unwrap(),
        label: "Администратор".into(),
        username: String::new(),
        domain: String::new(),
        source: CredentialSource::PortableVault(
            CredentialId::from_uuid(Uuid::from_u128(9000)).unwrap(),
        ),
    });
    data.mac = Some(MacAddress::parse("02:00:00:00:00:01").unwrap());
    c.insert_computer(id, data).unwrap();
    id
}

pub fn rdp(c: &Catalog, computer: ComputerId) -> ProfileDraft {
    let data = c.computer(computer).unwrap().data();
    ProfileDraft {
        name: "RDP".into(),
        computer,
        target: ProfileTarget::Rdp {
            address: data.addresses[0].id,
            port: Port::new(3389).unwrap(),
            settings: RdpSettings::default(),
        },
        account: Some(data.accounts[0].id),
    }
}

pub fn ssh_wake() -> WakeMethod {
    WakeMethod::new(
        "Relay",
        WakeKind::linux_relay(Endpoint {
            host: Host::parse("relay.example").unwrap(),
            port: Port::new(22).unwrap(),
        }),
    )
}

pub fn assert_code<T: std::fmt::Debug>(result: Result<T>, code: ErrorCode) {
    assert_eq!(result.unwrap_err().code, code);
}
