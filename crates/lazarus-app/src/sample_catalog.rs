//! Synthetic catalog for tests. Never resolved or connected to, not shipped in the application.
use lazarus_core::*;

pub fn catalog() -> Result<Catalog> {
    let mut catalog = Catalog::default();
    let office = catalog.create_network(NetworkDraft {
        name: "Демо · Офис".into(),
        description: "Учебная сеть рабочих станций".into(),
        subnets: vec![Cidr::parse("192.0.2.0/24")?],
        ..Default::default()
    })?;
    let lab = catalog.create_network(NetworkDraft {
        name: "Демо · Лаборатория".into(),
        description: "Учебная сеть серверов · IPv4 и IPv6".into(),
        subnets: vec![
            Cidr::parse("198.51.100.0/24")?,
            Cidr::parse("2001:db8::/32")?,
        ],
        ..Default::default()
    })?;
    catalog.create_network(NetworkDraft {
        name: "Демо · Резерв".into(),
        description: "Пустая учебная сеть".into(),
        subnets: vec![Cidr::parse("203.0.113.0/24")?],
        ..Default::default()
    })?;

    for (name, network, os, hosts, favorite, notes, protocol) in [
        (
            "Атлас",
            office,
            OperatingSystem::Windows,
            vec!["atlas.example", "192.0.2.10"],
            true,
            "Рабочая станция дизайнера",
            "RDP",
        ),
        (
            "Бухгалтерия — рабочая станция с длинным учебным названием",
            office,
            OperatingSystem::Windows,
            vec!["192.0.2.20"],
            false,
            "Только искусственные данные",
            "RDP",
        ),
        (
            "Архив",
            lab,
            OperatingSystem::Linux,
            vec!["archive.example", "2001:db8::10"],
            true,
            "Документы и резервные копии",
            "SSH",
        ),
        (
            "Веб-панель",
            lab,
            OperatingSystem::Linux,
            vec!["198.51.100.30"],
            false,
            "Учебная панель наблюдения",
            "Web",
        ),
        (
            "Макет macOS",
            office,
            OperatingSystem::MacOs,
            vec!["studio.example"],
            false,
            "Пример без профилей",
            "",
        ),
        (
            "Новый компьютер",
            lab,
            OperatingSystem::Other,
            vec![],
            false,
            "Пример без адресов и профилей",
            "",
        ),
    ] {
        let mut computer = ComputerDraft::new(name, network);
        computer.os = os;
        computer.favorite = favorite;
        computer.notes = notes.into();
        for host in hosts {
            computer
                .addresses
                .push(Address::new(Host::parse(host)?, AddressPurpose::Preferred));
        }
        let address = computer.addresses.first().map(|a| a.id);
        // Synthetic label only: exercises referenced-account protection.
        let account = if name == "Атлас" {
            let account = Account::new("Sample account", CredentialSource::Ask);
            let id = account.id;
            computer.accounts.push(account);
            Some(id)
        } else {
            None
        };
        let id = catalog.create_computer(computer)?;
        let target = match protocol {
            "RDP" => Some(ProfileTarget::Rdp {
                address: address.expect("RDP sample has an address"),
                port: Port::new(3389)?,
                settings: RdpSettings::default(),
            }),
            "SSH" => Some(ProfileTarget::Ssh {
                address: address.expect("SSH sample has an address"),
                port: Port::new(22)?,
                client: SshClient::default(),
            }),
            "Web" => Some(ProfileTarget::Web {
                url: WebUrl::parse("https://panel.example/")?,
            }),
            _ => None,
        };
        if let Some(target) = target {
            catalog.create_profile(ProfileDraft {
                name: format!("Учебный {protocol}"),
                computer: id,
                target,
                account,
            })?;
        }
    }
    Ok(catalog)
}
