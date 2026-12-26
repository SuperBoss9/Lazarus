mod common;
use common::*;
use lazarus_core::*;

#[test]
fn queries_filter_unicode_names_network_notes_ip_dns_favorites_without_mutation() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Лаборатория");
    let other = network(&mut c, "Офис");
    let a = computer(&mut c, n, "Сервер", 1);
    let b = computer(&mut c, other, "Рабочий", 2);
    let mut data = c.computer(a).unwrap().data().clone();
    data.favorite = true;
    data.notes = "Резервный компьютер".into();
    data.addresses.push(Address::new(
        Host::parse("2001:db8::7").unwrap(),
        AddressPurpose::Remote,
    ));
    c.update_computer(a, data).unwrap();
    let before = c.clone();
    for text in ["СЕРВЕР", "Лаборатория", "РЕЗЕРВНЫЙ", "2001:db8::7"] {
        let result = c.query_computers(&ComputerQuery {
            search: text.into(),
            ..Default::default()
        });
        assert_eq!(result.iter().map(|c| c.id()).collect::<Vec<_>>(), vec![a]);
    }
    assert_eq!(
        c.query_computers(&ComputerQuery {
            search: "node.example".into(),
            ..Default::default()
        })
        .len(),
        2
    );
    assert_eq!(
        c.query_computers(&ComputerQuery {
            network: Some(other),
            ..Default::default()
        })[0]
            .id(),
        b
    );
    assert_eq!(
        c.query_computers(&ComputerQuery {
            favorites_only: true,
            ..Default::default()
        })[0]
            .id(),
        a
    );
    assert!(
        c.query_computers(&ComputerQuery {
            search: "ничего".into(),
            ..Default::default()
        })
        .is_empty()
    );
    assert_eq!(c, before);
}

#[test]
fn sorting_is_deterministic_with_id_tiebreak_and_favorite_network_modes() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Z");
    let other = network(&mut c, "A");
    let b = computer(&mut c, n, "Same", 2);
    let a = computer(&mut c, other, "same", 1);
    let query = ComputerQuery::default();
    assert_eq!(
        c.query_computers(&query)
            .iter()
            .map(|c| c.id())
            .collect::<Vec<_>>(),
        vec![a, b]
    );
    let mut data = c.computer(b).unwrap().data().clone();
    data.favorite = true;
    c.update_computer(b, data).unwrap();
    assert_eq!(
        c.query_computers(&ComputerQuery {
            sort: ComputerSort::FavoriteFirst,
            ..Default::default()
        })[0]
            .id(),
        b
    );
    assert_eq!(
        c.query_computers(&ComputerQuery {
            sort: ComputerSort::Network,
            ..Default::default()
        })[0]
            .id(),
        a
    );
}

#[test]
fn overlapping_subnets_duplicate_addresses_are_diagnostics_not_errors() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Сеть");
    let mut data = c.network(n).unwrap().data().clone();
    data.subnets = vec![
        Cidr::parse("192.0.2.0/24").unwrap(),
        Cidr::parse("192.0.2.0/25").unwrap(),
        Cidr::parse("2001:db8::/64").unwrap(),
    ];
    data.locality.push(LocalityCriterion::Route(
        Cidr::parse("192.0.2.0/24").unwrap(),
    ));
    c.update_network(n, data).unwrap();
    assert_eq!(
        c.network_diagnostics(n).unwrap(),
        vec![Diagnostic::OverlappingSubnets]
    );
    let pc = computer(&mut c, n, "ПК", 1);
    let mut data = c.computer(pc).unwrap().data().clone();
    data.addresses.push(Address::new(
        data.addresses[0].host.clone(),
        AddressPurpose::Remote,
    ));
    c.update_computer(pc, data).unwrap();
    assert!(
        c.computer_diagnostics(pc)
            .unwrap()
            .contains(&Diagnostic::DuplicateAddresses)
    );
}
