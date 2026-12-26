use lazarus_core::*;
use uuid::Uuid;

#[test]
fn hosts_support_ipv4_ipv6_scopes_short_local_dns_and_canonical_forms() {
    for (input, expected) in [
        ("192.0.2.10", "192.0.2.10"),
        ("[2001:0db8::1]", "2001:db8::1"),
        ("2001:db8::2", "2001:db8::2"),
        ("[fe80::1%12]", "fe80::1%12"),
        ("fe80::1%Ethernet", "fe80::1%Ethernet"),
        ("WORKSTATION", "workstation"),
        ("node.example.", "node.example"),
        ("xn--e1afmkfd.example", "xn--e1afmkfd.example"),
    ] {
        assert_eq!(Host::parse(input).unwrap().as_str(), expected);
    }
}
#[test]
fn hosts_reject_uri_shell_fragments_invalid_ip_and_ambiguous_numeric_forms() {
    for input in [
        "",
        " node",
        "node ",
        "https://node",
        "node:22",
        "user@node",
        "node/path",
        "node;whoami",
        "node\n",
        "-node",
        "node-",
        "a..b",
        "999.0.0.1",
        "127.1",
        "12345",
        "[node]",
        "fe80::1%",
        "a_b",
        "node?x",
        "node#x",
    ] {
        assert!(Host::parse(input).is_err(), "{input:?}");
    }
}
#[test]
fn cidr_validates_both_families_and_canonicalizes_network_bits() {
    assert_eq!(
        Cidr::parse("192.0.2.129/24").unwrap().to_string(),
        "192.0.2.0/24"
    );
    let v6 = Cidr::parse("2001:db8::123/64").unwrap();
    assert_eq!(v6.to_string(), "2001:db8::/64");
    assert!(v6.contains("2001:db8::99".parse().unwrap()));
    for invalid in ["192.0.2.1/33", "2001:db8::/129", "node/24", "192.0.2.1"] {
        assert!(Cidr::parse(invalid).is_err());
    }
}
#[test]
fn mac_normalization_rejects_zero_broadcast_multicast_or_mixed_separators() {
    assert_eq!(
        MacAddress::parse("02-AB-CD-00-00-01").unwrap().to_string(),
        "02:AB:CD:00:00:01"
    );
    for input in [
        "00:00:00:00:00:00",
        "FF:FF:FF:FF:FF:FF",
        "01:00:00:00:00:01",
        "2:00:00:00:00:01",
        "02-00:00:00:00:01",
        "02:00:00:00:00",
        "02:00:00:00:00:GG",
        "02:00:00:00:00:+1",
        "+2:00:00:00:00:01",
    ] {
        assert!(MacAddress::parse(input).is_err());
    }
}
#[test]
fn web_urls_are_explicit_http_https_without_userinfo_or_parser_fixups() {
    for input in [
        "https://node.example/path",
        "http://node",
        "https://[2001:db8::1]:8443/path",
    ] {
        assert!(WebUrl::parse(input).is_ok());
    }
    for input in [
        "javascript:alert(1)",
        "file:///c:/x",
        "ssh://node",
        "//node",
        "https:///node",
        "https://user:synthetic@node.example/",
        "https://@node.example",
        "https://node:0/",
        " https://node",
        "https://node/\n",
        "https:\\node",
    ] {
        assert!(WebUrl::parse(input).is_err(), "{input:?}");
    }
}
#[test]
fn url_debug_and_errors_never_echo_raw_untrusted_value() {
    let sample = "synthetic-sensitive-value";
    let url = WebUrl::parse(&format!("https://node.example/?opaque={sample}")).unwrap();
    assert!(!format!("{url:?}").contains(sample));
    let error = WebUrl::parse(&format!("file:///{sample}")).unwrap_err();
    assert!(!format!("{error:?} {error}").contains(sample));
}
#[test]
fn nil_max_uuid_and_zero_port_are_rejected() {
    assert!(NetworkId::from_uuid(Uuid::nil()).is_err());
    assert!(NetworkId::from_uuid(Uuid::max()).is_err());
    assert!("not-an-id".parse::<ComputerId>().is_err());
    let id = NetworkId::random();
    assert_eq!(id.as_uuid().get_version_num(), 4);
    assert_eq!(id.to_string().parse::<NetworkId>().unwrap(), id);
    assert!(Port::new(0).is_err());
    assert_eq!(Port::new(65535).unwrap().get(), 65535);
}
