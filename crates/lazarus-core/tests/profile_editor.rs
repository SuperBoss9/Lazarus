mod common;
use common::*;
use lazarus_core::*;

#[test]
fn all_profile_settings_roundtrip_and_default_deletion_are_atomic() {
    let mut c = Catalog::default();
    let n = network(&mut c, "Synthetic");
    let owner = computer(&mut c, n, "Synthetic PC", 30);
    let address = c.computer(owner).unwrap().data().addresses[0].id;
    let mut ids = Vec::new();
    for display in [
        DisplayMode::Fullscreen,
        DisplayMode::WindowedAuto {
            dynamic_resolution: false,
        },
        DisplayMode::WindowedAuto {
            dynamic_resolution: true,
        },
        DisplayMode::Windowed {
            width: 1280,
            height: 720,
            dynamic_resolution: true,
        },
        DisplayMode::AllMonitors,
        DisplayMode::SelectedMonitors(vec!["Left".into(), "Right".into()]),
    ] {
        let mut draft = rdp(&c, owner);
        draft.target = ProfileTarget::Rdp {
            address,
            port: Port::new(3390).unwrap(),
            settings: RdpSettings {
                display,
                smart_sizing: true,
                slow_link: true,
                audio: true,
                clipboard: true,
                printers: true,
                drives: true,
                smart_cards: true,
                auth: RdpAuth::Ask,
            },
        };
        let id = c.create_profile(draft.clone()).unwrap();
        assert_eq!(c.profile(id).unwrap().data(), &draft);
        ids.push(id);
    }
    for client in [
        BrowserPreference::DefaultBrowser,
        BrowserPreference::SelectedBrowser,
        BrowserPreference::AppWindow,
        BrowserPreference::NativeViewerUnverified,
    ] {
        let target = ProfileTarget::TailRemote {
            url: WebUrl::parse("https://remote.example/").unwrap(),
            client,
        };
        let draft = ProfileDraft {
            name: "TailRemote".into(),
            computer: owner,
            target,
            account: None,
        };
        let id = c.create_profile(draft.clone()).unwrap();
        assert_eq!(c.profile(id).unwrap().data(), &draft);
    }
    c.set_default(owner, ids[0]).unwrap();
    let before = c.clone();
    assert_code(c.delete_profile(ids[0], None), ErrorCode::InvalidDefault);
    assert_eq!(c, before);
    c.delete_profile(ids[0], Some(ids[1])).unwrap();
    assert_eq!(
        c.computer(owner).unwrap().data().default_profile,
        Some(ids[1])
    );
    let mut invalid = rdp(&c, owner);
    invalid.target = ProfileTarget::Rdp {
        address,
        port: Port::new(3389).unwrap(),
        settings: RdpSettings {
            display: DisplayMode::Windowed {
                width: 319,
                height: 720,
                dynamic_resolution: false,
            },
            ..Default::default()
        },
    };
    let before = c.clone();
    assert_code(c.update_profile(ids[1], invalid), ErrorCode::OutOfRange);
    assert_eq!(c, before);
}
