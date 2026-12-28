//! Detached Catalog session: all profile commands use core, published with the computer.
use crate::{AppWindow, browser::Browser};
use lazarus_core::*;
use slint::{ComponentHandle, Model, ModelRc, VecModel};
use std::{cell::RefCell, rc::Rc};

#[derive(Default)]
pub(crate) struct Session {
    pub catalog: Catalog,
    pub owner: Option<ComputerId>,
}

pub(crate) fn refresh(w: &AppWindow, s: &Session) {
    let profiles = s
        .owner
        .and_then(|id| s.catalog.profiles_for(id).ok())
        .unwrap_or_default();
    let default = s
        .owner
        .and_then(|id| s.catalog.computer(id).ok())
        .and_then(|c| c.data().default_profile);
    w.set_computer_profiles(ModelRc::new(VecModel::from(
        profiles
            .iter()
            .map(|p| crate::ProfileItem {
                key: p.id().to_string().into(),
                name: p.data().name.clone().into(),
                protocol: match p.data().target {
                    ProfileTarget::Rdp { .. } => "RDP",
                    ProfileTarget::Ssh { .. } => "SSH",
                    ProfileTarget::Web { .. } => "Web",
                    ProfileTarget::TailRemote { .. } => "TailRemote",
                    ProfileTarget::TwinDesk { .. } => "TwinDesk",
                }
                .into(),
                is_default: default == Some(p.id()),
            })
            .collect::<Vec<_>>(),
    )));
    let addresses = w.get_computer_addresses();
    for i in 0..addresses.row_count() {
        let mut row = addresses.row_data(i).expect("row");
        row.usage = profiles
            .iter()
            .filter(|p| {
                p.data()
                    .target
                    .address()
                    .is_some_and(|id| id.to_string() == row.key.as_str())
            })
            .map(|p| p.data().name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
            .into();
        addresses.set_row_data(i, row);
    }
    let accounts = w.get_computer_accounts();
    for i in 0..accounts.row_count() {
        let mut row = accounts.row_data(i).expect("row");
        row.usage = profiles
            .iter()
            .filter(|p| {
                p.data()
                    .account
                    .is_some_and(|id| id.to_string() == row.key.as_str())
            })
            .map(|p| p.data().name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
            .into();
        accounts.set_row_data(i, row);
    }
}

fn range(field: &'static str) -> DomainError {
    DomainError {
        code: ErrorCode::OutOfRange,
        field,
        object: None,
        related: Vec::new(),
    }
}

fn session_owner(s: &Session) -> Result<ComputerId> {
    s.owner.ok_or_else(|| range("profile.computer"))
}

fn selected_network(w: &AppWindow, choices: &Rc<RefCell<Vec<NetworkId>>>) -> Result<NetworkId> {
    usize::try_from(w.get_computer_network_index())
        .ok()
        .and_then(|i| choices.borrow().get(i).copied())
        .ok_or_else(|| range("computer.network"))
}

fn prepare_session(
    w: &AppWindow,
    s: &mut Session,
    base: &[Account],
    choices: &Rc<RefCell<Vec<NetworkId>>>,
) -> Result<ComputerId> {
    let network = selected_network(w, choices)?;
    crate::computer_editor::sync_draft(w, s, base, network)?;
    session_owner(s)
}

fn show_error(w: &AppWindow, language: crate::localization::Language, error: &DomainError) {
    w.set_editor_error(crate::computer_editor::error(language, error).into());
    w.set_editor_focus_field(focus_field(error.field));
}
fn number(value: &str, field: &'static str) -> Result<u32> {
    value.trim().parse().map_err(|_| range(field))
}

fn read(w: &AppWindow, s: &Session) -> Result<ProfileDraft> {
    let computer = s.owner.ok_or_else(|| range("profile.computer"))?;
    let d = s.catalog.computer(computer)?.data();
    let address = || {
        usize::try_from(w.get_profile_address())
            .ok()
            .and_then(|i| d.addresses.get(i))
            .map(|a| a.id)
            .ok_or_else(|| range("profile.address"))
    };
    let port = || {
        Port::new(
            u16::try_from(number(&w.get_profile_port(), "profile.port")?)
                .map_err(|_| range("profile.port"))?,
        )
    };
    let target = match w.get_profile_protocol() {
        0 => ProfileTarget::Rdp {
            address: address()?,
            port: port()?,
            settings: RdpSettings {
                display: match w.get_profile_display() {
                    0 => DisplayMode::Fullscreen,
                    1 if w.get_profile_auto_size() => DisplayMode::WindowedAuto {
                        dynamic_resolution: w.get_profile_dynamic(),
                    },
                    1 => DisplayMode::Windowed {
                        width: number(&w.get_profile_width(), "rdp.window_size")?,
                        height: number(&w.get_profile_height(), "rdp.window_size")?,
                        dynamic_resolution: w.get_profile_dynamic(),
                    },
                    2 => DisplayMode::AllMonitors,
                    _ => DisplayMode::SelectedMonitors(
                        w.get_profile_monitors()
                            .lines()
                            .map(str::to_owned)
                            .collect(),
                    ),
                },
                smart_sizing: w.get_profile_display() == 1 && w.get_profile_smart_sizing(),
                slow_link: w.get_profile_slow(),
                audio: w.get_profile_audio(),
                clipboard: w.get_profile_clipboard(),
                printers: w.get_profile_printers(),
                drives: w.get_profile_drives(),
                smart_cards: w.get_profile_smart_cards(),
                auth: match w.get_profile_auth() {
                    0 => RdpAuth::WindowsSaved,
                    2 => RdpAuth::LazarusSaved,
                    _ => RdpAuth::Ask,
                },
            },
        },
        1 => ProfileTarget::Ssh {
            address: address()?,
            port: port()?,
            client: SshClient::from_profile_index(w.get_profile_client()),
        },
        2 => ProfileTarget::Web {
            url: WebUrl::parse(&w.get_profile_url())?,
        },
        3 => ProfileTarget::TailRemote {
            url: WebUrl::parse(&w.get_profile_url())?,
            client: match w.get_profile_client() {
                0 => BrowserPreference::DefaultBrowser,
                1 => BrowserPreference::SelectedBrowser,
                2 => BrowserPreference::AppWindow,
                _ => BrowserPreference::NativeViewerUnverified,
            },
        },
        _ => ProfileTarget::TwinDesk {
            peer: w.get_profile_peer().to_string(),
        },
    };
    let account = if w.get_profile_account() == 0 {
        None
    } else {
        Some(
            d.accounts
                .get(
                    usize::try_from(w.get_profile_account() - 1)
                        .map_err(|_| range("profile.account"))?,
                )
                .ok_or_else(|| range("profile.account"))?
                .id,
        )
    };
    Ok(ProfileDraft {
        name: w.get_profile_name().to_string(),
        computer,
        account,
        target,
    })
}

fn load(w: &AppWindow, s: &Session, id: Option<ProfileId>, none_label: &str) -> Result<()> {
    let d = s.catalog.computer(session_owner(s)?)?.data();
    w.set_profile_addresses(ModelRc::new(VecModel::from(
        d.addresses
            .iter()
            .map(|a| {
                let title = a.display_name();
                if title.is_empty() {
                    a.host.to_string().into()
                } else {
                    format!("{title} · {}", a.host).into()
                }
            })
            .collect::<Vec<_>>(),
    )));
    w.set_profile_accounts(ModelRc::new(VecModel::from(
        std::iter::once(none_label.into())
            .chain(d.accounts.iter().map(|a| a.label.clone().into()))
            .collect::<Vec<_>>(),
    )));
    w.set_profile_key(id.map(|id| id.to_string()).unwrap_or_default().into());
    w.set_profile_copy_key("".into());
    w.set_profile_name("".into());
    w.set_profile_protocol(0);
    w.set_profile_address(0);
    w.set_profile_account(0);
    w.set_profile_port("3389".into());
    w.set_profile_url("".into());
    w.set_profile_peer("".into());
    w.set_profile_client(0);
    w.set_profile_display(0);
    w.set_profile_auto_size(true);
    w.set_profile_dynamic(false);
    w.set_profile_width("1280".into());
    w.set_profile_height("720".into());
    w.set_profile_monitors("".into());
    w.set_profile_smart_sizing(false);
    w.set_profile_slow(false);
    w.set_profile_audio(false);
    w.set_profile_clipboard(false);
    w.set_profile_printers(false);
    w.set_profile_drives(false);
    w.set_profile_smart_cards(false);
    w.set_profile_auth(1);
    if let Some(id) = id {
        let p = s.catalog.profile(id).expect("selected profile").data();
        w.set_profile_name(p.name.clone().into());
        w.set_profile_account(
            p.account
                .and_then(|id| d.accounts.iter().position(|a| a.id == id))
                .map_or(0, |i| i as i32 + 1),
        );
        w.set_profile_address(
            p.target
                .address()
                .and_then(|id| d.addresses.iter().position(|a| a.id == id))
                .map_or(0, |i| i as i32),
        );
        match &p.target {
            ProfileTarget::Rdp { port, settings, .. } => {
                w.set_profile_port(port.get().to_string().into());
                match &settings.display {
                    DisplayMode::Fullscreen => w.set_profile_display(0),
                    DisplayMode::WindowedAuto { dynamic_resolution } => {
                        w.set_profile_display(1);
                        w.set_profile_dynamic(*dynamic_resolution);
                    }
                    DisplayMode::Windowed {
                        width,
                        height,
                        dynamic_resolution,
                    } => {
                        w.set_profile_display(1);
                        w.set_profile_auto_size(false);
                        w.set_profile_width(width.to_string().into());
                        w.set_profile_height(height.to_string().into());
                        w.set_profile_dynamic(*dynamic_resolution);
                    }
                    DisplayMode::AllMonitors => w.set_profile_display(2),
                    DisplayMode::SelectedMonitors(labels) => {
                        w.set_profile_display(3);
                        w.set_profile_monitors(labels.join("\n").into());
                    }
                }
                w.set_profile_smart_sizing(settings.smart_sizing);
                w.set_profile_slow(settings.slow_link);
                w.set_profile_audio(settings.audio);
                w.set_profile_clipboard(settings.clipboard);
                w.set_profile_printers(settings.printers);
                w.set_profile_drives(settings.drives);
                w.set_profile_smart_cards(settings.smart_cards);
                w.set_profile_auth(match settings.auth {
                    RdpAuth::WindowsSaved => 0,
                    RdpAuth::Ask => 1,
                    RdpAuth::LazarusSaved => 2,
                });
            }
            ProfileTarget::Ssh { port, client, .. } => {
                w.set_profile_protocol(1);
                w.set_profile_port(port.get().to_string().into());
                w.set_profile_client(client.profile_index());
            }
            ProfileTarget::Web { url } => {
                w.set_profile_protocol(2);
                w.set_profile_url(url.as_str().into());
            }
            ProfileTarget::TailRemote { url, client } => {
                w.set_profile_protocol(3);
                w.set_profile_url(url.as_str().into());
                w.set_profile_client(match client {
                    BrowserPreference::DefaultBrowser => 0,
                    BrowserPreference::SelectedBrowser => 1,
                    BrowserPreference::AppWindow => 2,
                    BrowserPreference::NativeViewerUnverified => 3,
                });
            }
            ProfileTarget::TwinDesk { peer } => {
                w.set_profile_protocol(4);
                w.set_profile_peer(peer.clone().into());
            }
        }
    }
    w.set_profile_open(true);
    Ok(())
}

pub fn default_port_for(protocol: i32) -> &'static str {
    if protocol == 1 { "22" } else { "3389" }
}

pub fn adjusted_port(next_protocol: i32, current: &str) -> String {
    let next_default = default_port_for(next_protocol);
    let current = current.trim();
    if current.is_empty() || matches!(current, "3389" | "22" | "80" | "443" | "9") {
        next_default.into()
    } else {
        current.into()
    }
}

fn focus_field(field: &str) -> i32 {
    match field {
        "profile.port" | "port" => 7,
        "profile.address" => 6,
        "profile.name" | "name" => 1,
        _ => 0,
    }
}

pub(crate) fn install(
    w: &AppWindow,
    browser: &Rc<RefCell<Browser>>,
    session: &Rc<RefCell<Session>>,
    accounts: &Rc<RefCell<Vec<Account>>>,
    networks: &Rc<RefCell<Vec<NetworkId>>>,
) {
    let weak = w.as_weak();
    let data = Rc::clone(browser);
    let state = Rc::clone(session);
    let base = Rc::clone(accounts);
    let choices = Rc::clone(networks);
    // 0 add, 1 edit, 2 copy, 3 request delete, 4 confirm delete, 5 default.
    w.on_profile_action(move |kind, key| {
        let Some(w) = weak.upgrade() else { return };
        if !matches!(w.get_dialog_kind(), 6 | 7) {
            return;
        }
        let language = data.borrow().language;
        let mut s = state.borrow_mut();
        let result = (|| -> Result<()> {
            let owner = prepare_session(&w, &mut s, &base.borrow(), &choices)?;
            let id = if key.is_empty() {
                None
            } else {
                Some(key.parse::<ProfileId>()?)
            };
            if let Some(id) = id
                && s.catalog.profile(id)?.data().computer != owner
            {
                return Err(range("profile.computer"));
            }
            match kind {
                0 | 1 => load(&w, &s, id, language.tr("No linked account"))?,
                2 => {
                    let id = id.ok_or_else(|| range("profile"))?;
                    let name = format!(
                        "{}{}",
                        s.catalog.profile(id)?.data().name,
                        language.tr(" — copy")
                    );
                    load(&w, &s, Some(id), language.tr("No linked account"))?;
                    w.set_profile_key("".into());
                    w.set_profile_copy_key(id.to_string().into());
                    w.set_profile_name(name.into());
                    w.set_profile_account(0);
                }
                3 => {
                    let id = id.ok_or_else(|| range("profile"))?;
                    w.set_profile_delete_key(id.to_string().into());
                    let remaining = s
                        .catalog
                        .profiles_for(owner)?
                        .iter()
                        .filter(|p| p.id() != id)
                        .map(|p| crate::ProfileItem {
                            key: p.id().to_string().into(),
                            name: p.data().name.clone().into(),
                            ..Default::default()
                        })
                        .collect::<Vec<_>>();
                    let needs = s.catalog.computer(owner)?.data().default_profile == Some(id)
                        && !remaining.is_empty();
                    w.set_profile_replacement_required(needs);
                    w.set_profile_replacements(ModelRc::new(VecModel::from(
                        remaining.iter().map(|p| p.name.clone()).collect::<Vec<_>>(),
                    )));
                    w.set_profile_replacement_keys(ModelRc::new(VecModel::from(
                        remaining.iter().map(|p| p.key.clone()).collect::<Vec<_>>(),
                    )));
                    w.set_profile_replacement(-1);
                    w.set_profile_removal(1);
                }
                4 => {
                    let id: ProfileId = w.get_profile_delete_key().parse()?;
                    let replacement = if w.get_profile_replacement_required() {
                        Some(
                            w.get_profile_replacement_keys()
                                .row_data(
                                    usize::try_from(w.get_profile_replacement())
                                        .map_err(|_| range("replacement"))?,
                                )
                                .ok_or_else(|| range("replacement"))?
                                .parse()?,
                        )
                    } else {
                        None
                    };
                    s.catalog.delete_profile(id, replacement)?;
                    w.set_profile_removal(-1);
                    refresh(&w, &s);
                }
                5 => {
                    s.catalog
                        .set_default(owner, id.ok_or_else(|| range("profile"))?)?;
                    refresh(&w, &s);
                }
                _ => return Err(range("profile.action")),
            }
            Ok(())
        })();
        w.set_editor_error(
            result
                .err()
                .map(|e| crate::computer_editor::error(language, &e))
                .unwrap_or_default()
                .into(),
        );
    });
    let weak = w.as_weak();
    let data = Rc::clone(browser);
    let state = Rc::clone(session);
    w.on_commit_profile(move || {
        let Some(w) = weak.upgrade() else { return };
        let mut s = state.borrow_mut();
        let result = read(&w, &s).and_then(|draft| {
            if !w.get_profile_copy_key().is_empty() {
                let mut candidate = s.catalog.clone();
                let id = candidate.duplicate_profile(
                    w.get_profile_copy_key().parse()?,
                    ProfileCopy {
                        name: draft.name.clone(),
                        placement: ProfilePlacement::SameComputer,
                        credentials: CredentialCopy::Clear,
                        make_default: false,
                    },
                )?;
                candidate.update_profile(id, draft)?;
                s.catalog = candidate;
                Ok(())
            } else if w.get_profile_key().is_empty() {
                s.catalog.create_profile(draft).map(|_| ())
            } else {
                s.catalog
                    .update_profile(w.get_profile_key().parse()?, draft)
                    .map(|_| ())
            }
        });
        match result {
            Ok(()) => {
                w.set_profile_open(false);
                w.set_editor_error("".into());
                refresh(&w, &s);
            }
            Err(e) => show_error(&w, data.borrow().language, &e),
        }
    });
    let weak = w.as_weak();
    w.on_profile_protocol_changed(move |index| {
        let Some(w) = weak.upgrade() else { return };
        w.set_profile_client(0);
        if index <= 1 {
            w.set_profile_port(adjusted_port(index, &w.get_profile_port()).into());
        }
    });
    install_rdp_import(w, browser, session, accounts, networks);
}

fn reset_import_confirmation(w: &AppWindow) {
    w.set_rdp_import_needs_confirm(false);
    w.set_rdp_import_confirm(false);
}

fn install_rdp_import(
    w: &AppWindow,
    browser: &Rc<RefCell<Browser>>,
    session: &Rc<RefCell<Session>>,
    accounts: &Rc<RefCell<Vec<Account>>>,
    networks: &Rc<RefCell<Vec<NetworkId>>>,
) {
    let pending = Rc::new(RefCell::new(None::<crate::rdp_import::ImportedRdp>));
    let mru = Rc::new(RefCell::new(Vec::<crate::rdp_import::MruEntry>::new()));
    let weak = w.as_weak();
    let data = Rc::clone(browser);
    let state = Rc::clone(session);
    let base = Rc::clone(accounts);
    let choices = Rc::clone(networks);
    let pending_action = Rc::clone(&pending);
    let mru_action = Rc::clone(&mru);
    w.on_rdp_import_action(move |kind| {
        let Some(w) = weak.upgrade() else { return };
        if !matches!(w.get_dialog_kind(), 6 | 7) {
            return;
        }
        let language = data.borrow().language;
        match kind {
            0 => {
                w.set_profile_create_open(true);
                w.set_rdp_import_kind(0);
                w.set_rdp_import_status("".into());
                w.set_rdp_import_skipped("".into());
                reset_import_confirmation(&w);
            }
            1 => {
                let mut s = state.borrow_mut();
                match prepare_session(&w, &mut s, &base.borrow(), &choices)
                    .and_then(|_| load(&w, &s, None, language.tr("No linked account")))
                {
                    Ok(()) => {
                        w.set_profile_create_open(false);
                        w.set_editor_error("".into());
                    }
                    Err(e) => show_error(&w, language, &e),
                }
            }
            2 => {
                reset_import_confirmation(&w);
                let entries = crate::rdp_import::read_windows_mru();
                let computer_hosts: Vec<String> = w
                    .get_computer_addresses()
                    .iter()
                    .map(|row| row.host.to_string())
                    .collect();
                let mut ordered = entries;
                ordered.sort_by(|a, b| {
                    let a_match = crate::rdp_import::matching_address(
                        a.host.split(':').next().unwrap_or(&a.host),
                        computer_hosts.iter().map(String::as_str),
                    )
                    .is_some();
                    let b_match = crate::rdp_import::matching_address(
                        b.host.split(':').next().unwrap_or(&b.host),
                        computer_hosts.iter().map(String::as_str),
                    )
                    .is_some();
                    b_match.cmp(&a_match)
                });
                let labels: Vec<slint::SharedString> = ordered
                    .iter()
                    .map(|entry| {
                        if entry.username.is_empty() {
                            entry.host.clone().into()
                        } else {
                            format!("{} · {}", entry.host, entry.username).into()
                        }
                    })
                    .collect();
                *mru_action.borrow_mut() = ordered;
                w.set_rdp_mru_items(ModelRc::new(VecModel::from(labels)));
                w.set_rdp_mru_index(0);
                w.set_rdp_import_kind(2);
                w.set_rdp_import_status(
                    language
                        .tr("Matching addresses of this computer are listed first.")
                        .into(),
                );
            }
            3 => {
                w.set_rdp_import_kind(3);
                let Some(path) = crate::filedialog::pick_open_file("RDP files", "*.rdp") else {
                    return;
                };
                reset_import_confirmation(&w);
                match std::fs::read(&path)
                    .map_err(|e| e.to_string())
                    .and_then(|bytes| crate::rdp_import::decode_rdp_bytes(&bytes))
                {
                    Ok(text) => {
                        let imported = crate::rdp_import::parse_rdp(&text);
                        w.set_rdp_import_status(
                            format!("{}:{} ", imported.host, imported.port).into(),
                        );
                        w.set_rdp_import_skipped(imported.skipped.join(", ").into());
                        *pending_action.borrow_mut() = Some(imported);
                    }
                    Err(error) => w.set_rdp_import_status(error.into()),
                }
            }
            4 | 5 => {
                let imported = if kind == 4 {
                    let items = mru_action.borrow();
                    let index = w.get_rdp_mru_index().max(0) as usize;
                    let Some(entry) = items.get(index) else {
                        w.set_rdp_import_status(
                            language.tr("Select a Windows RDP history entry.").into(),
                        );
                        return;
                    };
                    crate::rdp_import::ImportedRdp {
                        host: entry
                            .host
                            .split(':')
                            .next()
                            .unwrap_or(&entry.host)
                            .to_owned(),
                        port: entry
                            .host
                            .rsplit_once(':')
                            .and_then(|(_, port)| port.parse().ok())
                            .unwrap_or(3389),
                        username: entry.username.clone(),
                        settings: RdpSettings {
                            auth: RdpAuth::WindowsSaved,
                            ..RdpSettings::default()
                        },
                        ..crate::rdp_import::ImportedRdp::default()
                    }
                } else {
                    let Some(imported) = pending_action.borrow().clone() else {
                        w.set_rdp_import_status(language.tr("Choose an RDP file first.").into());
                        return;
                    };
                    imported
                };
                if imported.host.trim().is_empty() {
                    w.set_rdp_import_status(language.tr("The imported address is empty.").into());
                    return;
                }
                let mut s = state.borrow_mut();
                let owner = match prepare_session(&w, &mut s, &base.borrow(), &choices) {
                    Ok(owner) => owner,
                    Err(e) => {
                        show_error(&w, language, &e);
                        return;
                    }
                };
                let mut computer = match s.catalog.computer(owner) {
                    Ok(computer) => computer.data().clone(),
                    Err(e) => {
                        show_error(&w, language, &e);
                        return;
                    }
                };
                let host = match Host::parse(imported.host.trim()) {
                    Ok(host) => host,
                    Err(_) => {
                        w.set_rdp_import_status(
                            language
                                .tr("Invalid address: enter IPv4, IPv6 or DNS without a port.")
                                .into(),
                        );
                        return;
                    }
                };
                let address_id = if let Some(existing) = computer
                    .addresses
                    .iter()
                    .find(|item| item.host.as_str().eq_ignore_ascii_case(host.as_str()))
                {
                    existing.id
                } else if w.get_rdp_import_confirm() {
                    let address = Address::new(host, AddressPurpose::Local);
                    let id = address.id;
                    computer.addresses.push(address);
                    id
                } else {
                    // The user ticks the box; it stays visible either way.
                    w.set_rdp_import_needs_confirm(true);
                    w.set_rdp_import_status(
                        language
                            .tr("The address is not on this computer. Confirm adding it.")
                            .into(),
                    );
                    return;
                };
                let mut account_id = None;
                if !imported.username.is_empty() {
                    if let Some(existing) = computer.accounts.iter().find(|account| {
                        account.username == imported.username && account.domain == imported.domain
                    }) {
                        account_id = Some(existing.id);
                    } else {
                        let mut account = Account::new(
                            if imported.username.is_empty() {
                                "RDP".into()
                            } else {
                                imported.username.clone()
                            },
                            if kind == 4 {
                                CredentialSource::WindowsExisting(LocalBindingId::random())
                            } else {
                                CredentialSource::Ask
                            },
                        );
                        account.username = imported.username.clone();
                        account.domain = imported.domain.clone();
                        account_id = Some(account.id);
                        computer.accounts.push(account.clone());
                        base.borrow_mut().push(account);
                    }
                }
                if s.catalog.update_computer(owner, computer).is_err() {
                    w.set_rdp_import_status(
                        language.tr("Could not update the computer draft.").into(),
                    );
                    return;
                }
                let port = Port::new(imported.port).unwrap_or(Port::new(3389).unwrap());
                let profile = ProfileDraft {
                    name: format!("RDP {}", imported.host),
                    computer: owner,
                    account: account_id,
                    target: ProfileTarget::Rdp {
                        address: address_id,
                        port,
                        settings: imported.settings,
                    },
                };
                if s.catalog.create_profile(profile).is_err() {
                    w.set_rdp_import_status(
                        language.tr("Could not create the RDP profile.").into(),
                    );
                    return;
                }
                refresh(&w, &s);
                if let Ok(computer) = s.catalog.computer(owner) {
                    w.set_computer_addresses(ModelRc::new(VecModel::from(
                        computer
                            .data()
                            .addresses
                            .iter()
                            .map(|a| crate::AddressItem {
                                key: a.id.as_uuid().to_string().into(),
                                host: a.host.to_string().into(),
                                purpose: match a.purpose {
                                    AddressPurpose::Preferred => 0,
                                    AddressPurpose::Local => 1,
                                    AddressPurpose::Remote => 2,
                                    AddressPurpose::Other(_) => 3,
                                },
                                label: a.display_name().into(),
                                usage: "".into(),
                            })
                            .collect::<Vec<_>>(),
                    )));
                    w.set_computer_accounts(ModelRc::new(VecModel::from(
                        computer
                            .data()
                            .accounts
                            .iter()
                            .map(|a| crate::AccountItem {
                                key: a.id.as_uuid().to_string().into(),
                                label: a.label.clone().into(),
                                username: a.username.clone().into(),
                                domain: a.domain.clone().into(),
                                source: match a.source {
                                    CredentialSource::Ask => 0,
                                    CredentialSource::WindowsExisting(_) => 1,
                                    CredentialSource::PortableVault(_) => 2,
                                },
                                usage: "".into(),
                                password: "".into(),
                                reveal: false,
                                has_secret: false,
                            })
                            .collect::<Vec<_>>(),
                    )));
                }
                w.set_profile_create_open(false);
                w.set_editor_error("".into());
            }
            _ => {}
        }
    });
    let weak = w.as_weak();
    let state = Rc::clone(session);
    w.on_export_rdp_profile(move |key| {
        if weak.upgrade().is_none() {
            return;
        }
        let s = state.borrow();
        let Ok(id) = key.parse::<ProfileId>() else {
            return;
        };
        let Ok(profile) = s.catalog.profile(id) else {
            return;
        };
        let ProfileTarget::Rdp {
            address,
            port,
            settings,
        } = &profile.data().target
        else {
            return;
        };
        let Some(owner) = s.owner else { return };
        let Ok(computer) = s.catalog.computer(owner) else {
            return;
        };
        let Some(host) = computer
            .data()
            .addresses
            .iter()
            .find(|item| item.id == *address)
            .map(|item| item.host.clone())
        else {
            return;
        };
        let account = profile.data().account.and_then(|id| {
            computer
                .data()
                .accounts
                .iter()
                .find(|account| account.id == id)
        });
        let body = crate::rdp_import::export_rdp(
            &host,
            *port,
            settings,
            account.map(|item| item.username.as_str()).unwrap_or(""),
            account.map(|item| item.domain.as_str()).unwrap_or(""),
        );
        if let Some(path) = crate::filedialog::pick_save_file("RDP files", "*.rdp") {
            let _ = std::fs::write(path, body);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_change_replaces_known_defaults_but_keeps_custom_ports() {
        assert_eq!(adjusted_port(1, "3389"), "22");
        assert_eq!(adjusted_port(0, "22"), "3389");
        assert_eq!(adjusted_port(1, "2222"), "2222");
        assert_eq!(adjusted_port(0, "3390"), "3390");
    }

    #[test]
    fn detached_session_crud_copy_links_cancel_and_browser_refresh() {
        let mut b = Browser::with_sample_catalog();
        let owner = b
            .catalog
            .computers()
            .find(|c| c.data().name == "Атлас")
            .unwrap()
            .id();
        b.select(&owner.to_string());
        let original = b.catalog.clone();
        let mut s = Session {
            catalog: original.clone(),
            owner: Some(owner),
        };
        let source = s.catalog.default_profile(owner).unwrap().unwrap().id();
        let source_record = s.catalog.profile(source).unwrap().clone();
        let copied = s
            .catalog
            .duplicate_profile(
                source,
                ProfileCopy {
                    name: "Synthetic copy".into(),
                    placement: ProfilePlacement::SameComputer,
                    credentials: CredentialCopy::Clear,
                    make_default: false,
                },
            )
            .unwrap();
        assert_ne!(copied, source);
        assert_eq!(s.catalog.profile(source).unwrap(), &source_record);
        assert_eq!(s.catalog.profile(copied).unwrap().data().account, None);
        assert_eq!(b.catalog, original); // Cancel can drop the complete session.
        let mut draft = s.catalog.profile(copied).unwrap().data().clone();
        draft.name = "Independent".into();
        draft.target = ProfileTarget::Web {
            url: WebUrl::parse("https://synthetic.example/").unwrap(),
        };
        s.catalog.update_profile(copied, draft.clone()).unwrap();
        assert_eq!(
            s.catalog.update_profile(copied, draft).unwrap(),
            Change::Unchanged
        );
        s.catalog.set_default(owner, copied).unwrap();
        s.catalog.delete_profile(source, None).unwrap();
        let mut computer = s.catalog.computer(owner).unwrap().data().clone();
        computer.addresses.clear();
        computer.accounts.clear();
        s.catalog.update_computer(owner, computer).unwrap();
        let before = s.catalog.clone();
        let mut invalid = source_record.data().clone();
        invalid.name = "Invalid dangling links".into();
        assert!(s.catalog.create_profile(invalid).is_err());
        assert_eq!(s.catalog, before);
        b.catalog = s.catalog;
        assert!(
            b.computers()
                .iter()
                .find(|c| c.key == owner.to_string())
                .unwrap()
                .profile
                .contains("Independent")
        );
        assert!(
            b.computers()
                .iter()
                .find(|c| c.key == owner.to_string())
                .unwrap()
                .profile
                .contains("Independent")
        );
        b.table = true;
        assert!(
            b.computers()
                .iter()
                .find(|c| c.key == owner.to_string())
                .unwrap()
                .profile
                .contains("Independent")
        );
        b.catalog.delete_profile(copied, None).unwrap();
        assert_eq!(
            b.catalog.computer(owner).unwrap().data().default_profile,
            None
        );
        assert!(
            !b.computers()
                .iter()
                .find(|c| c.key == owner.to_string())
                .unwrap()
                .profile
                .contains("Independent")
        );
        assert!(number("-1", "test").is_err());
        assert!(number("4294967296", "test").is_err());
    }
}
