//! Session-only computer commands. Catalog owns validation, IDs and graph integrity.
use crate::{
    browser::{Browser, Section},
    localization::Language,
};
use lazarus_core::*;
use slint::{ComponentHandle, Model, ModelRc, VecModel};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};
use zeroize::Zeroize;

pub fn error(language: Language, error: &DomainError) -> String {
    let message = match error.code {
        ErrorCode::OutOfRange if error.field == "computer.network" => {
            "Create a network before adding a computer."
        }
        ErrorCode::OutOfRange | ErrorCode::InvalidDefault | ErrorCode::InvalidPort => {
            "Invalid profile settings: check the port, window size, monitor labels and required selections."
        }
        ErrorCode::InvalidUrl => {
            "Invalid web URL: use HTTP(S) without user information or secrets."
        }
        ErrorCode::InvalidHost if error.field == "address.duplicate" => {
            "This address is already on the computer."
        }
        ErrorCode::InvalidHost => "Invalid address: enter IPv4, IPv6 or DNS without a port.",
        ErrorCode::InvalidMac => "Invalid MAC address: use six hexadecimal octets.",
        ErrorCode::ForeignReference => {
            "A referenced address cannot be removed. Keep it until its profiles can be explicitly reassigned."
        }
        _ => "The operation was rejected by core validation.",
    };
    if error.code == ErrorCode::InvalidText {
        return crate::network_editor::error(language, error);
    }
    format!("{} [{}]", language.tr(message), error.field)
}

impl Browser {
    pub fn computer_id(&self, key: &str) -> Option<ComputerId> {
        self.catalog
            .computers()
            .find(|c| c.id().as_uuid().to_string() == key)
            .map(|c| c.id())
    }

    #[cfg(test)]
    pub fn save_computer(&mut self, id: Option<ComputerId>, draft: ComputerDraft) -> Result<()> {
        let (id, change) = if let Some(id) = id {
            (id, self.catalog.update_computer(id, draft)?)
        } else {
            (self.catalog.create_computer(draft)?, Change::Changed)
        };
        self.dirty |= change == Change::Changed;
        // Preserve filters/navigation. If the edited record no longer matches,
        // select() clears the panel rather than showing stale/hidden details.
        self.select(&id.as_uuid().to_string());
        Ok(())
    }

    pub fn copy_computer(
        &mut self,
        id: ComputerId,
        name: String,
        network: NetworkId,
    ) -> Result<()> {
        let map = self.catalog.duplicate_computer(
            id,
            ComputerCopy {
                name,
                network,
                credentials: CredentialCopy::Clear,
            },
        )?;
        self.dirty = true;
        self.select(&map.computers[&id].as_uuid().to_string());
        Ok(())
    }

    pub fn remove_computer(&mut self, id: ComputerId) -> Result<()> {
        self.catalog.delete_computer(id)?;
        self.dirty = true;
        // Preserve another record's open details.
        if !self.computers().iter().any(|c| c.selected) {
            self.clear_selection();
        }
        Ok(())
    }

    pub fn toggle_favorite(&mut self, id: ComputerId) -> Result<()> {
        let mut draft = self.catalog.computer(id)?.data().clone();
        draft.favorite = !draft.favorite;
        self.dirty |= self.catalog.update_computer(id, draft)? == Change::Changed;
        if !self.computers().iter().any(|c| c.selected) {
            self.clear_selection();
        }
        Ok(())
    }

    pub fn computer_summary(&self, id: ComputerId) -> String {
        let d = self.catalog.computer(id).expect("resolved computer").data();
        let profiles = self.catalog.profiles_for(id).expect("resolved computer");
        format!(
            "{}\n{} {} · {} {} · {} {}\n{}\n{}\nMAC: {}",
            d.name,
            d.addresses.len(),
            self.language.tr("addresses"),
            d.accounts.len(),
            self.language.tr("account labels"),
            profiles.len(),
            self.language.tr("profiles"),
            d.addresses
                .iter()
                .map(|a| a.host.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            profiles
                .iter()
                .map(|p| format!(
                    "{}{}",
                    p.data().name,
                    if Some(p.id()) == d.default_profile {
                        self.language.tr(" — default")
                    } else {
                        ""
                    }
                ))
                .chain(d.accounts.iter().map(|a| a.label.clone()))
                .collect::<Vec<_>>()
                .join("; "),
            d.mac
                .map(|m| m.to_string())
                .unwrap_or_else(|| self.language.tr("not specified").into())
        )
    }
}

fn os_index(os: &OperatingSystem) -> i32 {
    match os {
        OperatingSystem::Windows => 0,
        OperatingSystem::Linux => 1,
        OperatingSystem::MacOs => 2,
        OperatingSystem::Other => 3,
    }
}

fn addresses(_draft: &ComputerDraft, rows: &ModelRc<crate::AddressItem>) -> Result<Vec<Address>> {
    rows.iter()
        .map(|row| {
            let host = Host::parse(&row.host)?;
            let purpose = match row.purpose {
                0 => AddressPurpose::Preferred,
                1 => AddressPurpose::Local,
                2 => AddressPurpose::Remote,
                _ => AddressPurpose::Other(row.label.to_string()),
            };
            let title = row.label.to_string();
            let purpose = if row.purpose == 3 {
                AddressPurpose::Other(if title.trim().is_empty() {
                    "Address".into()
                } else {
                    title.clone()
                })
            } else {
                purpose
            };
            Ok(Address {
                id: if row.key.is_empty() {
                    AddressId::random()
                } else {
                    row.key.parse()?
                },
                host,
                purpose,
                title,
            })
        })
        .collect::<Result<Vec<_>>>()
        .and_then(|parsed| {
            if parsed.iter().enumerate().any(|(index, address)| {
                parsed[..index]
                    .iter()
                    .any(|previous| previous.host == address.host)
            }) {
                Err(DomainError {
                    code: ErrorCode::InvalidHost,
                    field: "address.duplicate",
                    object: None,
                    related: Vec::new(),
                })
            } else {
                Ok(parsed)
            }
        })
}

fn host_listed(rows: &ModelRc<crate::AddressItem>, host: &str) -> bool {
    let Ok(needle) = Host::parse(host.trim()) else {
        return false;
    };
    rows.iter().any(|row| {
        Host::parse(row.host.trim())
            .ok()
            .is_some_and(|listed| listed == needle)
    })
}

fn preferred_router_index(clients: &[HotspotClient], mac: &str, host: &str) -> i32 {
    if clients.is_empty() {
        return -1;
    }
    let mac = mac.trim();
    if !mac.is_empty()
        && let Some(index) = clients
            .iter()
            .position(|client| client.mac.to_string().eq_ignore_ascii_case(mac))
    {
        return index as i32;
    }
    let host = host.trim();
    if !host.is_empty()
        && let Some(index) = clients
            .iter()
            .position(|client| client.ip.eq_ignore_ascii_case(host))
    {
        return index as i32;
    }
    0
}

fn refresh_router_ip_offer(w: &crate::AppWindow, clients: &[HotspotClient], index: i32) {
    let offer = crate::router_lookup::ip_at(clients, index).is_some_and(|ip| {
        Host::parse(&ip).is_ok() && !host_listed(&w.get_computer_addresses(), &ip)
    });
    w.set_router_ip_offer(offer);
}

// UI rows carry labels, never credential identifiers. Preserve typed sources in
// the session draft; even a changed UI source indicator cannot replace a binding.
pub(crate) fn accounts(base: &[Account], rows: &ModelRc<crate::AccountItem>) -> Vec<Account> {
    rows.iter()
        .map(|row| {
            let mut account = base
                .iter()
                .find(|a| a.id.as_uuid().to_string() == row.key.as_str())
                .expect("account row belongs to this editor draft")
                .clone();
            account.label = row.label.to_string();
            account.username = row.username.to_string();
            account.domain = row.domain.to_string();
            account
        })
        .collect()
}

fn account_row(account: &Account, usage: String) -> crate::AccountItem {
    crate::AccountItem {
        key: account.id.as_uuid().to_string().into(),
        label: account.label.clone().into(),
        username: account.username.clone().into(),
        domain: account.domain.clone().into(),
        source: match account.source {
            CredentialSource::Ask => 0,
            CredentialSource::WindowsExisting(_) => 1,
            CredentialSource::PortableVault(_) => 2,
        },
        usage: usage.into(),
        password: "".into(),
        reveal: false,
        has_secret: match account.source {
            CredentialSource::PortableVault(id) => {
                // Presence is confirmed again when the editor has store access.
                let _ = id;
                true
            }
            _ => false,
        },
    }
}

fn new_account(label: String) -> Account {
    Account::new(label, CredentialSource::Ask)
}

pub fn install(
    window: &crate::AppWindow,
    browser: &Rc<RefCell<Browser>>,
    store: &Rc<RefCell<crate::storage::Store>>,
    state: &Rc<Cell<crate::ui_state::UiState>>,
    runtime: &Rc<RefCell<crate::SaveRuntime>>,
) {
    let target = Rc::new(Cell::new(None));
    let networks = Rc::new(RefCell::new(Vec::new()));
    let account_draft = Rc::new(RefCell::new(Vec::new()));
    let session = Rc::new(RefCell::new(crate::profile_editor::Session::default()));
    crate::profile_editor::install(window, browser, &session, &account_draft, &networks);
    let weak = window.as_weak();
    let data = Rc::clone(browser);
    let selected = Rc::clone(&target);
    let choices = Rc::clone(&networks);
    let account_base = Rc::clone(&account_draft);
    let profile_session = Rc::clone(&session);
    let store_action = Rc::clone(store);
    let state_action = Rc::clone(state);
    window.on_computer_action(move |kind, key| {
        let Some(w) = weak.upgrade() else { return };
        let mut b = data.borrow_mut();
        let id = b.computer_id(&key);
        if kind != 6 && id.is_none() {
            return;
        }
        if kind == 10 {
            if let Err(e) = b.toggle_favorite(id.expect("favorite target")) {
                w.set_editor_error(error(b.language, &e).into());
                w.set_dialog_kind(10);
            }
            crate::refresh_dirty(&mut b, &store_action.borrow(), state_action.get().theme);
            crate::update_browser(&w, &b);
            return;
        }
        selected.set(id);
        *profile_session.borrow_mut() = crate::profile_editor::Session {
            catalog: b.catalog.clone(),
            owner: id,
        };
        w.set_profile_open(false);
        w.set_profile_removal(-1);
        crate::profile_editor::refresh(&w, &profile_session.borrow());
        let rows = b.networks();
        let ids: Vec<_> = rows.iter().filter_map(|n| b.network_id(&n.key)).collect();
        w.set_computer_networks(ModelRc::new(VecModel::from(
            rows.iter()
                .map(|n| n.name.clone().into())
                .collect::<Vec<_>>(),
        )));
        let network = id
            .and_then(|id| b.catalog.computer(id).ok())
            .map(|c| c.data().network)
            .or(match b.section {
                Section::Network(id) => Some(id),
                _ => ids.first().copied(),
            });
        let draft = id
            .map(|id| b.catalog.computer(id).expect("resolved").data().clone())
            .or_else(|| network.map(|n| ComputerDraft::new("", n)));
        w.set_computer_network_index(
            network
                .and_then(|n| ids.iter().position(|id| *id == n))
                .map_or(-1, |i| i as i32),
        );
        *choices.borrow_mut() = ids;
        w.set_editor_name(
            draft
                .as_ref()
                .map(|d| {
                    if kind == 8 {
                        format!("{}{}", d.name, b.language.tr(" — copy"))
                    } else {
                        d.name.clone()
                    }
                })
                .unwrap_or_default()
                .into(),
        );
        w.set_computer_os(draft.as_ref().map_or(3, |d| os_index(&d.os)));
        w.set_computer_notes(
            draft
                .as_ref()
                .map(|d| d.notes.clone())
                .unwrap_or_default()
                .into(),
        );
        w.set_computer_mac(
            draft
                .as_ref()
                .and_then(|d| d.mac)
                .map(|m| m.to_string())
                .unwrap_or_default()
                .into(),
        );
        w.set_computer_favorite(draft.as_ref().is_some_and(|d| d.favorite));
        w.set_computer_wake(draft.as_ref().is_some_and(|d| d.wake_enabled));
        w.set_router_search("".into());
        w.set_router_clients(ModelRc::new(VecModel::from(
            Vec::<slint::SharedString>::new(),
        )));
        w.set_router_client_index(-1);
        w.set_router_lookup_status("".into());
        w.set_router_add_ip(true);
        w.set_router_ip_offer(false);
        let profiles = id
            .map(|id| b.catalog.profiles_for(id).expect("resolved"))
            .unwrap_or_default();
        *account_base.borrow_mut() = draft
            .as_ref()
            .map(|d| d.accounts.clone())
            .unwrap_or_default();
        w.set_computer_accounts(ModelRc::new(VecModel::from(
            account_base
                .borrow()
                .iter()
                .map(|a| {
                    let users = id
                        .map(|id| b.catalog.account_users(id, a.id).expect("existing account"))
                        .unwrap_or_default();
                    account_row(
                        a,
                        users
                            .iter()
                            .map(|id| {
                                b.catalog
                                    .profile(*id)
                                    .expect("existing profile")
                                    .data()
                                    .name
                                    .as_str()
                            })
                            .collect::<Vec<_>>()
                            .join(", "),
                    )
                })
                .collect::<Vec<_>>(),
        )));
        w.set_account_removal(-1);
        w.set_computer_addresses(ModelRc::new(VecModel::from(
            draft
                .as_ref()
                .map(|d| {
                    d.addresses
                        .iter()
                        .map(|a| {
                            let (purpose, fallback) = match &a.purpose {
                                AddressPurpose::Preferred => (0, ""),
                                AddressPurpose::Local => (1, ""),
                                AddressPurpose::Remote => (2, ""),
                                AddressPurpose::Other(label) => (3, label.as_str()),
                            };
                            let label = if a.title.is_empty() {
                                fallback
                            } else {
                                a.title.as_str()
                            };
                            crate::AddressItem {
                                key: a.id.as_uuid().to_string().into(),
                                host: a.host.to_string().into(),
                                purpose,
                                label: label.into(),
                                usage: profiles
                                    .iter()
                                    .filter(|p| p.data().target.address() == Some(a.id))
                                    .map(|p| p.data().name.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                                    .into(),
                            }
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default(),
        )));
        w.set_editor_summary(
            id.map(|id| b.computer_summary(id))
                .unwrap_or_default()
                .into(),
        );
        w.set_editor_error(
            if draft.is_none() {
                b.language.tr("Create a network before adding a computer.")
            } else {
                ""
            }
            .into(),
        );
        w.set_dialog_kind(kind);
        w.set_account_open(false);
        crate::profile_editor::refresh(&w, &profile_session.borrow());
    });
    let weak = window.as_weak();
    let data = Rc::clone(browser);
    let account_base = Rc::clone(&account_draft);
    window.on_account_action(move |kind, index| {
        let Some(w) = weak.upgrade() else { return };
        if !matches!(w.get_dialog_kind(), 6 | 7) {
            return;
        }
        let mut rows: Vec<_> = w.get_computer_accounts().iter().collect();
        if kind == 0 || kind == 6 {
            if kind == 6 {
                let Some(row) = usize::try_from(index)
                    .ok()
                    .and_then(|i| rows.get(i))
                    .cloned()
                else {
                    return;
                };
                w.set_account_index(index);
                w.set_account_label(row.label);
                w.set_account_username(row.username);
                w.set_account_domain(row.domain);
                let mask = if row.has_secret && row.password.is_empty() {
                    crate::secret_mask::random_mask()
                } else {
                    String::new()
                };
                w.set_account_password(if mask.is_empty() {
                    row.password
                } else {
                    mask.clone().into()
                });
                w.set_account_password_mask(mask.into());
                w.set_account_reveal(false);
                w.set_account_has_secret(row.has_secret);
                w.set_account_source(row.source);
                w.set_account_usage(row.usage);
                w.set_account_overwrite_windows(false);
                w.set_account_windows_confirm(false);
                w.set_account_windows_status("".into());
            } else {
                w.set_account_index(-1);
                w.set_account_label("".into());
                w.set_account_username("".into());
                w.set_account_domain("".into());
                w.set_account_password("".into());
                w.set_account_password_mask("".into());
                w.set_account_reveal(false);
                w.set_account_has_secret(false);
                w.set_account_source(0);
                w.set_account_usage("".into());
                w.set_account_overwrite_windows(false);
                w.set_account_windows_confirm(false);
                w.set_account_windows_status("".into());
            }
            w.set_account_open(true);
            w.set_editor_error("".into());
            return;
        } else if kind == 1 {
            let Some(row) = usize::try_from(index).ok().and_then(|i| rows.get(i)) else {
                return;
            };
            let label = format!("{}{}", row.label, data.borrow().language.tr(" — copy"));
            let account = new_account(label);
            rows.push(account_row(&account, String::new()));
            account_base.borrow_mut().push(account);
        } else {
            let Some(row) = usize::try_from(index).ok().and_then(|i| rows.get(i)) else {
                return;
            };
            if !row.usage.is_empty() {
                w.set_editor_error(
                    format!(
                        "{} {}",
                        data.borrow()
                            .language
                            .tr("Account is used by profiles; removal is blocked:"),
                        row.usage
                    )
                    .into(),
                );
                return;
            }
            if kind == 2 {
                w.set_account_removal(index);
                w.set_editor_error("".into());
                return;
            }
            if kind == 4 {
                rows[index as usize].reveal = !rows[index as usize].reveal;
                w.set_computer_accounts(ModelRc::new(VecModel::from(rows)));
                return;
            }
            if kind == 5 {
                rows[index as usize].password = "".into();
                rows[index as usize].has_secret = false;
                rows[index as usize].source = 0;
                w.set_computer_accounts(ModelRc::new(VecModel::from(rows)));
                return;
            }
            if kind != 3 || w.get_account_removal() != index {
                return;
            }
            rows.remove(index as usize);
        }
        w.set_computer_accounts(ModelRc::new(VecModel::from(rows)));
        w.set_account_removal(-1);
        w.set_editor_error("".into());
    });
    let weak = window.as_weak();
    let data = Rc::clone(browser);
    let account_base = Rc::clone(&account_draft);
    window.on_commit_account(move || {
        let Some(w) = weak.upgrade() else { return };
        if !w.get_account_open() || !matches!(w.get_dialog_kind(), 6 | 7) {
            return;
        }
        let label = w.get_account_label().to_string();
        if label.trim().is_empty() {
            w.set_editor_error(
                data.borrow()
                    .language
                    .tr("Invalid text: check required name, length and control characters.")
                    .into(),
            );
            w.set_editor_focus_field(1);
            return;
        }
        let mut rows: Vec<_> = w.get_computer_accounts().iter().collect();
        let index = w.get_account_index();
        if index < 0 {
            let mut account = new_account(label.clone());
            account.username = w.get_account_username().to_string();
            account.domain = w.get_account_domain().to_string();
            let mut row = account_row(&account, String::new());
            row.password = crate::secret_mask::typed_secret(
                w.get_account_password().as_str(),
                w.get_account_password_mask().as_str(),
            )
            .unwrap_or("")
            .into();
            row.has_secret = w.get_account_has_secret() || !row.password.is_empty();
            row.source = if row.has_secret { 2 } else { 0 };
            rows.push(row);
            account_base.borrow_mut().push(account);
        } else if let Some(row) = usize::try_from(index).ok().and_then(|i| rows.get_mut(i)) {
            row.label = label.into();
            row.username = w.get_account_username();
            row.domain = w.get_account_domain();
            row.password = crate::secret_mask::typed_secret(
                w.get_account_password().as_str(),
                w.get_account_password_mask().as_str(),
            )
            .unwrap_or("")
            .into();
            row.has_secret = w.get_account_has_secret() || !row.password.is_empty();
            row.source = if row.has_secret {
                2
            } else {
                w.get_account_source()
            };
            row.reveal = false;
        }
        w.set_computer_accounts(ModelRc::new(VecModel::from(rows)));
        w.set_account_password("".into());
        w.set_account_password_mask("".into());
        w.set_account_open(false);
        w.set_editor_error("".into());
    });
    let weak = window.as_weak();
    let data = Rc::clone(browser);
    let store_windows = Rc::clone(store);
    let session_windows = Rc::clone(&session);
    let account_windows = Rc::clone(&account_draft);
    let previewed_windows = Rc::new(RefCell::new(None::<String>));
    let previewed_windows_save = Rc::clone(&previewed_windows);
    window.on_save_account_windows(move || {
        let Some(w) = weak.upgrade() else { return };
        if !w.get_account_open() || !matches!(w.get_dialog_kind(), 6 | 7) {
            return;
        }
        let language = data.borrow().language;
        let store = store_windows.borrow();
        if store.locked || !store.encrypted {
            w.set_account_windows_status(
                language
                    .tr("Unlock the encrypted configuration before using a saved password.")
                    .into(),
            );
            return;
        }
        let username = w.get_account_username().to_string();
        let domain = w.get_account_domain().to_string();
        let typed = crate::secret_mask::typed_secret(
            w.get_account_password().as_str(),
            w.get_account_password_mask().as_str(),
        )
        .unwrap_or("")
        .to_owned();
        let password = if !typed.is_empty() {
            typed
        } else {
            let rows: Vec<_> = w.get_computer_accounts().iter().collect();
            let Some(row) = usize::try_from(w.get_account_index())
                .ok()
                .and_then(|index| rows.get(index))
            else {
                w.set_account_windows_status(
                    language
                        .tr("A saved Lazarus password is required for this action.")
                        .into(),
                );
                return;
            };
            let Some(account) = data.borrow().catalog.computers().find_map(|computer| {
                computer
                    .data()
                    .accounts
                    .iter()
                    .find(|account| account.id.as_uuid().to_string() == row.key.as_str())
                    .cloned()
            }) else {
                w.set_account_windows_status(
                    language
                        .tr("A saved Lazarus password is required for this action.")
                        .into(),
                );
                return;
            };
            match store.account_secret(&account) {
                Some(secret) => secret,
                None => {
                    w.set_account_windows_status(
                        language
                            .tr("A saved Lazarus password is required for this action.")
                            .into(),
                    );
                    return;
                }
            }
        };
        drop(store);
        #[cfg(windows)]
        {
            let overwrite = w.get_account_overwrite_windows();
            let mut confirmed = w.get_account_windows_confirm();
            let Some(owner) = session_windows.borrow().owner else {
                w.set_account_windows_status(
                    language
                        .tr("Add a computer address before saving Windows credentials.")
                        .into(),
                );
                return;
            };
            let network = session_windows
                .borrow()
                .catalog
                .computer(owner)
                .ok()
                .map(|computer| computer.data().network);
            let Some(network) = network else {
                return;
            };
            if sync_draft(
                &w,
                &mut session_windows.borrow_mut(),
                &account_windows.borrow(),
                network,
            )
            .is_err()
            {
                w.set_account_windows_status(
                    language
                        .tr("The current editor draft could not be read. Windows credentials were not written.")
                        .into(),
                );
                return;
            }
            let catalog = session_windows.borrow().catalog.clone();
            let Ok(computer) = catalog.computer(owner) else {
                return;
            };
            let mut targets = Vec::new();
            let account_id = computer.data().accounts.iter().find_map(|account| {
                (account.username == username && account.domain == domain).then_some(account.id)
            });
            let Some(account_id) = account_id else {
                w.set_account_windows_status(
                    language
                        .tr("Save or apply this account on the current computer before writing Windows credentials.")
                        .into(),
                );
                return;
            };
            for profile in catalog.profiles() {
                if profile.data().computer != owner {
                    continue;
                }
                if profile.data().account != Some(account_id) {
                    continue;
                }
                if let ProfileTarget::Rdp { address, port, .. } = &profile.data().target
                    && let Some(item) = computer
                        .data()
                        .addresses
                        .iter()
                        .find(|item| item.id == *address)
                {
                    targets.push((item.host.as_str().to_owned(), port.get()));
                }
            }
            targets.sort();
            targets.dedup();
            if targets.is_empty() {
                w.set_account_windows_status(
                    language
                        .tr("Bind an RDP profile to this account and keep a current address before saving Windows credentials.")
                        .into(),
                );
                return;
            }
            let previews: Vec<_> = targets
                .iter()
                .map(|(host, port)| {
                    crate::wincred::rdp_credwrite_preview(host, *port, &domain, &username)
                })
                .collect();
            let user_label = previews
                .first()
                .map(|(_, user)| user.clone())
                .unwrap_or_default();
            let preview = previews
                .iter()
                .map(|(target, _)| target.clone())
                .collect::<Vec<_>>()
                .join(", ");
            let fingerprint = format!("{user_label}|{preview}");
            if confirmed
                && previewed_windows_save.borrow().as_deref() != Some(fingerprint.as_str())
            {
                confirmed = false;
                w.set_account_windows_confirm(false);
                w.set_account_overwrite_windows(false);
            }
            if !confirmed {
                *previewed_windows_save.borrow_mut() = Some(fingerprint);
                w.set_account_windows_status(
                    format!(
                        "{} {user_label}: {preview}",
                        language.tr("Windows credentials will be written for")
                    )
                    .into(),
                );
                return;
            }
            for (host, port) in &targets {
                match crate::wincred::inspect_rdp_credential(host, *port, &domain, &username) {
                    Ok(crate::wincred::CredTargetState::Missing) => {}
                    Ok(crate::wincred::CredTargetState::SameUser) if overwrite => {}
                    Ok(crate::wincred::CredTargetState::SameUser) => {
                        w.set_account_windows_status(
                            language
                                .tr(crate::wincred::WinCredError::Exists.message())
                                .into(),
                        );
                        return;
                    }
                    Ok(crate::wincred::CredTargetState::OtherUser) if overwrite => {}
                    Ok(crate::wincred::CredTargetState::OtherUser) => {
                        w.set_account_windows_status(
                            language
                                .tr(crate::wincred::WinCredError::UserMismatch.message())
                                .into(),
                        );
                        return;
                    }
                    Err(error) => {
                        w.set_account_windows_status(language.tr(error.message()).into());
                        return;
                    }
                }
            }
            let mut password = password;
            for (host, port) in targets {
                match crate::wincred::save_rdp_credential(
                    &host, port, &domain, &username, &password, overwrite,
                ) {
                    Ok(()) => {}
                    Err(error) => {
                        password.zeroize();
                        w.set_account_windows_status(language.tr(error.message()).into());
                        return;
                    }
                }
            }
            password.zeroize();
            w.set_account_windows_status(
                language
                    .tr("Windows credentials were saved for this computer. Lazarus did not read existing Windows passwords.")
                    .into(),
            );
        }
        #[cfg(not(windows))]
        {
            let _ = (username, domain, password, session_windows, account_windows);
            w.set_account_windows_status(
                language
                    .tr("Windows credentials can be saved only on Windows.")
                    .into(),
            );
        }
    });
    let weak = window.as_weak();
    window.on_add_address(move || {
        if let Some(w) = weak.upgrade() {
            let rows = w.get_computer_addresses();
            let mut next: Vec<_> = rows.iter().collect();
            next.push(crate::AddressItem {
                key: AddressId::random().to_string().into(),
                purpose: if next.is_empty() { 0 } else { 1 },
                label: "".into(),
                ..Default::default()
            });
            w.set_computer_addresses(ModelRc::new(VecModel::from(next)));
            w.set_account_windows_confirm(false);
            w.set_account_overwrite_windows(false);
        }
    });
    let weak = window.as_weak();
    let data = Rc::clone(browser);
    window.on_remove_address(move |index| {
        let Some(w) = weak.upgrade() else { return };
        let rows = w.get_computer_addresses();
        let Some(row) = usize::try_from(index).ok().and_then(|i| rows.row_data(i)) else {
            return;
        };
        if !row.usage.is_empty() {
            w.set_editor_error(
                format!(
                    "{} {}",
                    data.borrow()
                        .language
                        .tr("Address is used by profiles; removal is blocked:"),
                    row.usage
                )
                .into(),
            );
            return;
        }
        let next: Vec<_> = rows
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != index as usize)
            .map(|(_, r)| r)
            .collect();
        w.set_computer_addresses(ModelRc::new(VecModel::from(next)));
        w.set_account_windows_confirm(false);
        w.set_account_overwrite_windows(false);
        w.set_editor_error("".into());
    });
    let clients = Rc::new(RefCell::new(Vec::<HotspotClient>::new()));
    let lookup_recipe = Rc::new(RefCell::new(
        None::<(lazarus_core::NetworkId, lazarus_core::WakeMethodId)>,
    ));
    let weak = window.as_weak();
    let data = Rc::clone(browser);
    let lookup_clients = Rc::clone(&clients);
    let lookup_networks = Rc::clone(&networks);
    let lookup_store = Rc::clone(store);
    let lookup_recipe_lookup = Rc::clone(&lookup_recipe);
    window.on_lookup_router_clients(move || {
        let Some(w) = weak.upgrade() else { return };
        let b = data.borrow();
        if !matches!(w.get_dialog_kind(), 6 | 7) {
            return;
        }
        w.set_router_clients(ModelRc::new(VecModel::from(Vec::<slint::SharedString>::new())));
        w.set_router_client_index(-1);
        w.set_router_ip_offer(false);
        w.set_router_lookup_confirm(false);
        lookup_recipe_lookup.borrow_mut().take();
        lookup_clients.borrow_mut().clear();
        let network_id = usize::try_from(w.get_computer_network_index())
            .ok()
            .and_then(|index| lookup_networks.borrow().get(index).copied());
        let method = network_id.and_then(|id| {
            b.catalog.network(id).ok().and_then(|network| {
                network.data().wake_methods.iter().find(|method| {
                    method.enabled
                        && matches!(
                            method.kind,
                            lazarus_core::WakeKind::Keenetic {
                                transport: lazarus_core::RouterTransport::Ssh,
                                ..
                            }
                        )
                }).cloned()
            })
        });
        let Some(method) = method else {
            w.set_router_lookup_status(
                b.language
                    .tr("Router lookup needs an enabled Keenetic/Netcraze SSH method on this computer's network. HTTPS is not a confirmed management interface.")
                    .into(),
            );
            return;
        };
        let Some(network_id) = network_id else {
            return;
        };
        let ssh = crate::remote_wake::ssh_program(&lookup_store.borrow().local);
        let Some(command) = crate::remote_wake::lookup_command(ssh, &method.kind, &method.login)
        else {
            w.set_router_lookup_status(
                b.language
                    .tr("The wake login contains unsupported characters.")
                    .into(),
            );
            return;
        };
        let password = match crate::protocols::wake_secret_for_use(&lookup_store.borrow(), &method)
        {
            crate::protocols::StoredSecretUse::Secret(secret) => Some(secret),
            crate::protocols::StoredSecretUse::ReviewRequired => {
                let (host, port) = match &method.kind {
                    lazarus_core::WakeKind::Keenetic { endpoint, .. }
                    | lazarus_core::WakeKind::LinuxSshRelay { endpoint, .. } => {
                        (endpoint.host.as_str().to_owned(), endpoint.port.get())
                    }
                    _ => (String::new(), 0),
                };
                let login = method.login.trim();
                let login = if login.is_empty() { "-" } else { login };
                w.set_router_lookup_status(
                    format!(
                        "{}: {login}@{host}:{port}",
                        b.language.tr(
                            "Confirm the recipient before the lookup can use the saved password."
                        )
                    )
                    .into(),
                );
                w.set_router_lookup_confirm(true);
                *lookup_recipe_lookup.borrow_mut() = Some((network_id, method.id));
                return;
            }
            crate::protocols::StoredSecretUse::Missing => None,
        };
        let local_dir = lookup_store.borrow().local_dir.clone();
        let query = w.get_router_search().to_string();
        let prefer_mac = w.get_computer_mac().to_string();
        let prefer_host = w
            .get_computer_addresses()
            .iter()
            .next()
            .map(|row| row.host.to_string())
            .unwrap_or_default();
        let language = b.language;
        drop(b);
        if let lazarus_core::WakeKind::Keenetic { endpoint, .. } = &method.kind {
            let mut pending = data.borrow_mut();
            pending.pending_ssh_host = endpoint.host.as_str().to_owned();
            pending.pending_ssh_port = endpoint.port.get();
            pending.pending_dialog_kind = w.get_dialog_kind();
        }
        w.set_router_lookup_status(
            language
                .tr("Looking up router clients over documented SSH CLI show ip hotspot.")
                .into(),
        );
        let slot = std::sync::Arc::new(std::sync::Mutex::new(
            None::<std::result::Result<Vec<HotspotClient>, String>>,
        ));
        let slot_worker = std::sync::Arc::clone(&slot);
        std::thread::spawn(move || {
            let result = crate::remote_wake::CommandRunner::run_secret(
                &crate::remote_wake::StdCommandRunner::new(local_dir),
                &command,
                password.as_deref(),
            )
            .map(|output| crate::router_lookup::clients_from_cli(&output, &query))
            .map_err(|error| {
                if error.contains("host key") || error.contains("Permission denied") {
                    error
                } else {
                    "Could not read router clients over SSH.".into()
                }
            });
            *slot_worker.lock().expect("lookup result") = Some(result);
        });
        let timer = Rc::new(slint::Timer::default());
        let timer_done = Rc::clone(&timer);
        let weak_done = weak.clone();
        let lookup_done = Rc::clone(&lookup_clients);
        let lookup_browser = Rc::clone(&data);
        let slot_ui = std::sync::Arc::clone(&slot);
        timer.start(
            slint::TimerMode::Repeated,
            std::time::Duration::from_millis(50),
            move || {
                let Some(result) = slot_ui.lock().expect("lookup result").take() else {
                    return;
                };
                timer_done.stop();
                if let Some(window) = weak_done.upgrade() {
                    match result {
                        Ok(found) => {
                            window.set_router_clients(ModelRc::new(VecModel::from(
                                crate::router_lookup::labels(&found)
                                    .into_iter()
                                    .map(slint::SharedString::from)
                                    .collect::<Vec<_>>(),
                            )));
                            let preferred = preferred_router_index(&found, &prefer_mac, &prefer_host);
                            window.set_router_client_index(preferred);
                            window.set_router_lookup_status(
                                language
                                    .tr("Select a known router client. MAC is stored; IP can be added if it is not already listed.")
                                    .into(),
                            );
                            refresh_router_ip_offer(&window, &found, preferred);
                            *lookup_done.borrow_mut() = found;
                        }
                        Err(message) => {
                            window.set_router_lookup_status(
                                if message.contains("host key") {
                                    message.clone().into()
                                } else {
                                    language.tr_text(&message).into()
                                },
                            );
                            if let Some((_, fingerprint)) = message.split_once("Fingerprint: ") {
                                lookup_browser.borrow_mut().pending_host_fingerprint =
                                    fingerprint.to_owned();
                                window.set_host_key_fingerprint(fingerprint.into());
                                window.set_dialog_kind(12);
                            }
                        }
                    }
                }
            },
        );
        std::mem::forget(timer);
    });
    {
        let weak = window.as_weak();
        let data = Rc::clone(browser);
        let store_confirm = Rc::clone(store);
        let state_confirm = Rc::clone(state);
        let pending = Rc::clone(&lookup_recipe);
        window.on_confirm_router_recipient(move || {
            let Some(w) = weak.upgrade() else { return };
            let Some((network, method)) = pending.borrow_mut().take() else {
                w.set_router_lookup_confirm(false);
                return;
            };
            let mut b = data.borrow_mut();
            match b.catalog.acknowledge_wake_method(network, method) {
                Ok(_) => {
                    crate::refresh_dirty(
                        &mut b,
                        &store_confirm.borrow(),
                        state_confirm.get().theme,
                    );
                    w.set_router_lookup_confirm(false);
                    w.set_router_lookup_status("".into());
                    crate::update_browser(&w, &b);
                    drop(b);
                    w.invoke_lookup_router_clients();
                }
                Err(_) => {
                    w.set_router_lookup_status(
                        b.language
                            .tr("The recipient could not be confirmed.")
                            .into(),
                    );
                    crate::update_browser(&w, &b);
                }
            }
        });
    }
    let weak = window.as_weak();
    let lookup_clients = Rc::clone(&clients);
    let pending_mac = Rc::new(RefCell::new(None::<String>));
    let data = Rc::clone(browser);
    window.on_select_router_client(move |index| {
        let Some(w) = weak.upgrade() else { return };
        if let Some(mac) = crate::router_lookup::mac_at(&lookup_clients.borrow(), index) {
            let current = w.get_computer_mac().to_string();
            let selected = mac.to_string();
            if !current.trim().is_empty()
                && !current.eq_ignore_ascii_case(&selected)
                && pending_mac.borrow().as_deref() != Some(selected.as_str())
            {
                *pending_mac.borrow_mut() = Some(selected);
                w.set_editor_error(
                    data.borrow()
                        .language
                        .tr("The selected client MAC differs from the current value. Choose the client again to confirm.")
                        .into(),
                );
                return;
            }
            *pending_mac.borrow_mut() = None;
            w.set_computer_mac(selected.into());
            if w.get_router_add_ip()
                && let Some(ip) = crate::router_lookup::ip_at(&lookup_clients.borrow(), index)
                && Host::parse(&ip).is_ok()
                && !host_listed(&w.get_computer_addresses(), &ip)
            {
                let rows = w.get_computer_addresses();
                let mut next: Vec<_> = rows.iter().collect();
                next.push(crate::AddressItem {
                    key: AddressId::random().to_string().into(),
                    host: ip.into(),
                    purpose: if next.is_empty() { 0 } else { 1 },
                    label: "".into(),
                    ..Default::default()
                });
                w.set_computer_addresses(ModelRc::new(VecModel::from(next)));
            }
            refresh_router_ip_offer(&w, &lookup_clients.borrow(), index);
            w.set_editor_error("".into());
        }
    });
    let weak = window.as_weak();
    let lookup_clients = Rc::clone(&clients);
    window.on_router_client_changed(move |index| {
        let Some(w) = weak.upgrade() else { return };
        refresh_router_ip_offer(&w, &lookup_clients.borrow(), index);
    });
    let weak = window.as_weak();
    let data = Rc::clone(browser);
    let store_commit = Rc::clone(store);
    let state_commit = Rc::clone(state);
    let ui_commit = crate::ui_handles(window, browser, store, state, runtime);
    window.on_commit_computer(move || {
        let Some(w) = weak.upgrade() else { return };
        let mut b = data.borrow_mut();
        let kind = w.get_dialog_kind();
        let id = target.get();
        let result = if kind == 9 {
            b.remove_computer(id.expect("delete target"))
        } else {
            let index = w.get_computer_network_index();
            let Some(network) = usize::try_from(index)
                .ok()
                .and_then(|i| networks.borrow().get(i).copied())
            else {
                w.set_editor_error(
                    b.language
                        .tr("Create a network before adding a computer.")
                        .into(),
                );
                return;
            };
            if kind == 8 {
                b.copy_computer(
                    id.expect("copy target"),
                    w.get_editor_name().to_string(),
                    network,
                )
            } else {
                let mut s = session.borrow_mut();
                sync_draft(&w, &mut s, &account_draft.borrow(), network).and_then(|owner| {
                    apply_account_secrets(
                        &w,
                        &mut s.catalog,
                        &mut store_commit.borrow_mut(),
                        owner,
                    )?;
                    b.dirty |= b.catalog != s.catalog;
                    b.catalog = s.catalog.clone();
                    b.select(&owner.to_string());
                    Ok(())
                })
            }
        };
        match result {
            Ok(()) => {
                w.set_dialog_kind(0);
                crate::refresh_dirty(&mut b, &store_commit.borrow(), state_commit.get().theme);
                drop(b);
                crate::maybe_autosave(&ui_commit);
                crate::update_browser(&w, &data.borrow());
            }
            Err(e) => {
                w.set_editor_error(error(b.language, &e).into());
                w.set_editor_invalid_field(match e.field {
                    "computer.name" | "network.name" | "name" => 1,
                    "mac" | "computer.mac" => 5,
                    "host" | "address" | "address.duplicate" => 6,
                    _ => 0,
                });
                w.set_editor_tab(match e.field {
                    "mac" | "computer.mac" | "host" | "address" | "address.duplicate" => 1,
                    field if field.contains("account") => 2,
                    field if field.contains("profile") || field.contains("port") => 3,
                    _ => 0,
                });
                w.set_editor_focus_field(if e.field.contains("name") { 1 } else { 0 });
            }
        }
    });
}

fn apply_account_secrets(
    w: &crate::AppWindow,
    catalog: &mut Catalog,
    store: &mut crate::storage::Store,
    owner: ComputerId,
) -> Result<()> {
    if !store.encrypted || store.locked {
        return Ok(());
    }
    let mut computer = catalog.computer(owner)?.data().clone();
    let rows: Vec<_> = w.get_computer_accounts().iter().collect();
    for account in &mut computer.accounts {
        let Some(row) = rows
            .iter()
            .find(|row| row.key.as_str() == account.id.as_uuid().to_string())
        else {
            continue;
        };
        if !row.has_secret && row.password.is_empty() {
            if let CredentialSource::PortableVault(id) = account.source {
                store.remove_secret(&id.as_uuid().to_string());
            }
            account.source = CredentialSource::Ask;
            continue;
        }
        if row.password.is_empty() {
            continue;
        }
        let credential = match account.source {
            CredentialSource::PortableVault(id) => id,
            _ => CredentialId::random(),
        };
        account.source = CredentialSource::PortableVault(credential);
        store.put_secret(
            &credential.as_uuid().to_string(),
            "account",
            &account.username,
            &account.domain,
            row.password.as_str(),
        );
    }
    catalog.update_computer(owner, computer)?;
    Ok(())
}

pub(crate) fn sync_draft(
    w: &crate::AppWindow,
    s: &mut crate::profile_editor::Session,
    base: &[Account],
    network: NetworkId,
) -> Result<ComputerId> {
    let mut draft = s
        .owner
        .and_then(|id| s.catalog.computer(id).ok())
        .map(|c| c.data().clone())
        .unwrap_or_else(|| ComputerDraft::new("", network));
    draft.addresses = addresses(&draft, &w.get_computer_addresses())?;
    draft.accounts = accounts(base, &w.get_computer_accounts());
    for (account, row) in draft
        .accounts
        .iter_mut()
        .zip(w.get_computer_accounts().iter())
    {
        if row.source == 0 && !row.has_secret {
            account.source = CredentialSource::Ask;
        }
    }
    draft.mac = if w.get_computer_mac().trim().is_empty() {
        None
    } else {
        Some(MacAddress::parse(w.get_computer_mac().trim())?)
    };
    draft.name = w.get_editor_name().to_string();
    draft.network = network;
    draft.os = match w.get_computer_os() {
        0 => OperatingSystem::Windows,
        1 => OperatingSystem::Linux,
        2 => OperatingSystem::MacOs,
        _ => OperatingSystem::Other,
    };
    draft.notes = w.get_computer_notes().to_string();
    draft.favorite = w.get_computer_favorite();
    draft.wake_enabled = w.get_computer_wake();
    if let Some(id) = s.owner {
        s.catalog.update_computer(id, draft)?;
        Ok(id)
    } else {
        let id = s.catalog.create_computer(draft)?;
        s.owner = Some(id);
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Browser, ComputerId, NetworkId) {
        let mut b = Browser::default();
        let network = b
            .catalog
            .create_network(NetworkDraft {
                name: "Synthetic".into(),
                ..Default::default()
            })
            .unwrap();
        let mut draft = ComputerDraft::new("Computer", network);
        draft.addresses = vec![
            Address::new(
                Host::parse("192.0.2.10").unwrap(),
                AddressPurpose::Preferred,
            ),
            Address::new(Host::parse("2001:db8::10").unwrap(), AddressPurpose::Local),
            Address::new(
                Host::parse("host.example").unwrap(),
                AddressPurpose::Other("Custom".into()),
            ),
        ];
        draft.mac = Some(MacAddress::parse("02:00:00:00:00:10").unwrap());
        draft
            .accounts
            .push(Account::new("Synthetic account", CredentialSource::Ask));
        b.save_computer(None, draft).unwrap();
        let id = b.catalog.computers().next().unwrap().id();
        let data = b.catalog.computer(id).unwrap().data();
        b.catalog
            .create_profile(ProfileDraft {
                name: "Synthetic RDP".into(),
                computer: id,
                account: Some(data.accounts[0].id),
                target: ProfileTarget::Rdp {
                    address: data.addresses[0].id,
                    port: Port::new(3389).unwrap(),
                    settings: RdpSettings::default(),
                },
            })
            .unwrap();
        b.dirty = false;
        (b, id, network)
    }

    #[test]
    fn crud_noop_rollback_and_preserved_children() {
        let (mut b, id, network) = fixture();
        let original = b.catalog.clone();
        let mut draft = b.catalog.computer(id).unwrap().data().clone();
        b.save_computer(Some(id), draft.clone()).unwrap();
        assert!(!b.dirty);
        draft.name.clear();
        assert!(b.save_computer(Some(id), draft).is_err());
        assert_eq!(b.catalog, original);
        assert!(!b.dirty);
        let mut draft = original.computer(id).unwrap().data().clone();
        draft.name = "Edited".into();
        draft.notes = "Notes".into();
        draft.os = OperatingSystem::Linux;
        b.save_computer(Some(id), draft.clone()).unwrap();
        assert_eq!(b.catalog.computer(id).unwrap().data(), &draft);
        assert_eq!(
            b.catalog.profiles().collect::<Vec<_>>(),
            original.profiles().collect::<Vec<_>>()
        );
        assert!(b.details().contains("Edited"));
        assert!(b.details().contains("Notes"));
        assert_eq!(b.networks()[0].count, 1);
        assert!(b.computer_summary(id).contains("Synthetic RDP"));
        b.remove_computer(id).unwrap();
        assert!(b.catalog.profiles().next().is_none());
        assert!(b.computers().is_empty() && b.details().is_empty());
        assert_eq!(b.networks()[0].count, 0);
        assert!(b.catalog.network(network).is_ok());
    }

    #[test]
    fn referenced_address_removal_rolls_back_and_host_edit_resets_review() {
        let (mut b, id, _) = fixture();
        let profile = b.catalog.profiles().next().unwrap().id();
        b.catalog.acknowledge_profile(profile).unwrap();
        b.catalog.acknowledge_computer(id).unwrap();
        let original = b.catalog.clone();
        let mut draft = b.catalog.computer(id).unwrap().data().clone();
        draft.addresses.remove(0);
        assert_eq!(
            b.save_computer(Some(id), draft).unwrap_err().code,
            ErrorCode::ForeignReference
        );
        assert_eq!(b.catalog, original);
        assert!(!b.dirty);
        let mut draft = b.catalog.computer(id).unwrap().data().clone();
        let address = draft.addresses[0].id;
        draft.addresses[0].host = Host::parse("changed.example").unwrap();
        // Unused children can be removed, while the used child's identity stays stable.
        draft.addresses.remove(1);
        b.save_computer(Some(id), draft).unwrap();
        assert_eq!(
            b.catalog.profile(profile).unwrap().data().target.address(),
            Some(address)
        );
        assert_eq!(
            b.catalog.profile(profile).unwrap().recipient_review(),
            RecipientReview::Required
        );
        assert_eq!(
            b.catalog.computer(id).unwrap().recipient_review(),
            RecipientReview::Required
        );
    }

    #[test]
    fn duplicate_graph_uses_new_ids_and_remaps_all_links() {
        let (mut b, source, _) = fixture();
        let destination = b
            .catalog
            .create_network(NetworkDraft {
                name: "Destination".into(),
                ..Default::default()
            })
            .unwrap();
        let original = b.catalog.clone();
        assert!(b.copy_computer(source, "".into(), destination).is_err());
        assert_eq!(b.catalog, original);
        assert!(!b.dirty);
        b.copy_computer(source, "Copy".into(), destination).unwrap();
        let copied = b.catalog.computers().find(|c| c.id() != source).unwrap();
        let old = original.computer(source).unwrap().data();
        let d = copied.data();
        assert_eq!(d.network, destination);
        assert_eq!(d.mac, old.mac);
        for (new, old) in d.addresses.iter().zip(&old.addresses) {
            assert_ne!(new.id, old.id);
            assert_eq!(new.host, old.host);
        }
        for (new, old) in d.accounts.iter().zip(&old.accounts) {
            assert_ne!(new.id, old.id);
            assert_eq!(new.source, CredentialSource::Ask);
        }
        let profile = b.catalog.default_profile(copied.id()).unwrap().unwrap();
        assert_ne!(Some(profile.id()), old.default_profile);
        assert_eq!(profile.data().computer, copied.id());
        assert_eq!(profile.data().target.address(), Some(d.addresses[0].id));
        assert_eq!(profile.data().account, Some(d.accounts[0].id));
        assert_eq!(
            b.catalog.computer(source).unwrap(),
            original.computer(source).unwrap()
        );
        for p in original.profiles() {
            assert_eq!(b.catalog.profile(p.id()).unwrap(), p);
        }
        assert_eq!(b.networks().iter().map(|n| n.count).sum::<usize>(), 2);
    }

    #[test]
    fn filters_details_favorites_and_network_counts_stay_consistent() {
        let (mut b, id, network) = fixture();
        b.toggle_favorite(id).unwrap();
        b.navigate(Section::Favorites);
        b.select(&id.as_uuid().to_string());
        assert_eq!(b.computers().len(), 1);
        assert!(!b.details().is_empty());
        b.toggle_favorite(id).unwrap();
        assert!(b.computers().is_empty() && b.details().is_empty());
        b.navigate(Section::Network(network));
        let destination = b
            .catalog
            .create_network(NetworkDraft {
                name: "Destination".into(),
                ..Default::default()
            })
            .unwrap();
        let mut d = b.catalog.computer(id).unwrap().data().clone();
        d.network = destination;
        b.save_computer(Some(id), d).unwrap();
        assert!(b.computers().is_empty() && b.details().is_empty());
        assert_eq!(
            b.networks()
                .iter()
                .find(|n| n.key == network.as_uuid().to_string())
                .unwrap()
                .count,
            0
        );
        b.navigate(Section::All);
        b.search = "changed.example".into();
        let mut d = b.catalog.computer(id).unwrap().data().clone();
        d.addresses[0].host = Host::parse("changed.example").unwrap();
        b.save_computer(Some(id), d).unwrap();
        assert_eq!(b.computers().len(), 1);
        assert!(!b.details().is_empty());
    }

    #[test]
    fn account_crud_stable_links_validation_and_cancel() {
        let (mut b, id, _) = fixture();
        let original = b.catalog.clone();
        let mut draft = original.computer(id).unwrap().data().clone();
        let used = draft.accounts[0].id;
        let profile = draft.default_profile.unwrap();
        b.catalog.acknowledge_profile(profile).unwrap();
        let new = new_account("Second label".into());
        draft.accounts.push(new.clone());
        draft.accounts[0].label = "Renamed label".into();
        b.save_computer(Some(id), draft.clone()).unwrap();
        assert_eq!(
            b.catalog.profile(profile).unwrap().data().account,
            Some(used)
        );
        assert_eq!(
            b.catalog.profile(profile).unwrap().recipient_review(),
            RecipientReview::Acknowledged
        );
        assert_eq!(b.catalog.account_users(id, used).unwrap(), vec![profile]);
        let saved = b.catalog.clone();
        // A cancelled form is just a detached draft.
        let mut cancelled = draft.clone();
        cancelled.accounts.clear();
        assert_eq!(b.catalog, saved);
        b.dirty = false;
        b.save_computer(Some(id), draft.clone()).unwrap();
        assert!(!b.dirty);
        draft.accounts[0].label.clear();
        assert_eq!(
            b.save_computer(Some(id), draft.clone()).unwrap_err().code,
            ErrorCode::InvalidText
        );
        assert_eq!(b.catalog, saved);
        draft = saved.computer(id).unwrap().data().clone();
        draft.accounts.retain(|a| a.id != used);
        assert_eq!(
            b.save_computer(Some(id), draft).unwrap_err().code,
            ErrorCode::ForeignReference
        );
        assert_eq!(b.catalog, saved);
        assert!(!b.dirty);
        let mut draft = saved.computer(id).unwrap().data().clone();
        draft.accounts.retain(|a| a.id != new.id);
        b.save_computer(Some(id), draft).unwrap();
        assert_eq!(
            b.catalog.profile(profile).unwrap(),
            saved.profile(profile).unwrap()
        );
        assert_eq!(
            b.catalog.computer(id).unwrap().data().default_profile,
            Some(profile)
        );
        assert_eq!(b.catalog.computer(id).unwrap().data().accounts.len(), 1);
    }

    #[test]
    fn account_rows_preserve_opaque_sources_and_copy_clears_them() {
        let (mut b, id, _) = fixture();
        for source in [
            CredentialSource::WindowsExisting(LocalBindingId::random()),
            CredentialSource::PortableVault(CredentialId::random()),
            CredentialSource::Ask,
        ] {
            let mut draft = b.catalog.computer(id).unwrap().data().clone();
            draft.accounts[0].source = source;
            b.save_computer(Some(id), draft.clone()).unwrap();
            let old = draft.accounts[0].clone();
            let mut row = account_row(&old, "Synthetic RDP".into());
            row.label = "Edited".into();
            row.source = 0; // Display is not an authority to change opaque bindings.
            let copy = new_account(format!("{} — copy", row.label));
            let base = vec![old.clone(), copy.clone()];
            let rows = ModelRc::new(VecModel::from(vec![row, account_row(&copy, String::new())]));
            draft.accounts = accounts(&base, &rows);
            assert_eq!(draft.accounts[0].id, old.id);
            assert_eq!(draft.accounts[0].source, source);
            assert_eq!(draft.accounts[1].source, CredentialSource::Ask);
            assert_ne!(copy.id, old.id);
            assert_eq!(b.catalog.computer(id).unwrap().data().accounts[0], old);
            b.save_computer(Some(id), draft).unwrap();
            assert_eq!(
                b.catalog.profiles().next().unwrap().data().account,
                Some(old.id)
            );
        }
    }

    #[test]
    fn address_rows_keep_identity_purpose_and_validate_all_host_types() {
        let (b, id, _) = fixture();
        let draft = b.catalog.computer(id).unwrap().data();
        let rows = ModelRc::new(VecModel::from(vec![
            crate::AddressItem {
                key: draft.addresses[0].id.as_uuid().to_string().into(),
                host: "2001:db8::20".into(),
                purpose: 2,
                ..Default::default()
            },
            crate::AddressItem {
                host: "new.example".into(),
                purpose: 3,
                label: "Custom".into(),
                ..Default::default()
            },
            crate::AddressItem {
                host: "192.0.2.20".into(),
                purpose: 0,
                ..Default::default()
            },
        ]));
        let parsed = addresses(draft, &rows).unwrap();
        assert_eq!(parsed[0].id, draft.addresses[0].id);
        assert_eq!(parsed[0].purpose, AddressPurpose::Remote);
        assert_eq!(parsed[1].purpose, AddressPurpose::Other("Custom".into()));
        assert!(
            parsed[1..]
                .iter()
                .all(|a| draft.addresses.iter().all(|old| old.id != a.id))
        );
        rows.set_row_data(
            0,
            crate::AddressItem {
                host: "bad host".into(),
                ..Default::default()
            },
        );
        assert_eq!(
            addresses(draft, &rows).unwrap_err().code,
            ErrorCode::InvalidHost
        );
        let duplicate = ModelRc::new(VecModel::from(vec![
            crate::AddressItem {
                host: "192.0.2.20".into(),
                purpose: 0,
                ..Default::default()
            },
            crate::AddressItem {
                host: "192.0.2.20".into(),
                purpose: 1,
                ..Default::default()
            },
        ]));
        assert_eq!(
            addresses(draft, &duplicate).unwrap_err().field,
            "address.duplicate"
        );
    }
}
