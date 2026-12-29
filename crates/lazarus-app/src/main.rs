#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
// The approved Windows binary name is Lazarus.exe, including its capitalization.
#![allow(non_snake_case)]

mod auto_probe;
mod browser;
mod clients;
mod computer_editor;
mod durable;
mod filedialog;
mod launch;
mod localization;
mod monitor;
mod network_editor;
mod operation;
mod probe;
mod profile_editor;
mod protocols;
mod rdp;
mod rdp_display;
mod rdp_import;
mod remote_wake;
mod repository_url;
mod router_lookup;
#[cfg(test)]
mod sample_catalog;
mod save_worker;
mod secret_mask;
mod session_log;
mod shell;
mod ssh_askpass;
mod ssh_hostkey;
mod storage;
mod ui_state;
mod wake_editor;
#[cfg(windows)]
mod wincred;
use zeroize::Zeroize;
#[cfg(windows)]
mod windows_icon;
#[cfg(windows)]
mod windows_registry;
mod wol;

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use browser::{Browser, Section};
use lazarus_core::ComputerSort;
use localization::Language;
use slint::{ComponentHandle, ModelRc, VecModel};
use ui_state::{Action, Page, Theme, UiState};

slint::include_modules!();

fn update_window(window: &AppWindow, state: UiState) {
    window.set_about_visible(state.page == Page::About);
    window.set_settings_visible(state.page == Page::Settings);
    window.set_dark_theme(state.theme == Theme::Dark);
}

fn action_handler(
    window: &AppWindow,
    state: &Rc<Cell<UiState>>,
    action: Action,
) -> impl Fn() + 'static {
    let window = window.as_weak();
    let state = Rc::clone(state);
    move || {
        if let Some(window) = window.upgrade() {
            let mut next = state.get();
            next.apply(action);
            state.set(next);
            update_window(&window, next);
        }
    }
}

fn main_store_status(language: Language, status: &str) -> String {
    let translated = translate_store_status(language, status);
    if status.starts_with("Locally loaded version ") || status == "No saved configuration yet." {
        String::new()
    } else {
        translated
    }
}

fn translate_store_status(language: Language, status: &str) -> String {
    if let Some(rest) = status.strip_prefix("Locally loaded version ") {
        return format!("{}{rest}", language.tr("Locally loaded version "));
    }
    if let Some(rest) = status.strip_prefix("Conflict kept. Selected version ") {
        return format!("{}{rest}", language.tr("Conflict kept. Selected version "));
    }
    match status {
        "No saved configuration yet."
        | "Conflicting configurations from different computers were kept. Choose a version."
        |         "A temporary, damaged or conflict file was ignored. Loaded a compatible copy."
        |         "Independent changes were merged in the working configuration. Save to write the result."
        | "A common ancestor is missing or the branches conflict. Choose a version or postpone."
        | "Enter the master password." => {
            language.tr(match status {
                "Independent changes were merged in the working configuration. Save to write the result." => {
                    "Independent changes were merged in the working configuration. Save to write the result."
                }
                "A common ancestor is missing or the branches conflict. Choose a version or postpone." => {
                    "A common ancestor is missing or the branches conflict. Choose a version or postpone."
                }
                "No saved configuration yet." => "No saved configuration yet.",
                "Conflicting configurations from different computers were kept. Choose a version." => {
                    "Conflicting configurations from different computers were kept. Choose a version."
                }
                "Enter the master password." => "Enter the master password.",
                _ => "A temporary, damaged or conflict file was ignored. Loaded a compatible copy.",
            })
            .into()
        }
        _ => status.to_string(),
    }
}

fn refresh_crypto(window: &AppWindow, store: &storage::Store) {
    let language = if window.get_language_code() == "RU" {
        Language::Russian
    } else {
        Language::English
    };
    window.set_encrypted_mode(store.encrypted);
    window.set_configuration_locked(store.locked);
    window.set_storage_mode(language.tr(store.storage_mode_label()).into());
}

fn apply_loaded(
    window: &AppWindow,
    browser: &mut Browser,
    store: &mut storage::Store,
    state: &Rc<Cell<UiState>>,
    loaded: Option<lazarus_core::LoadedConfig>,
) {
    if let Some(item) = loaded {
        browser.catalog = item.catalog;
        browser.table = item.preferences.table;
        browser.language =
            storage::language_from_pref(&item.preferences.language, browser.language);
        let mut next = state.get();
        next.theme = storage::theme_from_pref(&item.preferences.theme);
        state.set(next);
        update_window(window, next);
        let _ = browser.language.activate();
        window.set_language_code(browser.language.code().into());
        refresh_client_status(window, &store.local, browser.language);
    }
    browser.ensure_selection();
    store.mark_clean_baseline(
        &browser.catalog,
        browser.language,
        state.get().theme,
        browser.table,
    );
    browser.store_status = store.status.clone();
    surface_recovery(browser, store);
    refresh_dirty(browser, store, state.get().theme);
    update_browser(window, browser);
    refresh_crypto(window, store);
}

fn install_crypto(
    window: &AppWindow,
    browser: &Rc<RefCell<Browser>>,
    store: &Rc<RefCell<storage::Store>>,
    state: &Rc<Cell<UiState>>,
    runtime: &Rc<RefCell<SaveRuntime>>,
) {
    {
        let weak = window.as_weak();
        let browser = Rc::clone(browser);
        let store = Rc::clone(store);
        let state = Rc::clone(state);
        let runtime = Rc::clone(runtime);
        window.on_unlock_configuration(move || {
            let Some(window) = weak.upgrade() else { return };
            if window.get_crypto_busy() {
                return;
            }
            let password = window.get_master_password().to_string();
            let data_dir = store.borrow().data_dir.clone();
            let encrypted = store.borrow().encrypted;
            let mut worker_store = store.borrow().clone();
            let language = if window.get_language_code() == "RU" {
                Language::Russian
            } else {
                Language::English
            };
            window.set_editor_error("".into());
            window.set_crypto_busy(true);
            window.set_crypto_status(
                language
                    .tr("Checking the master password and loading the configuration.")
                    .into(),
            );
            let slot = std::sync::Arc::new(std::sync::Mutex::new(None::<
                Result<(storage::Store, Option<lazarus_core::LoadedConfig>), String>,
            >));
            let slot_worker = std::sync::Arc::clone(&slot);
            let mut password_worker = password.clone();
            std::thread::spawn(move || {
                let result = if encrypted {
                    storage::try_unlock_any(&data_dir, &password_worker)
                } else {
                    Ok(())
                };
                let outcome = match result {
                    Ok(()) => {
                        let loaded = worker_store.finish_unlock(&password_worker);
                        Ok((worker_store, loaded))
                    }
                    Err(error) => Err(error),
                };
                password_worker.zeroize();
                *slot_worker.lock().expect("unlock result") = Some(outcome);
            });
            let timer = std::rc::Rc::new(slint::Timer::default());
            let timer_done = std::rc::Rc::clone(&timer);
            let weak_done = weak.clone();
            let browser_done = Rc::clone(&browser);
            let store_done = Rc::clone(&store);
            let state_done = Rc::clone(&state);
            let runtime_done = Rc::clone(&runtime);
            timer.start(
                slint::TimerMode::Repeated,
                std::time::Duration::from_millis(40),
                move || {
                    let Some(result) = slot.lock().expect("unlock result").take() else {
                        return;
                    };
                    timer_done.stop();
                    let Some(window) = weak_done.upgrade() else { return };
                    let mut password = password.clone();
                    password.zeroize();
                    window.set_crypto_busy(false);
                    window.set_crypto_status("".into());
                    match result {
                        Ok((unlocked, loaded)) => {
                            *store_done.borrow_mut() = unlocked;
                            window.set_master_password("".into());
                            window.set_crypto_dialog(0);
                            window.set_editor_error("".into());
                            apply_loaded(
                                &window,
                                &mut browser_done.borrow_mut(),
                                &mut store_done.borrow_mut(),
                                &state_done,
                                loaded,
                            );
                            surface_recovery(
                                &mut browser_done.borrow_mut(),
                                &store_done.borrow(),
                            );
                            present_conflicts(
                                &window,
                                &mut browser_done.borrow_mut(),
                                &mut store_done.borrow_mut(),
                                state_done.get().theme,
                                true,
                            );
                            note_conflict_in_log(
                                &browser_done.borrow(),
                                &store_done.borrow(),
                                &runtime_done,
                            );
                            update_browser(&window, &browser_done.borrow());
                        }
                        Err(error) => {
                            let language = if window.get_language_code() == "RU" {
                                Language::Russian
                            } else {
                                Language::English
                            };
                            window.set_editor_error(
                                language
                                    .tr(if error.contains("Wrong") {
                                        "Wrong master password."
                                    } else if error.contains("damaged") {
                                        "The sealed configuration is damaged. Original files and authenticated copies were kept."
                                    } else {
                                        "Could not unlock the configuration."
                                    })
                                    .into(),
                            );
                        }
                    }
                },
            );
            std::mem::forget(timer);
        });
    }
    {
        let ui = ui_handles(window, browser, store, state, runtime);
        window.on_enable_encryption(move || {
            let Some(window) = ui.window.upgrade() else {
                return;
            };
            if window.get_crypto_busy() || ui.runtime.borrow().busy() {
                return;
            }
            let mut payload = ui.payload();
            payload.password = window.get_master_password().to_string();
            payload.password_confirm = window.get_master_password_confirm().to_string();
            let language = ui.browser.borrow().language;
            if payload.password != payload.password_confirm {
                payload.wipe();
                window.set_editor_error(
                    language
                        .tr("The master password confirmation does not match.")
                        .into(),
                );
                return;
            }
            if payload.password.chars().count() < 8
                || payload.password.len() > lazarus_core::MAX_PASSWORD_BYTES
            {
                payload.wipe();
                window.set_editor_error(
                    language
                        .tr("Master password must contain at least 8 characters.")
                        .into(),
                );
                return;
            }
            window.set_editor_error("".into());
            window.set_crypto_busy(true);
            start_store_op(
                &ui,
                save_worker::StoreOpKind::EnableEncryption,
                payload,
                None,
            );
        });
    }
    {
        let ui = ui_handles(window, browser, store, state, runtime);
        window.on_change_master_password(move || {
            let Some(window) = ui.window.upgrade() else {
                return;
            };
            if window.get_crypto_busy() || ui.runtime.borrow().busy() {
                return;
            }
            let mut payload = ui.payload();
            payload.password_current = window.get_master_password_current().to_string();
            payload.password = window.get_master_password().to_string();
            payload.password_confirm = window.get_master_password_confirm().to_string();
            window.set_editor_error("".into());
            window.set_crypto_busy(true);
            start_store_op(&ui, save_worker::StoreOpKind::ChangePassword, payload, None);
        });
    }
    {
        let ui = ui_handles(window, browser, store, state, runtime);
        window.on_disable_encryption(move || {
            let Some(window) = ui.window.upgrade() else {
                return;
            };
            if window.get_crypto_busy() || ui.runtime.borrow().busy() {
                return;
            }
            window.set_editor_error("".into());
            window.set_crypto_busy(true);
            let payload = ui.payload();
            start_store_op(
                &ui,
                save_worker::StoreOpKind::DisableEncryption,
                payload,
                None,
            );
        });
    }
    {
        let ui = ui_handles(window, browser, store, state, runtime);
        window.on_cancel_save(move || {
            let flagged = {
                let runtime = ui.runtime.borrow();
                match &runtime.cancel {
                    Some(cancel) => {
                        cancel.store(true, std::sync::atomic::Ordering::SeqCst);
                        true
                    }
                    None => false,
                }
            };
            if flagged {
                let mut browser = ui.browser.borrow_mut();
                browser.save_cancel_visible = false;
                browser.save_status = browser.language.tr("Finishing the save…").into();
                drop(browser);
                if let Some(window) = ui.window.upgrade() {
                    update_browser(&window, &ui.browser.borrow());
                }
            }
        });
    }
}

fn install_auto_probe(
    window: &AppWindow,
    browser: &Rc<RefCell<Browser>>,
    store: &Rc<RefCell<storage::Store>>,
) {
    let generation = Rc::new(std::sync::atomic::AtomicU64::new(0));
    let slot = std::sync::Arc::new(std::sync::Mutex::new(None::<auto_probe::ProbeBatch>));
    let in_flight = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let last_section = Rc::new(RefCell::new(String::new()));
    let weak = window.as_weak();
    let browser_timer = Rc::clone(browser);
    let store_timer = Rc::clone(store);
    let generation_timer = Rc::clone(&generation);
    let slot_timer = std::sync::Arc::clone(&slot);
    let in_flight_timer = std::sync::Arc::clone(&in_flight);
    let last_timer = Rc::clone(&last_section);
    let started = Rc::new(Cell::new(false));
    let started_timer = Rc::clone(&started);
    let last_routers = RefCell::new(Vec::new());
    let ticks = Rc::new(Cell::new(0u32));
    let ticks_timer = Rc::clone(&ticks);
    let timer = slint::Timer::default();
    timer.start(
        slint::TimerMode::Repeated,
        std::time::Duration::from_secs(1),
        move || {
            let Some(window) = weak.upgrade() else { return };
            if let Some(batch) = slot_timer.lock().expect("probe batch").take()
                && batch.generation == generation_timer.load(std::sync::atomic::Ordering::SeqCst)
            {
                let mut browser = browser_timer.borrow_mut();
                let mut changed = false;
                for (id, presence) in batch.results {
                    changed |= browser.set_presence(id, presence);
                }
                for (id, router, presence) in batch.networks {
                    changed |= browser.set_network_presence(id, router, presence);
                }
                if changed {
                    update_browser(&window, &browser);
                }
            }
            let mode = store_timer.borrow().local.probe_mode.clone();
            if mode == "off" {
                return;
            }
            if in_flight_timer.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            let section = format!("{:?}", browser_timer.borrow().section);
            let interval = store_timer.borrow().local.probe_interval_secs.max(5);
            ticks_timer.set(ticks_timer.get().saturating_add(1));
            let due_startup = !started_timer.get()
                && (mode == "startup" || mode == "periodic" || mode == "startup-network-periodic");
            let due_section = *last_timer.borrow() != section
                && (mode == "on-network"
                    || mode == "periodic"
                    || mode == "startup"
                    || mode == "startup-network-periodic");
            let due_periodic = (mode == "periodic" || mode == "startup-network-periodic")
                && ticks_timer.get() >= interval;
            let routers = auto_probe::router_targets(&browser_timer.borrow().catalog);
            let due_router = !routers.is_empty() && *last_routers.borrow() != routers;
            if due_startup || due_section || due_periodic || due_router {
                let browser = browser_timer.borrow();
                let ids = auto_probe::visible_ids(&browser);
                if ids.is_empty() && routers.is_empty() {
                    return;
                }
                *last_routers.borrow_mut() = routers;
                started_timer.set(true);
                *last_timer.borrow_mut() = section;
                ticks_timer.set(0);
                let generation = auto_probe::next_generation(&generation_timer);
                in_flight_timer.store(true, std::sync::atomic::Ordering::SeqCst);
                auto_probe::spawn_checks(
                    browser.catalog.clone(),
                    ids,
                    generation,
                    std::sync::Arc::clone(&slot_timer),
                    std::sync::Arc::clone(&in_flight_timer),
                );
            }
            let _ = window;
        },
    );
    std::mem::forget(timer);
}

fn fill_conflict_fields(window: &AppWindow, store: &storage::Store) {
    let items = store
        .unresolved_conflicts()
        .into_iter()
        .map(|conflict| {
            let secret = if conflict.kind == lazarus_core::ConflictKind::Secret {
                "secret changed"
            } else {
                conflict.field.as_str()
            };
            format!(
                "{} / {} / {} / {} | {}: {} | {}: {}",
                conflict.network,
                conflict.computer,
                conflict.object,
                secret,
                conflict.left_origin,
                conflict.left,
                conflict.right_origin,
                conflict.right
            )
        })
        .collect::<Vec<_>>();
    window.set_conflict_field_mode(store.pending_merge.is_some());
    let integrity = store
        .unresolved_conflicts()
        .iter()
        .any(|conflict| conflict.object == "catalog" && conflict.field == "integrity");
    window.set_conflict_integrity_mode(integrity);
    window.set_conflict_choices(ModelRc::new(VecModel::from(
        items
            .into_iter()
            .map(slint::SharedString::from)
            .collect::<Vec<_>>(),
    )));
}

fn offer_foreign_files(window: &AppWindow, store: &storage::Store) {
    if store.locked || store.foreign_files.is_empty() {
        return;
    }
    window.set_foreign_file_list(store.foreign_files.join(", ").into());
    window.set_dialog_kind(13);
}

fn apply_conflict_merge(browser: &mut Browser, store: &mut storage::Store, theme: Theme) -> bool {
    if store.locked || store.conflict.len() < 2 {
        return store.needs_conflict_resolution();
    }
    if store.pending_merge.is_some() || store.conflict_already_chosen() {
        return store.needs_conflict_resolution();
    }
    if let Some((merged, conflicts)) = store.try_merge_conflict() {
        browser.catalog = merged.catalog;
        browser.table = merged.preferences.table;
        browser.store_status =
            "Independent changes were merged in the working configuration. Save to write the result."
                .into();
        browser.error = if conflicts.is_empty() {
            String::new()
        } else {
            "Resolve each conflicting field. Save writes the merged revision.".into()
        };
        if conflicts.is_empty()
            && store
                .pending_merge
                .as_ref()
                .is_none_or(|pending| pending.remaining.is_empty())
        {
            store.conflict.clear();
        }
        refresh_dirty(browser, store, theme);
        store.needs_conflict_resolution()
    } else {
        browser.store_status = store.status.clone();
        browser.error =
            "A common ancestor is missing or the branches conflict. Choose a version or postpone."
                .into();
        true
    }
}

fn open_conflict_dialog(window: &AppWindow, store: &storage::Store) {
    if store.pending_merge.is_some() {
        fill_conflict_fields(window, store);
    } else {
        window.set_conflict_choices(ModelRc::new(VecModel::from(
            store
                .conflict
                .iter()
                .map(|item| slint::SharedString::from(item.label.clone()))
                .collect::<Vec<_>>(),
        )));
        window.set_conflict_field_mode(false);
    }
    window.set_conflict_index(0);
    window.set_dialog_kind(11);
}

fn present_conflicts(
    window: &AppWindow,
    browser: &mut Browser,
    store: &mut storage::Store,
    theme: Theme,
    open_dialog: bool,
) {
    if store.locked {
        return;
    }
    store.refresh_conflict_choices();
    let needs_dialog = apply_conflict_merge(browser, store, theme);
    if needs_dialog
        && !browser
            .store_status
            .starts_with("Independent changes were merged")
    {
        browser.store_status = store.status.clone();
    }
    if needs_dialog && open_dialog && window.get_dialog_kind() == 0 {
        browser.conflict_postponed = false;
        open_conflict_dialog(window, store);
    } else if !needs_dialog {
        offer_foreign_files(window, store);
    }
}

fn is_external_change_error(message: &str) -> bool {
    message.contains("Unsaved work was kept")
        || message.contains("newer or conflicting configuration")
        || message.contains("newer configuration arrived")
        || message.contains("Unconfirmed configuration files")
        || message.contains("could not be authenticated")
        || message.contains("Too many configuration files")
}

fn save_error_notice(error: &str) -> String {
    if error.contains("Unconfirmed configuration files") {
        "Unconfirmed configuration files must be moved aside before saving. Original files were kept."
            .into()
    } else if error.contains("could not be authenticated")
        || error.contains("unreadable")
        || error.contains("Too many configuration files")
        || error.contains("left unchanged")
    {
        error.to_string()
    } else if error.contains("conflicting") {
        "A newer or conflicting configuration arrived. Unsaved work was kept.".into()
    } else if error.contains("newer configuration") {
        "A newer configuration arrived from another computer. Unsaved work was kept.".into()
    } else if error.contains("Resolve every conflict") {
        "Resolve each conflicting field. Save writes the merged revision.".into()
    } else if error.contains("Another Lazarus instance") {
        "Another Lazarus instance is writing this folder. Unsaved work was kept.".into()
    } else if error.contains("read-only") {
        "The configuration folder is read-only. Unsaved work was kept.".into()
    } else {
        "Could not save the configuration.".into()
    }
}

fn external_change_notice(message: &str) -> String {
    if message.contains("Unconfirmed configuration files") {
        "Unconfirmed configuration files were found in the configuration folder. Unsaved work was kept."
            .into()
    } else if message.contains("could not be authenticated")
        || message.contains("Too many configuration files")
    {
        message.to_string()
    } else if message.contains("conflicting") {
        "A newer or conflicting configuration arrived. Unsaved work was kept.".into()
    } else if message.contains("newer configuration") {
        "A newer configuration arrived from another computer. Unsaved work was kept.".into()
    } else {
        message.to_string()
    }
}

fn surface_recovery(browser: &mut Browser, store: &storage::Store) {
    if let Some(notice) = &store.recovery {
        let message = format!(
            "{}{} {}. {} {}. {}",
            browser.language.tr("Loaded authenticated "),
            browser.language.tr(notice.source.label()),
            notice.revision_id,
            browser.language.tr("Revision date"),
            notice.date_utc(),
            browser.language.tr(
                "The damaged original was kept. Newer unsaved data may be missing. The recovered catalog is not written back automatically."
            )
        );
        browser.store_status = message.clone();
        browser.error = message;
    }
}

fn keep_working_catalog_after_quarantine(
    browser: &mut Browser,
    store: &storage::Store,
    theme: Theme,
) {
    browser.ensure_selection();
    refresh_dirty(browser, store, theme);
    browser.store_status = store.status.clone();
    browser.error.clear();
}

/// State shared between UI callbacks and the background storage worker.
pub(crate) struct SaveRuntime {
    scheduler: save_worker::SaveScheduler,
    slot: std::sync::Arc<std::sync::Mutex<Option<save_worker::StoreOutcome>>>,
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    running: Option<save_worker::StoreOpKind>,
    sent_secrets: Vec<lazarus_core::SecretRecord>,
    quit_after_save: bool,
    exit_when_idle: bool,
    pending_local_clients: bool,
    wake_armed: bool,
    session_log: Option<Rc<RefCell<session_log::SessionLog>>>,
    log_window: Option<slint::Weak<LogWindow>>,
    conflict_log_key: String,
}

impl SaveRuntime {
    fn new() -> Self {
        Self {
            scheduler: save_worker::SaveScheduler::new(save_worker::SAVE_DEBOUNCE),
            slot: std::sync::Arc::new(std::sync::Mutex::new(None)),
            cancel: None,
            running: None,
            sent_secrets: Vec::new(),
            quit_after_save: false,
            exit_when_idle: false,
            pending_local_clients: false,
            wake_armed: false,
            session_log: None,
            log_window: None,
            conflict_log_key: String::new(),
        }
    }

    fn busy(&self) -> bool {
        self.running.is_some()
    }

    fn blocks_conflict_resolution(&self) -> bool {
        matches!(
            self.running,
            Some(
                save_worker::StoreOpKind::Save
                    | save_worker::StoreOpKind::EnableEncryption
                    | save_worker::StoreOpKind::ChangePassword
                    | save_worker::StoreOpKind::DisableEncryption
            )
        )
    }
}

#[derive(Clone)]
pub(crate) struct UiHandles {
    pub window: slint::Weak<AppWindow>,
    pub browser: Rc<RefCell<Browser>>,
    pub store: Rc<RefCell<storage::Store>>,
    pub state: Rc<Cell<UiState>>,
    pub runtime: Rc<RefCell<SaveRuntime>>,
}

pub(crate) fn ui_handles(
    window: &AppWindow,
    browser: &Rc<RefCell<Browser>>,
    store: &Rc<RefCell<storage::Store>>,
    state: &Rc<Cell<UiState>>,
    runtime: &Rc<RefCell<SaveRuntime>>,
) -> UiHandles {
    UiHandles {
        window: window.as_weak(),
        browser: Rc::clone(browser),
        store: Rc::clone(store),
        state: Rc::clone(state),
        runtime: Rc::clone(runtime),
    }
}

impl UiHandles {
    fn payload(&self) -> save_worker::StorePayload {
        let browser = self.browser.borrow();
        save_worker::StorePayload::new(
            browser.catalog.clone(),
            browser.language,
            self.state.get().theme,
            browser.table,
        )
    }
}

fn refresh_dirty(browser: &mut Browser, store: &storage::Store, theme: Theme) {
    browser.dirty = !store.matches_saved(&browser.catalog, browser.language, theme, browser.table);
    if browser.dirty {
        if browser.dirty_since.is_none() {
            browser.dirty_since = Some(std::time::Instant::now());
        }
    } else {
        browser.dirty_since = None;
    }
    browser.save_status = saved_label(browser.language, store, browser.dirty);
    if browser.save_in_flight {
        browser.save_status = browser.language.tr("Saving the configuration…").into();
    }
}

fn autosave_index(mode: &str) -> i32 {
    match mode {
        "off" => 0,
        "immediate" => 1,
        "3" => 2,
        "15" => 4,
        _ => 3,
    }
}

fn autosave_from_index(index: i32) -> &'static str {
    match index {
        0 => "off",
        1 => "immediate",
        2 => "3",
        4 => "15",
        _ => "5",
    }
}

fn autosave_delay(mode: &str) -> Option<std::time::Duration> {
    match mode {
        "3" => Some(std::time::Duration::from_secs(3 * 60)),
        "5" => Some(std::time::Duration::from_secs(5 * 60)),
        "15" => Some(std::time::Duration::from_secs(15 * 60)),
        _ => None,
    }
}

pub(crate) fn maybe_autosave(ui: &UiHandles) {
    let immediate = {
        let browser = ui.browser.borrow();
        let store = ui.store.borrow();
        if store.locked || !browser.dirty {
            return;
        }
        if store.local.autosave == "immediate" {
            true
        } else {
            let due = autosave_delay(&store.local.autosave).is_some_and(|delay| {
                browser
                    .dirty_since
                    .is_some_and(|started| started.elapsed() >= delay)
            });
            if !due {
                return;
            }
            false
        }
    };
    if immediate {
        note_pending_save(ui);
    } else {
        ui.runtime
            .borrow_mut()
            .scheduler
            .request_now(std::time::Instant::now());
        pump_save(ui);
    }
}

/// A dirty edit happened: debounce and start the background save when due.
fn note_pending_save(ui: &UiHandles) {
    ui.runtime
        .borrow_mut()
        .scheduler
        .request(std::time::Instant::now());
    pump_save(ui);
    arm_save_wake(ui);
}

/// Explicit save request (button, Save and exit). Returns true when a worker started.
fn request_save(ui: &UiHandles, quit_after: bool) -> bool {
    let Some(window) = ui.window.upgrade() else {
        return false;
    };
    if ui.store.borrow().locked {
        let mut browser = ui.browser.borrow_mut();
        browser.error = "Enter the master password.".into();
        drop(browser);
        update_browser(&window, &ui.browser.borrow());
        return false;
    }
    {
        let mut store = ui.store.borrow_mut();
        store.refresh_conflict_choices();
        if store.needs_conflict_resolution() {
            drop(store);
            let mut browser = ui.browser.borrow_mut();
            browser.conflict_postponed = false;
            if browser.error.is_empty()
                || is_external_change_error(&browser.error)
                || browser.error.contains("Choose a version")
            {
                browser.error = if ui.store.borrow().pending_merge.is_some() {
                    "Resolve each conflicting field. Save writes the merged revision.".into()
                } else {
                    "A common ancestor is missing or the branches conflict. Choose a version or postpone."
                        .into()
                };
            }
            browser.store_status = ui.store.borrow().status.clone();
            open_conflict_dialog(&window, &ui.store.borrow());
            drop(browser);
            update_browser(&window, &ui.browser.borrow());
            return false;
        }
    }
    {
        let mut runtime = ui.runtime.borrow_mut();
        if quit_after {
            runtime.quit_after_save = true;
        }
        runtime.scheduler.request_now(std::time::Instant::now());
    }
    pump_save(ui)
}

/// Starts a queued save when the worker is free. Returns true when a save was started.
fn pump_save(ui: &UiHandles) -> bool {
    {
        let mut runtime = ui.runtime.borrow_mut();
        if runtime.busy() || !runtime.scheduler.take_due(std::time::Instant::now()) {
            return false;
        }
        runtime.cancel = None;
    }
    launch_save(ui);
    true
}

/// Wakes the UI once the debounce deadline passes even without further input.
fn arm_save_wake(ui: &UiHandles) {
    let delay = {
        let mut runtime = ui.runtime.borrow_mut();
        if runtime.wake_armed || runtime.busy() {
            return;
        }
        match runtime.scheduler.due_at() {
            Some(at) => {
                runtime.wake_armed = true;
                at.saturating_duration_since(std::time::Instant::now())
            }
            None => return,
        }
    };
    let next = ui.clone();
    slint::Timer::single_shot(delay.max(std::time::Duration::from_millis(20)), move || {
        next.runtime.borrow_mut().wake_armed = false;
        if !pump_save(&next) {
            arm_save_wake(&next);
        }
    });
}

fn launch_save(ui: &UiHandles) {
    let payload = ui.payload();
    let worker_store = ui.store.borrow().clone();
    let sent_secrets = worker_store.secrets.clone();
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let slot = {
        let mut runtime = ui.runtime.borrow_mut();
        runtime.running = Some(save_worker::StoreOpKind::Save);
        runtime.cancel = Some(std::sync::Arc::clone(&cancel));
        runtime.sent_secrets = sent_secrets;
        std::sync::Arc::clone(&runtime.slot)
    };
    {
        let mut browser = ui.browser.borrow_mut();
        browser.save_in_flight = true;
        browser.save_cancel_visible = true;
        browser.save_status = browser.language.tr("Saving the configuration…").into();
    }
    save_worker::spawn(
        save_worker::StoreOpKind::Save,
        worker_store,
        payload,
        Some(cancel),
        slot,
    );
    poll_store_outcome(ui.clone());
}

fn start_store_op(
    ui: &UiHandles,
    kind: save_worker::StoreOpKind,
    payload: save_worker::StorePayload,
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) {
    let worker_store = ui.store.borrow().clone();
    let sent_secrets = worker_store.secrets.clone();
    let slot = {
        let mut runtime = ui.runtime.borrow_mut();
        runtime.running = Some(kind);
        runtime.cancel = cancel.clone();
        runtime.sent_secrets = sent_secrets;
        std::sync::Arc::clone(&runtime.slot)
    };
    save_worker::spawn(kind, worker_store, payload, cancel, slot);
    poll_store_outcome(ui.clone());
}

fn poll_store_outcome(ui: UiHandles) {
    slint::Timer::single_shot(std::time::Duration::from_millis(40), move || {
        let outcome = {
            let runtime = ui.runtime.borrow();
            runtime.slot.lock().expect("store outcome").take()
        };
        match outcome {
            Some(outcome) => {
                if let Some(window) = ui.window.upgrade() {
                    finish_store_op(&window, &ui, outcome);
                } else {
                    let mut runtime = ui.runtime.borrow_mut();
                    runtime.running = None;
                    runtime.cancel = None;
                }
            }
            None => poll_store_outcome(ui),
        }
    });
}

fn persist_local_clients(window: &AppWindow, ui: &UiHandles) {
    let saved = ui.store.borrow_mut().save_local_clients().is_ok();
    let mut browser = ui.browser.borrow_mut();
    browser.error = if saved {
        "".into()
    } else {
        "Could not save the configuration.".into()
    };
    drop(browser);
    update_browser(window, &ui.browser.borrow());
}

fn finish_store_op(window: &AppWindow, ui: &UiHandles, outcome: save_worker::StoreOutcome) {
    let save_worker::StoreOutcome {
        kind,
        store: mut worker_store,
        result,
        notice,
    } = outcome;
    {
        let mut store = ui.store.borrow_mut();
        let keep_secrets = store.secrets != ui.runtime.borrow().sent_secrets;
        let keep_resolution = kind == save_worker::StoreOpKind::CheckExternal
            && (store.conflict_already_chosen() || store.pending_merge.is_some());
        if keep_resolution {
            store.adopt_scan_state(&worker_store);
        } else {
            store.adopt_background(&worker_store, keep_secrets);
        }
    }
    worker_store.wipe_secrets();

    let mut restart_save = false;
    let mut apply_local = false;
    let mut quit = false;
    {
        let mut runtime = ui.runtime.borrow_mut();
        runtime.running = None;
        runtime.cancel = None;
        if kind == save_worker::StoreOpKind::Save {
            if result.is_ok() {
                restart_save = runtime.scheduler.finish();
            } else {
                runtime.scheduler.abandon();
            }
        }
        if runtime.exit_when_idle && !runtime.busy() {
            runtime.exit_when_idle = false;
            runtime.scheduler.abandon();
            restart_save = false;
            quit = true;
        }
        if runtime.pending_local_clients && !runtime.busy() && !quit {
            runtime.pending_local_clients = false;
            apply_local = true;
        }
    }

    let external_notice = if kind == save_worker::StoreOpKind::CheckExternal {
        notice
    } else {
        None
    };
    let mut redraw = external_notice.is_some() || kind == save_worker::StoreOpKind::CheckExternal;
    {
        let mut browser = ui.browser.borrow_mut();
        match kind {
            save_worker::StoreOpKind::Save => {
                redraw = true;
                browser.save_in_flight = false;
                browser.save_cancel_visible = false;
                match &result {
                    Ok(()) => {
                        browser.error.clear();
                        browser.store_status = ui.store.borrow().status.clone();
                    }
                    Err(error) if error == storage::SAVE_CANCELLED => {
                        browser.error = error.clone();
                    }
                    Err(error) => {
                        browser.error = save_error_notice(error);
                        eprintln!("{error}");
                    }
                }
                refresh_dirty(&mut browser, &ui.store.borrow(), ui.state.get().theme);
                let language = browser.language;
                match &result {
                    Ok(()) => {
                        let store = ui.store.borrow();
                        let when = store
                            .last_saved_at
                            .map(storage::format_unix_utc)
                            .unwrap_or_else(|| "unknown time".into());
                        let origin = store
                            .last_saved_origin
                            .clone()
                            .filter(|name| !name.trim().is_empty())
                            .unwrap_or_else(|| "this computer".into());
                        let revision = store
                            .revision_id
                            .map(storage::short_id)
                            .unwrap_or_else(|| "unknown".into());
                        drop(store);
                        ui.runtime.borrow_mut().conflict_log_key.clear();
                        session_record(
                            &ui.runtime,
                            language,
                            &format!(
                                "Configuration saved. Revision {revision} from {origin} at {when}."
                            ),
                        );
                    }
                    Err(error) if error == storage::SAVE_CANCELLED => {
                        session_record(&ui.runtime, language, "Configuration save was cancelled.");
                    }
                    Err(error) => {
                        session_record(
                            &ui.runtime,
                            language,
                            &format!("Configuration save failed: {}", save_error_notice(error)),
                        );
                    }
                }
                let quit_after = ui.runtime.borrow().quit_after_save;
                if quit_after && result.is_ok() && !restart_save && !browser.dirty {
                    ui.runtime.borrow_mut().quit_after_save = false;
                    quit = true;
                } else if quit_after && result.is_err() && !restart_save {
                    ui.runtime.borrow_mut().quit_after_save = false;
                    window.set_dialog_kind(5);
                }
            }

            save_worker::StoreOpKind::EnableEncryption => {
                redraw = true;
                window.set_crypto_busy(false);
                match &result {
                    Ok(()) => {
                        window.set_master_password("".into());
                        window.set_master_password_confirm("".into());
                        window.set_crypto_dialog(0);
                        window.set_editor_error("".into());
                        refresh_crypto(window, &ui.store.borrow());
                    }
                    Err(error) => {
                        let language = browser.language;
                        let text = if error == "The master password confirmation does not match." {
                            language.tr("The master password confirmation does not match.")
                        } else if error.contains("at least 8") {
                            language.tr("Master password must contain at least 8 characters.")
                        } else {
                            language.tr("Could not save the configuration.")
                        };
                        window.set_editor_error(text.into());
                    }
                }
            }
            save_worker::StoreOpKind::ChangePassword => {
                redraw = true;
                window.set_crypto_busy(false);
                match &result {
                    Ok(()) => {
                        window.set_master_password("".into());
                        window.set_master_password_confirm("".into());
                        window.set_master_password_current("".into());
                        window.set_crypto_dialog(0);
                        window.set_editor_error("".into());
                    }
                    Err(error) => {
                        let language = browser.language;
                        window.set_editor_error(
                            language
                                .tr(if error.contains("Wrong") {
                                    "Wrong master password."
                                } else if error.contains("confirmation") {
                                    "The master password confirmation does not match."
                                } else if error.contains("temp")
                                    || error.contains("sealed container")
                                {
                                    "Could not change the master password."
                                } else {
                                    "Master password must contain at least 8 characters."
                                })
                                .into(),
                        );
                    }
                }
            }
            save_worker::StoreOpKind::DisableEncryption => {
                redraw = true;
                window.set_crypto_busy(false);
                match &result {
                    Ok(()) => {
                        window.set_crypto_dialog(0);
                        refresh_crypto(window, &ui.store.borrow());
                    }
                    Err(error) => window.set_editor_error(error.clone().into()),
                }
            }
            save_worker::StoreOpKind::CheckExternal => {
                let store = ui.store.borrow();
                if !browser
                    .store_status
                    .starts_with("Independent changes were merged")
                {
                    browser.store_status = store.status.clone();
                }
                if let Some(message) = external_notice {
                    let stale_conflict =
                        message.contains("conflicting") && !store.needs_conflict_resolution();
                    if !stale_conflict && window.get_dialog_kind() != 11 {
                        browser.error = external_change_notice(&message);
                    } else if stale_conflict && is_external_change_error(&browser.error) {
                        browser.error.clear();
                    }
                    if store.needs_conflict_resolution()
                        && !browser.conflict_postponed
                        && window.get_dialog_kind() == 0
                    {
                        drop(store);
                        open_conflict_dialog(window, &ui.store.borrow());
                    }
                } else if is_external_change_error(&browser.error)
                    && !store.needs_conflict_resolution()
                {
                    browser.error.clear();
                }
            }
        }
    }
    if kind == save_worker::StoreOpKind::CheckExternal {
        note_conflict_in_log(&ui.browser.borrow(), &ui.store.borrow(), &ui.runtime);
    }
    if redraw {
        update_browser(window, &ui.browser.borrow());
    }
    if apply_local {
        persist_local_clients(window, ui);
    }
    if restart_save {
        launch_save(ui);
    } else {
        pump_save(ui);
        arm_save_wake(ui);
    }
    if quit && let Err(error) = slint::quit_event_loop() {
        show_startup_error(&error.to_string());
    }
}

fn saved_label(language: Language, store: &storage::Store, dirty: bool) -> String {
    if dirty {
        return language.tr("Unsaved changes").into();
    }
    match store.last_saved_at {
        Some(unix) => {
            let stamp = storage::format_unix_local(unix);
            match store
                .last_saved_origin
                .as_deref()
                .map(str::trim)
                .filter(|origin| !origin.is_empty())
            {
                Some(origin) => format!("{} {} · {}", language.tr("Saved"), stamp, origin),
                None => format!("{} {}", language.tr("Saved"), stamp),
            }
        }
        None => language.tr("Not saved yet").into(),
    }
}

fn session_record(runtime: &Rc<RefCell<SaveRuntime>>, language: Language, message: &str) {
    let handles = {
        let runtime = runtime.borrow();
        match (&runtime.session_log, &runtime.log_window) {
            (Some(log), Some(window)) => Some((Rc::clone(log), window.clone())),
            _ => None,
        }
    };
    if let Some((log, window)) = handles {
        record_session(&log, &window, language, message);
    }
}

fn conflict_log_key(store: &storage::Store) -> String {
    if store.locked || !store.needs_conflict_resolution() {
        return String::new();
    }
    if store.pending_merge.is_some() {
        let fields = store
            .unresolved_conflicts()
            .iter()
            .map(|item| format!("{} / {}", item.object, item.field))
            .collect::<Vec<_>>()
            .join("; ");
        let heads = store
            .conflict
            .iter()
            .map(|item| item.label.clone())
            .collect::<Vec<_>>()
            .join("; ");
        format!("field merge [{fields}] among [{heads}]")
    } else {
        store
            .conflict
            .iter()
            .map(|item| item.label.clone())
            .collect::<Vec<_>>()
            .join("; ")
    }
}

fn note_conflict_in_log(
    browser: &Browser,
    store: &storage::Store,
    runtime: &Rc<RefCell<SaveRuntime>>,
) {
    let key = conflict_log_key(store);
    if key.is_empty() {
        runtime.borrow_mut().conflict_log_key.clear();
        return;
    }
    if runtime.borrow().conflict_log_key == key {
        return;
    }
    runtime.borrow_mut().conflict_log_key = key.clone();
    session_record(
        runtime,
        browser.language,
        &format!("Configuration conflict appeared: {key}"),
    );
}

fn probe_mode_index(mode: &str) -> i32 {
    match mode {
        "off" => 0,
        "startup" => 1,
        "periodic" => 3,
        "startup-network-periodic" => 4,
        _ => 2,
    }
}

fn probe_mode_from_index(index: i32) -> &'static str {
    match index {
        0 => "off",
        1 => "startup",
        3 => "periodic",
        4 => "startup-network-periodic",
        _ => "on-network",
    }
}

fn ssh_plan_target(plan: &LaunchPlan) -> Option<(String, u16)> {
    let computer = plan.catalog.computer(plan.computer).ok()?;
    let profile = plan.catalog.profile(plan.profile).ok()?;
    let lazarus_core::ProfileTarget::Ssh { address, port, .. } = &profile.data().target else {
        return None;
    };
    let host = computer
        .data()
        .addresses
        .iter()
        .find(|item| item.id == *address)?
        .host
        .as_str()
        .to_owned();
    Some((host, port.get()))
}

fn launch_error_text(error: rdp::LaunchError) -> String {
    match error {
        rdp::LaunchError::Spawn(detail)
            if detail.contains("Fingerprint:")
                || detail.contains("host key")
                || detail.contains("SSH") =>
        {
            detail
        }
        other => other.message().into(),
    }
}

fn fingerprints_overlap(left: &str, right: &str) -> bool {
    left.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .any(|line| right.lines().any(|other| other.trim() == line))
}

/// The user confirmed a non-empty fingerprint that matches (or overlaps) what the endpoint
/// presents now. An empty confirmed fingerprint never trusts anything.
fn fingerprint_confirms(pending: &str, current: &str) -> bool {
    let pending = pending.trim();
    let current = current.trim();
    !pending.is_empty() && (pending == current || fingerprints_overlap(current, pending))
}

fn clear_pending_host_key(browser: &mut Browser) {
    browser.pending_host_fingerprint.clear();
    browser.pending_host_lines.clear();
    browser.pending_ssh_host.clear();
    browser.pending_ssh_port = 0;
    browser.pending_dialog_kind = 0;
    browser.pending_retry_connect = false;
}

fn remember_pending_ssh_target(browser: &mut Browser, computer: Option<lazarus_core::ComputerId>) {
    browser.pending_dialog_kind = 0;
    let Some(id) = computer.or_else(|| browser.selected_id()) else {
        return;
    };
    let Ok(machine) = browser.catalog.computer(id) else {
        return;
    };
    if let Some(profile) = browser.active_profile(id)
        && let Ok(profile) = browser.catalog.profile(profile)
        && let lazarus_core::ProfileTarget::Ssh { address, port, .. } = &profile.data().target
        && let Some(item) = machine
            .data()
            .addresses
            .iter()
            .find(|item| item.id == *address)
    {
        browser.pending_ssh_host = item.host.as_str().to_owned();
        browser.pending_ssh_port = port.get();
        return;
    }
    let Ok(network) = browser.catalog.network(machine.data().network) else {
        return;
    };
    for method in &network.data().wake_methods {
        let endpoint = match &method.kind {
            lazarus_core::WakeKind::Keenetic { endpoint, .. }
            | lazarus_core::WakeKind::LinuxSshRelay { endpoint, .. } => endpoint,
            _ => continue,
        };
        browser.pending_ssh_host = endpoint.host.as_str().to_owned();
        browser.pending_ssh_port = endpoint.port.get();
        return;
    }
}

fn refresh_client_status(window: &AppWindow, local: &storage::LocalSettings, language: Language) {
    let detected = clients::detect();
    window.set_detect_rdp_status(
        language
            .tr(clients::readable_status(&local.rdp_client, &detected.mstsc))
            .into(),
    );
    window.set_detect_ssh_status(
        language
            .tr(clients::readable_status(
                &local.ssh_client,
                &detected.openssh,
            ))
            .into(),
    );
    window.set_detect_terminal_status(
        language
            .tr(clients::readable_status(
                &local.terminal_client,
                &detected.windows_terminal,
            ))
            .into(),
    );
    window.set_detect_putty_compatible_status(
        language
            .tr(clients::readable_status(
                &local.putty_compatible_path(),
                &clients::putty_family_detected(&detected),
            ))
            .into(),
    );
    window.set_detect_mobaxterm_status(
        language
            .tr(clients::readable_status(
                &local.mobaxterm_client,
                &detected.mobaxterm,
            ))
            .into(),
    );
    window.set_detect_twindesk_status(
        language
            .tr(clients::readable_status(
                &local.twindesk_client,
                &detected.twindesk,
            ))
            .into(),
    );
    window.set_detect_tailremote_status(
        language
            .tr(clients::readable_status(
                &local.tailremote_client,
                &detected.tailremote,
            ))
            .into(),
    );
}

fn update_browser(window: &AppWindow, browser: &Browser) {
    let computers: Vec<_> = browser
        .computers()
        .into_iter()
        .map(|c| ComputerItem {
            key: c.key.into(),
            name: c.name.into(),
            os: c.os.into(),
            network: c.network.into(),
            addresses: c.addresses.into(),
            profile: c.profile.into(),
            profiles: ModelRc::new(VecModel::from(
                c.profiles
                    .into_iter()
                    .map(|profile| ProfileLaunchItem {
                        key: profile.key.into(),
                        name: profile.name.into(),
                        protocol: profile.protocol.into(),
                        is_default: profile.is_default,
                    })
                    .collect::<Vec<_>>(),
            )),
            wake: c.wake.into(),
            favorite: c.favorite,
            selected: c.selected,
            status: c.status.code(),
            status_text: c.status.label(browser.language).into(),
        })
        .collect();
    window.set_result_count(computers.len() as i32);
    let selected = computers.iter().find(|computer| computer.selected);
    window.set_details_status(selected.map_or(0, |computer| computer.status));
    window.set_details_status_text(
        selected
            .map(|computer| {
                format!(
                    "{} · {}",
                    computer.status_text,
                    browser.language.tr(if computer.status == 0 {
                        "Not checked"
                    } else {
                        "Checked for the selected profile"
                    })
                )
                .into()
            })
            .unwrap_or_default(),
    );
    let selected_row = browser.computers().into_iter().find(|row| row.selected);
    window.set_details_computer_key(
        selected_row
            .as_ref()
            .map(|row| row.key.clone())
            .unwrap_or_default()
            .into(),
    );
    window.set_details_computer_name(
        selected_row
            .as_ref()
            .map(|row| row.name.clone())
            .unwrap_or_default()
            .into(),
    );
    window.set_details_profiles(ModelRc::new(VecModel::from(
        selected_row
            .map(|row| {
                row.profiles
                    .into_iter()
                    .map(|profile| ProfileLaunchItem {
                        key: profile.key.into(),
                        name: profile.name.into(),
                        protocol: profile.protocol.into(),
                        is_default: profile.is_default,
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default(),
    )));
    window.set_computers(ModelRc::new(VecModel::from(computers)));
    window.set_networks(ModelRc::new(VecModel::from(
        browser
            .networks()
            .into_iter()
            .map(|n| NetworkItem {
                key: n.key.into(),
                name: n.name.into(),
                count: n.count as i32,
                selected: n.selected,
                status: n.status.code(),
                status_label: n.status_label.into(),
            })
            .collect::<Vec<_>>(),
    )));
    window.set_section_title(browser.title().into());
    window.set_network_description(browser.network_description().into());
    window.set_favorites_visible(browser.section == Section::Favorites);
    window.set_all_visible(browser.section == Section::All);
    window.set_search_text(browser.search.clone().into());
    window.set_sort_index(match browser.sort {
        ComputerSort::Name => 0,
        ComputerSort::Network => 1,
        ComputerSort::FavoriteFirst => 2,
    });
    window.set_table_view(browser.table);
    window.set_empty_message(browser.empty_message().into());
    window.set_empty_add_actions(browser.empty_add_actions());
    window.set_filters_active(browser.filters_active());
    window.set_details_text(browser.details().into());
    window.set_details_groups(ModelRc::new(VecModel::from(
        browser
            .detail_groups()
            .into_iter()
            .map(|(title, body)| DetailGroup {
                title: title.into(),
                body: body.into(),
            })
            .collect::<Vec<_>>(),
    )));
    window.set_error_text(browser.language.tr_text(&browser.error).into());
    window.set_host_key_fingerprint(browser.pending_host_fingerprint.clone().into());
    if window.get_dialog_kind() == 0 && browser.error.contains("Confirm the SSH host key") {
        window.set_dialog_kind(12);
    }
    window.set_error_is_notice(browser::is_notice(&browser.error));
    window.set_error_is_warning(browser::is_warning(&browser.error));
    window.set_wait_active(browser.wait_active);
    let stage = browser.language.tr(browser.operation_stage);
    window.set_operation_stage(if browser.operation_method.is_empty() {
        stage.into()
    } else {
        format!("{stage} · {}", browser.operation_method).into()
    });
    window.set_operation_target(browser.operation_target.clone().into());
    window.set_operation_busy(!browser.operation_stage.is_empty());
    window.set_operation_connect(browser.operation_connect);
    window.set_connecting_key(browser.connecting_key.clone().into());
    window.set_store_status(main_store_status(browser.language, &browser.store_status).into());
    window.set_settings_store_status(
        translate_store_status(browser.language, &browser.store_status).into(),
    );
    window.set_network_selected(matches!(browser.section, Section::Network(_)));
    window.set_unsaved(browser.dirty);
    window.set_save_status(browser.save_status.clone().into());
    window.set_save_tooltip(browser.save_status.clone().into());
    window.set_save_cancel_visible(browser.save_cancel_visible);
    window.set_save_error(browser.error == "Could not save the configuration.");
    window.set_apply_saves(window.get_autosave_mode() == 1);
}

fn browser_handler<T: 'static>(
    window: &AppWindow,
    browser: &Rc<RefCell<Browser>>,
    store: &Rc<RefCell<storage::Store>>,
    state: &Rc<Cell<UiState>>,
    runtime: &Rc<RefCell<SaveRuntime>>,
    apply: impl Fn(&mut Browser, T) + 'static,
) -> impl Fn(T) + 'static {
    let ui = ui_handles(window, browser, store, state, runtime);
    move |value| {
        if let Some(window) = ui.window.upgrade() {
            {
                let mut browser = ui.browser.borrow_mut();
                apply(&mut browser, value);
                refresh_dirty(&mut browser, &ui.store.borrow(), ui.state.get().theme);
            }
            maybe_autosave(&ui);
            update_browser(&window, &ui.browser.borrow());
        }
    }
}

fn run(language: Language) -> Result<(), slint::PlatformError> {
    slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("software".into())
        .select()?;

    let mut store = storage::Store::open_portable();
    let loaded = store.load_catalog();
    let language = loaded
        .as_ref()
        .map(|item| storage::language_from_pref(&item.preferences.language, language))
        .unwrap_or(language);
    let window = AppWindow::new()?;
    language.activate()?;
    window.set_language_code(language.code().into());
    let mut initial_state = UiState::default();
    if let Some(item) = &loaded {
        initial_state.theme = storage::theme_from_pref(&item.preferences.theme);
    }
    let state = Rc::new(Cell::new(initial_state));
    update_window(&window, state.get());
    window.set_app_version(env!("CARGO_PKG_VERSION").into());
    window.set_local_rdp_client(store.local.rdp_client.clone().into());
    window.set_local_ssh_client(store.local.ssh_client.clone().into());
    window.set_local_terminal_client(store.local.terminal_client.clone().into());
    window.set_local_putty_compatible_client(store.local.putty_compatible_path().into());
    window.set_local_mobaxterm_client(store.local.mobaxterm_client.clone().into());
    window.set_local_twindesk_client(store.local.twindesk_client.clone().into());
    window.set_local_tailremote_client(store.local.tailremote_client.clone().into());
    window.set_local_browser(store.local.browser.clone().into());
    window.set_probe_mode(probe_mode_index(&store.local.probe_mode));
    window.set_probe_interval(store.local.probe_interval_secs.to_string().into());
    window.set_autosave_mode(autosave_index(&store.local.autosave));
    window.set_session_log_enabled(store.local.session_log);
    window.set_apply_saves(store.local.autosave == "immediate");
    refresh_client_status(&window, &store.local, language);
    window.set_portable_root_path(store.root.display().to_string().into());
    window.set_shared_config_path(store.data_dir.display().to_string().into());
    window.set_local_settings_path(
        storage::local_settings_folder(&store.root)
            .display()
            .to_string()
            .into(),
    );
    window.set_storage_mode(language.tr(store.storage_mode_label()).into());
    window.set_encrypted_mode(store.encrypted);
    window.set_configuration_locked(store.locked);
    if store.locked {
        window.set_crypto_dialog(1);
    }
    let repository =
        repository_url::github_repository(env!("LAZARUS_REPOSITORY")).unwrap_or_default();
    window.set_repository_url(repository.clone().into());
    let weak = window.as_weak();
    window.on_open_repository(move || {
        if repository_url::github_repository(&repository).as_deref() != Some(&repository) {
            return;
        }
        if !open_https_repository(&repository)
            && let Some(window) = weak.upgrade()
        {
            let language = if window.get_language_code() == "RU" {
                Language::Russian
            } else {
                Language::English
            };
            window.set_link_error(
                language
                    .tr("Could not open the browser. The address is shown above.")
                    .into(),
            );
        }
    });
    window.on_show_computers(action_handler(&window, &state, Action::ShowComputers));
    window.on_show_about(action_handler(&window, &state, Action::ShowAbout));
    window.on_show_settings(action_handler(&window, &state, Action::ShowSettings));
    let mut initial_browser = Browser::default();
    initial_browser.language = language;
    if let Some(item) = loaded {
        initial_browser.catalog = item.catalog;
        initial_browser.table = item.preferences.table;
    } else if store.load_error.is_some() && !store.locked {
        initial_browser.error = store.load_error.clone().unwrap_or_else(|| {
            "Could not load the configuration. The damaged file was kept aside.".into()
        });
    } else if !store.foreign_files.is_empty() {
        initial_browser.error = format!(
            "Unconfirmed files were kept: {}. Move them aside before saving.",
            store.foreign_files.join(", ")
        );
    }
    initial_browser.store_status = store.status.clone();
    surface_recovery(&mut initial_browser, &store);
    store.mark_clean_baseline(
        &initial_browser.catalog,
        initial_browser.language,
        state.get().theme,
        initial_browser.table,
    );
    refresh_dirty(&mut initial_browser, &store, state.get().theme);
    apply_conflict_merge(&mut initial_browser, &mut store, state.get().theme);
    let browser = Rc::new(RefCell::new(initial_browser));
    let store = Rc::new(RefCell::new(store));
    let runtime = Rc::new(RefCell::new(SaveRuntime::new()));
    let session_log = Rc::new(RefCell::new(session_log::SessionLog::open(
        &store.borrow().local_dir,
        store.borrow().local.session_log,
    )));
    {
        let mut runtime = runtime.borrow_mut();
        runtime.session_log = Some(Rc::clone(&session_log));
    }
    let log_window = LogWindow::new()?;
    runtime.borrow_mut().log_window = Some(log_window.as_weak());
    note_conflict_in_log(&browser.borrow(), &store.borrow(), &runtime);
    log_window.set_dark_theme(state.get().theme == Theme::Dark);
    refresh_log_window(&log_window, &session_log.borrow(), language);
    {
        let log_window_show = log_window.as_weak();
        let session_log_show = Rc::clone(&session_log);
        let browser_show = Rc::clone(&browser);
        window.on_show_session_log(move || {
            if let Some(log_window) = log_window_show.upgrade() {
                refresh_log_window(
                    &log_window,
                    &session_log_show.borrow(),
                    browser_show.borrow().language,
                );
                let _ = log_window.show();
                log_window.set_scroll_token(log_window.get_scroll_token().wrapping_add(1));
                log_window.invoke_scroll_to_end();
                #[cfg(windows)]
                windows_icon::focus_window_by_titles(&["Session log", "Журнал сессии"]);
            }
        });
    }
    {
        let log_window_copy = log_window.as_weak();
        let session_log_copy = Rc::clone(&session_log);
        let browser_copy = Rc::clone(&browser);
        log_window.on_copy_all(move || {
            if let Some(log_window) = log_window_copy.upgrade() {
                let language = browser_copy.borrow().language;
                log_window.set_log_status(
                    match shell::copy_text(&session_log_copy.borrow().text()) {
                        Ok(()) => language.tr("Session log copied.").into(),
                        Err(_) => language.tr("Could not copy the session log.").into(),
                    },
                );
            }
        });
    }
    {
        let log_window_selected = log_window.as_weak();
        let browser_selected = Rc::clone(&browser);
        log_window.on_copy_selected(move || {
            if let Some(log_window) = log_window_selected.upgrade() {
                let language = browser_selected.borrow().language;
                let copied =
                    log_window.get_selection_copied() || log_window.invoke_copy_selection();
                log_window.set_selection_copied(false);
                log_window.set_log_status(if copied {
                    language.tr("Selected log text copied.").into()
                } else {
                    language.tr("Select log text before copying.").into()
                });
            }
        });
    }
    {
        let log_window_refresh = log_window.as_weak();
        let session_log_refresh = Rc::clone(&session_log);
        let browser_refresh = Rc::clone(&browser);
        log_window.on_refresh_log(move || {
            session_log_refresh.borrow_mut().reload();
            if let Some(log_window) = log_window_refresh.upgrade() {
                refresh_log_window(
                    &log_window,
                    &session_log_refresh.borrow(),
                    browser_refresh.borrow().language,
                );
                log_window.invoke_scroll_to_end();
                log_window.set_log_status(
                    browser_refresh
                        .borrow()
                        .language
                        .tr("Log refreshed.")
                        .into(),
                );
            }
        });
    }
    {
        let log_window_reload = log_window.as_weak();
        let session_log_reload = Rc::clone(&session_log);
        let browser_reload = Rc::clone(&browser);
        let reload_timer = slint::Timer::default();
        reload_timer.start(
            slint::TimerMode::Repeated,
            std::time::Duration::from_secs(1),
            move || {
                let Some(log_window) = log_window_reload.upgrade() else {
                    return;
                };
                if !log_window.get_auto_reload() || !log_window.window().is_visible() {
                    return;
                }
                let before = session_log_reload.borrow().text();
                session_log_reload.borrow_mut().reload();
                let after = session_log_reload.borrow().text();
                if before != after {
                    refresh_log_window(
                        &log_window,
                        &session_log_reload.borrow(),
                        browser_reload.borrow().language,
                    );
                    log_window.invoke_scroll_to_end();
                }
            },
        );
        std::mem::forget(reload_timer);
    }
    {
        let log_window_clear = log_window.as_weak();
        let session_log_clear = Rc::clone(&session_log);
        let browser_clear = Rc::clone(&browser);
        log_window.on_clear_log(move || {
            session_log_clear.borrow_mut().clear();
            if let Some(log_window) = log_window_clear.upgrade() {
                refresh_log_window(
                    &log_window,
                    &session_log_clear.borrow(),
                    browser_clear.borrow().language,
                );
                log_window.set_log_status(
                    browser_clear
                        .borrow()
                        .language
                        .tr("Session log cleared.")
                        .into(),
                );
            }
        });
    }
    {
        let log_window_close = log_window.as_weak();
        log_window.on_close_log(move || {
            if let Some(log_window) = log_window_close.upgrade() {
                let _ = log_window.hide();
            }
        });
    }
    {
        let log_window_hide = log_window.as_weak();
        log_window.window().on_close_requested(move || {
            if let Some(log_window) = log_window_hide.upgrade() {
                let _ = log_window.hide();
            }
            slint::CloseRequestResponse::KeepWindowShown
        });
    }
    {
        let store_theme = Rc::clone(&store);
        let browser_theme = Rc::clone(&browser);
        let state_theme = Rc::clone(&state);
        let window_theme = window.as_weak();
        let log_window = log_window.clone_strong();
        window.on_toggle_theme(move || {
            if let Some(window) = window_theme.upgrade() {
                let mut next = state_theme.get();
                next.apply(Action::ToggleTheme);
                state_theme.set(next);
                update_window(&window, next);
                log_window.set_dark_theme(next.theme == Theme::Dark);
                refresh_dirty(
                    &mut browser_theme.borrow_mut(),
                    &store_theme.borrow(),
                    next.theme,
                );
                update_browser(&window, &browser_theme.borrow());
            }
        });
    }
    update_browser(&window, &browser.borrow());
    {
        let weak = window.as_weak();
        let browser_conflict = Rc::clone(&browser);
        let store_conflict = Rc::clone(&store);
        let state_conflict = Rc::clone(&state);
        let runtime_conflict = Rc::clone(&runtime);
        window.on_resolve_conflict(move || {
            if let Some(window) = weak.upgrade() {
                if runtime_conflict.borrow().blocks_conflict_resolution() {
                    return;
                }
                let index = window.get_conflict_index().max(0) as usize;
                let mut store = store_conflict.borrow_mut();
                if store.pending_merge.is_some() {
                    let unresolved = store.unresolved_conflicts();
                    if unresolved.is_empty() {
                        if let Some(pending) = store.pending_merge.clone() {
                            let mut browser = browser_conflict.borrow_mut();
                            browser.catalog = pending.catalog;
                            browser.store_status = "Independent changes were merged in the working configuration. Save to write the result.".into();
                            browser.error.clear();
                            browser.conflict_postponed = false;
                            refresh_dirty(&mut browser, &store, state_conflict.get().theme);
                            session_record(
                                &runtime_conflict,
                                browser.language,
                                "Independent changes were merged in the working configuration. Save to write the result.",
                            );
                            window.set_dialog_kind(0);
                            update_browser(&window, &browser);
                        }
                        return;
                    }
                    let Some(conflict) = unresolved.get(index).cloned() else {
                        return;
                    };
                    let choice = match window.get_conflict_action() {
                        1 => lazarus_core::ConflictChoice::Right,
                        2 => lazarus_core::ConflictChoice::KeepBoth,
                        3 => lazarus_core::ConflictChoice::AcceptDelete,
                        4 => lazarus_core::ConflictChoice::KeepObject,
                        _ => lazarus_core::ConflictChoice::Left,
                    };
                    if conflict.object == "catalog"
                        && conflict.field == "integrity"
                        && !matches!(
                            choice,
                            lazarus_core::ConflictChoice::Left | lazarus_core::ConflictChoice::Right
                        )
                    {
                        let mut browser = browser_conflict.borrow_mut();
                        browser.error = "Accepting an integrity conflict replaces the working catalog with one complete revision. Original revision files stay on disk.".into();
                        update_browser(&window, &browser);
                        return;
                    }
                    match store.choose_merge_value(&conflict.id, choice) {
                        Some(catalog) => {
                            let mut browser = browser_conflict.borrow_mut();
                            browser.catalog = catalog;
                            browser.error.clear();
                            browser.conflict_postponed = false;
                            fill_conflict_fields(&window, &store);
                            refresh_dirty(&mut browser, &store, state_conflict.get().theme);
                            let action = match choice {
                                lazarus_core::ConflictChoice::Right => "the right value",
                                lazarus_core::ConflictChoice::KeepBoth => "keeping both values",
                                lazarus_core::ConflictChoice::AcceptDelete => "accepting deletion",
                                lazarus_core::ConflictChoice::KeepObject => "keeping the changed object",
                                lazarus_core::ConflictChoice::Left => "the left value",
                            };
                            session_record(
                                &runtime_conflict,
                                browser.language,
                                &format!(
                                    "Configuration conflict field resolved: {} / {} by {action}.",
                                    conflict.object, conflict.field
                                ),
                            );
                            if store.unresolved_conflicts().is_empty() {
                                session_record(
                                    &runtime_conflict,
                                    browser.language,
                                    "Independent changes were merged in the working configuration. Save to write the result.",
                                );
                            }
                            update_browser(&window, &browser);
                        }
                        None => {
                            let mut browser = browser_conflict.borrow_mut();
                            browser.error = store.last_merge_error.clone().unwrap_or_else(|| {
                                "This conflict resolution was refused. Original revisions were kept."
                                    .into()
                            });
                            update_browser(&window, &browser);
                        }
                    }
                    return;
                }
                let Some(choice) = store.conflict.get(index).cloned() else {
                    return;
                };
                if let Some(loaded) = store.choose_conflict(choice.revision_id) {
                    let mut browser = browser_conflict.borrow_mut();
                    browser.catalog = loaded.catalog;
                    browser.table = loaded.preferences.table;
                    browser.language =
                        storage::language_from_pref(&loaded.preferences.language, browser.language);
                    let mut next = state_conflict.get();
                    next.theme = storage::theme_from_pref(&loaded.preferences.theme);
                    state_conflict.set(next);
                    update_window(&window, next);
                    refresh_dirty(&mut browser, &store, next.theme);
                    browser.store_status = store.status.clone();
                    browser.error = "".into();
                    browser.conflict_postponed = false;
                    session_record(
                        &runtime_conflict,
                        browser.language,
                        &format!(
                            "Configuration conflict resolved by choosing version {} from {} saved at {}. Save writes the resolving revision.",
                            storage::short_id(choice.revision_id),
                            choice.loaded.origin_name,
                            storage::format_unix_utc(choice.loaded.saved_at_unix)
                        ),
                    );
                    window.set_dialog_kind(0);
                    update_browser(&window, &browser);
                }
            }
        });
    }
    if store.borrow().needs_conflict_resolution() {
        open_conflict_dialog(&window, &store.borrow());
    } else {
        offer_foreign_files(&window, &store.borrow());
    }
    {
        let weak = window.as_weak();
        let browser_foreign = Rc::clone(&browser);
        let store_foreign = Rc::clone(&store);
        let state_foreign = Rc::clone(&state);
        let runtime_foreign = Rc::clone(&runtime);
        window.on_quarantine_foreign_files(move || {
            if let Some(window) = weak.upgrade() {
                if runtime_foreign.borrow().busy() {
                    return;
                }
                let mut store = store_foreign.borrow_mut();
                match store.quarantine_foreign_files() {
                    Ok(()) => {
                        let mut browser = browser_foreign.borrow_mut();
                        keep_working_catalog_after_quarantine(
                            &mut browser,
                            &store,
                            state_foreign.get().theme,
                        );
                        window.set_dialog_kind(0);
                        update_browser(&window, &browser);
                    }
                    Err(error) => {
                        let mut browser = browser_foreign.borrow_mut();
                        browser.error = error;
                        update_browser(&window, &browser);
                    }
                }
            }
        });
    }
    {
        let weak = window.as_weak();
        let browser_host = Rc::clone(&browser);
        let store_host = Rc::clone(&store);
        let session_log_host = Rc::clone(&session_log);
        let log_window_host = log_window.as_weak();
        window.on_confirm_host_key(move || {
            if let Some(window) = weak.upgrade() {
                let mut browser = browser_host.borrow_mut();
                let store = store_host.borrow();
                let fingerprint = browser.pending_host_fingerprint.clone();
                let resume = browser.pending_dialog_kind;
                let retry_connect = browser.pending_retry_connect;
                let pending_host = browser.pending_ssh_host.clone();
                let pending_port = browser.pending_ssh_port.max(1);
                let pending_lines = browser.pending_host_lines.clone();
                let mut endpoints = Vec::new();
                if !pending_host.is_empty() {
                    endpoints.push((pending_host, pending_port));
                } else {
                    for network in browser.catalog.networks() {
                        for method in &network.data().wake_methods {
                            let endpoint = match &method.kind {
                                lazarus_core::WakeKind::Keenetic { endpoint, .. }
                                | lazarus_core::WakeKind::LinuxSshRelay { endpoint, .. } => {
                                    endpoint
                                }
                                _ => continue,
                            };
                            endpoints.push((
                                endpoint.host.as_str().to_owned(),
                                endpoint.port.get(),
                            ));
                        }
                    }
                }
                let mut trusted = false;
                if !pending_lines.is_empty()
                    && !fingerprint.is_empty()
                    && ssh_hostkey::trust_host_keys(&store.local_dir, &pending_lines).is_ok()
                {
                    trusted = true;
                } else {
                    for (host, port) in endpoints {
                        match ssh_hostkey::inspect_host_key(&store.local_dir, &host, port) {
                            ssh_hostkey::HostKeyStatus::Unknown {
                                fingerprint: current,
                                lines,
                            } if fingerprint_confirms(&fingerprint, &current) => {
                                if ssh_hostkey::trust_host_keys(&store.local_dir, &lines).is_ok() {
                                    trusted = true;
                                    break;
                                }
                            }
                            ssh_hostkey::HostKeyStatus::Trusted => {
                                trusted = true;
                                break;
                            }
                            ssh_hostkey::HostKeyStatus::Changed { fingerprint } => {
                                browser.error = format!(
                                    "The SSH host key changed. The operation was blocked. Fingerprint: {fingerprint}"
                                );
                                clear_pending_host_key(&mut browser);
                                window.set_dialog_kind(0);
                                update_browser(&window, &browser);
                                return;
                            }
                            _ => {}
                        }
                    }
                }
                if trusted {
                    browser.error = if resume == 6 || resume == 7 || retry_connect {
                        "SSH host key saved.".into()
                    } else {
                        "SSH host key saved. Repeat the lookup or wake operation.".into()
                    };
                    record_session(
                        &session_log_host,
                        &log_window_host,
                        browser.language,
                        &browser.error,
                    );
                    clear_pending_host_key(&mut browser);
                }
                window.set_dialog_kind(resume);
                update_browser(&window, &browser);
                drop(browser);
                drop(store);
                if trusted && (resume == 6 || resume == 7) {
                    window.invoke_lookup_router_clients();
                } else if trusted && retry_connect {
                    window.invoke_connect_selected();
                }
            }
        });
    }
    let weak = window.as_weak();
    let translated_browser = Rc::clone(&browser);
    let translated_store = Rc::clone(&store);
    let translated_state = Rc::clone(&state);
    let session_log_language = Rc::clone(&session_log);
    let log_window_language = log_window.as_weak();
    window.on_toggle_language(move || {
        if let Some(window) = weak.upgrade() {
            let mut browser = translated_browser.borrow_mut();
            let next = browser.language.toggle();
            if let Err(error) = next.activate() {
                show_startup_error(&error.to_string());
                return;
            }
            // Translation is presentation-only: do not navigate, reset filters,
            // clear selection.
            browser.language = next;
            window.set_language_code(next.code().into());
            if !window.get_link_error().is_empty() {
                window.set_link_error(
                    next.tr("Could not open the browser. The address is shown above.")
                        .into(),
                );
            }
            refresh_dirty(
                &mut browser,
                &translated_store.borrow(),
                translated_state.get().theme,
            );
            let store = translated_store.borrow();
            refresh_client_status(&window, &store.local, next);
            window.set_storage_mode(next.tr(store.storage_mode_label()).into());
            update_browser(&window, &browser);
            if let Some(log_window) = log_window_language.upgrade() {
                refresh_log_window(&log_window, &session_log_language.borrow(), next);
            }
        }
    });
    window.on_navigate(browser_handler(
        &window,
        &browser,
        &store,
        &state,
        &runtime,
        |b, section: i32| {
            b.navigate(if section == 1 {
                Section::Favorites
            } else {
                Section::All
            });
        },
    ));
    window.on_choose_network(browser_handler(
        &window,
        &browser,
        &store,
        &state,
        &runtime,
        |b, key: slint::SharedString| b.navigate_network(&key),
    ));
    window.on_search_changed(browser_handler(
        &window,
        &browser,
        &store,
        &state,
        &runtime,
        |b, text: slint::SharedString| {
            b.search = text.to_string();
            b.clear_selection();
        },
    ));
    window.on_sort_changed(browser_handler(
        &window,
        &browser,
        &store,
        &state,
        &runtime,
        |b, index: i32| {
            b.sort = match index {
                1 => ComputerSort::Network,
                2 => ComputerSort::FavoriteFirst,
                _ => ComputerSort::Name,
            };
        },
    ));
    window.on_set_table(browser_handler(
        &window,
        &browser,
        &store,
        &state,
        &runtime,
        |b, enabled| b.table = enabled,
    ));
    window.on_select_computer(browser_handler(
        &window,
        &browser,
        &store,
        &state,
        &runtime,
        |b, key: slint::SharedString| b.select(&key),
    ));
    let reset = browser_handler(&window, &browser, &store, &state, &runtime, |b, ()| {
        b.reset_filters()
    });
    window.on_reset_filters(move || reset(()));
    let clear = browser_handler(&window, &browser, &store, &state, &runtime, |b, ()| {
        b.clear_selection()
    });
    window.on_clear_selection(move || clear(()));
    let cancel_wait = Rc::new(RefCell::new(std::sync::Arc::new(
        std::sync::atomic::AtomicBool::new(false),
    )));
    let recipient_pending: Rc<RefCell<Option<PendingRecipient>>> = Rc::new(RefCell::new(None));
    {
        let weak = window.as_weak();
        let browser_connect = Rc::clone(&browser);
        let store_connect = Rc::clone(&store);
        let cancel_connect = Rc::clone(&cancel_wait);
        let recipient_connect = Rc::clone(&recipient_pending);
        let session_log_connect = Rc::clone(&session_log);
        let log_window_connect = log_window.as_weak();
        window.on_connect_selected(move || {
            start_profile_action(
                &weak,
                &browser_connect,
                &store_connect,
                &cancel_connect,
                &session_log_connect,
                &log_window_connect,
                &recipient_connect,
                ProfileAction::Connect,
            );
        });
    }
    {
        let weak = window.as_weak();
        let browser_check = Rc::clone(&browser);
        let store_check = Rc::clone(&store);
        let cancel_check = Rc::clone(&cancel_wait);
        let recipient_check = Rc::clone(&recipient_pending);
        let session_log_check = Rc::clone(&session_log);
        let log_window_check = log_window.as_weak();
        window.on_check_selected(move || {
            start_profile_action(
                &weak,
                &browser_check,
                &store_check,
                &cancel_check,
                &session_log_check,
                &log_window_check,
                &recipient_check,
                ProfileAction::Check,
            );
        });
    }
    {
        let weak = window.as_weak();
        let browser_wake = Rc::clone(&browser);
        let store_wake = Rc::clone(&store);
        let cancel_wake = Rc::clone(&cancel_wait);
        let recipient_wake = Rc::clone(&recipient_pending);
        let session_log_wake = Rc::clone(&session_log);
        let log_window_wake = log_window.as_weak();
        window.on_wake_selected(move || {
            start_profile_action(
                &weak,
                &browser_wake,
                &store_wake,
                &cancel_wake,
                &session_log_wake,
                &log_window_wake,
                &recipient_wake,
                ProfileAction::Wake,
            );
        });
    }
    {
        let weak = window.as_weak();
        let browser_wake_connect = Rc::clone(&browser);
        let store_wake_connect = Rc::clone(&store);
        let cancel_wake_connect = Rc::clone(&cancel_wait);
        let recipient_wake_connect = Rc::clone(&recipient_pending);
        let session_log_wake_connect = Rc::clone(&session_log);
        let log_window_wake_connect = log_window.as_weak();
        window.on_wake_connect_selected(move || {
            start_profile_action(
                &weak,
                &browser_wake_connect,
                &store_wake_connect,
                &cancel_wake_connect,
                &session_log_wake_connect,
                &log_window_wake_connect,
                &recipient_wake_connect,
                ProfileAction::WakeConnect,
            );
        });
    }
    {
        let weak = window.as_weak();
        let browser_profile = Rc::clone(&browser);
        let store_profile = Rc::clone(&store);
        let cancel_profile = Rc::clone(&cancel_wait);
        let recipient_profile = Rc::clone(&recipient_pending);
        let session_log_profile = Rc::clone(&session_log);
        let log_window_profile = log_window.as_weak();
        window.on_connect_profile(move |computer, profile| {
            {
                let mut browser = browser_profile.borrow_mut();
                browser.select(&computer);
                browser.pending_profile = browser.profile_id(&profile);
            }
            start_profile_action(
                &weak,
                &browser_profile,
                &store_profile,
                &cancel_profile,
                &session_log_profile,
                &log_window_profile,
                &recipient_profile,
                ProfileAction::Connect,
            );
        });
    }
    {
        let weak = window.as_weak();
        let browser_default = Rc::clone(&browser);
        let store_default = Rc::clone(&store);
        let cancel_default = Rc::clone(&cancel_wait);
        let recipient_default = Rc::clone(&recipient_pending);
        let session_log_default = Rc::clone(&session_log);
        let log_window_default = log_window.as_weak();
        window.on_connect_default(move |computer| {
            {
                let mut browser = browser_default.borrow_mut();
                browser.select(&computer);
                browser.pending_profile = None;
            }
            start_profile_action(
                &weak,
                &browser_default,
                &store_default,
                &cancel_default,
                &session_log_default,
                &log_window_default,
                &recipient_default,
                ProfileAction::Connect,
            );
        });
    }
    {
        let weak = window.as_weak();
        let browser_direct = Rc::clone(&browser);
        let store_direct = Rc::clone(&store);
        let cancel_direct = Rc::clone(&cancel_wait);
        let recipient_direct = Rc::clone(&recipient_pending);
        let session_log_direct = Rc::clone(&session_log);
        let log_window_direct = log_window.as_weak();
        window.on_connect_direct(move |computer, profile| {
            {
                let mut browser = browser_direct.borrow_mut();
                if !computer.is_empty() {
                    browser.select(&computer);
                }
                if !profile.is_empty() {
                    browser.pending_profile = browser.profile_id(&profile);
                }
            }
            start_profile_action(
                &weak,
                &browser_direct,
                &store_direct,
                &cancel_direct,
                &session_log_direct,
                &log_window_direct,
                &recipient_direct,
                ProfileAction::Direct,
            );
        });
    }
    {
        let weak = window.as_weak();
        let browser_menu = Rc::clone(&browser);
        let store_menu = Rc::clone(&store);
        let cancel_menu = Rc::clone(&cancel_wait);
        let recipient_menu = Rc::clone(&recipient_pending);
        let session_log_menu = Rc::clone(&session_log);
        let log_window_menu = log_window.as_weak();
        window.on_computer_menu_action(move |kind, key| {
            {
                let mut browser = browser_menu.borrow_mut();
                browser.select(&key);
            }
            let action = match kind {
                1 => ProfileAction::Check,
                2 => ProfileAction::Wake,
                3 => ProfileAction::Direct,
                _ => return,
            };
            start_profile_action(
                &weak,
                &browser_menu,
                &store_menu,
                &cancel_menu,
                &session_log_menu,
                &log_window_menu,
                &recipient_menu,
                action,
            );
        });
    }
    {
        let cancel_button = Rc::clone(&cancel_wait);
        let weak = window.as_weak();
        let browser_cancel = Rc::clone(&browser);
        let session_log_cancel = Rc::clone(&session_log);
        let log_window_cancel = log_window.as_weak();
        window.on_cancel_wait(move || {
            cancel_button
                .borrow()
                .store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(window) = weak.upgrade() {
                let mut browser = browser_cancel.borrow_mut();
                browser.wait_active = false;
                browser.operation_stage = "";
                browser.operation_target.clear();
                browser.connecting_key.clear();
                browser.operation_connect = false;
                browser.operation_method.clear();
                browser.error = "Wait cancelled. The client was not started.".into();
                record_session(
                    &session_log_cancel,
                    &log_window_cancel,
                    browser.language,
                    "Wait cancelled. The client was not started.",
                );
                update_browser(&window, &browser);
            }
        });
    }
    {
        let weak = window.as_weak();
        let browser_confirm = Rc::clone(&browser);
        let store_confirm = Rc::clone(&store);
        let state_confirm = Rc::clone(&state);
        let cancel_confirm = Rc::clone(&cancel_wait);
        let session_log_confirm = Rc::clone(&session_log);
        let log_window_confirm = log_window.as_weak();
        let pending_confirm = Rc::clone(&recipient_pending);
        window.on_confirm_recipient(move || {
            let Some(window) = weak.upgrade() else { return };
            let Some(pending) = pending_confirm.borrow_mut().take() else {
                window.set_dialog_kind(0);
                return;
            };
            let mut confirmed = true;
            {
                let mut browser = browser_confirm.borrow_mut();
                for target in &pending.targets {
                    let result = match *target {
                        RecipientTarget::Computer(id) => browser.catalog.acknowledge_computer(id),
                        RecipientTarget::Profile(id) => browser.catalog.acknowledge_profile(id),
                        RecipientTarget::WakeMethod(network, method) => {
                            browser.catalog.acknowledge_wake_method(network, method)
                        }
                    };
                    if result.is_err() {
                        confirmed = false;
                        browser.error = "The recipient could not be confirmed.".into();
                    }
                }
                refresh_dirty(
                    &mut browser,
                    &store_confirm.borrow(),
                    state_confirm.get().theme,
                );
            }
            window.set_dialog_kind(0);
            update_browser(&window, &browser_confirm.borrow());
            if confirmed {
                start_profile_action(
                    &weak,
                    &browser_confirm,
                    &store_confirm,
                    &cancel_confirm,
                    &session_log_confirm,
                    &log_window_confirm,
                    &pending_confirm,
                    pending.action,
                );
            }
        });
    }
    {
        let weak = window.as_weak();
        let store_paths = Rc::clone(&store);
        window.on_open_config_folder(move || {
            if let Some(window) = weak.upgrade() {
                let store = store_paths.borrow();
                let language = if window.get_language_code() == "RU" {
                    Language::Russian
                } else {
                    Language::English
                };
                window.set_path_status(match shell::open_folder(&store.data_dir) {
                    Ok(()) => language.tr("Opened the configuration folder.").into(),
                    Err(_) => language.tr("Could not open the folder.").into(),
                });
            }
        });
    }
    {
        let weak = window.as_weak();
        let store_paths = Rc::clone(&store);
        window.on_open_local_folder(move || {
            if let Some(window) = weak.upgrade() {
                let store = store_paths.borrow();
                let language = if window.get_language_code() == "RU" {
                    Language::Russian
                } else {
                    Language::English
                };
                window.set_path_status(
                    match shell::open_folder(&storage::local_settings_folder(&store.root)) {
                        Ok(()) => language.tr("Opened the local settings folder.").into(),
                        Err(_) => language.tr("Could not open the folder.").into(),
                    },
                );
            }
        });
    }
    {
        let weak = window.as_weak();
        let store_paths = Rc::clone(&store);
        window.on_copy_config_path(move || {
            if let Some(window) = weak.upgrade() {
                let store = store_paths.borrow();
                let language = if window.get_language_code() == "RU" {
                    Language::Russian
                } else {
                    Language::English
                };
                window.set_path_status(
                    match shell::copy_text(&store.data_dir.display().to_string()) {
                        Ok(()) => language.tr("Configuration path copied.").into(),
                        Err(_) => language.tr("Could not copy the path.").into(),
                    },
                );
            }
        });
    }
    {
        let weak = window.as_weak();
        let store_paths = Rc::clone(&store);
        window.on_copy_local_path(move || {
            if let Some(window) = weak.upgrade() {
                let store = store_paths.borrow();
                let language = if window.get_language_code() == "RU" {
                    Language::Russian
                } else {
                    Language::English
                };
                window.set_path_status(
                    match shell::copy_text(
                        &storage::local_settings_folder(&store.root)
                            .display()
                            .to_string(),
                    ) {
                        Ok(()) => language.tr("Local settings path copied.").into(),
                        Err(_) => language.tr("Could not copy the path.").into(),
                    },
                );
            }
        });
    }
    {
        let ui_local = ui_handles(&window, &browser, &store, &state, &runtime);
        window.on_save_local_clients(move || {
            if let Some(window) = ui_local.window.upgrade() {
                {
                    let mut store = ui_local.store.borrow_mut();
                    store.local.rdp_client = window.get_local_rdp_client().to_string();
                    store.local.ssh_client = window.get_local_ssh_client().to_string();
                    store.local.terminal_client = window.get_local_terminal_client().to_string();
                    store.local.putty_compatible_client =
                        window.get_local_putty_compatible_client().to_string();
                    store.local.putty_client.clear();
                    store.local.kitty_client.clear();
                    store.local.rutty_client.clear();
                    store.local.mobaxterm_client = window.get_local_mobaxterm_client().to_string();
                    store.local.twindesk_client = window.get_local_twindesk_client().to_string();
                    store.local.tailremote_client =
                        window.get_local_tailremote_client().to_string();
                    store.local.browser = window.get_local_browser().to_string();
                }
                if ui_local.runtime.borrow().busy() {
                    ui_local.runtime.borrow_mut().pending_local_clients = true;
                    return;
                }
                persist_local_clients(&window, &ui_local);
            }
        });
    }
    {
        let ui_settings = ui_handles(&window, &browser, &store, &state, &runtime);
        let session_log_apply = Rc::clone(&session_log);
        let log_window_apply = log_window.as_weak();
        window.on_apply_local_settings(move || {
            if let Some(window) = ui_settings.window.upgrade() {
                let session_log_enabled = {
                    let mut store = ui_settings.store.borrow_mut();
                    store.local.probe_mode = probe_mode_from_index(window.get_probe_mode()).into();
                    store.local.probe_interval_secs = window
                        .get_probe_interval()
                        .trim()
                        .parse()
                        .ok()
                        .filter(|value| (5..=3600).contains(value))
                        .unwrap_or(30);
                    window.set_probe_interval(store.local.probe_interval_secs.to_string().into());
                    store.local.rdp_client = window.get_local_rdp_client().to_string();
                    store.local.ssh_client = window.get_local_ssh_client().to_string();
                    store.local.terminal_client = window.get_local_terminal_client().to_string();
                    store.local.putty_compatible_client =
                        window.get_local_putty_compatible_client().to_string();
                    store.local.putty_client.clear();
                    store.local.kitty_client.clear();
                    store.local.rutty_client.clear();
                    store.local.mobaxterm_client = window.get_local_mobaxterm_client().to_string();
                    store.local.twindesk_client = window.get_local_twindesk_client().to_string();
                    store.local.tailremote_client =
                        window.get_local_tailremote_client().to_string();
                    store.local.browser = window.get_local_browser().to_string();
                    store.local.autosave = autosave_from_index(window.get_autosave_mode()).into();
                    store.local.session_log = window.get_session_log_enabled();
                    window.set_apply_saves(store.local.autosave == "immediate");
                    store.local.session_log
                };
                session_log_apply
                    .borrow_mut()
                    .set_enabled(session_log_enabled);
                if let Some(log_window) = log_window_apply.upgrade() {
                    refresh_log_window(
                        &log_window,
                        &session_log_apply.borrow(),
                        ui_settings.browser.borrow().language,
                    );
                }
                if ui_settings.runtime.borrow().busy() {
                    ui_settings.runtime.borrow_mut().pending_local_clients = true;
                    return;
                }
                persist_local_clients(&window, &ui_settings);
            }
        });
    }
    {
        let weak = window.as_weak();
        let store_paths = Rc::clone(&store);
        window.on_rescan_clients(move || {
            if let Some(window) = weak.upgrade() {
                let store = store_paths.borrow();
                let language = if window.get_language_code() == "RU" {
                    Language::Russian
                } else {
                    Language::English
                };
                refresh_client_status(&window, &store.local, language);
            }
        });
    }
    {
        let weak = window.as_weak();
        window.on_browse_client(move |kind| {
            if let Some(window) = weak.upgrade()
                && let Some(path) = filedialog::pick_open_file("Programs", "*.exe")
            {
                let value = path.display().to_string();
                match kind {
                    0 => window.set_local_rdp_client(value.into()),
                    1 => window.set_local_ssh_client(value.into()),
                    2 => window.set_local_terminal_client(value.into()),
                    3 => window.set_local_twindesk_client(value.into()),
                    4 => window.set_local_tailremote_client(value.into()),
                    9 => window.set_local_putty_compatible_client(value.into()),
                    10 => window.set_local_mobaxterm_client(value.into()),
                    _ => window.set_local_browser(value.into()),
                }
            }
        });
    }
    {
        let weak = window.as_weak();
        window.on_use_detected_client(move |kind| {
            if let Some(window) = weak.upgrade() {
                let detected = clients::detect();
                let path = match kind {
                    0 => detected.mstsc,
                    1 => detected.openssh,
                    2 => detected.windows_terminal,
                    3 => detected.twindesk,
                    4 => detected.tailremote,
                    9 => clients::putty_family_detected(&detected),
                    10 => detected.mobaxterm,
                    _ => None,
                };
                if let Some(path) = path {
                    let value = path.display().to_string();
                    match kind {
                        0 => window.set_local_rdp_client(value.into()),
                        1 => window.set_local_ssh_client(value.into()),
                        2 => window.set_local_terminal_client(value.into()),
                        3 => window.set_local_twindesk_client(value.into()),
                        4 => window.set_local_tailremote_client(value.into()),
                        9 => window.set_local_putty_compatible_client(value.into()),
                        10 => window.set_local_mobaxterm_client(value.into()),
                        _ => {}
                    }
                }
            }
        });
    }
    {
        let ui_probe = ui_handles(&window, &browser, &store, &state, &runtime);
        window.on_save_probe_settings(move || {
            if let Some(window) = ui_probe.window.upgrade() {
                {
                    let mut store = ui_probe.store.borrow_mut();
                    store.local.probe_mode = probe_mode_from_index(window.get_probe_mode()).into();
                    store.local.probe_interval_secs = window
                        .get_probe_interval()
                        .trim()
                        .parse()
                        .ok()
                        .filter(|value| (5..=3600).contains(value))
                        .unwrap_or(30);
                    window.set_probe_interval(store.local.probe_interval_secs.to_string().into());
                }
                if ui_probe.runtime.borrow().busy() {
                    ui_probe.runtime.borrow_mut().pending_local_clients = true;
                    return;
                }
                persist_local_clients(&window, &ui_probe);
            }
        });
    }
    install_crypto(&window, &browser, &store, &state, &runtime);
    install_network_editor(
        &window,
        &browser,
        &store,
        &state,
        &log_window,
        &runtime,
        &recipient_pending,
    );
    computer_editor::install(&window, &browser, &store, &state, &runtime);
    {
        let ui_poll = ui_handles(&window, &browser, &store, &state, &runtime);
        let timer = slint::Timer::default();
        timer.start(
            slint::TimerMode::Repeated,
            std::time::Duration::from_secs(3),
            move || {
                let Some(window) = ui_poll.window.upgrade() else {
                    return;
                };
                if window.get_dialog_kind() == 11 {
                    maybe_autosave(&ui_poll);
                    return;
                }
                if !ui_poll.store.borrow().locked {
                    let start = {
                        let mut runtime = ui_poll.runtime.borrow_mut();
                        if runtime.busy() {
                            false
                        } else {
                            runtime.running = Some(save_worker::StoreOpKind::CheckExternal);
                            runtime.cancel = None;
                            runtime.sent_secrets = ui_poll.store.borrow().secrets.clone();
                            true
                        }
                    };
                    if start {
                        let worker_store = ui_poll.store.borrow().clone();
                        let slot = std::sync::Arc::clone(&ui_poll.runtime.borrow().slot);
                        save_worker::spawn(
                            save_worker::StoreOpKind::CheckExternal,
                            worker_store,
                            save_worker::StorePayload::empty(),
                            None,
                            slot,
                        );
                        poll_store_outcome(ui_poll.clone());
                    }
                }
                maybe_autosave(&ui_poll);
            },
        );
        std::mem::forget(timer);
    }
    window.show()?;
    #[cfg(windows)]
    let icon_failed = Rc::new(Cell::new(false));
    #[cfg(windows)]
    {
        let icon_failed = Rc::clone(&icon_failed);
        slint::Timer::single_shot(std::time::Duration::from_millis(100), move || {
            // Winit applies Window.icon when entering its event loop. Set both
            // native sizes after that initial property synchronization.
            if let Err(error) = windows_icon::install(language) {
                icon_failed.set(true);
                show_startup_error(&error.to_string());
                let _ = slint::quit_event_loop();
            }
        });
    }
    install_auto_probe(&window, &browser, &store);
    let outcome = window.run();
    // The poll timer is leaked with mem::forget and keeps a Store reference, so
    // Store::drop does not run at exit. Wipe the master password and saved
    // secrets explicitly after the window closes, whichever path led here.
    store.borrow_mut().wipe_secrets();
    outcome?;
    #[cfg(windows)]
    if icon_failed.get() {
        return Err(slint::PlatformError::Other(
            language
                .tr("Could not install the Lazarus window icon")
                .into(),
        ));
    }
    Ok(())
}

fn install_network_editor(
    window: &AppWindow,
    browser: &Rc<RefCell<Browser>>,
    store: &Rc<RefCell<storage::Store>>,
    state: &Rc<Cell<UiState>>,
    log_window: &LogWindow,
    runtime: &Rc<RefCell<SaveRuntime>>,
    recipient_pending: &Rc<RefCell<Option<PendingRecipient>>>,
) {
    let target = Rc::new(Cell::new(None));
    let methods = Rc::new(RefCell::new(Vec::new()));
    wake_editor::install(window, browser, &methods, store);
    let method_draft = Rc::clone(&methods);
    let interrupted_dialog = Rc::new(Cell::new(0));
    let weak = window.as_weak();
    let data = Rc::clone(browser);
    let selected = Rc::clone(&target);
    window.on_network_action(move |kind| {
        let Some(window) = weak.upgrade() else { return };
        let b = data.borrow();
        let id = match b.section {
            Section::Network(id) => Some(id),
            _ => None,
        };
        if kind != 1 && id.is_none() {
            return;
        }
        selected.set(if kind == 1 { None } else { id });
        let draft = if kind == 1 {
            lazarus_core::NetworkDraft::default()
        } else {
            b.catalog
                .network(id.expect("selected"))
                .expect("existing")
                .data()
                .clone()
        };
        window.set_editor_name(
            if kind == 3 {
                format!("{}{}", draft.name, b.language.tr(" — copy"))
            } else {
                draft.name.clone()
            }
            .into(),
        );
        window.set_editor_description(draft.description.clone().into());
        window.set_editor_subnets(
            draft
                .subnets
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n")
                .into(),
        );
        window.set_editor_locality(network_editor::locality_text(&draft).into());
        window.set_editor_routes(network_editor::routes_text(&draft).into());
        window.set_editor_summary(
            id.map(|id| b.network_summary(id))
                .unwrap_or_default()
                .into(),
        );
        *method_draft.borrow_mut() = draft.wake_methods;
        wake_editor::refresh(&window, &method_draft.borrow(), b.language);
        window.set_wake_open(false);
        window.set_wake_removal(-1);
        window.set_editor_include_computers(false);
        window.set_editor_advanced_open(false);
        window.set_editor_error("".into());
        window.set_dialog_kind(kind);
    });
    let weak = window.as_weak();
    let data = Rc::clone(browser);
    let store_commit = Rc::clone(store);
    let state_commit = Rc::clone(state);
    let ui_commit = ui_handles(window, browser, store, state, runtime);
    window.on_commit_network(move || {
        let Some(window) = weak.upgrade() else { return };
        let mut b = data.borrow_mut();
        let id = target.get();
        let result = match window.get_dialog_kind() {
            1 | 2 => {
                let mut draft = id
                    .and_then(|id| b.catalog.network(id).ok())
                    .map(|n| n.data().clone())
                    .unwrap_or_default();
                draft.wake_methods = methods.borrow().clone();
                network_editor::apply_fields(
                    draft,
                    window.get_editor_name().to_string(),
                    window.get_editor_description().to_string(),
                    &window.get_editor_subnets(),
                    &window.get_editor_locality(),
                    &window.get_editor_routes(),
                )
                .and_then(|draft| b.save_network(id, draft))
            }
            3 => b.copy_network(
                id.expect("copy target"),
                window.get_editor_name().to_string(),
                window.get_editor_include_computers(),
            ),
            4 => b.remove_network(id.expect("delete target")),
            _ => return,
        };
        match result {
            Ok(()) => {
                window.set_dialog_kind(0);
                refresh_dirty(&mut b, &store_commit.borrow(), state_commit.get().theme);
                drop(b);
                maybe_autosave(&ui_commit);
                update_browser(&window, &data.borrow());
            }
            Err(error) => {
                window.set_editor_error(network_editor::error(b.language, &error).into());
                window.set_editor_invalid_field(match error.field {
                    "network.name" | "name" => 1,
                    "cidr" | "subnets" => 2,
                    "locality" => 3,
                    "routes" => 4,
                    _ => 0,
                });
                window.set_editor_tab(match error.field {
                    "locality" | "routes" => 2,
                    field if field.contains("wake") => 1,
                    _ => 0,
                });
                window.set_editor_focus_field(if error.field.contains("name") { 1 } else { 0 });
            }
        }
    });
    let weak = window.as_weak();
    let interrupted = Rc::clone(&interrupted_dialog);
    let pending_cancel = Rc::clone(recipient_pending);
    let browser_cancel = Rc::clone(browser);
    let runtime_cancel = Rc::clone(runtime);
    window.on_cancel_dialog(move || {
        if let Some(window) = weak.upgrade() {
            let kind = window.get_dialog_kind();
            if kind != 5 {
                pending_cancel.borrow_mut().take();
            }
            if kind == 11 {
                let language = {
                    let mut browser = browser_cancel.borrow_mut();
                    browser.conflict_postponed = true;
                    browser.language
                };
                session_record(
                    &runtime_cancel,
                    language,
                    "Configuration conflict postponed.",
                );
            }
            window.set_dialog_kind(if kind == 5 { interrupted.get() } else { 0 });
        }
    });
    let weak = window.as_weak();
    let data = Rc::clone(browser);
    let runtime_close = Rc::clone(runtime);
    let log_window_main_close = log_window.as_weak();
    window.window().on_close_requested(move || {
        if runtime_close.borrow().busy() {
            // A storage operation is still finishing; keep the window until it returns.
            return slint::CloseRequestResponse::KeepWindowShown;
        }
        if let Some(window) = weak.upgrade()
            && (data.borrow().dirty || window.get_dialog_kind() != 0)
        {
            if window.get_dialog_kind() != 5 {
                interrupted_dialog.set(window.get_dialog_kind());
            }
            window.set_dialog_kind(5);
            return slint::CloseRequestResponse::KeepWindowShown;
        }
        if let Some(log_window) = log_window_main_close.upgrade() {
            let _ = log_window.hide();
        }
        slint::CloseRequestResponse::HideWindow
    });
    let log_window_discard = log_window.as_weak();
    let runtime_discard = Rc::clone(runtime);
    window.on_discard_and_exit(move || {
        if let Some(log_window) = log_window_discard.upgrade() {
            let _ = log_window.hide();
        }
        {
            let mut runtime = runtime_discard.borrow_mut();
            runtime.scheduler.abandon();
            if runtime.busy() {
                // The write already started; wait for it instead of killing it mid-journal.
                runtime.exit_when_idle = true;
                runtime.quit_after_save = false;
                return;
            }
        }
        if let Err(error) = slint::quit_event_loop() {
            show_startup_error(&error.to_string());
        }
    });
    {
        let ui_save = ui_handles(window, browser, store, state, runtime);
        window.on_save_configuration(move || {
            if let Some(window) = ui_save.window.upgrade() {
                request_save(&ui_save, false);
                offer_foreign_files(&window, &ui_save.store.borrow());
                update_browser(&window, &ui_save.browser.borrow());
            }
        });
    }
    {
        let ui_exit = ui_handles(window, browser, store, state, runtime);
        window.on_save_and_exit(move || {
            if let Some(window) = ui_exit.window.upgrade()
                && !request_save(&ui_exit, true)
                && !ui_exit.runtime.borrow().busy()
            {
                window.set_dialog_kind(5);
                update_browser(&window, &ui_exit.browser.borrow());
            }
        });
    }
}

#[cfg(windows)]
fn open_https_repository(url: &str) -> bool {
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            owner: *mut std::ffi::c_void,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show: i32,
        ) -> isize;
    }
    let operation: Vec<u16> = "open".encode_utf16().chain([0]).collect();
    let file: Vec<u16> = url.encode_utf16().chain([0]).collect();
    // SAFETY: validated, canonical HTTPS GitHub URL; no userinfo/query/fragment,
    // shell command or arguments. Buffers live for this synchronous OS call.
    unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            operation.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        ) > 32
    }
}

#[cfg(not(windows))]
fn open_https_repository(_url: &str) -> bool {
    false
}

fn main() -> std::process::ExitCode {
    if ssh_askpass::helper_requested() {
        return std::process::ExitCode::from(ssh_askpass::run_helper() as u8);
    }
    let language = localization::detect();
    match run(language) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            show_startup_error(&format!(
                "{}\n\n{error}",
                language.tr("Could not start Lazarus.")
            ));
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
fn show_startup_error(message: &str) {
    // A native dialog still works when backend initialization fails and the
    // release subsystem has no console. No shell, registry, or file writes.
    #[link(name = "user32")]
    unsafe extern "system" {
        fn MessageBoxW(
            window: *mut std::ffi::c_void,
            text: *const u16,
            caption: *const u16,
            flags: u32,
        ) -> i32;
    }

    let text: Vec<u16> = message
        .replace('\0', "")
        .encode_utf16()
        .chain([0])
        .collect();
    let caption: Vec<u16> = "Lazarus".encode_utf16().chain([0]).collect();
    eprintln!("{message}");
    // SAFETY: null owner is permitted; both UTF-16 buffers are NUL-terminated
    // and remain alive for this synchronous call. MB_OK | MB_ICONERROR = 0x10.
    unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), caption.as_ptr(), 0x10) };
}

#[derive(Clone, Copy)]
enum ProfileAction {
    Check,
    Connect,
    Wake,
    WakeConnect,
    Direct,
}

struct ActionResult {
    id: Option<lazarus_core::ComputerId>,
    presence: Option<browser::Presence>,
    error: String,
    launch: bool,
    plan: Option<LaunchPlan>,
    host_key_lines: Vec<String>,
    probe_detail: String,
    wake_endpoint: Option<(String, u16)>,
}

#[derive(Clone)]
struct LaunchPlan {
    computer: lazarus_core::ComputerId,
    profile: lazarus_core::ProfileId,
    catalog: lazarus_core::Catalog,
    explicit_profile: bool,
}

fn launch_plan(plan: &LaunchPlan, store: &storage::Store) -> Result<(), rdp::LaunchError> {
    let pin_host_key = protocols::ssh_launch_sends_saved_password(
        &plan.catalog,
        plan.computer,
        plan.profile,
        &store.local,
        store,
    )?;
    let prepared = if pin_host_key {
        protocols::prepare_profile_for_store(
            &plan.catalog,
            plan.computer,
            plan.profile,
            &store.local,
            &store.local_dir,
        )?
    } else {
        protocols::prepare_profile(&plan.catalog, plan.computer, plan.profile, &store.local)?
    };
    match prepared {
        protocols::PreparedLaunch::Rdp => {
            let mut rdp = if plan.explicit_profile {
                rdp::prepare_profile_rdp(&plan.catalog, plan.computer, plan.profile)?
            } else {
                rdp::prepare_default_rdp(&plan.catalog, plan.computer)?
            };
            if rdp.auto_size {
                rdp.resolve_auto_size(rdp_display::current_work_area()?)?;
            }
            launch::launch_rdp(&store.local_dir, &store.local, &rdp)
        }
        other => {
            let secret =
                protocols::profile_ssh_secret(&plan.catalog, plan.computer, plan.profile, store)?;
            protocols::execute_with_ssh_secret(&other, &store.local, secret.as_deref())
        }
    }
}

fn action_label(action: ProfileAction) -> &'static str {
    match action {
        ProfileAction::Check => "Check",
        ProfileAction::Connect => "Connect",
        ProfileAction::Wake => "Wake",
        ProfileAction::WakeConnect => "Wake and connect",
        ProfileAction::Direct => "Connect directly",
    }
}

fn computer_name(browser: &Browser, id: lazarus_core::ComputerId) -> String {
    browser
        .catalog
        .computer(id)
        .map(|computer| computer.data().name.clone())
        .unwrap_or_default()
}

/// One explicit recipient confirmation opens the way to one saved secret.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RecipientTarget {
    Computer(lazarus_core::ComputerId),
    Profile(lazarus_core::ProfileId),
    WakeMethod(lazarus_core::NetworkId, lazarus_core::WakeMethodId),
}

struct PendingRecipient {
    action: ProfileAction,
    targets: Vec<RecipientTarget>,
}

/// Recipients that still need an explicit confirmation before a saved password may be used
/// for this action. Returns display lines with host, port and login for the dialog.
fn pending_recipient_review(
    catalog: &lazarus_core::Catalog,
    action: ProfileAction,
    computer: lazarus_core::ComputerId,
    profile: Option<lazarus_core::ProfileId>,
    language: Language,
) -> Option<(Vec<RecipientTarget>, Vec<String>)> {
    let machine = catalog.computer(computer).ok()?;
    let launches = matches!(
        action,
        ProfileAction::Connect | ProfileAction::Direct | ProfileAction::WakeConnect
    );
    let wakes = matches!(
        action,
        ProfileAction::Wake | ProfileAction::WakeConnect | ProfileAction::Connect
    );
    let mut targets = Vec::new();
    let mut lines = Vec::new();
    if launches
        && let Some(profile) = profile.and_then(|id| catalog.profile(id).ok())
        && let lazarus_core::ProfileTarget::Ssh {
            address,
            port,
            client,
        } = &profile.data().target
        && client.receives_saved_password()
        && let Some(account) = profile.data().account.and_then(|id| {
            machine
                .data()
                .accounts
                .iter()
                .find(|account| account.id == id)
        })
        && matches!(
            account.source,
            lazarus_core::CredentialSource::PortableVault(_)
        )
        && let Some(host) = machine
            .data()
            .addresses
            .iter()
            .find(|item| item.id == *address)
            .map(|item| item.host.as_str().to_owned())
    {
        let login = account.username.trim();
        let login = if login.is_empty() { "-" } else { login };
        let address_text = format!("{login}@{host}:{}", port.get());
        if machine.recipient_review() == lazarus_core::RecipientReview::Required {
            targets.push(RecipientTarget::Computer(computer));
            lines.push(format!(
                "{}: {} — {address_text}",
                language.tr("Computer name"),
                machine.data().name
            ));
        }
        if profile.recipient_review() == lazarus_core::RecipientReview::Required {
            targets.push(RecipientTarget::Profile(profile.id()));
            lines.push(format!(
                "{}: {} — {address_text}",
                language.tr("SSH profile"),
                profile.data().name
            ));
        }
    }
    if wakes && let Ok(network) = catalog.network(machine.data().network) {
        for method in network
            .data()
            .wake_methods
            .iter()
            .filter(|method| method.enabled)
            .filter(|method| {
                matches!(
                    method.credentials,
                    lazarus_core::CredentialSource::PortableVault(_)
                ) && method.recipient_review() == lazarus_core::RecipientReview::Required
            })
        {
            let (host, port) = match &method.kind {
                lazarus_core::WakeKind::Keenetic { endpoint, .. }
                | lazarus_core::WakeKind::LinuxSshRelay { endpoint, .. } => {
                    (endpoint.host.as_str().to_owned(), endpoint.port.get())
                }
                _ => continue,
            };
            let login = method.login.trim();
            let login = if login.is_empty() { "-" } else { login };
            targets.push(RecipientTarget::WakeMethod(network.id(), method.id));
            lines.push(format!(
                "{}: {} — {login}@{host}:{port}",
                language.tr("Wake method name"),
                method.name
            ));
        }
    }
    if targets.is_empty() {
        None
    } else {
        Some((targets, lines))
    }
}

fn refresh_log_window(window: &LogWindow, log: &session_log::SessionLog, language: Language) {
    let text = log.text();
    window.set_log_text(if text.is_empty() {
        language.tr("The session log is empty.").into()
    } else {
        text.into()
    });
    window.set_logging_enabled(log.enabled());
    window.set_log_status("".into());
}

fn record_session(
    log: &Rc<RefCell<session_log::SessionLog>>,
    log_window: &slint::Weak<LogWindow>,
    language: Language,
    message: &str,
) {
    record_translated(
        log,
        log_window,
        language,
        &translate_log_message(language, message),
    );
}

fn record_translated(
    log: &Rc<RefCell<session_log::SessionLog>>,
    log_window: &slint::Weak<LogWindow>,
    language: Language,
    message: &str,
) {
    log.borrow_mut().record(message);
    if let Some(window) = log_window.upgrade() {
        refresh_log_window(&window, &log.borrow(), language);
    }
}

fn translate_log_message(language: Language, message: &str) -> String {
    if language == Language::English {
        return message.to_owned();
    }
    let whole = language.tr_text(message);
    if whole != message {
        return whole;
    }
    let parts: Vec<&str> = message.split(" · ").collect();
    if parts.len() > 1 {
        // Computer names stay as they are; only the action and the stage are translated.
        let last = parts.len() - 1;
        return parts
            .iter()
            .enumerate()
            .map(|(index, part)| {
                if index == last || (index == 0 && last == 2) {
                    language.tr_text(part)
                } else {
                    (*part).to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join(" · ");
    }
    let mut translated = message.to_owned();
    for source in [
        "Configuration conflict appeared: ",
        "Configuration conflict postponed.",
        "Configuration conflict resolved by choosing version ",
        " saved at ",
        ". Save writes the resolving revision.",
        "Configuration conflict field resolved: ",
        " by the left value.",
        " by the right value.",
        " by keeping both values.",
        " by accepting deletion.",
        " by keeping the changed object.",
        "Independent changes were merged in the working configuration. Save to write the result.",
        "Configuration saved. Revision ",
        "Configuration save was cancelled.",
        "Configuration save failed: ",
        " from ",
        " at ",
        "Wait cancelled. The client was not started.",
        "The client was started.",
        "Select a computer before connecting.",
        "SSH host key saved.",
        "SSH host key saved. Repeat the lookup or wake operation.",
    ] {
        translated = translated.replace(source, language.tr(source));
    }
    translated
}

struct WakeFailure {
    error: wol::WakeError,
    endpoint: Option<(String, u16)>,
}

/// Keeps a host key problem, which the user can resolve, over a later failure.
fn remember_wake_failure(
    slot: &mut Option<WakeFailure>,
    method: &lazarus_core::WakeMethod,
    error: wol::WakeError,
) {
    if slot
        .as_ref()
        .is_some_and(|failure| failure.error.needs_host_key())
        && !error.needs_host_key()
    {
        return;
    }
    *slot = Some(WakeFailure {
        endpoint: wol::method_endpoint(method),
        error,
    });
}

#[allow(clippy::too_many_arguments)]
fn start_profile_action(
    weak: &slint::Weak<AppWindow>,
    browser: &Rc<RefCell<Browser>>,
    store: &Rc<RefCell<storage::Store>>,
    cancel_slot: &Rc<RefCell<std::sync::Arc<std::sync::atomic::AtomicBool>>>,
    session_log: &Rc<RefCell<session_log::SessionLog>>,
    log_window: &slint::Weak<LogWindow>,
    pending_recipient: &Rc<RefCell<Option<PendingRecipient>>>,
    action: ProfileAction,
) {
    let Some(window) = weak.upgrade() else { return };
    let mut browser_mut = browser.borrow_mut();
    let Some(id) = browser_mut.selected_id() else {
        browser_mut.error = if matches!(action, ProfileAction::Wake | ProfileAction::WakeConnect) {
            wol::WakeError::NoComputer.message()
        } else {
            "Select a computer before connecting.".into()
        };
        record_session(
            session_log,
            log_window,
            browser_mut.language,
            &browser_mut.error,
        );
        update_browser(&window, &browser_mut);
        return;
    };
    if matches!(
        action,
        ProfileAction::Connect
            | ProfileAction::WakeConnect
            | ProfileAction::Check
            | ProfileAction::Direct
    ) && let Some(profile) = browser_mut.active_profile(id)
        && let Err(error) =
            protocols::prepare_profile(&browser_mut.catalog, id, profile, &store.borrow().local)
    {
        browser_mut.error = error.message().into();
        record_session(
            session_log,
            log_window,
            browser_mut.language,
            &browser_mut.error,
        );
        update_browser(&window, &browser_mut);
        return;
    }
    if window.get_dialog_kind() == 0 {
        let language = browser_mut.language;
        let profile = browser_mut.active_profile(id);
        if let Some((targets, lines)) =
            pending_recipient_review(&browser_mut.catalog, action, id, profile, language)
        {
            browser_mut.error.clear();
            window.set_recipient_review_list(lines.join("\n").into());
            window.set_dialog_kind(14);
            *pending_recipient.borrow_mut() = Some(PendingRecipient { action, targets });
            update_browser(&window, &browser_mut);
            return;
        }
    }
    let catalog = browser_mut.catalog.clone();
    let wake_enabled = browser_mut.wake_enabled(id);
    let profile = browser_mut.active_profile(id);
    let explicit_profile = browser_mut.pending_profile.is_some();
    let plan = profile.map(|profile| LaunchPlan {
        computer: id,
        profile,
        catalog: catalog.clone(),
        explicit_profile,
    });
    let local = store.borrow().local.clone();
    let local_dir = store.borrow().local_dir.clone();
    let pin_ssh_host_key = {
        let store = store.borrow();
        plan.as_ref()
            .and_then(|plan| {
                protocols::ssh_launch_sends_saved_password(
                    &plan.catalog,
                    plan.computer,
                    plan.profile,
                    &store.local,
                    &store,
                )
                .ok()
            })
            .unwrap_or(false)
    };
    let ssh = remote_wake::ssh_program(&local);
    let wake_secrets: Vec<(lazarus_core::WakeMethodId, String)> = if matches!(
        action,
        ProfileAction::Wake | ProfileAction::WakeConnect | ProfileAction::Connect
    ) {
        let store = store.borrow();
        catalog
            .networks()
            .flat_map(|network| network.data().wake_methods.iter())
            .filter_map(
                |method| match protocols::wake_secret_for_use(&store, method) {
                    protocols::StoredSecretUse::Secret(secret) => Some((method.id, secret)),
                    _ => None,
                },
            )
            .collect()
    } else {
        Vec::new()
    };
    browser_mut.set_presence(
        id,
        if matches!(action, ProfileAction::Wake | ProfileAction::WakeConnect) {
            browser::Presence::Waking
        } else {
            browser::Presence::Checking
        },
    );
    browser_mut.error = "".into();
    browser_mut.operation_stage = match action {
        ProfileAction::Wake => "Sending Wake-on-LAN",
        ProfileAction::Direct => "Starting client",
        _ => "Checking availability",
    };
    browser_mut.operation_target = computer_name(&browser_mut, id);
    browser_mut.operation_method.clear();
    let target_name = browser_mut.operation_target.clone();
    browser_mut.connecting_key = id.as_uuid().to_string();
    browser_mut.operation_connect = matches!(
        action,
        ProfileAction::Connect | ProfileAction::WakeConnect | ProfileAction::Direct
    );
    record_session(
        session_log,
        log_window,
        browser_mut.language,
        &format!(
            "{} · {} · {}",
            action_label(action),
            browser_mut.operation_target,
            browser_mut.operation_stage
        ),
    );
    cancel_slot
        .borrow()
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    *cancel_slot.borrow_mut() = std::sync::Arc::clone(&cancel);
    browser_mut.wait_active = matches!(action, ProfileAction::Connect | ProfileAction::WakeConnect);
    update_browser(&window, &browser_mut);
    drop(browser_mut);
    let cancel_done = std::sync::Arc::clone(&cancel);
    let cancel_current = Rc::clone(cancel_slot);
    let slot = std::sync::Arc::new(std::sync::Mutex::new(None::<ActionResult>));
    let slot_worker = std::sync::Arc::clone(&slot);
    let (events, events_ui) = std::sync::mpsc::channel::<operation::Event>();
    std::thread::spawn(move || {
        let emit = |event: operation::Event| {
            // The receiver is gone only when the window is closing.
            let _ = events.send(event);
        };
        let wake_secret = |method: &lazarus_core::WakeMethod| {
            wake_secrets
                .iter()
                .find(|(id, _)| *id == method.id)
                .map(|(_, secret)| secret.clone())
        };
        let probe = probe::TcpProbe {
            timeout: std::time::Duration::from_secs(1),
        };
        let probe_detail = std::cell::RefCell::new(String::new());
        let target = profile
            .and_then(|profile| probe::target_for_profile(&catalog, id, profile).ok())
            .or_else(|| probe::target_for(&catalog, id).ok())
            .unwrap_or(probe::ProbeTarget::Unknown);
        let timeout = catalog
            .computer(id)
            .ok()
            .and_then(|computer| catalog.network(computer.data().network).ok())
            .and_then(|network| {
                network
                    .data()
                    .wake_methods
                    .iter()
                    .filter(|method| method.enabled)
                    .map(|method| method.timeout_seconds)
                    .max()
            })
            .unwrap_or(90);
        let result = match action {
            ProfileAction::Check => {
                let (probe_result, detail) = probe.check_detail(&target);
                *probe_detail.borrow_mut() = detail;
                let presence = match probe_result {
                    probe::ProbeResult::Available => browser::Presence::Available,
                    probe::ProbeResult::Unavailable => browser::Presence::Unavailable,
                    probe::ProbeResult::Unknown => browser::Presence::Unknown,
                };
                ActionResult {
                    id: Some(id),
                    presence: Some(presence),
                    error: if presence == browser::Presence::Unavailable {
                        "No reply from the selected profile. This does not prove the computer is powered off.".into()
                    } else {
                        "".into()
                    },
                    launch: false,
                    plan: plan.clone(),
                    host_key_lines: Vec::new(),
                    probe_detail: probe_detail.borrow().clone(),
                    wake_endpoint: None,
                }
            }
            ProfileAction::Wake => {
                let sent = wol::wake_plan(&catalog, id)
                    .map_err(|error| WakeFailure {
                        error,
                        endpoint: None,
                    })
                    .and_then(|wake| {
                        let interfaces = wol::local_ipv4_interfaces();
                        let runner = remote_wake::StdCommandRunner::with_cancel(
                            local_dir.clone(),
                            cancel.clone(),
                        );
                        let mut failure = None;
                        for method in &wake.methods {
                            if cancel.load(std::sync::atomic::Ordering::SeqCst) {
                                break;
                            }
                            let label = operation::WakeLabel::new(
                                method,
                                wol::method_destination(&wake, method, &interfaces),
                            );
                            emit(operation::Event::Sending(label.clone()));
                            match wol::send_method(
                                &wake,
                                method,
                                &interfaces,
                                &wol::StdUdpSender,
                                &ssh,
                                &runner,
                                &wake_secret,
                            ) {
                                Ok(()) => {
                                    emit(operation::Event::Sent(label));
                                    return Ok(());
                                }
                                Err(error) => {
                                    emit(operation::Event::failed(
                                        label,
                                        &error,
                                        wake_secret(method).as_deref(),
                                    ));
                                    remember_wake_failure(&mut failure, method, error);
                                }
                            }
                        }
                        Err(failure.unwrap_or(WakeFailure {
                            error: wol::WakeError::NoLocalMethod,
                            endpoint: None,
                        }))
                    });
                let (presence, error, wake_endpoint) = match sent {
                    Ok(()) => (
                        browser::Presence::Waking,
                        "Magic Packet was sent. This does not confirm that the computer woke."
                            .into(),
                        None,
                    ),
                    Err(failure) => (
                        browser::Presence::Unknown,
                        failure.error.message(),
                        failure.endpoint,
                    ),
                };
                ActionResult {
                    id: Some(id),
                    presence: Some(presence),
                    error,
                    launch: false,
                    plan: plan.clone(),
                    host_key_lines: Vec::new(),
                    probe_detail: String::new(),
                    wake_endpoint,
                }
            }
            ProfileAction::Direct => ActionResult {
                id: Some(id),
                presence: None,
                error: "".into(),
                launch: true,
                plan: plan.clone(),
                host_key_lines: Vec::new(),
                probe_detail: String::new(),
                wake_endpoint: None,
            },
            ProfileAction::Connect | ProfileAction::WakeConnect => {
                let (first, detail) = probe.check_detail(&target);
                *probe_detail.borrow_mut() = detail;
                if first == probe::ProbeResult::Available || first == probe::ProbeResult::Unknown {
                    ActionResult {
                        id: Some(id),
                        presence: Some(if first == probe::ProbeResult::Available {
                            browser::Presence::Available
                        } else {
                            browser::Presence::Unknown
                        }),
                        error: "".into(),
                        launch: matches!(
                            action,
                            ProfileAction::Connect | ProfileAction::WakeConnect
                        ) && !cancel.load(std::sync::atomic::Ordering::SeqCst),
                        plan: plan.clone(),
                        host_key_lines: Vec::new(),
                        probe_detail: probe_detail.borrow().clone(),
                        wake_endpoint: None,
                    }
                } else if cancel.load(std::sync::atomic::Ordering::SeqCst) {
                    ActionResult {
                        id: Some(id),
                        presence: Some(browser::Presence::Unavailable),
                        error: "Wait cancelled. The client was not started.".into(),
                        launch: false,
                        plan: plan.clone(),
                        host_key_lines: Vec::new(),
                        probe_detail: probe_detail.borrow().clone(),
                        wake_endpoint: None,
                    }
                } else if matches!(action, ProfileAction::Connect) && !wake_enabled {
                    ActionResult {
                        id: Some(id),
                        presence: Some(browser::Presence::Unavailable),
                        error: "No reply from the selected profile. This does not prove the computer is powered off.".into(),
                        launch: false,
                        plan: plan.clone(),
                        host_key_lines: Vec::new(),
                        probe_detail: probe_detail.borrow().clone(),
                        wake_endpoint: None,
                    }
                } else {
                    let mut wake_failure: Option<WakeFailure> = None;
                    let outcome = match wol::wake_plan(&catalog, id) {
                        Err(error) => {
                            wake_failure = Some(WakeFailure {
                                error,
                                endpoint: None,
                            });
                            monitor::WaitOutcome::Unavailable
                        }
                        Ok(wake) => {
                            let interfaces = wol::local_ipv4_interfaces();
                            let runner = remote_wake::StdCommandRunner::with_cancel(
                                local_dir.clone(),
                                cancel.clone(),
                            );
                            let labels: Vec<_> = wake
                                .methods
                                .iter()
                                .map(|method| {
                                    operation::WakeLabel::new(
                                        method,
                                        wol::method_destination(&wake, method, &interfaces),
                                    )
                                })
                                .collect();
                            let mut failure = None;
                            let (outcome, unsent) = monitor::wake_and_wait(
                                &probe,
                                &target,
                                wake.methods.len(),
                                (
                                    std::time::Duration::from_secs(u64::from(timeout)),
                                    std::time::Duration::from_secs(2),
                                ),
                                &cancel,
                                |index| {
                                    wol::send_method(
                                        &wake,
                                        wake.methods[index],
                                        &interfaces,
                                        &wol::StdUdpSender,
                                        &ssh,
                                        &runner,
                                        &wake_secret,
                                    )
                                },
                                |step| {
                                    use monitor::WakeStep;
                                    use operation::Event;
                                    emit(match step {
                                        WakeStep::Sending(index) => {
                                            Event::Sending(labels[index].clone())
                                        }
                                        WakeStep::Sent(index) => Event::Sent(labels[index].clone()),
                                        WakeStep::Failed(index, error) => {
                                            let method = wake.methods[index];
                                            remember_wake_failure(
                                                &mut failure,
                                                method,
                                                error.clone(),
                                            );
                                            Event::failed(
                                                labels[index].clone(),
                                                error,
                                                wake_secret(method).as_deref(),
                                            )
                                        }
                                        WakeStep::Waiting(index) => {
                                            Event::Waiting(labels[index].name.clone())
                                        }
                                        WakeStep::NextMethod(index) => {
                                            Event::NextMethod(labels[index].name.clone())
                                        }
                                    });
                                },
                            );
                            if unsent.is_some()
                                || (outcome == monitor::WaitOutcome::Unavailable
                                    && failure
                                        .as_ref()
                                        .is_some_and(|item| item.error.needs_host_key()))
                            {
                                wake_failure = failure;
                            }
                            outcome
                        }
                    };
                    if let Some(failure) = wake_failure {
                        ActionResult {
                            id: Some(id),
                            presence: Some(browser::Presence::Unavailable),
                            error: failure.error.message(),
                            launch: false,
                            plan: plan.clone(),
                            host_key_lines: Vec::new(),
                            probe_detail: probe_detail.borrow().clone(),
                            wake_endpoint: failure.endpoint,
                        }
                    } else {
                        match outcome {
                            monitor::WaitOutcome::Available => ActionResult {
                                id: Some(id),
                                presence: Some(browser::Presence::Available),
                                error: "".into(),
                                launch: true,
                                plan: plan.clone(),
                                host_key_lines: Vec::new(),
                                probe_detail: probe_detail.borrow().clone(),
                                wake_endpoint: None,
                            },
                            monitor::WaitOutcome::Cancelled => ActionResult {
                                id: Some(id),
                                presence: Some(browser::Presence::Unavailable),
                                error: "Wait cancelled. The client was not started.".into(),
                                launch: false,
                                plan: plan.clone(),
                                host_key_lines: Vec::new(),
                                probe_detail: probe_detail.borrow().clone(),
                                wake_endpoint: None,
                            },
                            monitor::WaitOutcome::Unknown => ActionResult {
                                id: Some(id),
                                presence: Some(browser::Presence::Unknown),
                                error: "".into(),
                                launch: true,
                                plan: plan.clone(),
                                host_key_lines: Vec::new(),
                                probe_detail: probe_detail.borrow().clone(),
                                wake_endpoint: None,
                            },
                            monitor::WaitOutcome::Unavailable => ActionResult {
                                id: Some(id),
                                presence: Some(browser::Presence::Unavailable),
                                error: "The computer did not become ready before the timeout."
                                    .into(),
                                launch: false,
                                plan: plan.clone(),
                                host_key_lines: Vec::new(),
                                probe_detail: probe_detail.borrow().clone(),
                                wake_endpoint: None,
                            },
                        }
                    }
                }
            }
        };
        let mut result = result;
        if result.launch
            && pin_ssh_host_key
            && let Some(plan) = result.plan.as_ref()
            && let Some((host, port)) = ssh_plan_target(plan)
        {
            emit(operation::Event::Stage("Checking SSH host key"));
            match ssh_hostkey::inspect_host_key(&local_dir, &host, port) {
                ssh_hostkey::HostKeyStatus::Trusted => {}
                ssh_hostkey::HostKeyStatus::Unknown { fingerprint, lines } => {
                    result.launch = false;
                    result.error = format!(
                        "Confirm the SSH host key before sending a password. Fingerprint: {fingerprint}"
                    );
                    result.host_key_lines = lines;
                }
                other => {
                    result.launch = false;
                    result.error = ssh_hostkey::host_key_error(&other)
                        .unwrap_or_else(|| "could not read the SSH host key".into());
                }
            }
        }
        *slot_worker.lock().expect("action result") = Some(result);
    });
    let timer = Rc::new(slint::Timer::default());
    let timer_done = Rc::clone(&timer);
    let weak_done = weak.clone();
    let browser_done = Rc::clone(browser);
    let store_done = Rc::clone(store);
    let slot_ui = std::sync::Arc::clone(&slot);
    let session_log_done = Rc::clone(session_log);
    let log_window_done = log_window.clone();
    timer.start(
        slint::TimerMode::Repeated,
        std::time::Duration::from_millis(50),
        move || {
            // Take the result first so that every event sent before it is drained.
            let result = slot_ui.lock().expect("action result").take();
            if result.is_some() {
                timer_done.stop();
            }
            let current = std::sync::Arc::ptr_eq(&cancel_current.borrow(), &cancel_done);
            let cancelled = cancel_done.load(std::sync::atomic::Ordering::SeqCst);
            if !current || cancelled {
                // A cancelled or replaced operation must not touch the current one.
                if let Some(result) = result
                    && let Some(window) = weak_done.upgrade()
                    && let (Some(id), Some(presence)) = (result.id, result.presence)
                {
                    let mut browser = browser_done.borrow_mut();
                    if browser.connecting_key != id.as_uuid().to_string() {
                        browser.set_presence(id, presence);
                        update_browser(&window, &browser);
                    }
                }
                return;
            }
            if let Some(window) = weak_done.upgrade() {
                let mut browser = browser_done.borrow_mut();
                let mut changed = false;
                for event in events_ui.try_iter() {
                    let language = browser.language;
                    record_translated(
                        &session_log_done,
                        &log_window_done,
                        language,
                        &event.log_line(language, &target_name),
                    );
                    if let Some((stage, method)) = event.stage() {
                        browser.operation_stage = stage;
                        browser.operation_method = method.to_owned();
                        changed = true;
                    }
                }
                if changed {
                    update_browser(&window, &browser);
                }
            }
            let Some(result) = result else {
                return;
            };
            if let Some(window) = weak_done.upgrade() {
                let mut browser = browser_done.borrow_mut();
                if let (Some(id), Some(presence)) = (result.id, result.presence) {
                    browser.set_presence(id, presence);
                }
                browser.wait_active = false;
                browser.error = result.error;
                if let Some((_, fingerprint)) = browser.error.split_once("Fingerprint: ") {
                    browser.pending_host_fingerprint = fingerprint.to_owned();
                    browser.pending_host_lines = result.host_key_lines.clone();
                    browser.pending_retry_connect = result.plan.is_some();
                    if let Some((host, port)) = result.wake_endpoint {
                        browser.pending_dialog_kind = 0;
                        browser.pending_ssh_host = host;
                        browser.pending_ssh_port = port;
                    } else {
                        remember_pending_ssh_target(&mut browser, result.id);
                    }
                }
                let mut launched = false;
                if result.launch {
                    browser.operation_stage = "Starting client";
                    browser.operation_method.clear();
                    record_session(
                        &session_log_done,
                        &log_window_done,
                        browser.language,
                        &format!("{} · Starting client", browser.operation_target),
                    );
                    update_browser(&window, &browser);
                    let store = store_done.borrow();
                    if let Some(plan) = result.plan.as_ref() {
                        match launch_plan(plan, &store) {
                            Ok(()) => launched = true,
                            Err(error) => {
                                browser.error = launch_error_text(error);
                                if let Some((_, fingerprint)) =
                                    browser.error.split_once("Fingerprint: ")
                                {
                                    browser.pending_host_fingerprint = fingerprint.to_owned();
                                    browser.pending_retry_connect = true;
                                    remember_pending_ssh_target(&mut browser, result.id);
                                }
                            }
                        }
                    }
                }
                if launched {
                    browser.error = "The client was started.".into();
                }
                if !result.probe_detail.is_empty() {
                    record_session(
                        &session_log_done,
                        &log_window_done,
                        browser.language,
                        &result.probe_detail,
                    );
                }
                if !browser.error.is_empty() {
                    record_session(
                        &session_log_done,
                        &log_window_done,
                        browser.language,
                        &browser.error,
                    );
                }
                browser.operation_stage = "";
                browser.operation_method.clear();
                browser.operation_target.clear();
                browser.connecting_key.clear();
                if launched || browser.pending_host_fingerprint.is_empty() {
                    browser.pending_profile = None;
                }
                update_browser(&window, &browser);
            }
        },
    );
    std::mem::forget(timer);
}

#[cfg(not(windows))]
fn show_startup_error(message: &str) {
    eprintln!("{message}");
}

#[cfg(test)]
mod remediation_08j {
    use super::*;
    use lazarus_core::Catalog;

    #[test]
    fn h2_notices_distinguish_foreign_conflict_damage_and_newer_revision() {
        let foreign = external_change_notice(
            "Unconfirmed configuration files must be moved aside before saving. Unsaved work was kept.",
        );
        assert!(foreign.contains("Unconfirmed configuration files"));
        assert!(!foreign.contains("newer configuration"));

        let conflict = external_change_notice(
            "A newer or conflicting configuration arrived. Unsaved work was kept.",
        );
        assert!(conflict.contains("conflicting"));

        let newer = external_change_notice(
            "A newer configuration arrived from another computer. Unsaved work was kept.",
        );
        assert!(newer.contains("newer configuration"));
        assert!(!newer.contains("Unconfirmed"));

        let damaged = external_change_notice(
            "A sealed configuration could not be authenticated. Unsaved work was kept.",
        );
        assert!(damaged.contains("authenticated"));
        assert!(!damaged.contains("newer configuration"));

        let save_foreign = save_error_notice(
            "Unconfirmed configuration files must be moved aside before saving. Unsaved work was kept.",
        );
        assert!(save_foreign.contains("Unconfirmed"));
        assert!(!save_foreign.contains("newer configuration"));
    }

    #[test]
    fn log_translation_keeps_names_and_translates_each_part_once() {
        let ru = |message| translate_log_message(Language::Russian, message);
        assert_eq!(
            ru("Wake · Check · Sending Wake-on-LAN"),
            "Разбудить · Check · Отправка Wake-on-LAN"
        );
        assert_eq!(ru("node · Starting client"), "node · Запуск клиента");
        assert_ne!(
            ru("The computer did not become ready before the timeout."),
            "The computer did not become ready before the timeout."
        );
    }

    #[test]
    fn probe_mode_index_keeps_the_new_startup_network_periodic_choice() {
        assert_eq!(probe_mode_index("off"), 0);
        assert_eq!(probe_mode_index("startup"), 1);
        assert_eq!(probe_mode_index("on-network"), 2);
        assert_eq!(probe_mode_index("periodic"), 3);
        assert_eq!(probe_mode_index("startup-network-periodic"), 4);
        assert_eq!(probe_mode_from_index(4), "startup-network-periodic");
        assert_eq!(probe_mode_from_index(3), "periodic");
    }

    #[test]
    fn h1_quarantine_helper_keeps_dirty_catalog_and_selection() {
        let mut catalog = Catalog::default();
        let network = catalog
            .create_network(lazarus_core::NetworkDraft {
                name: "Synthetic draft".into(),
                ..Default::default()
            })
            .unwrap();
        let mut browser = Browser::default();
        browser.catalog = catalog;
        browser.language = Language::English;
        browser.dirty = true;
        browser.navigate(Section::Network(network));
        let dir = std::env::temp_dir().join(format!("lazarus-08j-main-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = storage::Store::open_at(&dir);
        keep_working_catalog_after_quarantine(&mut browser, &store, Theme::Dark);
        assert_eq!(browser.section, Section::Network(network));
        assert_eq!(browser.title(), "Synthetic draft");
        assert!(browser.dirty);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn h4_recovery_message_supports_russian() {
        let notice = storage::RecoveryNotice {
            source: storage::RecoverySource::Backup,
            revision_id: uuid::Uuid::nil(),
            saved_at_unix: 1_700_000_000,
        };
        let english = format!(
            "{}{} {}. {} {}. {}",
            Language::English.tr("Loaded authenticated "),
            Language::English.tr(notice.source.label()),
            notice.revision_id,
            Language::English.tr("Revision date"),
            notice.date_utc(),
            Language::English.tr(
                "The damaged original was kept. Newer unsaved data may be missing. The recovered catalog is not written back automatically."
            )
        );
        let russian = format!(
            "{}{} {}. {} {}. {}",
            Language::Russian.tr("Loaded authenticated "),
            Language::Russian.tr(notice.source.label()),
            notice.revision_id,
            Language::Russian.tr("Revision date"),
            notice.date_utc(),
            Language::Russian.tr(
                "The damaged original was kept. Newer unsaved data may be missing. The recovered catalog is not written back automatically."
            )
        );
        assert!(english.contains("backup copy"), "{english}");
        assert!(russian.contains("резервная копия"), "{russian}");
        assert!(russian.contains("Дата ревизии"), "{russian}");
    }
}
#[cfg(test)]
mod security_review_tests {
    use super::*;
    use lazarus_core::*;

    fn recipient_fixture() -> (Catalog, ComputerId, ProfileId, NetworkId, WakeMethodId) {
        let mut catalog = Catalog::default();
        let secret_id = CredentialId::random();
        let mut method = WakeMethod::new(
            "Keenetic",
            WakeKind::Keenetic {
                endpoint: Endpoint {
                    host: Host::parse("router.example").unwrap(),
                    port: Port::new(22).unwrap(),
                },
                transport: RouterTransport::Ssh,
            },
        );
        method.login = "admin".into();
        method.credentials = CredentialSource::PortableVault(secret_id);
        let method_id = method.id;
        let network = catalog
            .create_network(NetworkDraft {
                name: "Office".into(),
                wake_methods: vec![method],
                ..Default::default()
            })
            .unwrap();
        let mut computer_draft = ComputerDraft::new("Atlas", network);
        computer_draft.addresses.push(Address {
            id: AddressId::random(),
            host: Host::parse("node.example").unwrap(),
            purpose: AddressPurpose::Preferred,
            title: String::new(),
        });
        let mut account = Account::new("Admin", CredentialSource::PortableVault(secret_id));
        account.username = "alex".into();
        let account_id = account.id;
        computer_draft.accounts.push(account);
        let computer = catalog.create_computer(computer_draft).unwrap();
        let address = catalog.computer(computer).unwrap().data().addresses[0].id;
        let profile = catalog
            .create_profile(ProfileDraft {
                name: "SSH".into(),
                computer,
                target: ProfileTarget::Ssh {
                    address,
                    port: Port::new(22).unwrap(),
                    client: SshClient::OpenSsh,
                },
                account: Some(account_id),
            })
            .unwrap();
        (catalog, computer, profile, network, method_id)
    }

    #[test]
    fn empty_or_foreign_fingerprint_never_confirms() {
        assert!(!fingerprint_confirms("", "SHA256:abc"));
        assert!(!fingerprint_confirms("SHA256:abc", ""));
        assert!(fingerprint_confirms("SHA256:abc", "SHA256:abc"));
        assert!(fingerprint_confirms("SHA256:abc\nSHA256:def", "SHA256:def"));
        assert!(!fingerprint_confirms("SHA256:abc", "SHA256:xyz"));
    }

    #[test]
    fn pending_recipient_review_lists_only_saved_secret_recipients() {
        let (mut catalog, computer, profile, network, method_id) = recipient_fixture();
        let pending = pending_recipient_review(
            &catalog,
            ProfileAction::Connect,
            computer,
            Some(profile),
            Language::English,
        )
        .expect("confirmations are required");
        assert!(pending.0.contains(&RecipientTarget::Computer(computer)));
        assert!(pending.0.contains(&RecipientTarget::Profile(profile)));
        assert!(
            pending
                .0
                .contains(&RecipientTarget::WakeMethod(network, method_id))
        );
        assert!(
            pending
                .1
                .iter()
                .any(|line| line.contains("alex@node.example:22"))
        );
        assert!(
            pending
                .1
                .iter()
                .any(|line| line.contains("admin@router.example:22"))
        );
        assert!(
            pending_recipient_review(
                &catalog,
                ProfileAction::Check,
                computer,
                Some(profile),
                Language::English
            )
            .is_none(),
            "a readiness probe never uses a saved password"
        );
        catalog.acknowledge_computer(computer).unwrap();
        catalog.acknowledge_profile(profile).unwrap();
        catalog.acknowledge_wake_method(network, method_id).unwrap();
        assert!(
            pending_recipient_review(
                &catalog,
                ProfileAction::Connect,
                computer,
                Some(profile),
                Language::English
            )
            .is_none()
        );
        assert!(
            pending_recipient_review(
                &catalog,
                ProfileAction::Wake,
                computer,
                Some(profile),
                Language::English
            )
            .is_none()
        );
    }

    #[test]
    fn pending_recipient_review_ignores_ask_sources() {
        let (mut catalog, computer, profile, network, _method_id) = recipient_fixture();
        let mut data = catalog.computer(computer).unwrap().data().clone();
        for account in &mut data.accounts {
            account.source = CredentialSource::Ask;
        }
        catalog.update_computer(computer, data).unwrap();
        let mut network_data = catalog.network(network).unwrap().data().clone();
        for method in &mut network_data.wake_methods {
            method.credentials = CredentialSource::Ask;
        }
        catalog.update_network(network, network_data).unwrap();
        assert!(
            pending_recipient_review(
                &catalog,
                ProfileAction::Connect,
                computer,
                Some(profile),
                Language::English
            )
            .is_none()
        );
    }
}
