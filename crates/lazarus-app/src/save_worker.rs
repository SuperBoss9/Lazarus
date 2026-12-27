//! Background storage operations and single-flight save scheduling. The UI thread only
//! queues work and applies results; configuration files are touched by a worker thread.
use crate::{localization::Language, storage::Store, ui_state::Theme};
use lazarus_core::Catalog;
use std::{
    sync::{Arc, Mutex, atomic::AtomicBool},
    time::{Duration, Instant},
};
use zeroize::Zeroize;

/// Delay that coalesces rapid edits in the "save immediately" mode.
pub const SAVE_DEBOUNCE: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreOpKind {
    Save,
    EnableEncryption,
    ChangePassword,
    DisableEncryption,
    CheckExternal,
}

/// Values captured on the UI thread for one storage operation.
pub struct StorePayload {
    pub catalog: Catalog,
    pub language: Language,
    pub theme: Theme,
    pub table: bool,
    pub password: String,
    pub password_confirm: String,
    pub password_current: String,
}

impl StorePayload {
    pub fn new(catalog: Catalog, language: Language, theme: Theme, table: bool) -> Self {
        Self {
            catalog,
            language,
            theme,
            table,
            password: String::new(),
            password_confirm: String::new(),
            password_current: String::new(),
        }
    }

    pub fn empty() -> Self {
        Self::new(Catalog::default(), Language::English, Theme::Dark, false)
    }

    pub fn wipe(&mut self) {
        self.password.zeroize();
        self.password_confirm.zeroize();
        self.password_current.zeroize();
    }
}

pub struct StoreOutcome {
    pub kind: StoreOpKind,
    pub store: Store,
    pub result: Result<(), String>,
    pub notice: Option<String>,
}

/// Runs one storage operation on a cloned `Store`. The caller adopts the result with
/// `Store::adopt_background` and wipes the copy; UI-owned local settings never cross threads.
pub fn spawn(
    kind: StoreOpKind,
    mut store: Store,
    mut payload: StorePayload,
    cancel: Option<Arc<AtomicBool>>,
    slot: Arc<Mutex<Option<StoreOutcome>>>,
) {
    std::thread::spawn(move || {
        let result = match kind {
            StoreOpKind::Save => store.save_cancellable(
                &payload.catalog,
                payload.language,
                payload.theme,
                payload.table,
                cancel.as_deref(),
            ),
            StoreOpKind::EnableEncryption => {
                let outcome = store.enable_encryption(&payload.password, &payload.password_confirm);
                payload.wipe();
                outcome.and_then(|()| {
                    store.save_cancellable(
                        &payload.catalog,
                        payload.language,
                        payload.theme,
                        payload.table,
                        None,
                    )
                })
            }
            StoreOpKind::ChangePassword => {
                let outcome = store.change_password(
                    &payload.password_current,
                    &payload.password,
                    &payload.password_confirm,
                );
                payload.wipe();
                outcome
            }
            StoreOpKind::DisableEncryption => store.disable_encryption().and_then(|()| {
                store.save_cancellable(
                    &payload.catalog,
                    payload.language,
                    payload.theme,
                    payload.table,
                    None,
                )
            }),
            StoreOpKind::CheckExternal => Ok(()),
        };
        let notice = if kind == StoreOpKind::CheckExternal {
            let notice = store.external_change();
            store.refresh_conflict_choices();
            notice
        } else {
            None
        };
        *slot.lock().expect("store outcome") = Some(StoreOutcome {
            kind,
            store,
            result,
            notice,
        });
    });
}

/// Single-flight save scheduling with coalescing. Pure logic, testable without a GUI.
#[derive(Debug)]
pub struct SaveScheduler {
    in_flight: bool,
    again: bool,
    due_at: Option<Instant>,
    debounce: Duration,
}

impl SaveScheduler {
    pub fn new(debounce: Duration) -> Self {
        Self {
            in_flight: false,
            again: false,
            due_at: None,
            debounce,
        }
    }

    #[cfg(test)]
    pub fn in_flight(&self) -> bool {
        self.in_flight
    }

    pub fn due_at(&self) -> Option<Instant> {
        self.due_at
    }

    /// A dirty change was observed; the save happens after the debounce delay.
    pub fn request(&mut self, now: Instant) {
        if self.in_flight {
            self.again = true;
        } else if self.due_at.is_none() {
            self.due_at = Some(now + self.debounce);
        }
    }

    /// An explicit save: no debounce. While another save runs it collapses into `again`.
    pub fn request_now(&mut self, now: Instant) {
        if self.in_flight {
            self.again = true;
            self.due_at = None;
        } else {
            self.due_at = Some(now);
        }
    }

    /// Returns true when the caller must start a save now.
    pub fn take_due(&mut self, now: Instant) -> bool {
        if self.in_flight {
            return false;
        }
        match self.due_at {
            Some(at) if now >= at => {
                self.due_at = None;
                self.in_flight = true;
                true
            }
            _ => false,
        }
    }

    /// Marks the running save finished. Returns true when another save must start now.
    pub fn finish(&mut self) -> bool {
        self.in_flight = false;
        if self.again {
            self.again = false;
            self.in_flight = true;
            true
        } else {
            false
        }
    }

    /// Drops every pending save (used after a failed save or an explicit discard).
    pub fn abandon(&mut self) {
        self.in_flight = false;
        self.again = false;
        self.due_at = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rapid_changes_coalesce_into_one_debounced_save() {
        let start = Instant::now();
        let mut scheduler = SaveScheduler::new(SAVE_DEBOUNCE);
        scheduler.request(start);
        scheduler.request(start + Duration::from_millis(50));
        scheduler.request(start + Duration::from_millis(100));
        assert!(!scheduler.take_due(start + Duration::from_millis(200)));
        assert!(scheduler.take_due(start + SAVE_DEBOUNCE));
        assert!(scheduler.in_flight());
        assert!(!scheduler.take_due(start + SAVE_DEBOUNCE));
    }

    #[test]
    fn a_change_during_a_save_schedules_exactly_one_follow_up() {
        let mut scheduler = SaveScheduler::new(SAVE_DEBOUNCE);
        scheduler.request_now(Instant::now());
        assert!(scheduler.take_due(Instant::now()));
        scheduler.request(Instant::now());
        scheduler.request(Instant::now());
        assert!(scheduler.finish());
        assert!(scheduler.in_flight());
        assert!(!scheduler.finish());
    }

    #[test]
    fn explicit_requests_skip_the_debounce_and_abandon_clears_pending() {
        let mut scheduler = SaveScheduler::new(SAVE_DEBOUNCE);
        scheduler.request(Instant::now());
        scheduler.request_now(Instant::now());
        assert!(scheduler.take_due(Instant::now()));
        scheduler.request(Instant::now());
        scheduler.abandon();
        assert!(!scheduler.in_flight());
        assert!(!scheduler.take_due(Instant::now() + SAVE_DEBOUNCE * 2));
    }
}
