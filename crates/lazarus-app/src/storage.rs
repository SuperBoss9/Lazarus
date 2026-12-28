//! Portable configuration next to the executable. Only the working catalog is written.
//! Each computer writes its own origin file for external Syncthing copies.
use crate::durable::{
    WriteLock, atomic_replace as durable_replace, bounded_read, check_fault, clear_journal,
    read_journal, write_journal,
};
use crate::localization::Language;
use crate::ui_state::Theme;
use lazarus_core::{
    Catalog, ConfigError, CredentialSource, LoadedConfig, MAX_CONTAINER_BYTES,
    MAX_OPEN_CONFIG_BYTES, MAX_SCAN_CANDIDATES, PreferencesDto, RevisionRef, SealMeta,
    SecretRecord, decode_config, decode_payload, encode_config, encode_payload, ignored_sync_name,
    inspect_header, is_sealed_text, open as open_sealed, seal, undominated_among,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
use zeroize::Zeroize;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalSettings {
    pub origin_id: String,
    pub origin_name: String,
    #[serde(default)]
    pub machine_id: String,
    pub rdp_client: String,
    pub ssh_client: String,
    pub twindesk_client: String,
    pub tailremote_client: String,
    pub browser: String,
    #[serde(default)]
    pub terminal_client: String,
    #[serde(default)]
    pub putty_client: String,
    #[serde(default)]
    pub kitty_client: String,
    #[serde(default)]
    pub rutty_client: String,
    #[serde(default)]
    pub putty_compatible_client: String,
    #[serde(default)]
    pub mobaxterm_client: String,
    #[serde(default = "default_probe_mode")]
    pub probe_mode: String,
    #[serde(default = "default_probe_interval")]
    pub probe_interval_secs: u32,
    #[serde(default = "default_autosave")]
    pub autosave: String,
    #[serde(default = "default_session_log")]
    pub session_log: bool,
}

fn default_probe_mode() -> String {
    "on-network".into()
}

fn default_probe_interval() -> u32 {
    30
}

fn default_autosave() -> String {
    "5".into()
}

fn default_session_log() -> bool {
    true
}

impl LocalSettings {
    /// One path for PuTTY, KiTTY, RuTTY and other compatible clients.
    /// Older per-client fields are still read if the combined path is empty.
    pub fn putty_compatible_path(&self) -> String {
        [
            self.putty_compatible_client.as_str(),
            self.putty_client.as_str(),
            self.kitty_client.as_str(),
            self.rutty_client.as_str(),
        ]
        .into_iter()
        .map(str::trim)
        .find(|value| !value.is_empty())
        .unwrap_or("")
        .to_owned()
    }
}

#[derive(Clone, Debug)]
pub struct ConflictChoice {
    pub revision_id: Uuid,
    pub label: String,
    pub loaded: LoadedConfig,
}

#[derive(Clone, Debug)]
pub struct PendingMerge {
    pub left: LoadedConfig,
    pub right: LoadedConfig,
    pub left_secrets: Vec<SecretRecord>,
    pub right_secrets: Vec<SecretRecord>,
    pub catalog: Catalog,
    pub original_catalog: Catalog,
    pub original_secrets: Vec<SecretRecord>,
    pub secrets: Vec<SecretRecord>,
    pub conflicts: Vec<lazarus_core::MergeConflict>,
    pub choices: Vec<(String, lazarus_core::ConflictChoice)>,
    pub remaining: Vec<ConflictChoice>,
    pub absorbed: Vec<Uuid>,
}

#[derive(Clone)]
pub struct Store {
    pub root: PathBuf,
    pub data_dir: PathBuf,
    pub local_dir: PathBuf,
    pub local: LocalSettings,
    pub workspace_id: Uuid,
    pub revision_id: Option<Uuid>,
    pub revision_counter: u64,
    pub writable: bool,
    pub load_error: Option<String>,
    pub status: String,
    pub conflict: Vec<ConflictChoice>,
    pub pending_merge: Option<PendingMerge>,
    resolve_parents: Vec<Uuid>,
    /// Parent links of revisions that were authenticated or written by this store.
    known_links: std::cell::RefCell<HashMap<Uuid, Vec<Uuid>>>,
    last_catalog: Option<Catalog>,
    last_secrets: Vec<SecretRecord>,
    last_language: Option<Language>,
    last_theme: Option<Theme>,
    last_table: Option<bool>,
    last_local: Option<LocalSettings>,
    pub last_saved_at: Option<u64>,
    pub last_saved_origin: Option<String>,
    pub encrypted: bool,
    pub locked: bool,
    pub secrets: Vec<SecretRecord>,
    password: Option<String>,
    pub foreign_files: Vec<String>,
    pub last_merge_error: Option<String>,
    pub last_quarantine_paths: Vec<String>,
    pub recovery: Option<RecoveryNotice>,
    scan_stamp: std::cell::RefCell<Option<String>>,
    scan_notice: std::cell::RefCell<Option<String>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoverySource {
    Backup,
    History,
}

impl RecoverySource {
    pub fn label(self) -> &'static str {
        match self {
            Self::Backup => "backup copy",
            Self::History => "history revision",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryNotice {
    pub source: RecoverySource,
    pub revision_id: Uuid,
    pub saved_at_unix: u64,
}

impl RecoveryNotice {
    pub fn date_utc(&self) -> String {
        format_unix_utc(self.saved_at_unix)
    }
}

pub fn format_recovery_message(notice: &RecoveryNotice) -> String {
    format!(
        "Loaded authenticated {} {}. Revision date {}. The damaged original was kept. Newer unsaved data may be missing. The recovered catalog is not written back automatically.",
        notice.source.label(),
        notice.revision_id,
        notice.date_utc()
    )
}

/// Returned by `Store::save_cancellable` when the user cancels before the first write.
pub const SAVE_CANCELLED: &str = "Save was cancelled before writing. Unsaved work was kept.";

fn cancelled(cancel: Option<&std::sync::atomic::AtomicBool>) -> bool {
    cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::SeqCst))
}

impl Drop for Store {
    fn drop(&mut self) {
        self.wipe_secrets();
    }
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("root", &self.root)
            .field("data_dir", &self.data_dir)
            .field("local_dir", &self.local_dir)
            .field("encrypted", &self.encrypted)
            .field("locked", &self.locked)
            .field("secrets", &self.secrets.len())
            .field("password", &self.password.as_ref().map(|_| ".."))
            .finish()
    }
}

impl Store {
    pub fn open_portable() -> Self {
        Self::open_at(&portable_root())
    }

    pub fn open_at(root: &Path) -> Self {
        let mut store = Self {
            root: root.to_path_buf(),
            data_dir: root.join("config"),
            local_dir: machine_local_dir(root),
            local: LocalSettings::default(),
            workspace_id: Uuid::new_v4(),
            revision_id: None,
            revision_counter: 0,
            writable: true,
            load_error: None,
            status: String::new(),
            conflict: Vec::new(),
            pending_merge: None,
            resolve_parents: Vec::new(),
            known_links: std::cell::RefCell::new(HashMap::new()),
            last_catalog: None,
            last_secrets: Vec::new(),
            last_language: None,
            last_theme: None,
            last_table: None,
            last_local: None,
            last_saved_at: None,
            last_saved_origin: None,
            encrypted: false,
            locked: false,
            secrets: Vec::new(),
            password: None,
            foreign_files: Vec::new(),
            last_merge_error: None,
            last_quarantine_paths: Vec::new(),
            recovery: None,
            scan_stamp: std::cell::RefCell::new(None),
            scan_notice: std::cell::RefCell::new(None),
        };
        if let Err(error) = fs::create_dir_all(&store.data_dir)
            .and_then(|_| fs::create_dir_all(local_root(root)))
            .and_then(|_| fs::create_dir_all(&store.local_dir))
        {
            store.writable = false;
            store.load_error = Some(format!("Cannot create portable data directory: {error}"));
            return store;
        }
        if let Err(error) = adopt_legacy_machine_local(root, &store.local_dir) {
            store.writable = false;
            store.load_error = Some(format!("Cannot migrate local data: {error}"));
            return store;
        }
        match WriteLock::acquire(&store.local_dir) {
            Ok(_lock) => {
                if let Err(error) = migrate_layout(root) {
                    store.writable = false;
                    store.load_error = Some(format!("Cannot migrate portable data: {error}"));
                    return store;
                }
                if let Err(error) = recover_interrupted(&store.data_dir, &store.local_dir) {
                    store.writable = false;
                    store.load_error = Some(format!("Cannot recover interrupted write: {error}"));
                    return store;
                }
                store.local = load_local(&store.local_dir, root).unwrap_or_else(|_| fresh_local());
                if store.local.origin_id.is_empty() {
                    store.local = fresh_local();
                }
                store.local.machine_id = crate::shell::current_machine_id();
                if store.local.origin_name.trim().is_empty() {
                    store.local.origin_name = hostname();
                }
                if let Err(error) = save_local(&store.local_dir, &store.local) {
                    store.writable = false;
                    store.load_error = Some(format!("Cannot write local settings: {error}"));
                } else {
                    store.last_local = Some(store.local.clone());
                }
            }
            Err(_) => {
                if read_journal(&store.local_dir).is_some() {
                    store.writable = false;
                    store.load_error = Some(
                        "Another Lazarus instance is writing this folder. Interrupted recovery was not attempted."
                            .into(),
                    );
                    return store;
                }
                store.local = load_local(&store.local_dir, root).unwrap_or_else(|_| fresh_local());
                if store.local.origin_id.is_empty() {
                    store.local = fresh_local();
                }
                store.local.machine_id = crate::shell::current_machine_id();
                if store.local.origin_name.trim().is_empty() {
                    store.local.origin_name = hostname();
                }
            }
        }
        if mode_encrypted(&store.data_dir, &store.local_dir) {
            store.encrypted = true;
            store.locked = true;
            store.status = "Enter the master password.".into();
        }
        store
    }

    pub fn load_catalog(&mut self) -> Option<LoadedConfig> {
        self.conflict.clear();
        self.load_error = None;
        self.recovery = None;
        if self.locked {
            self.status = "Enter the master password.".into();
            return None;
        }
        let scanned = scan_candidates(&self.data_dir, self.password.as_deref(), self.encrypted);
        self.known_links.borrow_mut().clear();
        self.remember_links(&scanned.valid);
        self.foreign_files = scanned.foreign.clone();
        if scanned.corrupt_kept {
            self.load_error = Some("corrupt".into());
        }
        if scanned.scan_limited {
            self.writable = false;
            self.load_error = Some(
                "Too many configuration files were found. Extra files were not loaded. Original files were kept."
                    .into(),
            );
        } else if scanned.unreadable {
            self.writable = false;
            self.load_error = Some(
                "A sealed configuration could not be authenticated. Original files were kept."
                    .into(),
            );
        } else if !self.foreign_files.is_empty() {
            self.status = format!(
                "Unconfirmed files were kept: {}. Move them aside before saving.",
                self.foreign_files.join(", ")
            );
        }
        let mut valid = scanned.valid;
        if let Some(workspace) = preferred_workspace(&valid, &self.local.origin_id) {
            valid.retain(|item| item.loaded.workspace_id == workspace);
            self.workspace_id = workspace;
        }
        if valid.is_empty() {
            self.status = "No saved configuration yet.".into();
            return None;
        }
        let refs: Vec<_> = valid
            .iter()
            .map(|item| RevisionRef {
                revision_id: item.loaded.revision_id,
                parent_ids: item.loaded.parent_ids.clone(),
                origin_id: item.loaded.origin_id,
            })
            .collect();
        let universe = revision_universe(&self.data_dir, self.encrypted, &refs);
        let heads = undominated_among(&refs, &universe);
        if heads.len() > 1 {
            self.conflict = conflict_choices(&valid, &heads);
            self.status =
                "Conflicting configurations from different computers were kept. Choose a version."
                    .into();
            let local_origin = Uuid::parse_str(&self.local.origin_id).ok();
            let chosen = self
                .conflict
                .iter()
                .find(|item| Some(item.loaded.origin_id) == local_origin)
                .or_else(|| self.conflict.first())
                .map(|item| item.loaded.clone());
            if let Some(loaded) = chosen {
                if let Some(item) = valid
                    .iter()
                    .find(|item| item.loaded.revision_id == loaded.revision_id)
                {
                    self.secrets = item.secrets.clone();
                }
                self.remember(&loaded);
                if let Some(item) = valid
                    .iter()
                    .find(|item| item.loaded.revision_id == loaded.revision_id)
                {
                    self.note_recovery(item);
                }
                return Some(loaded);
            }
            return None;
        }
        let head = heads.first().copied();
        let selected = valid
            .iter()
            .find(|item| Some(item.loaded.revision_id) == head && item.selectable)
            .or_else(|| {
                valid
                    .iter()
                    .find(|item| Some(item.loaded.revision_id) == head)
            });
        if let Some(item) = selected {
            if !item.selectable {
                self.status =
                    "A temporary, damaged or conflict file was ignored. Loaded a compatible copy."
                        .into();
            } else {
                self.status = format!(
                    "Locally loaded version {} from {}.",
                    short_id(item.loaded.revision_id),
                    item.loaded.origin_name
                );
            }
            self.secrets = item.secrets.clone();
            self.remember(&item.loaded);
            self.note_recovery(item);
            if !self.foreign_files.is_empty() {
                self.status = format!(
                    "Unconfirmed files were kept: {}. Move them aside before saving.",
                    self.foreign_files.join(", ")
                );
            }
            Some(item.loaded.clone())
        } else {
            None
        }
    }

    pub fn quarantine_foreign_files(&mut self) -> Result<(), String> {
        self.last_quarantine_paths.clear();
        if self.foreign_files.is_empty() {
            return Ok(());
        }
        let _lock = WriteLock::acquire(&self.local_dir)?;
        let dest_dir = self.local_dir.join("quarantine");
        fs::create_dir_all(&dest_dir).map_err(|error| error.to_string())?;
        let mut moved = Vec::new();
        for name in self.foreign_files.clone() {
            let source = self.data_dir.join(&name);
            if !source.is_file() {
                continue;
            }
            let dest = unique_quarantine_path(&dest_dir, &name)?;
            fs::rename(&source, &dest).map_err(|error| error.to_string())?;
            moved.push(dest.display().to_string());
        }
        self.last_quarantine_paths = moved;
        let scanned = scan_candidates(&self.data_dir, self.password.as_deref(), self.encrypted);
        self.foreign_files = scanned.foreign;
        if !self.last_quarantine_paths.is_empty() {
            self.status = format!(
                "Unconfirmed files were moved to: {}.",
                self.last_quarantine_paths.join(", ")
            );
        }
        Ok(())
    }

    pub fn try_merge_conflict(
        &mut self,
    ) -> Option<(LoadedConfig, Vec<lazarus_core::MergeConflict>)> {
        if self.conflict.len() < 2 {
            return None;
        }
        let mut heads = self.conflict.clone();
        heads.sort_by_key(|item| item.revision_id);
        let left = heads[0].clone();
        let right = heads[1].clone();
        let remaining = heads.into_iter().skip(2).collect::<Vec<_>>();
        let merged = self.merge_pair(left, right, remaining, vec![], None, None)?;
        self.advance_clean_heads();
        Some((
            self.pending_merge
                .as_ref()
                .map(|pending| {
                    let mut loaded = pending.left.clone();
                    loaded.catalog = pending.catalog.clone();
                    loaded.parent_ids = pending.absorbed.clone();
                    loaded
                })
                .unwrap_or(merged.0),
            self.pending_merge
                .as_ref()
                .map(|pending| pending.conflicts.clone())
                .unwrap_or(merged.1),
        ))
    }

    fn merge_pair(
        &mut self,
        left: ConflictChoice,
        right: ConflictChoice,
        remaining: Vec<ConflictChoice>,
        absorbed: Vec<Uuid>,
        left_catalog: Option<Catalog>,
        left_secrets_override: Option<Vec<SecretRecord>>,
    ) -> Option<(LoadedConfig, Vec<lazarus_core::MergeConflict>)> {
        let revisions = revision_universe(
            &self.data_dir,
            self.encrypted,
            &[
                RevisionRef {
                    revision_id: left.loaded.revision_id,
                    parent_ids: left.loaded.parent_ids.clone(),
                    origin_id: left.loaded.origin_id,
                },
                RevisionRef {
                    revision_id: right.loaded.revision_id,
                    parent_ids: right.loaded.parent_ids.clone(),
                    origin_id: right.loaded.origin_id,
                },
            ],
        );
        let left_ref = RevisionRef {
            revision_id: left.loaded.revision_id,
            parent_ids: left.loaded.parent_ids.clone(),
            origin_id: left.loaded.origin_id,
        };
        let right_ref = RevisionRef {
            revision_id: right.loaded.revision_id,
            parent_ids: right.loaded.parent_ids.clone(),
            origin_id: right.loaded.origin_id,
        };
        let ancestor_id = lazarus_core::common_ancestor(&left_ref, &right_ref, &revisions)?;
        let (ancestor, ancestor_secrets) =
            load_revision_full(&self.data_dir, ancestor_id, self.password.as_deref())?;
        let left_secrets = left_secrets_override
            .or_else(|| read_conflict_secrets(self, left.revision_id))
            .unwrap_or_default();
        let right_secrets = read_conflict_secrets(self, right.revision_id).unwrap_or_default();
        let left_side = left_catalog.unwrap_or_else(|| left.loaded.catalog.clone());
        let merged = lazarus_core::three_way_named(
            &ancestor.catalog,
            &left_side,
            &right.loaded.catalog,
            &left.loaded.origin_name,
            &right.loaded.origin_name,
        );
        let (secrets, secret_conflicts) =
            lazarus_core::merge_secrets(&ancestor_secrets, &left_secrets, &right_secrets);
        let mut conflicts = merged.conflicts;
        conflicts.extend(secret_conflicts);
        let mut loaded = left.loaded.clone();
        loaded.catalog = merged.catalog.clone();
        let mut parents = absorbed.clone();
        parents.push(left.revision_id);
        parents.push(right.revision_id);
        parents.sort();
        parents.dedup();
        loaded.parent_ids = parents.clone();
        self.resolve_parents = parents.clone();
        self.secrets = secrets.clone();
        let mut stored_left = left.loaded.clone();
        stored_left.catalog = left_side;
        self.pending_merge = Some(PendingMerge {
            left: stored_left,
            right: right.loaded.clone(),
            left_secrets,
            right_secrets,
            catalog: merged.catalog.clone(),
            original_catalog: merged.catalog,
            original_secrets: secrets.clone(),
            secrets,
            conflicts: conflicts.clone(),
            choices: Vec::new(),
            remaining,
            absorbed: parents,
        });
        Some((loaded, conflicts))
    }

    fn advance_clean_heads(&mut self) {
        loop {
            if !self.unresolved_conflicts().is_empty() {
                return;
            }
            let Some(pending) = self.pending_merge.as_ref() else {
                return;
            };
            if pending.remaining.is_empty() {
                return;
            }
            if !self.continue_remaining_heads() {
                self.status =
                    "A remaining configuration head could not be merged. Original revisions were kept."
                        .into();
                return;
            }
        }
    }

    pub fn choose_merge_value(
        &mut self,
        conflict_id: &str,
        choice: lazarus_core::ConflictChoice,
    ) -> Option<Catalog> {
        let pending = self.pending_merge.as_mut()?;
        pending.choices.retain(|(id, _)| id != conflict_id);
        pending.choices.push((conflict_id.to_owned(), choice));
        self.last_merge_error = None;
        match lazarus_core::apply_resolutions_checked(
            pending.original_catalog.clone(),
            &pending.left.catalog,
            &pending.right.catalog,
            &pending.conflicts,
            &pending.choices,
        ) {
            Ok(catalog) => pending.catalog = catalog,
            Err(error) => {
                pending.choices.retain(|(id, _)| id != conflict_id);
                self.last_merge_error = Some(error);
                return None;
            }
        }
        pending.secrets = lazarus_core::apply_secret_resolutions(
            pending.original_secrets.clone(),
            &pending.left_secrets,
            &pending.right_secrets,
            &pending.conflicts,
            &pending.choices,
        );
        self.secrets = pending.secrets.clone();
        let catalog = pending.catalog.clone();
        if self.unresolved_conflicts().is_empty() {
            self.advance_clean_heads();
        }
        Some(
            self.pending_merge
                .as_ref()
                .map(|item| item.catalog.clone())
                .unwrap_or(catalog),
        )
    }

    fn continue_remaining_heads(&mut self) -> bool {
        let Some(pending) = self.pending_merge.clone() else {
            return false;
        };
        let Some(next) = pending.remaining.first().cloned() else {
            return false;
        };
        let mut current = pending.left.clone();
        current.catalog = pending.catalog.clone();
        current.revision_id = pending.left.revision_id;
        let remaining = pending.remaining.into_iter().skip(1).collect();
        let current_choice = ConflictChoice {
            revision_id: current.revision_id,
            label: current.origin_name.clone(),
            loaded: current,
        };
        self.merge_pair(
            current_choice,
            next,
            remaining,
            pending.absorbed,
            Some(pending.catalog),
            Some(pending.secrets),
        )
        .is_some()
    }

    pub fn needs_conflict_resolution(&self) -> bool {
        if !self.unresolved_conflicts().is_empty()
            || self
                .pending_merge
                .as_ref()
                .is_some_and(|pending| !pending.remaining.is_empty())
        {
            return true;
        }
        self.resolve_parents.is_empty() && self.conflict.len() > 1
    }

    pub fn conflict_already_chosen(&self) -> bool {
        !self.resolve_parents.is_empty()
    }

    pub fn adopt_scan_state(&mut self, scanned: &Store) {
        *self.scan_stamp.borrow_mut() = scanned.scan_stamp.borrow().clone();
        *self.scan_notice.borrow_mut() = scanned.scan_notice.borrow().clone();
    }

    /// Reloads conflicting heads from disk without replacing the working catalog.
    /// Used after unlock and when a later scan finds a second origin file.
    pub fn refresh_conflict_choices(&mut self) -> bool {
        if self.locked {
            return false;
        }
        if self.pending_merge.is_some() || !self.resolve_parents.is_empty() {
            return self.needs_conflict_resolution();
        }
        let scanned = scan_candidates(&self.data_dir, self.password.as_deref(), self.encrypted);
        self.remember_links(&scanned.valid);
        let mut valid = scanned.valid;
        if let Some(workspace) = preferred_workspace(&valid, &self.local.origin_id) {
            valid.retain(|item| item.loaded.workspace_id == workspace);
        }
        if valid.is_empty() {
            return self.needs_conflict_resolution();
        }
        let refs: Vec<_> = valid
            .iter()
            .map(|item| RevisionRef {
                revision_id: item.loaded.revision_id,
                parent_ids: item.loaded.parent_ids.clone(),
                origin_id: item.loaded.origin_id,
            })
            .collect();
        let universe = revision_universe(&self.data_dir, self.encrypted, &refs);
        let heads = undominated_among(&refs, &universe);
        if heads.len() > 1 {
            self.conflict = conflict_choices(&valid, &heads);
            self.status =
                "Conflicting configurations from different computers were kept. Choose a version."
                    .into();
            true
        } else {
            if self.conflict.len() > 1 {
                self.conflict.clear();
            }
            false
        }
    }

    pub fn unresolved_conflicts(&self) -> Vec<lazarus_core::MergeConflict> {
        let Some(pending) = &self.pending_merge else {
            return Vec::new();
        };
        pending
            .conflicts
            .iter()
            .filter(|conflict| !pending.choices.iter().any(|(id, _)| id == &conflict.id))
            .cloned()
            .collect()
    }

    pub fn choose_conflict(&mut self, revision_id: Uuid) -> Option<LoadedConfig> {
        let chosen = self
            .conflict
            .iter()
            .find(|item| item.revision_id == revision_id)
            .map(|item| item.loaded.clone())?;
        self.resolve_parents = self.conflict.iter().map(|item| item.revision_id).collect();
        self.remember(&chosen);
        if let Ok(entries) = fs::read_dir(&self.data_dir) {
            for entry in entries.flatten() {
                if let Ok((loaded, secrets)) = read_stored(&entry.path(), self.password.as_deref())
                    && loaded.revision_id == chosen.revision_id
                {
                    self.secrets = secrets;
                    break;
                }
            }
        }
        self.status = format!(
            "Conflict kept. Selected version {} from {}.",
            short_id(chosen.revision_id),
            chosen.origin_name
        );
        Some(chosen)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn save(
        &mut self,
        catalog: &Catalog,
        language: Language,
        theme: Theme,
        table: bool,
    ) -> Result<(), String> {
        self.save_cancellable(catalog, language, theme, table, None)
    }

    /// Saves the working catalog. `cancel` is honoured only before the first file is written:
    /// stopping in the middle of the durable sequence is the crash-recovery path instead.
    pub fn save_cancellable(
        &mut self,
        catalog: &Catalog,
        language: Language,
        theme: Theme,
        table: bool,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<(), String> {
        if !self.writable {
            return Err("The configuration folder is read-only. Unsaved work was kept.".into());
        }
        if !self.foreign_files.is_empty() {
            return Err(
                "Unconfirmed configuration files must be moved aside before saving. Original files were kept."
                    .into(),
            );
        }
        if !self.encrypted {
            self.secrets.clear();
        } else {
            self.prune_secrets(catalog);
        }
        if !self.unresolved_conflicts().is_empty()
            || self
                .pending_merge
                .as_ref()
                .is_some_and(|pending| !pending.remaining.is_empty())
        {
            return Err("Resolve every conflict before saving the merged configuration.".into());
        }
        if self.last_catalog.as_ref() == Some(catalog)
            && secrets_equal(&self.last_secrets, &self.secrets)
            && self.last_language == Some(language)
            && self.last_theme == Some(theme)
            && self.last_table == Some(table)
            && self.resolve_parents.is_empty()
        {
            return Ok(());
        }
        if cancelled(cancel) {
            return Err(SAVE_CANCELLED.into());
        }
        if self.resolve_parents.is_empty()
            && let Some(change) = self.external_change()
        {
            return Err(change);
        }
        let _lock = WriteLock::acquire(&self.local_dir)?;
        if self.resolve_parents.is_empty()
            && let Some(change) = self.external_change()
        {
            return Err(change);
        }
        if cancelled(cancel) {
            return Err(SAVE_CANCELLED.into());
        }
        let origin_id = Uuid::parse_str(&self.local.origin_id).unwrap_or_else(|_| Uuid::new_v4());
        let mut parents = if self.resolve_parents.is_empty() {
            self.revision_id.into_iter().collect::<Vec<_>>()
        } else {
            self.resolve_parents.clone()
        };
        self.carry_absorbed_peers(&mut parents);
        parents.sort();
        parents.dedup();
        let counter = self.revision_counter.saturating_add(1);
        let text = encode_config(lazarus_core::SaveRequest {
            catalog,
            preferences: PreferencesDto {
                language: match language {
                    Language::Russian => "ru",
                    Language::English => "en",
                }
                .into(),
                theme: match theme {
                    Theme::Dark => "dark",
                    Theme::Light => "light",
                }
                .into(),
                table,
            },
            workspace_id: self.workspace_id,
            origin_id,
            origin_name: &self.local.origin_name,
            parent_ids: &parents,
            revision_counter: counter,
            saved_at_unix: now_unix(),
        })
        .map_err(|error| describe_config_error(&error))?;
        let loaded = decode_config(&text).map_err(|error| describe_config_error(&error))?;
        let path = origin_write_path(&self.data_dir, &self.local, self.encrypted);
        let written = if self.encrypted {
            let password = self
                .password
                .as_deref()
                .ok_or_else(|| "The configuration is locked.".to_string())?;
            let mut payload =
                encode_payload(&text, self.secrets.clone()).map_err(|e| e.to_string())?;
            let sealed = seal(
                password,
                &payload,
                &SealMeta {
                    workspace_id: loaded.workspace_id.to_string(),
                    origin_id: loaded.origin_id.to_string(),
                    origin_name: loaded.origin_name.clone(),
                    revision_id: loaded.revision_id.to_string(),
                    parent_ids: loaded.parent_ids.iter().map(ToString::to_string).collect(),
                    revision_counter: loaded.revision_counter,
                    saved_at_unix: loaded.saved_at_unix,
                },
            )
            .map_err(|e| e.to_string())?;
            payload.zeroize();
            write_sealed_file(&path, sealed.as_bytes(), password)?;
            sealed.into_bytes()
        } else {
            write_origin_file(&path, text.as_bytes())?;
            text.into_bytes()
        };
        self.revision_id = Some(loaded.revision_id);
        self.revision_counter = loaded.revision_counter;
        self.known_links
            .borrow_mut()
            .insert(loaded.revision_id, loaded.parent_ids.clone());
        write_journal(
            &self.local_dir,
            &format!(
                "{{\"op\":\"save\",\"phase\":\"tail\",\"revision\":\"{}\"}}\n",
                loaded.revision_id
            ),
        )?;
        migrate_legacy_config(&self.data_dir)?;
        if self.last_local.as_ref() != Some(&self.local) {
            save_local(&self.local_dir, &self.local)?;
            self.last_local = Some(self.local.clone());
        }
        write_history(
            &self.data_dir,
            loaded.revision_id,
            &written,
            self.encrypted,
            &self.conflict_heads(),
        )?;
        clear_journal(&self.local_dir);
        *self.scan_stamp.borrow_mut() = Some(config_stamp(&self.data_dir));
        *self.scan_notice.borrow_mut() = None;
        self.resolve_parents.clear();
        self.conflict.clear();
        self.pending_merge = None;
        self.last_catalog = Some(catalog.clone());
        self.last_secrets = self.secrets.clone();
        self.last_language = Some(language);
        self.last_theme = Some(theme);
        self.last_table = Some(table);
        self.last_saved_at = Some(loaded.saved_at_unix);
        self.last_saved_origin = Some(loaded.origin_name.clone());
        self.status = format!(
            "Locally loaded version {} from {}.",
            short_id(loaded.revision_id),
            loaded.origin_name
        );
        Ok(())
    }

    fn note_recovery(&mut self, item: &Candidate) {
        let source = match item.source {
            CandidateSource::Backup => RecoverySource::Backup,
            CandidateSource::History => RecoverySource::History,
            CandidateSource::Current | CandidateSource::Conflict => return,
        };
        let notice = RecoveryNotice {
            source,
            revision_id: item.loaded.revision_id,
            saved_at_unix: item.loaded.saved_at_unix,
        };
        self.status = format_recovery_message(&notice);
        self.recovery = Some(notice);
    }

    pub fn matches_saved(
        &self,
        catalog: &Catalog,
        language: Language,
        theme: Theme,
        table: bool,
    ) -> bool {
        let saved_catalog = self.last_catalog.clone().unwrap_or_default();
        saved_catalog == *catalog
            && secrets_equal(&self.last_secrets, &self.secrets)
            && self.last_language.unwrap_or(language) == language
            && self.last_theme.unwrap_or(theme) == theme
            && self.last_table.unwrap_or(table) == table
            && self.unresolved_conflicts().is_empty()
            && self.resolve_parents.is_empty()
            && self.pending_merge.is_none()
    }

    pub fn mark_clean_baseline(
        &mut self,
        catalog: &Catalog,
        language: Language,
        theme: Theme,
        table: bool,
    ) {
        if self.last_catalog.is_none() {
            self.last_catalog = Some(catalog.clone());
            self.last_secrets = self.secrets.clone();
            self.last_language = Some(language);
            self.last_theme = Some(theme);
            self.last_table = Some(table);
        }
    }

    pub fn external_change(&self) -> Option<String> {
        if self.locked {
            return None;
        }
        let stamp = config_stamp(&self.data_dir);
        if self.scan_stamp.borrow().as_deref() == Some(stamp.as_str()) {
            return self.scan_notice.borrow().clone();
        }
        let scanned = scan_candidates(&self.data_dir, self.password.as_deref(), self.encrypted);
        self.remember_links(&scanned.valid);
        let notice = if scanned.scan_limited {
            Some(
                "Too many configuration files were found. Extra files were not loaded. Unsaved work was kept."
                    .into(),
            )
        } else if scanned.unreadable {
            Some("A sealed configuration could not be authenticated. Unsaved work was kept.".into())
        } else if !scanned.foreign.is_empty() {
            Some(
                "Unconfirmed configuration files must be moved aside before saving. Unsaved work was kept."
                    .into(),
            )
        } else if scanned.valid.is_empty() {
            None
        } else {
            let refs: Vec<_> = scanned
                .valid
                .iter()
                .filter(|item| item.loaded.workspace_id == self.workspace_id)
                .map(|item| RevisionRef {
                    revision_id: item.loaded.revision_id,
                    parent_ids: item.loaded.parent_ids.clone(),
                    origin_id: item.loaded.origin_id,
                })
                .collect();
            let universe = revision_universe(&self.data_dir, self.encrypted, &refs);
            let heads = undominated_among(&refs, &universe);
            if heads.len() > 1 {
                Some("A newer or conflicting configuration arrived. Unsaved work was kept.".into())
            } else if let Some(head) = heads.first()
                && self.revision_id != Some(*head)
            {
                Some(
                    "A newer configuration arrived from another computer. Unsaved work was kept."
                        .into(),
                )
            } else {
                None
            }
        };
        *self.scan_stamp.borrow_mut() = Some(stamp);
        *self.scan_notice.borrow_mut() = notice.clone();
        notice
    }

    pub fn save_local_clients(&mut self) -> Result<(), String> {
        if !self.writable {
            return Err("Cannot write local settings.".into());
        }
        let _lock = WriteLock::acquire(&self.local_dir)?;
        save_local(&self.local_dir, &self.local)?;
        self.last_local = Some(self.local.clone());
        Ok(())
    }

    pub fn put_secret(&mut self, id: &str, kind: &str, username: &str, domain: &str, secret: &str) {
        if !self.encrypted || self.locked || secret.is_empty() {
            return;
        }
        if let Some(existing) = self.secrets.iter_mut().find(|item| item.id == id) {
            existing.kind = kind.into();
            existing.username = username.into();
            existing.domain = domain.into();
            existing.secret.zeroize();
            existing.secret = secret.into();
            return;
        }
        self.secrets.push(SecretRecord {
            id: id.into(),
            kind: kind.into(),
            username: username.into(),
            domain: domain.into(),
            secret: secret.into(),
        });
    }

    pub fn wake_secret(&self, method: &lazarus_core::WakeMethod) -> Option<String> {
        self.vault_secret(method.credentials)
    }

    pub fn account_secret(&self, account: &lazarus_core::Account) -> Option<String> {
        self.vault_secret(account.source)
    }

    fn vault_secret(&self, source: lazarus_core::CredentialSource) -> Option<String> {
        if !self.encrypted || self.locked {
            return None;
        }
        match source {
            lazarus_core::CredentialSource::PortableVault(id) => self
                .secrets
                .iter()
                .find(|item| item.id == id.as_uuid().to_string())
                .map(|item| item.secret.clone()),
            _ => None,
        }
    }

    pub fn remove_secret(&mut self, id: &str) {
        if let Some(index) = self.secrets.iter().position(|item| item.id == id) {
            self.secrets[index].secret.zeroize();
            self.secrets.remove(index);
        }
    }

    pub fn prune_secrets(&mut self, catalog: &Catalog) {
        let mut keep = Vec::new();
        for computer in catalog.computers() {
            for account in &computer.data().accounts {
                if let CredentialSource::PortableVault(id) = account.source {
                    keep.push(id.as_uuid().to_string());
                }
            }
        }
        for network in catalog.networks() {
            for method in &network.data().wake_methods {
                if let CredentialSource::PortableVault(id) = method.credentials {
                    keep.push(id.as_uuid().to_string());
                }
            }
        }
        self.secrets
            .retain(|item| keep.iter().any(|id| id == &item.id));
    }

    pub fn storage_mode_label(&self) -> &'static str {
        if self.encrypted {
            "Encrypted configuration"
        } else {
            "Open configuration"
        }
    }

    pub fn finish_unlock(&mut self, password: &str) -> Option<LoadedConfig> {
        self.password = Some(password.to_owned());
        self.locked = false;
        self.load_catalog()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn unlock(&mut self, password: &str) -> Result<Option<LoadedConfig>, String> {
        if !self.encrypted {
            return Ok(self.load_catalog());
        }
        match try_unlock_any(&self.data_dir, password) {
            Ok(()) => {
                self.password = Some(password.to_owned());
                self.locked = false;
                Ok(self.load_catalog())
            }
            Err(error) if error == "wrong" => Err("Wrong master password.".into()),
            Err(error) if error == "corrupt" => Err(
                "The sealed configuration is damaged. Original files and authenticated copies were kept."
                    .into(),
            ),
            Err(error) => Err(error),
        }
    }

    pub fn disable_encryption(&mut self) -> Result<(), String> {
        if self.locked {
            return Err("Unlock the encrypted configuration first.".into());
        }
        let password = self
            .password
            .clone()
            .ok_or_else(|| "The configuration is locked.".to_string())?;
        migrate_encryption(
            &self.data_dir,
            &self.local_dir,
            false,
            Some(password.as_str()),
            None,
        )?;
        self.secrets.clear();
        if let Some(mut password) = self.password.take() {
            password.zeroize();
        }
        self.encrypted = false;
        self.locked = false;
        self.last_catalog = None;
        self.last_secrets.clear();
        Ok(())
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn lock(&mut self) {
        self.wipe_secrets();
        if self.encrypted {
            self.locked = true;
        }
    }

    pub fn wipe_secrets(&mut self) {
        if let Some(mut password) = self.password.take() {
            password.zeroize();
        }
        for secret in &mut self.secrets {
            secret.secret.zeroize();
        }
        self.secrets.clear();
        for secret in &mut self.last_secrets {
            secret.secret.zeroize();
        }
        self.last_secrets.clear();
        if let Some(pending) = &mut self.pending_merge {
            for secret in pending
                .left_secrets
                .iter_mut()
                .chain(pending.right_secrets.iter_mut())
                .chain(pending.original_secrets.iter_mut())
                .chain(pending.secrets.iter_mut())
            {
                secret.secret.zeroize();
            }
            pending.left_secrets.clear();
            pending.right_secrets.clear();
            pending.original_secrets.clear();
            pending.secrets.clear();
        }
        self.pending_merge = None;
    }

    /// Applies the state produced by a background storage operation. Local settings, the
    /// portable root and the machine binding stay owned by the UI thread. With
    /// `keep_secrets` the vault records edited on the UI thread during the operation win.
    pub fn adopt_background(&mut self, saved: &Store, keep_secrets: bool) {
        self.workspace_id = saved.workspace_id;
        self.revision_id = saved.revision_id;
        self.revision_counter = saved.revision_counter;
        self.writable = saved.writable;
        self.load_error = saved.load_error.clone();
        self.status = saved.status.clone();
        self.conflict = saved.conflict.clone();
        self.pending_merge = saved.pending_merge.clone();
        self.resolve_parents = saved.resolve_parents.clone();
        *self.known_links.borrow_mut() = saved.known_links.borrow().clone();
        self.last_catalog = saved.last_catalog.clone();
        self.last_secrets = saved.last_secrets.clone();
        self.last_language = saved.last_language;
        self.last_theme = saved.last_theme;
        self.last_table = saved.last_table;
        self.last_local = saved.last_local.clone();
        self.last_saved_at = saved.last_saved_at;
        self.last_saved_origin = saved.last_saved_origin.clone();
        self.encrypted = saved.encrypted;
        self.locked = saved.locked;
        if let Some(mut previous) = self.password.take() {
            previous.zeroize();
        }
        self.password = saved.password.clone();
        if !keep_secrets {
            self.secrets = saved.secrets.clone();
        }
        self.foreign_files = saved.foreign_files.clone();
        self.last_merge_error = saved.last_merge_error.clone();
        self.last_quarantine_paths = saved.last_quarantine_paths.clone();
        self.recovery = saved.recovery.clone();
        *self.scan_stamp.borrow_mut() = saved.scan_stamp.borrow().clone();
        *self.scan_notice.borrow_mut() = saved.scan_notice.borrow().clone();
    }

    pub fn enable_encryption(&mut self, password: &str, confirm: &str) -> Result<(), String> {
        if password != confirm {
            return Err("The master password confirmation does not match.".into());
        }
        if password.chars().count() < 8 {
            return Err("Master password must contain at least 8 characters.".into());
        }
        if password.len() > lazarus_core::MAX_PASSWORD_BYTES {
            return Err("Master password is too long.".into());
        }
        migrate_encryption(&self.data_dir, &self.local_dir, true, None, Some(password))?;
        self.encrypted = true;
        self.locked = false;
        self.password = Some(password.to_owned());
        self.last_catalog = None;
        Ok(())
    }

    pub fn change_password(
        &mut self,
        current: &str,
        next: &str,
        confirm: &str,
    ) -> Result<(), String> {
        if !self.encrypted || self.locked {
            return Err("Unlock the encrypted configuration first.".into());
        }
        if self.password.as_deref() != Some(current) {
            try_unlock_any(&self.data_dir, current)
                .map_err(|_| "Wrong master password.".to_string())?;
        }
        if next != confirm {
            return Err("The master password confirmation does not match.".into());
        }
        if next.chars().count() < 8 {
            return Err("Master password must contain at least 8 characters.".into());
        }
        if next.len() > lazarus_core::MAX_PASSWORD_BYTES {
            return Err("Master password is too long.".into());
        }
        rotate_password(&self.data_dir, &self.local_dir, current, next)?;
        if let Some(mut previous) = self.password.replace(next.to_owned()) {
            previous.zeroize();
        }
        Ok(())
    }

    fn remember(&mut self, loaded: &LoadedConfig) {
        self.workspace_id = loaded.workspace_id;
        self.revision_id = Some(loaded.revision_id);
        self.revision_counter = loaded.revision_counter;
        self.last_catalog = Some(loaded.catalog.clone());
        self.last_secrets = self.secrets.clone();
        self.last_language = Some(language_from_pref(
            &loaded.preferences.language,
            Language::English,
        ));
        self.last_theme = Some(theme_from_pref(&loaded.preferences.theme));
        self.last_table = Some(loaded.preferences.table);
        self.last_saved_at = Some(loaded.saved_at_unix);
        self.last_saved_origin = Some(loaded.origin_name.clone());
    }

    fn remember_links(&self, candidates: &[Candidate]) {
        let mut links = self.known_links.borrow_mut();
        for item in candidates {
            links.insert(item.loaded.revision_id, item.loaded.parent_ids.clone());
        }
    }

    /// Keeps a direct parent link to every other origin revision that the new revision
    /// descends from, so pruning `history/` cannot turn it into an independent head.
    fn carry_absorbed_peers(&self, parents: &mut Vec<Uuid>) {
        if parents.is_empty() {
            return;
        }
        let own = origin_write_path(&self.data_dir, &self.local, self.encrypted);
        let files = origin_revision_files(&self.data_dir, self.encrypted);
        let own_backup = backup_path(&own);
        let mut peers: HashSet<Uuid> = files
            .iter()
            .filter(|file| {
                file.path != own && file.path != own_backup && file.workspace == self.workspace_id
            })
            .filter(|file| {
                let name = file
                    .path
                    .file_name()
                    .map(|value| value.to_string_lossy().into_owned())
                    .unwrap_or_default();
                match name.strip_suffix(".bak") {
                    Some(current) => {
                        let current = file.path.with_file_name(current);
                        !files.iter().any(|other| other.path == current)
                    }
                    None => true,
                }
            })
            .map(|file| file.revision.revision_id)
            .filter(|id| !parents.contains(id))
            .collect();
        if peers.is_empty() {
            return;
        }
        // Headers only narrow the search; every carried link is authenticated below.
        let mut refs: Vec<RevisionRef> = self
            .known_links
            .borrow()
            .iter()
            .map(|(id, links)| RevisionRef {
                revision_id: *id,
                parent_ids: links.clone(),
                origin_id: Uuid::nil(),
            })
            .collect();
        for file in &files {
            if !refs
                .iter()
                .any(|item| item.revision_id == file.revision.revision_id)
            {
                refs.push(file.revision.clone());
            }
        }
        let universe = revision_universe(&self.data_dir, self.encrypted, &refs);
        let next = RevisionRef {
            revision_id: Uuid::nil(),
            parent_ids: parents.clone(),
            origin_id: Uuid::nil(),
        };
        peers.retain(|id| lazarus_core::is_ancestor(*id, &next, &universe));
        let mut queue = std::collections::VecDeque::from(parents.clone());
        let mut seen = HashSet::new();
        while !peers.is_empty()
            && let Some(current) = queue.pop_front()
        {
            if !seen.insert(current) {
                continue;
            }
            if peers.remove(&current) {
                parents.push(current);
                if peers.is_empty() {
                    break;
                }
            }
            if let Some(links) = self.authenticated_links(current, &files) {
                queue.extend(links);
            }
        }
    }

    fn authenticated_links(&self, revision_id: Uuid, files: &[OriginFile]) -> Option<Vec<Uuid>> {
        if let Some(links) = self.known_links.borrow().get(&revision_id) {
            return Some(links.clone());
        }
        let extension = if self.encrypted { "enc" } else { "json" };
        let history = self
            .data_dir
            .join("history")
            .join(format!("{revision_id}.{extension}"));
        let candidates = files
            .iter()
            .filter(|file| file.revision.revision_id == revision_id)
            .map(|file| file.path.clone())
            .chain(std::iter::once(history));
        for path in candidates {
            if !path.is_file() {
                continue;
            }
            if let Ok((loaded, mut secrets)) = read_stored(&path, self.password.as_deref()) {
                for secret in &mut secrets {
                    secret.secret.zeroize();
                }
                if loaded.revision_id == revision_id && loaded.workspace_id == self.workspace_id {
                    self.known_links
                        .borrow_mut()
                        .insert(revision_id, loaded.parent_ids.clone());
                    return Some(loaded.parent_ids);
                }
            }
        }
        None
    }

    fn conflict_heads(&self) -> Vec<Uuid> {
        let mut heads: Vec<_> = self.conflict.iter().map(|item| item.revision_id).collect();
        if let Some(id) = self.revision_id {
            heads.push(id);
        }
        heads.sort();
        heads.dedup();
        heads
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CandidateSource {
    Current,
    Backup,
    History,
    Conflict,
}

struct Candidate {
    loaded: LoadedConfig,
    secrets: Vec<SecretRecord>,
    selectable: bool,
    source: CandidateSource,
}

struct Scan {
    valid: Vec<Candidate>,
    corrupt_kept: bool,
    unreadable: bool,
    scan_limited: bool,
    foreign: Vec<String>,
}

pub fn portable_root() -> PathBuf {
    // The environment override exists for tests only. A release build always uses the
    // folder of the executable, so the environment cannot redirect config/ or known_hosts.
    #[cfg(test)]
    if let Ok(override_dir) = std::env::var("LAZARUS_DATA_DIR")
        && !override_dir.trim().is_empty()
    {
        return PathBuf::from(override_dir);
    }
    std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn origin_file_name(local: &LocalSettings) -> String {
    let origin = Uuid::parse_str(&local.origin_id).unwrap_or_else(|_| Uuid::nil());
    format!(
        "Lazarus-{}-{}.json",
        sanitize_origin_name(&local.origin_name),
        short_id(origin)
    )
}

fn origin_config_path(dir: &Path, local: &LocalSettings) -> PathBuf {
    dir.join(origin_file_name(local))
}

fn local_root(root: &Path) -> PathBuf {
    root.join("local")
}

fn machine_local_dir(root: &Path) -> PathBuf {
    local_root(root).join(crate::shell::machine_file_stem(
        &crate::shell::current_machine_id(),
    ))
}

pub fn local_settings_folder(root: &Path) -> PathBuf {
    local_root(root)
}

fn local_path(dir: &Path, _machine_id: &str) -> PathBuf {
    dir.join("settings.json")
}

fn legacy_machine_settings_path(local_root: &Path, machine_id: &str) -> PathBuf {
    local_root.join(format!(
        "{}.json",
        crate::shell::machine_file_stem(machine_id)
    ))
}

fn move_if_missing(from: &Path, to: &Path) -> Result<(), String> {
    if !from.exists() || to.exists() {
        return Ok(());
    }
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    fs::rename(from, to).map_err(|error| {
        format!(
            "Cannot move {} to {}: {error}",
            from.display(),
            to.display()
        )
    })
}

fn adopt_legacy_machine_local(root: &Path, machine_dir: &Path) -> Result<(), String> {
    let local_root = local_root(root);
    fs::create_dir_all(machine_dir).map_err(|error| error.to_string())?;
    let machine = crate::shell::current_machine_id();
    move_if_missing(
        &legacy_machine_settings_path(&local_root, &machine),
        &machine_dir.join("settings.json"),
    )?;
    for name in [
        "write.lock",
        "storage-journal.json",
        "storage-policy.json",
        "session.log",
        "ssh",
        "rdp-temp",
        "quarantine",
        "migrate-originals",
        "rotate-originals",
        "migrate-staging",
        "rotate-staging",
    ] {
        move_if_missing(&local_root.join(name), &machine_dir.join(name))?;
    }
    Ok(())
}

fn legacy_config_path(dir: &Path) -> PathBuf {
    dir.join("config.json")
}

fn normalize_local(local: &mut LocalSettings) {
    if local.probe_mode.trim().is_empty() {
        local.probe_mode = default_probe_mode();
    }
    if local.probe_interval_secs == 0 {
        local.probe_interval_secs = default_probe_interval();
    }
    if !matches!(
        local.autosave.as_str(),
        "off" | "immediate" | "3" | "5" | "15"
    ) {
        local.autosave = default_autosave();
    }
}

fn fresh_local() -> LocalSettings {
    let mut local = LocalSettings {
        origin_id: Uuid::new_v4().to_string(),
        origin_name: hostname(),
        machine_id: crate::shell::current_machine_id(),
        session_log: true,
        ..LocalSettings::default()
    };
    normalize_local(&mut local);
    local
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown-pc".into())
}

fn sanitize_origin_name(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_alphanumeric() || ch == '-' {
            out.push(ch);
        } else if ch.is_whitespace() || ch == '_' {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "pc".into()
    } else {
        trimmed.chars().take(40).collect()
    }
}

pub(crate) fn short_id(id: Uuid) -> String {
    id.simple().to_string()[..8].to_string()
}

fn load_local(local_dir: &Path, root: &Path) -> Result<LocalSettings, String> {
    let machine = crate::shell::current_machine_id();
    let host = hostname();
    let dedicated = local_path(local_dir, &machine);
    if dedicated.exists() {
        let text = fs::read_to_string(&dedicated).map_err(|e| e.to_string())?;
        let mut parsed: LocalSettings = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        parsed.machine_id = machine;
        normalize_local(&mut parsed);
        return Ok(parsed);
    }
    let legacy = legacy_machine_settings_path(&local_root(root), &machine);
    if legacy.exists() {
        let text = fs::read_to_string(&legacy).map_err(|e| e.to_string())?;
        let mut parsed: LocalSettings = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        parsed.machine_id = machine;
        normalize_local(&mut parsed);
        return Ok(parsed);
    }
    let mut candidates = Vec::new();
    collect_local_candidates(local_dir, &mut candidates)?;
    collect_local_candidates(&local_root(root), &mut candidates)?;
    collect_local_candidates(root, &mut candidates)?;
    collect_local_candidates(&root.join("Lazarus-data"), &mut candidates)?;
    if let Some(found) = candidates.iter().find(|item| item.machine_id == machine) {
        let mut local = found.clone();
        normalize_local(&mut local);
        return Ok(local);
    }
    if let Some(found) = candidates.iter().find(|item| {
        item.machine_id.is_empty() && item.origin_name == host && !item.origin_id.is_empty()
    }) {
        let mut adopted = found.clone();
        adopted.machine_id = machine;
        normalize_local(&mut adopted);
        return Ok(adopted);
    }
    Ok(fresh_local())
}

fn collect_local_candidates(dir: &Path, out: &mut Vec<LocalSettings>) -> Result<(), String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let lower = name.to_ascii_lowercase();
        if !(lower == "local.json" || (lower.starts_with("local-") && lower.ends_with(".json"))) {
            continue;
        }
        let text = fs::read_to_string(entry.path()).map_err(|e| e.to_string())?;
        if let Ok(parsed) = serde_json::from_str::<LocalSettings>(&text) {
            out.push(parsed);
        }
    }
    Ok(())
}

fn save_local(dir: &Path, local: &LocalSettings) -> Result<(), String> {
    let text = serde_json::to_string_pretty(local).map_err(|e| e.to_string())?;
    durable_replace(&local_path(dir, &local.machine_id), text.as_bytes())
}

fn migrate_layout(root: &Path) -> Result<(), String> {
    let config_dir = root.join("config");
    let local_dir = machine_local_dir(root);
    fs::create_dir_all(&config_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(local_root(root)).map_err(|e| e.to_string())?;
    fs::create_dir_all(&local_dir).map_err(|e| e.to_string())?;
    adopt_legacy_machine_local(root, &local_dir)?;
    migrate_from_dir(&root.join("Lazarus-data"), &config_dir, &local_dir)?;
    migrate_from_dir(root, &config_dir, &local_dir)?;
    migrate_from_dir(&local_root(root), &config_dir, &local_dir)?;
    Ok(())
}

fn migrate_from_dir(source: &Path, config_dir: &Path, local_dir: &Path) -> Result<(), String> {
    if !source.is_dir() {
        return Ok(());
    }
    let Ok(entries) = fs::read_dir(source) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let lower = name.to_ascii_lowercase();
        if lower == "config" || lower == "local" {
            continue;
        }
        let dest_dir = if is_local_settings_name(&lower) {
            local_dir
        } else if is_shared_config_name(&lower) {
            config_dir
        } else {
            continue;
        };
        if path.parent() == Some(dest_dir) {
            continue;
        }
        let dest = dest_dir.join(&name);
        if dest.exists() {
            continue;
        }
        fs::copy(&path, &dest).map_err(|e| e.to_string())?;
        let migrated = PathBuf::from(format!("{}.migrated", path.display()));
        if !migrated.exists() {
            let _ = fs::rename(&path, &migrated);
        }
    }
    Ok(())
}

fn is_local_settings_name(lower: &str) -> bool {
    lower == "local.json" || (lower.starts_with("local-") && lower.ends_with(".json"))
}

fn is_shared_config_name(lower: &str) -> bool {
    lower == "config.json"
        || lower == "config.json.migrated"
        || (lower.starts_with("lazarus-")
            && (lower.ends_with(".json")
                || lower.ends_with(".json.bak")
                || lower.ends_with(".json.corrupt")
                || lower.ends_with(".json.tmp")
                || lower.ends_with(".enc")
                || lower.ends_with(".enc.bak")
                || lower.ends_with(".enc.corrupt")
                || lower.ends_with(".enc.tmp")))
        || lower.contains(".sync-conflict-")
}

fn origin_write_path(dir: &Path, local: &LocalSettings, encrypted: bool) -> PathBuf {
    if encrypted {
        dir.join(origin_file_name(local).replace(".json", ".enc"))
    } else {
        origin_config_path(dir, local)
    }
}

fn mode_path(dir: &Path) -> PathBuf {
    dir.join("storage-mode.json")
}

fn policy_path(local_dir: &Path) -> PathBuf {
    local_dir.join("storage-policy.json")
}

fn sealed_present(dir: &Path) -> bool {
    sealed_files(dir).next().is_some()
        || fs::read_dir(dir.join("history"))
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .ends_with(".enc")
            })
}

fn sealed_files(dir: &Path) -> impl Iterator<Item = PathBuf> {
    fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().to_ascii_lowercase().contains(".enc"))
                .unwrap_or(false)
        })
}

fn mode_encrypted(dir: &Path, local_dir: &Path) -> bool {
    if sealed_present(dir) {
        return true;
    }
    if let Ok(text) = fs::read_to_string(policy_path(local_dir))
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(&text)
        && let Some(flag) = value.get("encrypted").and_then(|item| item.as_bool())
    {
        return flag;
    }
    if let Ok(text) = fs::read_to_string(mode_path(dir))
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(&text)
        && let Some(flag) = value.get("encrypted").and_then(|item| item.as_bool())
    {
        return flag;
    }
    false
}

fn write_mode(dir: &Path, local_dir: &Path, encrypted: bool) -> Result<(), String> {
    let text = if encrypted {
        "{\n  \"encrypted\": true\n}\n"
    } else {
        "{\n  \"encrypted\": false\n}\n"
    };
    durable_replace(&mode_path(dir), text.as_bytes())?;
    durable_replace(&policy_path(local_dir), text.as_bytes())
}

pub fn try_unlock_any(dir: &Path, password: &str) -> Result<(), String> {
    let mut candidates = Vec::new();
    collect_unlock_candidates(dir, &mut candidates);
    collect_unlock_candidates(&dir.join("history"), &mut candidates);
    if candidates.len() > MAX_SCAN_CANDIDATES {
        candidates.truncate(MAX_SCAN_CANDIDATES);
    }
    let mut saw_sealed = false;
    let mut saw_wrong = false;
    let mut saw_corrupt = false;
    let mut opened = false;
    for path in candidates {
        let Ok(text) = bounded_read(&path, MAX_CONTAINER_BYTES) else {
            continue;
        };
        if !is_sealed_text(&text) {
            continue;
        }
        saw_sealed = true;
        match open_sealed(password, &text) {
            Ok(_) => {
                opened = true;
                break;
            }
            Err(lazarus_core::CryptoError::WrongPassword) => {
                saw_wrong = true;
            }
            Err(_) => {
                saw_corrupt = true;
            }
        }
    }
    if opened {
        Ok(())
    } else if saw_wrong {
        Err("wrong".into())
    } else if saw_corrupt {
        Err("corrupt".into())
    } else if saw_sealed {
        Err("wrong".into())
    } else {
        Ok(())
    }
}

fn collect_unlock_candidates(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name.contains(".enc") {
            out.push(path);
        }
    }
}

fn secrets_equal(left: &[SecretRecord], right: &[SecretRecord]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut left: Vec<_> = left.iter().collect();
    let mut right: Vec<_> = right.iter().collect();
    left.sort_by(|a, b| a.id.cmp(&b.id));
    right.sort_by(|a, b| a.id.cmp(&b.id));
    left.iter().zip(right.iter()).all(|(a, b)| {
        a.id == b.id
            && a.kind == b.kind
            && a.username == b.username
            && a.domain == b.domain
            && a.secret == b.secret
    })
}

fn preferred_workspace(valid: &[Candidate], origin_id: &str) -> Option<Uuid> {
    let origin = Uuid::parse_str(origin_id).ok();
    valid
        .iter()
        .find(|item| Some(item.loaded.origin_id) == origin)
        .or_else(|| valid.first())
        .map(|item| item.loaded.workspace_id)
}

fn conflict_choices(valid: &[Candidate], heads: &[Uuid]) -> Vec<ConflictChoice> {
    let mut conflict: Vec<_> = valid
        .iter()
        .filter(|item| heads.contains(&item.loaded.revision_id) && item.selectable)
        .map(conflict_choice)
        .collect();
    if conflict.len() < 2 {
        conflict = valid
            .iter()
            .filter(|item| heads.contains(&item.loaded.revision_id))
            .map(conflict_choice)
            .collect();
    }
    conflict
}

fn conflict_choice(item: &Candidate) -> ConflictChoice {
    ConflictChoice {
        revision_id: item.loaded.revision_id,
        label: format!(
            "{} · {} · {} · {}",
            item.loaded.origin_name,
            format_unix_utc(item.loaded.saved_at_unix),
            short_id(item.loaded.origin_id),
            short_id(item.loaded.revision_id)
        ),
        loaded: item.loaded.clone(),
    }
}

/// Reads the workspace and causal identity of an origin file, backup or sync conflict.
fn origin_revision_header(path: &Path, encrypted: bool) -> Option<(Uuid, RevisionRef)> {
    if encrypted {
        let text = bounded_read(path, MAX_CONTAINER_BYTES).ok()?;
        let header = inspect_header(&text).ok()?;
        Some((
            Uuid::parse_str(&header.workspace_id).ok()?,
            RevisionRef {
                revision_id: Uuid::parse_str(&header.revision_id).ok()?,
                parent_ids: header
                    .parent_ids
                    .iter()
                    .map(|item| Uuid::parse_str(item).ok())
                    .collect::<Option<Vec<_>>>()?,
                origin_id: Uuid::parse_str(&header.origin_id).ok()?,
            },
        ))
    } else {
        let text = bounded_read(path, MAX_OPEN_CONFIG_BYTES).ok()?;
        let loaded = decode_config(&text).ok()?;
        Some((
            loaded.workspace_id,
            RevisionRef {
                revision_id: loaded.revision_id,
                parent_ids: loaded.parent_ids,
                origin_id: loaded.origin_id,
            },
        ))
    }
}

struct OriginFile {
    path: PathBuf,
    workspace: Uuid,
    revision: RevisionRef,
}

fn origin_revision_files(dir: &Path, encrypted: bool) -> Vec<OriginFile> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let extension = if encrypted { ".enc" } else { ".json" };
    let mut files = Vec::new();
    for entry in entries.flatten() {
        if files.len() >= MAX_SCAN_CANDIDATES {
            break;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_scan_candidate_name(&name) || is_atomic_tmp_name(&name) {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        let base = lower.strip_suffix(".bak").unwrap_or(&lower);
        let conflict = lower.contains(".sync-conflict-");
        if !base.ends_with(extension) && !(conflict && lower.contains(extension)) {
            continue;
        }
        if !conflict && base != "config.json" && !name.starts_with("Lazarus-") {
            continue;
        }
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Some((workspace, revision)) = origin_revision_header(&path, encrypted) {
            files.push(OriginFile {
                path,
                workspace,
                revision,
            });
        }
    }
    files
}

fn revision_universe(data_dir: &Path, encrypted: bool, files: &[RevisionRef]) -> Vec<RevisionRef> {
    let mut universe = files.to_vec();
    let mut seen: HashSet<Uuid> = universe.iter().map(|item| item.revision_id).collect();
    let history = data_dir.join("history");
    if let Ok(entries) = fs::read_dir(&history) {
        for entry in entries.flatten() {
            if let Some(item) = read_revision_ref(&entry.path(), encrypted)
                && seen.insert(item.revision_id)
            {
                universe.push(item);
            }
        }
    }
    universe
}

fn decode_stored(
    text: &str,
    password: Option<&str>,
) -> Result<(LoadedConfig, Vec<SecretRecord>), ConfigError> {
    if password.is_some() && !is_sealed_text(text) {
        return Err(ConfigError::Corrupt(
            "encrypted mode rejected a plaintext candidate".into(),
        ));
    }
    if is_sealed_text(text) {
        let password = password.ok_or_else(|| ConfigError::Corrupt("locked".into()))?;
        let opened = open_sealed(password, text).map_err(|error| match error {
            lazarus_core::CryptoError::WrongPassword => {
                ConfigError::Corrupt("wrong-password".into())
            }
            other => ConfigError::Corrupt(other.to_string()),
        })?;
        let plain = String::from_utf8(opened.0.clone())
            .map_err(|error| ConfigError::Corrupt(error.to_string()))?;
        let payload =
            decode_payload(&plain).map_err(|error| ConfigError::Corrupt(error.to_string()))?;
        let config = serde_json::to_string(&payload.config)
            .map_err(|error| ConfigError::Corrupt(error.to_string()))?;
        Ok((decode_config(&config)?, payload.secrets))
    } else {
        Ok((decode_config(text)?, Vec::new()))
    }
}

fn config_stamp(dir: &Path) -> String {
    let mut parts = Vec::new();
    stamp_dir(dir, &mut parts);
    stamp_dir(&dir.join("history"), &mut parts);
    parts.sort();
    parts.join("|")
}

fn stamp_dir(dir: &Path, parts: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry
            .file_type()
            .map(|item| item.is_file())
            .unwrap_or(false)
        {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = entry.metadata().ok();
        let len = meta.as_ref().map(|item| item.len()).unwrap_or(0);
        let modified = meta
            .and_then(|item| item.modified().ok())
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|value| value.as_millis())
            .unwrap_or(0);
        parts.push(format!("{name}:{len}:{modified}"));
    }
}

fn scan_candidates(dir: &Path, password: Option<&str>, encrypted: bool) -> Scan {
    let mut valid = Vec::new();
    let mut corrupt_kept = false;
    let mut unreadable = false;
    let mut scan_limited = false;
    let mut foreign = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return Scan {
            valid,
            corrupt_kept,
            unreadable,
            scan_limited,
            foreign,
        };
    };
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !path.is_file() || is_atomic_tmp_name(&name) {
            continue;
        }
        if !is_scan_candidate_name(&name) {
            continue;
        }
        if files.len() >= MAX_SCAN_CANDIDATES {
            scan_limited = true;
            break;
        }
        files.push((name, path));
    }
    // A `.bak` check below needs the loadability of its current file; remember the first
    // pass result so a sealed candidate is never decrypted twice in one scan.
    let mut readable: HashMap<PathBuf, bool> = HashMap::new();
    for (name, path) in &files {
        if ignored_sync_name(name) {
            continue;
        }
        let sealed_name = name.starts_with("Lazarus-") && name.ends_with(".enc");
        let open_name =
            name.starts_with("Lazarus-") && name.ends_with(".json") || name == "config.json";
        if encrypted && open_name {
            continue;
        }
        if !encrypted && sealed_name {
            continue;
        }
        if !(sealed_name || open_name) {
            continue;
        }
        let limit = if sealed_name {
            MAX_CONTAINER_BYTES
        } else {
            MAX_OPEN_CONFIG_BYTES
        };
        match bounded_read(path, limit) {
            Err(_) => {
                // A locked or temporarily unreadable file is not proof of corruption.
                readable.insert(path.clone(), false);
            }
            Ok(text) => {
                if encrypted && sealed_name && !is_sealed_text(&text) {
                    foreign.push(name.clone());
                    continue;
                }
                if !encrypted && open_name && is_sealed_text(&text) {
                    continue;
                }
                let decoded = decode_stored(&text, password);
                readable.insert(path.clone(), decoded.is_ok());
                match decoded {
                    Ok((loaded, secrets)) => {
                        valid.push(Candidate {
                            loaded,
                            secrets,
                            selectable: true,
                            source: CandidateSource::Current,
                        });
                    }
                    Err(ConfigError::Corrupt(message)) if message == "wrong-password" => {
                        let backup = backup_path(path);
                        if let Ok((loaded, secrets)) = read_stored(&backup, password) {
                            corrupt_kept = true;
                            valid.push(Candidate {
                                loaded,
                                secrets,
                                selectable: true,
                                source: CandidateSource::Backup,
                            });
                        } else {
                            unreadable = true;
                        }
                    }
                    Err(_) if sealed_name => {
                        corrupt_kept = true;
                        let backup = backup_path(path);
                        if let Ok((loaded, secrets)) = read_stored(&backup, password) {
                            valid.push(Candidate {
                                loaded,
                                secrets,
                                selectable: true,
                                source: CandidateSource::Backup,
                            });
                        }
                    }
                    Err(_) => {
                        corrupt_kept = true;
                        let _ = quarantine_corrupt(path);
                        let backup = backup_path(path);
                        if let Ok((loaded, secrets)) = read_stored(&backup, password) {
                            valid.push(Candidate {
                                loaded,
                                secrets,
                                selectable: true,
                                source: CandidateSource::Backup,
                            });
                        }
                    }
                }
            }
        }
    }
    for (name, path) in &files {
        let lower = name.to_ascii_lowercase();
        if lower.contains(".sync-conflict-") {
            if encrypted && !lower.contains(".enc") {
                continue;
            }
            if !encrypted && lower.contains(".enc") {
                continue;
            }
            if let Ok(text) = bounded_read(
                path,
                if encrypted {
                    MAX_CONTAINER_BYTES
                } else {
                    MAX_OPEN_CONFIG_BYTES
                },
            ) {
                if encrypted && !is_sealed_text(&text) {
                    foreign.push(name.clone());
                    continue;
                }
                if !encrypted && is_sealed_text(&text) {
                    continue;
                }
            }
            if let Ok((loaded, secrets)) = read_stored(path, password)
                && !valid
                    .iter()
                    .any(|item| item.loaded.revision_id == loaded.revision_id)
            {
                valid.push(Candidate {
                    loaded,
                    secrets,
                    selectable: false,
                    source: CandidateSource::Conflict,
                });
            }
        }
        if let Some(current_name) = name.strip_suffix(".bak") {
            if encrypted && !current_name.to_ascii_lowercase().ends_with(".enc") {
                continue;
            }
            if !encrypted && current_name.to_ascii_lowercase().ends_with(".enc") {
                continue;
            }
            if encrypted
                && let Ok(text) = bounded_read(path, MAX_CONTAINER_BYTES)
                && !is_sealed_text(&text)
            {
                foreign.push(name.clone());
                continue;
            }
            let current = path.with_file_name(current_name);
            let current_ok = match readable.get(&current) {
                Some(value) => *value,
                None => current.exists() && read_stored(&current, password).is_ok(),
            };
            if !current_ok
                && let Ok((loaded, secrets)) = read_stored(path, password)
                && !valid
                    .iter()
                    .any(|item| item.loaded.revision_id == loaded.revision_id)
            {
                valid.push(Candidate {
                    loaded,
                    secrets,
                    selectable: true,
                    source: CandidateSource::Backup,
                });
            }
        }
    }
    if encrypted && valid.is_empty() {
        let history = dir.join("history");
        if let Ok(entries) = fs::read_dir(&history) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                if !path.is_file() || is_atomic_tmp_name(&name) {
                    continue;
                }
                if !name.to_ascii_lowercase().ends_with(".enc") {
                    continue;
                }
                if let Ok((loaded, secrets)) = read_stored(&path, password)
                    && !valid
                        .iter()
                        .any(|item| item.loaded.revision_id == loaded.revision_id)
                {
                    valid.push(Candidate {
                        loaded,
                        secrets,
                        selectable: true,
                        source: CandidateSource::History,
                    });
                }
            }
        }
    }
    foreign.sort();
    foreign.dedup();
    Scan {
        valid,
        corrupt_kept,
        unreadable,
        scan_limited,
        foreign,
    }
}

fn is_scan_candidate_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "config.json"
        || lower == "config.json.bak"
        || lower.starts_with("lazarus-")
        || lower.contains(".sync-conflict-")
}

fn is_atomic_tmp_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some(stem) = lower.strip_suffix(".tmp") else {
        return false;
    };
    let Some((_, uuid)) = stem.rsplit_once('.') else {
        return false;
    };
    uuid.len() == 32 && uuid.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn read_stored(
    path: &Path,
    password: Option<&str>,
) -> Result<(LoadedConfig, Vec<SecretRecord>), ConfigError> {
    let name = path
        .file_name()
        .map(|value| value.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let limit = if name.contains(".enc") {
        MAX_CONTAINER_BYTES
    } else {
        MAX_OPEN_CONFIG_BYTES
    };
    let text = bounded_read(path, limit).map_err(ConfigError::Corrupt)?;
    decode_stored(&text, password)
}

/// Reads only the causal identity of a stored revision. A sealed container exposes its
/// header before key derivation, so the revision graph never needs a master-password KDF.
fn read_revision_ref(path: &Path, encrypted: bool) -> Option<RevisionRef> {
    let name = path
        .file_name()
        .map(|value| value.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let sealed = name.ends_with(".enc");
    if sealed != encrypted {
        return None;
    }
    if sealed {
        let text = bounded_read(path, MAX_CONTAINER_BYTES).ok()?;
        let header = inspect_header(&text).ok()?;
        Some(RevisionRef {
            revision_id: Uuid::parse_str(&header.revision_id).ok()?,
            parent_ids: header
                .parent_ids
                .iter()
                .map(|item| Uuid::parse_str(item).ok())
                .collect::<Option<Vec<_>>>()?,
            origin_id: Uuid::parse_str(&header.origin_id).ok()?,
        })
    } else {
        let text = bounded_read(path, MAX_OPEN_CONFIG_BYTES).ok()?;
        let loaded = decode_config(&text).ok()?;
        Some(RevisionRef {
            revision_id: loaded.revision_id,
            parent_ids: loaded.parent_ids,
            origin_id: loaded.origin_id,
        })
    }
}

fn write_sealed_file(path: &Path, bytes: &[u8], password: &str) -> Result<(), String> {
    if path.exists() {
        match bounded_read(path, MAX_CONTAINER_BYTES) {
            Ok(text) if open_sealed(password, &text).is_ok() => {
                durable_replace(&backup_path(path), text.as_bytes())?;
            }
            Ok(text) if inspect_header(&text).is_ok() => {
                return Err(
                    "The current sealed file could not be authenticated and was left unchanged."
                        .into(),
                );
            }
            Ok(_) => {
                return Err(
                    "The current configuration file is unreadable and was left unchanged.".into(),
                );
            }
            Err(error) => return Err(error),
        }
    }
    check_fault("before-sealed-replace")?;
    durable_replace(path, bytes)
}

fn backup_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.bak", path.display()))
}

fn write_history(
    data_dir: &Path,
    revision_id: Uuid,
    bytes: &[u8],
    encrypted: bool,
    heads: &[Uuid],
) -> Result<(), String> {
    let dir = data_dir.join("history");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let name = if encrypted {
        format!("{revision_id}.enc")
    } else {
        format!("{revision_id}.json")
    };
    check_fault("before-history")?;
    durable_replace(&dir.join(name), bytes)?;
    prune_history(&dir, revision_id, encrypted, heads)?;
    Ok(())
}

/// Causal generations kept in `history/`: every head plus up to two ancestors of it.
const HISTORY_GENERATIONS: usize = 3;

fn prune_history(
    dir: &Path,
    keep_head: Uuid,
    encrypted: bool,
    heads: &[Uuid],
) -> Result<(), String> {
    let mut parents: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())?.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        files.push(path.clone());
        if let Some(item) = read_revision_ref(&path, encrypted) {
            parents.insert(item.revision_id, item.parent_ids);
        }
    }
    let mut keep: HashSet<Uuid> = HashSet::new();
    let mut frontier: Vec<Uuid> = Vec::new();
    for head in std::iter::once(keep_head).chain(heads.iter().copied()) {
        if keep.insert(head) {
            frontier.push(head);
        }
    }
    for _ in 1..HISTORY_GENERATIONS {
        let mut next = Vec::new();
        for current in frontier {
            if let Some(ancestors) = parents.get(&current) {
                for parent in ancestors {
                    if keep.insert(*parent) {
                        next.push(*parent);
                    }
                }
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    for path in files {
        let stem = path
            .file_stem()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        if let Ok(id) = Uuid::parse_str(stem)
            && !keep.contains(&id)
        {
            let _ = fs::remove_file(path);
        }
    }
    Ok(())
}

fn load_revision_full(
    data_dir: &Path,
    revision_id: Uuid,
    password: Option<&str>,
) -> Option<(LoadedConfig, Vec<SecretRecord>)> {
    let history = data_dir.join("history");
    for name in [format!("{revision_id}.json"), format!("{revision_id}.enc")] {
        let path = history.join(name);
        if path.is_file()
            && let Ok(pair) = read_stored(&path, password)
        {
            return Some(pair);
        }
    }
    if let Ok(entries) = fs::read_dir(data_dir) {
        for entry in entries.flatten() {
            if let Ok(pair) = read_stored(&entry.path(), password)
                && pair.0.revision_id == revision_id
            {
                return Some(pair);
            }
        }
    }
    None
}

fn read_conflict_secrets(store: &Store, revision_id: Uuid) -> Option<Vec<SecretRecord>> {
    load_revision_full(&store.data_dir, revision_id, store.password.as_deref())
        .map(|(_, secrets)| secrets)
}

fn write_origin_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if path.exists() {
        match bounded_read(path, MAX_OPEN_CONFIG_BYTES) {
            Ok(text) if decode_config(&text).is_ok() => {
                durable_replace(&backup_path(path), text.as_bytes())?;
            }
            Ok(_) => {
                return Err(
                    "The current configuration file is unreadable and was left unchanged.".into(),
                );
            }
            Err(error) => return Err(error),
        }
    }
    check_fault("before-origin-replace")?;
    durable_replace(path, bytes)
}

fn migrate_legacy_config(dir: &Path) -> Result<(), String> {
    let legacy = legacy_config_path(dir);
    if legacy.exists() {
        let dest = dir.join("config.json.migrated");
        if dest.exists() {
            fs::remove_file(&dest).map_err(|e| e.to_string())?;
        }
        fs::rename(&legacy, dest).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn recover_interrupted(data_dir: &Path, local_dir: &Path) -> Result<(), String> {
    let Some(body) = read_journal(local_dir) else {
        cleanup_interrupted_artifacts(data_dir, local_dir)?;
        return Ok(());
    };
    let value: serde_json::Value =
        serde_json::from_str(&body).map_err(|error| error.to_string())?;
    let op = value.get("op").and_then(|item| item.as_str()).unwrap_or("");
    let phase = value
        .get("phase")
        .and_then(|item| item.as_str())
        .unwrap_or("");
    match op {
        "save" => {
            if let Some(revision) = value.get("revision").and_then(|item| item.as_str())
                && let Ok(revision_id) = Uuid::parse_str(revision)
            {
                finish_save_tail(data_dir, revision_id)?;
            }
            cleanup_interrupted_artifacts(data_dir, local_dir)?;
            clear_journal(local_dir);
            Ok(())
        }
        "enable" | "disable" => {
            if phase == "commit" {
                rollback_migration(data_dir, local_dir, op == "enable")?;
            } else {
                restore_originals_if_current_missing(
                    data_dir,
                    &local_dir.join("migrate-originals"),
                )?;
            }
            cleanup_interrupted_artifacts(data_dir, local_dir)?;
            clear_journal(local_dir);
            Ok(())
        }
        "rotate" => {
            restore_rotate_backup(data_dir, local_dir)?;
            cleanup_interrupted_artifacts(data_dir, local_dir)?;
            clear_journal(local_dir);
            Ok(())
        }
        _ => Err("An interrupted storage journal could not be recovered.".into()),
    }
}

fn cleanup_staging_dirs(local_dir: &Path) {
    let _ = fs::remove_dir_all(local_dir.join("migrate-staging"));
    let _ = fs::remove_dir_all(local_dir.join("rotate-staging"));
}

fn cleanup_interrupted_artifacts(data_dir: &Path, local_dir: &Path) -> Result<(), String> {
    cleanup_staging_dirs(local_dir);
    cleanup_orphan_temps(data_dir, TempDirKind::Config)?;
    cleanup_orphan_temps(&data_dir.join("history"), TempDirKind::History)?;
    cleanup_orphan_temps(local_dir, TempDirKind::Local)?;
    settle_originals(data_dir, &local_dir.join("migrate-originals"))?;
    settle_originals(data_dir, &local_dir.join("rotate-originals"))?;
    Ok(())
}

#[derive(Clone, Copy)]
enum TempDirKind {
    Config,
    History,
    Local,
}

fn cleanup_orphan_temps(dir: &Path, kind: TempDirKind) -> Result<(), String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_owned_atomic_tmp(&name, kind) {
            fs::remove_file(&path).map_err(|error| error.to_string())?;
        }
    }
    Ok(())
}

fn is_owned_atomic_tmp(name: &str, kind: TempDirKind) -> bool {
    if !is_atomic_tmp_name(name) {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    let Some(stem) = lower.strip_suffix(".tmp") else {
        return false;
    };
    let Some((owned, _)) = stem.rsplit_once('.') else {
        return false;
    };
    match kind {
        TempDirKind::Config => is_owned_config_tmp_stem(owned),
        TempDirKind::History => is_owned_history_tmp_stem(owned),
        TempDirKind::Local => is_owned_local_tmp_stem(owned),
    }
}

fn is_owned_config_tmp_stem(stem: &str) -> bool {
    stem == "config.json"
        || stem == "config.json.bak"
        || stem == "storage-mode.json"
        || ((stem.starts_with("lazarus-") || stem.contains(".sync-conflict-"))
            && (stem.ends_with(".json")
                || stem.ends_with(".json.bak")
                || stem.ends_with(".enc")
                || stem.ends_with(".enc.bak")))
}

fn is_owned_history_tmp_stem(stem: &str) -> bool {
    let trimmed = stem
        .strip_suffix(".enc")
        .or_else(|| stem.strip_suffix(".json"))
        .unwrap_or(stem);
    Uuid::parse_str(trimmed).is_ok()
}

fn is_owned_local_tmp_stem(stem: &str) -> bool {
    if stem == "local.json" || stem == "storage-policy.json" || stem == "storage-journal.json" {
        return true;
    }
    if is_local_settings_name(stem) {
        return true;
    }
    let Some(machine) = stem.strip_suffix(".json") else {
        return false;
    };
    !machine.is_empty()
        && machine.len() <= 32
        && machine.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

fn is_foreign_unsealed_enc_name(lower: &str) -> bool {
    lower.contains(".sync-conflict-")
}

fn is_rotation_enc_name(lower: &str) -> bool {
    lower.ends_with(".enc") || lower.ends_with(".enc.bak") || lower.contains(".sync-conflict-")
}

fn unique_quarantine_path(dir: &Path, name: &str) -> Result<PathBuf, String> {
    let dest = dir.join(name);
    if !dest.exists() {
        return Ok(dest);
    }
    for _ in 0..32 {
        let candidate = dir.join(format!("{name}.{}", Uuid::new_v4().as_simple()));
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err("A unique quarantine name could not be allocated. Original files were kept.".into())
}

fn current_config_present(data_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(data_dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        entry.path().is_file()
            && (name.starts_with("lazarus-") || name == "config.json")
            && (name.ends_with(".json") || name.ends_with(".enc"))
    })
}

fn restore_originals_if_current_missing(data_dir: &Path, backup: &Path) -> Result<(), String> {
    if backup.is_dir() && !current_config_present(data_dir) {
        restore_tree(backup, data_dir)?;
    }
    Ok(())
}

fn settle_originals(data_dir: &Path, backup: &Path) -> Result<(), String> {
    if !backup.is_dir() {
        return Ok(());
    }
    if !current_config_present(data_dir) {
        restore_tree(backup, data_dir)?;
    }
    if current_config_present(data_dir) {
        fs::remove_dir_all(backup).map_err(|error| error.to_string())?;
        Ok(())
    } else {
        Err("Interrupted originals were kept because the current configuration is missing.".into())
    }
}

fn finish_save_tail(data_dir: &Path, revision_id: Uuid) -> Result<(), String> {
    let history = data_dir.join("history");
    let enc = history.join(format!("{revision_id}.enc"));
    let json = history.join(format!("{revision_id}.json"));
    if enc.exists() || json.exists() {
        return Ok(());
    }
    let Ok(entries) = fs::read_dir(data_dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok((loaded, _)) = read_stored(&path, None)
            && loaded.revision_id == revision_id
        {
            fs::create_dir_all(&history).map_err(|error| error.to_string())?;
            let dest = if path
                .file_name()
                .map(|name| name.to_string_lossy().to_ascii_lowercase().contains(".enc"))
                .unwrap_or(false)
            {
                enc
            } else {
                json
            };
            let bytes = fs::read(&path).map_err(|error| error.to_string())?;
            durable_replace(&dest, &bytes)?;
            return Ok(());
        }
        if path
            .file_name()
            .map(|name| name.to_string_lossy().to_ascii_lowercase().contains(".enc"))
            .unwrap_or(false)
        {
            // Encrypted origins cannot be decoded without a password; copy by header revision.
            if let Ok(text) = bounded_read(&path, MAX_CONTAINER_BYTES)
                && let Ok(header) = inspect_header(&text)
                && header.revision_id == revision_id.to_string()
            {
                fs::create_dir_all(&history).map_err(|error| error.to_string())?;
                durable_replace(&enc, text.as_bytes())?;
                return Ok(());
            }
        }
    }
    Ok(())
}

fn rollback_migration(data_dir: &Path, local_dir: &Path, enable: bool) -> Result<(), String> {
    let backup = local_dir.join("migrate-originals");
    if !backup.is_dir() {
        return Ok(());
    }
    restore_tree(&backup, data_dir)?;
    if enable {
        remove_converted_destinations(data_dir, true)?;
    } else {
        remove_converted_destinations(data_dir, false)?;
    }
    Ok(())
}

fn restore_rotate_backup(data_dir: &Path, local_dir: &Path) -> Result<(), String> {
    let backup = local_dir.join("rotate-originals");
    if backup.is_dir() {
        restore_tree(&backup, data_dir)?;
    }
    Ok(())
}

fn restore_tree(from: &Path, data_dir: &Path) -> Result<(), String> {
    restore_dir(from, data_dir)?;
    let history_from = from.join("history");
    if history_from.is_dir() {
        restore_dir(&history_from, &data_dir.join("history"))?;
    }
    Ok(())
}

fn restore_dir(from: &Path, to: &Path) -> Result<(), String> {
    fs::create_dir_all(to).map_err(|error| error.to_string())?;
    for entry in fs::read_dir(from)
        .map_err(|error| error.to_string())?
        .flatten()
    {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let dest = to.join(entry.file_name());
        let bytes = fs::read(&path).map_err(|error| error.to_string())?;
        durable_replace(&dest, &bytes)?;
    }
    Ok(())
}

fn remove_converted_destinations(data_dir: &Path, enable: bool) -> Result<(), String> {
    let files = collect_config_files(data_dir)?;
    for path in files {
        let lower = path
            .file_name()
            .map(|value| value.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let dest = if enable {
            lower.ends_with(".enc") || lower.ends_with(".enc.bak")
        } else {
            lower.ends_with(".json") || lower.ends_with(".json.bak")
        };
        if dest {
            fs::remove_file(&path).map_err(|error| error.to_string())?;
        }
    }
    Ok(())
}

fn copy_originals(files: &[PathBuf], data_dir: &Path, backup: &Path) -> Result<(), String> {
    let _ = fs::remove_dir_all(backup);
    fs::create_dir_all(backup.join("history")).map_err(|error| error.to_string())?;
    for path in files {
        let name = path
            .file_name()
            .ok_or_else(|| "configuration file name is missing".to_string())?;
        let dest = if path.parent() == Some(&data_dir.join("history")) {
            backup.join("history").join(name)
        } else {
            backup.join(name)
        };
        let bytes = fs::read(path).map_err(|error| error.to_string())?;
        durable_replace(&dest, &bytes)?;
    }
    Ok(())
}

fn staging_name(path: &Path, data_dir: &Path) -> String {
    let name = path
        .file_name()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    if path.parent() == Some(&data_dir.join("history")) {
        format!("history__{name}")
    } else {
        format!("root__{name}")
    }
}

fn dest_from_staging(staging_name: &str, data_dir: &Path) -> PathBuf {
    if let Some(name) = staging_name.strip_prefix("history__") {
        data_dir.join("history").join(name)
    } else if let Some(name) = staging_name.strip_prefix("root__") {
        data_dir.join(name)
    } else {
        data_dir.join(staging_name)
    }
}

fn collect_config_files(data_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    collect_files(data_dir, &mut out)?;
    collect_files(&data_dir.join("history"), &mut out)?;
    Ok(out)
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if is_atomic_tmp_name(&name) {
            continue;
        }
        if is_migratable_config_name(&name) {
            out.push(path);
        }
    }
    Ok(())
}

fn is_migratable_config_name(name: &str) -> bool {
    name == "config.json"
        || name == "config.json.bak"
        || name.starts_with("lazarus-")
        || name.contains(".sync-conflict-")
        || Uuid::parse_str(
            name.trim_end_matches(".bak")
                .trim_end_matches(".enc")
                .trim_end_matches(".json"),
        )
        .is_ok()
}

fn migrate_encryption(
    data_dir: &Path,
    local_dir: &Path,
    enable: bool,
    current_password: Option<&str>,
    next_password: Option<&str>,
) -> Result<(), String> {
    let _lock = WriteLock::acquire(local_dir)?;
    let result =
        migrate_encryption_locked(data_dir, local_dir, enable, current_password, next_password);
    if result.is_err() {
        let _ = recover_interrupted(data_dir, local_dir);
    }
    result
}

fn migrate_encryption_locked(
    data_dir: &Path,
    local_dir: &Path,
    enable: bool,
    current_password: Option<&str>,
    next_password: Option<&str>,
) -> Result<(), String> {
    let op = if enable { "enable" } else { "disable" };
    write_journal(
        local_dir,
        &format!("{{\"op\":\"{op}\",\"phase\":\"staging\"}}\n"),
    )?;
    check_fault("migrate-start")?;
    let files = collect_config_files(data_dir)?;
    let originals = local_dir.join("migrate-originals");
    copy_originals(&files, data_dir, &originals)?;
    let staging = local_dir.join("migrate-staging");
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging).map_err(|error| error.to_string())?;
    let mut converted = Vec::new();
    for path in &files {
        let name = path
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_default();
        let lower = name.to_ascii_lowercase();
        if enable && (lower.ends_with(".json") || lower.ends_with(".json.bak")) {
            let text = bounded_read(path, MAX_OPEN_CONFIG_BYTES)?;
            if decode_config(&text).is_err() {
                continue;
            }
            let password = next_password.ok_or_else(|| "missing password".to_string())?;
            let loaded = decode_config(&text).map_err(|error| error.to_string())?;
            let payload = encode_payload(&text, Vec::new()).map_err(|error| error.to_string())?;
            let sealed = seal(
                password,
                &payload,
                &SealMeta {
                    workspace_id: loaded.workspace_id.to_string(),
                    origin_id: loaded.origin_id.to_string(),
                    origin_name: loaded.origin_name.clone(),
                    revision_id: loaded.revision_id.to_string(),
                    parent_ids: loaded.parent_ids.iter().map(ToString::to_string).collect(),
                    revision_counter: loaded.revision_counter,
                    saved_at_unix: loaded.saved_at_unix,
                },
            )
            .map_err(|error| error.to_string())?;
            let dest_name = staging_name(path, data_dir).replace(".json", ".enc");
            durable_replace(&staging.join(&dest_name), sealed.as_bytes())?;
            converted.push(path.clone());
            check_fault("migrate-file")?;
        } else if !enable && (lower.ends_with(".enc") || lower.ends_with(".enc.bak")) {
            let password = current_password.ok_or_else(|| "missing password".to_string())?;
            let text = bounded_read(path, MAX_CONTAINER_BYTES)?;
            if !is_sealed_text(&text) {
                return Err(
                    "A file named as encrypted is not a sealed container. Original files were kept."
                        .into(),
                );
            }
            let opened = open_sealed(password, &text).map_err(|error| error.to_string())?;
            let plain = String::from_utf8(opened.0.clone()).map_err(|error| error.to_string())?;
            let payload = decode_payload(&plain).map_err(|error| error.to_string())?;
            let config =
                serde_json::to_string_pretty(&payload.config).map_err(|error| error.to_string())?;
            decode_config(&config).map_err(|error| error.to_string())?;
            let dest_name = staging_name(path, data_dir).replace(".enc", ".json");
            durable_replace(&staging.join(&dest_name), config.as_bytes())?;
            converted.push(path.clone());
            check_fault("migrate-file")?;
        }
    }
    check_fault("migrate-commit")?;
    write_journal(
        local_dir,
        &format!("{{\"op\":\"{op}\",\"phase\":\"commit\"}}\n"),
    )?;
    for entry in fs::read_dir(&staging)
        .map_err(|error| error.to_string())?
        .flatten()
    {
        let dest_name = entry.file_name().to_string_lossy().into_owned();
        let dest = dest_from_staging(&dest_name, data_dir);
        let bytes = fs::read(entry.path()).map_err(|error| error.to_string())?;
        durable_replace(&dest, &bytes)?;
    }
    for path in converted {
        fs::remove_file(&path).map_err(|error| {
            format!("A converted configuration file could not be removed: {error}")
        })?;
    }
    write_mode(data_dir, local_dir, enable)?;
    let _ = fs::remove_dir_all(&staging);
    let _ = fs::remove_dir_all(&originals);
    clear_journal(local_dir);
    Ok(())
}

fn rotate_password(
    data_dir: &Path,
    local_dir: &Path,
    current: &str,
    next: &str,
) -> Result<(), String> {
    let _lock = WriteLock::acquire(local_dir)?;
    let result = rotate_password_locked(data_dir, local_dir, current, next);
    if result.is_err() {
        let _ = recover_interrupted(data_dir, local_dir);
    }
    result
}

fn rotate_password_locked(
    data_dir: &Path,
    local_dir: &Path,
    current: &str,
    next: &str,
) -> Result<(), String> {
    write_journal(local_dir, "{\"op\":\"rotate\",\"phase\":\"staging\"}\n")?;
    let files = collect_config_files(data_dir)?;
    let mut opened = Vec::new();
    for path in &files {
        let lower = path
            .file_name()
            .map(|value| value.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if !is_rotation_enc_name(&lower) || is_atomic_tmp_name(&lower) {
            continue;
        }
        let text = bounded_read(path, MAX_CONTAINER_BYTES)?;
        if !is_sealed_text(&text) {
            if is_foreign_unsealed_enc_name(&lower) {
                // A leftover temp or a foreign non-sealed file is not a revision.
                continue;
            }
            return Err(
                "A sealed file could not be opened with the current password. No files were changed."
                    .into(),
            );
        }
        let plain = open_sealed(current, &text).map_err(|_| {
            "A sealed file could not be opened with the current password. No files were changed."
                .to_string()
        })?;
        let header = inspect_header(&text).map_err(|error| error.to_string())?;
        opened.push((path.clone(), plain, header));
    }
    check_fault("rotate-opened")?;
    let originals = local_dir.join("rotate-originals");
    let sealed_files: Vec<_> = opened.iter().map(|(path, _, _)| path.clone()).collect();
    copy_originals(&sealed_files, data_dir, &originals)?;
    let staging = local_dir.join("rotate-staging");
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging).map_err(|error| error.to_string())?;
    for (index, (path, plain, header)) in opened.iter().enumerate() {
        let mut text = String::from_utf8(plain.0.clone()).map_err(|error| error.to_string())?;
        let sealed = seal(
            next,
            &text,
            &SealMeta {
                workspace_id: header.workspace_id.clone(),
                origin_id: header.origin_id.clone(),
                origin_name: header.origin_name.clone(),
                revision_id: header.revision_id.clone(),
                parent_ids: header.parent_ids.clone(),
                revision_counter: header.revision_counter,
                saved_at_unix: header.saved_at_unix,
            },
        )
        .map_err(|error| error.to_string())?;
        text.zeroize();
        durable_replace(&staging.join(format!("{index}.enc")), sealed.as_bytes())?;
        open_sealed(
            next,
            &bounded_read(&staging.join(format!("{index}.enc")), MAX_CONTAINER_BYTES)?,
        )
        .map_err(|error| error.to_string())?;
        let _ = path;
        check_fault("rotate-file")?;
    }
    check_fault("rotate-commit")?;
    write_journal(local_dir, "{\"op\":\"rotate\",\"phase\":\"commit\"}\n")?;
    let commit = (|| {
        for (index, (path, _, _)) in opened.iter().enumerate() {
            let bytes = fs::read(staging.join(format!("{index}.enc")))
                .map_err(|error| error.to_string())?;
            durable_replace(path, &bytes)?;
        }
        for (path, _, _) in &opened {
            let text = bounded_read(path, MAX_CONTAINER_BYTES)?;
            open_sealed(next, &text).map_err(|error| error.to_string())?;
        }
        Ok::<(), String>(())
    })();
    if let Err(error) = commit {
        restore_rotate_backup(data_dir, local_dir)?;
        return Err(error);
    }
    let _ = fs::remove_dir_all(&staging);
    let _ = fs::remove_dir_all(&originals);
    clear_journal(local_dir);
    Ok(())
}

fn quarantine_corrupt(path: &Path) -> Result<(), String> {
    let dest = PathBuf::from(format!("{}.corrupt", path.display()));
    if dest.exists() {
        fs::remove_file(&dest).map_err(|e| e.to_string())?;
    }
    fs::rename(path, dest).map_err(|e| e.to_string())
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn format_unix_utc(unix: u64) -> String {
    format!("{} UTC", format_unix_civil(unix))
}

/// Local civil time of this computer, with the UTC offset of that instant.
pub(crate) fn format_unix_local(unix: u64) -> String {
    #[cfg(windows)]
    if let Some((local_unix, offset_secs)) = windows_local_from_unix(unix) {
        return format!(
            "{} {}",
            format_unix_civil(local_unix),
            format_utc_offset(offset_secs)
        );
    }
    format_unix_utc(unix)
}

fn format_unix_civil(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let tod = unix % 86_400;
    let hours = tod / 3_600;
    let minutes = (tod % 3_600) / 60;
    let seconds = tod % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hours:02}:{minutes:02}:{seconds:02}")
}

fn format_utc_offset(offset_secs: i32) -> String {
    let sign = if offset_secs < 0 { '-' } else { '+' };
    let abs = offset_secs.unsigned_abs();
    let hours = abs / 3_600;
    let minutes = (abs % 3_600) / 60;
    if minutes == 0 {
        format!("UTC{sign}{hours}")
    } else {
        format!("UTC{sign}{hours}:{minutes:02}")
    }
}

#[cfg(windows)]
fn windows_local_from_unix(unix: u64) -> Option<(u64, i32)> {
    #[repr(C)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }
    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn FileTimeToSystemTime(file_time: *const FileTime, system_time: *mut SystemTime) -> i32;
        fn SystemTimeToTzSpecificLocalTime(
            time_zone: *const core::ffi::c_void,
            universal: *const SystemTime,
            local: *mut SystemTime,
        ) -> i32;
    }
    let ticks = (u128::from(unix) + 11_644_473_600) * 10_000_000;
    let file_time = FileTime {
        low: ticks as u32,
        high: (ticks >> 32) as u32,
    };
    let mut utc = SystemTime {
        year: 0,
        month: 0,
        day_of_week: 0,
        day: 0,
        hour: 0,
        minute: 0,
        second: 0,
        milliseconds: 0,
    };
    let mut local = SystemTime {
        year: 0,
        month: 0,
        day_of_week: 0,
        day: 0,
        hour: 0,
        minute: 0,
        second: 0,
        milliseconds: 0,
    };
    // SAFETY: both SYSTEMTIME buffers and the FILETIME live for these synchronous calls.
    let converted = unsafe { FileTimeToSystemTime(&file_time, &mut utc) };
    if converted == 0 {
        return None;
    }
    // SAFETY: a null zone pointer selects the current Windows time zone.
    let localized = unsafe { SystemTimeToTzSpecificLocalTime(core::ptr::null(), &utc, &mut local) };
    if localized == 0 {
        return None;
    }
    let local_unix = civil_to_unix(
        i32::from(local.year),
        u32::from(local.month),
        u32::from(local.day),
        u32::from(local.hour),
        u32::from(local.minute),
        u32::from(local.second),
    )?;
    let offset = i64::try_from(local_unix).ok()? - i64::try_from(unix).ok()?;
    let offset_secs = i32::try_from(offset).ok()?;
    Some((local_unix, offset_secs))
}

fn civil_to_unix(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<u64> {
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let tod = i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second);
    u64::try_from(days * 86_400 + tod).ok()
}

fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = (year - era * 400) as u32;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    i64::from(era) * 146_097 + i64::from(doe) - 719_468
}

fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year as i32, m as u32, d as u32)
}

fn describe_config_error(error: &ConfigError) -> String {
    error.to_string()
}

pub fn language_from_pref(value: &str, fallback: Language) -> Language {
    match value {
        "ru" => Language::Russian,
        "en" => Language::English,
        _ => fallback,
    }
}

pub fn theme_from_pref(value: &str) -> Theme {
    match value {
        "light" => Theme::Light,
        _ => Theme::Dark,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lazarus_core::NetworkDraft;

    fn temp_store() -> (PathBuf, Store) {
        let dir = std::env::temp_dir().join(format!("lazarus-store-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let store = Store {
            root: dir.clone(),
            data_dir: dir.clone(),
            local_dir: dir.clone(),
            local: LocalSettings {
                origin_id: Uuid::from_u128(0x1111).to_string(),
                origin_name: "HP-New".into(),
                machine_id: "test-machine".into(),
                ..LocalSettings::default()
            },
            workspace_id: Uuid::from_u128(0x2222),
            revision_id: None,
            revision_counter: 0,
            writable: true,
            load_error: None,
            status: String::new(),
            conflict: Vec::new(),
            pending_merge: None,
            resolve_parents: Vec::new(),
            known_links: std::cell::RefCell::new(HashMap::new()),
            last_catalog: None,
            last_secrets: Vec::new(),
            last_language: None,
            last_theme: None,
            last_table: None,
            last_local: None,
            last_saved_at: None,
            last_saved_origin: None,
            encrypted: false,
            locked: false,
            secrets: Vec::new(),
            password: None,
            foreign_files: Vec::new(),
            last_merge_error: None,
            last_quarantine_paths: Vec::new(),
            recovery: None,
            scan_stamp: std::cell::RefCell::new(None),
            scan_notice: std::cell::RefCell::new(None),
        };
        (dir, store)
    }

    fn catalog_named(name: &str) -> Catalog {
        let mut catalog = Catalog::default();
        catalog
            .create_network(NetworkDraft {
                name: name.into(),
                ..Default::default()
            })
            .unwrap();
        catalog
    }

    #[test]
    fn local_save_stamp_uses_the_computer_offset() {
        assert_eq!(format_utc_offset(0), "UTC+0");
        assert_eq!(format_utc_offset(3 * 3_600), "UTC+3");
        assert_eq!(format_utc_offset(-8 * 3_600), "UTC-8");
        assert_eq!(format_utc_offset(15 * 3_600), "UTC+15");
        assert_eq!(format_utc_offset(5 * 3_600 + 30 * 60), "UTC+5:30");
        let stamp = format_unix_local(1_767_000_000);
        assert!(
            stamp.contains(" UTC+") || stamp.contains(" UTC-"),
            "{stamp}"
        );
        assert!(!stamp.ends_with(" UTC"), "{stamp}");
    }

    #[test]
    fn default_autosave_is_five_minutes() {
        let dir = std::env::temp_dir().join(format!("lazarus-autosave-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let store = Store::open_at(&dir);
        assert_eq!(store.local.autosave, "5");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn origin_file_backup_and_unchanged_save() {
        let (dir, mut store) = temp_store();
        let catalog = catalog_named("Сохранённая");
        store
            .save(&catalog, Language::Russian, Theme::Light, true)
            .unwrap();
        let first = store.revision_id;
        store
            .save(&catalog, Language::Russian, Theme::Light, true)
            .unwrap();
        assert_eq!(store.revision_id, first);
        let path = origin_config_path(&dir, &store.local);
        assert!(path.exists());
        assert!(path.to_string_lossy().contains("Lazarus-HP-New-"));
        let mut next = catalog.clone();
        next.create_network(NetworkDraft {
            name: "Second".into(),
            ..Default::default()
        })
        .unwrap();
        store
            .save(&next, Language::Russian, Theme::Light, true)
            .unwrap();
        assert!(backup_path(&path).exists());
        let loaded = store.load_catalog().unwrap();
        assert_eq!(loaded.catalog.networks().count(), 2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn independent_origin_files_conflict_and_are_kept() {
        let (dir, mut store) = temp_store();
        store
            .save(
                &catalog_named("Local"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        let other = encode_config(lazarus_core::SaveRequest {
            catalog: &catalog_named("Remote"),
            preferences: PreferencesDto::default(),
            workspace_id: store.workspace_id,
            origin_id: Uuid::from_u128(0x3333),
            origin_name: "HP-New",
            parent_ids: &[],
            revision_counter: 1,
            saved_at_unix: 9_999_999_999,
        })
        .unwrap();
        fs::write(dir.join("Lazarus-HP-New-00003333.json"), other).unwrap();
        fs::write(dir.join("Lazarus-HP-New-00003333.json.tmp"), "{broken").unwrap();
        fs::write(
            dir.join("Lazarus-HP-New.sync-conflict-20261223-010101-ABCDEFG.json"),
            "{broken",
        )
        .unwrap();
        let loaded = store.load_catalog().unwrap();
        assert_eq!(store.conflict.len(), 2);
        assert!(
            store
                .conflict
                .iter()
                .any(|item| item.label.contains("HP-New")
                    && item.label.contains(&format_unix_utc(9_999_999_999))),
            "{:?}",
            store
                .conflict
                .iter()
                .map(|item| &item.label)
                .collect::<Vec<_>>()
        );
        assert!(
            store
                .conflict
                .iter()
                .all(|item| item.label.contains(" UTC")),
            "{:?}",
            store
                .conflict
                .iter()
                .map(|item| &item.label)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            loaded.catalog.networks().next().unwrap().data().name,
            "Local"
        );
        assert!(dir.join("Lazarus-HP-New-00003333.json").exists());
        assert!(origin_config_path(&dir, &store.local).exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    #[ignore]
    fn write_peer_conflict_fixture() {
        let root = PathBuf::from(std::env::var("LAZARUS_DATA_DIR").expect("LAZARUS_DATA_DIR"));
        let dir = root.join("config");
        fs::create_dir_all(&dir).unwrap();
        let other = encode_config(lazarus_core::SaveRequest {
            catalog: &catalog_named("Remote"),
            preferences: PreferencesDto::default(),
            workspace_id: Uuid::from_u128(0x2222),
            origin_id: Uuid::from_u128(0x3333),
            origin_name: "HP-New",
            parent_ids: &[],
            revision_counter: 1,
            saved_at_unix: 9_999_999_999,
        })
        .unwrap();
        fs::write(dir.join("Lazarus-HP-New-00003333.json"), other).unwrap();
        fs::write(dir.join("Lazarus-HP-New-00003333.json.tmp"), "{broken").unwrap();
        fs::write(
            dir.join("Lazarus-HP-New.sync-conflict-20261223-010101-ABCDEFG.json"),
            "{broken",
        )
        .unwrap();
    }

    #[test]
    #[ignore]
    fn write_gui_encrypted_conflict_fixture() {
        let root =
            PathBuf::from(std::env::var("LAZARUS_GUI_FIXTURE").expect("LAZARUS_GUI_FIXTURE"));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let mut store = Store::open_at(&root);
        store
            .save(
                &catalog_named("Office-A"),
                Language::Russian,
                Theme::Dark,
                false,
            )
            .unwrap();
        store
            .enable_encryption("correct-horse", "correct-horse")
            .unwrap();
        store
            .save(
                &catalog_named("Office-A"),
                Language::Russian,
                Theme::Dark,
                false,
            )
            .unwrap();
        let other_catalog = catalog_named("Office-B");
        let text = encode_config(lazarus_core::SaveRequest {
            catalog: &other_catalog,
            preferences: PreferencesDto::default(),
            workspace_id: store.workspace_id,
            origin_id: Uuid::from_u128(0x3333),
            origin_name: "PEER-PC",
            parent_ids: &[],
            revision_counter: 1,
            saved_at_unix: 9_999_999_999,
        })
        .unwrap();
        let loaded = decode_config(&text).unwrap();
        let payload = encode_payload(&text, Vec::new()).unwrap();
        let sealed = seal(
            "correct-horse",
            &payload,
            &SealMeta {
                workspace_id: loaded.workspace_id.to_string(),
                origin_id: loaded.origin_id.to_string(),
                origin_name: loaded.origin_name.clone(),
                revision_id: loaded.revision_id.to_string(),
                parent_ids: loaded.parent_ids.iter().map(ToString::to_string).collect(),
                revision_counter: loaded.revision_counter,
                saved_at_unix: loaded.saved_at_unix,
            },
        )
        .unwrap();
        fs::write(store.data_dir.join("Lazarus-PEER-PC-00003333.enc"), sealed).unwrap();
    }

    #[test]
    fn corrupt_current_falls_back_to_valid_backup() {
        let (dir, mut store) = temp_store();
        store
            .save(
                &catalog_named("Good"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        let path = origin_config_path(&dir, &store.local);
        fs::copy(&path, backup_path(&path)).unwrap();
        fs::write(&path, "{broken").unwrap();
        let loaded = store.load_catalog().unwrap();
        assert_eq!(
            loaded.catalog.networks().next().unwrap().data().name,
            "Good"
        );
        assert!(PathBuf::from(format!("{}.corrupt", path.display())).exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn save_refuses_to_overwrite_after_external_revision() {
        let (dir, mut store) = temp_store();
        store
            .save(
                &catalog_named("Local"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        let other = encode_config(lazarus_core::SaveRequest {
            catalog: &catalog_named("Remote"),
            preferences: PreferencesDto::default(),
            workspace_id: store.workspace_id,
            origin_id: Uuid::from_u128(0x3333),
            origin_name: "HP-New",
            parent_ids: &[],
            revision_counter: 1,
            saved_at_unix: 9_999_999_999,
        })
        .unwrap();
        fs::write(dir.join("Lazarus-HP-New-00003333.json"), other).unwrap();
        let err = store
            .save(
                &catalog_named("Edited"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap_err();
        assert!(err.contains("Unsaved work was kept"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn portable_layout_migrates_legacy_files_without_using_cwd() {
        let root = std::env::temp_dir().join(format!("lazarus-layout-{}", Uuid::new_v4()));
        let legacy = root.join("Lazarus-data");
        fs::create_dir_all(&legacy).unwrap();
        let catalog = catalog_named("Migrated");
        let text = encode_config(lazarus_core::SaveRequest {
            catalog: &catalog,
            preferences: PreferencesDto::default(),
            workspace_id: Uuid::from_u128(0x2222),
            origin_id: Uuid::from_u128(0x1111),
            origin_name: "HP-New",
            parent_ids: &[],
            revision_counter: 1,
            saved_at_unix: 1,
        })
        .unwrap();
        fs::write(legacy.join("Lazarus-HP-New-00001111.json"), text).unwrap();
        fs::write(
            legacy.join("local.json"),
            serde_json::to_string(&LocalSettings {
                origin_id: Uuid::from_u128(0x1111).to_string(),
                origin_name: hostname(),
                machine_id: String::new(),
                ..LocalSettings::default()
            })
            .unwrap(),
        )
        .unwrap();
        let mut store = Store::open_at(&root);
        assert_eq!(store.data_dir, root.join("config"));
        assert_eq!(store.local_dir, machine_local_dir(&root));
        assert!(store.local_dir.join("settings.json").exists());
        assert!(store.data_dir.join("Lazarus-HP-New-00001111.json").exists());
        let loaded = store.load_catalog().unwrap();
        assert_eq!(
            loaded.catalog.networks().next().unwrap().data().name,
            "Migrated"
        );
        assert_eq!(store.local.origin_id, Uuid::from_u128(0x1111).to_string());
        let exe_parent = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        if std::env::var_os("LAZARUS_DATA_DIR").is_none() {
            assert_eq!(portable_root(), exe_parent);
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn copied_folder_does_not_reuse_foreign_origin() {
        let root = std::env::temp_dir().join(format!("lazarus-copy-{}", Uuid::new_v4()));
        fs::create_dir_all(root.join("local")).unwrap();
        fs::create_dir_all(root.join("config")).unwrap();
        let foreign = LocalSettings {
            origin_id: Uuid::from_u128(0x9999).to_string(),
            origin_name: "OTHER-PC".into(),
            machine_id: "foreign-machine-id".into(),
            rdp_client: r"C:\Windows\System32\mstsc.exe".into(),
            ..LocalSettings::default()
        };
        fs::write(
            root.join("local").join("foreignmachineid.json"),
            serde_json::to_string(&foreign).unwrap(),
        )
        .unwrap();
        let foreign_dir = root.join("local").join("foreignmachineid");
        fs::create_dir_all(&foreign_dir).unwrap();
        fs::write(
            foreign_dir.join("settings.json"),
            serde_json::to_string(&foreign).unwrap(),
        )
        .unwrap();
        fs::write(foreign_dir.join("session.log"), b"foreign log\n").unwrap();
        let store = Store::open_at(&root);
        assert_ne!(store.local.origin_id, foreign.origin_id);
        assert_ne!(store.local.machine_id, foreign.machine_id);
        assert!(store.local.rdp_client.is_empty());
        assert_ne!(store.local_dir, foreign_dir);
        assert!(foreign_dir.join("session.log").exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn legacy_shared_local_files_move_into_this_computer_folder() {
        let root = std::env::temp_dir().join(format!("lazarus-local-split-{}", Uuid::new_v4()));
        fs::create_dir_all(root.join("local")).unwrap();
        fs::create_dir_all(root.join("config")).unwrap();
        let machine = crate::shell::current_machine_id();
        let legacy_settings = root.join("local").join(format!(
            "{}.json",
            crate::shell::machine_file_stem(&machine)
        ));
        fs::write(
            &legacy_settings,
            serde_json::to_string(&LocalSettings {
                origin_id: Uuid::from_u128(0x2222).to_string(),
                origin_name: hostname(),
                machine_id: machine,
                rdp_client: r"C:\Windows\System32\mstsc.exe".into(),
                ..LocalSettings::default()
            })
            .unwrap(),
        )
        .unwrap();
        fs::write(root.join("local").join("session.log"), b"legacy log\n").unwrap();
        let store = Store::open_at(&root);
        assert_eq!(store.local.origin_id, Uuid::from_u128(0x2222).to_string());
        assert_eq!(store.local.rdp_client, r"C:\Windows\System32\mstsc.exe");
        assert!(store.local_dir.join("settings.json").exists());
        assert_eq!(
            fs::read_to_string(store.local_dir.join("session.log")).unwrap(),
            "legacy log\n"
        );
        assert!(!legacy_settings.exists());
        assert!(!root.join("local").join("session.log").exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn encrypted_save_wrong_password_and_no_quarantine() {
        let (dir, mut store) = temp_store();
        store
            .save(
                &catalog_named("Open"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        store
            .enable_encryption("correct-horse", "correct-horse")
            .unwrap();
        store
            .save(
                &catalog_named("Sealed"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        let enc = origin_write_path(&dir, &store.local, true);
        assert!(enc.exists());
        let text = fs::read_to_string(&enc).unwrap();
        assert!(is_sealed_text(&text));
        assert!(!text.contains("Sealed"));
        store.lock();
        assert!(store.load_catalog().is_none());
        assert_eq!(
            store.unlock("wrong-password").unwrap_err(),
            "Wrong master password."
        );
        assert!(enc.exists());
        assert!(!PathBuf::from(format!("{}.corrupt", enc.display())).exists());
        let loaded = store.unlock("correct-horse").unwrap().unwrap();
        assert_eq!(
            loaded.catalog.networks().next().unwrap().data().name,
            "Sealed"
        );
        let first = fs::read_to_string(&enc).unwrap();
        store
            .save(
                &catalog_named("Sealed-2"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        let second = fs::read_to_string(&enc).unwrap();
        assert_ne!(
            inspect_header(&first).unwrap().nonce_b64,
            inspect_header(&second).unwrap().nonce_b64
        );
        store
            .change_password("correct-horse", "new-horse-1", "new-horse-1")
            .unwrap();
        store.lock();
        assert!(store.unlock("correct-horse").is_err());
        assert!(store.unlock("new-horse-1").unwrap().is_some());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn encrypted_secrets_are_absent_from_disk_plaintext() {
        let (dir, mut store) = temp_store();
        store
            .enable_encryption("correct-horse", "correct-horse")
            .unwrap();
        store.put_secret(
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "account",
            "alex",
            "",
            "synthetic-secret",
        );
        store
            .save(
                &catalog_named("Vault"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        let enc = origin_write_path(&dir, &store.local, true);
        let text = fs::read_to_string(&enc).unwrap();
        assert!(!text.contains("synthetic-secret"));
        assert!(!text.contains("correct-horse"));
        store.lock();
        store.unlock("correct-horse").unwrap();
        assert!(store.secrets.is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn encrypted_independent_origins_conflict_and_are_kept() {
        let (dir, mut store) = temp_store();
        store
            .enable_encryption("correct-horse", "correct-horse")
            .unwrap();
        store
            .save(
                &catalog_named("Local"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        let other_catalog = catalog_named("Remote");
        let text = encode_config(lazarus_core::SaveRequest {
            catalog: &other_catalog,
            preferences: PreferencesDto::default(),
            workspace_id: store.workspace_id,
            origin_id: Uuid::from_u128(0x3333),
            origin_name: "HP-New",
            parent_ids: &[],
            revision_counter: 1,
            saved_at_unix: 9_999_999_999,
        })
        .unwrap();
        let loaded = decode_config(&text).unwrap();
        let payload = encode_payload(&text, Vec::new()).unwrap();
        let sealed = seal(
            "correct-horse",
            &payload,
            &SealMeta {
                workspace_id: loaded.workspace_id.to_string(),
                origin_id: loaded.origin_id.to_string(),
                origin_name: loaded.origin_name.clone(),
                revision_id: loaded.revision_id.to_string(),
                parent_ids: loaded.parent_ids.iter().map(ToString::to_string).collect(),
                revision_counter: loaded.revision_counter,
                saved_at_unix: loaded.saved_at_unix,
            },
        )
        .unwrap();
        fs::write(dir.join("Lazarus-HP-New-00003333.enc"), sealed).unwrap();
        let chosen = store.load_catalog().unwrap();
        assert_eq!(store.conflict.len(), 2);
        assert_eq!(
            chosen.catalog.networks().next().unwrap().data().name,
            "Local"
        );
        assert!(dir.join("Lazarus-HP-New-00003333.enc").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn encrypted_unlock_reveals_conflict_and_save_waits_for_a_choice() {
        let (dir, mut store) = temp_store();
        store
            .enable_encryption("correct-horse", "correct-horse")
            .unwrap();
        store
            .save(
                &catalog_named("Local"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        let other_catalog = catalog_named("Remote");
        let text = encode_config(lazarus_core::SaveRequest {
            catalog: &other_catalog,
            preferences: PreferencesDto::default(),
            workspace_id: store.workspace_id,
            origin_id: Uuid::from_u128(0x3333),
            origin_name: "HP-New",
            parent_ids: &[],
            revision_counter: 1,
            saved_at_unix: 9_999_999_999,
        })
        .unwrap();
        let loaded = decode_config(&text).unwrap();
        let payload = encode_payload(&text, Vec::new()).unwrap();
        let sealed = seal(
            "correct-horse",
            &payload,
            &SealMeta {
                workspace_id: loaded.workspace_id.to_string(),
                origin_id: loaded.origin_id.to_string(),
                origin_name: loaded.origin_name.clone(),
                revision_id: loaded.revision_id.to_string(),
                parent_ids: loaded.parent_ids.iter().map(ToString::to_string).collect(),
                revision_counter: loaded.revision_counter,
                saved_at_unix: loaded.saved_at_unix,
            },
        )
        .unwrap();
        fs::write(dir.join("Lazarus-HP-New-00003333.enc"), sealed).unwrap();
        store.lock();
        assert!(store.load_catalog().is_none());
        assert!(store.conflict.is_empty());
        store.unlock("correct-horse").unwrap();
        assert_eq!(store.conflict.len(), 2);
        assert!(store.needs_conflict_resolution());
        let err = store
            .save(
                &catalog_named("Local"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap_err();
        assert!(err.contains("conflicting") || err.contains("Unsaved work"));
        let chosen = store.conflict[0].revision_id;
        store.choose_conflict(chosen).unwrap();
        assert!(!store.needs_conflict_resolution());
        assert!(!store.matches_saved(
            &catalog_named("Local"),
            Language::English,
            Theme::Dark,
            false
        ));
        store
            .save(
                &catalog_named("Local"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        store.load_catalog().unwrap();
        assert!(store.conflict.len() < 2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn refresh_conflict_choices_keeps_the_working_catalog() {
        let (dir, mut store) = temp_store();
        store
            .save(
                &catalog_named("Local"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        let other = encode_config(lazarus_core::SaveRequest {
            catalog: &catalog_named("Remote"),
            preferences: PreferencesDto::default(),
            workspace_id: store.workspace_id,
            origin_id: Uuid::from_u128(0x3333),
            origin_name: "HP-New",
            parent_ids: &[],
            revision_counter: 1,
            saved_at_unix: 9_999_999_999,
        })
        .unwrap();
        fs::write(dir.join("Lazarus-HP-New-00003333.json"), other).unwrap();
        store.conflict.clear();
        assert!(store.refresh_conflict_choices());
        assert_eq!(store.conflict.len(), 2);
        assert_eq!(
            store
                .last_catalog
                .as_ref()
                .unwrap()
                .networks()
                .next()
                .unwrap()
                .data()
                .name,
            "Local"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn independent_field_changes_merge_and_do_not_reappear_after_save() {
        let (dir, mut store) = temp_store();
        let mut catalog = catalog_named("Office");
        store
            .save(&catalog, Language::English, Theme::Dark, false)
            .unwrap();
        let ancestor = store.revision_id.unwrap();
        let network = catalog.networks().next().unwrap().id();
        let mut local = catalog.network(network).unwrap().data().clone();
        local.name = "Office-Left".into();
        catalog.update_network(network, local).unwrap();
        store
            .save(&catalog, Language::English, Theme::Dark, false)
            .unwrap();
        let mut remote = catalog.clone();
        let mut remote_data = remote.network(network).unwrap().data().clone();
        remote_data.name = "Office".into();
        remote_data.description = "from-peer".into();
        remote.update_network(network, remote_data).unwrap();
        let peer = encode_config(lazarus_core::SaveRequest {
            catalog: &remote,
            preferences: PreferencesDto::default(),
            workspace_id: store.workspace_id,
            origin_id: Uuid::from_u128(0x3333),
            origin_name: "HP-New",
            parent_ids: &[ancestor],
            revision_counter: 2,
            saved_at_unix: 9_999_999_999,
        })
        .unwrap();
        fs::write(dir.join("Lazarus-HP-New-00003333.json"), peer).unwrap();
        let loaded = store.load_catalog().unwrap();
        assert_eq!(store.conflict.len(), 2);
        let (merged, conflicts) = store.try_merge_conflict().unwrap();
        assert!(conflicts.is_empty(), "{conflicts:?}");
        assert_eq!(
            merged.catalog.networks().next().unwrap().data().name,
            "Office-Left"
        );
        store
            .save(&merged.catalog, Language::English, Theme::Dark, false)
            .unwrap();
        let again = store.load_catalog().unwrap();
        assert!(store.conflict.len() < 2);
        assert_eq!(
            again.catalog.networks().next().unwrap().data().description,
            "from-peer"
        );
        let _ = loaded;
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn locked_store_hides_secrets_and_wrong_password_does_not_unlock() {
        let (dir, mut store) = temp_store();
        store
            .enable_encryption("correct-horse", "correct-horse")
            .unwrap();
        store.put_secret("cred-1", "account", "alex", "", "synthetic-secret");
        let mut catalog = catalog_named("Vault");
        store
            .save(&catalog, Language::English, Theme::Dark, false)
            .unwrap();
        catalog
            .create_network(NetworkDraft {
                name: "Other".into(),
                ..Default::default()
            })
            .ok();
        store.lock();
        assert!(store.secrets.is_empty());
        let account = lazarus_core::Account::new(
            "Admin",
            lazarus_core::CredentialSource::PortableVault(lazarus_core::CredentialId::random()),
        );
        assert!(store.account_secret(&account).is_none());
        assert_eq!(
            store.unlock("wrong-password").unwrap_err(),
            "Wrong master password."
        );
        assert!(store.locked);
        let _ = fs::remove_dir_all(dir);
    }

    fn catalog_with_secret(secret_id: lazarus_core::CredentialId) -> Catalog {
        let mut catalog = Catalog::default();
        let network = catalog
            .create_network(NetworkDraft {
                name: "Office".into(),
                ..Default::default()
            })
            .unwrap();
        let computer = catalog
            .create_computer(lazarus_core::ComputerDraft::new("Room", network))
            .unwrap();
        let mut data = catalog.computer(computer).unwrap().data().clone();
        data.accounts.push(lazarus_core::Account::new(
            "Admin",
            lazarus_core::CredentialSource::PortableVault(secret_id),
        ));
        catalog.update_computer(computer, data).unwrap();
        catalog
    }

    #[test]
    fn secret_only_change_is_dirty_and_survives_reload() {
        let (dir, mut store) = temp_store();
        store
            .enable_encryption("correct-horse", "correct-horse")
            .unwrap();
        let cred = lazarus_core::CredentialId::random();
        let catalog = catalog_with_secret(cred);
        store.put_secret(
            &cred.as_uuid().to_string(),
            "account",
            "alex",
            "",
            "secret-a",
        );
        store
            .save(&catalog, Language::English, Theme::Dark, false)
            .unwrap();
        store.put_secret(
            &cred.as_uuid().to_string(),
            "account",
            "alex",
            "",
            "secret-b",
        );
        assert!(!store.matches_saved(&catalog, Language::English, Theme::Dark, false));
        store
            .save(&catalog, Language::English, Theme::Dark, false)
            .unwrap();
        store.lock();
        store.unlock("correct-horse").unwrap();
        assert_eq!(store.secrets[0].secret, "secret-b");
        store.remove_secret(&cred.as_uuid().to_string());
        assert!(!store.matches_saved(&catalog, Language::English, Theme::Dark, false));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn save_refuses_unresolved_merge_and_keeps_parents() {
        let (dir, mut store) = temp_store();
        let mut catalog = catalog_named("Office");
        store
            .save(&catalog, Language::English, Theme::Dark, false)
            .unwrap();
        let ancestor = store.revision_id.unwrap();
        let network = catalog.networks().next().unwrap().id();
        let mut local = catalog.network(network).unwrap().data().clone();
        local.name = "Left".into();
        catalog.update_network(network, local).unwrap();
        store
            .save(&catalog, Language::English, Theme::Dark, false)
            .unwrap();
        let mut remote = catalog.clone();
        let mut remote_data = remote.network(network).unwrap().data().clone();
        remote_data.name = "Right".into();
        remote.update_network(network, remote_data).unwrap();
        let peer = encode_config(lazarus_core::SaveRequest {
            catalog: &remote,
            preferences: PreferencesDto::default(),
            workspace_id: store.workspace_id,
            origin_id: Uuid::from_u128(0x3333),
            origin_name: "HP-New",
            parent_ids: &[ancestor],
            revision_counter: 2,
            saved_at_unix: 9_999_999_999,
        })
        .unwrap();
        fs::write(dir.join("Lazarus-HP-New-00003333.json"), peer).unwrap();
        store.load_catalog().unwrap();
        let (merged, conflicts) = store.try_merge_conflict().unwrap();
        assert!(!conflicts.is_empty());
        let before = store.revision_id;
        let err = store
            .save(&merged.catalog, Language::English, Theme::Dark, false)
            .unwrap_err();
        assert!(err.contains("Resolve every conflict"));
        assert_eq!(store.revision_id, before);
        assert!(store.pending_merge.is_some());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn enable_encryption_rewrites_open_files_and_marker_cannot_downgrade() {
        let (dir, mut store) = temp_store();
        store
            .save(
                &catalog_named("Open"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        let json = origin_config_path(&dir, &store.local);
        assert!(json.exists());
        store
            .enable_encryption("correct-horse", "correct-horse")
            .unwrap();
        assert!(!json.exists());
        assert!(origin_write_path(&dir, &store.local, true).exists());
        fs::write(
            dir.join("storage-mode.json"),
            "{\n  \"encrypted\": false\n}\n",
        )
        .unwrap();
        assert!(mode_encrypted(&dir, &dir));
        store.encrypted = mode_encrypted(&dir, &dir);
        store.locked = true;
        store.password = None;
        let loaded = store.unlock("correct-horse").unwrap().unwrap();
        assert_eq!(
            loaded.catalog.networks().next().unwrap().data().name,
            "Open"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn password_rotation_includes_history_and_rejects_overlong_next() {
        let (dir, mut store) = temp_store();
        store
            .enable_encryption("correct-horse", "correct-horse")
            .unwrap();
        store
            .save(&catalog_named("One"), Language::English, Theme::Dark, false)
            .unwrap();
        store
            .save(&catalog_named("Two"), Language::English, Theme::Dark, false)
            .unwrap();
        let too_long = "x".repeat(lazarus_core::MAX_PASSWORD_BYTES + 1);
        assert!(
            store
                .change_password("correct-horse", &too_long, &too_long)
                .is_err()
        );
        store
            .change_password("correct-horse", "new-horse-1", "new-horse-1")
            .unwrap();
        let history = dir.join("history");
        for entry in fs::read_dir(&history).unwrap().flatten() {
            let text = fs::read_to_string(entry.path()).unwrap();
            assert!(open_sealed("new-horse-1", &text).is_ok());
            assert!(open_sealed("correct-horse", &text).is_err());
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn fault_before_replace_keeps_previous_origin_file() {
        let (dir, mut store) = temp_store();
        store
            .save(
                &catalog_named("Good"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        crate::durable::set_fault(Some("before-origin-replace"));
        let err = store
            .save(
                &catalog_named("Next"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap_err();
        crate::durable::set_fault(None);
        assert!(err.contains("injected fault"));
        let loaded = store.load_catalog().unwrap();
        assert_eq!(
            loaded.catalog.networks().next().unwrap().data().name,
            "Good"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn damaged_sealed_current_does_not_overwrite_and_can_use_backup() {
        let (dir, mut store) = temp_store();
        store
            .enable_encryption("correct-horse", "correct-horse")
            .unwrap();
        store
            .save(
                &catalog_named("Good"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        store
            .save(
                &catalog_named("Next"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        let enc = origin_write_path(&dir, &store.local, true);
        let backup = backup_path(&enc);
        assert!(backup.exists());
        let mut text = fs::read_to_string(&enc).unwrap();
        text.push('x');
        fs::write(&enc, text).unwrap();
        let loaded = store.load_catalog().unwrap();
        assert_eq!(
            loaded.catalog.networks().next().unwrap().data().name,
            "Good"
        );
        let err = store
            .save(
                &catalog_named("Overwrite"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap_err();
        assert!(err.contains("left unchanged") || err.contains("authenticated"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn history_keeps_three_generations_and_drops_unreachable_revisions() {
        let (dir, mut store) = temp_store();
        for index in 0..5 {
            store
                .save(
                    &catalog_named(&format!("Revision {index}")),
                    Language::English,
                    Theme::Dark,
                    false,
                )
                .unwrap();
        }
        let history = dir.join("history");
        let files: Vec<_> = fs::read_dir(&history)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .collect();
        assert_eq!(files.len(), 3, "the head and two ancestors stay");
        let stray = Uuid::new_v4();
        let stray_path = history.join(format!("{stray}.json"));
        fs::write(&stray_path, "{\"format\":\"lazarus-config\"}").unwrap();
        store
            .save(
                &catalog_named("Next"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        assert!(
            !stray_path.exists(),
            "an unreachable revision is dropped on the next save"
        );
        let _ = fs::remove_dir_all(dir);
    }

    fn write_peer(store: &Store, name: &str, parents: &[Uuid]) -> Uuid {
        let text = encode_config(lazarus_core::SaveRequest {
            catalog: &catalog_named(name),
            preferences: PreferencesDto::default(),
            workspace_id: store.workspace_id,
            origin_id: Uuid::from_u128(0x3333),
            origin_name: "PEER",
            parent_ids: parents,
            revision_counter: 1,
            saved_at_unix: 1,
        })
        .unwrap();
        let id = decode_config(&text).unwrap().revision_id;
        fs::write(store.data_dir.join("Lazarus-PEER-00003333.json"), text).unwrap();
        id
    }

    #[test]
    fn absorbed_peer_stays_absorbed_after_history_pruning() {
        let (dir, mut store) = temp_store();
        let peer = write_peer(&store, "Peer", &[]);
        store.load_catalog().unwrap();
        assert_eq!(store.revision_id, Some(peer));
        for index in 0..6 {
            store
                .save(
                    &catalog_named(&format!("Local {index}")),
                    Language::English,
                    Theme::Dark,
                    false,
                )
                .unwrap();
            let head = store.revision_id;
            let loaded = store.load_catalog().unwrap();
            assert!(store.conflict.is_empty(), "save {index} caused a conflict");
            assert_eq!(Some(loaded.revision_id), head);
            assert!(loaded.parent_ids.contains(&peer));
            assert!(loaded.parent_ids.len() <= 2);
        }
        fs::remove_dir_all(dir.join("history")).unwrap();
        store.load_catalog().unwrap();
        assert!(store.conflict.is_empty());

        let newer = write_peer(&store, "Peer again", &[peer]);
        store.load_catalog().unwrap();
        assert_eq!(store.conflict.len(), 2, "a real new branch still conflicts");
        let local = store.revision_id.unwrap();
        store.choose_conflict(local).unwrap();
        for index in 0..5 {
            store
                .save(
                    &catalog_named(&format!("After {index}")),
                    Language::English,
                    Theme::Dark,
                    false,
                )
                .unwrap();
            let loaded = store.load_catalog().unwrap();
            assert!(store.conflict.is_empty());
            assert!(loaded.parent_ids.contains(&newer));
            assert!(!loaded.parent_ids.contains(&peer));
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn legacy_chain_through_history_is_carried_on_the_next_save() {
        let (dir, mut store) = temp_store();
        let peer = write_peer(&store, "Peer", &[]);
        let origin = Uuid::parse_str(&store.local.origin_id).unwrap();
        let legacy = |parent: Uuid, name: &str| {
            let text = encode_config(lazarus_core::SaveRequest {
                catalog: &catalog_named(name),
                preferences: PreferencesDto::default(),
                workspace_id: store.workspace_id,
                origin_id: origin,
                origin_name: &store.local.origin_name,
                parent_ids: &[parent],
                revision_counter: 2,
                saved_at_unix: 2,
            })
            .unwrap();
            (decode_config(&text).unwrap().revision_id, text)
        };
        let (middle, middle_text) = legacy(peer, "Middle");
        let (head, head_text) = legacy(middle, "Head");
        fs::create_dir_all(dir.join("history")).unwrap();
        fs::write(
            dir.join("history").join(format!("{middle}.json")),
            middle_text,
        )
        .unwrap();
        fs::write(dir.join("history").join(format!("{head}.json")), &head_text).unwrap();
        fs::write(origin_config_path(&dir, &store.local), head_text).unwrap();
        store.load_catalog().unwrap();
        assert_eq!(store.revision_id, Some(head));
        store
            .save(
                &catalog_named("Next"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        let loaded = store.load_catalog().unwrap();
        assert!(loaded.parent_ids.contains(&head));
        assert!(loaded.parent_ids.contains(&peer));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn encrypted_peer_links_are_carried_only_when_authenticated() {
        let (dir, mut store) = temp_store();
        store
            .enable_encryption("correct-horse", "correct-horse")
            .unwrap();
        store
            .save(&catalog_named("One"), Language::English, Theme::Dark, false)
            .unwrap();
        let first = store.revision_id.unwrap();
        let own = origin_write_path(&dir, &store.local, true);
        let peer_path = dir.join("Lazarus-PEER-00003333.enc");
        fs::copy(&own, &peer_path).unwrap();
        store
            .save(&catalog_named("Two"), Language::English, Theme::Dark, false)
            .unwrap();
        store
            .save(
                &catalog_named("Three"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        let head = origin_revision_header(&own, true).unwrap().1;
        assert!(head.parent_ids.contains(&first));

        // A forged history header must not absorb an unrelated revision.
        let stray = Uuid::new_v4();
        let mut forged: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&peer_path).unwrap()).unwrap();
        forged["revision_id"] = stray.to_string().into();
        fs::write(
            dir.join("Lazarus-STRAY-00004444.enc"),
            serde_json::to_string(&forged).unwrap(),
        )
        .unwrap();
        let second = *head.parent_ids.iter().find(|id| **id != first).unwrap();
        let history = dir.join("history").join(format!("{second}.enc"));
        let mut tampered: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&history).unwrap()).unwrap();
        tampered["parent_ids"] = serde_json::json!([stray.to_string()]);
        fs::write(&history, serde_json::to_string(&tampered).unwrap()).unwrap();
        fs::remove_file(backup_path(&own)).unwrap();
        store.known_links.borrow_mut().remove(&second);
        let mut parents = vec![head.revision_id];
        store.carry_absorbed_peers(&mut parents);
        assert!(parents.contains(&first));
        assert!(!parents.contains(&stray));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn history_refs_come_from_headers_without_decrypting_bodies() {
        let (dir, mut store) = temp_store();
        store
            .enable_encryption("correct-horse", "correct-horse")
            .unwrap();
        store
            .save(
                &catalog_named("First"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        let first = store.revision_id.unwrap();
        store
            .save(
                &catalog_named("Second"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        let history = dir.join("history");
        let older = history.join(format!("{first}.enc"));
        let mut value: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&older).unwrap()).unwrap();
        let ciphertext = value["ciphertext_b64"].as_str().unwrap().to_owned();
        let mut chars: Vec<char> = ciphertext.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
        value["ciphertext_b64"] = serde_json::Value::String(chars.into_iter().collect());
        fs::write(&older, serde_json::to_string(&value).unwrap()).unwrap();
        assert!(read_stored(&older, store.password.as_deref()).is_err());
        let universe = revision_universe(&dir, true, &[]);
        assert!(universe.iter().any(|item| item.revision_id == first));
        store
            .save(
                &catalog_named("Third"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        assert_eq!(fs::read_dir(&history).unwrap().flatten().count(), 3);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn save_cancellable_stops_before_the_first_write() {
        let (dir, mut store) = temp_store();
        store
            .save(
                &catalog_named("Base"),
                Language::English,
                Theme::Dark,
                false,
            )
            .unwrap();
        let before = store.revision_id;
        let cancel = std::sync::atomic::AtomicBool::new(true);
        let err = store
            .save_cancellable(
                &catalog_named("Next"),
                Language::English,
                Theme::Dark,
                false,
                Some(&cancel),
            )
            .unwrap_err();
        assert_eq!(err, SAVE_CANCELLED);
        assert_eq!(store.revision_id, before);
        let origin = origin_config_path(&dir, &store.local);
        let loaded = decode_config(&fs::read_to_string(&origin).unwrap()).unwrap();
        assert_eq!(
            loaded.catalog.networks().next().unwrap().data().name,
            "Base"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn unchanged_local_settings_are_not_rewritten_and_the_scan_cache_stays_current() {
        let (dir, mut store) = temp_store();
        store
            .save(&catalog_named("One"), Language::English, Theme::Dark, false)
            .unwrap();
        assert!(store.external_change().is_none());
        let local_file = local_path(&dir, &store.local.machine_id);
        let first_stamp = fs::metadata(&local_file).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        store
            .save(&catalog_named("Two"), Language::English, Theme::Dark, false)
            .unwrap();
        let second_stamp = fs::metadata(&local_file).unwrap().modified().unwrap();
        assert_eq!(
            first_stamp, second_stamp,
            "unchanged local settings are not rewritten"
        );
        assert!(
            store.external_change().is_none(),
            "our own save is not an external change"
        );
        fs::write(dir.join("Lazarus-Peer-00003333.json"), "{").unwrap();
        assert!(
            store.external_change().is_none(),
            "a damaged stray file is not a newer revision"
        );
        fs::write(dir.join("Lazarus-Peer-00003333.json"), "").unwrap();
        fs::remove_file(dir.join("Lazarus-Peer-00003333.json.corrupt")).unwrap();
        let peer = encode_config(lazarus_core::SaveRequest {
            catalog: &catalog_named("Peer"),
            preferences: PreferencesDto::default(),
            workspace_id: store.workspace_id,
            origin_id: Uuid::from_u128(0x3333),
            origin_name: "HP-New",
            parent_ids: &[store.revision_id.unwrap()],
            revision_counter: 3,
            saved_at_unix: 9_999_999_999,
        })
        .unwrap();
        fs::write(dir.join("Lazarus-Peer-00003333.json"), peer).unwrap();
        assert!(store.external_change().is_some());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn adopt_background_keeps_ui_secrets_when_flagged() {
        let (dir, mut store) = temp_store();
        store
            .enable_encryption("correct-horse", "correct-horse")
            .unwrap();
        store.put_secret("cred-1", "account", "alex", "", "synthetic-secret");
        let mut saved = store.clone();
        saved.remove_secret("cred-1");
        store.put_secret("cred-2", "account", "alex", "", "other-secret");
        let mut keep_ui = store.clone();
        keep_ui.adopt_background(&saved, true);
        assert_eq!(keep_ui.secrets.len(), 2);
        store.adopt_background(&saved, false);
        assert!(store.secrets.is_empty());
        let _ = fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
#[path = "storage_08d.rs"]
mod reaudit_08d;

#[cfg(test)]
#[path = "storage_08f.rs"]
mod reaudit_08f;

#[cfg(test)]
#[path = "storage_08h.rs"]
mod reaudit_08h;

#[cfg(test)]
#[path = "storage_08j.rs"]
mod reaudit_08j;
