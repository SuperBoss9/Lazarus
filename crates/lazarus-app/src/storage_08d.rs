//! 08D regression tests for storage, encryption, recovery and multi-head merge.
//! These tests assert the required safe behaviour. They are expected to fail
//! until the corresponding 08D fixes land.

use super::*;
use lazarus_core::{
    Account, ComputerDraft, ConflictChoice, CredentialId, CredentialSource, NetworkDraft,
    PreferencesDto, SaveRequest, SealMeta, SecretRecord, decode_config, encode_config,
    encode_payload, open, seal,
};
use std::path::PathBuf;

struct Lab(PathBuf);

impl Lab {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("lazarus-08d-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        crate::durable::set_fault(None);
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn save(store: &mut Store, catalog: &Catalog) -> Result<(), String> {
    store.save(catalog, Language::English, Theme::Dark, false)
}

fn catalog() -> Catalog {
    let mut catalog = Catalog::default();
    catalog
        .create_network(NetworkDraft {
            name: "Synthetic lab".into(),
            ..Default::default()
        })
        .unwrap();
    catalog
}

fn doc(catalog: &Catalog, workspace: Uuid, origin: Uuid, parents: &[Uuid]) -> String {
    encode_config(SaveRequest {
        catalog,
        preferences: PreferencesDto::default(),
        workspace_id: workspace,
        origin_id: origin,
        origin_name: "Synthetic",
        parent_ids: parents,
        revision_counter: 2,
        saved_at_unix: 1,
    })
    .unwrap()
}

fn enc(text: &str, password: &str, secrets: Vec<SecretRecord>) -> String {
    let decoded = decode_config(text).unwrap();
    seal(
        password,
        &encode_payload(text, secrets).unwrap(),
        &SealMeta {
            workspace_id: decoded.workspace_id.to_string(),
            origin_id: decoded.origin_id.to_string(),
            origin_name: decoded.origin_name,
            revision_id: decoded.revision_id.to_string(),
            parent_ids: decoded.parent_ids.iter().map(ToString::to_string).collect(),
            revision_counter: decoded.revision_counter,
            saved_at_unix: decoded.saved_at_unix,
        },
    )
    .unwrap()
}

fn origin_enc(store: &Store) -> PathBuf {
    origin_write_path(&store.data_dir, &store.local, true)
}

#[test]
fn three_clean_heads_finish_merge_and_can_save() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    save(&mut store, &base).unwrap();
    let parent = store.revision_id.unwrap();
    for i in 0..3 {
        let mut branch = base.clone();
        branch
            .create_network(NetworkDraft {
                name: format!("Synthetic branch {i}"),
                ..Default::default()
            })
            .unwrap();
        fs::write(
            store.data_dir.join(format!("Lazarus-peer{i}.json")),
            doc(&branch, store.workspace_id, Uuid::new_v4(), &[parent]),
        )
        .unwrap();
    }
    store.load_catalog().unwrap();
    assert_eq!(store.conflict.len(), 3);
    let (merged, conflicts) = store.try_merge_conflict().unwrap();
    assert!(conflicts.is_empty());
    assert!(
        store
            .pending_merge
            .as_ref()
            .is_none_or(|pending| pending.remaining.is_empty()),
        "clean remaining heads must be absorbed automatically"
    );
    save(&mut store, &merged.catalog).expect("merged clean heads must be savable");
    assert_eq!(merged.catalog.networks().count(), 4);
}

#[test]
fn resolved_secret_survives_third_head() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let mut catalog = catalog();
    let network = catalog.networks().next().unwrap().id();
    let key = CredentialId::random();
    let mut computer = ComputerDraft::new("Synthetic PC", network);
    computer.accounts.push(Account::new(
        "Synthetic",
        CredentialSource::PortableVault(key),
    ));
    catalog.create_computer(computer).unwrap();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    store.put_secret(
        &key.to_string(),
        "account",
        "synthetic",
        "",
        "synthetic-base",
    );
    save(&mut store, &catalog).unwrap();
    let parent = store.revision_id.unwrap();
    let mut branches = Vec::new();
    for _ in 0..3 {
        let text = doc(&catalog, store.workspace_id, Uuid::new_v4(), &[parent]);
        branches.push((decode_config(&text).unwrap().revision_id, text));
    }
    branches.sort_by_key(|pair| pair.0);
    for (index, (_, text)) in branches.iter().enumerate() {
        let value = if index == 0 {
            "synthetic-left"
        } else if index == 1 {
            "synthetic-right"
        } else {
            "synthetic-base"
        };
        let secret = SecretRecord {
            id: key.to_string(),
            kind: "account".into(),
            username: "synthetic".into(),
            domain: String::new(),
            secret: value.into(),
        };
        fs::write(
            store.data_dir.join(format!("Lazarus-peer{index}.enc")),
            enc(text, "synthetic-master-1", vec![secret]),
        )
        .unwrap();
    }
    store.load_catalog().unwrap();
    let (_, conflicts) = store.try_merge_conflict().unwrap();
    assert_eq!(conflicts.len(), 1);
    store
        .choose_merge_value(&conflicts[0].id, ConflictChoice::Right)
        .unwrap();
    assert_eq!(store.secrets[0].secret, "synthetic-right");
    if let Some(pending) = &store.pending_merge {
        assert!(
            pending.remaining.is_empty()
                || store
                    .unresolved_conflicts()
                    .iter()
                    .any(|item| item.kind == lazarus_core::ConflictKind::Secret),
            "third head must not silently drop a resolved secret"
        );
    }
}

#[test]
fn enable_keeps_unrecognized_json() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    save(&mut store, &catalog()).unwrap();
    let path = store.data_dir.join("unrecognized.json");
    fs::write(&path, b"{not-a-valid-catalog").unwrap();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    assert!(
        path.exists(),
        "enable must keep JSON that was not converted"
    );
}

#[test]
fn plaintext_named_enc_conflict_is_rejected() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    save(&mut store, &base).unwrap();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    save(&mut store, &base).unwrap();
    let injected = doc(&base, store.workspace_id, Uuid::new_v4(), &[]);
    let id = decode_config(&injected).unwrap().revision_id;
    fs::write(
        store
            .data_dir
            .join("Lazarus-peer.enc.sync-conflict-synthetic"),
        injected,
    )
    .unwrap();
    store.load_catalog().unwrap();
    assert!(
        !store.conflict.iter().any(|item| item.revision_id == id),
        "plaintext must not enter encrypted candidates"
    );
}

#[test]
fn valid_backup_unlocks_damaged_only_current() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let catalog = catalog();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    save(&mut store, &catalog).unwrap();
    let path = origin_enc(&store);
    let text = fs::read_to_string(&path).unwrap();
    fs::write(PathBuf::from(format!("{}.bak", path.display())), &text).unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
    let bytes = value["ciphertext_b64"].as_str().unwrap();
    value["ciphertext_b64"] = format!(
        "{}{}",
        if bytes.starts_with('A') { "B" } else { "A" },
        &bytes[1..]
    )
    .into();
    fs::write(&path, serde_json::to_string(&value).unwrap()).unwrap();
    store.lock();
    let loaded = store
        .unlock("synthetic-master-1")
        .expect("authenticated backup must unlock a damaged primary");
    assert!(loaded.is_some());
}

#[test]
fn post_origin_failure_allows_retry() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let mut catalog = catalog();
    save(&mut store, &catalog).unwrap();
    catalog
        .create_network(NetworkDraft {
            name: "Synthetic update".into(),
            ..Default::default()
        })
        .unwrap();
    crate::durable::set_fault(Some("before-history"));
    assert!(save(&mut store, &catalog).is_err());
    crate::durable::set_fault(None);
    assert!(!store.matches_saved(&catalog, Language::English, Theme::Dark, false));
    save(&mut store, &catalog).expect("retry after history failure must succeed");
    assert!(store.matches_saved(&catalog, Language::English, Theme::Dark, false));
}

#[test]
fn rotation_commit_error_keeps_one_password_and_journal() {
    use std::os::windows::fs::OpenOptionsExt;
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let catalog = catalog();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    save(&mut store, &catalog).unwrap();
    let path = origin_enc(&store);
    let history = fs::read_dir(store.data_dir.join("history"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&history)
        .unwrap();
    assert!(
        store
            .change_password(
                "synthetic-master-1",
                "synthetic-master-2",
                "synthetic-master-2"
            )
            .is_err()
    );
    let current = fs::read_to_string(&path).unwrap();
    let old_ok = open("synthetic-master-1", &current).is_ok();
    let new_ok = open("synthetic-master-2", &current).is_ok();
    assert!(
        old_ok ^ new_ok,
        "origin must open with exactly one master password"
    );
    assert!(
        old_ok,
        "failed rotation must leave the previous password in force"
    );
    drop(held);
    let reopened = Store::open_at(&lab.0);
    assert!(
        crate::durable::journal_path(&store.local_dir).exists()
            || open(
                "synthetic-master-1",
                &fs::read_to_string(origin_enc(&reopened)).unwrap()
            )
            .is_ok(),
        "restart must recover or keep a recoverable journal"
    );
}

#[test]
fn crash_lock_does_not_block_restart() {
    let lab = Lab::new();
    let store = Store::open_at(&lab.0);
    fs::write(store.local_dir.join("write.lock"), b"4294967294\n").unwrap();
    let mut reopened = Store::open_at(&lab.0);
    save(&mut reopened, &catalog()).expect("stale crash lock must not block save");
}

#[test]
fn readonly_save_reports_error() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let catalog = catalog();
    store.writable = false;
    assert!(save(&mut store, &catalog).is_err());
    assert!(store.revision_id.is_none());
}

#[test]
fn failed_save_keeps_dirty_indicator() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let mut catalog = catalog();
    save(&mut store, &catalog).unwrap();
    catalog
        .create_network(NetworkDraft {
            name: "Unsaved".into(),
            ..Default::default()
        })
        .unwrap();
    store.writable = false;
    assert!(save(&mut store, &catalog).is_err());
    assert!(!store.matches_saved(&catalog, Language::English, Theme::Dark, false));
}
