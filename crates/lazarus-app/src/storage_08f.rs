//! 08F regression tests for E1–E4: recovery locking, foreign files, leftover
//! temps and interrupted migration originals.

use super::*;
use lazarus_core::NetworkDraft;
use std::path::PathBuf;

struct Lab(PathBuf);

impl Lab {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("lazarus-08f-{}", Uuid::new_v4()));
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

fn names(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .filter(|entry| entry.path().is_file())
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

#[test]
fn recovery_does_not_touch_a_live_writer_journal() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    save(&mut store, &base).unwrap();
    let originals = store.local_dir.join("migrate-originals");
    fs::create_dir_all(&originals).unwrap();
    for name in names(&store.data_dir) {
        if name.starts_with("Lazarus-") && name.ends_with(".json") {
            fs::copy(store.data_dir.join(&name), originals.join(&name)).unwrap();
            let converted = format!("{}.enc", name.trim_end_matches(".json"));
            fs::write(store.data_dir.join(&converted), b"sealed-placeholder").unwrap();
        }
    }
    crate::durable::write_journal(
        &store.local_dir,
        "{\"op\":\"enable\",\"phase\":\"commit\"}\n",
    )
    .unwrap();
    let live = crate::durable::WriteLock::acquire(&store.local_dir).unwrap();
    let before = names(&store.data_dir);
    let reopened = Store::open_at(&lab.0);
    let after = names(&reopened.data_dir);
    assert_eq!(
        before, after,
        "second instance must not roll back a live writer"
    );
    assert!(
        crate::durable::journal_path(&store.local_dir).exists(),
        "journal of a live writer must be kept"
    );
    assert!(!reopened.writable);
    drop(live);
    drop(store);
    let recovered = Store::open_at(&lab.0);
    assert!(
        !crate::durable::journal_path(&recovered.local_dir).exists(),
        "recovery after the writer releases the lock must finish"
    );
}

#[test]
fn crash_recovery_still_runs_after_lock_is_released() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    save(&mut store, &base).unwrap();
    let originals = store.local_dir.join("migrate-originals");
    fs::create_dir_all(&originals).unwrap();
    for name in names(&store.data_dir) {
        if name.starts_with("Lazarus-") && name.ends_with(".json") {
            fs::copy(store.data_dir.join(&name), originals.join(&name)).unwrap();
            fs::remove_file(store.data_dir.join(&name)).unwrap();
            let converted = format!("{}.enc", name.trim_end_matches(".json"));
            fs::write(store.data_dir.join(converted), b"sealed-placeholder").unwrap();
        }
    }
    crate::durable::write_journal(
        &store.local_dir,
        "{\"op\":\"enable\",\"phase\":\"commit\"}\n",
    )
    .unwrap();
    drop(store);
    let mut reopened = Store::open_at(&lab.0);
    let loaded = reopened.load_catalog();
    assert!(!reopened.encrypted);
    assert!(loaded.is_some());
    assert!(
        names(&reopened.data_dir)
            .iter()
            .any(|name| name.ends_with(".json"))
    );
}

#[test]
fn foreign_plaintext_enc_does_not_permanently_block_save() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    save(&mut store, &base).unwrap();
    let bogus = store.data_dir.join("Lazarus-zz.enc.sync-conflict-1");
    fs::write(
        &bogus,
        encode_config(lazarus_core::SaveRequest {
            catalog: &base,
            preferences: lazarus_core::PreferencesDto::default(),
            workspace_id: store.workspace_id,
            origin_id: Uuid::new_v4(),
            origin_name: "Synthetic",
            parent_ids: &[],
            revision_counter: 2,
            saved_at_unix: 1,
        })
        .unwrap(),
    )
    .unwrap();
    store.load_catalog().unwrap();
    assert!(store.writable);
    assert!(
        store
            .foreign_files
            .iter()
            .any(|name| name.contains("sync-conflict")),
        "foreign file must stay visible"
    );
    assert!(save(&mut store, &base).is_err());
    assert!(
        bogus.exists(),
        "foreign file must not be deleted automatically"
    );
    store.quarantine_foreign_files().unwrap();
    assert!(!bogus.exists());
    assert!(
        store
            .local_dir
            .join("quarantine")
            .join("Lazarus-zz.enc.sync-conflict-1")
            .exists()
    );
    let revision_before = store.revision_id;
    let mut updated = base.clone();
    updated
        .create_network(NetworkDraft {
            name: "Synthetic lab two".into(),
            ..Default::default()
        })
        .unwrap();
    save(&mut store, &updated).expect("save must work after the foreign file is moved aside");
    assert_ne!(
        store.revision_id, revision_before,
        "save after quarantine must write a new revision, not take the no-op path"
    );
}

#[test]
fn sealed_revision_that_fails_authentication_still_blocks_writes() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    save(&mut store, &base).unwrap();
    let origin = origin_write_path(&store.data_dir, &store.local, true);
    let mut bytes = fs::read(&origin).unwrap();
    if let Some(last) = bytes.last_mut() {
        *last ^= 0x5a;
    }
    fs::write(&origin, bytes).unwrap();
    let mut reopened = Store::open_at(&lab.0);
    let _ = reopened.unlock("synthetic-master-1");
    assert!(
        reopened.foreign_files.is_empty(),
        "a damaged sealed revision must not be treated as a foreign leftover"
    );
    let mut updated = base.clone();
    updated
        .create_network(NetworkDraft {
            name: "Synthetic lab two".into(),
            ..Default::default()
        })
        .unwrap();
    assert!(
        !reopened.writable || save(&mut reopened, &updated).is_err(),
        "a damaged sealed revision must keep writes fail-closed"
    );
    assert!(origin.exists());
}

#[test]
fn leftover_enc_temp_does_not_block_password_rotation() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    save(&mut store, &base).unwrap();
    let origin = origin_file_name(&store.local).replace(".json", ".enc");
    let leftover = store.data_dir.join(format!(
        "{origin}.{}.tmp",
        "0123456789abcdef0123456789abcdef"
    ));
    fs::write(&leftover, b"{\"partial\":true}").unwrap();
    assert!(store.load_catalog().is_some());
    store
        .change_password(
            "synthetic-master-1",
            "synthetic-master-2",
            "synthetic-master-2",
        )
        .expect("a leftover atomic temp must not block password rotation");
}

#[test]
fn interrupted_migration_does_not_leave_originals() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    save(&mut store, &base).unwrap();
    crate::durable::set_fault(Some("migrate-file"));
    let result = store.enable_encryption("synthetic-master-1", "synthetic-master-1");
    crate::durable::set_fault(None);
    assert!(result.is_err());
    drop(store);
    let mut reopened = Store::open_at(&lab.0);
    assert!(!reopened.local_dir.join("migrate-originals").exists());
    assert!(!reopened.encrypted);
    let loaded = reopened.load_catalog().expect("catalog must survive");
    save(&mut reopened, &loaded.catalog).unwrap();
}
