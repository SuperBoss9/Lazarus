//! 08H regressions for G-1, G-2 and confirmed observations O-1, O-2, O-3.

use super::*;
use lazarus_core::NetworkDraft;
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;

struct Lab(PathBuf);

impl Lab {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("lazarus-08h-{}", Uuid::new_v4()));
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

fn grow(catalog: &Catalog) -> Catalog {
    let mut next = catalog.clone();
    next.create_network(NetworkDraft {
        name: "Synthetic lab two".into(),
        ..Default::default()
    })
    .unwrap();
    next
}

fn origin_enc(store: &Store) -> PathBuf {
    origin_write_path(&store.data_dir, &store.local, true)
}

fn encrypted_ready(lab: &Lab) -> (Store, Catalog) {
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    save(&mut store, &base).unwrap();
    save(&mut store, &grow(&base)).unwrap();
    (store, grow(&base))
}

fn damage_envelope(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x5a;
    fs::write(path, bytes).unwrap();
}

#[test]
fn envelope_damage_unlocks_from_authenticated_backup() {
    let lab = Lab::new();
    let (store, catalog) = encrypted_ready(&lab);
    let origin = origin_enc(&store);
    let backup = backup_path(&origin);
    assert!(backup.exists());
    damage_envelope(&origin);
    let damaged = fs::read(&origin).unwrap();
    drop(store);

    let mut reopened = Store::open_at(&lab.0);
    let wrong = reopened.unlock("synthetic-wrong-password");
    assert_eq!(wrong.unwrap_err(), "Wrong master password.");
    assert_eq!(fs::read(&origin).unwrap(), damaged);
    assert!(backup.exists());

    let loaded = reopened
        .unlock("synthetic-master-1")
        .expect("a valid backup must unlock a damaged envelope")
        .expect("catalog");
    assert_eq!(
        loaded.catalog.networks().count(),
        1,
        "the authenticated backup is the previous revision"
    );
    assert!(origin.exists(), "the damaged original must be kept");
    assert_eq!(fs::read(&origin).unwrap(), damaged);
    assert!(backup.exists());
    assert!(reopened.foreign_files.is_empty());
    let save_err = save(&mut reopened, &grow(&catalog)).unwrap_err();
    assert!(
        save_err.contains("left unchanged") || save_err.contains("authenticated"),
        "{save_err}"
    );
}

#[test]
fn envelope_damage_without_backup_is_not_a_wrong_password() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    save(&mut store, &base).unwrap();
    let origin = origin_enc(&store);
    let backup = backup_path(&origin);
    if backup.exists() {
        fs::remove_file(&backup).unwrap();
    }
    damage_envelope(&origin);
    let history = store.data_dir.join("history");
    if history.is_dir() {
        for entry in fs::read_dir(&history).unwrap().flatten() {
            damage_envelope(&entry.path());
        }
    }
    drop(store);

    let mut reopened = Store::open_at(&lab.0);
    let err = reopened.unlock("synthetic-master-1").unwrap_err();
    assert!(
        err.contains("damaged"),
        "envelope damage must not be reported as a wrong password: {err}"
    );
    assert!(origin.exists());
}

#[test]
fn envelope_damage_without_bak_loads_authenticated_history() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    save(&mut store, &base).unwrap();
    let origin = origin_enc(&store);
    let backup = backup_path(&origin);
    if backup.exists() {
        fs::remove_file(&backup).unwrap();
    }
    damage_envelope(&origin);
    drop(store);

    let mut reopened = Store::open_at(&lab.0);
    let loaded = reopened
        .unlock("synthetic-master-1")
        .expect("authenticated history must unlock")
        .expect("catalog from history");
    assert_eq!(loaded.catalog.networks().count(), 1);
    assert!(origin.exists());
}

#[test]
fn damaged_backup_does_not_unlock_or_use_plaintext() {
    let lab = Lab::new();
    let (store, _) = encrypted_ready(&lab);
    let origin = origin_enc(&store);
    let backup = backup_path(&origin);
    damage_envelope(&origin);
    damage_envelope(&backup);
    let history = store.data_dir.join("history");
    if history.is_dir() {
        for entry in fs::read_dir(&history).unwrap().flatten() {
            if entry.path().is_file() {
                damage_envelope(&entry.path());
            }
        }
    }
    drop(store);

    let mut reopened = Store::open_at(&lab.0);
    assert!(reopened.unlock("synthetic-master-1").is_err());
    assert!(reopened.locked);
    assert!(origin.exists());
    assert!(backup.exists());
}

#[test]
fn quarantine_keeps_same_name_revisions_under_unique_paths() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    save(&mut store, &base).unwrap();
    let name = "Lazarus-zz.enc.sync-conflict-1";
    fs::write(store.data_dir.join(name), b"synthetic-first-revision").unwrap();
    store.load_catalog();
    store.quarantine_foreign_files().unwrap();
    let first = store.local_dir.join("quarantine").join(name);
    assert_eq!(fs::read(&first).unwrap(), b"synthetic-first-revision");
    assert_eq!(store.last_quarantine_paths.len(), 1);

    fs::write(store.data_dir.join(name), b"synthetic-second-revision").unwrap();
    store.load_catalog();
    store.quarantine_foreign_files().unwrap();
    assert_eq!(fs::read(&first).unwrap(), b"synthetic-first-revision");
    let second = store
        .last_quarantine_paths
        .first()
        .map(PathBuf::from)
        .expect("second destination");
    assert_ne!(second, first);
    assert_eq!(fs::read(&second).unwrap(), b"synthetic-second-revision");
    assert!(
        store.status.contains(&second.display().to_string()),
        "{}",
        store.status
    );
}

#[test]
fn concurrent_quarantine_does_not_drop_either_revision() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    save(&mut store, &base).unwrap();
    drop(store);

    let root = lab.0.clone();
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for (index, bytes) in [
        b"synthetic-concurrent-a".as_slice(),
        b"synthetic-concurrent-b".as_slice(),
    ]
    .into_iter()
    .enumerate()
    {
        let root = root.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let name = format!("Lazarus-zz.enc.sync-conflict-{index}");
            let mut store = Store::open_at(&root);
            let _ = store.unlock("synthetic-master-1");
            fs::write(store.data_dir.join(&name), bytes).unwrap();
            store.load_catalog();
            barrier.wait();
            let _ = store.quarantine_foreign_files();
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    let quarantine = root
        .join("local")
        .join(crate::shell::machine_file_stem(
            &crate::shell::current_machine_id(),
        ))
        .join("quarantine");
    let mut found = Vec::new();
    if quarantine.is_dir() {
        for entry in fs::read_dir(&quarantine).unwrap().flatten() {
            found.push(fs::read(entry.path()).unwrap());
        }
    }
    assert!(
        found.iter().any(|item| item == b"synthetic-concurrent-a")
            || root
                .join("config")
                .join("Lazarus-zz.enc.sync-conflict-0")
                .exists(),
        "first concurrent revision must remain on disk"
    );
    assert!(
        found.iter().any(|item| item == b"synthetic-concurrent-b")
            || root
                .join("config")
                .join("Lazarus-zz.enc.sync-conflict-1")
                .exists(),
        "second concurrent revision must remain on disk"
    );
}

#[test]
fn quarantine_refuses_when_another_writer_holds_the_lock() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    save(&mut store, &base).unwrap();
    let name = "Lazarus-zz.enc.sync-conflict-1";
    fs::write(store.data_dir.join(name), b"synthetic-locked").unwrap();
    store.load_catalog();
    let live = crate::durable::WriteLock::acquire(&store.local_dir).unwrap();
    let err = store.quarantine_foreign_files().unwrap_err();
    assert!(err.contains("Another Lazarus instance"), "{err}");
    assert!(store.data_dir.join(name).exists());
    drop(live);
}

#[test]
fn rotation_refuses_a_damaged_origin_envelope() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    save(&mut store, &base).unwrap();
    let origin = origin_enc(&store);
    fs::write(&origin, b"not-a-sealed-container").unwrap();
    let err = store
        .change_password(
            "synthetic-master-1",
            "synthetic-master-2",
            "synthetic-master-2",
        )
        .unwrap_err();
    assert!(
        err.contains("could not be opened") || err.contains("Wrong") || err.contains("sealed"),
        "{err}"
    );
    assert_eq!(fs::read(&origin).unwrap(), b"not-a-sealed-container");
}

#[test]
fn recovery_does_not_delete_unowned_temp_names() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    save(&mut store, &base).unwrap();
    let owned = store.data_dir.join(format!(
        "{}.{}.tmp",
        origin_file_name(&store.local),
        "0123456789abcdef0123456789abcdef"
    ));
    let unowned = store
        .data_dir
        .join("notes.0123456789abcdef0123456789abcdef.tmp");
    fs::write(&owned, b"owned-temp").unwrap();
    fs::write(&unowned, b"keep-me").unwrap();
    drop(store);
    let reopened = Store::open_at(&lab.0);
    assert!(
        !owned.exists(),
        "Lazarus atomic temps are cleaned under recovery"
    );
    assert_eq!(fs::read(&unowned).unwrap(), b"keep-me");
    let _ = reopened;
}

#[test]
fn handmade_enc_tmp_does_not_block_password_rotation() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    save(&mut store, &base).unwrap();
    fs::write(
        store.data_dir.join("Lazarus-handmade.enc.zzz.tmp"),
        b"not-a-revision",
    )
    .unwrap();
    store
        .change_password(
            "synthetic-master-1",
            "synthetic-master-2",
            "synthetic-master-2",
        )
        .expect("a handmade leftover must not block password rotation");
}
