//! 08J regressions for H-1, H-2 and H-4.

use super::*;
use lazarus_core::{ComputerDraft, NetworkCopy, NetworkDraft};
use std::path::PathBuf;

struct Lab(PathBuf);

impl Lab {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("lazarus-08j-{}", Uuid::new_v4()));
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

fn origin_enc(store: &Store) -> PathBuf {
    origin_write_path(&store.data_dir, &store.local, true)
}

fn backup_of(path: &Path) -> PathBuf {
    backup_path(path)
}

fn damage_envelope(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x5a;
    fs::write(path, bytes).unwrap();
}

fn encrypted_with_foreign(lab: &Lab) -> (Store, Catalog) {
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    save(&mut store, &base).unwrap();
    fs::write(
        store.data_dir.join("Lazarus-zz.enc.sync-conflict-1"),
        b"synthetic-plaintext",
    )
    .unwrap();
    store.load_catalog();
    (store, base)
}

#[test]
fn h1_quarantine_keeps_unsaved_added_network_until_save_and_reload() {
    let lab = Lab::new();
    let (mut store, base) = encrypted_with_foreign(&lab);
    let mut working = base.clone();
    let added = working
        .create_network(NetworkDraft {
            name: "Synthetic draft".into(),
            ..Default::default()
        })
        .unwrap();
    assert!(
        save(&mut store, &working)
            .unwrap_err()
            .contains("Unconfirmed")
    );

    store.quarantine_foreign_files().unwrap();
    assert!(working.network(added).is_ok());
    assert!(!store.matches_saved(&working, Language::English, Theme::Dark, false));

    save(&mut store, &working).expect("save after quarantine");
    drop(store);

    let mut reopened = Store::open_at(&lab.0);
    let loaded = reopened.unlock("synthetic-master-1").unwrap().unwrap();
    assert!(
        loaded
            .catalog
            .networks()
            .any(|network| network.data().name == "Synthetic draft")
    );
}

#[test]
fn h1_quarantine_keeps_duplicated_network() {
    let lab = Lab::new();
    let (mut store, base) = encrypted_with_foreign(&lab);
    let source = base.networks().next().unwrap().id();
    let mut working = base.clone();
    let map = working
        .duplicate_network(
            source,
            NetworkCopy {
                name: "Synthetic copy".into(),
                include_computers: true,
                credentials: Default::default(),
            },
        )
        .unwrap();
    let copy = map.networks[&source];
    assert!(save(&mut store, &working).is_err());
    store.quarantine_foreign_files().unwrap();
    assert_eq!(working.network(copy).unwrap().data().name, "Synthetic copy");
    save(&mut store, &working).unwrap();
    drop(store);

    let mut reopened = Store::open_at(&lab.0);
    let loaded = reopened.unlock("synthetic-master-1").unwrap().unwrap();
    assert!(
        loaded
            .catalog
            .networks()
            .any(|network| network.data().name == "Synthetic copy")
    );
}

#[test]
fn h1_quarantine_keeps_edited_computer() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let mut base = catalog();
    let network = base.networks().next().unwrap().id();
    let computer = base
        .create_computer(ComputerDraft::new("Synthetic host", network))
        .unwrap();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    save(&mut store, &base).unwrap();
    fs::write(
        store.data_dir.join("Lazarus-zz.enc.sync-conflict-1"),
        b"synthetic-plaintext",
    )
    .unwrap();
    store.load_catalog();

    let mut working = base.clone();
    let mut draft = working.computer(computer).unwrap().data().clone();
    draft.name = "Synthetic edited".into();
    working.update_computer(computer, draft).unwrap();
    store.quarantine_foreign_files().unwrap();
    assert_eq!(
        working.computer(computer).unwrap().data().name,
        "Synthetic edited"
    );
    assert!(working.network(network).is_ok());
}

#[test]
fn h1_quarantine_does_not_reload_or_drop_unsaved_secrets() {
    let lab = Lab::new();
    let (mut store, base) = encrypted_with_foreign(&lab);
    store.put_secret(
        "cred-08j",
        "account",
        "alex",
        "EXAMPLE",
        "synthetic-secret-08j",
    );
    assert!(!store.matches_saved(&base, Language::English, Theme::Dark, false));
    store.quarantine_foreign_files().unwrap();
    assert_eq!(store.secrets.len(), 1);
    assert_eq!(store.secrets[0].secret, "synthetic-secret-08j");
    assert!(!store.matches_saved(&base, Language::English, Theme::Dark, false));
}

#[test]
fn h1_quarantine_move_failure_keeps_working_state() {
    let lab = Lab::new();
    let (mut store, base) = encrypted_with_foreign(&lab);
    store.put_secret(
        "cred-08j",
        "account",
        "alex",
        "EXAMPLE",
        "synthetic-secret-08j",
    );
    fs::write(store.local_dir.join("quarantine"), b"not-a-directory").unwrap();
    let err = store.quarantine_foreign_files().unwrap_err();
    assert!(!err.is_empty());
    assert!(
        store
            .data_dir
            .join("Lazarus-zz.enc.sync-conflict-1")
            .exists()
    );
    assert_eq!(store.secrets[0].secret, "synthetic-secret-08j");
    assert!(!store.foreign_files.is_empty());
    let _ = base;
}

#[test]
fn h1_quarantine_keeps_unsaved_work_when_another_instance_writes() {
    let lab = Lab::new();
    let (mut first, base) = encrypted_with_foreign(&lab);
    let mut working = base.clone();
    working
        .create_network(NetworkDraft {
            name: "Synthetic local draft".into(),
            ..Default::default()
        })
        .unwrap();
    first.quarantine_foreign_files().unwrap();

    let mut second = Store::open_at(&lab.0);
    second.unlock("synthetic-master-1").unwrap();
    let mut remote = base.clone();
    remote
        .create_network(NetworkDraft {
            name: "Synthetic remote".into(),
            ..Default::default()
        })
        .unwrap();
    save(&mut second, &remote).unwrap();
    drop(second);

    let err = save(&mut first, &working).unwrap_err();
    assert!(
        err.contains("newer") || err.contains("conflicting") || err.contains("Unsaved work"),
        "{err}"
    );
    assert!(
        working
            .networks()
            .any(|network| network.data().name == "Synthetic local draft")
    );
}

#[test]
fn h1_saved_changes_survive_restart() {
    let lab = Lab::new();
    let (mut store, base) = encrypted_with_foreign(&lab);
    store.quarantine_foreign_files().unwrap();
    let mut working = base.clone();
    working
        .create_network(NetworkDraft {
            name: "Synthetic saved".into(),
            ..Default::default()
        })
        .unwrap();
    save(&mut store, &working).unwrap();
    drop(store);

    let mut reopened = Store::open_at(&lab.0);
    let loaded = reopened.unlock("synthetic-master-1").unwrap().unwrap();
    assert!(
        loaded
            .catalog
            .networks()
            .any(|network| network.data().name == "Synthetic saved")
    );
    assert!(reopened.foreign_files.is_empty());
}

#[test]
fn h2_external_change_distinguishes_foreign_conflict_damage_and_newer_revision() {
    let lab = Lab::new();
    let (mut store, _) = encrypted_with_foreign(&lab);
    let foreign = store.external_change().expect("foreign file");
    assert!(foreign.contains("Unconfirmed"), "{foreign}");
    assert!(!foreign.contains("newer configuration"), "{foreign}");

    store.quarantine_foreign_files().unwrap();
    assert!(store.external_change().is_none());

    let origin = origin_enc(&store);
    let bytes = fs::read(&origin).unwrap();
    let mut other = Store::open_at(&lab.0);
    other.unlock("synthetic-master-1").unwrap();
    let mut remote = catalog();
    remote
        .create_network(NetworkDraft {
            name: "Synthetic remote".into(),
            ..Default::default()
        })
        .unwrap();
    save(&mut other, &remote).unwrap();
    drop(other);
    let newer = store.external_change().expect("newer revision");
    assert!(
        newer.contains("newer") || newer.contains("conflicting"),
        "{newer}"
    );

    fs::write(&origin, b"damaged-envelope").unwrap();
    let damaged = store.external_change().expect("damaged");
    assert!(
        damaged.contains("authenticated")
            || damaged.contains("Unconfirmed")
            || damaged.contains("newer")
            || damaged.contains("conflicting"),
        "{damaged}"
    );
    let _ = bytes;
}

#[test]
fn h4_backup_recovery_reports_source_revision_and_date() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    save(&mut store, &base).unwrap();
    let mut next = base.clone();
    next.create_network(NetworkDraft {
        name: "Synthetic lab two".into(),
        ..Default::default()
    })
    .unwrap();
    save(&mut store, &next).unwrap();
    let origin = origin_enc(&store);
    let backup = backup_of(&origin);
    assert!(backup.exists());
    damage_envelope(&origin);
    let damaged = fs::read(&origin).unwrap();
    drop(store);

    let mut reopened = Store::open_at(&lab.0);
    let loaded = reopened
        .unlock("synthetic-master-1")
        .unwrap()
        .expect("backup catalog");
    let notice = reopened.recovery.clone().expect("recovery notice");
    assert_eq!(notice.source, RecoverySource::Backup);
    assert_eq!(notice.revision_id, loaded.revision_id);
    assert!(notice.saved_at_unix > 0);
    let message = format_recovery_message(&notice);
    assert!(message.contains("backup copy"), "{message}");
    assert!(
        message.contains(&notice.revision_id.to_string()),
        "{message}"
    );
    assert!(message.contains("UTC"), "{message}");
    assert!(
        message.contains("Newer unsaved data may be missing"),
        "{message}"
    );
    assert!(
        message.contains("not written back automatically"),
        "{message}"
    );
    assert_eq!(fs::read(&origin).unwrap(), damaged);
    let save_err = save(&mut reopened, &next).unwrap_err();
    assert!(
        save_err.contains("left unchanged") || save_err.contains("authenticated"),
        "{save_err}"
    );
    assert_eq!(fs::read(&origin).unwrap(), damaged);
}

#[test]
fn h4_history_recovery_reports_history_source() {
    let lab = Lab::new();
    let mut store = Store::open_at(&lab.0);
    let base = catalog();
    store
        .enable_encryption("synthetic-master-1", "synthetic-master-1")
        .unwrap();
    save(&mut store, &base).unwrap();
    let mut next = base.clone();
    next.create_network(NetworkDraft {
        name: "Synthetic lab two".into(),
        ..Default::default()
    })
    .unwrap();
    save(&mut store, &next).unwrap();
    let origin = origin_enc(&store);
    let backup = backup_of(&origin);
    damage_envelope(&origin);
    if backup.exists() {
        damage_envelope(&backup);
    }
    drop(store);

    let mut reopened = Store::open_at(&lab.0);
    let loaded = reopened
        .unlock("synthetic-master-1")
        .expect("history unlock")
        .expect("history catalog");
    let notice = reopened.recovery.clone().expect("history recovery");
    assert_eq!(notice.source, RecoverySource::History);
    assert_eq!(notice.revision_id, loaded.revision_id);
    let message = format_recovery_message(&notice);
    assert!(message.contains("history revision"), "{message}");
    assert!(origin.exists());
}
