use spaces_store::{Error, Service, SoftwareKey};
use std::fs;

#[cfg(any(unix, windows))]
#[test]
fn reject_hard_linked_databases_and_sidecars() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("one");
    let other = temp.path().join("two");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&other).unwrap();
    let key = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
    let mut service = Service::open(&root).unwrap();
    let group = service
        .create(&key, [1; 16], "Atlas", "Mina")
        .unwrap()
        .group;
    drop(service);

    let alias = other.join("catalog.sqlite");
    fs::hard_link(root.join("catalog.sqlite"), &alias).unwrap();
    assert!(matches!(Service::open(&other), Err(Error::Invalid)));
    assert!(matches!(Service::open(&root), Err(Error::Invalid)));
    fs::remove_file(&alias).unwrap();

    let service = Service::open(&root).unwrap();
    let dir = root.join("spaces").join(hex::encode(group));
    fs::hard_link(dir.join("space.sqlite"), &alias).unwrap();
    assert!(matches!(service.session(group, &key), Err(Error::Invalid)));
    fs::remove_file(&alias).unwrap();

    fs::write(&alias, b"untouched").unwrap();
    for suffix in ["-journal", "-wal", "-shm"] {
        let sidecar = dir.join(format!("space.sqlite{suffix}"));
        fs::hard_link(&alias, &sidecar).unwrap();
        assert!(matches!(service.session(group, &key), Err(Error::Invalid)));
        assert_eq!(fs::read(&alias).unwrap(), b"untouched");
        fs::remove_file(sidecar).unwrap();
    }
    service.session(group, &key).unwrap();
}

#[test]
fn misplaced_rollback_files_keep_their_bytes_and_journal_mode() {
    let root = tempfile::tempdir().unwrap();
    let key = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
    let mut service = Service::open(root.path()).unwrap();
    let a = service.create(&key, [1; 16], "Atlas", "Mina").unwrap();
    let b = service.create(&key, [2; 16], "Other", "Mina").unwrap();
    drop(service);

    let file = |id| {
        root.path()
            .join("spaces")
            .join(hex::encode(id))
            .join("space.sqlite")
    };
    let source = file(a.group);
    let db = rusqlite::Connection::open(&source).unwrap();
    let mode: String = db
        .query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
    drop(db);
    let original = fs::read(&source).unwrap();
    let unchanged = |path: &std::path::Path| {
        assert_eq!(fs::read(path).unwrap(), original);
        let db = rusqlite::Connection::open(path).unwrap();
        let mode: String = db
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "delete");
    };

    fs::copy(&source, file(b.group)).unwrap();
    let mut service = Service::open(root.path()).unwrap();
    assert!(matches!(
        service.session(b.group, &key),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        service.create(&key, [2; 16], "Other", "Mina"),
        Err(Error::Invalid)
    ));
    drop(service);
    unchanged(&file(b.group));

    let catalog = root.path().join("catalog.sqlite");
    fs::copy(&source, &catalog).unwrap();
    assert!(matches!(Service::open(root.path()), Err(Error::Invalid)));
    unchanged(&catalog);
}

#[test]
fn restart_and_file_binding() {
    let root = tempfile::tempdir().unwrap();
    let key = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
    let mut service = Service::open(root.path()).unwrap();
    assert!(Service::open(root.path()).is_err());
    let first = service.create(&key, [1; 16], "Atlas", "Mina").unwrap();
    let second = service.create(&key, [2; 16], "Atlas", "Mina").unwrap();
    assert_ne!(first.group, second.group);
    assert_ne!(first.owner, second.owner);
    assert_ne!(first.general, second.general);
    drop(service);

    let mut service = Service::open(root.path()).unwrap();
    assert_eq!(
        first,
        service.create(&key, [1; 16], "Atlas", "Mina").unwrap()
    );
    assert!(service.create(&key, [1; 16], "Other", "Mina").is_err());
    assert!(service.session([0; 16], &key).is_err());
    assert!(!root.path().join("spaces").join("0".repeat(32)).exists());
    drop(service);

    let file = |id| {
        root.path()
            .join("spaces")
            .join(hex::encode(id))
            .join("space.sqlite")
    };
    let tmp = root.path().join("swap");
    std::fs::rename(file(first.group), &tmp).unwrap();
    std::fs::rename(file(second.group), file(first.group)).unwrap();
    std::fs::rename(tmp, file(second.group)).unwrap();
    let service = Service::open(root.path()).unwrap();
    assert!(service.session(first.group, &key).is_err());
    assert!(service.session(second.group, &key).is_err());
}
