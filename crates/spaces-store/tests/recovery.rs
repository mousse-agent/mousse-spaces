use rusqlite::{params, Connection, OpenFlags};
use spaces_store::{Error, Service, SoftwareKey};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{self, Command},
};

const CHILD_MODE: &str = "SPACES_TEST_CRASH_MODE";
const CRASH_EXIT: i32 = 73;
const SUFFIXES: [&str; 4] = ["", "-journal", "-wal", "-shm"];

// Only the subprocess exits here. Leave SQLite's transaction and file handles
// open so the OS closes them without rollback, checkpoint or destructor cleanup.
fn interrupt_writer(mode: &str) -> ! {
    let db =
        Connection::open_with_flags("space.sqlite", OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    let pragma = match mode {
        "delete" => "PRAGMA journal_mode=DELETE",
        "wal" => "PRAGMA journal_mode=WAL",
        _ => panic!("unexpected journal mode"),
    };
    let actual: String = db.query_row(pragma, [], |r| r.get(0)).unwrap();
    assert_eq!(actual, mode);
    db.execute_batch("PRAGMA synchronous=FULL; PRAGMA cache_size=3;")
        .unwrap();
    if mode == "wal" {
        db.execute("UPDATE space SET name='Committed'", []).unwrap();
    }
    db.execute_batch(
        "BEGIN IMMEDIATE;
         UPDATE space SET name='Uncommitted', id=zeroblob(16);
         CREATE TABLE scratch(x BLOB);
         INSERT INTO scratch VALUES(zeroblob(524288));",
    )
    .unwrap();
    process::exit(CRASH_EXIT);
}

fn paths(db: &Path) -> [PathBuf; 4] {
    SUFFIXES.map(|suffix| {
        let mut path = db.as_os_str().to_owned();
        path.push(suffix);
        path.into()
    })
}

type Image = [Option<Vec<u8>>; 4];

fn snapshot(db: &Path) -> Image {
    paths(db).map(|file| file.try_exists().unwrap().then(|| fs::read(file).unwrap()))
}

fn install(db: &Path, image: &Image) {
    for (path, bytes) in paths(db).into_iter().zip(image) {
        match bytes {
            Some(data) => fs::write(path, data).unwrap(),
            None if path.try_exists().unwrap() => fs::remove_file(path).unwrap(),
            None => {}
        }
    }
}

fn no_staging(db: &Path) {
    for entry in fs::read_dir(db.parent().unwrap()).unwrap() {
        assert!(!entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".recovery-"));
    }
}

fn unchanged(db: &Path, image: &Image) {
    assert!(
        &snapshot(db) == image,
        "database or sidecars changed on rejection"
    );
    no_staging(db);
}

#[test]
fn orphaned_or_conflicting_sidecars_block_catalog_open() {
    let tmp = tempfile::tempdir().unwrap();
    let catalog = tmp.path().join("catalog.sqlite");
    let [_, journal, wal, _] = paths(&catalog);
    fs::write(&journal, b"orphan").unwrap();
    let orphan = snapshot(&catalog);
    assert!(matches!(Service::open(tmp.path()), Err(Error::Invalid)));
    unchanged(&catalog, &orphan);

    fs::remove_file(&journal).unwrap();
    drop(Service::open(tmp.path()).unwrap());
    fs::write(&journal, b"rollback").unwrap();
    fs::write(&wal, b"wal").unwrap();
    let mixed = snapshot(&catalog);
    assert!(matches!(Service::open(tmp.path()), Err(Error::Invalid)));
    unchanged(&catalog, &mixed);
}

#[test]
fn recovery_checks_the_committed_image_before_touching_the_original() {
    if let Ok(mode) = env::var(CHILD_MODE) {
        interrupt_writer(&mode);
    }
    for mode in ["delete", "wal"] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("private #1%20");
        fs::create_dir(&root).unwrap();
        let key = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let mut service = Service::open(&root).unwrap();
        let a = service.create(&key, [1; 16], "Alpha", "Mina").unwrap();
        let b = service.create(&key, [2; 16], "Beta", "Mina").unwrap();
        drop(service);

        let file = |id| {
            root.join("spaces")
                .join(hex::encode(id))
                .join("space.sqlite")
        };
        let source = file(a.group);
        let wrong = file(b.group);
        let catalog = root.join("catalog.sqlite");
        let status = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "recovery_checks_the_committed_image_before_touching_the_original",
            ])
            .current_dir(source.parent().unwrap())
            .env(CHILD_MODE, mode)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(CRASH_EXIT));
        let interrupted = snapshot(&source);
        if mode == "delete" {
            let journal = interrupted[1].as_ref().unwrap();
            assert!(journal.len() > 512);
            assert_ne!(&journal[..8], &[0; 8]);
        } else {
            assert!(interrupted[2].as_ref().unwrap().len() > 32);
        }

        let original_catalog = snapshot(&catalog);
        install(&catalog, &interrupted);
        assert!(matches!(Service::open(&root), Err(Error::Invalid)));
        unchanged(&catalog, &interrupted);
        install(&catalog, &original_catalog);

        let original_b = snapshot(&wrong);
        install(&wrong, &interrupted);
        let mut service = Service::open(&root).unwrap();
        assert!(matches!(
            service.session(b.group, &key),
            Err(Error::Invalid)
        ));
        unchanged(&wrong, &interrupted);
        assert!(matches!(
            service.create(&key, [2; 16], "Beta", "Mina"),
            Err(Error::Invalid)
        ));
        unchanged(&wrong, &interrupted);
        drop(service);

        // A pending reservation must check both the Group and its receipt.
        let db = Connection::open(&catalog).unwrap();
        db.execute("UPDATE groups SET ready=0", []).unwrap();
        db.execute(
            "UPDATE groups SET op=? WHERE id=?",
            params![[3u8; 16], a.group],
        )
        .unwrap();
        drop(db);
        let mut service = Service::open(&root).unwrap();
        assert!(matches!(
            service.create(&key, [2; 16], "Beta", "Mina"),
            Err(Error::Invalid)
        ));
        unchanged(&wrong, &interrupted);
        assert!(matches!(
            service.create(&key, [3; 16], "Alpha", "Mina"),
            Err(Error::Policy(spaces_core::Error::Denied))
        ));
        unchanged(&source, &interrupted);
        drop(service);

        install(&wrong, &original_b);
        install(&catalog, &original_catalog);
        let mut service = Service::open(&root).unwrap();
        let view = service.session(a.group, &key).unwrap().view().unwrap();
        assert_eq!(
            view.people.unwrap().name,
            if mode == "wal" { "Committed" } else { "Alpha" }
        );
        assert_eq!(view.channels[0].id, a.general);
        assert_eq!(service.create(&key, [1; 16], "Alpha", "Mina").unwrap(), a);
        service.session(b.group, &key).unwrap();
        no_staging(&source);
        no_staging(&catalog);
    }
}
