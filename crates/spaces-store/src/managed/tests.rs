use super::*;
use spaces_core::Error::{Conflict, Stale};
use std::{
    env, fs,
    process::{self, Command},
};

fn request() -> StageRequest {
    StageRequest {
        space_id: [7; 16],
        epoch: 12,
        job_id: [8; 16],
        limits: GroupLimits {
            version: 1,
            max_people: 4,
            max_bytes: 4096,
            read_only: false,
        },
    }
}

fn state(store: &ManagedStore) -> (Id, bool) {
    store
        .catalog
        .query_row("SELECT handle, complete FROM stages", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap()
}

// Only the child exits, leaving the catalog open and bypassing SQLite teardown.
// Its working directory and the crash point are private to this test.
#[test]
fn interrupted_stage() {
    let req = request();
    let control = Path::new("managed-stage-crash-point");
    if control.is_file() {
        let point = fs::read_to_string(control).unwrap();
        let root = env::current_dir().unwrap().join("volume");
        fs::create_dir(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut store = ManagedStore::open(root).unwrap();
        let mut barriers = ["reservation", "file", "directory"].into_iter();
        store
            .stage_with_sync(req, |path| {
                if barriers.next() == Some(point.as_str()) {
                    process::exit(73);
                }
                files::sync_directory(path)
            })
            .unwrap();
        assert_eq!(point, "reply");
        process::exit(73);
    }

    for point in ["reservation", "file", "directory", "reply"] {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join(control), point).unwrap();
        let root = tmp.path().join("volume");
        let status = Command::new(env::current_exe().unwrap())
            .args(["--exact", "managed::tests::interrupted_stage"])
            .current_dir(tmp.path())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(73));
        let mut store = ManagedStore::open(&root).unwrap();
        let (handle, complete) = state(&store);
        assert_eq!(complete, point == "reply");
        let spaces = root.join("spaces");
        let dir = spaces.join(hex::encode(req.space_id));
        assert_eq!(dir.join("space.sqlite").exists(), point != "reservation");
        assert!(matches!(
            store.stage(StageRequest { epoch: 11, ..req }),
            Err(Error::Policy(Stale))
        ));
        assert!(matches!(
            store.stage(StageRequest {
                job_id: [9; 16],
                ..req
            }),
            Err(Error::Policy(Conflict))
        ));
        let mut syncs = Vec::new();
        let receipt = store
            .stage_with_sync(req, |path| {
                syncs.push(path.to_owned());
                files::sync_directory(path)
            })
            .unwrap();
        if complete {
            assert!(syncs.is_empty());
        } else {
            assert_eq!(syncs, [root.clone(), dir, spaces]);
        }
        assert_eq!(handle, receipt.handle);
        assert_eq!(state(&store), (handle, true));
        drop(store);
        assert_eq!(
            ManagedStore::open(root).unwrap().stage(req).unwrap(),
            receipt
        );
    }
}

// `initialization` reports only what finished: commit, flush and the record.
#[test]
fn initialization_waits_for_recorded_finalization() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("volume");
    fs::create_dir(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut store = ManagedStore::open(&root).unwrap();
    let req = request();
    let receipt = store.stage(req).unwrap();
    assert_eq!(store.initialization(req.space_id).unwrap(), None);
    let device = crate::SoftwareKey::from_secret_bytes(&[5; 32]).unwrap();
    let grant = ManagedGrant {
        receipt,
        limits: req.limits,
        device: device.public_key(),
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
    };
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let created = store.initialize(grant, [3; 16], "Team", "Ada").unwrap();
    let init = store.initialization(req.space_id).unwrap().unwrap();
    let after = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    assert!((before..=after).contains(&init.initialized_at));
    // A retry keeps the original time.
    std::thread::sleep(std::time::Duration::from_millis(5));
    store.initialize(grant, [3; 16], "Team", "Ada").unwrap();
    let again = store.initialization(req.space_id).unwrap().unwrap();
    assert_eq!(again.initialized_at, init.initialized_at);
    assert_eq!((init.op, init.general), ([3; 16], created.general));
    assert_eq!(init.device, device.public_key().as_bytes().to_vec());
    // Committed but finalization not recorded: still only staged.
    store
        .catalog
        .execute("DELETE FROM initialized", [])
        .unwrap();
    assert_eq!(store.initialization(req.space_id).unwrap(), None);
    // A retry finishes finalization and records it.
    store.initialize(grant, [3; 16], "Team", "Ada").unwrap();
    assert!(store.initialization(req.space_id).unwrap().is_some());
}
