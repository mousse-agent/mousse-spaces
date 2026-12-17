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
        person_ref: [0x70; 32],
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

fn key(n: u8) -> crate::SoftwareKey {
    crate::SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

// The roster reports person refs, bumps seq on every roster change, drops
// removed members and the bots they own.
#[test]
fn roster_follows_membership_and_bots() {
    use spaces_core::Command;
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
    assert_eq!(store.roster(req.space_id).unwrap(), None);
    let grant = |k: &crate::SoftwareKey| ManagedGrant {
        receipt,
        limits: req.limits,
        device: k.public_key(),
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
        person_ref: [0x70; 32],
    };
    let owner = key(5);
    store
        .initialize(grant(&owner), [3; 16], "Team", "Ada")
        .unwrap();
    let first = store.roster(req.space_id).unwrap().unwrap();
    assert_eq!(first.epoch, req.epoch);
    assert_eq!(first.members, vec![([0x70; 32], "owner".to_string())]);
    assert!(first.bots.is_empty());

    let session = |k: &crate::SoftwareKey| crate::Session {
        source: crate::Source::Managed(&store, grant(k)),
        group: req.space_id,
        key: k.public_key(),
    };
    let admin = key(6);
    let admitted = session(&owner)
        .apply(
            [4; 16],
            1,
            Command::Admit {
                display: "Bo".into(),
                key: admin.public_key(),
                admin: true,
            },
        )
        .unwrap();
    // Without a recorded person ref the member is not listed, but seq moved.
    let second = store.roster(req.space_id).unwrap().unwrap();
    assert!(second.seq > first.seq);
    assert_eq!(second.members.len(), 1);
    // Record Bo's person ref as join approval would.
    let path = root
        .join("spaces")
        .join(hex::encode(req.space_id))
        .join("space.sqlite");
    let db = Connection::open(&path).unwrap();
    let member: Id = db
        .query_row(
            "SELECT member_id FROM devices WHERE pub=?",
            [admin.public_key().as_bytes().as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    db.execute(
        "INSERT INTO person_refs VALUES(?,?)",
        params![member, [0x71u8; 32]],
    )
    .unwrap();
    drop(db);
    let bot = key(7);
    session(&admin)
        .apply(
            [5; 16],
            admitted.revision,
            Command::RegisterBot {
                name: "helper".into(),
                key: bot.public_key(),
            },
        )
        .unwrap();
    let third = store.roster(req.space_id).unwrap().unwrap();
    assert!(third.seq > second.seq);
    assert_eq!(third.members.len(), 2);
    assert!(third.members.contains(&([0x71; 32], "admin".to_string())));
    assert_eq!(
        third.bots,
        vec![(bot.public_key().as_bytes().to_vec(), [0x71; 32])]
    );

    // Whatever pass it holds, a bot key gets only a bot session.
    assert!(store.authorized(grant(&bot)).is_err());
    assert!(store.bot(grant(&bot)).is_ok());
    assert!(store.bot(grant(&owner)).is_err());

    // A bot the owner registers for Bo joins the roster only once Bo approves.
    let assigned = key(8);
    let pending = session(&owner)
        .apply(
            [7; 16],
            admitted.revision + 1,
            Command::RegisterBotFor {
                name: "assigned".into(),
                key: assigned.public_key(),
                owner: member,
            },
        )
        .unwrap();
    assert_eq!(
        store.roster(req.space_id).unwrap().unwrap().bots,
        third.bots
    );
    let before = store.roster(req.space_id).unwrap().unwrap().seq;
    session(&admin)
        .apply([8; 16], pending.revision, Command::ApproveBot(pending.id))
        .unwrap();
    let approved = store.roster(req.space_id).unwrap().unwrap();
    assert!(approved.seq > before);
    assert_eq!(approved.bots.len(), 2);

    // Removing Bo drops Bo and both of Bo's bots.
    session(&owner)
        .apply(
            [6; 16],
            admitted.revision + 3,
            Command::RemoveMember(member),
        )
        .unwrap();
    let fourth = store.roster(req.space_id).unwrap().unwrap();
    assert!(fourth.seq > third.seq);
    assert_eq!(fourth.members, vec![([0x70; 32], "owner".to_string())]);
    assert!(fourth.bots.is_empty());
}

/// Turn a Space file back into its pre-roster schema.
fn strip_roster(root: &Path, space: Id) {
    let path = root
        .join("spaces")
        .join(hex::encode(space))
        .join("space.sqlite");
    let db = Connection::open(path).unwrap();
    let names: Vec<(String, String)> = db
        .prepare(
            "SELECT type,name FROM sqlite_schema WHERE name LIKE 'roster%' OR name='person_refs'",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    for (kind, name) in names.iter().filter(|(k, _)| k == "trigger") {
        db.execute_batch(&format!("DROP {kind} {name}")).unwrap();
    }
    db.execute_batch("DROP TABLE person_refs; DROP TABLE roster_seq;")
        .unwrap();
}

fn upgrade_store(dir: &Path) -> (ManagedStore, std::path::PathBuf) {
    let root = dir.join("volume");
    fs::create_dir(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    (ManagedStore::open(&root).unwrap(), root)
}

// A Space staged before the roster tables existed can still be initialized.
#[test]
fn a_space_staged_before_the_roster_upgrades_on_initialize() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, root) = upgrade_store(dir.path());
    let req = request();
    let receipt = store.stage(req).unwrap();
    strip_roster(&root, req.space_id);
    let owner = key(5);
    let grant = ManagedGrant {
        receipt,
        limits: req.limits,
        device: owner.public_key(),
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
        person_ref: [0x70; 32],
    };
    store.initialize(grant, [3; 16], "Team", "Ada").unwrap();
    let roster = store.roster(req.space_id).unwrap().unwrap();
    assert_eq!(roster.members, vec![([0x70; 32], "owner".to_string())]);
}

// A Space initialized before the roster existed answers, without refs.
#[test]
fn a_space_initialized_before_the_roster_upgrades_on_read() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, root) = upgrade_store(dir.path());
    let req = request();
    let receipt = store.stage(req).unwrap();
    let owner = key(5);
    let grant = ManagedGrant {
        receipt,
        limits: req.limits,
        device: owner.public_key(),
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
        person_ref: [0x70; 32],
    };
    store.initialize(grant, [3; 16], "Team", "Ada").unwrap();
    strip_roster(&root, req.space_id);
    let roster = store.roster(req.space_id).unwrap().unwrap();
    assert!(roster.members.is_empty());
    // Twice is a no-op.
    assert_eq!(store.roster(req.space_id).unwrap().unwrap(), roster);
    // A later removal of a recorded ref bumps seq.
    let path = root
        .join("spaces")
        .join(hex::encode(req.space_id))
        .join("space.sqlite");
    let db = Connection::open(path).unwrap();
    let owner_id: Id = db
        .query_row("SELECT id FROM members", [], |r| r.get(0))
        .unwrap();
    db.execute(
        "INSERT INTO person_refs VALUES(?,?)",
        params![owner_id, [0x70u8; 32]],
    )
    .unwrap();
    let with = store.roster(req.space_id).unwrap().unwrap();
    db.execute("DELETE FROM person_refs", []).unwrap();
    let without = store.roster(req.space_id).unwrap().unwrap();
    assert!(without.seq > with.seq);
}

// A lease that ends while the join prunes leaves the file untouched: the
// cleanup rechecks the grant before it commits.
#[test]
fn join_cleanup_rolls_back_when_the_lease_ends_mid_prune() {
    use std::cell::Cell;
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
    let owner = key(5);
    let grant = ManagedGrant {
        receipt,
        limits: req.limits,
        device: owner.public_key(),
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
        person_ref: [0x70; 32],
    };
    store.initialize(grant, [3; 16], "Team", "Ada").unwrap();
    let mut db = store.assigned(grant).unwrap();
    // An invitation that has already expired: only a committed prune deletes it.
    db.execute(
        "INSERT INTO invites(id,issuer,expires) SELECT ?,id,1 FROM devices LIMIT 1",
        [[9u8; 16]],
    )
    .unwrap();
    let count = |db: &rusqlite::Connection| -> i64 {
        db.query_row("SELECT count(*) FROM invites", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(count(&db), 1);
    // The lease holds when the cleanup starts and is gone before it commits.
    let calls = Cell::new(0);
    let live = || {
        calls.set(calls.get() + 1);
        if calls.get() > 1 {
            Err(Stale.into())
        } else {
            Ok(())
        }
    };
    let now = 1_000;
    assert!(crate::exchange::request_join(
        &mut db,
        key(6).public_key(),
        [8; 16],
        "Jo",
        now,
        Some([0x71; 32]),
        &live,
    )
    .is_err());
    assert_eq!(count(&db), 1);
}
