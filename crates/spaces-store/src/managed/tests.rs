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
        .catalog()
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
        let store = ManagedStore::open(root).unwrap();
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
        // No other test takes a service lock while the child may still hold
        // copies of this process's files (see `files::SPAWNING`).
        let spawning = files::SPAWNING.write().unwrap_or_else(|e| e.into_inner());
        let status = Command::new(env::current_exe().unwrap())
            .args(["--exact", "managed::tests::interrupted_stage"])
            .current_dir(tmp.path())
            .status()
            .unwrap();
        drop(spawning);
        assert_eq!(status.code(), Some(73));
        let store = ManagedStore::open(&root).unwrap();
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

#[test]
fn initialization_wins_against_late_cancellation() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("volume");
    fs::create_dir(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let store = ManagedStore::open(&root).unwrap();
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
        endpoint_ref: [0x80; 32],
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
    assert!(matches!(
        store
            .settle(req.space_id, req.epoch, "cancel", after)
            .unwrap(),
        super::Settlement::Active(_)
    ));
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
    let store = ManagedStore::open(&root).unwrap();
    let req = request();
    let receipt = store.stage(req).unwrap();
    assert_eq!(store.roster(req.space_id).unwrap(), None);
    let grant = |k: &crate::SoftwareKey| ManagedGrant {
        receipt,
        limits: req.limits,
        device: k.public_key(),
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
        person_ref: [0x70; 32],
        endpoint_ref: [k.public_key().as_bytes()[1]; 32],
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
    let rev = admitted.revision + 4;
    session(&owner)
        .apply([9; 16], rev, Command::DeleteGroup)
        .unwrap();
    assert!(matches!(
        store.settle(req.space_id, req.epoch, "roster", 1).unwrap(),
        Settlement::Deleted(_)
    ));
    assert!(
        matches!(store.settle(req.space_id,req.epoch,"inspect",u64::MAX).unwrap(),Settlement::Purged(reason) if reason=="deleted")
    );
    assert!(store.assignment(req.space_id).unwrap().is_none());
}

#[test]
fn retirement_survives_restart_and_fences_delayed_stage() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("volume");
    fs::create_dir(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let store = ManagedStore::open(&root).unwrap();
    let req = request();
    store.stage(req).unwrap();
    let id = req.space_id;
    assert!(store.settle(id, req.epoch + 1, "expire", 1).is_err());
    assert!(store.assignment(id).unwrap().is_some());
    assert!(
        matches!(store.settle(id,req.epoch,"expire",1).unwrap(), Settlement::Purged(s) if s=="expired")
    );
    drop(store);
    let store = ManagedStore::open(root).unwrap();
    assert!(store.stage(req).is_err());
    assert!(
        matches!(store.settle(id,req.epoch,"inspect",1).unwrap(), Settlement::Purged(s) if s=="expired")
    );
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
    let store = ManagedStore::open(&root).unwrap();
    let req = request();
    let receipt = store.stage(req).unwrap();
    let owner = key(5);
    let grant = ManagedGrant {
        receipt,
        limits: req.limits,
        device: owner.public_key(),
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
        person_ref: [0x70; 32],
        endpoint_ref: [0x80; 32],
    };
    store.initialize(grant, [3; 16], "Team", "Ada").unwrap();
    let mut db = store.database(grant.receipt).unwrap();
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
        Some([0x81; 32]),
        &live,
    )
    .is_err());
    assert_eq!(count(&db), 1);
}

// A deployed plus-space-store staged the assignment before the managed
// node owned the lifecycle. Its receipt has no state or time columns.
#[test]
fn pre_lifecycle_stages_can_initialize_or_expire_after_restart() {
    for expire in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("volume");
        fs::create_dir(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let req = request();
        let store = ManagedStore::open(&root).unwrap();
        let receipt = store.stage(req).unwrap();
        drop(store);
        let path = root
            .join("spaces")
            .join(hex::encode(req.space_id))
            .join("space.sqlite");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "ALTER TABLE stage DROP COLUMN purge_ms;
             ALTER TABLE stage DROP COLUMN initialized_ms;
             ALTER TABLE stage DROP COLUMN state;",
        )
        .unwrap();
        drop(db);
        let store = ManagedStore::open(&root).unwrap();
        if expire {
            assert!(matches!(
                store.settle(req.space_id, req.epoch, "expire", 1).unwrap(),
                Settlement::Purged(reason) if reason == "expired"
            ));
            assert!(store.assignment(req.space_id).unwrap().is_none());
        } else {
            let grant = ManagedGrant {
                receipt,
                limits: req.limits,
                device: key(5).public_key(),
                deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
                person_ref: [0x70; 32],
                endpoint_ref: [0x80; 32],
            };
            let created = store.initialize(grant, [3; 16], "Team", "Ada").unwrap();
            drop(store);
            let store = ManagedStore::open(&root).unwrap();
            let init = store.initialization(req.space_id).unwrap().unwrap();
            assert_eq!(init.receipt, receipt);
            assert_eq!(init.general, created.general);
            assert!(init.initialized_at > 0);
        }
    }
}

// A five-column receipt alone is insufficient to authorize a migration.
#[test]
fn pre_lifecycle_foreign_binding_is_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("volume");
    fs::create_dir(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let req = request();
    let store = ManagedStore::open(&root).unwrap();
    store.stage(req).unwrap();
    let path = root
        .join("spaces")
        .join(hex::encode(req.space_id))
        .join("space.sqlite");
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "ALTER TABLE stage DROP COLUMN purge_ms;
         ALTER TABLE stage DROP COLUMN initialized_ms;
         ALTER TABLE stage DROP COLUMN state;
         UPDATE stage SET handle=zeroblob(16);",
    )
    .unwrap();
    drop(db);
    let before = fs::read(&path).unwrap();
    assert!(store.settle(req.space_id, req.epoch, "expire", 1).is_err());
    // The worker crashed after the file commit, before marking the catalog complete.
    store
        .catalog()
        .execute("UPDATE stages SET complete=0", [])
        .unwrap();
    assert!(store.settle(req.space_id, req.epoch, "expire", 1).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    store.catalog().execute("DELETE FROM stages", []).unwrap();
    assert!(store.settle(req.space_id, req.epoch, "cancel", 1).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn auto_bind_reinstall_ambiguous_duplicates_backfill_and_cap() {
    use spaces_core::Command;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("volume");
    fs::create_dir(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let store = ManagedStore::open(&root).unwrap();
    let req = request();
    let receipt = store.stage(req).unwrap();
    let make_grant = |k: &crate::SoftwareKey, person: [u8; 32], ep: [u8; 32]| ManagedGrant {
        receipt,
        limits: req.limits,
        device: k.public_key(),
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
        person_ref: person,
        endpoint_ref: ep,
    };
    let owner = key(10);
    let created = store
        .initialize(
            make_grant(&owner, [0x70; 32], [0xe1; 32]),
            [1; 16],
            "Atlas",
            "Ada",
        )
        .unwrap();
    let path = root
        .join("spaces")
        .join(hex::encode(req.space_id))
        .join("space.sqlite");

    // Creator device records endpoint_ref, source='init', and an enrollment_log entry.
    let db = Connection::open(&path).unwrap();
    let (ep, src): (Option<[u8; 32]>, Option<String>) = db
        .query_row(
            "SELECT endpoint_ref, source FROM devices WHERE pub=?",
            [owner.public_key().as_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(ep, Some([0xe1; 32]));
    assert_eq!(src.as_deref(), Some("init"));
    let rev_before: i64 = db
        .query_row("SELECT revision FROM space", [], |r| r.get(0))
        .unwrap();
    drop(db);

    // A per-request recheck never binds an unknown key, even of the same person.
    let dev2 = key(11);
    assert!(matches!(
        store.authorized(make_grant(&dev2, [0x70; 32], [0xe2; 32])),
        Err(Error::Policy(spaces_core::Error::Denied))
    ));

    // Open binds dev2 to the same member without bumping space.revision.
    let s2 = store
        .open_or_bind(make_grant(&dev2, [0x70; 32], [0xe2; 32]), 1_000)
        .unwrap();
    assert_eq!(s2.view().unwrap().people.unwrap().me, created.owner);
    let db = Connection::open(&path).unwrap();
    let rev_after: i64 = db
        .query_row("SELECT revision FROM space", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rev_after, rev_before);
    let (src, added): (String, i64) = db
        .query_row(
            "SELECT source, added_at FROM devices WHERE pub=?",
            [dev2.public_key().as_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(src, "account");
    assert_eq!(added, 1_000);
    let log_count: i64 = db
        .query_row(
            "SELECT count(*) FROM enrollment_log WHERE event='bind' AND source='account'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(log_count, 1);
    drop(db);

    // Reinstall on the same active endpoint_ref with a new key is refused.
    let dev2_reinstall = key(12);
    assert!(matches!(
        store.open_or_bind(make_grant(&dev2_reinstall, [0x70; 32], [0xe2; 32]), 1_001),
        Err(Error::Policy(spaces_core::Error::Denied))
    ));

    // Revoking dev2 keeps endpoint_ref on the revoked row; reinstall stays refused.
    let dev2_id: Id = Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT id FROM devices WHERE pub=?",
            [dev2.public_key().as_bytes().as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    let owner_session = crate::Session {
        source: crate::Source::Managed(&store, make_grant(&owner, [0x70; 32], [0xe1; 32])),
        group: req.space_id,
        key: owner.public_key(),
    };
    owner_session
        .apply([2; 16], 1, Command::RevokeDevice(dev2_id))
        .unwrap();
    let db = Connection::open(&path).unwrap();
    type RevokeRow = (Option<Id>, Option<Id>, Option<[u8; 32]>, Option<String>);
    let revoke_rows: Vec<RevokeRow> = db
        .prepare(
            "SELECT device_id, member_id, endpoint_ref, source FROM enrollment_log WHERE event='revoke_device'",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        revoke_rows,
        vec![(Some(dev2_id), Some(created.owner), Some([0xe2; 32]), None)]
    );
    drop(db);
    assert!(matches!(
        store.open_or_bind(make_grant(&dev2, [0x70; 32], [0xe2; 32]), 1_002),
        Err(Error::Policy(spaces_core::Error::Denied))
    ));
    assert!(matches!(
        store.open_or_bind(make_grant(&dev2_reinstall, [0x70; 32], [0xe2; 32]), 1_002),
        Err(Error::Policy(spaces_core::Error::Denied))
    ));

    // Legacy NULL endpoint_ref row backfills atomically on open.
    let legacy = key(13);
    let bob_member: Id = [0xbb; 16];
    let db = Connection::open(&path).unwrap();
    db.execute(
        "INSERT INTO members(id,display,role,active) VALUES(?,'Bob','member',1)",
        [bob_member],
    )
    .unwrap();
    db.execute(
        "INSERT INTO devices(id,member_id,pub,revoked) VALUES(?,?,?,0)",
        params![
            [0xbcu8; 16],
            bob_member,
            legacy.public_key().as_bytes().as_slice()
        ],
    )
    .unwrap();
    db.execute(
        "INSERT INTO person_refs VALUES(?,?)",
        params![bob_member, [0x71u8; 32]],
    )
    .unwrap();
    drop(db);
    // Backfill refuses endpoint_ref already bound to another row (dev2).
    assert!(matches!(
        store.open_or_bind(make_grant(&legacy, [0x71; 32], [0xe2; 32]), 1_003),
        Err(Error::Policy(spaces_core::Error::Denied))
    ));
    // Backfill succeeds with a fresh endpoint_ref.
    assert!(store
        .open_or_bind(make_grant(&legacy, [0x71; 32], [0xe3; 32]), 1_004)
        .is_ok());

    // Ambiguous duplicate active person_ref pauses auto-bind.
    let bob_dup: Id = [0xbd; 16];
    let db = Connection::open(&path).unwrap();
    db.execute_batch("DROP INDEX IF EXISTS person_refs_unique;")
        .unwrap();
    db.execute(
        "INSERT INTO members(id,display,role,active) VALUES(?,'Bob2','member',1)",
        [bob_dup],
    )
    .unwrap();
    db.execute(
        "INSERT INTO person_refs VALUES(?,?)",
        params![bob_dup, [0x71u8; 32]],
    )
    .unwrap();
    drop(db);
    assert!(matches!(
        store.open_or_bind(make_grant(&key(14), [0x71; 32], [0xe4; 32]), 1_005),
        Err(Error::Policy(spaces_core::Error::Denied))
    ));

    // No cap per member, and auto-bind succeeds while read_only / over max_bytes.
    let db = Connection::open(&path).unwrap();
    db.execute("UPDATE admission SET read_only=1, max_bytes=1", [])
        .unwrap();
    for i in 0..100 {
        let mut secret = [0u8; 32];
        secret[0] = 100;
        secret[1] = i as u8;
        let k = crate::SoftwareKey::from_secret_bytes(&secret).unwrap();
        let mut ep = [0u8; 32];
        ep[0] = 0x50;
        ep[1] = i as u8;
        db.execute(
            "INSERT INTO devices(id,member_id,pub,revoked,endpoint_ref,source,added_at) VALUES(?,?,?,0,?,'account',100)",
            params![crate::random_id().unwrap(), created.owner, k.public_key().as_bytes().as_slice(), ep],
        )
        .unwrap();
    }
    drop(db);
    store
        .catalog()
        .execute("UPDATE stages SET read_only=1, max_bytes=1", [])
        .unwrap();
    let ro_limits = GroupLimits {
        read_only: true,
        max_bytes: 1,
        ..req.limits
    };
    // The owner has 101 active devices: bind succeeds even read_only/over max_bytes.
    assert!(store
        .open_or_bind(
            ManagedGrant {
                limits: ro_limits,
                ..make_grant(&key(15), [0x70; 32], [0xe5; 32])
            },
            1_006
        )
        .is_ok());
    assert!(store
        .open_or_bind(
            ManagedGrant {
                limits: ro_limits,
                ..make_grant(&key(16), [0x70; 32], [0xe6; 32])
            },
            1_007
        )
        .is_ok());
}

#[test]
fn revoke_endpoint_cancels_pending_disables_bots_reports_legacy_and_recovers_owner() {
    use spaces_core::Command;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("volume");
    fs::create_dir(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let store = ManagedStore::open(&root).unwrap();
    let req = request();
    let receipt = store.stage(req).unwrap();
    let make_grant = |k: &crate::SoftwareKey, person: [u8; 32], ep: [u8; 32]| ManagedGrant {
        receipt,
        limits: req.limits,
        device: k.public_key(),
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
        person_ref: person,
        endpoint_ref: ep,
    };

    // Owner initializes Space with ep1, creates bot on ep1, and issues an invite.
    let owner = key(20);
    let created = store
        .initialize(
            make_grant(&owner, [0x70; 32], [0xe1; 32]),
            [1; 16],
            "Atlas",
            "Ada",
        )
        .unwrap();
    let owner_session = crate::Session {
        source: crate::Source::Managed(&store, make_grant(&owner, [0x70; 32], [0xe1; 32])),
        group: req.space_id,
        key: owner.public_key(),
    };
    let bot_key = key(21);
    owner_session
        .apply(
            [2; 16],
            1,
            Command::RegisterBot {
                name: "helper".into(),
                key: bot_key.public_key(),
            },
        )
        .unwrap();
    let invite = owner_session
        .apply(
            [3; 16],
            2,
            Command::Issue {
                expires: 100_000,
                now: 1_000,
            },
        )
        .unwrap();

    // Applicant requests join with ep2 before unlink.
    let applicant = key(22);
    let pending = store
        .request_join(
            make_grant(&applicant, [0x72; 32], [0xe2; 32]),
            invite.id,
            "Cam",
            2_000,
        )
        .unwrap();

    // Upgrade fixture: add an offline legacy member device with endpoint_ref = NULL.
    let path = root
        .join("spaces")
        .join(hex::encode(req.space_id))
        .join("space.sqlite");
    let db = Connection::open(&path).unwrap();
    let legacy_member: Id = [0xc1; 16];
    let legacy_dev = key(23);
    db.execute(
        "INSERT INTO members(id,display,role,active) VALUES(?,'Legacy','member',1)",
        [legacy_member],
    )
    .unwrap();
    db.execute(
        "INSERT INTO devices(id,member_id,pub,revoked,endpoint_ref) VALUES(?,?,?,0,NULL)",
        params![
            [0xc2u8; 16],
            legacy_member,
            legacy_dev.public_key().as_bytes().as_slice()
        ],
    )
    .unwrap();
    drop(db);
    let revision = || -> i64 {
        Connection::open(&path)
            .unwrap()
            .query_row("SELECT revision FROM space", [], |r| r.get(0))
            .unwrap()
    };

    // Revoking pending applicant ep2 cancels its request AND blocks subsequent Decide approval.
    let before = revision();
    let out = store
        .revoke_endpoint(req.space_id, [0xe2; 32], 3_000)
        .unwrap();
    assert_eq!(out.revoked_devices, 0);
    assert_eq!(out.canceled_requests, 1);
    assert_eq!(out.unmapped_legacy_devices, 1);
    assert!(!out.purged);
    // No device went, so nobody reads anything else: the revision stays.
    assert_eq!(revision(), before);
    // Lost-ACK retry is idempotent.
    let retry = store
        .revoke_endpoint(req.space_id, [0xe2; 32], 3_001)
        .unwrap();
    assert_eq!(retry.canceled_requests, 0);
    assert_eq!(retry.unmapped_legacy_devices, 1);
    assert!(matches!(
        owner_session.apply(
            [4; 16],
            3,
            Command::Decide {
                id: pending.id,
                applicant: applicant.public_key(),
                approve: true,
                expires: 100_000,
                now: 3_500,
            },
        ),
        Err(Error::Policy(spaces_core::Error::Denied))
    ));

    // Revoking owner's only device ep1 succeeds (hosted last-device rule), disables runner bot,
    // and keeps owner's member row active so a new linked endpoint recovers ownership!
    let before = revision();
    let out_owner = store
        .revoke_endpoint(req.space_id, [0xe1; 32], 4_000)
        .unwrap();
    assert_eq!(out_owner.revoked_devices, 1);
    assert_eq!(out_owner.disabled_bots, 1);
    // The bot no longer reads its channels: a new revision, so a send
    // checked against the old readers is refused.
    assert_eq!(revision(), before + 1);
    assert_eq!(out_owner.unmapped_legacy_devices, 1);
    assert!(matches!(
        store.open_or_bind(make_grant(&owner, [0x70; 32], [0xe1; 32]), 4_001),
        Err(Error::Policy(spaces_core::Error::Denied))
    ));
    let recovered = key(24);
    let rec_session = store
        .open_or_bind(make_grant(&recovered, [0x70; 32], [0xe9; 32]), 4_002)
        .unwrap();
    let me = rec_session.view().unwrap().people.unwrap();
    assert_eq!(me.me, created.owner);
    assert_eq!(
        me.members
            .iter()
            .find(|m| m.id == created.owner)
            .unwrap()
            .role,
        "owner"
    );

    // Retired/purged Space returns purged=true; missing/non-retired Space returns Err.
    assert!(store
        .revoke_endpoint([0x99; 16], [0xe1; 32], 5_000)
        .is_err());
    store
        .settle(req.space_id, req.epoch, "cancel", 5_000)
        .unwrap();
    // Since it was already active, test purged path via a staged space.
    let req2 = StageRequest {
        space_id: [0x88; 16],
        epoch: 1,
        job_id: [0x89; 16],
        limits: req.limits,
    };
    store.stage(req2).unwrap();
    assert!(matches!(
        store.settle(req2.space_id, 1, "cancel", 6_000).unwrap(),
        Settlement::Purged(_)
    ));
    let purged = store
        .revoke_endpoint(req2.space_id, [0xe1; 32], 6_001)
        .unwrap();
    assert!(purged.purged);
}

#[test]
fn person_refs_cleanup_rejoin_and_active_duplicate_migration() {
    use spaces_core::Command;
    // Case A: Active duplicate fixture does not crash migration; inactive row is purged;
    // unique index is withheld; duplicate admission returns Denied.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("volume");
    fs::create_dir(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let store = ManagedStore::open(&root).unwrap();
    let req = request();
    let receipt = store.stage(req).unwrap();
    let make_grant = |k: &crate::SoftwareKey, person: [u8; 32], ep: [u8; 32]| ManagedGrant {
        receipt,
        limits: req.limits,
        device: k.public_key(),
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
        person_ref: person,
        endpoint_ref: ep,
    };
    let owner = key(30);
    store
        .initialize(
            make_grant(&owner, [0x70; 32], [0xe1; 32]),
            [1; 16],
            "Atlas",
            "Ada",
        )
        .unwrap();
    let path = root
        .join("spaces")
        .join(hex::encode(req.space_id))
        .join("space.sqlite");
    let db = Connection::open(&path).unwrap();
    // Drop the index created at init so we can simulate legacy active + inactive duplicates.
    db.execute_batch("DROP INDEX IF EXISTS person_refs_unique;")
        .unwrap();
    let (m1, m2, m_old): (Id, Id, Id) = ([0xa1; 16], [0xa2; 16], [0xa3; 16]);
    for (id, name, active) in [(m1, "Bob1", 1), (m2, "Bob2", 1), (m_old, "BobOld", 0)] {
        db.execute(
            "INSERT INTO members(id,display,role,active) VALUES(?,?,'member',?)",
            params![id, name, active],
        )
        .unwrap();
        db.execute(
            "INSERT INTO person_refs VALUES(?,?)",
            params![id, [0x77u8; 32]],
        )
        .unwrap();
    }
    drop(db);
    // Upgrade/migration via revoke_endpoint cleans inactive row, preserves active duplicates,
    // and does NOT create unique index. Auto-bind on ambiguous ref returns Denied.
    store
        .revoke_endpoint(req.space_id, [0xee; 32], 999)
        .unwrap();
    assert!(matches!(
        store.open_or_bind(make_grant(&key(31), [0x77; 32], [0xe2; 32]), 1_000),
        Err(Error::Policy(spaces_core::Error::Denied))
    ));
    let db = Connection::open(&path).unwrap();
    let remaining: i64 = db
        .query_row(
            "SELECT count(*) FROM person_refs WHERE person_ref=?",
            [[0x77u8; 32]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(remaining, 2);
    let idx_exists: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='index' AND name='person_refs_unique')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!idx_exists);
    drop(db);

    // Case B: Clean Space creates unique index, RemoveMember cleans person_refs, rejoin works,
    // and duplicate active Decide returns Denied (not storage_unavailable).
    let req2 = StageRequest {
        space_id: [0x91; 16],
        epoch: 1,
        job_id: [0x92; 16],
        limits: req.limits,
    };
    let receipt2 = store.stage(req2).unwrap();
    let g2 = |k: &crate::SoftwareKey, person: [u8; 32], ep: [u8; 32]| ManagedGrant {
        receipt: receipt2,
        limits: req2.limits,
        device: k.public_key(),
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
        person_ref: person,
        endpoint_ref: ep,
    };
    let o2 = key(32);
    store
        .initialize(g2(&o2, [0x70; 32], [0xf1; 32]), [1; 16], "Clean", "Ada")
        .unwrap();
    let path2 = root
        .join("spaces")
        .join(hex::encode(req2.space_id))
        .join("space.sqlite");
    let idx_exists2: bool = Connection::open(&path2)
        .unwrap()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='index' AND name='person_refs_unique')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(idx_exists2);

    let o2s = crate::Session {
        source: crate::Source::Managed(&store, g2(&o2, [0x70; 32], [0xf1; 32])),
        group: req2.space_id,
        key: o2.public_key(),
    };
    // Admit and approve Bob ([0x78; 32]).
    let inv1 = o2s
        .apply(
            [2; 16],
            1,
            Command::Issue {
                expires: 100_000,
                now: 1_000,
            },
        )
        .unwrap();
    let bob1 = key(33);
    let p1 = store
        .request_join(g2(&bob1, [0x78; 32], [0xf2; 32]), inv1.id, "Bob", 1_000)
        .unwrap();
    let bob1_m = o2s
        .apply(
            [3; 16],
            2,
            Command::Decide {
                id: p1.id,
                applicant: bob1.public_key(),
                approve: true,
                expires: 100_000,
                now: 1_100,
            },
        )
        .unwrap()
        .id;

    // Attempting to approve a duplicate active request for the same person_ref returns Denied.
    let inv2 = o2s
        .apply(
            [4; 16],
            3,
            Command::Issue {
                expires: 100_000,
                now: 1_200,
            },
        )
        .unwrap();
    let bob_dup = key(34);
    let p_dup = store
        .request_join(g2(&bob_dup, [0x78; 32], [0xf3; 32]), inv2.id, "Bob", 1_200)
        .unwrap();
    assert!(matches!(
        o2s.apply(
            [5; 16],
            4,
            Command::Decide {
                id: p_dup.id,
                applicant: bob_dup.public_key(),
                approve: true,
                expires: 100_000,
                now: 1_300,
            },
        ),
        Err(Error::Policy(spaces_core::Error::Denied))
    ));

    // RemoveMember deletes person_refs so Bob can cleanly rejoin via a new invite.
    o2s.apply([6; 16], 4, Command::RemoveMember(bob1_m))
        .unwrap();
    let ref_count: i64 = Connection::open(&path2)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM person_refs WHERE member_id=?",
            [bob1_m],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(ref_count, 0);
    let bob2 = key(35);
    let p2 = store
        .request_join(g2(&bob2, [0x78; 32], [0xf2; 32]), inv2.id, "Bob", 1_400)
        .unwrap();
    assert!(o2s
        .apply(
            [7; 16],
            5,
            Command::Decide {
                id: p2.id,
                applicant: bob2.public_key(),
                approve: true,
                expires: 100_000,
                now: 1_500,
            },
        )
        .is_ok());
}

// The kept file never stands in for a grant: each use needs one that is
// current, names this stage and policy, and has no revoked endpoint.
#[test]
fn an_opened_file_still_needs_a_current_grant_and_goes_with_its_space() {
    use spaces_core::{Command, Error::Denied};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("volume");
    fs::create_dir(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let store = ManagedStore::open(&root).unwrap();
    let req = request();
    let receipt = store.stage(req).unwrap();
    let now = std::time::Instant::now();
    let good = ManagedGrant {
        receipt,
        limits: req.limits,
        device: key(5).public_key(),
        deadline: now + std::time::Duration::from_secs(60),
        person_ref: [0x70; 32],
        endpoint_ref: [0x80; 32],
    };
    let created = store.initialize(good, [3; 16], "Team", "Ada").unwrap();
    let read = |store: &ManagedStore, grant| -> Result<u64> {
        Ok(store
            .authorized(grant)?
            .history(created.general, None, 1)?
            .head)
    };
    assert_eq!(read(&store, good).unwrap(), 0);

    // Only opening the file again would notice this damage.
    let space = root.join("spaces").join(hex::encode(req.space_id));
    let db = Connection::open(space.join("space.sqlite")).unwrap();
    db.execute_batch(
        "PRAGMA foreign_keys=OFF;
         INSERT INTO channel_members VALUES(randomblob(16),randomblob(16));",
    )
    .unwrap();
    drop(db);

    let mut other_policy = good;
    other_policy.limits.version += 1;
    let mut read_only = good;
    read_only.limits.read_only = true;
    let mut other_epoch = good;
    other_epoch.receipt.epoch += 1;
    let mut other_stage = good;
    other_stage.receipt.handle = [9; 16];
    let mut other_endpoint = good;
    other_endpoint.endpoint_ref = [0x81; 32];
    let mut stranger = good;
    stranger.device = key(6).public_key();
    for grant in [
        other_policy,
        read_only,
        other_epoch,
        other_stage,
        other_endpoint,
        stranger,
    ] {
        assert!(matches!(read(&store, grant), Err(Error::Policy(Denied))));
    }
    let mut ended = good;
    ended.deadline = now;
    assert!(matches!(read(&store, ended), Err(Error::Policy(Stale))));
    // None of that, nor the supervisor asking, opened the file again.
    assert_eq!(read(&store, good).unwrap(), 0);
    store.revoke_endpoint(req.space_id, [0x82; 32], 1).unwrap();
    let asked = store.settle(req.space_id, req.epoch, "roster", 1).unwrap();
    assert!(matches!(asked, Settlement::Roster(_)));

    store
        .authorized(good)
        .unwrap()
        .0
        .apply([4; 16], 1, Command::DeleteGroup)
        .unwrap();
    let purged = store.settle(req.space_id, req.epoch, "inspect", u64::MAX);
    assert!(matches!(purged.unwrap(), Settlement::Purged(_)));
    assert!(
        !space.exists()
            && store
                .opened
                .hold(req.space_id, |held| held.take())
                .is_none()
    );
    assert!(matches!(read(&store, good), Err(Error::Policy(Denied))));
}

/// A stage has a policy, and so a total, before it has a Group.
#[test]
fn a_staged_space_has_the_right_total_from_its_first_row() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("volume");
    fs::create_dir(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let store = ManagedStore::open(&root).unwrap();
    // Exactly what the owner's first receipt needs.
    let mut req = request();
    req.limits.max_bytes = 319 + 4 + 3;
    let receipt = store.stage(req).unwrap();
    let total = |sql: &str| {
        store
            .opened
            .hold(req.space_id, |held| {
                store.with_held(held, receipt, |db| {
                    Ok(db.query_row(sql, [], |r| crate::view::read_revision(r, 0))?)
                })
            })
            .unwrap()
    };
    assert_eq!(total("SELECT logical_bytes FROM usage_total"), 0);
    let grant = ManagedGrant {
        receipt,
        limits: req.limits,
        device: key(5).public_key(),
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
        person_ref: [0x70; 32],
        endpoint_ref: [0x80; 32],
    };
    store.initialize(grant, [3; 16], "Team", "Ada").unwrap();
    let full = total("SELECT logical_bytes FROM usage_total");
    assert_eq!(full, req.limits.max_bytes);
    let count = "SELECT count(*) FROM temp.sqlite_schema WHERE name='usage_stale'";
    assert_eq!(total(count), 0, "the full count agrees");
}

// A roster is read in parts of only their own rows, members in personRef
// order before bots in key order, with no total cap and no part that loads
// or sorts the whole roster.
#[test]
fn a_roster_part_reads_only_its_own_rows() {
    const MEMBERS: u32 = 10_000;
    const BOTS: u32 = 5;
    const PART: usize = 3_000;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("volume");
    fs::create_dir(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let store = ManagedStore::open(&root).unwrap();
    let req = request();
    let receipt = store.stage(req).unwrap();
    let owner = key(5);
    let grant = ManagedGrant {
        receipt,
        limits: req.limits,
        device: owner.public_key(),
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
        person_ref: [0x70; 32],
        endpoint_ref: [1; 32],
    };
    store.initialize(grant, [3; 16], "Team", "Ada").unwrap();
    // Person refs in reverse of insertion, so the order comes from the read.
    let person = |n: u32| {
        let mut p = [0x80; 32];
        p[..4].copy_from_slice(&(u32::MAX - n).to_be_bytes());
        p
    };
    let id = |tag: u8, n: u32| {
        let mut id = [tag; 16];
        id[..4].copy_from_slice(&n.to_be_bytes());
        id
    };
    let bot_pub = |n: u32| {
        let mut secret = [0x40; 32];
        secret[..4].copy_from_slice(&n.to_be_bytes());
        let k = crate::SoftwareKey::from_secret_bytes(&secret).unwrap();
        k.public_key().as_bytes().to_vec()
    };
    store
        .opened
        .hold(req.space_id, |held| {
            store.with_held(held, receipt, |db| {
                let tx = db.transaction()?;
                for n in 0..MEMBERS {
                    tx.execute(
                        "INSERT INTO members(id,display,role) VALUES(?1,'P','member')",
                        [id(0xa0, n)],
                    )?;
                    tx.execute(
                        "INSERT INTO person_refs(member_id,person_ref) VALUES(?1,?2)",
                        rusqlite::params![id(0xa0, n), person(n)],
                    )?;
                }
                for n in 0..BOTS {
                    let mut device = [0xd0; 65];
                    device[..4].copy_from_slice(&n.to_be_bytes());
                    tx.execute(
                        "INSERT INTO devices(id,member_id,pub) VALUES(?1,?2,?3)",
                        rusqlite::params![id(0xd0, n), id(0xa0, n), device.as_slice()],
                    )?;
                    tx.execute(
                        "INSERT INTO bots(id,name,pub,owner,runner) VALUES(?1,'b',?2,?3,?4)",
                        rusqlite::params![id(0xb0, n), bot_pub(n), id(0xa0, n), id(0xd0, n)],
                    )?;
                }
                tx.commit()?;
                Ok(())
            })
        })
        .unwrap();
    let whole = store.roster(req.space_id).unwrap().unwrap();
    assert_eq!(whole.members.len(), MEMBERS as usize + 1);
    assert_eq!(whole.bots.len(), BOTS as usize);
    let part = |cursor: u64| match store
        .settle_roster_part(req.space_id, req.epoch, 0, cursor, PART)
        .unwrap()
    {
        Settlement::RosterPart(p) => p,
        _ => panic!("not a roster part"),
    };
    let cursor_part = |cursor: u64| match store
        .settle_roster_part(req.space_id, req.epoch, 0, cursor, 2_001)
        .unwrap()
    {
        Settlement::RosterPart(p) => p.unwrap(),
        _ => panic!("not a roster part"),
    };
    // Every part, wherever it starts, seeks to its first row: its steps stay
    // near those of the first part and never grow with what came before.
    let read_all = || {
        let (mut members, mut bots, mut cursor, mut steps) = (vec![], vec![], 0, vec![]);
        let mut seq = None;
        loop {
            let p = part(cursor).unwrap();
            assert_eq!(
                *seq.get_or_insert(p.roster.seq),
                p.roster.seq,
                "one snapshot"
            );
            assert!(p.roster.members.len() + p.roster.bots.len() <= PART);
            let (member_steps, sorts, returned) = part_reads::LAST.get();
            assert_eq!(sorts, 0, "a part sorted the roster");
            assert!(returned <= PART + 1);
            steps.push(member_steps);
            members.extend(p.roster.members);
            bots.extend(p.roster.bots);
            match p.next {
                Some(next) => cursor = next,
                None => break,
            }
        }
        (members, bots, steps)
    };
    let (members, bots, steps) = read_all();
    assert_eq!(steps.len(), 4);
    assert_eq!(members, whole.members, "complete, in order, once each");
    assert_eq!(bots, whole.bots);
    // About 16 steps a row returned: the late parts cost no more than the
    // first, where OFFSET paging cost the first plus every row before.
    let first = steps[0];
    assert!(
        first < 20 * (PART as i32 + 1),
        "{first} steps for the first part"
    );
    assert!(
        steps[2] <= first + 100,
        "a late part took {} steps",
        steps[2]
    );
    // A part that starts among the bots seeks there too, without counting
    // members, and the last part's bot read stays small.
    let (bot_steps, bot_sorts) = part_reads::BOTS.get();
    assert_eq!(bot_sorts, 0);
    assert!(bot_steps < 2_000, "{bot_steps} steps to read {BOTS} bots");

    // Parts of 2,001 rows end inside the bots: the last part holds one bot
    // and starts from a bot cursor.
    let (mut cursor, mut tail) = (0, None);
    while let Some(next) = cursor_part(cursor).next {
        cursor = next;
        tail = Some(cursor_part(cursor));
    }
    let tail = tail.unwrap();
    assert!(tail.roster.members.is_empty());
    assert_eq!(tail.roster.bots, whole.bots[4..]);
    assert_eq!(part_reads::BOTS.get().1, 0);

    // Cursors this roster never gave are refused, never read as a position.
    assert_eq!(part(1 << 63), None, "above i64::MAX");
    assert_eq!(part(u64::MAX), None);
    assert_eq!(part((1 << 62) | (1 << 61)), None, "bot row 0");
    assert_eq!(part((1 << 61) | 9_999_999), None, "no such member row");
    // A row index from an older server is refused, never read as a rowid,
    // even where a member with that rowid exists: the reader restarts at 0.
    for legacy in [1, 3_000, 6_000, 10_000, 1 << 62] {
        assert_eq!(part(legacy), None, "old cursor {legacy}");
    }

    // The roster changes between parts: `seq` moves, the old cursor may name
    // a row that has gone, and a read from 0 again is whole and consistent.
    let first_part = part(0).unwrap();
    let cursor = first_part.next.unwrap();
    store
        .opened
        .hold(req.space_id, |held| {
            store.with_held(held, receipt, |db| {
                let tx = db.transaction()?;
                // The row the cursor names leaves, and someone joins.
                tx.execute(
                    "DELETE FROM person_refs WHERE rowid=?",
                    [i64::try_from(cursor & ((1 << 61) - 1)).unwrap()],
                )?;
                tx.execute(
                    "INSERT INTO members(id,display,role) VALUES(?1,'P','member')",
                    [id(0xa0, MEMBERS)],
                )?;
                tx.execute(
                    "INSERT INTO person_refs(member_id,person_ref) VALUES(?1,?2)",
                    rusqlite::params![id(0xa0, MEMBERS), person(MEMBERS)],
                )?;
                tx.commit()?;
                Ok(())
            })
        })
        .unwrap();
    assert_eq!(part(cursor), None, "a cursor whose row went is refused");
    let changed = store.roster(req.space_id).unwrap().unwrap();
    assert!(changed.seq > first_part.roster.seq);
    let (members, bots, _) = read_all();
    assert_eq!(members, changed.members);
    assert_eq!(bots, changed.bots);
    assert_eq!(members.len(), MEMBERS as usize + 1);
}

/// Revoking a managed endpoint drops that device's seal key and moves every
/// private conversation its member reads to a new epoch, as a standalone
/// device revoke does. Nothing new is sealed to the revoked device.
#[test]
fn revoke_endpoint_starts_a_private_epoch_without_the_device() {
    use spaces_core::wire::{owner::KeeperReceipt, Message};
    struct Keeper;
    impl crate::Releaser for Keeper {
        fn release(
            &mut self,
            r: &crate::Release,
        ) -> std::result::Result<Vec<u8>, crate::ConfirmError> {
            Ok(KeeperReceipt {
                group: r.group,
                message: r.message,
                content: r.content,
                readers: r.readers.clone(),
                head: [0; 32],
                generation: 1,
                position: 0,
                signature: vec![0; 64],
            }
            .encode())
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("volume");
    fs::create_dir(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let store = ManagedStore::open(&root).unwrap();
    let req = request();
    let receipt = store.stage(req).unwrap();
    let grant = |k: &crate::SoftwareKey, ep: [u8; 32]| ManagedGrant {
        receipt,
        limits: req.limits,
        device: k.public_key(),
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
        person_ref: [0x70; 32],
        endpoint_ref: ep,
    };
    let (one, two) = (key(40), key(41));
    let (ep1, ep2) = ([0xe1; 32], [0xe2; 32]);
    let created = store
        .initialize(grant(&one, ep1), [1; 16], "Atlas", "Ada")
        .unwrap();
    store.open_or_bind(grant(&two, ep2), 1_000).unwrap();
    let session = |k: &crate::SoftwareKey, ep: [u8; 32]| crate::Session {
        source: crate::Source::Managed(&store, grant(k, ep)),
        group: req.space_id,
        key: k.public_key(),
    };
    session(&one, ep1)
        .private_enroll(&[1; 65], &[1; 8])
        .unwrap();
    session(&two, ep2)
        .private_enroll(&[2; 65], &[2; 8])
        .unwrap();

    // A conversation under a general message, sealed to both devices.
    let signed = |channel: Id, id: Id, text: &str| {
        Message {
            group: req.space_id,
            channel,
            id,
            member: created.owner,
            author: one.public_key(),
            created: 1,
            text: text.into(),
        }
        .signed(&one)
        .unwrap()
    };
    session(&one, ep1)
        .send_with(&signed(created.general, [9; 16], "parent"), None, 1)
        .unwrap();
    let conv = [0x63; 16];
    let sealed_to = || -> Vec<Vec<u8>> {
        let mut keys: Vec<_> = session(&one, ep1)
            .private_devices(crate::PrivatePlace::Conversation(conv), &[created.owner])
            .unwrap()
            .into_iter()
            .map(|d| d.seal_key)
            .collect();
        keys.sort();
        keys
    };
    session(&one, ep1)
        .private_start(
            conv,
            created.general,
            Some([9; 16]),
            &[],
            &signed(conv, conv, "sealed"),
            &crate::EpochKey {
                readers: vec![created.owner],
                bots: vec![],
                devices: vec![vec![1; 65], vec![2; 65]],
                record: vec![1; 8],
                abilities: None,
            },
            Some(&mut Keeper),
        )
        .unwrap();
    assert_eq!(sealed_to(), vec![vec![1; 65], vec![2; 65]]);
    let path = root
        .join("spaces")
        .join(hex::encode(req.space_id))
        .join("space.sqlite");
    let epoch = || -> i64 {
        Connection::open(&path)
            .unwrap()
            .query_row(
                "SELECT epoch FROM private_conversations WHERE id=?",
                [conv],
                |r| r.get(0),
            )
            .unwrap()
    };
    let before = epoch();

    let out = store.revoke_endpoint(req.space_id, ep2, 2_000).unwrap();
    assert_eq!(out.revoked_devices, 1);
    assert_eq!(epoch(), before + 1, "the revocation starts a new epoch");
    assert_eq!(
        sealed_to(),
        vec![vec![1; 65]],
        "the revoked device is left out"
    );
    // A record still sealed to the revoked device is refused under the new epoch.
    assert!(matches!(
        session(&one, ep1).private_rekey(
            conv,
            epoch() as u64,
            &crate::EpochKey {
                readers: vec![created.owner],
                bots: vec![],
                devices: vec![vec![1; 65], vec![2; 65]],
                record: vec![2; 8],
                abilities: None,
            },
        ),
        Err(Error::ReadersChanged)
    ));
    // The revocation is in the enrollment log, naming the device.
    let logged: i64 = Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM enrollment_log WHERE event='revoke_endpoint'
             AND device_id=(SELECT id FROM devices WHERE pub=?) AND endpoint_ref=?",
            params![two.public_key().as_bytes().as_slice(), ep2],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(logged, 1);
}

fn raw_disk_io_error() -> std::io::Error {
    #[cfg(windows)]
    {
        std::io::Error::from_raw_os_error(1117)
    }
    #[cfg(unix)]
    {
        std::io::Error::from_raw_os_error(5)
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::io::Error::from(std::io::ErrorKind::StorageFull)
    }
}

fn open_managed(root: &Path) -> ManagedStore {
    if !root.exists() {
        fs::create_dir(root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    ManagedStore::open(root).unwrap()
}

#[test]
fn initialize_recovers_after_post_commit_durability_failures() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("volume");
    let store = open_managed(&root);
    let make_grant = |receipt: StageReceipt, limits: GroupLimits| ManagedGrant {
        receipt,
        limits,
        device: key(5).public_key(),
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
        person_ref: [0x70; 32],
        endpoint_ref: [0x80; 32],
    };

    // Case 1: fail after tx.commit() before checkpoint/flush.
    let req1 = request();
    let receipt1 = store.stage(req1).unwrap();
    let grant1 = make_grant(receipt1, req1.limits);
    let err = store
        .initialize_with_barriers(
            grant1,
            [3; 16],
            "Team",
            "Ada",
            |_db, _dir| Err(Error::Io(raw_disk_io_error())),
            files::sync_directory,
        )
        .unwrap_err();
    assert!(err.is_disk_fault(), "{err:?}");
    let init1 = store.initialization(req1.space_id).unwrap().unwrap();
    drop(store);

    let store = open_managed(&root);
    let mut synced = false;
    let mut flushed = false;
    let created1 = store
        .initialize_with_barriers(
            grant1,
            [3; 16],
            "Team",
            "Ada",
            |db, dir| {
                flushed = true;
                files::flush_group(db, dir)
            },
            |dir| {
                synced = true;
                files::sync_directory(dir)
            },
        )
        .unwrap();
    assert!(flushed && synced);
    assert_eq!(created1.general, init1.general);
    assert_eq!(
        store
            .initialization(req1.space_id)
            .unwrap()
            .unwrap()
            .initialized_at,
        init1.initialized_at
    );

    // Case 2: fail after checkpoint/flush before directory sync.
    let req2 = StageRequest {
        space_id: [17; 16],
        epoch: 12,
        job_id: [18; 16],
        limits: req1.limits,
    };
    let receipt2 = store.stage(req2).unwrap();
    let grant2 = make_grant(receipt2, req2.limits);
    let mut flushed_before_fail = false;
    let err = store
        .initialize_with_barriers(
            grant2,
            [4; 16],
            "Team2",
            "Ada",
            |db, dir| {
                flushed_before_fail = true;
                files::flush_group(db, dir)
            },
            |_dir| Err(Error::Io(raw_disk_io_error())),
        )
        .unwrap_err();
    assert!(flushed_before_fail);
    assert!(err.is_disk_fault(), "{err:?}");
    let init2 = store.initialization(req2.space_id).unwrap().unwrap();
    drop(store);

    let store = open_managed(&root);
    let created2 = store.initialize(grant2, [4; 16], "Team2", "Ada").unwrap();
    assert_eq!(created2.general, init2.general);
    assert_eq!(
        store
            .initialization(req2.space_id)
            .unwrap()
            .unwrap()
            .initialized_at,
        init2.initialized_at
    );
}

#[test]
fn stage_recovers_after_post_commit_durability_failures() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("volume");
    let spaces = root.join("spaces");
    let store = open_managed(&root);
    let req = request();
    let space_dir = spaces.join(hex::encode(req.space_id));

    // Case 1: fail after file commit before checkpoint/flush.
    let err = store
        .stage_with_barriers(
            req,
            |_db, _dir| Err(Error::Io(raw_disk_io_error())),
            files::sync_directory,
        )
        .unwrap_err();
    assert!(err.is_disk_fault(), "{err:?}");
    let (handle, complete) = state(&store);
    assert!(!complete);
    assert!(space_dir.join("space.sqlite").exists());
    drop(store);

    // Case 2: fail after checkpoint/flush before group directory sync.
    let store = open_managed(&root);
    let mut flushed = false;
    let err = store
        .stage_with_barriers(
            req,
            |db, path| {
                flushed = true;
                files::flush_group(db, path)
            },
            |path| {
                if path == space_dir {
                    return Err(Error::Io(raw_disk_io_error()));
                }
                files::sync_directory(path)
            },
        )
        .unwrap_err();
    assert!(flushed);
    assert!(err.is_disk_fault(), "{err:?}");
    assert_eq!(state(&store), (handle, false));
    drop(store);

    // Case 3: fail after file commit and directory sync before catalog completes
    // via a real SQLITE_FULL on the catalog database.
    let store = open_managed(&root);
    {
        let catalog = store.catalog();
        catalog
            .execute_batch(
                "CREATE TEMP TABLE ballast(b BLOB);
                 CREATE TEMP TRIGGER full_stages AFTER UPDATE ON main.stages
                 BEGIN INSERT INTO ballast VALUES(zeroblob(65536)); END;",
            )
            .unwrap();
        for schema in ["main", "temp"] {
            let pages: i64 = catalog
                .query_row(&format!("PRAGMA {schema}.page_count"), [], |r| r.get(0))
                .unwrap();
            catalog
                .pragma_update(Some(schema), "max_page_count", pages)
                .unwrap();
        }
    }
    let mut synced = Vec::new();
    let err = store
        .stage_with_sync(req, |path| {
            synced.push(path.to_owned());
            files::sync_directory(path)
        })
        .unwrap_err();
    assert!(err.is_disk_fault(), "{err:?}");
    assert_eq!(synced, [root.clone(), space_dir.clone(), spaces.clone()]);
    assert_eq!(state(&store), (handle, false));
    assert_eq!(store.assignment(req.space_id).unwrap(), None);
    drop(store);

    // Restart and replay: original receipt recovered, catalog completed once.
    let store = open_managed(&root);
    let receipt = store.stage(req).unwrap();
    assert_eq!(receipt.handle, handle);
    assert_eq!(state(&store), (handle, true));
    assert_eq!(store.assignment(req.space_id).unwrap(), Some(receipt));
    assert_eq!(store.stage(req).unwrap(), receipt);
}

/// A managed Group staged with a small policy, frozen or not, initializes,
/// takes many more people than `max_people` and far more bytes than
/// `max_bytes`, and keeps its policy as staged. The grant must still name it.
#[test]
fn a_managed_group_takes_people_and_bytes_past_its_staged_policy() {
    use spaces_core::{wire::Message, Command};
    for (n, limits) in [
        // The old Free plan's 3 people, with 1 KiB standing in for 100 MB.
        GroupLimits {
            version: 1,
            max_people: 3,
            max_bytes: 1024,
            read_only: false,
        },
        GroupLimits {
            version: 1,
            max_people: 0,
            max_bytes: 0,
            read_only: true,
        },
    ]
    .into_iter()
    .enumerate()
    {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("volume");
        fs::create_dir(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let store = ManagedStore::open(&root).unwrap();
        let req = StageRequest {
            limits,
            ..request()
        };
        let receipt = store.stage(req).unwrap();
        let grant = |k: &crate::SoftwareKey, limits| ManagedGrant {
            receipt,
            limits,
            device: k.public_key(),
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
            person_ref: [0x70; 32],
            endpoint_ref: [k.public_key().as_bytes()[1]; 32],
        };
        let owner = key(5);
        let created = store
            .initialize(grant(&owner, limits), [3; 16], "Team", "Ada")
            .unwrap();
        let session = |k: &crate::SoftwareKey| crate::Session {
            source: crate::Source::Managed(&store, grant(k, limits)),
            group: req.space_id,
            key: k.public_key(),
        };
        let mut revision = 1;
        for p in 0..10u8 {
            let admit = Command::Admit {
                display: format!("Person {p}"),
                key: key(20 + p).public_key(),
                admin: false,
            };
            revision = session(&owner)
                .apply([40 + p; 16], revision, admit)
                .unwrap()
                .revision;
        }
        for m in 0..60u8 {
            let raw = Message {
                group: req.space_id,
                channel: created.general,
                member: created.owner,
                author: owner.public_key(),
                id: [m; 16],
                created: 1,
                text: "x".repeat(2000),
            }
            .signed(&owner)
            .unwrap();
            session(&owner).send(&raw, 1).unwrap();
        }
        let path = root
            .join("spaces")
            .join(hex::encode(req.space_id))
            .join("space.sqlite");
        let db = Connection::open(&path).unwrap();
        let (people, messages): (i64, i64) = db
            .query_row(
                "SELECT (SELECT count(*) FROM members WHERE active),
                        (SELECT sum(length(signed)) FROM messages)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(people, 11, "{n}");
        assert!(messages > 100 * 1024, "{n}");
        // No policy rewrite: the file keeps what was staged.
        assert_eq!(super::limits::current(&db).unwrap(), Some(limits), "{n}");
        drop(db);
        // A grant naming another policy is still refused, and so is a key
        // that is nobody's.
        let other = GroupLimits {
            max_bytes: limits.max_bytes + 1,
            ..limits
        };
        let stray = crate::Session {
            source: crate::Source::Managed(&store, grant(&owner, other)),
            group: req.space_id,
            key: owner.public_key(),
        };
        assert!(matches!(
            stray.apply([90; 16], revision, Command::Rename("Other".into())),
            Err(crate::Error::Policy(spaces_core::Error::Denied))
        ));
        assert!(matches!(
            session(&key(99)).apply([91; 16], revision, Command::Rename("Other".into())),
            Err(crate::Error::Policy(spaces_core::Error::Denied))
        ));
    }
}

/// Revoking an endpoint revokes its devices for good: their mute receipts
/// and tombstones go with them, and other devices keep theirs.
#[test]
fn revoking_an_endpoint_forgets_its_devices_mute_operations() {
    use spaces_core::{
        wire::{Action, Mutation},
        Command,
    };
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("volume");
    fs::create_dir(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let store = ManagedStore::open(&root).unwrap();
    let req = request();
    let receipt = store.stage(req).unwrap();
    let grant = |k: &crate::SoftwareKey, person: [u8; 32], ep: [u8; 32]| ManagedGrant {
        receipt,
        limits: req.limits,
        device: k.public_key(),
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
        person_ref: person,
        endpoint_ref: ep,
    };
    let owner = key(20);
    let created = store
        .initialize(
            grant(&owner, [0x70; 32], [0xe1; 32]),
            [1; 16],
            "Atlas",
            "Ada",
        )
        .unwrap();
    let session = |k: &crate::SoftwareKey, person, ep| crate::Session {
        source: crate::Source::Managed(&store, grant(k, person, ep)),
        group: req.space_id,
        key: k.public_key(),
    };
    let invite = session(&owner, [0x70; 32], [0xe1; 32])
        .apply(
            [3; 16],
            1,
            Command::Issue {
                expires: 100_000,
                now: 1_000,
            },
        )
        .unwrap();
    let cam = key(22);
    let pending = store
        .request_join(grant(&cam, [0x72; 32], [0xe2; 32]), invite.id, "Cam", 2_000)
        .unwrap();
    let approved = session(&owner, [0x70; 32], [0xe1; 32])
        .apply(
            [4; 16],
            2,
            Command::Decide {
                id: pending.id,
                applicant: cam.public_key(),
                approve: true,
                expires: 100_000,
                now: 2_500,
            },
        )
        .unwrap();
    let mute = |k: &crate::SoftwareKey, member: Id, op: u8| {
        Mutation {
            op: [op; 16],
            revision: Some(approved.revision),
            action: Action::Mute {
                channel: created.general,
                muted: true,
            },
        }
        .signed(k, Some(req.space_id), Some(member), 1_700_000_060_000)
    };
    let now = 1_700_000_000_000;
    session(&cam, [0x72; 32], [0xe2; 32])
        .apply_signed(&mute(&cam, approved.id, 0x51), now)
        .unwrap();
    session(&owner, [0x70; 32], [0xe1; 32])
        .apply_signed(&mute(&owner, created.owner, 0x52), now)
        .unwrap();
    let path = root
        .join("spaces")
        .join(hex::encode(req.space_id))
        .join("space.sqlite");
    let db = Connection::open(&path).unwrap();
    // Tombstones of earlier mutes, as pruning leaves them.
    for (k, op) in [(&cam, 0x61u8), (&cam, 0x62), (&owner, 0x63)] {
        db.execute(
            "INSERT INTO retired_ops VALUES(?,?,'channel.mute')",
            params![k.public_key().as_bytes().as_slice(), [op; 16]],
        )
        .unwrap();
    }
    let rows = |k: &crate::SoftwareKey| -> i64 {
        db.query_row(
            "SELECT (SELECT count(*) FROM retired_ops WHERE actor=?1)
                  + (SELECT count(*) FROM mute_receipts WHERE actor=?1)",
            [k.public_key().as_bytes().as_slice()],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!((rows(&cam), rows(&owner)), (3, 2));
    let out = store
        .revoke_endpoint(req.space_id, [0xe2; 32], 3_000)
        .unwrap();
    assert_eq!(out.revoked_devices, 1);
    assert_eq!((rows(&cam), rows(&owner)), (0, 2));
}
