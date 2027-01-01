//! A full disk refuses a write, never half of one. On the store's own
//! connection, `PRAGMA max_page_count` stops the Group file growing, and a
//! TEMP trigger makes every receipt or message also need room in a capped
//! temp table: SQLite answers `SQLITE_FULL` in the middle of the write, as a
//! full disk does. Closing the connection drops the caps and triggers, as
//! space coming back would; a failed write closes it by itself.
use crate::{Error, Id, Service, SoftwareKey};
use spaces_core::{
    wire::{messages::List, owner::Append, Challenge, Frame, Login, Message, Proof, FRAME},
    Command::*,
    Error::Denied,
    Selection,
};

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

/// Nothing more fits until the store's connection closes.
fn fill(store: &Service, group: Id) {
    store
        .with(group, |db| {
            db.execute_batch(
                "CREATE TEMP TABLE IF NOT EXISTS ballast(b BLOB);
                 CREATE TEMP TRIGGER IF NOT EXISTS full_receipts AFTER INSERT ON main.receipts
                 BEGIN INSERT INTO ballast VALUES(zeroblob(65536)); END;
                 CREATE TEMP TRIGGER IF NOT EXISTS full_messages AFTER INSERT ON main.messages
                 BEGIN INSERT INTO ballast VALUES(zeroblob(65536)); END;
                 CREATE TEMP TRIGGER IF NOT EXISTS full_pending AFTER INSERT ON main.pending
                 BEGIN INSERT INTO ballast VALUES(zeroblob(65536)); END;",
            )?;
            let requests: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='device_requests')",
                [],
                |r| r.get(0),
            )?;
            if requests {
                db.execute_batch(
                    "CREATE TEMP TRIGGER IF NOT EXISTS full_requests
                     AFTER INSERT ON main.device_requests
                     BEGIN INSERT INTO ballast VALUES(zeroblob(65536)); END;",
                )?;
            }
            for schema in ["main", "temp"] {
                let pages: i64 =
                    db.query_row(&format!("PRAGMA {schema}.page_count"), [], |r| r.get(0))?;
                db.pragma_update(Some(schema), "max_page_count", pages)?;
            }
            Ok(())
        })
        .unwrap();
}

fn full<T: std::fmt::Debug>(result: crate::Result<T>) {
    let err = result.unwrap_err();
    assert!(err.is_disk_fault(), "{err:?}");
}

/// Rows a refused write must not have left behind.
fn rows(store: &Service, group: Id) -> Vec<i64> {
    let tables = [
        "receipts",
        "messages",
        "members",
        "devices",
        "channels",
        "channel_members",
    ];
    store
        .with(group, |db| {
            let mut out = Vec::new();
            for table in tables {
                let sql = format!("SELECT count(*) FROM {table}");
                out.push(db.query_row(&sql, [], |r| r.get(0))?);
            }
            let owner: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='owner_entries')",
                [],
                |r| r.get(0),
            )?;
            if owner {
                out.push(db.query_row("SELECT count(*) FROM owner_entries", [], |r| r.get(0))?);
            }
            Ok(out)
        })
        .unwrap()
}

fn message(group: Id, channel: Id, member: Id, id: u8, text: String) -> Vec<u8> {
    Message {
        group,
        channel,
        member,
        author: key(1).public_key(),
        id: [id; 16],
        created: 1,
        text,
    }
    .signed(&key(1))
    .unwrap()
}

#[test]
fn a_full_disk_refuses_the_whole_write_and_a_retry_commits_it_once() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    let first = message(g.group, g.general, g.owner, 1, "first".into());
    owner.send(&first, 1).unwrap();
    let before = rows(&store, g.group);

    // A message, a person, a channel and an owner entry.
    let long = message(g.group, g.general, g.owner, 2, "x".repeat(12_000));
    let admit = Admit {
        display: "Jo".into(),
        key: key(2).public_key(),
        admin: false,
    };
    let room = Create(Selection {
        name: "Room".into(),
        members: vec![g.owner],
        bots: vec![],
    });
    let stream = spaces_core::wire::owner::request_stream(g.group, [7; 16]);
    let entry = Append {
        owner: g.owner,
        stream,
        expected: spaces_core::wire::owner::GENESIS,
        intent: [3; 32],
        sealed: vec![9; 20_000],
        effect: false,
    };
    for _ in 0..2 {
        fill(&store, g.group);
        full(owner.send(&long, 2));
        fill(&store, g.group);
        full(owner.apply([2; 16], 1, admit.clone()));
        fill(&store, g.group);
        full(owner.apply([3; 16], 1, room.clone()));
        fill(&store, g.group);
        full(owner.owner_append(&entry, None));
        assert_eq!(rows(&store, g.group), before);
        // Reads go on meanwhile.
        fill(&store, g.group);
        let page = owner
            .listing(&List::newest(g.general, 12), FRAME, 3)
            .unwrap();
        assert_eq!(page.head, 1);
        assert_eq!(owner.view().unwrap().revision, 1);
        assert_eq!(owner.send(&first, 3).unwrap().seq, 1, "a replay");
    }

    // Space came back. The replay above kept the capped connection open.
    store.close(g.group);
    // Each retry with its operation ID commits once.
    let ack = owner.send(&long, 4).unwrap();
    assert_eq!(ack.seq, 2);
    assert_eq!(owner.send(&long, 5).unwrap(), ack);
    let jo = owner.apply([2; 16], 1, admit.clone()).unwrap();
    assert_eq!(owner.apply([2; 16], 1, admit).unwrap(), jo);
    let made = owner.apply([3; 16], 2, room.clone()).unwrap();
    assert_eq!(owner.apply([3; 16], 2, room).unwrap(), made);
    let stored = owner.owner_append(&entry, None).unwrap();
    assert_eq!(owner.owner_append(&entry, None).unwrap(), {
        let spaces_core::wire::owner::Appended::Recorded {
            seq, hash, receipt, ..
        } = stored
        else {
            panic!("{stored:?}");
        };
        spaces_core::wire::owner::Appended::Recorded {
            seq,
            hash,
            receipt,
            replay: true,
        }
    });
    let after = rows(&store, g.group);
    // A receipt each for the person and the channel (a message is its own),
    // a message, a person and device, a channel and its member, an entry.
    let grown: Vec<i64> = before.iter().zip(&after).map(|(b, a)| a - b).collect();
    assert_eq!(&grown[..6], &[2, 1, 1, 1, 1, 1]);
    assert_eq!(after.len(), 7);
    assert_eq!(after[6], 1);
    assert_eq!(owner.view().unwrap().revision, 3);

    // A full disk is never a refusal: authorization is decided as before.
    fill(&store, g.group);
    let member = store.session(g.group, &key(2)).unwrap();
    assert!(matches!(
        member.apply([4; 16], 3, Rename("Other".into())),
        Err(Error::Policy(Denied))
    ));
}

#[test]
fn only_a_full_or_failing_disk_is_a_disk_fault() {
    use rusqlite::ffi;
    let sqlite = |code| Error::Storage(rusqlite::Error::SqliteFailure(ffi::Error::new(code), None));
    assert!(sqlite(ffi::SQLITE_FULL).is_disk_fault());
    assert!(sqlite(ffi::SQLITE_IOERR_WRITE).is_disk_fault());
    assert!(sqlite(ffi::SQLITE_IOERR_FSYNC).is_disk_fault());
    let space = std::io::Error::from(std::io::ErrorKind::StorageFull);
    assert!(Error::Io(space).is_disk_fault());
    #[cfg(windows)]
    {
        for code in [39, 112, 1117] {
            let err = Error::Io(std::io::Error::from_raw_os_error(code));
            assert!(err.is_disk_fault(), "windows code {code}");
        }
        for code in [2, 5] {
            let err = Error::Io(std::io::Error::from_raw_os_error(code));
            assert!(!err.is_disk_fault(), "windows code {code}");
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        for code in [5, 28, 122] {
            let err = Error::Io(std::io::Error::from_raw_os_error(code));
            assert!(err.is_disk_fault(), "linux/android code {code}");
        }
        for code in [2, 13] {
            let err = Error::Io(std::io::Error::from_raw_os_error(code));
            assert!(!err.is_disk_fault(), "linux/android code {code}");
        }
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    ))]
    {
        for code in [5, 28, 69] {
            let err = Error::Io(std::io::Error::from_raw_os_error(code));
            assert!(err.is_disk_fault(), "bsd/darwin code {code}");
        }
        for code in [2, 13] {
            let err = Error::Io(std::io::Error::from_raw_os_error(code));
            assert!(!err.is_disk_fault(), "bsd/darwin code {code}");
        }
    }
    assert!(!sqlite(ffi::SQLITE_CORRUPT).is_disk_fault());
    assert!(!sqlite(ffi::SQLITE_CANTOPEN).is_disk_fault());
    let missing = std::io::Error::from(std::io::ErrorKind::NotFound);
    assert!(!Error::Io(missing).is_disk_fault());
    assert!(!Error::Busy.is_disk_fault());
    assert!(!Error::Policy(Denied).is_disk_fault());
}

fn raw_disk_io_error() -> std::io::Error {
    // ERROR_IO_DEVICE on Windows, EIO on Unix: neither maps to StorageFull.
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

#[test]
fn sync_os_disk_error_propagates_and_create_recovers() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let spaces = store.spaces.clone();
    let boundary = spaces.parent().unwrap().to_owned();
    let op = [44; 16];

    // Fail at the root directory sync before creating the Group file.
    let err = store
        .create_with_sync(&key(1), op, "Atlas", "Mina", |path| {
            if path == boundary {
                return Err(Error::Io(raw_disk_io_error()));
            }
            crate::files::sync_directory(path)
        })
        .unwrap_err();
    assert!(err.is_disk_fault(), "{err:?}");
    let group = store.reserved(key(1).public_key(), op).unwrap().unwrap();
    let dir = spaces.join(hex::encode(group));

    // Fail at the Group directory sync after the Group file has committed.
    let err = store
        .create_with_sync(&key(1), op, "Atlas", "Mina", |path| {
            if path == dir {
                return Err(Error::Io(raw_disk_io_error()));
            }
            crate::files::sync_directory(path)
        })
        .unwrap_err();
    assert!(err.is_disk_fault(), "{err:?}");
    assert!(dir.join("space.sqlite").exists());

    // Retrying the same operation finishes the barriers and recovers the receipt.
    let created = store.create(&key(1), op, "Atlas", "Mina").unwrap();
    assert_eq!(created.group, group);
    assert_eq!(store.create(&key(1), op, "Atlas", "Mina").unwrap(), created);
}

fn proof(group: Id, device: &SoftwareKey, login: Login) -> Proof {
    let challenge = Challenge {
        client: [1; 32],
        nonce: [2; 32],
        expires: 60_000,
    };
    let frame = Frame {
        kind: login.request_kind().into(),
        id: [3; 16],
        group: Some(group),
        body: login.body(&challenge, Some(group), [3; 16], device),
    };
    Proof::verify(&frame, challenge, 1).unwrap()
}

fn count(store: &Service, group: Id, table: &str) -> i64 {
    store
        .with(group, |db| {
            Ok(db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?)
        })
        .unwrap()
}

/// Joining and adding a device happen before a session: a full disk there
/// is a disk fault too, and the same request goes through once there is room.
#[test]
fn applications_on_a_full_disk_leave_nothing_and_go_through_after() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    let invite = owner
        .apply(
            [2; 16],
            1,
            Issue {
                expires: 100_000,
                now: 1,
            },
        )
        .unwrap()
        .id;
    // The first device request makes its table.
    let add = |n| proof(g.group, &key(n), Login::AddDevice { member: g.owner });
    store.request_device(&add(20), 10).unwrap();
    let join = proof(
        g.group,
        &key(30),
        Login::Join {
            invite,
            display: "Jo".into(),
        },
    );
    for _ in 0..2 {
        fill(&store, g.group);
        full(store.request_join(&join, 10).map(|p| p.id));
        fill(&store, g.group);
        full(store.request_device(&add(21), 10));
        assert_eq!(count(&store, g.group, "pending"), 0);
        assert_eq!(count(&store, g.group, "device_requests"), 1);
    }
    store.close(g.group);
    let pending = store.request_join(&join, 11).unwrap();
    assert_eq!(store.request_join(&join, 12).unwrap().id, pending.id);
    let request = store.request_device(&add(21), 11).unwrap();
    assert_eq!(store.request_device(&add(21), 12).unwrap().id, request.id);
    assert_eq!(count(&store, g.group, "pending"), 1);
    assert_eq!(count(&store, g.group, "device_requests"), 2);
    // An invite nobody issued is refused as before, full disk or not.
    fill(&store, g.group);
    let stranger = proof(
        g.group,
        &key(31),
        Login::Join {
            invite: [9; 16],
            display: "Al".into(),
        },
    );
    assert!(matches!(
        store.request_join(&stranger, 13),
        Err(Error::Policy(Denied))
    ));
}
