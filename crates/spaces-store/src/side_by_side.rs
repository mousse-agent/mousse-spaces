//! Groups used at the same time, by threads that meet at known points.
use crate::{
    opened::Opened, GroupLimits, Id, ManagedStore, Service, Settlement, SoftwareKey, StageRequest,
};
use std::{
    sync::{mpsc, Barrier},
    thread,
    time::Duration,
};

const WAIT: Duration = Duration::from_secs(20);

fn key() -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[1; 32]).unwrap()
}

/// Until one uses `group` and another waits for it.
fn until_waited_for(opened: &Opened, group: Id) {
    let start = std::time::Instant::now();
    while opened.users(group) < 2 {
        assert!(start.elapsed() < WAIT, "nobody waits for the Group");
        thread::yield_now();
    }
}

#[test]
fn a_busy_group_holds_up_neither_another_nor_the_catalog() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let a = store.create(&key(), [1; 16], "Atlas", "Mina").unwrap();
    let b = store.create(&key(), [2; 16], "Beta", "Mina").unwrap();
    let store = &store;
    let rename = |db: &mut rusqlite::Connection| {
        db.execute("UPDATE space SET name='Changed'", [])?;
        Ok(())
    };
    let name = |db: &mut rusqlite::Connection| {
        Ok(db.query_row("SELECT name FROM space", [], |r| r.get::<_, String>(0))?)
    };
    let (busy, is_busy) = mpsc::channel();
    let (go_on, goes_on) = mpsc::channel::<()>();
    let (read, is_read) = mpsc::channel();
    thread::scope(|s| {
        s.spawn(move || {
            let used = store.with(a.group, |db| {
                busy.send(()).unwrap();
                goes_on.recv_timeout(WAIT).unwrap();
                rename(db)
            });
            used.unwrap();
        });
        is_busy.recv_timeout(WAIT).unwrap();
        s.spawn(move || read.send(store.with(a.group, name).unwrap()).unwrap());
        until_waited_for(&store.opened, a.group);

        // Opened anew, from the catalog, and a third one is created.
        store.close(b.group);
        assert_eq!(store.with(b.group, name).unwrap(), "Beta");
        let public = key().public_key();
        let sync = crate::files::sync_directory;
        let new = store.bootstrap((public, public, None), [3; 16], "Gamma", "Mina", None, sync);
        assert_eq!(store.with(new.unwrap().group, name).unwrap(), "Gamma");
        assert_eq!(store.reserved(public, [1; 16]).unwrap(), Some(a.group));

        // The one that waits comes after the one before it.
        assert!(is_read.try_recv().is_err());
        go_on.send(()).unwrap();
        assert_eq!(is_read.recv_timeout(WAIT).unwrap(), "Changed");
    });
}

#[test]
fn one_operation_at_the_same_time_creates_one_group() {
    let root = tempfile::tempdir().unwrap();
    let store = Service::open(root.path()).unwrap();
    let public = key().public_key();
    for op in 0..8 {
        let start = Barrier::new(4);
        let made: Vec<_> = thread::scope(|s| {
            let create = || {
                start.wait();
                let sync = crate::files::sync_directory;
                let who = (public, public, None);
                store.bootstrap(who, [op; 16], "Atlas", "Mina", None, sync)
            };
            let all: Vec<_> = (0..4).map(|_| s.spawn(create)).collect();
            all.into_iter()
                .map(|t| t.join().unwrap().unwrap())
                .collect()
        });
        assert!(made.iter().all(|m| *m == made[0]));
        let groups = std::fs::read_dir(root.path().join("spaces")).unwrap();
        assert_eq!(groups.count(), usize::from(op) + 1);
    }
}

/// Any member can ask for what is not there, again and again. Checking the
/// whole file each time would stop everybody else.
#[test]
fn an_answer_keeps_the_file_and_a_fault_closes_it() {
    use crate::{account::Refusal, Error};
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let a = store.create(&key(), [1; 16], "Atlas", "Mina").unwrap();
    let old_link = spaces_core::wire::messages::List {
        channel: a.general,
        parent: None,
        at: spaces_core::wire::messages::At::Around([9; 16]),
        limit: 9,
    };
    let mina = store.session(a.group, &key()).unwrap();
    let gone = mina.listing(&old_link, 1000, 1000);
    assert!(matches!(gone, Err(Error::Gone)));
    assert_eq!(store.opened.unused(), 1);
    let kept_after = |e: Error| {
        let _ = store.with(a.group, |_| Err::<(), _>(e));
        store.opened.unused() == 1
    };
    for answer in [
        Error::Policy(spaces_core::Error::Denied),
        Error::ReadersChanged,
        Error::Unconfirmed,
        Error::Account(Refusal::TicketUnknown),
        Error::Request,
        Error::QuestionChanged,
        Error::QuestionRemoved,
        Error::QuestionAnswered,
        Error::UpdateRequired,
    ] {
        let name = answer.to_string();
        assert!(kept_after(answer), "{name}");
    }
    assert!(!kept_after(Error::Invalid));
    assert!(!kept_after(Error::Storage(rusqlite::Error::InvalidQuery)));
}

/// More Groups than files are kept, used by several threads at once.
#[test]
fn the_files_of_many_busy_groups_stay_bounded() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let groups: Vec<Id> = (0..80)
        .map(|n| store.create(&key(), [n; 16], "Atlas", "Mina").unwrap())
        .map(|g| g.group)
        .collect();
    let (store, groups) = (&store, &groups);
    thread::scope(|s| {
        for t in 0..4 {
            s.spawn(move || {
                for n in 0..160 {
                    let group = groups[(n * 7 + t * 20) % groups.len()];
                    let count = |db: &mut rusqlite::Connection| {
                        db.execute("UPDATE space SET revision=revision+1", [])?;
                        Ok(())
                    };
                    store.with(group, count).unwrap();
                    // Those that nobody uses, and one for each other thread.
                    assert!(store.opened.unused() <= 64 + 3);
                }
            });
        }
    });
    assert!(store.opened.unused() <= 64);
    let total: i64 = groups
        .iter()
        .map(|g| {
            let revision = "SELECT revision-1 FROM space";
            store.with(*g, |db| {
                Ok(db.query_row(revision, [], |r| r.get::<_, i64>(0))?)
            })
        })
        .sum::<Result<_, _>>()
        .unwrap();
    assert_eq!(total, 4 * 160);
}

#[test]
fn a_hosted_space_is_purged_only_after_its_last_use() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("managed");
    std::fs::create_dir(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let store = &ManagedStore::open(&root).unwrap();
    let request = |n: u8| StageRequest {
        space_id: [n; 16],
        epoch: 1,
        job_id: [n; 16],
        limits: GroupLimits {
            version: 1,
            max_people: 4,
            max_bytes: 4096,
            read_only: false,
        },
    };
    let a = store.stage(request(1)).unwrap();
    let file = crate::files::space(&root.join("spaces"), a.space_id);
    let (busy, is_busy) = mpsc::channel();
    let (go_on, goes_on) = mpsc::channel::<()>();
    let (purged, is_purged) = mpsc::channel();
    thread::scope(|s| {
        let used = &file;
        s.spawn(move || {
            store.opened.hold(a.space_id, |held| {
                let read = store.with_held(held, a, |db| {
                    busy.send(()).unwrap();
                    goes_on.recv_timeout(WAIT).unwrap();
                    assert!(used.exists());
                    Ok(db.query_row("SELECT count(*) FROM stage", [], |r| r.get::<_, i64>(0))?)
                });
                assert_eq!(read.unwrap(), 1);
            });
        });
        is_busy.recv_timeout(WAIT).unwrap();
        s.spawn(move || {
            let settled = store.settle(a.space_id, 1, "cancel", 1).unwrap();
            purged.send(settled).unwrap();
        });
        until_waited_for(&store.opened, a.space_id);

        // Another Space is staged and purged meanwhile.
        let b = store.stage(request(2)).unwrap();
        let settled = store.settle(b.space_id, 1, "expire", 1).unwrap();
        assert!(matches!(settled, Settlement::Purged(r) if r == "expired"));

        assert!(is_purged.try_recv().is_err());
        go_on.send(()).unwrap();
        let settled = is_purged.recv_timeout(WAIT).unwrap();
        assert!(matches!(settled, Settlement::Purged(r) if r == "cancelled"));
    });
    assert!(!file.exists());
    assert!(store.assignment(a.space_id).unwrap().is_none());
}
