use rusqlite::Connection;
use spaces_core::Error::{Conflict, Limit, Stale};
use spaces_store::{Error, GroupLimits, ManagedStore, Service, StageRequest};
use std::{
    fs,
    path::{Path, PathBuf},
};

fn private_root() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    root
}

fn request() -> StageRequest {
    StageRequest {
        space_id: [1; 16],
        epoch: 4,
        job_id: [2; 16],
        limits: GroupLimits {
            version: 3,
            max_people: 5,
            max_bytes: 5000,
            read_only: false,
        },
    }
}

fn file(root: &Path, req: StageRequest) -> PathBuf {
    root.join("spaces")
        .join(hex::encode(req.space_id))
        .join("space.sqlite")
}

#[test]
fn replay_binds_the_assignment_and_leaves_all_content_empty() {
    let root = private_root();
    let path = root.path();
    let req = request();
    let store = ManagedStore::open(path).unwrap();
    assert!(matches!(ManagedStore::open(path), Err(Error::Busy)));
    let receipt = store.stage(req).unwrap();
    assert_eq!(
        (receipt.space_id, receipt.epoch, receipt.job_id),
        (req.space_id, req.epoch, req.job_id)
    );
    drop(store);
    assert!(Service::open(path).is_err());
    let store = ManagedStore::open(path).unwrap();
    assert_eq!(store.stage(req).unwrap(), receipt);
    for changed in [
        StageRequest {
            job_id: [3; 16],
            ..req
        },
        StageRequest {
            space_id: [3; 16],
            ..req
        },
        StageRequest { epoch: 5, ..req },
        StageRequest {
            limits: GroupLimits {
                version: 4,
                ..req.limits
            },
            ..req
        },
        StageRequest {
            limits: GroupLimits {
                max_people: 4,
                ..req.limits
            },
            ..req
        },
        StageRequest {
            limits: GroupLimits {
                max_bytes: 4999,
                ..req.limits
            },
            ..req
        },
        StageRequest {
            limits: GroupLimits {
                read_only: true,
                ..req.limits
            },
            ..req
        },
    ] {
        assert!(matches!(store.stage(changed), Err(Error::Policy(Conflict))));
    }
    assert!(matches!(
        store.stage(StageRequest {
            epoch: 3,
            job_id: [4; 16],
            ..req
        }),
        Err(Error::Policy(Stale))
    ));
    assert_eq!(store.stage(req).unwrap(), receipt);
    drop(store);
    assert_eq!(fs::read_dir(path.join("spaces")).unwrap().count(), 1);
    let db = Connection::open(file(path, req)).unwrap();
    for table in [
        "space", "members", "devices", "channels", "bots", "messages", "receipts", "invites",
        "pending",
    ] {
        let count: i64 = db
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0, "{table}");
    }
    let policy: (i64, i64, i64, bool) = db
        .query_row(
            "SELECT version,max_people,max_bytes,read_only FROM admission",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(policy, (3, 5, 5000, false));
}

#[test]
fn invalid_counters_do_not_reserve_a_job() {
    let root = private_root();
    let store = ManagedStore::open(root.path()).unwrap();
    let req = request();
    for bad in [
        StageRequest { epoch: 0, ..req },
        StageRequest {
            epoch: u64::MAX,
            ..req
        },
        StageRequest {
            limits: GroupLimits {
                version: 0,
                ..req.limits
            },
            ..req
        },
        StageRequest {
            limits: GroupLimits {
                max_bytes: u64::MAX,
                ..req.limits
            },
            ..req
        },
    ] {
        assert!(matches!(store.stage(bad), Err(Error::Policy(Limit))));
    }
    let frozen = StageRequest {
        epoch: i64::MAX as u64,
        limits: GroupLimits {
            version: 1,
            max_people: 0,
            max_bytes: 0,
            read_only: true,
        },
        ..req
    };
    let receipt = store.stage(frozen).unwrap();
    assert_eq!(store.stage(frozen).unwrap(), receipt);
    // What Plus signs for a Group without limits.
    let unlimited = StageRequest {
        space_id: [9; 16],
        job_id: [9; 16],
        limits: GroupLimits {
            version: 1,
            max_people: i64::MAX as u64,
            max_bytes: i64::MAX as u64,
            read_only: false,
        },
        ..req
    };
    let receipt = store.stage(unlimited).unwrap();
    assert_eq!(store.stage(unlimited).unwrap(), receipt);
}

#[test]
fn standalone_and_managed_files_are_not_interchangeable() {
    let local = private_root();
    let root = private_root();
    let key = spaces_store::SoftwareKey::from_secret_bytes(&[3; 32]).unwrap();
    let mut service = Service::open(local.path()).unwrap();
    let created = service.create(&key, [5; 16], "Local", "Jo").unwrap();
    drop(service);
    assert!(ManagedStore::open(local.path()).is_err());
    assert!(!local.path().join("managed.v1").exists());

    // Even for the same Space ID a misplaced file must fail before recovery.
    let req = StageRequest {
        space_id: created.group,
        ..request()
    };
    ManagedStore::open(root.path()).unwrap().stage(req).unwrap();
    let staged = file(root.path(), req);
    let standalone = file(local.path(), req);
    assert!(Service::open(staged.parent().unwrap()).is_err());
    let empty = fs::read(&staged).unwrap();
    let full = fs::read(&standalone).unwrap();
    fs::write(&standalone, &empty).unwrap();
    fs::write(&staged, &full).unwrap();
    assert!(Service::open(local.path())
        .unwrap()
        .session(req.space_id, &key)
        .is_err());
    assert!(ManagedStore::open(root.path()).unwrap().stage(req).is_err());
    assert_eq!(fs::read(&standalone).unwrap(), empty);
    assert_eq!(fs::read(&staged).unwrap(), full);

    fs::remove_file(root.path().join("catalog.sqlite")).unwrap();
    assert!(Service::open(root.path()).is_err());
    assert!(ManagedStore::open(root.path()).is_err());
    assert!(!root.path().join("catalog.sqlite").exists());
}

#[test]
fn verify_the_actual_stage_on_every_replay() {
    let root = private_root();
    let req = request();
    let other = StageRequest {
        space_id: [7; 16],
        job_id: [8; 16],
        ..req
    };
    let open = || ManagedStore::open(root.path()).unwrap();
    let store = open();
    let first = store.stage(req).unwrap();
    let second = store.stage(other).unwrap();
    assert_ne!(first.handle, second.handle);
    drop(store);
    let path = file(root.path(), req);
    let original = fs::read(&path).unwrap();
    for sql in [
        "UPDATE stage SET handle=zeroblob(16)",
        "UPDATE stage SET epoch=epoch+1",
        "UPDATE admission SET max_bytes=max_bytes+1",
        "INSERT INTO members(id,display,role) VALUES(zeroblob(16),'Jo','owner')",
    ] {
        fs::write(&path, &original).unwrap();
        Connection::open(&path).unwrap().execute_batch(sql).unwrap();
        let changed = fs::read(&path).unwrap();
        assert!(open().stage(req).is_err());
        assert_eq!(fs::read(&path).unwrap(), changed);
    }
    fs::remove_file(&path).unwrap();
    assert!(open().stage(req).is_err());
    assert!(!path.exists());
    assert_eq!(open().stage(other).unwrap(), second);
}

#[cfg(any(unix, windows))]
#[test]
fn unsafe_paths_and_linked_files_fail_closed() {
    let root = private_root();
    let outside = private_root();
    let req = request();
    assert!(ManagedStore::open(".").is_err());
    assert!(ManagedStore::open(root.path().join("child/..")).is_err());
    #[cfg(unix)]
    {
        let alias = outside.path().join("alias");
        std::os::unix::fs::symlink(root.path(), &alias).unwrap();
        assert!(ManagedStore::open(alias.join(".")).is_err());
    }
    let store = ManagedStore::open(root.path()).unwrap();
    let receipt = store.stage(req).unwrap();
    drop(store);
    let path = file(root.path(), req);
    let link = outside.path().join("link");
    fs::hard_link(&path, &link).unwrap();
    assert!(ManagedStore::open(root.path()).unwrap().stage(req).is_err());
    fs::remove_file(&link).unwrap();
    fs::write(&link, b"untouched").unwrap();
    let wal = path.with_file_name("space.sqlite-wal");
    fs::hard_link(&link, &wal).unwrap();
    assert!(ManagedStore::open(root.path()).unwrap().stage(req).is_err());
    assert_eq!(fs::read(&link).unwrap(), b"untouched");
    fs::remove_file(wal).unwrap();
    assert_eq!(
        ManagedStore::open(root.path()).unwrap().stage(req).unwrap(),
        receipt
    );
}
