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
    let mut store = ManagedStore::open(path).unwrap();
    assert!(matches!(ManagedStore::open(path), Err(Error::Busy)));
    let receipt = store.stage(req).unwrap();
    assert_eq!(
        (receipt.space_id, receipt.epoch, receipt.job_id),
        (req.space_id, req.epoch, req.job_id)
    );
    drop(store);
    assert!(Service::open(path).is_err());
    let mut store = ManagedStore::open(path).unwrap();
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
    let mut store = ManagedStore::open(root.path()).unwrap();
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
}
