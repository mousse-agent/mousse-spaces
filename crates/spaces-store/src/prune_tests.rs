//! Requests and listings clean up what expired, by index, and never sweep
//! every row: under a burst each costs what it removes.
use crate::{Id, Service, SoftwareKey};
use spaces_core::{
    wire::{Challenge, Frame, Login, Proof},
    Command::Issue,
};

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

fn join(group: Id, n: u8, invite: Id) -> Proof {
    let challenge = Challenge {
        client: [1; 32],
        nonce: [2; 32],
        expires: 60_000,
    };
    let login = Login::Join {
        invite,
        display: "Jo".into(),
    };
    let frame = Frame {
        kind: login.request_kind().into(),
        id: [3; 16],
        group: Some(group),
        body: login.body(&challenge, Some(group), [3; 16], &key(n)),
    };
    Proof::verify(&frame, challenge, 1).unwrap()
}

fn count(store: &Service, group: Id, sql: &str) -> i64 {
    store
        .with(group, |db| Ok(db.query_row(sql, [], |r| r.get(0))?))
        .unwrap()
}

#[test]
fn a_request_removes_what_expired_and_its_own_bound_rows_by_index() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    let soon = owner
        .apply(
            [2; 16],
            1,
            Issue {
                expires: 100,
                now: 1,
            },
        )
        .unwrap()
        .id;
    let later = owner
        .apply(
            [3; 16],
            2,
            Issue {
                expires: 1000,
                now: 1,
            },
        )
        .unwrap()
        .id;
    for n in 10..15 {
        store.request_join(&join(g.group, n, soon), 2).unwrap();
    }
    store.request_join(&join(g.group, 20, later), 2).unwrap();
    store.request_join(&join(g.group, 21, later), 2).unwrap();
    assert_eq!(count(&store, g.group, "SELECT count(*) FROM pending"), 7);

    // Both lookups go by index, never through every request.
    let plan = store
        .with(g.group, |db| {
            let mut q = db.prepare(
                "EXPLAIN QUERY PLAN SELECT p.id FROM pending p JOIN invites i ON i.id=p.invite
                 WHERE i.expires<=?1 UNION ALL SELECT id FROM pending WHERE applicant=?2",
            )?;
            let rows = q.query_map(rusqlite::params![1, [0u8; 65]], |r| r.get::<_, String>(3))?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .unwrap();
    assert!(
        plan.iter().any(|p| p.contains("invites_by_expiry")),
        "{plan:?}"
    );
    assert!(
        plan.iter().any(|p| p.contains("pending_by_applicant")),
        "{plan:?}"
    );
    assert!(!plan.iter().any(|p| p == "SCAN p"), "{plan:?}");

    // At 100 the first invitation and its five requests go with the next one.
    store.request_join(&join(g.group, 22, later), 100).unwrap();
    assert_eq!(count(&store, g.group, "SELECT count(*) FROM pending"), 3);
    assert_eq!(count(&store, g.group, "SELECT count(*) FROM invites"), 1);

    // A key bound outside an admission is hidden from moderators at once,
    // and its request goes when it next asks.
    store
        .with(g.group, |db| {
            db.execute(
                "INSERT INTO devices(id,member_id,pub) VALUES(?,?,?)",
                rusqlite::params![
                    [9u8; 16],
                    g.owner,
                    key(20).public_key().as_bytes().as_slice()
                ],
            )?;
            Ok(())
        })
        .unwrap();
    let waiting = owner.pending(100, None, 16).unwrap();
    assert_eq!(waiting.len(), 2);
    assert!(waiting.iter().all(|p| p.applicant != key(20).public_key()));
    assert_eq!(count(&store, g.group, "SELECT count(*) FROM pending"), 3);
    assert!(store.request_join(&join(g.group, 20, later), 101).is_err());
    assert_eq!(count(&store, g.group, "SELECT count(*) FROM pending"), 2);
}

/// Next pages of join and device requests start at their cursor, and an
/// approval removes only the requests it settles.
#[test]
fn next_request_pages_search_by_cursor_and_approvals_clean_up_only_their_own() {
    use spaces_core::Command::{Admit, Decide};
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    let a = owner
        .apply(
            [2; 16],
            1,
            Issue {
                expires: 1000,
                now: 1,
            },
        )
        .unwrap()
        .id;
    let b = owner
        .apply(
            [3; 16],
            2,
            Issue {
                expires: 1000,
                now: 1,
            },
        )
        .unwrap()
        .id;
    let mut asked = Vec::new();
    for n in 10..14 {
        asked.push(store.request_join(&join(g.group, n, a), 2).unwrap());
    }
    store.request_join(&join(g.group, 20, b), 2).unwrap();
    store.request_join(&join(g.group, 21, b), 2).unwrap();
    // Key 21 also asks to be a device of Mina's.
    let challenge = Challenge {
        client: [1; 32],
        nonce: [2; 32],
        expires: 60_000,
    };
    let login = Login::AddDevice { member: g.owner };
    let frame = Frame {
        kind: login.request_kind().into(),
        id: [4; 16],
        group: Some(g.group),
        body: login.body(&challenge, Some(g.group), [4; 16], &key(21)),
    };
    let add = Proof::verify(&frame, challenge, 1).unwrap();
    store.request_device(&add, 2).unwrap();

    let plan = |sql: String, args: usize| {
        store
            .with(g.group, |db| {
                let mut q = db.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
                let values: Vec<rusqlite::types::Value> =
                    [1i64.into(), 16i64.into(), vec![0u8; 16].into()][..args].to_vec();
                let rows = q.query_map(rusqlite::params_from_iter(values), |r| {
                    r.get::<_, String>(3)
                })?;
                Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
            })
            .unwrap()
    };
    let pending = plan(crate::exchange::pending_page_sql(true), 3);
    assert!(
        pending
            .iter()
            .any(|p| p.starts_with("SEARCH p") && p.contains("id>?")),
        "{pending:?}"
    );
    let requests = plan(crate::devices::requests_sql(Some(true)), 3);
    assert!(
        requests
            .iter()
            .any(|p| p.starts_with("SEARCH r") && p.contains("id>?")),
        "{requests:?}"
    );

    // Admitting key 21 removes only its join and device requests.
    let mut revision = 3;
    revision = owner
        .apply(
            [5; 16],
            revision,
            Admit {
                display: "Al".into(),
                key: key(21).public_key(),
                admin: false,
            },
        )
        .unwrap()
        .revision;
    assert_eq!(count(&store, g.group, "SELECT count(*) FROM pending"), 5);
    assert_eq!(
        count(&store, g.group, "SELECT count(*) FROM device_requests"),
        0
    );
    // Approving one request on `a` uses up `a`, its other requests with it.
    let first = &asked[0];
    owner
        .apply(
            [6; 16],
            revision,
            Decide {
                id: first.id,
                applicant: key(10).public_key(),
                approve: true,
                expires: 1000,
                now: 3,
            },
        )
        .unwrap();
    assert_eq!(count(&store, g.group, "SELECT count(*) FROM pending"), 1);
    assert_eq!(count(&store, g.group, "SELECT count(*) FROM invites"), 1);
    let left = owner.pending(3, None, 16).unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].applicant, key(20).public_key());
}

/// A join decision and a device approval clean up what expired, by index,
/// and never sweep every request: a stale row elsewhere stays until its own
/// cleanup. A refused stale decision still keeps the expiry it saw.
#[test]
fn decisions_and_device_approvals_remove_only_what_expired() {
    use spaces_core::Command::{ApproveDevice, Decide};
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    let soon = owner
        .apply(
            [2; 16],
            1,
            Issue {
                expires: 100,
                now: 1,
            },
        )
        .unwrap()
        .id;
    let later = owner
        .apply(
            [3; 16],
            2,
            Issue {
                expires: 1000,
                now: 1,
            },
        )
        .unwrap()
        .id;
    store.request_join(&join(g.group, 10, soon), 2).unwrap();
    let waiting = store.request_join(&join(g.group, 20, later), 2).unwrap();
    // Key 21 asks, then is bound outside an admission: a row only the
    // full cleanup at an access change would remove.
    store.request_join(&join(g.group, 21, later), 2).unwrap();
    store
        .with(g.group, |db| {
            db.execute(
                "INSERT INTO devices(id,member_id,pub) VALUES(?,?,?)",
                rusqlite::params![
                    [9u8; 16],
                    g.owner,
                    key(21).public_key().as_bytes().as_slice()
                ],
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(count(&store, g.group, "SELECT count(*) FROM pending"), 3);
    // A stale decision at 100 is refused, and the expired invitation and
    // its request are gone all the same.
    let stale = Decide {
        id: waiting.id,
        applicant: key(20).public_key(),
        approve: false,
        expires: 1000,
        now: 100,
    };
    assert!(owner.apply([4; 16], 1, stale).is_err());
    assert_eq!(count(&store, g.group, "SELECT count(*) FROM invites"), 1);
    assert_eq!(count(&store, g.group, "SELECT count(*) FROM pending"), 2);
    // The bound key's row was not swept; listings already skip it.
    assert!(owner
        .pending(100, None, 16)
        .unwrap()
        .iter()
        .all(|p| p.applicant != key(21).public_key()));

    // A device approval: an expired request is not found, and other open
    // requests stay.
    let add = |n: u8| {
        let challenge = Challenge {
            client: [1; 32],
            nonce: [2; 32],
            expires: 60_000,
        };
        let login = Login::AddDevice { member: g.owner };
        let frame = Frame {
            kind: login.request_kind().into(),
            id: [4; 16],
            group: Some(g.group),
            body: login.body(&challenge, Some(g.group), [4; 16], &key(n)),
        };
        Proof::verify(&frame, challenge, 1).unwrap()
    };
    let old = store.request_device(&add(30), 10).unwrap();
    let fresh = store.request_device(&add(31), 500_000).unwrap();
    let other = store.request_device(&add(32), 500_000).unwrap();
    let late = 10 + crate::devices::REQUEST_LIFETIME;
    let revision = owner.view().unwrap().revision;
    assert!(owner
        .apply(
            [5; 16],
            revision,
            ApproveDevice {
                id: old.id,
                applicant: key(30).public_key(),
                now: late,
            },
        )
        .is_err());
    owner
        .apply(
            [6; 16],
            revision,
            ApproveDevice {
                id: fresh.id,
                applicant: key(31).public_key(),
                now: late,
            },
        )
        .unwrap();
    let left: Vec<Id> = store
        .with(g.group, |db| {
            let mut q = db.prepare("SELECT id FROM device_requests")?;
            let rows = q.query_map([], |r| r.get(0))?;
            Ok(rows.collect::<rusqlite::Result<Vec<Id>>>()?)
        })
        .unwrap();
    assert_eq!(left, vec![other.id]);
}
