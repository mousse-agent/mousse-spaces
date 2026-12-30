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
