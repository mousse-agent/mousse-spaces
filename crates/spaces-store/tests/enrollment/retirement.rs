use super::*;

pub(super) fn installed(db: &Connection) -> bool {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema
         WHERE type='trigger' AND name='retire_demoted_invites' AND tbl_name='members')",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

// Reproduce the older writer's role update and pruning without going
// through the current SetAdmin implementation or manipulating closed.
fn older_writer(db: &Connection, member: Id, role: &str) {
    assert_eq!(
        db.execute(
            "UPDATE members SET role=? WHERE id=? AND active AND role!='owner'",
            params![role, member],
        )
        .unwrap(),
        1
    );
    db.execute_batch(
        "DELETE FROM pending WHERE invite NOT IN (SELECT id FROM live_invites WHERE expires>0)
         OR applicant IN (SELECT pub FROM devices) OR applicant IN (SELECT pub FROM bots);
         DELETE FROM invites WHERE id NOT IN (SELECT id FROM live_invites WHERE expires>0);",
    )
    .unwrap();
}

fn pending_ids(db: &Connection) -> Vec<Id> {
    db.prepare("SELECT id FROM pending ORDER BY id")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[test]
fn older_writer_retires_only_the_demoted_issuers_invitations() {
    let root = tempfile::tempdir().unwrap();
    let mut service = Service::open(root.path()).unwrap();
    let group = service
        .create(&key(1), [1; 16], "Atlas", "Owner")
        .unwrap()
        .group;
    drop(service);
    assert!(installed(&offline(root.path(), group)));

    let service = Service::open(root.path()).unwrap();
    let owner = service.session(group, &key(1)).unwrap();
    let member = owner
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Rae".into(),
                key: key(2).public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    owner.apply([3; 16], 2, permissions(false, true)).unwrap();
    let issuer = service.session(group, &key(2)).unwrap();
    let issued = issuer.apply([4; 16], 3, issue(100)).unwrap();
    let request = join(group, &key(3), issued.id);
    let before = service.request_join(&request, 2).unwrap();
    let keep = owner.apply([5; 16], 4, issue(100)).unwrap();
    let other = service
        .request_join(&join(group, &key(4), keep.id), 2)
        .unwrap();
    drop(service);

    let mut db = offline(root.path(), group);
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;")
        .unwrap();
    let tx = db.transaction().unwrap();
    older_writer(&tx, member, "member");
    older_writer(&tx, member, "admin");
    older_writer(&tx, member, "admin");
    assert_eq!(pending_ids(&tx).len(), 2);
    tx.commit().unwrap();
    drop(db);

    let service = Service::open(root.path()).unwrap();
    let issuer = service.session(group, &key(2)).unwrap();
    let link = issuer.apply([6; 16], 5, issue(100)).unwrap();
    let after = service
        .request_join(&join(group, &key(5), link.id), 3)
        .unwrap();
    let owner = service.session(group, &key(1)).unwrap();
    owner
        .apply(
            [7; 16],
            6,
            Command::Admit {
                display: "Lee".into(),
                key: key(6).public_key(),
                admin: false,
            },
        )
        .unwrap();
    let unrelated = service
        .session(group, &key(6))
        .unwrap()
        .apply([8; 16], 7, issue(100))
        .unwrap();
    let peer = service
        .request_join(&join(group, &key(7), unrelated.id), 3)
        .unwrap();
    drop(service);

    let mut db = offline(root.path(), group);
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;")
        .unwrap();
    let all = pending_ids(&db);
    assert_eq!(all.len(), 4);
    let mut survivors = [other.id, peer.id];
    survivors.sort_unstable();
    let tx = db.transaction().unwrap();
    older_writer(&tx, member, "member");
    assert_eq!(pending_ids(&tx), survivors);
    tx.rollback().unwrap();
    assert_eq!(pending_ids(&db), all);
    let tx = db.transaction().unwrap();
    older_writer(&tx, member, "member");
    older_writer(&tx, member, "admin");
    tx.commit().unwrap();
    drop(db);

    assert_eq!(pending_ids(&offline(root.path(), group)), survivors);
    assert_eq!(enrollment_rows(root.path(), group), (2, 2));
    let service = Service::open(root.path()).unwrap();
    let owner = service.session(group, &key(1)).unwrap();
    let issuer = service.session(group, &key(2)).unwrap();
    assert_eq!(issuer.apply([4; 16], 3, issue(100)).unwrap(), issued);
    assert!(matches!(
        service.request_join(&request, 4),
        Err(Policy(Denied))
    ));
    for retired in [before, after] {
        assert!(matches!(
            owner.apply([9; 16], 8, approve(&retired, 4)),
            Err(Policy(Denied))
        ));
    }
    owner.apply([9; 16], 8, approve(&other, 4)).unwrap();
    owner.apply([10; 16], 9, approve(&peer, 4)).unwrap();
}
