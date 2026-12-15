use super::*;
use spaces_store::GroupLimits;

#[test]
fn approval_rechecks_policy_without_consuming_the_pending_request() {
    let root = tempfile::tempdir().unwrap();
    let mut service = Service::open(root.path()).unwrap();
    let owner = key(1);
    let g = service.create(&owner, [99; 16], "Atlas", "Owner").unwrap();
    let group = g.group;
    let remote = service.remote(&proof(group, &owner, Login::Open)).unwrap();
    let sign = |n: u8, action| {
        Mutation {
            op: [n; 16],
            revision: Some(u64::from(n)),
            action,
        }
        .signed(&owner, Some(group), Some(g.owner), 500)
    };
    let refresh = |version, max_people, max_bytes| {
        service
            .set_limits(
                group,
                GroupLimits {
                    version,
                    max_people,
                    max_bytes,
                    read_only: false,
                },
            )
            .unwrap()
    };
    let initial = service.usage(group).unwrap().logical_bytes;
    let issued = initial + 42 + 137;
    let requested = issued + 98 + 2;
    let approved = issued - 42 + 18 + 2 + 98 + 81 + 137;
    refresh(1, 1, requested - 1);
    let invite = remote
        .apply_signed(&sign(1, Action::Invite(100)), 1)
        .unwrap()
        .0;
    assert_eq!(service.usage(group).unwrap().logical_bytes, issued);
    let applicant = join(group, &key(2), invite.id);
    assert!(matches!(
        service.request_join(&applicant, 2),
        Err(Policy(Limit))
    ));
    assert_eq!(service.usage(group).unwrap().logical_bytes, issued);
    refresh(2, 1, approved);
    let pending = service.request_join(&applicant, 2).unwrap();
    assert_eq!(service.usage(group).unwrap().logical_bytes, requested);
    let accept = sign(
        2,
        Action::Decide {
            pending: pending.clone(),
            approve: true,
        },
    );
    assert!(matches!(
        remote.apply_signed(&accept, 3),
        Err(Policy(Limit))
    ));
    refresh(3, 2, approved - 1);
    assert!(matches!(
        remote.apply_signed(&accept, 3),
        Err(Policy(Limit))
    ));
    assert_eq!(service.request_join(&applicant, 4).unwrap().id, pending.id);
    assert_eq!(service.usage(group).unwrap().logical_bytes, requested);
    assert_eq!(remote.view().unwrap().revision, 2);
    assert!(matches!(
        service.remote(&proof(group, &key(2), Login::Open)),
        Err(Policy(Denied))
    ));
    refresh(4, 2, approved);
    let receipt = remote.apply_signed(&accept, 4).unwrap().0;
    assert_eq!(service.usage(group).unwrap().logical_bytes, approved);
    refresh(5, 0, 0);
    assert_eq!(remote.command_status(&accept).unwrap().0, receipt);
    assert_eq!(remote.apply_signed(&accept, 5).unwrap().0, receipt);
    assert_eq!(service.usage(group).unwrap().logical_bytes, approved);
    assert!(remote.pending(5, None, 1).unwrap().is_empty());
    assert!(service.remote(&proof(group, &key(2), Login::Open)).is_ok());
}

#[test]
fn extra_device_is_metadata_and_missing_policy_never_grants_capacity() {
    let root = tempfile::tempdir().unwrap();
    let mut service = Service::open(root.path()).unwrap();
    let g = service
        .create_with_limits(
            key(1).public_key(),
            [1; 16],
            "Atlas",
            "Owner",
            GroupLimits {
                version: 1,
                max_people: 1,
                max_bytes: 10_000,
                read_only: false,
            },
        )
        .unwrap();
    let before = service.usage(g.group).unwrap();
    drop(service);
    let db = offline(root.path(), g.group);
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        3
    );
    db.execute(
        "INSERT INTO devices(id,member_id,pub) VALUES(?,?,?)",
        params![
            [5u8; 16],
            g.owner,
            key(2).public_key().as_bytes().as_slice()
        ],
    )
    .unwrap();
    drop(db);
    let service = Service::open(root.path()).unwrap();
    let usage = service.usage(g.group).unwrap();
    assert_eq!(usage.active_people, 1);
    assert_eq!(usage.logical_bytes, before.logical_bytes + 98);
    let second = service.session(g.group, &key(2)).unwrap();
    second
        .apply(
            [2; 16],
            1,
            Command::RegisterBot {
                name: "Bot".into(),
                key: key(3).public_key(),
            },
        )
        .unwrap();
    assert_eq!(service.usage(g.group).unwrap().active_people, 1);
    drop(service);
    offline(root.path(), g.group)
        .execute("DELETE FROM admission", [])
        .unwrap();
    let service = Service::open(root.path()).unwrap();
    assert!(service.limits(g.group).is_err());
    let owner = service.session(g.group, &key(1)).unwrap();
    assert!(owner
        .apply([3; 16], 2, Command::Rename("Other".into()))
        .is_err());
    assert_eq!(owner.view().unwrap().revision, 2);
}
