use super::*;
use spaces_store::GroupLimits;

#[test]
fn join_requests_and_approvals_ignore_a_tiny_frozen_policy() {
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
    let tiny = GroupLimits {
        version: 1,
        max_people: 1,
        max_bytes: 1024,
        read_only: true,
    };
    service.set_limits(group, tiny).unwrap();
    let initial = service.usage(group).unwrap().logical_bytes;
    let issued = initial + 42 + 137;
    let invite = remote
        .apply_signed(&sign(1, Action::Invite(100)), 1)
        .unwrap()
        .0;
    assert_eq!(service.usage(group).unwrap().logical_bytes, issued);
    // A burst of applicants, each a pending row past the budget.
    let mut requested = issued;
    let mut pending = Vec::new();
    for n in 0..40u8 {
        let applicant = join(group, &key(100 + n), invite.id);
        pending.push(service.request_join(&applicant, 2).unwrap());
        requested += 98 + 2;
    }
    assert_eq!(service.usage(group).unwrap().logical_bytes, requested);
    assert_eq!(
        service
            .request_join(&join(group, &key(100), invite.id), 3)
            .unwrap()
            .id,
        pending[0].id
    );
    // A pending applicant is not yet a member.
    assert!(matches!(
        service.remote(&proof(group, &key(100), Login::Open)),
        Err(Policy(Denied))
    ));
    let accept = sign(
        2,
        Action::Decide {
            pending: pending[0].clone(),
            approve: true,
        },
    );
    let receipt = remote.apply_signed(&accept, 4).unwrap().0;
    // Approval uses up the invite, and with it the other requests.
    let approved = issued - 42 + 18 + 2 + 98 + 81 + 137;
    assert_eq!(service.usage(group).unwrap().logical_bytes, approved);
    assert_eq!(service.usage(group).unwrap().active_people, 2);
    assert_eq!(remote.command_status(&accept).unwrap().0, receipt);
    assert_eq!(remote.apply_signed(&accept, 5).unwrap().0, receipt);
    assert_eq!(service.usage(group).unwrap().logical_bytes, approved);
    assert!(service
        .remote(&proof(group, &key(100), Login::Open))
        .is_ok());
    // Someone who never asked is still nobody.
    assert!(matches!(
        service.remote(&proof(group, &key(99), Login::Open)),
        Err(Policy(Denied))
    ));
    assert_eq!(service.limits(group).unwrap(), Some(tiny));
}

#[test]
fn extra_device_is_metadata_and_a_missing_policy_is_reported() {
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
            .unwrap()
            % 16,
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
    // The policy decides no write, so a missing one stops none.
    let owner = service.session(g.group, &key(1)).unwrap();
    owner
        .apply([3; 16], 2, Command::Rename("Other".into()))
        .unwrap();
    assert_eq!(owner.view().unwrap().revision, 3);
}

#[test]
fn device_requests_and_mutes_ignore_a_tiny_frozen_policy() {
    let root = tempfile::tempdir().unwrap();
    let mut service = Service::open(root.path()).unwrap();
    let owner = key(1);
    let g = service.create(&owner, [99; 16], "Atlas", "Owner").unwrap();
    let group = g.group;
    let session = service.session(group, &owner).unwrap();
    let jo = session
        .apply(
            [1; 16],
            1,
            Command::Admit {
                display: "Jo".into(),
                key: key(2).public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    let tiny = GroupLimits {
        version: 1,
        max_people: 1,
        max_bytes: 1,
        read_only: true,
    };
    service.set_limits(group, tiny).unwrap();
    // A burst of new keys asking to join Jo, each an open request.
    let add = Login::AddDevice { member: jo };
    let mut requests = Vec::new();
    for n in 0..40u8 {
        requests.push(
            service
                .request_device(&proof(group, &key(100 + n), add.clone()), 10)
                .unwrap(),
        );
    }
    assert_eq!(
        service
            .request_device(&proof(group, &key(100), add.clone()), 11)
            .unwrap()
            .id,
        requests[0].id
    );
    // Only for an active member, and never a session by itself.
    assert!(matches!(
        service.request_device(
            &proof(group, &key(99), Login::AddDevice { member: [7; 16] }),
            10
        ),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        service.session(group, &key(100)),
        Err(Policy(Denied))
    ));
    // A burst of mutes from one device.
    let sign = |n: u16, muted| {
        let mut op = [0xbb; 16];
        op[..2].copy_from_slice(&n.to_be_bytes());
        Mutation {
            op,
            revision: Some(2),
            action: Action::Mute {
                channel: g.general,
                muted,
            },
        }
        .signed(&owner, Some(group), Some(g.owner), 500)
    };
    for n in 0..200u16 {
        session.apply_signed(&sign(n, n % 2 == 0), 20).unwrap();
    }
    // An outsider's mute is still refused.
    let outsider = Mutation {
        op: [0xcc; 16],
        revision: Some(2),
        action: Action::Mute {
            channel: g.general,
            muted: true,
        },
    }
    .signed(&key(99), Some(group), Some(jo), 500);
    assert!(matches!(
        session.apply_signed(&outsider, 20),
        Err(Policy(Denied))
    ));
    assert_eq!(service.limits(group).unwrap(), Some(tiny));
}
