use spaces_core::{
    wire::{messages::List, Action, Mutation, FRAME},
    Command::*,
    Error::*,
    Id, Selection,
};
use spaces_store::{Error::Policy, Service, SoftwareKey};

fn key(b: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[b; 32]).unwrap()
}
fn select(name: &str, members: &[Id], bots: &[Id]) -> Selection {
    Selection {
        name: name.into(),
        members: members.to_vec(),
        bots: bots.to_vec(),
    }
}

#[test]
fn signed_channel_names_are_checked_after_scope_and_permission() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let owner_key = key(1);
    let user_key = key(2);
    let g = store.create(&owner_key, [1; 16], "Atlas", "Mina").unwrap();
    let owner = store.session(g.group, &owner_key).unwrap();
    let member = owner
        .apply(
            [2; 16],
            1,
            Admit {
                key: user_key.public_key(),
                display: "Jo".into(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    let user = store.session(g.group, &user_key).unwrap();
    let sign = |group, actor, name: &str| {
        Mutation {
            op: [3; 16],
            revision: Some(2),
            action: Action::Private(name.into()),
        }
        .signed(&user_key, Some(group), Some(actor), 100)
    };
    let invalid = sign(g.group, member, " ");
    let mut corrupt = invalid.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    for bad in [
        corrupt,
        sign([0; 16], member, " "),
        sign(g.group, g.owner, " "),
    ] {
        assert!(matches!(user.apply_signed(&bad, 1), Err(Policy(Denied))));
    }
    assert!(matches!(
        user.apply_signed(&invalid, 100),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        user.apply_signed(&invalid, 1),
        Err(Policy(InvalidName))
    ));
    assert_eq!(user.view().unwrap().revision, 2);

    let valid = sign(g.group, member, "  Cafe\u{301} ");
    let (receipt, _) = user.apply_signed(&valid, 1).unwrap();
    assert_eq!(user.info(receipt.id).unwrap().selection.name, "Café");
    let normalized = sign(g.group, member, "Café");
    assert_eq!(user.apply_signed(&normalized, 2).unwrap().0, receipt);
    owner
        .apply([4; 16], 3, AllowChannelCreation(false))
        .unwrap();
    assert!(matches!(
        user.apply_signed(&invalid, 3),
        Err(Policy(Denied))
    ));
    assert!(matches!(user.apply_signed(&valid, 3), Err(Policy(Denied))));
}

#[test]
fn signed_selections_replace_only_channel_grants_and_recheck_receipt_access() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let other = store.create(&key(6), [1; 16], "Atlas", "Sam").unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    let admit = |n, admin| Admit {
        display: format!("Person {n}"),
        key: key(n).public_key(),
        admin,
    };
    let jo = owner.apply([2; 16], 1, admit(2, false)).unwrap().id;
    let admin = owner.apply([3; 16], 2, admit(3, true)).unwrap().id;
    let register = |n| RegisterBot {
        name: format!("Bot {n}"),
        key: key(n).public_key(),
    };
    let notes = owner.apply([4; 16], 3, register(4)).unwrap().id;
    let build = owner.apply([5; 16], 4, register(5)).unwrap().id;
    let foreign = store
        .session(other.group, &key(6))
        .unwrap()
        .apply([2; 16], 1, register(7))
        .unwrap()
        .id;
    let before = owner.info(g.general).unwrap().selection;
    let creator = store.session(g.group, &key(2)).unwrap();
    let moderator = store.session(g.group, &key(3)).unwrap();
    let allowed = store.session(g.group, &key(4)).unwrap();
    let excluded = store.session(g.group, &key(5)).unwrap();
    let signed = |n, actor, op, expected, action| {
        Mutation {
            op: [op; 16],
            revision: Some(expected),
            action,
        }
        .signed(&key(n), Some(g.group), Some(actor), 100)
    };
    let create = signed(
        2,
        jo,
        6,
        5,
        Action::CreateChannel(select(" Design ", &[jo, admin], &[notes])),
    );
    let receipt = creator.apply_signed(&create, 1).unwrap().0;
    let channel = receipt.id;
    assert_eq!(receipt.revision, 6);
    assert!(matches!(owner.info(channel), Err(Policy(Denied))));
    assert!(allowed.listing(&List::newest(channel, 1), FRAME, 5).is_ok());
    assert!(matches!(
        excluded.listing(&List::newest(channel, 1), FRAME, 5),
        Err(Policy(Denied))
    ));
    let update = |id, spec| signed(3, admin, 7, 6, Action::UpdateChannel(id, spec));
    let review = select("Review", &[admin, jo], &[build, notes]);
    for bad in [
        update(g.general, review.clone()),
        update(other.general, review.clone()),
        update(channel, select("Review", &[admin, other.owner], &[build])),
        update(channel, select("Review", &[admin], &[build, foreign])),
        update(channel, select("Review", &[admin], &[jo])),
        update(channel, select("Review", &[admin, notes], &[])),
        update(channel, select("Review", &[jo], &[])),
    ] {
        assert!(matches!(
            moderator.apply_signed(&bad, 2),
            Err(Policy(Denied))
        ));
    }
    let intrude = signed(
        1,
        g.owner,
        7,
        6,
        Action::UpdateChannel(channel, select("Review", &[g.owner], &[])),
    );
    assert!(matches!(
        owner.apply_signed(&intrude, 2),
        Err(Policy(Denied))
    ));
    let unchanged = creator.info(channel).unwrap();
    assert!(unchanged.can_manage);
    assert_eq!(unchanged.revision, 6);
    assert_eq!(unchanged.selection.name, "Design");
    assert_eq!(unchanged.selection.bots, [notes]);
    let edit = update(channel, review);
    let edited = moderator.apply_signed(&edit, 2).unwrap().0;
    assert_eq!((edited.id, edited.revision), (channel, 7));
    assert_eq!(moderator.apply_signed(&edit, 3).unwrap().0, edited);
    assert_eq!(creator.info(channel).unwrap().selection.bots.len(), 2);
    assert!(excluded
        .listing(&List::newest(channel, 1), FRAME, 5)
        .is_ok());
    let changed = update(channel, select("Review", &[admin, jo], &[build]));
    assert!(matches!(
        moderator.apply_signed(&changed, 3),
        Err(Policy(Conflict))
    ));
    owner
        .apply([8; 16], 7, AllowChannelCreation(false))
        .unwrap();
    assert!(matches!(
        creator.apply_signed(&create, 3),
        Err(Policy(Denied))
    ));
    let clear = signed(
        2,
        jo,
        9,
        8,
        Action::UpdateChannel(channel, select("Final", &[jo], &[])),
    );
    creator.apply_signed(&clear, 4).unwrap();
    assert!(matches!(
        moderator.apply_signed(&edit, 5),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        allowed.listing(&List::newest(channel, 1), FRAME, 5),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        excluded.listing(&List::newest(channel, 1), FRAME, 5),
        Err(Policy(Denied))
    ));
    let after = owner.info(g.general).unwrap().selection;
    assert_eq!(after.name, before.name);
    assert_eq!(after.members, before.members);
    assert_eq!(after.bots, before.bots);

    owner.apply([10; 16], 9, RemoveBot(build)).unwrap();
    owner.apply([11; 16], 10, RemoveMember(admin)).unwrap();
    for invalid in [
        select("Old", &[jo], &[build]),
        select("Old", &[jo, admin], &[]),
    ] {
        let edit = signed(2, jo, 12, 11, Action::UpdateChannel(channel, invalid));
        assert!(matches!(
            creator.apply_signed(&edit, 6),
            Err(Policy(Denied))
        ));
    }
    let current = creator.info(channel).unwrap();
    assert_eq!(current.revision, 11);
    assert_eq!(current.selection.name, "Final");
    assert_eq!(current.selection.members, [jo]);
    assert!(current.selection.bots.is_empty());
}

#[test]
fn group_isolation() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let mina = key(1);
    let jo = key(2);
    let runner = key(3);
    let notes = key(4);
    let build = key(5);
    let a = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let b = store.create(&key(6), [1; 16], "Atlas", "Sam").unwrap();
    let owner = store.session(a.group, &mina).unwrap();
    let other = store.session(b.group, &key(6)).unwrap();
    assert!(matches!(store.session(b.group, &mina), Err(Policy(Denied))));
    assert!(matches!(owner.info(b.general), Err(Policy(Denied))));
    let admit = |k: &SoftwareKey, name: &str, admin| Admit {
        key: k.public_key(),
        display: name.into(),
        admin,
    };
    let j = owner.apply([2; 16], 1, admit(&jo, "Jo", false)).unwrap().id;
    let r = owner
        .apply([3; 16], 2, admit(&runner, "Admin", true))
        .unwrap()
        .id;
    let admin = store.session(a.group, &runner).unwrap();
    let member = store.session(a.group, &jo).unwrap();
    let bot = |k: &SoftwareKey, name: &str| RegisterBot {
        key: k.public_key(),
        name: name.into(),
    };
    let n = admin.apply([4; 16], 3, bot(&notes, "Notes")).unwrap().id;
    let x = owner.apply([5; 16], 4, bot(&build, "Build")).unwrap().id;
    assert!(matches!(
        owner.apply([6; 16], 5, admit(&build, "Build", false)),
        Err(Policy(Denied))
    ));
    let allowed = store.session(a.group, &notes).unwrap();
    let excluded = store.session(a.group, &build).unwrap();
    let general = owner.info(a.general).unwrap();
    assert_eq!(general.selection.members.len(), 3);
    assert_eq!(general.selection.bots.len(), 2);
    assert!(!general.can_manage);
    let draft = select("Design", &[a.owner, j], &[n]);
    assert!(matches!(
        owner.apply([6; 16], 5, Update(a.general, draft.clone())),
        Err(Policy(Denied))
    ));
    let first = owner.apply([6; 16], 5, Create(draft.clone())).unwrap();
    assert_eq!(
        first,
        owner.apply([6; 16], 5, Create(draft.clone())).unwrap()
    );
    assert!(matches!(
        owner.apply([6; 16], 5, Rename("changed".into())),
        Err(Policy(Conflict))
    ));
    let ch = first.id;
    assert_eq!(allowed.view().unwrap().channels.len(), 2);
    assert!(allowed.view().unwrap().people.is_none());
    assert!(matches!(allowed.info(ch), Err(Policy(Denied))));
    assert_eq!(excluded.view().unwrap().channels.len(), 1);
    assert_eq!(admin.view().unwrap().channels.len(), 1);
    assert!(matches!(admin.info(ch), Err(Policy(Denied))));
    assert!(matches!(other.info(ch), Err(Policy(Denied))));
    assert!(!member.info(ch).unwrap().can_manage);
    assert!(matches!(
        member.apply([7; 16], 6, Update(ch, draft.clone())),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        admin.apply([7; 16], 6, Update(ch, select("new", &[r], &[]))),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        admin.apply([7; 16], 6, Create(select("dEsIgN", &[r], &[]))),
        Err(Policy(NameUnavailable))
    ));
    for invalid in [
        select("new", &[a.owner, b.owner], &[x]),
        select("new", &[a.owner, a.owner], &[]),
        select("new", &[a.owner], &[x, x]),
        select("new", &[a.owner, n], &[]),
        select("new", &[a.owner], &[x, j]),
        select("new", &[j], &[]),
    ] {
        assert!(matches!(
            owner.apply([7; 16], 6, Update(ch, invalid)),
            Err(Policy(Denied))
        ));
    }
    assert_eq!(owner.info(ch).unwrap().selection.name, "Design");
    assert_eq!(owner.info(ch).unwrap().selection.bots, vec![n]);
    assert_eq!(owner.info(ch).unwrap().selection.members.len(), 2);
    let edit = Update(ch, select("Review", &[a.owner], &[x]));
    assert!(matches!(
        owner.apply([7; 16], 5, edit.clone()),
        Err(Policy(Stale))
    ));
    owner.apply([7; 16], 6, edit).unwrap();
    assert!(matches!(member.info(ch), Err(Policy(Denied))));
    assert_eq!(allowed.view().unwrap().channels.len(), 1);
    assert_eq!(excluded.view().unwrap().channels.len(), 2);
    assert_eq!(other.view().unwrap().revision, 1);
    drop(store);

    let store = Service::open(root.path()).unwrap();
    let owner = store.session(a.group, &mina).unwrap();
    assert_eq!(owner.info(ch).unwrap().selection.name, "Review");
    assert_eq!(owner.info(ch).unwrap().selection.bots, vec![x]);
    assert_eq!(owner.view().unwrap().revision, 7);
    assert_eq!(owner.apply([6; 16], 5, Create(draft)).unwrap(), first);
    assert_eq!(owner.view().unwrap().channels.len(), 2);
    assert_eq!(
        store
            .session(b.group, &key(6))
            .unwrap()
            .view()
            .unwrap()
            .channels
            .len(),
        1
    );
}

#[test]
fn conflicting_intent_requires_access_to_the_saved_channel() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Atlas", "Owner").unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    let admit = Admit {
        display: "Jo".into(),
        key: key(2).public_key(),
        admin: true,
    };
    let admin = owner.apply([2; 16], 1, admit.clone()).unwrap();
    let a = owner
        .apply([3; 16], 2, Create(select("A", &[g.owner, admin.id], &[])))
        .unwrap();
    let private = Create(select("B", &[g.owner], &[]));
    let b = owner.apply([4; 16], 3, private.clone()).unwrap();
    let change_b = Update(b.id, select("Changed", &[g.owner], &[]));
    assert!(matches!(
        owner.apply([3; 16], 4, change_b.clone()),
        Err(Policy(Conflict))
    ));

    store
        .session(g.group, &key(2))
        .unwrap()
        .apply([5; 16], 4, Update(a.id, select("A", &[admin.id], &[])))
        .unwrap();
    drop(store);

    let store = Service::open(root.path()).unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    assert!(matches!(owner.info(a.id), Err(Policy(Denied))));
    assert!(owner.info(b.id).unwrap().can_manage);
    for changed in [change_b.clone(), private.clone(), Rename("Other".into())] {
        assert!(matches!(
            owner.apply([3; 16], 5, changed),
            Err(Policy(Denied))
        ));
    }
    // A non-channel result must still support both recovery and conflicts.
    assert_eq!(owner.apply([2; 16], 1, admit).unwrap(), admin);
    assert!(matches!(
        owner.apply([2; 16], 5, change_b),
        Err(Policy(Conflict))
    ));
    assert_eq!(owner.apply([4; 16], 3, private).unwrap(), b);
    let unchanged = owner.info(b.id).unwrap();
    assert_eq!(unchanged.selection.name, "B");
    assert_eq!(unchanged.revision, 5);
}

#[test]
fn creator_authority_requires_uninterrupted_membership() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let group = store.create(&key(1), [1; 16], "Atlas", "Owner").unwrap();
    let owner = store.session(group.group, &key(1)).unwrap();
    let admit = |k, admin| Admit {
        key: key(k).public_key(),
        display: format!("Member {k}"),
        admin,
    };
    let member = owner.apply([2; 16], 1, admit(2, false)).unwrap().id;
    let admin = owner.apply([3; 16], 2, admit(3, true)).unwrap().id;
    let creator = store.session(group.group, &key(2)).unwrap();
    let moderator = store.session(group.group, &key(3)).unwrap();
    let both = |name: &str| select(name, &[member, admin], &[]);
    let ch = creator
        .apply([4; 16], 3, Create(both("Design")))
        .unwrap()
        .id;
    moderator
        .apply([5; 16], 4, Update(ch, both("Review")))
        .unwrap();
    let before = creator.info(ch).unwrap();
    assert!(before.can_manage);

    // The invalid bot fails after the member list and creator have been updated.
    let invalid = select("Invalid", &[admin], &[member]);
    assert!(matches!(
        moderator.apply([6; 16], 5, Update(ch, invalid)),
        Err(Policy(Denied))
    ));
    let after = creator.info(ch).unwrap();
    assert!(after.can_manage);
    assert_eq!(after.revision, before.revision);
    assert_eq!(after.selection.name, before.selection.name);
    assert_eq!(after.selection.members, before.selection.members);
    assert_eq!(after.selection.bots, before.selection.bots);

    let only_admin = select("Private", &[admin], &[]);
    moderator.apply([6; 16], 5, Update(ch, only_admin)).unwrap();
    assert!(matches!(creator.info(ch), Err(Policy(Denied))));
    moderator
        .apply([7; 16], 6, Update(ch, both("Review")))
        .unwrap();
    assert!(moderator.info(ch).unwrap().can_manage);
    assert!(!creator.info(ch).unwrap().can_manage);
    assert!(matches!(
        creator.apply([8; 16], 7, Update(ch, both("Renamed"))),
        Err(Policy(Denied))
    ));
}

#[test]
fn last_revision_can_be_replayed_but_never_incremented() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let group = store.create(&key(1), [1; 16], "Atlas", "Owner").unwrap();
    drop(store);

    let file = root
        .path()
        .join("spaces")
        .join(hex::encode(group.group))
        .join("space.sqlite");
    let db = rusqlite::Connection::open(file).unwrap();
    db.execute("UPDATE space SET revision=?", [i64::MAX - 1])
        .unwrap();
    drop(db);

    let store = Service::open(root.path()).unwrap();
    let owner = store.session(group.group, &key(1)).unwrap();
    let max = i64::MAX as u64;
    let edit = Rename("Final".into());
    let last = owner.apply([2; 16], max - 1, edit.clone()).unwrap();
    assert_eq!(last.revision, max);
    assert_eq!(owner.apply([2; 16], max - 1, edit).unwrap(), last);
    for expected in [max, max + 1] {
        assert!(matches!(
            owner.apply([3; 16], expected, Rename("Overflow".into())),
            Err(Policy(Limit))
        ));
    }
    let view = owner.view().unwrap();
    assert_eq!(view.revision, max);
    assert_eq!(view.people.unwrap().name, "Final");
}

#[test]
fn revoke_during_edit_and_recheck_receipts() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let group = store.create(&key(1), [1; 16], "Atlas", "Owner").unwrap();
    let owner = store.session(group.group, &key(1)).unwrap();
    let m = owner
        .apply(
            [2; 16],
            1,
            Admit {
                key: key(2).public_key(),
                display: "Jo".into(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    let jo = store.session(group.group, &key(2)).unwrap();
    let registration = RegisterBot {
        key: key(3).public_key(),
        name: "Notes".into(),
    };
    let b = jo.apply([3; 16], 2, registration.clone()).unwrap().id;
    let bot = store.session(group.group, &key(3)).unwrap();
    let selection = select("Design", &[m, group.owner], &[b]);
    let created = jo.apply([4; 16], 3, Create(selection.clone())).unwrap();
    owner
        .apply([5; 16], 4, AllowChannelCreation(false))
        .unwrap();
    assert!(matches!(
        jo.apply([6; 16], 5, Create(select("Other", &[m], &[]))),
        Err(Policy(Denied))
    ));
    assert!(jo.info(created.id).unwrap().can_manage);
    owner.apply([7; 16], 5, RemoveMember(m)).unwrap();
    assert!(matches!(
        jo.apply([3; 16], 2, registration),
        Err(Policy(Denied))
    ));
    assert!(matches!(bot.view(), Err(Policy(Denied))));
    let stale = Update(created.id, selection);
    assert!(matches!(
        owner.apply([8; 16], 5, stale.clone()),
        Err(Policy(Stale))
    ));
    assert!(matches!(
        owner.apply([8; 16], 6, stale),
        Err(Policy(Denied))
    ));
    assert_eq!(
        owner.info(created.id).unwrap().selection.members,
        vec![group.owner]
    );
    assert!(owner.info(created.id).unwrap().selection.bots.is_empty());
    assert!(owner.info(group.general).unwrap().selection.bots.is_empty());
}

#[test]
fn manager_loss_and_runner_revocation() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let group = store.create(&key(1), [1; 16], "Atlas", "Owner").unwrap();
    let owner = store.session(group.group, &key(1)).unwrap();
    let add = |k| Admit {
        key: key(k).public_key(),
        display: "Member".into(),
        admin: false,
    };
    let m = owner.apply([2; 16], 1, add(2)).unwrap().id;
    let p = owner.apply([3; 16], 2, add(3)).unwrap().id;
    let jo = store.session(group.group, &key(2)).unwrap();
    let sam = store.session(group.group, &key(3)).unwrap();
    let b = sam
        .apply(
            [4; 16],
            3,
            RegisterBot {
                name: "Build".into(),
                key: key(4).public_key(),
            },
        )
        .unwrap()
        .id;
    let bot = store.session(group.group, &key(4)).unwrap();
    let ch = jo
        .apply([5; 16], 4, Create(select("Private", &[m, p], &[b])))
        .unwrap()
        .id;
    assert!(matches!(owner.info(ch), Err(Policy(Denied))));
    assert!(matches!(
        jo.apply([6; 16], 5, RemoveMember(m)),
        Err(Policy(Denied))
    ));
    owner.apply([7; 16], 5, RemoveMember(m)).unwrap();
    assert!(!sam.info(ch).unwrap().can_manage);
    owner
        .apply(
            [8; 16],
            6,
            SetAdmin {
                member: p,
                admin: true,
            },
        )
        .unwrap();
    assert!(sam.info(ch).unwrap().can_manage);
    assert!(matches!(
        owner.apply(
            [9; 16],
            7,
            SetAdmin {
                member: p,
                admin: false
            }
        ),
        Err(Policy(Denied))
    ));
    let device = sam.view().unwrap().people.unwrap().device;
    owner.apply([10; 16], 7, RevokeDevice(device)).unwrap();
    assert!(matches!(bot.view(), Err(Policy(Denied))));
    assert!(matches!(sam.view(), Err(Policy(Denied))));
    assert!(owner.info(group.general).unwrap().selection.bots.is_empty());
    // Revocation already froze the channel. Demotion no longer costs a live manager.
    owner
        .apply(
            [11; 16],
            8,
            SetAdmin {
                member: p,
                admin: false,
            },
        )
        .unwrap();
    let roster = owner.view().unwrap().people.unwrap();
    assert!(roster
        .members
        .iter()
        .any(|m| m.id == p && m.role == "member"));
}

#[test]
fn identical_channel_and_operation_ids_stay_local() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let owner = key(1);
    let a = store.create(&owner, [1; 16], "Atlas", "Mina").unwrap();
    let b = store.create(&owner, [2; 16], "Atlas", "Mina").unwrap();
    let left = Create(select("Design", &[a.owner], &[]));
    let right = Create(select("Review", &[b.owner], &[]));
    let op = [3; 16];
    let one = store
        .session(a.group, &owner)
        .unwrap()
        .apply(op, 1, left.clone())
        .unwrap();
    let two = store
        .session(b.group, &owner)
        .unwrap()
        .apply(op, 1, right.clone())
        .unwrap();
    drop(store);

    // Force a collision offline without adding an ID override to the service.
    let file = root
        .path()
        .join("spaces")
        .join(hex::encode(b.group))
        .join("space.sqlite");
    let mut db = rusqlite::Connection::open(file).unwrap();
    let tx = db.transaction().unwrap();
    tx.execute_batch("PRAGMA defer_foreign_keys=ON").unwrap();
    for sql in [
        "UPDATE channels SET id=? WHERE id=?",
        "UPDATE channel_members SET channel_id=? WHERE channel_id=?",
        "UPDATE receipts SET result=? WHERE result=?",
    ] {
        tx.execute(sql, rusqlite::params![one.id, two.id]).unwrap();
    }
    tx.commit().unwrap();
    drop(db);

    let store = Service::open(root.path()).unwrap();
    let first = store.session(a.group, &owner).unwrap();
    let second = store.session(b.group, &owner).unwrap();
    assert_eq!(first.info(one.id).unwrap().selection.name, "Design");
    assert_eq!(second.info(one.id).unwrap().selection.name, "Review");
    assert_eq!(first.apply(op, 1, left.clone()).unwrap(), one);
    assert!(matches!(second.apply(op, 1, left), Err(Policy(Conflict))));
    let replay = second.apply(op, 1, right).unwrap();
    assert_eq!(replay.group, b.group);
    assert_eq!(replay.id, one.id);
}
