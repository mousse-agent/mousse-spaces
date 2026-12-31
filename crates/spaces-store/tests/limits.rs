use spaces_core::{
    wire::{messages::List, Message, FRAME},
    Command::*,
    Error::{Conflict, Denied, Limit, Stale},
    Id, Selection,
};
use spaces_store::{Error::Policy, GroupLimits, GroupUsage, Service, SoftwareKey};

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

fn admit(n: u8) -> spaces_core::Command {
    Admit {
        display: "Jo".into(),
        key: key(n).public_key(),
        admin: false,
    }
}

fn message(group: Id, channel: Id, member: Id, device: u8, id: u8, text: &str) -> Vec<u8> {
    Message {
        group,
        channel,
        member,
        author: key(device).public_key(),
        id: [id; 16],
        created: 1,
        text: text.into(),
    }
    .signed(&key(device))
    .unwrap()
}

#[test]
fn logical_v1_counts_retained_rows_and_utf8_once() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Café", "Owner").unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    let mut usage = GroupUsage {
        accounting_version: 1,
        active_people: 1,
        logical_bytes: 319 + 5 + 5,
    };
    assert_eq!(store.usage(g.group).unwrap(), usage);
    let bot = owner
        .apply(
            [2; 16],
            1,
            RegisterBot {
                name: "🤖".into(),
                key: key(3).public_key(),
            },
        )
        .unwrap();
    usage.logical_bytes += 114 + 4 + 137;
    assert_eq!(store.usage(g.group).unwrap(), usage);
    let jo = owner.apply([3; 16], 2, admit(2)).unwrap();
    usage.active_people += 1;
    usage.logical_bytes += 18 + 2 + 98 + 137;
    let signed = message(g.group, g.general, jo.id, 2, 4, "Hello");
    let member = store.session(g.group, &key(2)).unwrap();
    member.send(&signed, 1).unwrap();
    member.send(&signed, 2).unwrap();
    usage.logical_bytes += 169 + signed.len() as u64;
    assert_eq!(store.usage(g.group).unwrap(), usage);
    owner.apply([5; 16], 3, RemoveBot(bot.id)).unwrap();
    owner.apply([6; 16], 4, RemoveMember(jo.id)).unwrap();
    usage.active_people -= 1;
    usage.logical_bytes += 2 * 137;
    drop(store);
    assert_eq!(
        Service::open(root.path()).unwrap().usage(g.group).unwrap(),
        usage
    );
}

fn limits(version: u64, max_people: u64, max_bytes: u64) -> GroupLimits {
    GroupLimits {
        version,
        max_people,
        max_bytes,
        read_only: false,
    }
}

/// What one more message adds: its row and its signed bytes.
fn charge(raw: &[u8]) -> u64 {
    169 + raw.len() as u64
}

#[test]
fn a_tiny_budget_and_a_freeze_refuse_no_write() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let b = store.create(&key(1), [2; 16], "Other", "Mina").unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    // 1 KiB is less than the Group already holds, and it is frozen too.
    let tiny = GroupLimits {
        read_only: true,
        ..limits(1, 1, 1024)
    };
    store.set_limits(g.group, tiny).unwrap();
    let mut expected = store.usage(g.group).unwrap();
    // Far more people than `max_people`, each a device and a receipt.
    let mut people = Vec::new();
    for n in 0..40u8 {
        let jo = owner
            .apply([10 + n; 16], 1 + u64::from(n), admit(100 + n))
            .unwrap();
        people.push((jo.id, 100 + n));
    }
    expected.active_people += 40;
    expected.logical_bytes += 40 * (18 + 2 + 98 + 137);
    assert_eq!(store.usage(g.group).unwrap(), expected);
    // A replay is the same receipt and adds nothing.
    assert_eq!(
        owner.apply([10; 16], 1, admit(100)).unwrap().id,
        people[0].0
    );
    // A burst of messages from everyone, far past the old budget.
    for (i, (member, device)) in people.iter().enumerate() {
        let session = store.session(g.group, &key(*device)).unwrap();
        for k in 0..5u8 {
            let id = (i * 5) as u8 + k;
            let raw = message(g.group, g.general, *member, *device, id, "burst message");
            let ack = session.send(&raw, 1).unwrap();
            assert_eq!(session.send(&raw, 2).unwrap(), ack);
            expected.logical_bytes += charge(&raw);
        }
    }
    assert_eq!(
        owner
            .listing(&List::newest(g.general, 1), FRAME, 4)
            .unwrap()
            .head,
        200
    );
    assert_eq!(store.usage(g.group).unwrap(), expected);
    assert!(expected.logical_bytes > 50 * 1024);
    assert_eq!(store.limits(g.group).unwrap(), Some(tiny));
    // The other Group never had a policy and its usage is its own.
    assert_eq!(store.limits(b.group).unwrap(), None);
    let other = store.session(b.group, &key(1)).unwrap();
    other
        .send(&message(b.group, b.general, b.owner, 1, 4, "Other"), 1)
        .unwrap();

    // Authorization still holds: an outsider, a changed message, a member
    // acting as an admin and a revoked device are all refused.
    assert!(matches!(
        store.session(g.group, &key(9)),
        Err(Policy(Denied))
    ));
    let (jo, device) = people[0];
    let member = store.session(g.group, &key(device)).unwrap();
    let changed = message(g.group, g.general, jo, device, 0, "Changed");
    assert!(matches!(member.send(&changed, 3), Err(Policy(Conflict))));
    assert!(matches!(
        member.apply([90; 16], 41, admit(9)),
        Err(Policy(Denied))
    ));
    let (device_id, rev) = owner.member_device(jo).unwrap();
    owner.apply([91; 16], rev, RevokeDevice(device_id)).unwrap();
    let fresh = message(g.group, g.general, jo, device, 250, "After revoke");
    assert!(matches!(member.send(&fresh, 4), Err(Policy(Denied))));
    let last = store.usage(g.group).unwrap();
    assert_eq!(last.active_people, expected.active_people);
    drop(store);

    let store = Service::open(root.path()).unwrap();
    assert_eq!(store.limits(g.group).unwrap(), Some(tiny));
    assert_eq!(store.usage(g.group).unwrap(), last);
}

#[test]
fn refresh_is_monotone_and_never_resets_existing_receipts() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    let jo = owner.apply([2; 16], 1, admit(2)).unwrap();
    assert!(matches!(
        store.set_limits(g.group, limits(1, 2, u64::MAX)),
        Err(Policy(Limit))
    ));
    assert_eq!(store.limits(g.group).unwrap(), None);
    let frozen = GroupLimits {
        read_only: true,
        ..limits(2, 3, 50_000)
    };
    store.set_limits(g.group, frozen).unwrap();
    store.set_limits(g.group, frozen).unwrap();
    assert!(matches!(
        store.set_limits(g.group, limits(2, 3, 50_000)),
        Err(Policy(Conflict))
    ));
    assert!(matches!(
        store.set_limits(g.group, limits(1, 3, 50_000)),
        Err(Policy(Stale))
    ));
    assert_eq!(owner.apply([2; 16], 1, admit(2)).unwrap(), jo);
    // Frozen is reported, never enforced: grants and no-op edits go through.
    owner.apply([3; 16], 2, admit(3)).unwrap();
    owner
        .apply([4; 16], 3, AllowChannelCreation(false))
        .unwrap();
    owner
        .apply([5; 16], 4, AllowChannelCreation(false))
        .unwrap();
    owner.apply([6; 16], 5, AllowChannelCreation(true)).unwrap();
    // What Plus signs for a Group without limits.
    let unlimited = limits(3, spaces_core::wire::MAX, spaces_core::wire::MAX);
    store.set_limits(g.group, unlimited).unwrap();
    assert_eq!(store.limits(g.group).unwrap(), Some(unlimited));
    store.set_limits(g.group, limits(4, 1, 50_000)).unwrap();
    // Three people under a policy for one: nobody's writes stop.
    let raw = message(g.group, g.general, g.owner, 1, 5, "Over seats");
    assert_eq!(owner.send(&raw, 10).unwrap().seq, 1);
    owner.apply([7; 16], 6, RemoveMember(jo.id)).unwrap();
}

#[test]
fn bootstrap_binds_original_policy_without_rolling_back_a_refresh() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let owner = key(1).public_key();
    let op = [1; 16];
    let size = 319 + 5 + 4;
    let initial = limits(1, 1, size);
    // Only a policy the file cannot store is refused, before any slot.
    for invalid in [limits(0, 1, size), limits(1, 1, spaces_core::wire::MAX + 1)] {
        assert!(matches!(
            store.create_with_limits(owner, op, "Atlas", "Mina", invalid),
            Err(Policy(Limit))
        ));
    }
    // A budget smaller than the new Group, a frozen one, and none at all.
    for (n, policy) in [
        limits(1, 1, 1),
        GroupLimits {
            read_only: true,
            ..limits(1, 0, 0)
        },
        limits(1, spaces_core::wire::MAX, spaces_core::wire::MAX),
    ]
    .into_iter()
    .enumerate()
    {
        let made = store
            .create_with_limits(owner, [20 + n as u8; 16], "Atlas", "Mina", policy)
            .unwrap();
        assert_eq!(store.limits(made.group).unwrap(), Some(policy));
        assert_eq!(store.usage(made.group).unwrap().logical_bytes, size);
    }
    let g = store
        .create_with_limits(owner, op, "Atlas", "Mina", initial)
        .unwrap();
    assert_eq!(store.usage(g.group).unwrap().logical_bytes, size);
    let updated = limits(2, 0, 0);
    store.set_limits(g.group, updated).unwrap();
    drop(store);
    let mut store = Service::open(root.path()).unwrap();
    assert_eq!(
        store
            .create_with_limits(owner, op, "Atlas", "Mina", initial)
            .unwrap(),
        g
    );
    assert_eq!(store.limits(g.group).unwrap(), Some(updated));
    assert!(matches!(
        store.create(&key(1), op, "Atlas", "Mina"),
        Err(Policy(Conflict))
    ));
    assert!(matches!(
        store.create_with_limits(owner, op, "Atlas", "Mina", updated),
        Err(Policy(Conflict))
    ));
}

#[test]
fn a_frozen_group_takes_grants_and_edits_and_still_checks_access() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    let guest = owner.apply([2; 16], 1, admit(2)).unwrap().id;
    let bot = owner
        .apply(
            [3; 16],
            2,
            RegisterBot {
                name: "Notes".into(),
                key: key(3).public_key(),
            },
        )
        .unwrap()
        .id;
    let select = |name: &str, members, bots| spaces_core::Selection {
        name: name.into(),
        members,
        bots,
    };
    let original = select("Room", vec![g.owner, guest], vec![bot]);
    let room = owner
        .apply([4; 16], 3, Create(original.clone()))
        .unwrap()
        .id;
    let guest_session = store.session(g.group, &key(2)).unwrap();
    let signed = message(g.group, room, guest, 2, 5, "Shared");
    guest_session.send(&signed, 1).unwrap();
    store
        .set_limits(
            g.group,
            GroupLimits {
                read_only: true,
                ..limits(1, 0, 0)
            },
        )
        .unwrap();
    let reduced = select("Renamed", vec![g.owner], vec![]);
    let receipt = owner
        .apply([5; 16], 4, Update(room, reduced.clone()))
        .unwrap();
    assert_eq!(
        owner.apply([5; 16], 4, Update(room, reduced)).unwrap(),
        receipt
    );
    // The guest left the room: still refused, freeze or not.
    assert!(matches!(
        guest_session.send(&signed, 2),
        Err(Policy(Denied))
    ));
    // Grants go through again, and a no-op edit too.
    owner
        .apply([6; 16], 5, Update(room, original.clone()))
        .unwrap();
    owner.apply([7; 16], 6, Update(room, original)).unwrap();
    let again = message(g.group, room, guest, 2, 6, "Back");
    assert_eq!(guest_session.send(&again, 3).unwrap().seq, 2);
    for n in 0..10u8 {
        let raw = message(g.group, room, g.owner, 1, 10 + n, "frozen and busy");
        owner.send(&raw, 4).unwrap();
    }
    assert_eq!(
        owner
            .listing(&List::newest(room, 1), FRAME, 4)
            .unwrap()
            .head,
        12
    );
    owner.apply([8; 16], 7, RemoveBot(bot)).unwrap();
}

#[test]
fn a_budget_never_limits_how_many_messages_a_group_keeps() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let first = message(g.group, g.general, g.owner, 1, 1, "first");
    let next = message(g.group, g.general, g.owner, 1, 2, "next");
    store
        .session(g.group, &key(1))
        .unwrap()
        .send(&first, 1)
        .unwrap();
    drop(store);

    // Fill the Group past its old limit without 4,095 fsyncs. Only the new
    // messages go through receipt and signature verification below.
    let db = rusqlite::Connection::open(
        root.path()
            .join("spaces")
            .join(hex::encode(g.group))
            .join("space.sqlite"),
    )
    .unwrap();
    db.execute_batch(
        "WITH RECURSIVE series(n) AS (VALUES(2) UNION ALL SELECT n+1 FROM series WHERE n<4096)
         INSERT INTO messages(id,channel,seq,member,author,signed,digest,committed)
         SELECT CAST(printf('%016d',n) AS BLOB),channel,n,member,author,signed,digest,committed
         FROM series, messages WHERE seq=1;",
    )
    .unwrap();
    drop(db);

    let store = Service::open(root.path()).unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    assert_eq!(owner.send(&next, 2).unwrap().seq, 4097);
    let room = Selection {
        name: "Design".into(),
        members: vec![g.owner],
        bots: vec![],
    };
    let room = owner.apply([9; 16], 1, Create(room)).unwrap().id;
    let elsewhere = message(g.group, room, g.owner, 1, 3, "elsewhere");
    assert_eq!(owner.send(&elsewhere, 2).unwrap().seq, 1);

    // A budget of exactly what the Group holds now: every later send is
    // past it, and all of them are kept and counted.
    let mut used = store.usage(g.group).unwrap().logical_bytes;
    store.set_limits(g.group, limits(1, 1, used)).unwrap();
    for n in 0..20u8 {
        let raw = message(g.group, g.general, g.owner, 1, 10 + n, "past the budget");
        assert_eq!(owner.send(&raw, 3).unwrap().seq, 4098 + u64::from(n));
        used += charge(&raw);
    }
    assert_eq!(store.usage(g.group).unwrap().logical_bytes, used);
}

#[test]
fn a_refresh_backfills_message_sizes_and_a_send_needs_none() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let owner = key(1);
    let policy = limits(1, 3, 100_000);
    let g = store
        .create_with_limits(owner.public_key(), [1; 16], "Atlas", "Mina", policy)
        .unwrap();
    let first = message(g.group, g.general, g.owner, 1, 1, "one");
    store
        .session(g.group, &owner)
        .unwrap()
        .send(&first, 1)
        .unwrap();
    let used = store.usage(g.group).unwrap();
    drop(store);

    let path = root
        .path()
        .join("spaces")
        .join(hex::encode(g.group))
        .join("space.sqlite");
    let db = || rusqlite::Connection::open(&path).unwrap();
    let schema = || {
        db().query_row(
            "SELECT (SELECT schema_version FROM pragma_schema_version),
         EXISTS(SELECT 1 FROM pragma_index_list('messages') WHERE name='message_sizes')",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?)),
        )
        .unwrap()
    };
    // The first v3 writer installed the policy without the expression index.
    let earlier = || db().execute_batch("DROP INDEX message_sizes").unwrap();
    earlier();
    let store = Service::open(root.path()).unwrap();
    assert_eq!(store.limits(g.group).unwrap(), Some(policy));
    let session = store.session(g.group, &owner).unwrap();
    assert_eq!(session.send(&first, 2).unwrap().seq, 1);
    assert!(matches!(
        store.set_limits(g.group, limits(1, 2, 100_000)),
        Err(Policy(Conflict))
    ));
    assert!(!schema().1);
    store.set_limits(g.group, policy).unwrap();
    let indexed = schema();
    assert!(indexed.1);
    store.set_limits(g.group, policy).unwrap();
    assert_eq!(schema(), indexed);
    assert_eq!(store.usage(g.group).unwrap(), used);

    // A frozen policy smaller than the Group: the send is kept, it leaves
    // the schema alone, and usage counts it without the index.
    let frozen = GroupLimits {
        read_only: true,
        ..limits(2, 3, 1)
    };
    store.set_limits(g.group, frozen).unwrap();
    earlier();
    let next = message(g.group, g.general, g.owner, 1, 2, "two");
    assert_eq!(session.send(&next, 3).unwrap().seq, 2);
    assert!(!schema().1);
    assert_eq!(
        store.usage(g.group).unwrap().logical_bytes,
        used.logical_bytes + charge(&next)
    );
    store.set_limits(g.group, limits(3, 3, 100_000)).unwrap();
    assert!(schema().1);
}
