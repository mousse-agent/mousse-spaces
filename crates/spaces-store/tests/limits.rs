use spaces_core::{
    wire::Message,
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

#[test]
fn the_last_byte_is_serialized_and_replay_safe() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let b = store.create(&key(1), [2; 16], "Other", "Mina").unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    let other = store.session(b.group, &key(1)).unwrap();
    let start = store.usage(g.group).unwrap();
    let admitted = start.logical_bytes + 18 + 2 + 98 + 137;
    // Include both the device and the receipt in the admission decision.
    store
        .set_limits(g.group, limits(1, 2, admitted - 1))
        .unwrap();
    assert!(matches!(
        owner.apply([3; 16], 1, admit(2)),
        Err(Policy(Limit))
    ));
    assert_eq!(store.usage(g.group).unwrap(), start);
    assert_eq!(owner.view().unwrap().revision, 1);
    store.set_limits(g.group, limits(2, 2, admitted)).unwrap();
    let jo = owner.apply([3; 16], 1, admit(2)).unwrap();
    assert_eq!(owner.apply([3; 16], 1, admit(2)).unwrap(), jo);
    assert_eq!(store.usage(g.group).unwrap().logical_bytes, admitted);
    let member = store.session(g.group, &key(2)).unwrap();
    let raw = message(g.group, g.general, jo.id, 2, 4, "One");
    let full = admitted + 169 + raw.len() as u64;
    store.set_limits(g.group, limits(3, 2, full - 1)).unwrap();
    assert!(matches!(member.send(&raw, 1), Err(Policy(Limit))));
    assert_eq!(owner.history(g.general, None, 1).unwrap().head, 0);
    store.set_limits(g.group, limits(4, 2, full)).unwrap();
    let ack = member.send(&raw, 2).unwrap();
    assert_eq!(ack.seq, 1);
    let second = message(g.group, g.general, g.owner, 1, 5, "Two");
    assert!(matches!(owner.send(&second, 3), Err(Policy(Limit))));
    assert_eq!(store.limits(b.group).unwrap(), None);
    other.apply([3; 16], 1, admit(2)).unwrap();
    other
        .send(&message(b.group, b.general, b.owner, 1, 4, "Other"), 1)
        .unwrap();
    drop(store);

    let store = Service::open(root.path()).unwrap();
    let member = store.session(g.group, &key(2)).unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    assert_eq!(store.limits(g.group).unwrap(), Some(limits(4, 2, full)));
    assert_eq!(store.usage(g.group).unwrap().logical_bytes, full);
    assert_eq!(member.send(&raw, 4).unwrap(), ack);
    assert!(matches!(owner.send(&second, 4), Err(Policy(Limit))));
    store.set_limits(g.group, limits(5, 1, 0)).unwrap();
    assert_eq!(member.send(&raw, 5).unwrap(), ack);
    assert_eq!(owner.apply([3; 16], 1, admit(2)).unwrap(), jo);
    assert_eq!(member.history(g.general, None, 1).unwrap().head, 1);
    let changed = message(g.group, g.general, jo.id, 2, 4, "Changed");
    assert!(matches!(member.send(&changed, 6), Err(Policy(Conflict))));
    let (device, rev) = owner.member_device(jo.id).unwrap();
    owner.apply([6; 16], rev, RevokeDevice(device)).unwrap();
    assert!(matches!(member.send(&raw, 7), Err(Policy(Denied))));
    assert_eq!(store.usage(g.group).unwrap().active_people, 2);
    owner.apply([7; 16], rev + 1, RemoveMember(jo.id)).unwrap();
    assert_eq!(store.usage(g.group).unwrap().active_people, 1);
    store.set_limits(g.group, limits(6, 1, 100_000)).unwrap();
    assert_eq!(owner.send(&second, 8).unwrap().seq, 2);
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
    assert!(matches!(
        owner.apply([3; 16], 2, admit(3)),
        Err(Policy(Limit))
    ));
    owner
        .apply([4; 16], 2, AllowChannelCreation(false))
        .unwrap();
    assert!(matches!(
        owner.apply([5; 16], 3, AllowChannelCreation(false)),
        Err(Policy(Limit))
    ));
    assert!(matches!(
        owner.apply([5; 16], 3, AllowChannelCreation(true)),
        Err(Policy(Limit))
    ));
    store.set_limits(g.group, limits(3, 1, 50_000)).unwrap();
    // Two people under a policy for one: nobody's writes stop.
    let raw = message(g.group, g.general, g.owner, 1, 5, "Over seats");
    assert_eq!(owner.send(&raw, 10).unwrap().seq, 1);
    owner.apply([6; 16], 3, RemoveMember(jo.id)).unwrap();
}

#[test]
fn bootstrap_binds_original_policy_without_rolling_back_a_refresh() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let owner = key(1).public_key();
    let op = [1; 16];
    let size = 319 + 5 + 4;
    let initial = limits(1, 1, size);
    for invalid in [
        limits(1, 1, size - 1),
        limits(0, 1, size),
        GroupLimits {
            read_only: true,
            ..initial
        },
    ] {
        assert!(matches!(
            store.create_with_limits(owner, op, "Atlas", "Mina", invalid),
            Err(Policy(Limit))
        ));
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
fn frozen_group_allows_strict_access_reductions_but_no_grants_or_noops() {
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
    store.set_limits(g.group, limits(1, 0, 0)).unwrap();
    let reduced = select("Room", vec![g.owner], vec![]);
    let renamed = select("Renamed", vec![g.owner], vec![]);
    assert!(matches!(
        owner.apply([5; 16], 4, Update(room, renamed)),
        Err(Policy(Limit))
    ));
    let receipt = owner
        .apply([5; 16], 4, Update(room, reduced.clone()))
        .unwrap();
    assert_eq!(
        owner
            .apply([5; 16], 4, Update(room, reduced.clone()))
            .unwrap(),
        receipt
    );
    assert!(matches!(
        guest_session.send(&signed, 2),
        Err(Policy(Denied))
    ));
    for edit in [reduced, original] {
        assert!(matches!(
            owner.apply([6; 16], 5, Update(room, edit)),
            Err(Policy(Limit))
        ));
    }
    assert_eq!(owner.history(room, None, 1).unwrap().head, 1);
    owner.apply([6; 16], 5, RemoveBot(bot)).unwrap();
}

#[test]
fn only_a_host_budget_limits_how_many_messages_a_group_keeps() {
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

    // Fill the Group up to its old limit without 4,095 fsyncs. Only the new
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
    let third = message(g.group, g.general, g.owner, 1, 4, "third");
    assert_eq!(owner.send(&third, 2).unwrap().seq, 4098);

    let before = store.usage(g.group).unwrap().logical_bytes;
    let last = message(g.group, g.general, g.owner, 1, 5, "last");
    let budget = before + 169 + last.len() as u64;
    store.set_limits(g.group, limits(1, 1, budget)).unwrap();
    assert_eq!(owner.send(&last, 2).unwrap().seq, 4099);
    assert_eq!(store.usage(g.group).unwrap().logical_bytes, budget);
    let extra = message(g.group, g.general, g.owner, 1, 6, "extra");
    assert!(matches!(owner.send(&extra, 3), Err(Policy(Limit))));
    assert_eq!(owner.send(&last, 4).unwrap().seq, 4099);
}

#[test]
fn existing_v3_backfills_message_sizes_on_refresh_or_admitted_growth() {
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

    earlier();
    let frozen = limits(2, 3, used.logical_bytes);
    store.set_limits(g.group, frozen).unwrap();
    assert!(schema().1);
    earlier();
    let next = message(g.group, g.general, g.owner, 1, 2, "two");
    assert!(matches!(session.send(&next, 3), Err(Policy(Limit))));
    assert!(!schema().1);
    store.set_limits(g.group, limits(3, 3, 100_000)).unwrap();
    earlier();
    assert_eq!(session.send(&next, 4).unwrap().seq, 2);
    assert!(schema().1);
    assert_eq!(
        store.usage(g.group).unwrap().logical_bytes,
        used.logical_bytes + 169 + next.len() as u64
    );
}
