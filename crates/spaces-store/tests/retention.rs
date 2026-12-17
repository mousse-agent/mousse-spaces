use spaces_core::{wire::Message, Command, Error::*};
use spaces_store::{Error::Policy, Service, SoftwareKey};
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn retention_purges_old_messages_without_reusing_sequences() {
    let now = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let a = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
    let b = SoftwareKey::from_secret_bytes(&[2; 32]).unwrap();
    let g = store.create(&a, [1; 16], "Group", "Owner").unwrap();
    let owner = store.session(g.group, &a).unwrap();
    owner
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Jo".into(),
                key: b.public_key(),
                admin: false,
            },
        )
        .unwrap();
    let message = |id: u8, created: u64| {
        Message {
            group: g.group,
            channel: g.general,
            id: [id; 16],
            member: g.owner,
            author: a.public_key(),
            created,
            text: "Hello".into(),
        }
        .signed(&a)
        .unwrap()
    };
    let old = now - 3 * 86_400_000;
    owner.send(&message(10, old), old).unwrap();
    owner.send(&message(11, old), old).unwrap();

    // Ordinary members cannot change Group policy.
    let jo = store.session(g.group, &b).unwrap();
    let days = |days| Command::SetRetention { days, now };
    assert!(matches!(jo.apply([3; 16], 2, days(1)), Err(Policy(Denied))));
    assert!(matches!(
        owner.apply([3; 16], 2, days(36_501)),
        Err(Policy(Limit))
    ));
    assert_eq!(owner.apply([4; 16], 2, days(1)).unwrap().revision, 3);

    // Purged rows leave history but their sequence numbers stay taken.
    let page = owner.history(g.general, None, 12).unwrap();
    assert_eq!((page.head, page.rows.len()), (2, 0));
    assert_eq!(owner.send(&message(12, now), now).unwrap().seq, 3);
    let page = owner.history(g.general, None, 12).unwrap();
    assert_eq!(page.rows.iter().map(|r| r.seq).collect::<Vec<_>>(), [3]);
    assert_eq!(page.floor, 2);

    // A retried draft of a purged message resolves to its original receipt.
    let retry = owner.send(&message(10, old), now).unwrap();
    assert_eq!((retry.seq, retry.committed), (1, old));
    assert_eq!(owner.history(g.general, None, 12).unwrap().head, 3);
}

fn clock() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

#[test]
fn messages_hidden_by_retention_stay_gone_when_it_is_lengthened() {
    let now = clock();
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let a = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
    let g = store.create(&a, [1; 16], "Group", "Owner").unwrap();
    let owner = store.session(g.group, &a).unwrap();
    let days = |days| Command::SetRetention { days, now };
    owner.apply([2; 16], 1, days(1)).unwrap();
    // Committed with an old server clock, so no purge ran; history hides them.
    let old = now - 3 * 86_400_000;
    for id in [10, 11] {
        let m = Message {
            group: g.group,
            channel: g.general,
            id: [id; 16],
            member: g.owner,
            author: a.public_key(),
            created: old,
            text: "Hello".into(),
        };
        owner.send(&m.signed(&a).unwrap(), old).unwrap();
    }
    assert!(owner.history(g.general, None, 12).unwrap().rows.is_empty());
    owner.apply([3; 16], 2, days(0)).unwrap();
    let page = owner.history(g.general, None, 12).unwrap();
    assert_eq!((page.rows.len(), page.floor, page.head), (0, 2, 2));
}

#[test]
fn expired_messages_free_room_under_the_count_guard() {
    let now = clock();
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let a = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
    let g = store.create(&a, [1; 16], "Group", "Owner").unwrap();
    let owner = store.session(g.group, &a).unwrap();
    owner
        .apply([2; 16], 1, Command::SetRetention { days: 1, now })
        .unwrap();
    let old = now - 3 * 86_400_000;
    let send = |n: u16, at: u64| {
        let mut id = [0; 16];
        id[..2].copy_from_slice(&n.to_be_bytes());
        let m = Message {
            group: g.group,
            channel: g.general,
            id,
            member: g.owner,
            author: a.public_key(),
            created: at,
            text: "x".into(),
        };
        owner.send(&m.signed(&a).unwrap(), at)
    };
    send(0, old).unwrap();
    // Seed the rest of the 4,096 rows directly; signing each would be slow.
    let file = root
        .path()
        .join("spaces")
        .join(hex::encode(g.group))
        .join("space.sqlite");
    rusqlite::Connection::open(file)
        .unwrap()
        .execute_batch(
            "WITH RECURSIVE n(i) AS (SELECT 2 UNION ALL SELECT i+1 FROM n WHERE i<4096)
             INSERT INTO messages(id,channel,seq,member,author,signed,digest,committed)
             SELECT randomblob(16),m.channel,n.i,m.member,m.author,m.signed,m.digest,m.committed
             FROM n, messages m WHERE m.seq=1",
        )
        .unwrap();
    assert!(matches!(send(4096, old), Err(Policy(Limit))));
    assert_eq!(send(4097, now).unwrap().seq, 4097);
}

#[test]
fn one_clock_reading_splits_floor_and_rows_at_the_cutoff() {
    let now = clock();
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let a = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
    let g = store.create(&a, [1; 16], "Group", "Owner").unwrap();
    let owner = store.session(g.group, &a).unwrap();
    owner
        .apply([2; 16], 1, Command::SetRetention { days: 1, now })
        .unwrap();
    let m = Message {
        group: g.group,
        channel: g.general,
        id: [10; 16],
        member: g.owner,
        author: a.public_key(),
        created: now,
        text: "Hello".into(),
    };
    owner.send(&m.signed(&a).unwrap(), now).unwrap();
    let expiry = now + 86_400_000;
    // At the last kept instant the row is visible and the floor is zero;
    // one millisecond later it is hidden and the floor covers it.
    let kept = owner.history_at(g.general, None, 12, expiry).unwrap();
    assert_eq!((kept.floor, kept.rows.len()), (0, 1));
    let gone = owner.history_at(g.general, None, 12, expiry + 1).unwrap();
    assert_eq!((gone.floor, gone.rows.len()), (1, 0));
}

#[test]
fn retention_expires_only_a_prefix_when_the_clock_steps_back() {
    let now = clock();
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let a = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
    let g = store.create(&a, [1; 16], "Group", "Owner").unwrap();
    let owner = store.session(g.group, &a).unwrap();
    let send = |id: u8, at: u64| {
        let m = Message {
            group: g.group,
            channel: g.general,
            id: [id; 16],
            member: g.owner,
            author: a.public_key(),
            created: at,
            text: "Hello".into(),
        };
        owner.send(&m.signed(&a).unwrap(), at).unwrap().seq
    };
    // Seq 1 is recent, then the server clock steps back three days for seq 2.
    let old = now - 3 * 86_400_000;
    assert_eq!(send(10, now), 1);
    assert_eq!(send(11, old), 2);
    owner
        .apply([2; 16], 1, Command::SetRetention { days: 1, now })
        .unwrap();
    // Seq 2 cannot expire before seq 1: nothing is purged or hidden yet.
    let page = owner.history_at(g.general, None, 12, now).unwrap();
    assert_eq!(page.floor, 0);
    assert_eq!(page.rows.iter().map(|r| r.seq).collect::<Vec<_>>(), [2, 1]);
    // Once seq 1 is past retention too, both go together.
    let later = now + 86_400_001;
    let page = owner.history_at(g.general, None, 12, later).unwrap();
    assert_eq!((page.floor, page.rows.len()), (2, 0));
}
