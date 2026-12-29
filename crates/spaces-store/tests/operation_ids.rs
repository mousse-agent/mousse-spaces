use spaces_core::{
    wire::{Action, Mutation},
    Error::*,
};
use spaces_store::{Error::Policy, Service, SoftwareKey};
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn a_pruned_mute_operation_id_is_never_reused() {
    let t0 = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let a = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
    let g = store.create(&a, [1; 16], "Group", "Owner").unwrap();
    let owner = store.session(g.group, &a).unwrap();
    let sign = |op: [u8; 16], revision: u64, action: Action, now: u64| {
        Mutation {
            op,
            revision: Some(revision),
            action,
        }
        .signed(&a, Some(g.group), Some(g.owner), now + 60_000)
    };
    let mute = |muted| Action::Mute {
        channel: g.general,
        muted,
    };
    let reused = [0xaa; 16];
    owner
        .apply_signed(&sign(reused, 1, mute(true), t0), t0)
        .unwrap();
    // More than ten minutes later, 64 newer mutes push its receipt out.
    let t1 = t0 + 11 * 60_000;
    for n in 0..64u8 {
        let mut op = [0xbb; 16];
        op[0] = n;
        owner
            .apply_signed(&sign(op, 1, mute(n % 2 == 0), t1), t1)
            .unwrap();
    }
    // A fresh signature with the old ID is refused for every command kind.
    assert!(matches!(
        owner.apply_signed(&sign(reused, 1, Action::SetRetention(3), t1), t1),
        Err(Policy(Conflict))
    ));
    assert!(matches!(
        owner.apply_signed(&sign(reused, 1, mute(true), t1), t1),
        Err(Policy(Conflict))
    ));
}

/// Sustained fresh mutes across many channels: receipts stay bounded by the
/// replay window, each pruned one leaves its tombstone, pruning reads by the
/// age index, and a device's tombstones go when it can sign no more.
#[test]
fn sustained_mutes_keep_a_bounded_window_and_tombstones_live_with_their_device() {
    use spaces_core::{Command, Selection};
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let a = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
    let jo_key = SoftwareKey::from_secret_bytes(&[2; 32]).unwrap();
    let g = store.create(&a, [1; 16], "Group", "Owner").unwrap();
    let owner = store.session(g.group, &a).unwrap();
    let jo = owner
        .apply(
            [100; 16],
            1,
            Command::Admit {
                display: "Jo".into(),
                key: jo_key.public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    let mut revision = 2;
    let mut channels = vec![g.general];
    for n in 0..20u8 {
        let room = Command::Create(Selection {
            name: format!("Room {n}"),
            members: vec![g.owner, jo],
            bots: vec![],
        });
        let done = owner.apply([10 + n; 16], revision, room).unwrap();
        revision = done.revision;
        channels.push(done.id);
    }
    let t0 = 1_000_000_000u64;
    let mute = |signer: &SoftwareKey, actor, n: u32, now: u64| {
        let mut op = [0xbb; 16];
        op[..4].copy_from_slice(&n.to_be_bytes());
        Mutation {
            op,
            revision: Some(revision),
            action: Action::Mute {
                channel: channels[n as usize % channels.len()],
                muted: n.is_multiple_of(3),
            },
        }
        .signed(signer, Some(g.group), Some(actor), now + 60_000)
    };
    // A mute every two seconds for 23 minutes: past twice the replay window.
    let total = 700u32;
    for n in 0..total {
        let now = t0 + u64::from(n) * 2000;
        owner.apply_signed(&mute(&a, g.owner, n, now), now).unwrap();
    }
    let jo_session = store.session(g.group, &jo_key).unwrap();
    for n in 0..100u32 {
        let now = t0 + u64::from(n) * 12_000;
        jo_session
            .apply_signed(&mute(&jo_key, jo, 5000 + n, now), now)
            .unwrap();
    }
    let path = root
        .path()
        .join("spaces")
        .join(hex::encode(g.group))
        .join("space.sqlite");
    let db = rusqlite::Connection::open(&path).unwrap();
    let rows = |sql: &str, key: &SoftwareKey| -> i64 {
        db.query_row(sql, [key.public_key().as_bytes().as_slice()], |r| r.get(0))
            .unwrap()
    };
    let kept = rows("SELECT count(*) FROM mute_receipts WHERE actor=?", &a);
    let retired = rows("SELECT count(*) FROM retired_ops WHERE actor=?", &a);
    // The last ten minutes, and nothing lost: kept and retired are all.
    assert!((300..=302).contains(&kept), "{kept}");
    assert_eq!(kept + retired, i64::from(total));
    let plan: Vec<String> = db
        .prepare("EXPLAIN QUERY PLAN SELECT actor,op FROM mute_receipts WHERE actor=?1 AND at<?2")
        .unwrap()
        .query_map(rusqlite::params![[0u8; 65], 0], |r| r.get(3))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert!(
        plan.iter().any(|p| p.contains("mute_receipts_by_age")),
        "{plan:?}"
    );
    // A pruned operation ID is still taken.
    let late = t0 + u64::from(total) * 2000;
    assert!(matches!(
        owner.apply_signed(&mute(&a, g.owner, 0, late), late),
        Err(Policy(Conflict))
    ));
    assert!(rows("SELECT count(*) FROM retired_ops WHERE actor=?", &jo_key) > 0);
    // Jo is removed: that key never signs here again, and its rows go.
    owner
        .apply([90; 16], revision, Command::RemoveMember(jo))
        .unwrap();
    assert_eq!(
        rows("SELECT count(*) FROM retired_ops WHERE actor=?", &jo_key),
        0
    );
    assert_eq!(
        rows("SELECT count(*) FROM mute_receipts WHERE actor=?", &jo_key),
        0
    );
    assert_eq!(
        rows("SELECT count(*) FROM retired_ops WHERE actor=?", &a),
        retired
    );
    assert!(matches!(
        jo_session.apply_signed(&mute(&jo_key, jo, 5000, late), late),
        Err(Policy(Denied))
    ));
}
