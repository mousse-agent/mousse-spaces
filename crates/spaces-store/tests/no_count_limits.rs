//! A Group takes any number of channels. Each test
//! goes past a number the store used to stop at and checks that
//! authorization still refuses whom it refused before.
use rusqlite::{params, Connection};
use spaces_core::{Command::*, Error::*, Id, Selection};
use spaces_store::{Error::Policy, Service, SoftwareKey};
use std::path::Path;

fn key(n: u16) -> SoftwareKey {
    let mut secret = [5; 32];
    secret[..2].copy_from_slice(&(n + 1).to_be_bytes());
    SoftwareKey::from_secret_bytes(&secret).unwrap()
}

fn op(n: u64) -> Id {
    let mut op = [8; 16];
    op[..8].copy_from_slice(&n.to_be_bytes());
    op
}

fn file(root: &Path, group: Id) -> Connection {
    let file = root.join("spaces").join(hex::encode(group));
    Connection::open(file.join("space.sqlite")).unwrap()
}

/// Channels the owner is in, without a transaction per channel.
fn fill_channels(root: &Path, group: Id, owner: Id, from: usize, to: usize) {
    let mut db = file(root, group);
    let tx = db.transaction().unwrap();
    for n in from..to {
        let mut id = [0xc0; 16];
        id[..8].copy_from_slice(&(n as u64).to_be_bytes());
        tx.execute(
            "INSERT INTO channels(id,name,is_general,creator) VALUES(?,?,0,?)",
            params![id, format!("filled {n}"), owner],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO channel_members VALUES(?,?)",
            params![id, owner],
        )
        .unwrap();
    }
    tx.commit().unwrap();
}

fn channels(root: &Path, group: Id) -> i64 {
    file(root, group)
        .query_row("SELECT count(*) FROM channels", [], |r| r.get(0))
        .unwrap()
}

/// The old limit was 256 channels, `general` included.
#[test]
fn a_group_takes_any_number_of_channels() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(0), [1; 16], "Atlas", "Mina").unwrap();
    let owner = store.session(g.group, &key(0)).unwrap();
    let jo = owner
        .apply(
            op(1),
            1,
            Admit {
                display: "Jo".into(),
                key: key(1).public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    drop(store);
    // 255 channels with `general`: one short of the old limit.
    fill_channels(root.path(), g.group, g.owner, 0, 254);
    assert_eq!(channels(root.path(), g.group), 255);

    let store = Service::open(root.path()).unwrap();
    let owner = store.session(g.group, &key(0)).unwrap();
    let mut revision = 2;
    let room = |name: String| {
        Create(Selection {
            name,
            members: vec![g.owner],
            bots: vec![],
        })
    };
    // The 256th and 257th, then a member's own past them.
    for n in 0..2 {
        revision = owner
            .apply(op(100 + n), revision, room(format!("Room {n}")))
            .unwrap()
            .revision;
    }
    let member = store.session(g.group, &key(1)).unwrap();
    let theirs = Create(Selection {
        name: "Jo's".into(),
        members: vec![jo],
        bots: vec![],
    });
    revision = member.apply(op(200), revision, theirs).unwrap().revision;
    assert_eq!(channels(root.path(), g.group), 258);
    drop(store);

    // On to 600 and past it.
    fill_channels(root.path(), g.group, g.owner, 254, 596);
    let store = Service::open(root.path()).unwrap();
    let owner = store.session(g.group, &key(0)).unwrap();
    for n in 2..5 {
        revision = owner
            .apply(op(100 + n), revision, room(format!("Room {n}")))
            .unwrap()
            .revision;
    }
    assert_eq!(channels(root.path(), g.group), 603);
    // A retry is the same channel, not another one.
    let again = owner.apply(op(104), revision - 1, room("Room 4".into()));
    assert_eq!(again.unwrap().revision, revision);
    assert_eq!(channels(root.path(), g.group), 603);

    // Every channel can be paged to, to the end.
    let mut seen = 0;
    let mut after = None;
    loop {
        let page = owner.channel_list(after, 24).unwrap();
        seen += page.items.len();
        match page.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    assert_eq!(seen, 603 - 1, "all but Jo's");

    // Who may create a channel is decided as before.
    revision = owner
        .apply(op(300), revision, AllowChannelCreation(false))
        .unwrap()
        .revision;
    let member = store.session(g.group, &key(1)).unwrap();
    let late = Create(Selection {
        name: "Late".into(),
        members: vec![jo],
        bots: vec![],
    });
    assert!(matches!(
        member.apply(op(201), revision, late),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        store.session(g.group, &key(9)),
        Err(Policy(Denied))
    ));
    assert_eq!(channels(root.path(), g.group), 603);
}
