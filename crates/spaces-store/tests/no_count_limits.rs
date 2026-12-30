//! A Group, and a server, take any number of channels, Groups, mutes and
//! device requests. Each test
//! goes past a number the store used to stop at and checks that
//! authorization still refuses whom it refused before.
use rusqlite::{params, Connection};
use spaces_core::{
    wire::{Action, Challenge, Frame, Login, Mutation, Owner, Proof},
    Command::*,
    Error::*,
    Id, Selection,
};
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

fn creator_proof(creator: &SoftwareKey, login: Login) -> Proof {
    let challenge = Challenge {
        client: [1; 32],
        nonce: [2; 32],
        expires: 60_000,
    };
    let frame = Frame {
        kind: login.request_kind().into(),
        id: [3; 16],
        group: None,
        body: login.body(&challenge, None, [3; 16], creator),
    };
    Proof::verify(&frame, challenge, 1).unwrap()
}

fn create(creator: &SoftwareKey, owner: &SoftwareKey, n: u64) -> Vec<u8> {
    let op = op(n);
    Mutation {
        op,
        revision: None,
        action: Action::Create(Owner::new(op, format!("Group {n}"), "Mina".into(), owner)),
    }
    .signed(creator, None, None, 60_000)
}

/// The old limit refused a signed create once the catalog held 64 Groups.
#[test]
fn a_server_takes_any_number_of_signed_creates() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    for n in 0..64u64 {
        store
            .create(&key(0), op(n), &format!("Local {n}"), "Mina")
            .unwrap();
    }
    let creator = key(1);
    let proof = creator_proof(&creator, Login::Creator);
    let mut made = Vec::new();
    for n in 1000..1070u64 {
        let raw = create(&creator, &key(2), n);
        let g = store
            .create_signed(&proof, creator.public_key(), &raw, 1)
            .unwrap();
        // A retry returns the same Group.
        if n == 1000 {
            let again = store
                .create_signed(&proof, creator.public_key(), &raw, 2)
                .unwrap();
            assert_eq!(again, g);
        }
        made.push(g);
    }
    assert_eq!(made.len(), 70);
    let last = made.last().unwrap();
    assert!(store.session(last.group, &key(2)).is_ok());

    // Only the creator, with its own login and signature.
    let other = key(3);
    let raw = create(&other, &key(2), 2000);
    assert!(matches!(
        store.create_signed(&proof, creator.public_key(), &raw, 1),
        Err(Policy(Denied))
    ));
    let theirs = creator_proof(&other, Login::Creator);
    let raw = create(&creator, &key(2), 2001);
    assert!(matches!(
        store.create_signed(&theirs, creator.public_key(), &raw, 1),
        Err(Policy(Denied))
    ));
}

fn mute(signer: &SoftwareKey, actor: Id, group: Id, channel: Id, n: u32) -> Vec<u8> {
    let mut op = [0xbb; 16];
    op[..4].copy_from_slice(&n.to_be_bytes());
    Mutation {
        op,
        revision: Some(1),
        action: Action::Mute {
            channel,
            muted: n.is_multiple_of(2),
        },
    }
    .signed(signer, Some(group), Some(actor), 500)
}

/// The old limit was 16,384 mutes per device, tombstones included.
#[test]
fn a_device_makes_any_number_of_mutes() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(0), [1; 16], "Atlas", "Mina").unwrap();
    let owner = store.session(g.group, &key(0)).unwrap();
    owner
        .apply_signed(&mute(&key(0), g.owner, g.group, g.general, 0), 20)
        .unwrap();
    drop(store);
    // Tombstones of 16,384 earlier mutes, in one transaction.
    let mut db = file(root.path(), g.group);
    let tx = db.transaction().unwrap();
    let actor = key(0).public_key();
    for n in 0..16_384u32 {
        let mut op = [0xaa; 16];
        op[..4].copy_from_slice(&n.to_be_bytes());
        tx.execute(
            "INSERT INTO retired_ops VALUES(?,?,'channel.mute')",
            params![actor.as_bytes().as_slice(), op],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    drop(db);

    let store = Service::open(root.path()).unwrap();
    let owner = store.session(g.group, &key(0)).unwrap();
    for n in 1..=100 {
        owner
            .apply_signed(&mute(&key(0), g.owner, g.group, g.general, n), 20)
            .unwrap();
    }
    let kept: i64 = file(root.path(), g.group)
        .query_row(
            "SELECT (SELECT count(*) FROM retired_ops)+(SELECT count(*) FROM mute_receipts)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(kept, 16_384 + 101);
    // An outsider's mute is refused, signed as a member or as itself.
    let stranger = mute(&key(9), g.owner, g.group, g.general, 500);
    assert!(owner.apply_signed(&stranger, 20).is_err());
    assert!(matches!(
        store.session(g.group, &key(9)),
        Err(Policy(Denied))
    ));
}

fn add_device(group: Id, applicant: &SoftwareKey, member: Id) -> Proof {
    let challenge = Challenge {
        client: [1; 32],
        nonce: [2; 32],
        expires: 60_000,
    };
    let login = Login::AddDevice { member };
    let frame = Frame {
        kind: login.request_kind().into(),
        id: [4; 16],
        group: Some(group),
        body: login.body(&challenge, Some(group), [4; 16], applicant),
    };
    Proof::verify(&frame, challenge, 1).unwrap()
}

/// The old limit was 64 open device requests in a Group.
#[test]
fn a_member_may_have_any_number_of_open_device_requests() {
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
    // 130 new keys ask to join Jo, one each millisecond, and 5 for Mina.
    let requests: Vec<_> = (0..130u16)
        .map(|n| {
            let proof = add_device(g.group, &key(100 + n), jo);
            store.request_device(&proof, 10 + u64::from(n)).unwrap()
        })
        .collect();
    for n in 0..5u16 {
        let proof = add_device(g.group, &key(300 + n), g.owner);
        store.request_device(&proof, 10).unwrap();
    }
    let open: i64 = file(root.path(), g.group)
        .query_row("SELECT count(*) FROM device_requests", [], |r| r.get(0))
        .unwrap();
    assert_eq!(open, 135);
    // A retry is the same request.
    let again = add_device(g.group, &key(100), jo);
    assert_eq!(
        store.request_device(&again, 200).unwrap().id,
        requests[0].id
    );

    // One reply lists Jo's newest, the latest among them, and none of Mina's.
    let member = store.session(g.group, &key(1)).unwrap();
    let listed = member.devices(200, None, false).unwrap().requests;
    assert_eq!(listed.len(), 64);
    let newest = &requests[129];
    assert!(listed.iter().any(|r| r.id == newest.id));
    assert!(listed.iter().all(|r| r.expires >= requests[66].expires));
    assert_eq!(owner.devices(200, None, false).unwrap().requests.len(), 5);

    // Only Jo's own device approves, an unlisted request too.
    let approve = |n: usize| ApproveDevice {
        id: requests[n].id,
        applicant: key(100 + n as u16).public_key(),
        now: 200,
    };
    assert!(matches!(
        owner.apply(op(2), 2, approve(129)),
        Err(Policy(Denied))
    ));
    let revision = member.apply(op(3), 2, approve(129)).unwrap().revision;
    member.apply(op(4), revision, approve(0)).unwrap();
    assert!(store.session(g.group, &key(100)).is_ok());
    assert!(store.session(g.group, &key(229)).is_ok());
    // A request alone never opens a session, and needs an active member.
    assert!(matches!(
        store.session(g.group, &key(101)),
        Err(Policy(Denied))
    ));
    let nobody = add_device(g.group, &key(400), [7; 16]);
    assert!(matches!(
        store.request_device(&nobody, 200),
        Err(Policy(Denied))
    ));
}
