//! Pictures of people: whose they are, who reads them, and that one is gone
//! from the Group as soon as it is not somebody's picture any more.
use rusqlite::{types::ValueRef, Connection};
use spaces_core::{
    wire::{
        pictures::{fingerprint, Picture, BYTES},
        Action, Mutation,
    },
    Command,
    Error::{Denied, Limit, Stale},
    Id,
};
use spaces_store::{
    Error::{Gone, Policy, Request},
    NameRule, Receipt, Service, SoftwareKey,
};

const MINA: u8 = 1;
const JO: u8 = 2;
/// Jo's other device.
const PHONE: u8 = 3;
const BOT: u8 = 4;

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

/// A square WebP file of `len` bytes, filled with `n`.
fn webp(n: u8, len: usize) -> Vec<u8> {
    let size = |n: usize| u32::try_from(n).unwrap().to_le_bytes();
    let mut raw = [
        &b"RIFF"[..],
        &size(len - 8),
        b"WEBPVP8L",
        &size(len - 20),
        &[0x2f, 0x3f, 0xc0, 0x0f, 0],
    ]
    .concat();
    raw.resize(len, n);
    raw
}

/// Mina's Group with Jo, who has two devices and a bot.
struct Group {
    root: tempfile::TempDir,
    store: Service,
    id: Id,
    mina: Id,
    jo: Id,
}

impl Group {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let mut store = Service::open(root.path()).unwrap();
        let g = store.create(&key(MINA), [1; 16], "Atlas", "Mina").unwrap();
        let admit = Command::Admit {
            display: "Jo".into(),
            key: key(JO).public_key(),
            admin: false,
        };
        let bot = Command::RegisterBot {
            name: "Build".into(),
            key: key(BOT).public_key(),
        };
        let mina = store.session(g.group, &key(MINA)).unwrap();
        let jo = mina.apply([2; 16], 1, admit).unwrap().id;
        let session = store.session(g.group, &key(JO)).unwrap();
        session.apply([3; 16], 2, bot).unwrap();
        let group = Self {
            root,
            id: g.group,
            mina: g.owner,
            jo,
            store,
        };
        let phone = key(PHONE).public_key();
        let row = (&[7u8; 16], jo, phone.as_bytes().as_slice());
        let add = "INSERT INTO devices(id,member_id,pub) VALUES(?,?,?)";
        group.db().execute(add, row).unwrap();
        group
    }
    fn db(&self) -> Connection {
        let dir = self.root.path().join("spaces").join(hex::encode(self.id));
        Connection::open(dir.join("space.sqlite")).unwrap()
    }
    fn device(&self, n: u8) -> spaces_store::Session<'_> {
        self.store.session(self.id, &key(n)).unwrap()
    }
    fn revision(&self) -> u64 {
        let db = self.db();
        let revision = db.query_row("SELECT revision FROM space", [], |r| r.get::<_, i64>(0));
        revision.unwrap().try_into().unwrap()
    }
    /// A signed command of device `n`, decided on at `revision`.
    fn at(
        &self,
        revision: u64,
        n: u8,
        op: u8,
        action: Action,
        beside: Option<Vec<u8>>,
    ) -> spaces_store::Result<Receipt> {
        let member = if n == MINA { self.mina } else { self.jo };
        let signed = Mutation {
            op: [op; 16],
            revision: Some(revision),
            action,
        }
        .signed(&key(n), Some(self.id), Some(member), 100);
        self.device(n)
            .apply_signed_as(&signed, 1, NameRule::Whole, beside)
            .map(|(receipt, _)| receipt)
    }
    fn set(&self, n: u8, op: u8, raw: &[u8]) -> spaces_store::Result<Receipt> {
        let picture = Action::SetPicture(Some(picture(raw)));
        self.at(self.revision(), n, op, picture, Some(raw.to_vec()))
    }
    /// The picture of Jo's in the list that device `n` reads.
    fn listed(&self, n: u8) -> Option<Picture> {
        let page = self.device(n).members(None, 24).unwrap();
        page.items.iter().find(|m| m.id == self.jo).unwrap().picture
    }
    /// Whether any table still holds these bytes.
    fn holds(&self, raw: &[u8]) -> bool {
        let db = self.db();
        let tables: Vec<String> = db
            .prepare("SELECT name FROM sqlite_schema WHERE type='table'")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        tables.iter().any(|table| {
            let mut q = db.prepare(&format!("SELECT * FROM {table}")).unwrap();
            let columns = q.column_count();
            let mut rows = q.query([]).unwrap();
            let mut found = false;
            while let Some(row) = rows.next().unwrap() {
                found |= (0..columns).any(|i| row.get_ref(i).unwrap() == ValueRef::Blob(raw));
            }
            found
        })
    }
}

/// Raw bytes as the picture somebody chose for this Group.
fn picture(raw: &[u8]) -> Picture {
    Picture {
        fingerprint: fingerprint(raw),
        follows: None,
    }
}
fn gone(read: spaces_store::Result<Vec<u8>>) -> bool {
    matches!(read, Err(Gone))
}

#[test]
fn a_picture_that_is_nobodys_any_more_is_gone_from_the_group() {
    let other = webp(8, 500);
    type End = fn(&Group, &[u8]) -> spaces_store::Result<Receipt>;
    let ends: [(&str, End); 5] = [
        ("replaced", |g, other| g.set(PHONE, 20, other)),
        ("taken away", |g, _| {
            g.at(g.revision(), JO, 20, Action::SetPicture(None), None)
        }),
        ("left", |g, _| {
            g.at(g.revision(), JO, 20, Action::RemoveMember(g.jo), None)
        }),
        ("removed", |g, _| {
            g.at(g.revision(), MINA, 20, Action::RemoveMember(g.jo), None)
        }),
        ("Group deleted", |g, _| {
            g.at(g.revision(), MINA, 20, Action::DeleteGroup, None)
        }),
    ];
    for (how, end) in ends {
        let g = Group::new();
        let before = g.store.usage(g.id).unwrap().logical_bytes;
        let raw = webp(9, 4000);
        g.set(JO, 10, &raw).unwrap();
        // One command more, and the picture itself.
        let with = g.store.usage(g.id).unwrap().logical_bytes;
        assert_eq!(with, before + 137 + 80 + 4000);
        let read = |g: &Group| g.device(MINA).picture(g.jo, fingerprint(&raw));
        assert_eq!(read(&g).unwrap(), raw);
        assert!(g.holds(&raw));

        end(&g, &other).unwrap();
        assert!(!g.holds(&raw), "{how}");
        if how != "Group deleted" {
            assert!(gone(read(&g)), "{how}");
        }
        assert_eq!(g.holds(&other), how == "replaced");
    }
}

#[test]
fn a_picture_is_read_by_people_in_the_group_and_by_no_bot() {
    let g = Group::new();
    let raw = webp(9, 400);
    g.set(JO, 10, &raw).unwrap();
    for n in [MINA, JO, PHONE] {
        assert_eq!(g.device(n).picture(g.jo, fingerprint(&raw)).unwrap(), raw);
    }
    let bot = g.device(BOT).picture(g.jo, fingerprint(&raw));
    assert!(matches!(bot, Err(Policy(Denied))));
    // Only under its owner's name, and as the one that was asked for.
    let mina = g.device(MINA);
    assert!(gone(mina.picture(g.mina, fingerprint(&raw))));
    assert!(gone(mina.picture(g.jo, fingerprint(b"another"))));

    // Not by somebody who was removed, also in a session from before.
    let jo = g.device(JO);
    g.set(MINA, 11, &raw).unwrap();
    g.at(g.revision(), MINA, 12, Action::RemoveMember(g.jo), None)
        .unwrap();
    let read = jo.picture(g.mina, fingerprint(&raw));
    assert!(matches!(read, Err(Policy(Denied))));
}

#[test]
fn a_device_that_decided_on_an_older_state_changes_no_picture() {
    let g = Group::new();
    let (main, chosen) = (webp(8, 300), webp(9, 300));
    let follows = Some([5; 32]);
    let main_picture = Picture {
        follows,
        ..picture(&main)
    };
    let put = Action::SetPicture(Some(main_picture));
    g.at(g.revision(), JO, 10, put, Some(main.clone())).unwrap();
    // Jo's own devices hear what the picture follows. Nobody else does.
    assert_eq!(g.listed(PHONE), Some(main_picture));
    assert_eq!(g.listed(MINA), Some(picture(&main)));

    // Both devices look. Jo chooses one for this Group on the computer, and
    // then the phone wants to put the main one there.
    let seen = g.revision();
    let first = g.set(JO, 11, &chosen).unwrap();
    let put = Action::SetPicture(Some(main_picture));
    let late = g.at(seen, PHONE, 12, put, Some(main));
    assert!(matches!(late, Err(Policy(Stale))));
    assert_eq!(g.listed(PHONE), Some(picture(&chosen)));

    // The same command again has the same receipt, also when others followed.
    g.at(g.revision(), PHONE, 13, Action::SetPicture(None), None)
        .unwrap();
    let again = Action::SetPicture(Some(picture(&chosen)));
    assert_eq!(g.at(seen, JO, 11, again, Some(chosen)).unwrap(), first);
    assert_eq!(g.listed(JO), None);
}

#[test]
fn only_the_signed_small_picture_goes_in_and_a_refused_one_changes_nothing() {
    let g = Group::new();
    let raw = webp(9, 400);
    g.set(JO, 10, &raw).unwrap();
    let before = g.revision();
    let refused = |op, signed: &[u8], beside: Option<Vec<u8>>| {
        let action = Action::SetPicture(Some(picture(signed)));
        g.at(before, JO, op, action, beside).unwrap_err()
    };
    // Other bytes than the signed ones, none, no picture, and too many.
    assert!(matches!(refused(11, &raw, Some(webp(8, 400))), Request));
    assert!(matches!(refused(12, &raw, None), Request));
    assert!(matches!(
        refused(13, b"GIF89a", Some(b"GIF89a".to_vec())),
        Request
    ));
    let large = webp(9, BYTES + 2);
    assert!(matches!(
        refused(14, &large, Some(large.clone())),
        Policy(Limit)
    ));
    assert_eq!(
        (g.revision(), g.listed(MINA)),
        (before, Some(picture(&raw)))
    );
    g.set(JO, 15, &webp(7, BYTES)).unwrap();
}
