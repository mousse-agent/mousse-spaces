//! Lists read in pages (i474): each page fits its frame, cursors are keyset
//! (an ID, never an offset), so rows added or removed between pages never
//! make a later page skip or repeat a row that stayed.
use super::*;
use spaces_core::wire::{bytes, pack, Action, Challenge, Fields, Login, Mutation};
use spaces_core::Command;
use spaces_store::Service;
use std::collections::BTreeSet;

fn key(n: u16) -> SoftwareKey {
    let mut secret = [7; 32];
    secret[..2].copy_from_slice(&n.to_be_bytes());
    SoftwareKey::from_secret_bytes(&secret).unwrap()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

struct Fixture {
    _dir: tempfile::TempDir,
    engine: Engine,
    group: Id,
    owner: Id,
    jo: Id,
}

/// Mina's Group with Jo and `bots` bots Mina registered for Jo, all waiting
/// for Jo's approval, named with about 4 KiB each.
fn fixture(bots: u16) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Service::open(dir.path()).unwrap();
    let created = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let mina = store.session(created.group, &key(1)).unwrap();
    let rev = || mina.view().unwrap().revision;
    let admit = Command::Admit {
        display: "Jo".into(),
        key: key(2).public_key(),
        admin: false,
    };
    let jo = mina.apply([2; 16], rev(), admit).unwrap().id;
    for n in 0..bots {
        let mut op = [3; 16];
        op[..2].copy_from_slice(&n.to_be_bytes());
        let register = Command::RegisterBotFor {
            name: format!("Bot {n}"),
            key: key(1000 + n).public_key(),
            owner: jo,
        };
        mina.apply(op, rev(), register).unwrap();
    }
    drop(store);
    let db = rusqlite::Connection::open(
        dir.path()
            .join("spaces")
            .join(hex::encode(created.group))
            .join("space.sqlite"),
    )
    .unwrap();
    db.execute(
        "UPDATE bots SET name=name || ' ' || replace(hex(zeroblob(4000)),'00','b')",
        [],
    )
    .unwrap();
    drop(db);
    let engine = Engine {
        backend: Backend::standalone(Service::open(dir.path()).unwrap(), None),
        signing: key(99),
        closed: tokio::sync::broadcast::channel(4).0,
        hooks: Default::default(),
        turns: Default::default(),
        work: Default::default(),
        unbounded: false,
        parts: true,
        guarded: true,
    };
    Fixture {
        _dir: dir,
        engine,
        group: created.group,
        owner: created.owner,
        jo,
    }
}

fn frame(id: u8, group: Option<Id>, kind: &str, body: Vec<u8>) -> Frame {
    Frame {
        id: [id; 16],
        group,
        kind: kind.into(),
        body,
    }
}

impl Fixture {
    /// Mina signed in, declaring `long-names-v1` when `long`.
    fn connect(&self, long: bool) -> State {
        let mut state = State::New;
        let mut names = vec![
            Text(wire::FEATURE_CHANGES.into()),
            Text(wire::FEATURE_ROLES.into()),
        ];
        if long {
            names.push(Text(wire::FEATURE_LONG_NAMES.into()));
        }
        let hello = pack(vec![
            (1, bytes(&[9; 32])),
            (2, Array(vec![Uint(1)])),
            (3, Array(names)),
        ]);
        let reply = self
            .engine
            .respond(&mut state, frame(1, None, "hello", hello));
        let signed = Fields::decode(&reply.body).unwrap().bytes(1).unwrap();
        let ch =
            Challenge::verify(&signed, self.engine.signing.public_key(), [9; 32], now()).unwrap();
        let body = Login::open_body(&ch, self.group, [2; 16], &key(1)).unwrap();
        let reply = self
            .engine
            .respond(&mut state, frame(2, Some(self.group), "auth", body));
        assert_eq!(reply.kind, "ok");
        state
    }

    /// A signed command from Mina on a connection of its own.
    fn command(&self, op: u8, action: Action) {
        let mut s = self.connect(true);
        let reply = self.engine.respond(
            &mut s,
            frame(3, Some(self.group), "group.info", pack(vec![])),
        );
        let revision = Fields::decode(&reply.body).unwrap().uint(2).unwrap();
        let signed = Mutation {
            op: [op; 16],
            revision: Some(revision),
            action,
        }
        .signed(&key(1), Some(self.group), Some(self.owner), now() + 60_000);
        let reply = self.engine.respond(
            &mut s,
            frame(
                4,
                Some(self.group),
                "command",
                pack(vec![(1, Bytes(signed))]),
            ),
        );
        let error =
            (reply.kind == "error").then(|| Fields::decode(&reply.body).unwrap().text(1).unwrap());
        assert_eq!(reply.kind, "ok", "op {op}: {error:?}");
    }

    /// One `bot.pending` page: the reply frame, its bot IDs and its cursor.
    fn pending_bots(&self, s: &mut State, after: Option<Id>) -> (Frame, Vec<Id>, Option<Id>) {
        let mut body = vec![(2, Uint(wire::directory::ROSTER_PAGE))];
        body.extend(after.map(|id| (1, bytes(&id))));
        let reply = self
            .engine
            .respond(s, frame(5, Some(self.group), "bot.pending", pack(body)));
        assert_eq!(reply.kind, "ok");
        let mut f = Fields::decode(&reply.body).unwrap();
        let ids = f
            .array(1)
            .unwrap()
            .into_iter()
            .map(|row| Fields::from_value(row).unwrap().fixed(1).unwrap())
            .collect();
        let next = wire::optional_id(&mut f, 2).unwrap();
        (reply, ids, next)
    }

    fn all_pending(&self) -> BTreeSet<Id> {
        let mut s = self.connect(true);
        let mut all = BTreeSet::new();
        let mut after = None;
        loop {
            let (_, ids, next) = self.pending_bots(&mut s, after);
            all.extend(ids);
            match next {
                Some(id) => after = Some(id),
                None => return all,
            }
        }
    }
}

/// 260 waiting bots with 4 KiB names: every page fits the frame and ends
/// at its cursor. Bots added and removed between pages never make a later
/// page skip or repeat one that stayed.
#[test]
fn pending_bots_fill_the_frame_and_keyset_pages_survive_changes() {
    let f = fixture(260);
    let before = f.all_pending();
    assert_eq!(before.len(), 260);
    let mut s = f.connect(true);
    let mut seen: Vec<Id> = Vec::new();
    let mut after = None;
    let mut pages = 0u8;
    let mut removed = BTreeSet::new();
    loop {
        let (reply, ids, next) = f.pending_bots(&mut s, after);
        assert!(reply.encode().len() <= wire::FRAME, "page {pages}");
        // Empty only when what was left was removed: then it is the last.
        assert!(!ids.is_empty() || next.is_none());
        if let Some(next) = next {
            assert_eq!(ids.last(), Some(&next));
        }
        assert!(ids.windows(2).all(|w| w[0] < w[1]));
        assert!(after.is_none_or(|a| ids.first().is_none_or(|first| *first > a)));
        seen.extend(&ids);
        pages += 1;
        // Between pages: one more waits, one still to come and one
        // already read are removed.
        let rest: Vec<Id> = before
            .iter()
            .filter(|id| !seen.contains(id) && !removed.contains(*id))
            .copied()
            .collect();
        if let (Some(next), Some(gone)) = (next, rest.first()) {
            f.command(
                50 + pages,
                Action::RegisterBot {
                    name: format!("Late {pages}"),
                    key: key(5000 + u16::from(pages)).public_key(),
                    owner: f.jo,
                },
            );
            f.command(100 + pages, Action::RemoveBot(*gone));
            let read = *seen.iter().rev().find(|id| !removed.contains(*id)).unwrap();
            f.command(150 + pages, Action::RemoveBot(read));
            removed.extend([*gone, read]);
            after = Some(next);
        } else if let Some(next) = next {
            after = Some(next);
        } else {
            break;
        }
    }
    assert!(pages > 1, "{pages}");
    // Nothing read twice, and every bot that waited throughout was read.
    let unique: BTreeSet<Id> = seen.iter().copied().collect();
    assert_eq!(unique.len(), seen.len());
    for id in before.iter().filter(|id| !removed.contains(*id)) {
        assert!(unique.contains(id));
    }
}

/// An older reader asks with no limit: the whole list in one reply, or
/// `update_required` when it would not fit one frame, never a dropped reply.
#[test]
fn an_unpaged_pending_bots_read_that_would_not_fit_is_update_required() {
    let f = fixture(80);
    let mut s = f.connect(true);
    let reply = f
        .engine
        .respond(&mut s, frame(5, Some(f.group), "bot.pending", pack(vec![])));
    assert_eq!(reply.kind, "error");
    assert_eq!(
        Fields::decode(&reply.body).unwrap().text(1).unwrap(),
        "update_required"
    );
    // Shortened names, as an older reader gets them, fit.
    let mut s = f.connect(false);
    let reply = f
        .engine
        .respond(&mut s, frame(5, Some(f.group), "bot.pending", pack(vec![])));
    assert_eq!(reply.kind, "ok");
    let rows = Fields::decode(&reply.body).unwrap().array(1).unwrap();
    assert_eq!(rows.len(), 80);
}

/// `pending.list` needs no filling: the store gives at most 16 rows a page
/// (`Session::pending`), and 16 of the largest rows fit one frame. Its
/// cursor is the last row's ID, so it is keyset too.
#[test]
fn sixteen_join_requests_with_the_longest_names_fit_one_frame() {
    let display = "\u{1f980}".repeat(spaces_core::MAX_LABEL_BYTES / 4);
    let rows = (0..16u8)
        .map(|n| {
            Map(vec![
                (1, bytes(&[n; 16])),
                (2, Text("join".into())),
                (3, Text(display.clone())),
                (4, Bytes(key(1).public_key().as_bytes().to_vec())),
                (6, Uint(u64::MAX >> 1)),
            ])
        })
        .collect();
    let body = pack(vec![(2, bytes(&[15; 16])), (1, Array(rows))]);
    let reply = frame(5, Some([1; 16]), "ok", body);
    assert!(reply.encode().len() <= wire::FRAME - 1024);
}

/// Mina's Group with `n` roles of about 4 KiB names and 200 members each.
fn role_fixture(n: u8) -> Fixture {
    let f = fixture(0);
    drop(f.engine);
    let dir = f._dir;
    let store = Service::open(dir.path()).unwrap();
    let mina = store.session(f.group, &key(1)).unwrap();
    for i in 0..n {
        let rev = mina.view().unwrap().revision;
        let save = Command::SaveRole {
            role: [i + 1; 16],
            name: format!("Role {i}"),
            members: vec![f.owner],
        };
        mina.apply([200 - i; 16], rev, save).unwrap();
    }
    drop(store);
    let db = rusqlite::Connection::open(
        dir.path()
            .join("spaces")
            .join(hex::encode(f.group))
            .join("space.sqlite"),
    )
    .unwrap();
    db.execute(
        "UPDATE roles SET name=name || ' ' || replace(hex(zeroblob(4000)),'00','r')",
        [],
    )
    .unwrap();
    for m in 0..200u16 {
        let mut member = [0xee; 16];
        member[..2].copy_from_slice(&m.to_be_bytes());
        db.execute(
            "INSERT INTO role_members(role,member) SELECT id,? FROM roles",
            [member],
        )
        .unwrap();
    }
    drop(db);
    let engine = Engine {
        backend: Backend::standalone(Service::open(dir.path()).unwrap(), None),
        signing: key(99),
        closed: tokio::sync::broadcast::channel(4).0,
        hooks: Default::default(),
        turns: Default::default(),
        work: Default::default(),
        unbounded: false,
        parts: true,
        guarded: true,
    };
    Fixture {
        _dir: dir,
        engine,
        ..f
    }
}

impl Fixture {
    /// One `role.list` page: the reply frame and the page.
    fn role_page(&self, s: &mut State, after: Option<Id>) -> (Frame, wire::roles::RolePage) {
        let limit = wire::roles::ROLE_PAGE;
        let body = wire::roles::RolePage::request(after, limit);
        let reply = self
            .engine
            .respond(s, frame(6, Some(self.group), "role.list", body));
        assert_eq!(reply.kind, "ok");
        let page =
            wire::roles::RolePage::decode(Fields::decode(&reply.body).unwrap(), after, limit)
                .unwrap();
        (reply, page)
    }
}

/// Roles read in pages: each fits the frame and ends at its cursor; roles
/// saved and removed between pages never make a later page skip or repeat
/// one that stayed. The whole list is still one reply, as before.
#[test]
fn role_pages_fill_the_frame_and_keyset_pages_survive_changes() {
    let f = role_fixture(50);
    let mut s = f.connect(true);
    let hello_echo = {
        let hello = pack(vec![(1, bytes(&[9; 32])), (2, Array(vec![Uint(1)]))]);
        let reply = f
            .engine
            .respond(&mut State::New, frame(1, None, "hello", hello));
        let Some(Array(echoed)) = Fields::decode(&reply.body).unwrap().optional(2) else {
            panic!("no echo")
        };
        echoed
    };
    assert!(hello_echo
        .iter()
        .any(|n| matches!(n, Text(t) if t == wire::FEATURE_ROLE_PAGES)));
    let before: BTreeSet<Id> = (1..=50u8).map(|n| [n; 16]).collect();
    let mut seen: Vec<Id> = Vec::new();
    let mut removed = BTreeSet::new();
    let mut after = None;
    let mut pages = 0u8;
    loop {
        let (reply, page) = f.role_page(&mut s, after);
        assert!(reply.encode().len() <= wire::FRAME, "page {pages}");
        seen.extend(page.roles.iter().map(|r| r.id));
        pages += 1;
        let Some(next) = page.next else { break };
        // Between pages: a new role, one still to come and one read are removed.
        let gone = *before
            .iter()
            .find(|id| !seen.contains(id) && !removed.contains(*id))
            .unwrap();
        let read = *seen.iter().rev().find(|id| !removed.contains(*id)).unwrap();
        f.command(
            20 + pages,
            Action::SaveRole {
                role: [100 + pages; 16],
                name: format!("Late {pages}"),
                members: vec![f.owner],
            },
        );
        f.command(40 + pages, Action::RemoveRole(gone));
        f.command(60 + pages, Action::RemoveRole(read));
        removed.extend([gone, read]);
        after = Some(next);
    }
    assert!(pages > 1, "{pages}");
    let unique: BTreeSet<Id> = seen.iter().copied().collect();
    assert_eq!(unique.len(), seen.len());
    for id in before.difference(&removed) {
        assert!(unique.contains(id));
    }
    // The role saved after the first page sorts past every cursor: it is
    // read on a later page, once.
    assert!(unique.contains(&[101; 16]));
    // The whole list in one reply: refused while it would not fit, as before.
    let reply = f
        .engine
        .respond(&mut s, frame(7, Some(f.group), "role.list", pack(vec![])));
    assert_eq!(reply.kind, "error");
    // An older reader (shortened names) still gets it whole.
    let mut old = f.connect(false);
    let reply = f
        .engine
        .respond(&mut old, frame(7, Some(f.group), "role.list", pack(vec![])));
    assert_eq!(reply.kind, "ok");
}
