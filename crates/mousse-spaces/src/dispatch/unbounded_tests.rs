//! Stage W mentions on the wire (`docs/groups-wire-caps.md`, sections 3-5):
//! `unbounded-v1` is echoed only by a server that turns it on, and the mentions
//! extension is accepted only on a connection that negotiated it.
use super::*;
use spaces_core::wire::{
    bytes, mentions,
    mentions::Mentions,
    messages::{List, Listing, LIST},
    pack, Challenge, Fields, Login, Message, Meta,
};
use spaces_store::Service;

const BOT: u8 = 100;

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

struct Fixture {
    _dir: tempfile::TempDir,
    engine: Engine,
    group: Id,
    general: Id,
    owner: Id,
    /// Sorted.
    bots: Vec<Id>,
}

fn fixture(unbounded: bool, bots: u8) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Service::open(dir.path()).unwrap();
    let created = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let mina = store.session(created.group, &key(1)).unwrap();
    let mut ids: Vec<Id> = (0..bots)
        .map(|i| {
            let rev = mina.view().unwrap().revision;
            let register = spaces_core::Command::RegisterBot {
                name: format!("Bot {i}"),
                key: key(BOT + i).public_key(),
            };
            mina.apply([50 + i; 16], rev, register).unwrap().id
        })
        .collect();
    ids.sort();
    drop(store);
    let engine = Engine {
        backend: Backend::standalone(Service::open(dir.path()).unwrap(), None),
        signing: key(99),
        closed: tokio::sync::broadcast::channel(4).0,
        hooks: Default::default(),
        turns: Default::default(),
        work: Default::default(),
        unbounded,
        parts: true,
        guarded: true,
    };
    Fixture {
        _dir: dir,
        engine,
        group: created.group,
        general: created.general,
        owner: created.owner,
        bots: ids,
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

fn error(reply: &Frame) -> Option<String> {
    (reply.kind == "error").then(|| Fields::decode(&reply.body).unwrap().text(1).unwrap())
}

impl Fixture {
    /// A signed-in connection of device `n` (a bot when `bot`), declaring
    /// `unbounded-v1` when `declare`. Returns it with the server's echo.
    fn connect(&self, n: u8, declare: bool) -> (State, Vec<String>) {
        let mut state = State::New;
        let mut hello = vec![(1, bytes(&[9; 32])), (2, Array(vec![Uint(1)]))];
        let mut declared = vec![Text(wire::FEATURE_CHANGES.into())];
        if declare {
            declared.push(Text(wire::FEATURE_UNBOUNDED.into()));
        }
        hello.push((3, Array(declared)));
        let reply = self
            .engine
            .respond(&mut state, frame(1, None, "hello", pack(hello)));
        assert_eq!(reply.kind, "challenge");
        let mut f = Fields::decode(&reply.body).unwrap();
        let signed = f.bytes(1).unwrap();
        let echo = match f.optional(2) {
            Some(Array(names)) => names
                .into_iter()
                .filter_map(|n| match n {
                    Text(t) => Some(t),
                    _ => None,
                })
                .collect(),
            _ => vec![],
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let ch =
            Challenge::verify(&signed, self.engine.signing.public_key(), [9; 32], now).unwrap();
        let body = Login::open_body(&ch, self.group, [2; 16], &key(n)).unwrap();
        let reply = self
            .engine
            .respond(&mut state, frame(2, Some(self.group), "auth", body));
        assert_eq!(reply.kind, "ok", "{:?}", error(&reply));
        (state, echo)
    }

    fn ask(&self, state: &mut State, kind: &str, body: Vec<u8>) -> Frame {
        self.engine
            .respond(state, frame(3, Some(self.group), kind, body))
    }

    /// Mina's message `id` mentioning every bot, as `send` body fields.
    fn draft(&self, id: u8) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let raw = Message {
            group: self.group,
            channel: self.general,
            id: [id; 16],
            member: self.owner,
            author: key(1).public_key(),
            created: 1,
            text: "Hello bots".into(),
        }
        .signed(&key(1))
        .unwrap();
        let (head, rest) = mentions::split(self.bots.clone());
        let meta = Meta::for_message(&raw, head, None)
            .unwrap()
            .signed_with(&key(1))
            .unwrap();
        let ext = Mentions::for_message(&raw, &meta, rest)
            .unwrap()
            .signed_with(&key(1))
            .unwrap();
        (raw, meta, ext)
    }

    fn send(&self, state: &mut State, (raw, meta, ext): &(Vec<u8>, Vec<u8>, Vec<u8>)) -> Frame {
        let body = pack(vec![
            (1, Bytes(raw.clone())),
            (2, Bytes(meta.clone())),
            (5, Bytes(ext.clone())),
        ]);
        self.ask(state, "send", body)
    }
}

#[test]
fn only_a_server_that_turns_it_on_echoes_unbounded() {
    let off = fixture(false, 0);
    let (_, echo) = off.connect(1, true);
    assert!(!echo.iter().any(|n| n == wire::FEATURE_UNBOUNDED));
    let on = fixture(true, 0);
    let (_, echo) = on.connect(1, true);
    assert!(echo.iter().any(|n| n == wire::FEATURE_UNBOUNDED));
}

#[test]
fn the_extension_is_refused_without_negotiation() {
    // A server that did not echo, and a connection that did not declare,
    // keep today's admission: `send` field 5 is a malformed request.
    for (unbounded, declare) in [(false, true), (true, false)] {
        let f = fixture(unbounded, 40);
        let (mut state, _) = f.connect(1, declare);
        let reply = f.send(&mut state, &f.draft(1));
        assert_eq!(error(&reply).as_deref(), Some("access_denied"));
        let (mut state, _) = f.connect(1, declare);
        let ask = List::newest(f.general, 12).encode();
        let reply = f.ask(&mut state, LIST, ask);
        assert!(Listing::decode(Fields::decode(&reply.body).unwrap())
            .unwrap()
            .messages
            .is_empty());
    }
}
