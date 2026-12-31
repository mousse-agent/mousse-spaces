//! Stage W mentions on the wire (`docs/groups-wire-caps.md`, sections 3-5):
//! `unbounded-v1` is echoed only by a server that turns it on, and the mentions
//! extension is accepted and served only on a connection that negotiated it.
use super::*;
use spaces_core::wire::{
    bytes, mentions, mentions::Mentions, pack, Challenge, Fields, Login, Message, Meta, Value,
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

/// Field numbers of a CBOR map.
fn keys(v: &Value) -> Vec<u64> {
    let Map(fields) = v else { panic!("not a map") };
    fields.iter().map(|(k, _)| *k).collect()
}

impl Fixture {
    /// A signed-in connection of device `n` (a bot when `bot`), declaring
    /// `unbounded-v1` (and live annotations) when `declare`. Returns it with
    /// the server's echo.
    fn connect(&self, n: u8, declare: bool) -> (State, Vec<String>) {
        let mut state = State::New;
        let mut hello = vec![(1, bytes(&[9; 32])), (2, Array(vec![Uint(1)]))];
        let mut declared = vec![
            Text(wire::FEATURE_CHANGES.into()),
            Text(wire::FEATURE_LIVE_ANNOTATIONS.into()),
        ];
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

    fn history_rows(&self, state: &mut State) -> Vec<Value> {
        let body = pack(vec![(1, bytes(&self.general)), (3, Uint(12))]);
        let reply = self.ask(state, "history", body);
        assert_eq!(reply.kind, "ok", "{:?}", error(&reply));
        Fields::decode(&reply.body).unwrap().array(1).unwrap()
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
        assert!(f.history_rows(&mut state).is_empty());
    }
}

/// 40 mentions sent over the wire; each reader gets what its decoder reads:
/// declared connections the extension (history row field 5), older ones the v1
/// annotation only.
#[test]
fn each_reader_gets_the_extension_only_when_it_declared() {
    let f = fixture(true, 40);
    let (mut mina, _) = f.connect(1, true);
    let d = f.draft(1);
    let first = f.send(&mut mina, &d);
    assert_eq!(first.kind, "ok", "{:?}", error(&first));
    // A retry after a lost reply commits once.
    let (mut mina, _) = f.connect(1, true);
    assert_eq!(f.send(&mut mina, &d).body, first.body);

    let rows = f.history_rows(&mut mina);
    assert_eq!(rows.len(), 1);
    assert_eq!(keys(&rows[0]), [1, 2, 3, 4, 5]);
    let (mut old, _) = f.connect(1, false);
    let rows = f.history_rows(&mut old);
    assert_eq!(keys(&rows[0]), [1, 2, 3, 4]);
}

#[test]
fn live_events_carry_the_extension_only_when_declared() {
    let f = fixture(true, 40);
    let (mut mina, _) = f.connect(1, true);
    assert_eq!(f.send(&mut mina, &f.draft(1)).kind, "ok");
    for (declare, expected) in [
        (true, vec![1, 2, 3, 4, 5, 6, 7]),
        (false, vec![1, 2, 3, 4, 5, 6]),
    ] {
        let (mut state, _) = f.connect(1, declare);
        let body = pack(vec![(
            1,
            Array(vec![Map(vec![(1, bytes(&f.general)), (2, Uint(0))])]),
        )]);
        let (reply, sub) = f
            .engine
            .subscribe(&mut state, frame(4, Some(f.group), "subscribe", body));
        assert_eq!(reply.kind, "ok", "{:?}", error(&reply));
        let mut sub = sub.unwrap();
        let (events, _) = f.engine.events(&state, &mut sub).unwrap();
        let messages: Vec<Vec<u64>> = events
            .iter()
            .filter_map(|(raw, _)| {
                let event = Frame::decode(raw).unwrap();
                let fields = mousse_net_core::cbor::decode(&event.body).unwrap();
                let keys = keys(&fields);
                let Map(fields) = fields else { unreachable!() };
                matches!(&fields[0].1, Text(t) if t == "message").then_some(keys)
            })
            .collect();
        assert_eq!(messages, vec![expected], "declared {declare}");
    }
}
