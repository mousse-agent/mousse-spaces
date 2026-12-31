//! Long bodies on the wire (`parts-v1`, Stage L, #208): the server echoes
//! `parts-v1` with files' uploads, takes `send` fields 6 and 7 only on a
//! connection that negotiated it, serves `body.read`, and gives the body
//! record (history row 6, live event 8) only to readers of it. Everyone else
//! gets the bounded lead-in.
use super::*;
use sha2::{Digest, Sha256};
use spaces_core::wire::{
    body::{lead_in, Body, CONTINUATION},
    bytes,
    files::CHUNK,
    pack, Challenge, Fields, Login, Message,
    Value::{self, Array, Bytes, Map, Text, Uint},
};
use spaces_store::Service;

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

struct Fixture {
    _dir: tempfile::TempDir,
    engine: Engine,
    group: Id,
    general: Id,
    owner: Id,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Service::open(dir.path()).unwrap();
    let created = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    drop(store);
    let engine = Engine {
        backend: Backend::standalone(Service::open(dir.path()).unwrap(), None),
        signing: key(99),
        closed: tokio::sync::broadcast::channel(4).0,
        hooks: Default::default(),
        turns: Default::default(),
        work: Default::default(),
        unbounded: true,
        parts: true,
    };
    Fixture {
        _dir: dir,
        engine,
        group: created.group,
        general: created.general,
        owner: created.owner,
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

fn keys(v: &Value) -> Vec<u64> {
    let Map(fields) = v else { panic!("not a map") };
    fields.iter().map(|(k, _)| *k).collect()
}

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn body_text(n: usize) -> String {
    let mut s = String::new();
    let mut i = 0;
    while s.len() < n {
        s.push(['a', 'é', '😀', ' '][i % 4]);
        i += 1;
    }
    s
}

impl Fixture {
    /// A signed-in connection of Mina declaring `names`, with the echo.
    fn connect(&self, names: &[&str]) -> (State, Vec<String>) {
        let mut state = State::New;
        let mut hello = vec![(1, bytes(&[9; 32])), (2, Array(vec![Uint(1)]))];
        let mut declared: Vec<Value> = vec![
            Text(wire::FEATURE_CHANGES.into()),
            Text(wire::FEATURE_LIVE_ANNOTATIONS.into()),
        ];
        declared.extend(names.iter().map(|n| Text((*n).into())));
        hello.push((3, Array(declared)));
        let reply = self
            .engine
            .respond(&mut state, frame(1, None, "hello", pack(hello)));
        let mut f = Fields::decode(&reply.body).unwrap();
        let signed = f.bytes(1).unwrap();
        let echo = match f.optional(2) {
            Some(Array(n)) => n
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
        let body = Login::open_body(&ch, self.group, [2; 16], &key(1)).unwrap();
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

    /// Upload `bytes` as one file over `file.begin` / `file.part`.
    fn upload(&self, state: &mut State, bytes_: &[u8]) -> Id {
        let begin = pack(vec![
            (1, bytes(&self.general)),
            (2, Text("message.txt".into())),
            (3, Text("text/plain".into())),
            (4, Uint(bytes_.len() as u64)),
            (5, bytes(&sha(bytes_))),
        ]);
        let reply = self.ask(state, "file.begin", begin);
        assert_eq!(reply.kind, "ok", "{:?}", error(&reply));
        let upload: Id = Fields::decode(&reply.body).unwrap().fixed(1).unwrap();
        for (i, part) in bytes_.chunks(CHUNK).enumerate() {
            let body = pack(vec![
                (1, bytes(&upload)),
                (2, Uint((i * CHUNK) as u64)),
                (3, Bytes(part.to_vec())),
            ]);
            let reply = self.ask(state, "file.part", body);
            assert_eq!(reply.kind, "ok", "{:?}", error(&reply));
        }
        upload
    }

    /// Mina's lead-in and body record for `body`.
    fn draft(&self, id: u8, body: &str) -> (Vec<u8>, Vec<u8>) {
        let lead = Message {
            group: self.group,
            channel: self.general,
            id: [id; 16],
            member: self.owner,
            author: key(1).public_key(),
            created: 1,
            text: lead_in(body).unwrap(),
        }
        .signed(&key(1))
        .unwrap();
        let record = Body::for_message(&lead, body)
            .unwrap()
            .signed_with(&key(1))
            .unwrap();
        (lead, record)
    }

    fn send(&self, state: &mut State, lead: &[u8], record: &[u8], upload: Id) -> Frame {
        let body = pack(vec![
            (1, Bytes(lead.to_vec())),
            (6, Bytes(record.to_vec())),
            (7, bytes(&upload)),
        ]);
        self.ask(state, "send", body)
    }

    fn history(&self, state: &mut State) -> Vec<Value> {
        let body = pack(vec![(1, bytes(&self.general)), (3, Uint(12))]);
        let reply = self.ask(state, "history", body);
        assert_eq!(reply.kind, "ok", "{:?}", error(&reply));
        Fields::decode(&reply.body).unwrap().array(1).unwrap()
    }

    fn read(&self, state: &mut State, message: Id) -> std::result::Result<Vec<u8>, String> {
        let mut out = Vec::new();
        loop {
            let body = pack(vec![
                (1, bytes(&self.general)),
                (2, bytes(&message)),
                (3, Uint(out.len() as u64)),
            ]);
            let reply = self.ask(state, "body.read", body);
            if let Some(code) = error(&reply) {
                return Err(code);
            }
            let mut f = Fields::decode(&reply.body).unwrap();
            f.uint(1).unwrap();
            let length = f.uint(2).unwrap();
            let digest: [u8; 32] = f.fixed(3).unwrap();
            out.extend_from_slice(&f.bytes(4).unwrap());
            if f.uint(5).unwrap() == 0 {
                assert_eq!((out.len() as u64, sha(&out)), (length, digest));
                return Ok(out);
            }
        }
    }
}

const PARTS: &[&str] = &[wire::FEATURE_FILES, wire::FEATURE_PARTS];

#[test]
fn parts_is_echoed_with_files_and_taken_only_with_them() {
    let f = fixture();
    let (_, echo) = f.connect(&[]);
    assert!(echo.iter().any(|n| n == wire::FEATURE_PARTS));
    assert!(echo.iter().any(|n| n == wire::FEATURE_FILES));
    // Declaring parts without files negotiates nothing: field 6 is refused.
    let body = body_text(40_000);
    let (lead, record) = f.draft(1, &body);
    let (mut files_only, _) = f.connect(&[wire::FEATURE_FILES]);
    let up = f.upload(&mut files_only, body.as_bytes());
    let (mut parts_only, _) = f.connect(&[wire::FEATURE_PARTS]);
    assert!(error(&f.send(&mut parts_only, &lead, &record, up)).is_some());
    assert!(error(&f.send(&mut files_only, &lead, &record, up)).is_some());
    let (mut both, _) = f.connect(PARTS);
    assert!(f.history(&mut both).is_empty(), "nothing committed");
}

/// A long body round-trips between new peers; a retry commits once; an
/// older reader gets the lead-in alone and cannot read the body.
#[test]
fn a_long_body_round_trips_and_older_readers_get_the_lead_in() {
    let f = fixture();
    let (mut mina, _) = f.connect(PARTS);
    let body = body_text(300_000);
    let (lead, record) = f.draft(1, &body);
    let up = f.upload(&mut mina, body.as_bytes());
    let first = f.send(&mut mina, &lead, &record, up);
    assert_eq!(first.kind, "ok", "{:?}", error(&first));
    let (mut again, _) = f.connect(PARTS);
    assert_eq!(f.send(&mut again, &lead, &record, up).body, first.body);

    let rows = f.history(&mut again);
    assert_eq!(rows.len(), 1);
    assert_eq!(keys(&rows[0]), [1, 2, 3, 6]);
    assert_eq!(f.read(&mut again, [1; 16]).unwrap(), body.as_bytes());

    for names in [&[][..], &[wire::FEATURE_FILES][..]] {
        let (mut old, _) = f.connect(names);
        let rows = f.history(&mut old);
        assert_eq!(keys(&rows[0]), [1, 2, 3], "{names:?}");
        let Map(fields) = &rows[0] else {
            unreachable!()
        };
        let Bytes(raw) = &fields[2].1 else {
            unreachable!()
        };
        let (m, _) = Message::verify(raw).unwrap();
        assert!(m.text.len() <= wire::MESSAGE && m.text.ends_with(CONTINUATION));
        assert!(f.read(&mut old, [1; 16]).is_err(), "{names:?}");
    }
}

#[test]
fn live_events_carry_the_body_record_only_to_readers_of_it() {
    let f = fixture();
    let (mut mina, _) = f.connect(PARTS);
    let body = body_text(40_000);
    let (lead, record) = f.draft(1, &body);
    let up = f.upload(&mut mina, body.as_bytes());
    assert_eq!(f.send(&mut mina, &lead, &record, up).kind, "ok");
    for (names, expected) in [
        (PARTS, vec![1, 2, 3, 4, 5, 8]),
        (&[][..], vec![1, 2, 3, 4, 5]),
    ] {
        let (mut state, _) = f.connect(names);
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
                let k = keys(&fields);
                let Map(fields) = fields else { unreachable!() };
                matches!(&fields[0].1, Text(t) if t == "message").then_some(k)
            })
            .collect();
        assert_eq!(messages, vec![expected], "{names:?}");
    }
}
