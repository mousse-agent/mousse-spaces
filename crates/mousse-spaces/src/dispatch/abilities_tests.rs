//! Private device abilities on the wire (`docs/groups-wire-caps.md` 8.1):
//! `private.abilities` keeps a device's own signed declaration, only on a
//! connection that declared `sealed-unbounded-v1`; `private.devices` gives
//! each device's declaration and effective set only to such a connection;
//! and connecting without a declared ability withdraws it until a newer
//! declaration.
use super::*;
use spaces_core::wire::private::{SEALED_LONG, SEALED_UNBOUNDED};
use spaces_core::wire::{
    bytes,
    genesis::GenesisRecord,
    pack,
    private::{
        sign_abilities, sign_enrollment, Declare, DeviceCursor, DeviceKey, DeviceKeys, Devices,
        DevicesPage, Enroll, Keys, DEVICE_PAGE,
    },
    Challenge, Fields, Login,
    Value::{self, Array, Text, Uint},
};
use spaces_store::Service;

const SERVER: u8 = 99;

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

fn seal(n: u8) -> spaces_core::PublicKey {
    key(n).public_key()
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|n| n.to_string()).collect()
}

struct Fixture {
    _dir: tempfile::TempDir,
    engine: Engine,
    group: Id,
    general: Id,
    owner: Id,
}

/// Atlas, Mina's, with a local genesis naming this server as its writer:
/// private frames are served.
fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Service::open(dir.path()).unwrap();
    let created = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let signed = GenesisRecord {
        group: created.group,
        owner_device: key(1).public_key(),
        owner_stay: created.owner,
        writer: key(SERVER).public_key().fingerprint(),
        created_at: 1,
        keepers: None,
        local: true,
    }
    .signed_with(&key(1))
    .unwrap();
    store
        .session(created.group, &key(1))
        .unwrap()
        .submit_genesis(&signed)
        .unwrap();
    drop(store);
    let engine = Engine {
        backend: Backend::standalone(Service::open(dir.path()).unwrap(), None),
        signing: key(SERVER),
        closed: tokio::sync::broadcast::channel(4).0,
        hooks: Default::default(),
        turns: Default::default(),
        work: Default::default(),
        unbounded: true,
        parts: true,
        guarded: true,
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

impl Fixture {
    /// Mina's device signed in, declaring `private-v0` and `names`.
    fn connect(&self, names: &[&str]) -> State {
        let mut state = State::New;
        let mut declared: Vec<Value> = vec![
            Text(wire::FEATURE_CHANGES.into()),
            Text(wire::FEATURE_PRIVATE.into()),
        ];
        declared.extend(names.iter().map(|n| Text((*n).into())));
        let hello = pack(vec![
            (1, bytes(&[9; 32])),
            (2, Array(vec![Uint(1)])),
            (3, Array(declared)),
        ]);
        let reply = self
            .engine
            .respond(&mut state, frame(1, None, "hello", hello));
        let signed = Fields::decode(&reply.body).unwrap().bytes(1).unwrap();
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
        state
    }

    /// The names this server echoes to a `hello` declaring `names`.
    fn echoed(&self, names: &[&str]) -> Vec<String> {
        let declared = names.iter().map(|n| Text((*n).into())).collect();
        let hello = pack(vec![
            (1, bytes(&[9; 32])),
            (2, Array(vec![Uint(1)])),
            (3, Array(declared)),
        ]);
        let reply = self
            .engine
            .respond(&mut State::New, frame(1, None, "hello", hello));
        let mut f = Fields::decode(&reply.body).unwrap();
        f.array(2)
            .unwrap()
            .into_iter()
            .filter_map(|n| match n {
                Text(t) => Some(t),
                _ => None,
            })
            .collect()
    }

    fn ask(&self, state: &mut State, kind: &str, body: Vec<u8>) -> Frame {
        self.engine
            .respond(state, frame(3, Some(self.group), kind, body))
    }

    fn enroll(&self, state: &mut State, n: u8) {
        let enrollment = sign_enrollment(&key(1), self.group, self.owner, seal(n));
        let body = Enroll {
            key: seal(n),
            proof: enrollment.unwrap(),
        }
        .encode();
        let reply = self.ask(state, "private.enroll", body);
        assert_eq!(error(&reply), None);
    }

    /// Declare `abilities` at `counter` for seal key `seal_key`, signed by
    /// key `by` (Mina's device is 1).
    fn declare(
        &self,
        state: &mut State,
        by: u8,
        seal_key: u8,
        abilities: &[&str],
        counter: u64,
    ) -> Option<String> {
        let declaration = sign_abilities(
            &key(by),
            self.group,
            self.owner,
            seal(seal_key),
            &names(abilities),
            counter,
        )
        .unwrap();
        let reply = self.ask(state, "private.abilities", Declare { declaration }.encode());
        error(&reply)
    }

    /// Mina's one listed device, as this connection is given it.
    fn listed(&self, state: &mut State) -> spaces_core::wire::private::DeviceKey {
        let body = Devices {
            place: self.general,
            members: vec![self.owner],
        }
        .encode();
        let reply = self.ask(state, "private.devices", body);
        assert_eq!(error(&reply), None);
        let fields = Fields::decode(&reply.body).unwrap();
        let mut keys = DeviceKeys::decode(fields).unwrap();
        assert_eq!(keys.devices.len(), 1);
        let device = keys.devices.remove(0);
        device.verify(self.group).unwrap();
        device
    }
}

#[test]
fn a_declared_connection_keeps_and_reads_device_abilities() {
    let f = fixture();
    let both = [SEALED_LONG, SEALED_UNBOUNDED];
    let mut s = f.connect(&both);
    f.enroll(&mut s, 5);
    // Not yet declared: listed without abilities.
    assert_eq!(f.listed(&mut s).abilities, None);
    assert_eq!(f.declare(&mut s, 1, 5, &both, 1), None);
    let device = f.listed(&mut s);
    assert!(device.reads(f.group, &both));
    // The same counter again, or an older one, is stale.
    let stale = f.declare(&mut s, 1, 5, &both, 1);
    assert_eq!(stale.as_deref(), Some("stale_revision"));
    // Another device's signature, or another seal key, is refused.
    for (by, seal_key) in [(2, 5), (1, 6)] {
        let refused = f.declare(&mut s, by, seal_key, &both, 2);
        assert_eq!(refused.as_deref(), Some("access_denied"));
    }

    // Mina's device comes back without `sealed-long-v1`: withdrawn.
    let mut s = f.connect(&[SEALED_UNBOUNDED]);
    let device = f.listed(&mut s);
    assert!(device.reads(f.group, &[SEALED_UNBOUNDED]));
    assert!(!device.reads(f.group, &[SEALED_LONG]));
    // With it again, still withdrawn until a newer declaration.
    let mut s = f.connect(&both);
    assert!(!f.listed(&mut s).reads(f.group, &[SEALED_LONG]));
    assert_eq!(f.declare(&mut s, 1, 5, &both, 2), None);
    assert!(f.listed(&mut s).reads(f.group, &both));
}

#[test]
fn an_undeclared_connection_gets_the_old_items_and_cannot_declare() {
    let f = fixture();
    let mut new = f.connect(&[SEALED_UNBOUNDED]);
    f.enroll(&mut new, 5);
    assert_eq!(f.declare(&mut new, 1, 5, &[SEALED_UNBOUNDED], 1), None);
    // An old client: no abilities on the item, which its decoder refuses,
    // and no `private.abilities`. Its connection withdraws the ability too.
    let mut old = f.connect(&[]);
    let body = Devices {
        place: f.general,
        members: vec![f.owner],
    }
    .encode();
    let reply = f.ask(&mut old, "private.devices", body);
    let mut items = Fields::decode(&reply.body).unwrap().array(1).unwrap();
    let Value::Map(item) = items.remove(0) else {
        panic!("not a map")
    };
    assert_eq!(
        item.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
        [1, 2, 3, 4]
    );
    assert!(f.declare(&mut old, 1, 5, &[SEALED_UNBOUNDED], 2).is_some());
    let mut again = f.connect(&[SEALED_UNBOUNDED]);
    assert!(!f.listed(&mut again).reads(f.group, &[SEALED_UNBOUNDED]));
}

#[test]
fn the_server_echoes_sealed_unbounded_only_to_a_client_that_declared_it() {
    let f = fixture();
    let unbounded = SEALED_UNBOUNDED.to_owned();
    assert!(f.echoed(&[SEALED_UNBOUNDED]).contains(&unbounded));
    assert!(!f.echoed(&[]).contains(&unbounded));
    // `sealed-long-v1` is a device ability only: never echoed.
    let long = SEALED_LONG.to_owned();
    assert!(!f.echoed(&[SEALED_UNBOUNDED, SEALED_LONG]).contains(&long));
}

#[test]
fn only_a_declared_connection_may_ask_for_an_advance() {
    use spaces_core::wire::private::Advance;
    let f = fixture();
    let body = Advance {
        id: [5; 16],
        epoch: 1,
        abilities: names(&[SEALED_UNBOUNDED]),
    }
    .encode();
    // An old client is refused before the store, and the socket closes.
    let mut old = f.connect(&[]);
    let reply = f.ask(&mut old, "private.advance", body.clone());
    assert_eq!(error(&reply).as_deref(), Some("access_denied"));
    assert!(matches!(old, State::Closed));
    // A declared one reaches the store: Mina reads no such conversation.
    let mut new = f.connect(&[SEALED_UNBOUNDED]);
    let reply = f.ask(&mut new, "private.advance", body);
    assert_eq!(error(&reply).as_deref(), Some("access_denied"));
}

/// Mina's device enrolled, then `n` more of her devices written straight
/// into the store, each with a seal key and a 4,000-byte proof: more than
/// one frame of them. The server lists them; the client checks proofs.
fn many_devices(f: &Fixture, n: u8) -> State {
    let mut s = f.connect(&[]);
    f.enroll(&mut s, 5);
    let db = db_of(f);
    for i in 0..n {
        add_device(&db, f.owner, 100 + i);
    }
    s
}

fn add_device(db: &rusqlite::Connection, member: Id, n: u8) {
    db.execute(
        "INSERT INTO devices(id,member_id,pub) VALUES(?,?,?)",
        rusqlite::params![[n; 16], member, key(n).public_key().as_bytes()],
    )
    .unwrap();
    db.execute(
        "INSERT INTO private_seal_keys(device,member,seal_key,proof) VALUES(?,?,?,?)",
        rusqlite::params![[n; 16], member, seal(n).as_bytes(), vec![n; 4000]],
    )
    .unwrap();
}

fn db_of(f: &Fixture) -> rusqlite::Connection {
    let path = f._dir.path().join("spaces");
    let path = path.join(hex::encode(f.group)).join("space.sqlite");
    rusqlite::Connection::open(path).unwrap()
}

impl Fixture {
    /// One `private.devices` page past `after`: the reply and the page.
    fn device_page(
        &self,
        state: &mut State,
        members: Vec<Id>,
        after: Option<DeviceCursor>,
    ) -> (Frame, Option<(DeviceKeys, bool)>) {
        let body = DevicesPage {
            request: Devices {
                place: self.general,
                members,
            },
            after,
            limit: DEVICE_PAGE,
        }
        .encode();
        let reply = self.ask(state, "private.devices", body);
        let page = (reply.kind == "ok").then(|| {
            let fields = Fields::decode(&reply.body).unwrap();
            DeviceKeys::decode_page(fields, after, DEVICE_PAGE).unwrap()
        });
        (reply, page)
    }
}

/// 80 devices with 4,000-byte proofs: every page fits the frame and the
/// next goes on past its last device. Devices added and removed between
/// pages never make a later page skip or repeat one that stayed.
#[test]
fn device_pages_fill_the_frame_and_keyset_pages_survive_changes() {
    let f = fixture();
    let echoed = f.echoed(&[]);
    assert!(echoed.contains(&wire::FEATURE_PRIVATE_PAGES.to_owned()));
    let mut s = many_devices(&f, 80);
    let db = db_of(&f);
    let at = |d: &DeviceKey| (d.member, d.device);
    let mut seen: Vec<DeviceCursor> = Vec::new();
    let mut gone: Vec<spaces_core::PublicKey> = Vec::new();
    let mut after = None;
    let mut pages = 0u8;
    loop {
        let (reply, page) = f.device_page(&mut s, vec![f.owner], after);
        assert!(reply.encode().len() <= wire::FRAME, "page {pages}");
        let (keys, more) = page.unwrap_or_else(|| panic!("{:?}", error(&reply)));
        seen.extend(keys.devices.iter().map(at));
        pages += 1;
        if !more {
            break;
        }
        // Between pages: one more device, and one already read (never the
        // device signed in here) and one still to come are revoked.
        add_device(&db, f.owner, 200 + pages);
        let mine = key(1).public_key();
        let others: Vec<_> = keys.devices.iter().filter(|d| d.device != mine).collect();
        let read = others[0].device;
        let unread = (100..180u8)
            .map(|n| key(n).public_key())
            .find(|k| !seen.iter().any(|(_, d)| d == k) && !gone.contains(k))
            .unwrap();
        for k in [read, unread] {
            revoke(&db, k);
            gone.push(k);
        }
        after = keys.devices.last().map(at);
    }
    assert!(pages > 1, "{pages}");
    // Nothing read twice; every device enrolled throughout was read.
    let mut unique = seen.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), seen.len());
    for k in (100..180u8).map(|n| key(n).public_key()) {
        assert!(gone.contains(&k) || seen.iter().any(|(_, d)| *d == k));
    }
    let mine = key(1).public_key();
    assert!(seen.iter().any(|(_, d)| *d == mine));
}

fn revoke(db: &rusqlite::Connection, device: spaces_core::PublicKey) {
    let sql = "UPDATE devices SET revoked=1 WHERE pub=?";
    db.execute(sql, [device.as_bytes()]).unwrap();
}

/// Every page checks who may read: someone the place does not have is
/// refused on the first page and past a cursor alike.
#[test]
fn every_device_page_checks_the_reader() {
    let f = fixture();
    let mut s = many_devices(&f, 3);
    let (_, first) = f.device_page(&mut s, vec![f.owner], None);
    let (keys, _) = first.unwrap();
    let cursor = keys.devices.first().map(|d| (d.member, d.device));
    for after in [None, cursor] {
        let mut s = f.connect(&[]);
        let (reply, page) = f.device_page(&mut s, vec![[0x77; 16]], after);
        assert!(page.is_none());
        assert_eq!(error(&reply).as_deref(), Some("access_denied"));
    }
}

/// An older client asks for the whole list and gets it in one reply, with
/// no page field.
#[test]
fn an_older_device_read_gets_the_whole_list_in_one_reply() {
    let f = fixture();
    let mut s = many_devices(&f, 20);
    let body = Devices {
        place: f.general,
        members: vec![f.owner],
    }
    .encode();
    let reply = f.ask(&mut s, "private.devices", body);
    assert_eq!(error(&reply), None);
    let mut fields = Fields::decode(&reply.body).unwrap();
    assert!(fields.optional(2).is_none());
    let keys = DeviceKeys::decode(Fields::decode(&reply.body).unwrap()).unwrap();
    assert_eq!(keys.devices.len(), 21);
}

/// `private.keys` is echoed and served, with `private.open`'s reader check:
/// a conversation the caller does not read gives nothing, on any page.
#[test]
fn private_keys_are_served_only_to_a_conversations_readers() {
    let f = fixture();
    let echoed = f.echoed(&[]);
    assert!(echoed.contains(&wire::FEATURE_PRIVATE_KEYS.to_owned()));
    for after in [None, Some(3)] {
        let mut s = f.connect(&[]);
        let body = Keys {
            id: [0x55; 16],
            after,
            limit: 2,
        }
        .encode();
        let reply = f.ask(&mut s, "private.keys", body);
        assert_eq!(error(&reply).as_deref(), Some("access_denied"));
    }
    // A request without a limit is not a page.
    let mut s = f.connect(&[]);
    let body = pack(vec![(1, bytes(&[0x55; 16]))]);
    let reply = f.ask(&mut s, "private.keys", body);
    assert!(error(&reply).is_some());
}
