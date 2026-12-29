//! Account devices through the server's frames. The Net checks run through a
//! stand-in with the contract of the `mousse-net-core` functions it replaces
//! (TODO(mousse-net#231)).
use super::*;
use spaces_core::wire::{
    account::{Register, Remove, RevokeStatement, FEATURE_ACCOUNT_DEVICES},
    bytes, pack, Challenge, Fields, Frame, Login,
    Value::{self, Array, Uint},
};
use spaces_store::{AccountVerifier, Endpoint, Service};

/// Binding bytes the stand-in accepts: `endpoint ‖ group ‖ device key`.
pub(super) fn binding(endpoint: Endpoint, group: Id, key: &SoftwareKey) -> Vec<u8> {
    [&endpoint[..], &group[..], key.public_key().as_bytes()].concat()
}

pub(super) struct Double;

impl AccountVerifier for Double {
    fn binding(&self, binding: &[u8], group: Id, device: PublicKey) -> Option<Endpoint> {
        (binding.len() == 16 + 16 + 65
            && binding[16..32] == group
            && binding[32..] == device.as_bytes()[..])
            .then(|| binding[..16].try_into().unwrap())
    }
}

pub(super) fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

pub(super) fn endpoint_of(k: &SoftwareKey) -> Endpoint {
    k.public_key().as_bytes()[1..17].try_into().unwrap()
}

pub(super) struct Harness {
    pub _dir: tempfile::TempDir,
    pub engine: Engine,
    pub group: Id,
    pub owner: Id,
}

impl Harness {
    pub fn new(verifier: Box<dyn AccountVerifier>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Service::open(dir.path()).unwrap();
        let created = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
        drop(store);
        let engine = Engine {
            backend: Backend::standalone(Service::open(dir.path()).unwrap(), None)
                .with_account_verifier(verifier),
            signing: key(100),
            closed: tokio::sync::broadcast::channel(4).0,
            hooks: Default::default(),
            turns: Default::default(),
            work: Default::default(),
        };
        Self {
            _dir: dir,
            engine,
            group: created.group,
            owner: created.owner,
        }
    }

    /// A hello declaring `features`; returns the challenge and the echo.
    pub fn hello(&self, state: &mut State, features: &[&str]) -> (Challenge, Vec<String>) {
        let client = [9u8; 32];
        let names = features.iter().map(|n| Value::Text((*n).into())).collect();
        let reply = self.engine.respond(
            state,
            Frame {
                id: [1; 16],
                group: None,
                kind: "hello".into(),
                body: pack(vec![
                    (1, bytes(&client)),
                    (2, Array(vec![Uint(1)])),
                    (3, Array(names)),
                ]),
            },
        );
        assert_eq!(reply.kind, "challenge");
        let mut f = Fields::decode(&reply.body).unwrap();
        let signed = f.bytes(1).unwrap();
        let echoed = f
            .array(2)
            .unwrap()
            .into_iter()
            .filter_map(|v| match v {
                Value::Text(t) => Some(t),
                _ => None,
            })
            .collect();
        let now = now_ms();
        let c = Challenge::verify(&signed, self.engine.signing.public_key(), client, now).unwrap();
        (c, echoed)
    }

    /// An open session for `k`, declaring account devices.
    pub fn open(&self, k: &SoftwareKey) -> (State, Frame) {
        let mut state = State::New;
        let (c, _) = self.hello(&mut state, &[FEATURE_ACCOUNT_DEVICES]);
        let reply = self.engine.respond(
            &mut state,
            Frame {
                id: [2; 16],
                group: Some(self.group),
                kind: "auth".into(),
                body: Login::open_body(&c, self.group, [2; 16], k).unwrap(),
            },
        );
        (state, reply)
    }

    pub fn request(&self, state: &mut State, kind: &str, body: Vec<u8>) -> Frame {
        self.engine.respond(
            state,
            Frame {
                id: [3; 16],
                group: Some(self.group),
                kind: kind.into(),
                body,
            },
        )
    }

    pub fn store(&self) -> &Service {
        let Backend::Standalone { store, .. } = &self.engine.backend else {
            unreachable!()
        };
        store
    }

    /// Another device of `member`, as add-device would have bound it.
    pub fn add_device(&self, member: Id, k: &SoftwareKey) -> Id {
        let device: Id = rand_id();
        let path = self
            ._dir
            .path()
            .join("spaces")
            .join(hex::encode(self.group))
            .join("space.sqlite");
        rusqlite::Connection::open(path)
            .unwrap()
            .execute(
                "INSERT INTO devices(id,member_id,pub) VALUES(?,?,?)",
                rusqlite::params![device, member, k.public_key().as_bytes().as_slice()],
            )
            .unwrap();
        self.store().close(self.group);
        device
    }

    pub fn register_body(&self, k: &SoftwareKey, device: Id, tag: [u8; 16]) -> Vec<u8> {
        Register {
            tag,
            tag_key_id: [7; 16],
            statement: RevokeStatement {
                group: self.group,
                member: self.owner,
                device,
            }
            .signed(k),
            binding: binding(endpoint_of(k), self.group, k),
        }
        .encode()
    }
}

pub(super) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

pub(super) fn rand_id() -> Id {
    let mut id = [0; 16];
    getrandom::fill(&mut id).unwrap();
    id
}

pub(super) fn code(frame: &Frame) -> String {
    assert_eq!(frame.kind, "error");
    Fields::decode(&frame.body).unwrap().text(1).unwrap()
}

fn owner_device(h: &Harness, k: &SoftwareKey) -> Id {
    h.store()
        .session(h.group, k)
        .unwrap()
        .view()
        .unwrap()
        .people
        .unwrap()
        .device
}

#[test]
fn the_feature_is_not_echoed_before_the_stack_is_complete() {
    let h = Harness::new(Box::new(Double));
    let (_, echoed) = h.hello(&mut State::New, &[FEATURE_ACCOUNT_DEVICES]);
    assert!(!echoed.iter().any(|n| n == FEATURE_ACCOUNT_DEVICES));
}

#[test]
fn account_frames_need_the_declared_feature() {
    let h = Harness::new(Box::new(Double));
    let k = key(1);
    let device = owner_device(&h, &k);
    let mut state = State::New;
    let (c, _) = h.hello(&mut state, &[]);
    let reply = h.engine.respond(
        &mut state,
        Frame {
            id: [2; 16],
            group: Some(h.group),
            kind: "auth".into(),
            body: Login::open_body(&c, h.group, [2; 16], &k).unwrap(),
        },
    );
    assert_eq!(reply.kind, "ok");
    let reply = h.request(
        &mut state,
        "account.register",
        h.register_body(&k, device, [10; 16]),
    );
    assert_eq!(code(&reply), "access_denied");
}

#[test]
fn registration_and_removal_through_frames() {
    let h = Harness::new(Box::new(Double));
    let owner = key(1);
    let second = key(2);
    let device = h.add_device(h.owner, &second);
    let (mut s2, reply) = h.open(&second);
    assert_eq!(reply.kind, "ok");
    let reply = h.request(
        &mut s2,
        "account.register",
        h.register_body(&second, device, [11; 16]),
    );
    assert_eq!(reply.kind, "ok", "{:?}", code(&reply));
    let (mut s1, _) = h.open(&owner);
    let reply = h.request(&mut s1, "account.remove", Remove { tag: [11; 16] }.encode());
    assert_eq!(reply.kind, "ok");
    // The removed device's open session fails on its next request.
    let reply = h.request(&mut s2, "device.list", pack(vec![]));
    assert_eq!(reply.kind, "error");
}

#[test]
fn the_server_verifier_refuses_every_binding_until_net_lands() {
    let h = Harness::new(Box::new(spaces_store::Unavailable));
    let k = key(1);
    let device = owner_device(&h, &k);
    let (mut state, _) = h.open(&k);
    let reply = h.request(
        &mut state,
        "account.register",
        h.register_body(&k, device, [10; 16]),
    );
    assert_eq!(code(&reply), "access_denied");
}
