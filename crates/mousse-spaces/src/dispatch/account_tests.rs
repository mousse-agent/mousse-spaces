//! Account devices through the server's frames. The Net checks run through
//! `spaces_store::testing::Double`, a stand-in with the contract of the
//! `mousse-net-core` functions it replaces (TODO(mousse-net#231)).
use super::*;
use spaces_core::wire::{
    account::{
        ticket_hash, Issue, Plan, Redeem, Refresh, Register, Remove, Revocation, RevokeStatement,
        TicketChallenge, FEATURE_ACCOUNT_DEVICES,
    },
    bytes, pack, Challenge, Fields, Frame, Login,
    Value::{self, Array, Uint},
};
use spaces_store::{
    testing::{binding, fresh_envelope, Double, TestList},
    AccountVerifier, Endpoint, Service, COMPUTER,
};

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
            unbounded: false,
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

    /// A login on a fresh socket that declared account devices.
    pub fn login(&self, k: &SoftwareKey, login: Login) -> (State, Frame) {
        let mut state = State::New;
        let (c, _) = self.hello(&mut state, &[FEATURE_ACCOUNT_DEVICES]);
        let body = login.body(&c, Some(self.group), [2; 16], k);
        let reply = self.engine.respond(
            &mut state,
            Frame {
                id: [2; 16],
                group: Some(self.group),
                kind: login.request_kind().into(),
                body,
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
            binding: binding(endpoint_of(k), self.group, k.public_key()),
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
fn the_feature_is_echoed_only_with_the_net_checks_in_place() {
    let h = Harness::new(Box::new(Double));
    let (_, echoed) = h.hello(&mut State::New, &[FEATURE_ACCOUNT_DEVICES]);
    assert!(echoed.iter().any(|n| n == FEATURE_ACCOUNT_DEVICES));
    // The server's verifier until Net lands (TODO(mousse-net#231)).
    let h = Harness::new(Box::new(spaces_store::Unavailable));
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
fn the_server_verifier_refuses_every_list_until_net_lands() {
    let h = Harness::new(Box::new(spaces_store::Unavailable));
    let k = key(1);
    let device = owner_device(&h, &k);
    let (mut state, _) = h.open(&k);
    // The binding is kept at registration and verified against a list at
    // refresh, which the server's verifier refuses.
    let reply = h.request(
        &mut state,
        "account.register",
        h.register_body(&k, device, [10; 16]),
    );
    assert_eq!(reply.kind, "ok");
    let reply = h.request(
        &mut state,
        "account.refresh",
        Refresh {
            list: list(1, now_ms() + HOUR, &[&k]),
            chain: chain(),
        }
        .encode(),
    );
    assert_eq!(code(&reply), "access_denied");
}

pub(super) fn chain() -> Vec<Vec<u8>> {
    vec![b"generation 1".to_vec()]
}

pub(super) fn list(sequence: u64, not_after: u64, computers: &[&SoftwareKey]) -> Vec<u8> {
    TestList {
        signer: chain()[0].clone(),
        account: [0xAA; 16],
        epoch: 1,
        sequence,
        not_after,
        endpoints: computers
            .iter()
            .map(|k| (endpoint_of(k), COMPUTER))
            .collect(),
    }
    .encode()
}

pub(super) const HOUR: u64 = 3_600_000;

impl Harness {
    /// The owner's device, registered and fresh under a list naming `also`.
    pub fn fresh_owner(&self, also: &[&SoftwareKey]) -> State {
        let owner = key(1);
        let device = owner_device(self, &owner);
        let (mut state, _) = self.open(&owner);
        let reply = self.request(
            &mut state,
            "account.register",
            self.register_body(&owner, device, [10; 16]),
        );
        assert_eq!(reply.kind, "ok");
        let mut named = vec![&owner];
        named.extend_from_slice(also);
        // Registered, the device has no access until a list verifies its
        // binding, so it opens again with that list.
        let reply = self.request(&mut state, "device.list", pack(vec![]));
        assert_eq!(reply.kind, "error");
        let (state, reply) = self.login(
            &owner,
            Login::AccountOpen(Refresh {
                list: list(2, now_ms() + 20 * HOUR, &named),
                chain: chain(),
            }),
        );
        assert_eq!(reply.kind, "ok", "{}", code(&reply));
        state
    }
}

fn redeem(h: &Harness, k: &SoftwareKey, l: &[u8], challenge: Option<[u8; 32]>) -> Redeem {
    Redeem {
        member: h.owner,
        ticket: [30; 16],
        secret: [31; 32],
        list: l.to_vec(),
        chain: chain(),
        binding: binding(endpoint_of(k), h.group, k.public_key()),
        fresh: challenge.map(|c| fresh_envelope(&chain()[0], &c, l, endpoint_of(k))),
    }
}

#[test]
fn a_ticket_links_a_new_computer_through_frames() {
    let h = Harness::new(Box::new(Double));
    let r = key(50);
    let mut owner = h.fresh_owner(&[&r]);
    let reply = h.request(
        &mut owner,
        "account.ticket",
        Issue {
            tag: [20; 16],
            id: [30; 16],
            hash: ticket_hash(&[31; 32]),
        }
        .encode(),
    );
    assert_eq!(reply.kind, "ok", "{}", code(&reply));
    let l = list(2, now_ms() + 20 * HOUR, &[&key(1), &r]);

    // A list alone (no envelope) opens nothing.
    let (_, reply) = h.login(&r, Login::DeviceTicket(redeem(&h, &r, &l, None)));
    assert_eq!(code(&reply), "fresh_proof_invalid");

    // The challenge login answers and closes: no session.
    let (mut closed, reply) = h.login(
        &r,
        Login::TicketChallenge {
            member: h.owner,
            ticket: [30; 16],
        },
    );
    assert_eq!(reply.kind, "ok");
    let challenge = TicketChallenge::decode(&reply.body).unwrap().challenge;
    assert_eq!(
        h.request(&mut closed, "device.list", pack(vec![])).kind,
        "error"
    );

    // The redemption opens a session of the owner's member.
    let (mut linked, reply) = h.login(&r, Login::DeviceTicket(redeem(&h, &r, &l, Some(challenge))));
    assert_eq!(reply.kind, "ok", "{}", code(&reply));
    let mut f = Fields::decode(&reply.body).unwrap();
    assert_eq!(f.fixed::<16>(1).unwrap(), h.owner);
    assert_eq!(
        h.request(&mut linked, "device.list", pack(vec![])).kind,
        "ok"
    );

    // A retry with the same key and secret answers the same identity.
    let (_, again) = h.login(&r, Login::DeviceTicket(redeem(&h, &r, &l, None)));
    assert_eq!(again.kind, "ok");
    assert_eq!(
        Fields::decode(&again.body).unwrap().fixed::<16>(3).unwrap(),
        {
            let mut f = Fields::decode(&reply.body).unwrap();
            f.fixed::<16>(3).unwrap()
        }
    );

    // Unlinked: the retry answers `revoked` with no session.
    let reply = h.request(
        &mut owner,
        "account.remove",
        Remove { tag: [20; 16] }.encode(),
    );
    assert_eq!(reply.kind, "ok");
    let (mut state, reply) = h.login(&r, Login::DeviceTicket(redeem(&h, &r, &l, None)));
    assert_eq!(reply.kind, "ok");
    assert_eq!(
        Fields::decode(&reply.body).unwrap().text(8).unwrap(),
        "revoked"
    );
    assert_eq!(
        h.request(&mut state, "device.list", pack(vec![])).kind,
        "error"
    );
    assert_eq!(
        h.request(&mut linked, "device.list", pack(vec![])).kind,
        "error"
    );
}

#[test]
fn an_unknown_ticket_is_named() {
    let h = Harness::new(Box::new(Double));
    h.fresh_owner(&[]);
    let (_, reply) = h.login(
        &key(50),
        Login::TicketChallenge {
            member: h.owner,
            ticket: [99; 16],
        },
    );
    assert_eq!(code(&reply), "ticket_unknown");
}

#[test]
fn account_open_renews_and_a_stale_list_opens_nothing() {
    let h = Harness::new(Box::new(Double));
    h.fresh_owner(&[]);
    let owner = key(1);
    let (mut state, reply) = h.login(
        &owner,
        Login::AccountOpen(Refresh {
            list: list(3, now_ms() + 22 * HOUR, &[&owner]),
            chain: chain(),
        }),
    );
    assert_eq!(reply.kind, "ok", "{}", code(&reply));
    assert_eq!(
        h.request(&mut state, "device.list", pack(vec![])).kind,
        "ok"
    );
    // An older list than the one accepted opens nothing.
    let (_, reply) = h.login(
        &owner,
        Login::AccountOpen(Refresh {
            list: list(2, now_ms() + 23 * HOUR, &[&owner]),
            chain: chain(),
        }),
    );
    assert_eq!(code(&reply), "access_denied");
}

#[test]
fn a_revoke_statement_signs_out_with_no_session_and_any_key() {
    let h = Harness::new(Box::new(Double));
    let mut owner = h.fresh_owner(&[&key(2), &key(50)]);
    let w2 = key(2);
    let d2 = h.add_device(h.owner, &w2);
    let statement = RevokeStatement {
        group: h.group,
        member: h.owner,
        device: d2,
    }
    .signed(&w2);
    let (mut s2, _) = h.open(&w2);
    let reply = h.request(
        &mut s2,
        "account.register",
        h.register_body(&w2, d2, [11; 16]),
    );
    assert_eq!(reply.kind, "ok");
    let (mut s2, reply) = h.login(
        &w2,
        Login::AccountOpen(Refresh {
            list: list(2, now_ms() + 20 * HOUR, &[&key(1), &w2, &key(50)]),
            chain: chain(),
        }),
    );
    assert_eq!(reply.kind, "ok", "{}", code(&reply));
    // W2 holds the only open ticket for R's tag: the handoff waits.
    let reply = h.request(
        &mut s2,
        "account.ticket",
        Issue {
            tag: [20; 16],
            id: [30; 16],
            hash: ticket_hash(&[31; 32]),
        }
        .encode(),
    );
    assert_eq!(reply.kind, "ok", "{}", code(&reply));
    let revocation = |check: bool| {
        Login::RevokeStatement(Revocation {
            statement: statement.clone(),
            handoff: true,
            check,
            plan: Plan::None,
        })
    };
    // Any key may carry the statement: W2's own key is gone.
    let (mut closed, reply) = h.login(&key(200), revocation(true));
    assert_eq!(reply.kind, "ok");
    let mut f = Fields::decode(&reply.body).unwrap();
    assert_eq!(f.text(1).unwrap(), "handoff_needed");
    assert_eq!(f.array(2).unwrap().len(), 1);
    assert_eq!(
        h.request(&mut closed, "device.list", pack(vec![])).kind,
        "error"
    );
    // The owner issues R a ticket too; now the check is ready and the
    // revocation lands, also on a repeat.
    let reply = h.request(
        &mut owner,
        "account.ticket",
        Issue {
            tag: [20; 16],
            id: [32; 16],
            hash: ticket_hash(&[33; 32]),
        }
        .encode(),
    );
    assert_eq!(reply.kind, "ok", "{}", code(&reply));
    let (_, reply) = h.login(&key(200), revocation(true));
    assert_eq!(
        Fields::decode(&reply.body).unwrap().text(1).unwrap(),
        "ready"
    );
    assert_eq!(h.request(&mut s2, "device.list", pack(vec![])).kind, "ok");
    for _ in 0..2 {
        let (_, reply) = h.login(&key(200), revocation(false));
        assert_eq!(
            Fields::decode(&reply.body).unwrap().text(1).unwrap(),
            "revoked"
        );
    }
    assert_eq!(
        h.request(&mut s2, "device.list", pack(vec![])).kind,
        "error"
    );
}
