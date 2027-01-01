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
        Self::with(Some(verifier))
    }

    /// The server's default configuration: its own account checks.
    pub fn default_server() -> Self {
        Self::with(None)
    }

    fn with(verifier: Option<Box<dyn AccountVerifier>>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Service::open(dir.path()).unwrap();
        let created = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
        drop(store);
        let backend = Backend::standalone(Service::open(dir.path()).unwrap(), None);
        let engine = Engine {
            backend: match verifier {
                Some(v) => backend.with_account_verifier(v),
                None => backend,
            },
            signing: key(100),
            closed: tokio::sync::broadcast::channel(4).0,
            hooks: Default::default(),
            turns: Default::default(),
            work: Default::default(),
            unbounded: false,
            parts: true,
            guarded: true,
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
        let names = features
            .iter()
            .chain(&[spaces_core::wire::FEATURE_CHANGES])
            .map(|n| Value::Text((*n).into()))
            .collect();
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
    // The server's own verifier, and its default configuration: echoed.
    let h = Harness::new(Box::new(spaces_store::NetVerifier));
    let (_, echoed) = h.hello(&mut State::New, &[FEATURE_ACCOUNT_DEVICES]);
    assert!(echoed.iter().any(|n| n == FEATURE_ACCOUNT_DEVICES));
    let h = Harness::default_server();
    let (_, echoed) = h.hello(&mut State::New, &[FEATURE_ACCOUNT_DEVICES]);
    assert!(echoed.iter().any(|n| n == FEATURE_ACCOUNT_DEVICES));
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
    // The answer names the device it revoked; a repeat revokes nothing.
    let mut f = Fields::decode(&reply.body).unwrap();
    assert_eq!(f.fixed::<16>(1).unwrap(), device);
    f.finish().unwrap();
    let reply = h.request(&mut s1, "account.remove", Remove { tag: [11; 16] }.encode());
    assert_eq!(reply.kind, "ok");
    Fields::decode(&reply.body).unwrap().finish().unwrap();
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
    // Registered, the device has no access until a list verifies it, and
    // the server's verifier refuses every list: it stays suspended.
    let reply = h
        .login(
            &k,
            Login::AccountOpen(Refresh {
                list: list(1, now_ms() + HOUR, &[&k]),
                chain: chain(),
                list_digest: None,
            }),
        )
        .1;
    assert_eq!(code(&reply), "suspended");
    assert_eq!(
        code(&h.request(&mut state, "device.list", pack(vec![]))),
        "suspended"
    );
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
                list_digest: None,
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
        list_digest: None,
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
            list_digest: None,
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
            list_digest: None,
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
            list_digest: None,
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

/// `n` computers besides `named`, as distinct endpoints: a list far above
/// what one `CONTROL` frame holds.
fn big_list(sequence: u64, named: &[&SoftwareKey], n: usize) -> Vec<u8> {
    let mut endpoints: Vec<(Endpoint, u64)> =
        named.iter().map(|k| (endpoint_of(k), COMPUTER)).collect();
    endpoints.extend((0..n).map(|i| {
        let mut e = [0xEE; 16];
        e[..8].copy_from_slice(&(i as u64).to_be_bytes());
        (e, COMPUTER)
    }));
    TestList {
        signer: chain()[0].clone(),
        account: [0xAA; 16],
        epoch: 1,
        sequence,
        not_after: now_ms() + 20 * HOUR,
        endpoints,
    }
    .encode()
}

impl Harness {
    /// A login whose list follows by digest, then its parts. Returns the
    /// socket and every reply in order.
    fn login_in_parts(&self, k: &SoftwareKey, login: Login, list: &[u8]) -> (State, Vec<Frame>) {
        let (mut state, reply) = self.login(k, login);
        let mut replies = vec![reply];
        if replies[0].kind != "ok" {
            return (state, replies);
        }
        for part in wire::account::ListPart::split(list) {
            let reply = self.request(&mut state, "list.part", part.encode());
            let stop = reply.kind != "ok";
            replies.push(reply);
            if stop {
                break;
            }
        }
        (state, replies)
    }
}

/// 3,000 computers do not fit in a login frame; by digest and parts,
/// `account.open` takes the whole list and opens the session.
#[test]
fn account_open_takes_a_list_of_any_size_in_parts() {
    let h = Harness::new(Box::new(Double));
    h.fresh_owner(&[]);
    let owner = key(1);
    let list = big_list(3, &[&owner], 3000);
    assert!(list.len() > 2 * wire::CONTROL);
    // Inline, the login frame is refused before it reaches the server.
    let inline = Login::AccountOpen(Refresh {
        list: list.clone(),
        chain: chain(),
        list_digest: None,
    });
    let mut state = State::New;
    let (c, _) = h.hello(&mut state, &[FEATURE_ACCOUNT_DEVICES]);
    let frame = Frame {
        id: [2; 16],
        group: Some(h.group),
        kind: "auth".into(),
        body: inline.body(&c, Some(h.group), [2; 16], &owner),
    };
    assert!(Frame::decode(&frame.encode()).is_err());
    // By digest and parts.
    let login = Login::AccountOpen(Refresh {
        list: Vec::new(),
        chain: chain(),
        list_digest: Some(wire::account::list_digest(&list)),
    });
    let (mut state, replies) = h.login_in_parts(&owner, login, &list);
    assert!(replies.len() >= 4, "a login and three or more parts");
    for r in &replies {
        assert_eq!(r.kind, "ok", "{}", code(r));
        assert!(Frame::decode(&r.encode()).is_ok());
    }
    assert_eq!(
        Fields::decode(&replies[0].body).unwrap().text(1).unwrap(),
        "list"
    );
    assert_eq!(
        h.request(&mut state, "device.list", pack(vec![])).kind,
        "ok"
    );
}

/// A first redemption with a list of 3,000 computers links by parts.
#[test]
fn a_ticket_redeems_with_a_list_of_any_size_in_parts() {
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
    assert_eq!(reply.kind, "ok");
    let list = big_list(3, &[&key(1), &r], 3000);
    let (_, reply) = h.login(
        &r,
        Login::TicketChallenge {
            member: h.owner,
            ticket: [30; 16],
        },
    );
    let challenge = TicketChallenge::decode(&reply.body).unwrap().challenge;
    let mut body = redeem(&h, &r, &list, Some(challenge));
    body.list = Vec::new();
    body.list_digest = Some(wire::account::list_digest(&list));
    let (mut state, replies) = h.login_in_parts(&r, Login::DeviceTicket(body), &list);
    let last = replies.last().unwrap();
    assert_eq!(last.kind, "ok", "{}", code(last));
    assert_eq!(
        Fields::decode(&last.body).unwrap().fixed::<16>(1).unwrap(),
        h.owner
    );
    assert_eq!(
        h.request(&mut state, "device.list", pack(vec![])).kind,
        "ok"
    );
}

/// Parts that do not add up to the signed digest, parts out of order and
/// parts after the hello challenge expired are refused; nothing is stored
/// and the socket closes.
#[test]
fn list_parts_must_match_their_digest_in_order_and_in_time() {
    let h = Harness::new(Box::new(Double));
    h.fresh_owner(&[]);
    let owner = key(1);
    let list = big_list(3, &[&owner], 3000);
    let by_digest = |digest: [u8; 32]| {
        Login::AccountOpen(Refresh {
            list: Vec::new(),
            chain: chain(),
            list_digest: Some(digest),
        })
    };
    let parts = wire::account::ListPart::split(&list);
    // Another list's digest.
    let (_, replies) = h.login_in_parts(
        &owner,
        by_digest(wire::account::list_digest(b"other")),
        &list,
    );
    assert_eq!(code(replies.last().unwrap()), "access_denied");
    // Out of order.
    let (mut state, reply) = h.login(&owner, by_digest(wire::account::list_digest(&list)));
    assert_eq!(reply.kind, "ok");
    let reply = h.request(&mut state, "list.part", parts[1].encode());
    assert_eq!(reply.kind, "error");
    assert_eq!(
        h.request(&mut state, "list.part", parts[0].encode()).kind,
        "error"
    );
    // Past the hello challenge's expiry.
    let (mut state, reply) = h.login(&owner, by_digest(wire::account::list_digest(&list)));
    assert_eq!(reply.kind, "ok");
    if let State::Listing { expires, .. } = &mut state {
        *expires = 0;
    }
    assert_eq!(
        h.request(&mut state, "list.part", parts[0].encode()).kind,
        "error"
    );
    // The stored list is still the one from before.
    let (_, reply) = h.login(
        &owner,
        Login::AccountOpen(Refresh {
            list: super::account_tests::list(2, now_ms() + 21 * HOUR, &[&owner]),
            chain: chain(),
            list_digest: None,
        }),
    );
    assert_eq!(reply.kind, "ok", "{}", code(&reply));
}

/// Only a client that declared `account-devices` may send a list in parts,
/// and only for `device.ticket` and `account.open`; no `list.part` outside
/// such a login.
#[test]
fn list_parts_need_the_declaration_and_a_pending_login() {
    let h = Harness::new(Box::new(Double));
    h.fresh_owner(&[]);
    let owner = key(1);
    let list = big_list(3, &[&owner], 100);
    let login = Login::AccountOpen(Refresh {
        list: Vec::new(),
        chain: chain(),
        list_digest: Some(wire::account::list_digest(&list)),
    });
    let mut state = State::New;
    let (c, _) = h.hello(&mut state, &[]);
    let reply = h.engine.respond(
        &mut state,
        Frame {
            id: [2; 16],
            group: Some(h.group),
            kind: "auth".into(),
            body: login.body(&c, Some(h.group), [2; 16], &owner),
        },
    );
    assert_eq!(reply.kind, "error");
    let (mut open, _) = h.open(&owner);
    let part = &wire::account::ListPart::split(&list)[0];
    assert_eq!(
        h.request(&mut open, "list.part", part.encode()).kind,
        "error"
    );
    // account.refresh takes its list inline only.
    let (mut open, _) = h.open(&owner);
    let reply = h.request(
        &mut open,
        "account.refresh",
        Refresh {
            list: Vec::new(),
            chain: chain(),
            list_digest: Some(wire::account::list_digest(&list)),
        }
        .encode(),
    );
    assert_eq!(reply.kind, "error");
}

impl Harness {
    /// An `open` login for `k` on a socket that declared `features`.
    fn open_with(&self, k: &SoftwareKey, features: &[&str]) -> (State, Frame) {
        let mut state = State::New;
        let (c, _) = self.hello(&mut state, features);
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
}

/// A registered device without a verified list is told `suspended`, at
/// login and on a session it already had, only on a client that declared
/// `account-devices`; any other client gets `access_denied`.
#[test]
fn a_suspended_device_is_named_only_to_a_declaring_client() {
    let h = Harness::new(Box::new(Double));
    let owner = key(1);
    let device = owner_device(&h, &owner);
    let (mut declared, _) = h.open(&owner);
    let (mut undeclared, _) = h.open_with(&owner, &[]);
    let reply = h.request(
        &mut declared,
        "account.register",
        h.register_body(&owner, device, [10; 16]),
    );
    assert_eq!(reply.kind, "ok");
    assert_eq!(
        code(&h.request(&mut declared, "device.list", pack(vec![]))),
        "suspended"
    );
    assert_eq!(
        code(&h.request(&mut undeclared, "device.list", pack(vec![]))),
        "access_denied"
    );
    let (_, reply) = h.open_with(&owner, &[FEATURE_ACCOUNT_DEVICES]);
    assert_eq!(code(&reply), "suspended");
    let (_, reply) = h.open_with(&owner, &[]);
    assert_eq!(code(&reply), "access_denied");
}

/// A revoked device is told `revoked` the same way.
#[test]
fn a_revoked_device_is_named_only_to_a_declaring_client() {
    let h = Harness::new(Box::new(Double));
    let mut owner = h.fresh_owner(&[&key(2)]);
    let w2 = key(2);
    let d2 = h.add_device(h.owner, &w2);
    let (mut s2, _) = h.open(&w2);
    let reply = h.request(
        &mut s2,
        "account.register",
        h.register_body(&w2, d2, [11; 16]),
    );
    assert_eq!(reply.kind, "ok");
    let reply = h.request(
        &mut owner,
        "account.remove",
        Remove { tag: [11; 16] }.encode(),
    );
    assert_eq!(reply.kind, "ok");
    assert_eq!(
        code(&h.request(&mut s2, "device.list", pack(vec![]))),
        "revoked"
    );
    let (_, reply) = h.open_with(&w2, &[FEATURE_ACCOUNT_DEVICES]);
    assert_eq!(code(&reply), "revoked");
    let (_, reply) = h.open_with(&w2, &[]);
    assert_eq!(code(&reply), "access_denied");
    // A stale list at account.open names it too.
    let (_, reply) = h.login(
        &w2,
        Login::AccountOpen(Refresh {
            list: list(3, now_ms() + HOUR, &[&key(1), &w2]),
            chain: chain(),
            list_digest: None,
        }),
    );
    assert_eq!(code(&reply), "revoked");
}

/// A key this Group does not know learns nothing beyond `access_denied`,
/// declared or not.
#[test]
fn an_unknown_key_gets_access_denied() {
    let h = Harness::new(Box::new(Double));
    let stranger = key(77);
    for features in [&[FEATURE_ACCOUNT_DEVICES][..], &[][..]] {
        let (_, reply) = h.open_with(&stranger, features);
        assert_eq!(code(&reply), "access_denied");
    }
}

/// The real account checks (`NetVerifier`) end to end, with a Plus-signed
/// list of 100 computers: well past the 64 Net once capped, and past one
/// login frame, so it follows the login in parts.
mod real_list {
    use super::*;
    use mousse_net_core::{
        account::{
            fresh::Fresh, key_id, AccountId, AccountKind, DeviceList, EndpointId, KeyLink,
            ListMember, MemberStatement, Order, SignedMember,
        },
        groups_device::{GroupsDevice, SignedGroupsDevice},
        identity::IdentitySigner,
        time::UnixTime,
    };
    use sha2::{Digest, Sha256};

    const ACCOUNT: [u8; 16] = [0xA1; 16];

    struct Plus {
        key: SoftwareKey,
        chain: Vec<Vec<u8>>,
        /// Each computer's identity key and endpoint, in endpoint order.
        computers: Vec<(SoftwareKey, [u8; 16])>,
        list: Vec<u8>,
        now: u64,
    }

    fn endpoint(i: u8) -> [u8; 16] {
        let mut e = [0x10; 16];
        e[15] = i;
        e
    }

    impl Plus {
        fn new(n: u8) -> Self {
            let key = SoftwareKey::from_secret_bytes(&[0x31; 32]).unwrap();
            let public = key.public_key();
            let now = now_ms() / 1000;
            let chain = vec![KeyLink {
                signer: key_id(&public),
                generation: 1,
                key: public,
                issued_at: UnixTime(now - 3600),
                previous_until: UnixTime(now - 3600),
            }
            .sign(&key)];
            let computers: Vec<(SoftwareKey, [u8; 16])> = (0..n)
                .map(|i| {
                    let mut secret = [0x40; 32];
                    secret[31] = i;
                    (
                        SoftwareKey::from_secret_bytes(&secret).unwrap(),
                        endpoint(i),
                    )
                })
                .collect();
            let members = computers
                .iter()
                .map(|(k, e)| ListMember {
                    member: SignedMember::sign(
                        MemberStatement {
                            account: AccountId(ACCOUNT),
                            endpoint: EndpointId(*e),
                            plus_key: k.public_key(),
                            identity: IdentitySigner::public_key(k),
                            agreement: k.public_key(),
                            kind: AccountKind::Computer,
                            issued_at: UnixTime(now - 600),
                        },
                        k,
                    )
                    .unwrap(),
                    platform: "test".into(),
                })
                .collect();
            let list = DeviceList {
                key_id: key_id(&public),
                account: AccountId(ACCOUNT),
                order: Order {
                    epoch: 1,
                    sequence: 1,
                },
                issued_at: UnixTime(now - 60),
                not_after: UnixTime(now + 20 * 3600),
                members,
            }
            .sign(&key);
            Self {
                key,
                chain,
                computers,
                list,
                now,
            }
        }

        /// The binding of `device` to computer `identity` at `endpoint`.
        fn binding(
            &self,
            identity: &SoftwareKey,
            endpoint: [u8; 16],
            group: Id,
            device: &SoftwareKey,
        ) -> Vec<u8> {
            SignedGroupsDevice::sign(
                GroupsDevice {
                    account: AccountId(ACCOUNT),
                    endpoint: EndpointId(endpoint),
                    identity: IdentitySigner::public_key(identity),
                    device_key: device.public_key(),
                    group,
                },
                identity,
            )
            .unwrap()
            .envelope()
            .to_vec()
        }

        /// Plus's freshness proof over `challenge` for `endpoint`.
        fn fresh(&self, challenge: [u8; 32], endpoint: [u8; 16]) -> Vec<u8> {
            Fresh {
                key_id: key_id(&self.key.public_key()),
                challenge,
                list_digest: Sha256::digest(&self.list).into(),
                issued_at: UnixTime(self.now),
                endpoint: EndpointId(endpoint),
            }
            .sign(&self.key)
        }
    }

    #[test]
    fn a_list_of_100_computers_links_a_listed_computer_and_refuses_another() {
        let h = Harness::new(Box::new(spaces_store::NetVerifier));
        let plus = Plus::new(100);
        assert!(plus.list.len() > 2 * wire::CONTROL);
        let owner = key(1);
        let device = owner_device(&h, &owner);
        let (computer0, e0) = &plus.computers[0];
        // The owner's device registers with its real binding...
        let (mut state, _) = h.open(&owner);
        let register = Register {
            tag: [10; 16],
            tag_key_id: [7; 16],
            statement: RevokeStatement {
                group: h.group,
                member: h.owner,
                device,
            }
            .signed(&owner),
            binding: plus.binding(computer0, *e0, h.group, &owner),
        };
        let reply = h.request(&mut state, "account.register", register.encode());
        assert_eq!(reply.kind, "ok", "{}", code(&reply));
        // ...and opens with the whole list, in parts.
        let by_digest = |list: &[u8]| Refresh {
            list: Vec::new(),
            chain: plus.chain.clone(),
            list_digest: Some(wire::account::list_digest(list)),
        };
        let (mut owner_state, replies) = h.login_in_parts(
            &owner,
            Login::AccountOpen(by_digest(&plus.list)),
            &plus.list,
        );
        let last = replies.last().unwrap();
        assert_eq!(last.kind, "ok", "{}", code(last));
        let reply = h.request(
            &mut owner_state,
            "account.ticket",
            Issue {
                tag: [20; 16],
                id: [30; 16],
                hash: ticket_hash(&[31; 32]),
            }
            .encode(),
        );
        assert_eq!(reply.kind, "ok", "{}", code(&reply));
        let reply = h.request(
            &mut owner_state,
            "account.ticket",
            Issue {
                tag: [21; 16],
                id: [32; 16],
                hash: ticket_hash(&[33; 32]),
            }
            .encode(),
        );
        assert_eq!(reply.kind, "ok", "{}", code(&reply));

        let redeem = |k: &SoftwareKey,
                      computer: &SoftwareKey,
                      at: [u8; 16],
                      ticket: Id,
                      secret: [u8; 32]| {
            let (_, reply) = h.login(
                k,
                Login::TicketChallenge {
                    member: h.owner,
                    ticket,
                },
            );
            assert_eq!(reply.kind, "ok", "{}", code(&reply));
            let challenge = TicketChallenge::decode(&reply.body).unwrap().challenge;
            let body = Redeem {
                member: h.owner,
                ticket,
                secret,
                list: Vec::new(),
                list_digest: Some(wire::account::list_digest(&plus.list)),
                chain: plus.chain.clone(),
                binding: plus.binding(computer, at, h.group, k),
                fresh: Some(plus.fresh(challenge, at)),
            };
            h.login_in_parts(k, Login::DeviceTicket(body), &plus.list)
        };
        // Computer 73 (past the old cap of 64) is on the list: it links.
        let (computer73, e73) = &plus.computers[73];
        let r = key(50);
        let (mut linked, replies) = redeem(&r, computer73, *e73, [30; 16], [31; 32]);
        let last = replies.last().unwrap();
        assert_eq!(last.kind, "ok", "{}", code(last));
        assert_eq!(
            Fields::decode(&last.body).unwrap().fixed::<16>(1).unwrap(),
            h.owner
        );
        assert_eq!(
            h.request(&mut linked, "device.list", pack(vec![])).kind,
            "ok"
        );
        // A computer the list does not name is refused, with a valid proof.
        let stranger = SoftwareKey::from_secret_bytes(&[0x77; 32]).unwrap();
        let x = key(51);
        let (_, replies) = redeem(&x, &stranger, endpoint(200), [32; 16], [33; 32]);
        assert_eq!(code(replies.last().unwrap()), "fresh_proof_invalid");
    }
}

/// `account.open` and `account.refresh` answer the server's `fresh until`
/// (not after plus 24 h), so a client never computes or extends it.
#[test]
fn account_answers_carry_fresh_until() {
    let h = Harness::new(Box::new(Double));
    h.fresh_owner(&[]);
    let owner = key(1);
    let not_after = now_ms() + 21 * HOUR;
    let (mut state, reply) = h.login(
        &owner,
        Login::AccountOpen(Refresh {
            list: list(3, not_after, &[&owner]),
            chain: chain(),
            list_digest: None,
        }),
    );
    assert_eq!(reply.kind, "ok", "{}", code(&reply));
    let mut f = Fields::decode(&reply.body).unwrap();
    assert_eq!(f.uint(9).unwrap(), not_after + spaces_store::GRACE);
    let later = now_ms() + 22 * HOUR;
    let reply = h.request(
        &mut state,
        "account.refresh",
        Refresh {
            list: list(4, later, &[&owner]),
            chain: chain(),
            list_digest: None,
        }
        .encode(),
    );
    assert_eq!(reply.kind, "ok", "{}", code(&reply));
    assert_eq!(
        Fields::decode(&reply.body).unwrap().uint(1).unwrap(),
        later + spaces_store::GRACE
    );
}

/// With the server's default configuration, a client that does not declare
/// `account-devices` sees no echo, cannot use the account frames, and a
/// device without access still gets `access_denied` on existing requests,
/// as before the feature was on.
#[test]
fn an_undeclaring_client_sees_nothing_new() {
    let h = Harness::default_server();
    let (_, echoed) = h.hello(&mut State::New, &[]);
    assert!(!echoed.iter().any(|n| n == FEATURE_ACCOUNT_DEVICES));
    let owner = key(1);
    let device = owner_device(&h, &owner);
    let (mut undeclared, reply) = h.open_with(&owner, &[]);
    assert_eq!(reply.kind, "ok");
    let reply = h.request(
        &mut undeclared,
        "account.register",
        h.register_body(&owner, device, [10; 16]),
    );
    assert_eq!(code(&reply), "access_denied");
    // Registered from a declaring client, the device has no access until a
    // list verifies it; an undeclaring client is told only `access_denied`.
    let (mut declared, _) = h.open(&owner);
    let reply = h.request(
        &mut declared,
        "account.register",
        h.register_body(&owner, device, [10; 16]),
    );
    assert_eq!(reply.kind, "ok", "{}", code(&reply));
    let (mut undeclared, reply) = h.open_with(&owner, &[]);
    assert_eq!(code(&reply), "access_denied");
    assert_eq!(
        code(&h.request(&mut undeclared, "device.list", pack(vec![]))),
        "access_denied"
    );
}
