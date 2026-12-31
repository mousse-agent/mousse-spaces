//! `groups.account` over the desktop's stdio requests, against a server
//! whose account checks run through the Net stand-in
//! (TODO(mousse-net#231)). Every failure is the reply's error code.
mod common;

use common::{key, serve, Loopback};
use data_encoding::BASE64URL_NOPAD;
use mousse_spaces_client::{Enrollment, Operation, Profile};
use serde_json::{json, Value};
use spaces_core::{wire::account::RevokeStatement, PublicKey};
use spaces_store::{
    testing::{binding, fresh_envelope, TestList, ACCOUNT},
    Service, COMPUTER, GRACE,
};
use std::path::Path;

async fn call(p: &mut Profile, input: Value) -> Result<Value, &'static str> {
    p.request(Operation::Account, &input.to_string())
        .await
        .map_err(|e| e.code())
}

fn now() -> u64 {
    spaces_client::now().unwrap()
}

fn b64(b: &[u8]) -> String {
    BASE64URL_NOPAD.encode(b)
}

fn endpoint_of(k: &mousse_net_core::identity::SoftwareKey) -> [u8; 16] {
    k.public_key().as_bytes()[1..17].try_into().unwrap()
}

/// The new computer's Net endpoint.
const R: [u8; 16] = [0x52; 16];
const TAG_R: [u8; 16] = [20; 16];
const TICKET: [u8; 16] = [30; 16];
const SECRET: [u8; 32] = [31; 32];

fn chain() -> Vec<String> {
    vec![b64(b"generation 1")]
}

fn list(sequence: u64, not_after: u64, endpoints: &[[u8; 16]]) -> Vec<u8> {
    TestList {
        signer: b"generation 1".to_vec(),
        account: ACCOUNT,
        epoch: 1,
        sequence,
        not_after,
        endpoints: endpoints.iter().map(|e| (*e, COMPUTER)).collect(),
    }
    .encode()
}

fn open(
    root: &Path,
    id: u8,
    e: &mousse_spaces_client::Endpoint,
    enrolled: Vec<Enrollment>,
) -> Profile {
    #[cfg(unix)]
    common::protect(root, 0o700);
    Profile::open(root, [id; 16], e.clone(), enrolled).unwrap()
}

enum Server {
    Double,
    Off,
    Default,
}

struct World {
    _data: tempfile::TempDir,
    _dirs: Vec<tempfile::TempDir>,
    group: [u8; 16],
    e: mousse_spaces_client::Endpoint,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    desktop: Profile,
    handle: String,
    not_after: u64,
}

impl World {
    /// With the Net stand-in, or (`false`) with no account checks at all.
    async fn new(accounts: bool) -> Self {
        Self::on(if accounts {
            Server::Double
        } else {
            Server::Off
        })
        .await
    }

    async fn on(server: Server) -> Self {
        let data = tempfile::tempdir().unwrap();
        let mut store = Service::open(data.path()).unwrap();
        let atlas = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
        let creator = key(2).public_key();
        let (e, stop, _task) = match server {
            Server::Double => Loopback::new().serve_accounts(store, creator).await,
            Server::Off => {
                Loopback::new()
                    .serve_verifier(store, creator, Box::new(spaces_store::Unavailable))
                    .await
            }
            // The server's default configuration: the real Net checks.
            Server::Default => serve(store).await,
        };
        let desk = tempfile::tempdir().unwrap();
        let mut desktop = open(
            desk.path(),
            1,
            &e,
            vec![Enrollment {
                group: atlas.group,
                signer: Box::new(key(3)),
            }],
        );
        let groups = desktop
            .request(Operation::List, "{}")
            .await
            .map_err(|e| e.code())
            .unwrap();
        let handle = groups["groups"][0]["groupId"].as_str().unwrap().to_owned();
        Self {
            _data: data,
            _dirs: vec![desk],
            group: atlas.group,
            e,
            stop: Some(stop),
            desktop,
            handle,
            not_after: now() + 20 * 3_600_000,
        }
    }

    fn fingerprint(&self) -> String {
        hex::encode(self.e.server.fingerprint())
    }

    fn register_input(&self, tag_key_id: [u8; 16]) -> Value {
        let k = key(3);
        json!({"action":"register","groupId":self.handle,"tag":hex::encode([10; 16]),
            "tagKeyId":hex::encode(tag_key_id),
            "binding":b64(&binding(endpoint_of(&k), self.group, k.public_key())),
            "list":b64(&list(2, self.not_after, &[endpoint_of(&k), R])),
            "chain":chain()})
    }

    /// The owner's device registered and fresh, with a ticket for R.
    async fn with_ticket(&mut self) {
        let input = self.register_input([7; 16]);
        let reply = call(&mut self.desktop, input).await.unwrap();
        assert_eq!(reply["freshUntil"], json!(self.not_after + GRACE));
        assert_eq!(reply["group"], json!(hex::encode(self.group)));
        let reply = call(
            &mut self.desktop,
            json!({"action":"issue","groupId":self.handle,"tag":hex::encode(TAG_R),
                "ticketId":hex::encode(TICKET),"secret":hex::encode(SECRET)}),
        )
        .await
        .unwrap();
        assert_eq!(reply["ticketId"], json!(hex::encode(TICKET)));
    }

    fn newcomer(&mut self) -> Profile {
        let dir = tempfile::tempdir().unwrap();
        let p = open(dir.path(), 2, &self.e, vec![]);
        self._dirs.push(dir);
        p
    }

    fn challenge_input(&self, op: &str, ticket: [u8; 16]) -> Value {
        json!({"action":"challenge","operationId":op,"group":hex::encode(self.group),
            "member":hex::encode(self.desktop_member()),"server":self.fingerprint(),
            "ticketId":hex::encode(ticket)})
    }

    fn desktop_member(&self) -> [u8; 16] {
        // The owner's member: the Group's creator.
        let db = rusqlite::Connection::open(
            self._data
                .path()
                .join("spaces")
                .join(hex::encode(self.group))
                .join("space.sqlite"),
        )
        .unwrap();
        db.query_row("SELECT id FROM members WHERE role='owner'", [], |r| {
            r.get(0)
        })
        .unwrap()
    }

    /// The redemption desktop sends: the helper's list, binding and proof.
    fn redeem_input(&self, op: &str, device_key: &str, challenge: Option<&str>) -> Value {
        let list = list(2, self.not_after, &[endpoint_of(&key(3)), R]);
        let device =
            PublicKey::from_sec1(&BASE64URL_NOPAD.decode(device_key.as_bytes()).unwrap()).unwrap();
        let mut input = json!({"action":"redeem","operationId":op,"group":hex::encode(self.group),
            "member":hex::encode(self.desktop_member()),"server":self.fingerprint(),
            "ticketId":hex::encode(TICKET),"secret":hex::encode(SECRET),
            "list":b64(&list),"chain":chain(),
            "binding":b64(&binding(R, self.group, device))});
        if let Some(c) = challenge {
            let c: [u8; 32] = hex::decode(c).unwrap().try_into().unwrap();
            input["envelope"] = json!(b64(&fresh_envelope(b"generation 1", &c, &list, R)));
        }
        input
    }
}

impl Drop for World {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

/// Without the server's `account-devices` echo, every action is
/// `unsupported` and nothing is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_echo_account_actions_are_unsupported() {
    let mut w = World::new(false).await;
    let input = w.register_input([7; 16]);
    assert_eq!(
        call(&mut w.desktop, input).await.unwrap_err(),
        "unsupported"
    );
    let mut r = w.newcomer();
    let input = w.challenge_input("link-1", TICKET);
    assert_eq!(call(&mut r, input).await.unwrap_err(), "unsupported");
}

/// A new computer links: the challenge names its journaled key, a second
/// challenge for the same operation keeps that key, and the redemption
/// answers `active` with the server's `fresh until`. A retry answers the
/// same device, and the operation ID cannot be reused for another ticket.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_computer_links_with_its_journaled_key() {
    let mut w = World::new(true).await;
    w.with_ticket().await;
    let mut r = w.newcomer();
    let first = call(&mut r, w.challenge_input("link-1", TICKET))
        .await
        .unwrap();
    let second = call(&mut r, w.challenge_input("link-1", TICKET))
        .await
        .unwrap();
    assert_eq!(first["deviceKey"], second["deviceKey"]);
    assert_ne!(first["challenge"], second["challenge"]);
    let device_key = second["deviceKey"].as_str().unwrap().to_owned();
    let input = w.redeem_input("link-1", &device_key, second["challenge"].as_str());
    let linked = call(&mut r, input).await.unwrap();
    assert_eq!(linked["state"], json!("active"));
    assert_eq!(linked["freshUntil"], json!(w.not_after + GRACE));
    assert_eq!(linked["member"], json!(hex::encode(w.desktop_member())));
    assert!(linked["groupId"].is_string());
    // A lost reply: the same operation, no envelope.
    let input = w.redeem_input("link-1", &device_key, None);
    let again = call(&mut r, input).await.unwrap();
    assert_eq!(again["device"], linked["device"]);
    assert_eq!(again["state"], json!("active"));
    // The operation is one ticket's.
    let input = w.challenge_input("link-1", [31; 16]);
    assert_eq!(call(&mut r, input).await.unwrap_err(), "id_conflict");
}

/// The server's named refusals arrive as the error code itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn named_refusals_are_the_error_code() {
    let mut w = World::new(true).await;
    w.with_ticket().await;
    let mut r = w.newcomer();
    // ticket_unknown
    let input = w.challenge_input("link-x", [99; 16]);
    assert_eq!(call(&mut r, input).await.unwrap_err(), "ticket_unknown");
    // fresh_proof_invalid: an envelope over another challenge.
    let c = call(&mut r, w.challenge_input("link-1", TICKET))
        .await
        .unwrap();
    let device_key = c["deviceKey"].as_str().unwrap().to_owned();
    let input = w.redeem_input("link-1", &device_key, Some(&hex::encode([0u8; 32])));
    assert_eq!(
        call(&mut r, input).await.unwrap_err(),
        "fresh_proof_invalid"
    );
    // access_denied: another secret.
    let mut input = w.redeem_input("link-1", &device_key, c["challenge"].as_str());
    input["secret"] = json!(hex::encode([0u8; 32]));
    assert_eq!(call(&mut r, input).await.unwrap_err(), "access_denied");
    // tag_key_mismatch: a second registration under another tag key id.
    let input = w.register_input([8; 16]);
    assert_eq!(
        call(&mut w.desktop, input).await.unwrap_err(),
        "tag_key_mismatch"
    );
    // handoff_needed: the owner's last device, a check and a revocation.
    let reply = call(
        &mut w.desktop,
        json!({"action":"signout.check","groupId":w.handle,"plan":{"kind":"none"}}),
    )
    .await
    .unwrap();
    assert_eq!(reply["ready"], json!(false));
    let input = json!({"action":"signout.revoke","group":hex::encode(w.group),
        "server":w.fingerprint(),"handoff":true});
    let reply = call(&mut w.desktop, input).await.unwrap();
    assert_eq!(reply["state"], json!("handoff_needed"));
    assert_eq!(reply["stranded"], json!([hex::encode(TAG_R)]));
}

/// A registered device without a verified list has no access: an existing
/// operation answers `access_denied`, as every operation but
/// `groups.account` does. A refresh opens it with the list again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_existing_operation_on_a_suspended_device_is_access_denied() {
    let w = World::new(true).await;
    // Registered on the server without the open that follows.
    let k = key(3);
    let mut client = w.e.open(&k, w.group).await.unwrap();
    let statement = RevokeStatement {
        group: w.group,
        member: client.member(),
        device: client.device_id(),
    }
    .signed(&k);
    client
        .account_register(&spaces_core::wire::account::Register {
            tag: [10; 16],
            tag_key_id: [7; 16],
            statement,
            binding: binding(endpoint_of(&k), w.group, k.public_key()),
        })
        .await
        .unwrap();
    drop(client);
    let mut w = w;
    let devices = json!({"action":"list","groupId":w.handle}).to_string();
    let refresh = json!({"action":"refresh","groupId":w.handle,
        "list":b64(&list(3, w.not_after, &[endpoint_of(&k)])),"chain":chain()});
    let fresh_until = w.not_after + GRACE;
    let desktop = &mut w.desktop;
    let err = desktop
        .request(Operation::Devices, &devices)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "access_denied");
    let reply = call(desktop, refresh).await.unwrap();
    assert_eq!(reply["freshUntil"], json!(fresh_until));
    desktop.request(Operation::Devices, &devices).await.unwrap();

    // Its list runs out while its connection is kept: the next one opens it.
    w.file()
        .execute("UPDATE account_devices SET fresh_until=1", [])
        .unwrap();
    let refresh = json!({"action":"refresh","groupId":w.handle,
        "list":b64(&list(4, w.not_after, &[endpoint_of(&k)])),"chain":chain()});
    let desktop = &mut w.desktop;
    let reply = call(desktop, refresh).await.unwrap();
    assert_eq!(reply["freshUntil"], json!(fresh_until));
    desktop.request(Operation::Devices, &devices).await.unwrap();
}

/// A list of 3,000 computers does not fit in a login frame: `redeem` sends
/// it after the login in parts, over the real socket, and links.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_of_any_size_links_in_parts() {
    let mut w = World::new(true).await;
    w.with_ticket().await;
    let mut r = w.newcomer();
    let c = call(&mut r, w.challenge_input("link-1", TICKET))
        .await
        .unwrap();
    let device_key = c["deviceKey"].as_str().unwrap().to_owned();
    let challenge: [u8; 32] = hex::decode(c["challenge"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let mut endpoints = vec![endpoint_of(&key(3)), R];
    endpoints.extend((0..3000u64).map(|i| {
        let mut e = [0xEE; 16];
        e[..8].copy_from_slice(&i.to_be_bytes());
        e
    }));
    // A later list than the stored one, naming both and many more.
    let big = list(3, w.not_after, &endpoints);
    assert!(big.len() > 2 * spaces_core::wire::CONTROL);
    let mut input = w.redeem_input("link-1", &device_key, None);
    input["list"] = json!(b64(&big));
    input["envelope"] = json!(b64(&fresh_envelope(b"generation 1", &challenge, &big, R)));
    let linked = call(&mut r, input).await.unwrap();
    assert_eq!(linked["state"], json!("active"));
}

impl World {
    /// The Group's file on the test server, for setting up a state that
    /// would otherwise take hours of clock.
    fn file(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(
            self._data
                .path()
                .join("spaces")
                .join(hex::encode(self.group))
                .join("space.sqlite"),
        )
        .unwrap()
    }

    /// Another device of the owner's member, enrolled in a profile of its own.
    fn second_device(&mut self, k: &mousse_net_core::identity::SoftwareKey) -> Profile {
        let member = self.desktop_member();
        self.file()
            .execute(
                "INSERT INTO devices(id,member_id,pub) VALUES(?,?,?)",
                rusqlite::params![[0x44u8; 16], member, k.public_key().as_bytes().as_slice()],
            )
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let p = open(
            dir.path(),
            3,
            &self.e,
            vec![Enrollment {
                group: self.group,
                signer: Box::new(k.clone()),
            }],
        );
        self._dirs.push(dir);
        p
    }

    async fn link_error(&mut self, list_bytes: Vec<u8>) -> &'static str {
        let mut r = self.newcomer();
        let c = call(&mut r, self.challenge_input("link-1", TICKET))
            .await
            .unwrap();
        let device_key = c["deviceKey"].as_str().unwrap().to_owned();
        let challenge: [u8; 32] = hex::decode(c["challenge"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let mut input = self.redeem_input("link-1", &device_key, None);
        input["list"] = json!(b64(&list_bytes));
        input["envelope"] = json!(b64(&fresh_envelope(
            b"generation 1",
            &challenge,
            &list_bytes,
            R
        )));
        call(&mut r, input).await.unwrap_err()
    }
}

/// `issuer_suspended`: the ticket's issuer is past its `fresh until`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspended_issuer_is_the_error_code() {
    let mut w = World::new(true).await;
    w.with_ticket().await;
    w.file()
        .execute(
            "UPDATE account_devices SET fresh_until=1 WHERE device IS NOT NULL",
            [],
        )
        .unwrap();
    let l = list(2, w.not_after, &[endpoint_of(&key(3)), R]);
    assert_eq!(w.link_error(l).await, "issuer_suspended");
}

/// `current_list_needed`: an older list than the stored one, while the
/// stored one is past its own `not after`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_stored_list_is_the_error_code() {
    let mut w = World::new(true).await;
    w.with_ticket().await;
    w.file()
        .execute("UPDATE member_account SET list_not_after=1", [])
        .unwrap();
    let older = list(1, w.not_after, &[endpoint_of(&key(3)), R]);
    assert_eq!(w.link_error(older).await, "current_list_needed");
}

/// `suspended`: a registered device whose list does not verify stays
/// without access, and `groups.account` says so; `revoked`: a removed
/// device is told so. Both only through `groups.account`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn suspended_and_revoked_are_the_error_code() {
    let mut w = World::new(true).await;
    w.with_ticket().await;
    let second = key(4);
    let mut p2 = w.second_device(&second);
    let groups = p2.request(Operation::List, "{}").await.unwrap();
    let handle = groups["groups"][0]["groupId"].as_str().unwrap().to_owned();
    let both = list(
        3,
        w.not_after,
        &[endpoint_of(&key(3)), endpoint_of(&second), R],
    );
    let input = json!({"action":"register","groupId":handle,"tag":hex::encode([11; 16]),
        "tagKeyId":hex::encode([7; 16]),
        "binding":b64(&binding(endpoint_of(&second), w.group, second.public_key())),
        "list":b64(&both),"chain":chain()});
    call(&mut p2, input).await.unwrap();
    // Unverified again: its binding is kept but no fresh until.
    w.file()
        .execute(
            "UPDATE account_devices SET fresh_until=NULL WHERE device=?",
            [[0x44u8; 16]],
        )
        .unwrap();
    let refused = list(4, w.not_after, &[endpoint_of(&key(3))]);
    let input = json!({"action":"refresh","groupId":handle,"list":b64(&refused),"chain":chain()});
    assert_eq!(call(&mut p2, input).await.unwrap_err(), "suspended");
    // An existing operation still answers access_denied.
    let err = p2
        .request(
            Operation::Devices,
            &json!({"action":"list","groupId":handle}).to_string(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "access_denied");
    // Removed from the account by the owner's device.
    let input = json!({"action":"remove","groupId":w.handle,"tag":hex::encode([11; 16])});
    call(&mut w.desktop, input).await.unwrap();
    let later = list(
        5,
        w.not_after,
        &[endpoint_of(&key(3)), endpoint_of(&second), R],
    );
    let input = json!({"action":"refresh","groupId":handle,"list":b64(&later),"chain":chain()});
    assert_eq!(call(&mut p2, input).await.unwrap_err(), "revoked");
}

/// The server's default configuration runs the real Net checks and echoes
/// `account-devices`: a computer of a Plus-signed list links through
/// `groups.account` end to end, and one the list does not name is refused.
mod real {
    use super::*;
    use mousse_net_core::{
        account::{
            fresh::Fresh, key_id, AccountId, AccountKind, DeviceList, EndpointId, KeyLink,
            ListMember, MemberStatement, Order, SignedMember,
        },
        groups_device::{GroupsDevice, SignedGroupsDevice},
        identity::{IdentitySigner, SoftwareKey},
        time::UnixTime,
    };
    use sha2::{Digest, Sha256};

    const ACCOUNT: [u8; 16] = [0xA1; 16];

    struct Plus {
        key: SoftwareKey,
        chain: Vec<Vec<u8>>,
        list: Vec<u8>,
        now: u64,
    }

    fn identity(i: u8) -> SoftwareKey {
        let mut secret = [0x40; 32];
        secret[31] = i;
        SoftwareKey::from_secret_bytes(&secret).unwrap()
    }

    fn endpoint(i: u8) -> [u8; 16] {
        let mut e = [0x10; 16];
        e[15] = i;
        e
    }

    impl Plus {
        /// A list of computers 0..n.
        fn new(n: u8) -> Self {
            let key = SoftwareKey::from_secret_bytes(&[0x31; 32]).unwrap();
            let public = key.public_key();
            let now = now() / 1000;
            let chain = vec![KeyLink {
                signer: key_id(&public),
                generation: 1,
                key: public,
                issued_at: UnixTime(now - 3600),
                previous_until: UnixTime(now - 3600),
            }
            .sign(&key)];
            let members = (0..n)
                .map(|i| {
                    let k = identity(i);
                    ListMember {
                        member: SignedMember::sign(
                            MemberStatement {
                                account: AccountId(ACCOUNT),
                                endpoint: EndpointId(endpoint(i)),
                                plus_key: k.public_key(),
                                identity: IdentitySigner::public_key(&k),
                                agreement: k.public_key(),
                                kind: AccountKind::Computer,
                                issued_at: UnixTime(now - 600),
                            },
                            &k,
                        )
                        .unwrap(),
                        platform: "test".into(),
                    }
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
                list,
                now,
            }
        }

        fn binding(&self, i: u8, group: [u8; 16], device: PublicKey) -> String {
            let k = identity(i);
            b64(SignedGroupsDevice::sign(
                GroupsDevice {
                    account: AccountId(ACCOUNT),
                    endpoint: EndpointId(endpoint(i)),
                    identity: IdentitySigner::public_key(&k),
                    device_key: device,
                    group,
                },
                &k,
            )
            .unwrap()
            .envelope())
        }

        fn chain(&self) -> Vec<String> {
            self.chain.iter().map(|l| b64(l)).collect()
        }

        fn fresh(&self, challenge: [u8; 32], i: u8) -> String {
            b64(&Fresh {
                key_id: key_id(&self.key.public_key()),
                challenge,
                list_digest: Sha256::digest(&self.list).into(),
                issued_at: UnixTime(self.now),
                endpoint: EndpointId(endpoint(i)),
            }
            .sign(&self.key))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn groups_account_links_through_the_real_checks() {
        let mut w = World::on(Server::Default).await;
        let plus = Plus::new(3);
        // The owner's computer 0 registers its device and opens with the list.
        let input = json!({"action":"register","groupId":w.handle,"tag":hex::encode([10; 16]),
            "tagKeyId":hex::encode([7; 16]),
            "binding":plus.binding(0, w.group, key(3).public_key()),
            "list":b64(&plus.list),"chain":plus.chain()});
        let reply = call(&mut w.desktop, input).await.unwrap();
        assert_eq!(
            reply["freshUntil"],
            json!((plus.now + 20 * 3600) * 1000 + GRACE)
        );
        for (tag, ticket, secret) in [([20u8; 16], TICKET, SECRET), ([21; 16], [32; 16], [33; 32])]
        {
            let input = json!({"action":"issue","groupId":w.handle,"tag":hex::encode(tag),
                "ticketId":hex::encode(ticket),"secret":hex::encode(secret)});
            call(&mut w.desktop, input).await.unwrap();
        }
        let link = |w: &World,
                    op: &str,
                    computer: u8,
                    ticket: [u8; 16],
                    secret: [u8; 32],
                    challenge: &Value| {
            let device = PublicKey::from_sec1(
                &BASE64URL_NOPAD
                    .decode(challenge["deviceKey"].as_str().unwrap().as_bytes())
                    .unwrap(),
            )
            .unwrap();
            let c: [u8; 32] = hex::decode(challenge["challenge"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            json!({"action":"redeem","operationId":op,"group":hex::encode(w.group),
                "member":hex::encode(w.desktop_member()),"server":w.fingerprint(),
                "ticketId":hex::encode(ticket),"secret":hex::encode(secret),
                "list":b64(&plus.list),"chain":plus.chain(),
                "binding":plus.binding(computer, w.group, device),
                "envelope":plus.fresh(c, computer)})
        };
        // Computer 1 is on the list: it links.
        let mut r = w.newcomer();
        let c = call(&mut r, w.challenge_input("link-1", TICKET))
            .await
            .unwrap();
        let linked = call(&mut r, link(&w, "link-1", 1, TICKET, SECRET, &c))
            .await
            .unwrap();
        assert_eq!(linked["state"], json!("active"));
        assert_eq!(linked["member"], json!(hex::encode(w.desktop_member())));
        // Computer 9 is not: refused by name, with a valid proof.
        let mut x = w.newcomer();
        let c = call(&mut x, w.challenge_input("link-2", [32; 16]))
            .await
            .unwrap();
        let err = call(&mut x, link(&w, "link-2", 9, [32; 16], [33; 32], &c))
            .await
            .unwrap_err();
        assert_eq!(err, "fresh_proof_invalid");
    }
}

/// The keys of a reply, sorted.
fn keys(v: &Value) -> Vec<String> {
    let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
    k.sort();
    k
}

/// `remove` answers `{groupId, group, revoked}`: the device it revoked as
/// 32 hex characters, or `null` when nothing was revoked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remove_answers_the_revoked_device_or_null() {
    let mut w = World::new(true).await;
    w.with_ticket().await;
    let second = key(4);
    let mut p2 = w.second_device(&second);
    let groups = p2.request(Operation::List, "{}").await.unwrap();
    let handle = groups["groups"][0]["groupId"].as_str().unwrap().to_owned();
    let both = list(
        3,
        w.not_after,
        &[endpoint_of(&key(3)), endpoint_of(&second), R],
    );
    let input = json!({"action":"register","groupId":handle,"tag":hex::encode([11; 16]),
        "tagKeyId":hex::encode([7; 16]),
        "binding":b64(&binding(endpoint_of(&second), w.group, second.public_key())),
        "list":b64(&both),"chain":chain()});
    call(&mut p2, input).await.unwrap();
    let input = json!({"action":"remove","groupId":w.handle,"tag":hex::encode([11; 16])});
    let reply = call(&mut w.desktop, input).await.unwrap();
    assert_eq!(keys(&reply), ["group", "groupId", "revoked"]);
    assert_eq!(reply["revoked"], json!(hex::encode([0x44u8; 16])));
    // Again, or a tag with no device: nothing revoked.
    for tag in [[11u8; 16], [99; 16]] {
        let input = json!({"action":"remove","groupId":w.handle,"tag":hex::encode(tag)});
        let reply = call(&mut w.desktop, input).await.unwrap();
        assert_eq!(keys(&reply), ["group", "groupId", "revoked"]);
        assert_eq!(reply["revoked"], Value::Null);
    }
}

/// Codes only `groups.account` answers. Older desktops read any code they
/// do not know as a protocol failure, so no other operation may answer one.
fn account_only(code: &str) -> bool {
    spaces_core::wire::account::CODES.contains(&code) || code == "unreachable"
}

/// Existing operations keep their earlier codes in every account state: a
/// suspended device, a revoked one, one whose registration met another tag
/// key, and a server this computer cannot reach. `groups.account` names
/// the same states.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn existing_operations_answer_only_their_earlier_codes() {
    let mut w = World::new(true).await;
    w.with_ticket().await;
    let devices = |handle: &str| json!({"action":"list","groupId":handle}).to_string();
    // A second device whose registration meets another tag key: refused by
    // name in `groups.account`; existing operations still work for it.
    let second = key(4);
    let mut p2 = w.second_device(&second);
    let groups = p2.request(Operation::List, "{}").await.unwrap();
    let handle = groups["groups"][0]["groupId"].as_str().unwrap().to_owned();
    let both = list(
        3,
        w.not_after,
        &[endpoint_of(&key(3)), endpoint_of(&second), R],
    );
    let register = |tag_key: [u8; 16]| {
        json!({"action":"register","groupId":handle,"tag":hex::encode([11; 16]),
            "tagKeyId":hex::encode(tag_key),
            "binding":b64(&binding(endpoint_of(&second), w.group, second.public_key())),
            "list":b64(&both),"chain":chain()})
    };
    assert_eq!(
        call(&mut p2, register([8; 16])).await.unwrap_err(),
        "tag_key_mismatch"
    );
    p2.request(Operation::Devices, &devices(&handle))
        .await
        .unwrap();
    // Suspended: registered, its fresh until cleared.
    call(&mut p2, register([7; 16])).await.unwrap();
    w.file()
        .execute(
            "UPDATE account_devices SET fresh_until=NULL WHERE device=?",
            [[0x44u8; 16]],
        )
        .unwrap();
    let err = p2
        .request(Operation::Devices, &devices(&handle))
        .await
        .unwrap_err();
    assert!(!account_only(err.code()), "{}", err.code());
    // Revoked: removed by the owner's device.
    let input = json!({"action":"remove","groupId":w.handle,"tag":hex::encode([11; 16])});
    call(&mut w.desktop, input).await.unwrap();
    let err = p2
        .request(Operation::Devices, &devices(&handle))
        .await
        .unwrap_err();
    assert!(!account_only(err.code()), "{}", err.code());
    // Unreachable: the server is gone.
    if let Some(stop) = w.stop.take() {
        let _ = stop.send(());
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let owner_devices = devices(&w.handle);
    let err = w
        .desktop
        .request(Operation::Devices, &owner_devices)
        .await
        .unwrap_err();
    assert!(!account_only(err.code()), "{}", err.code());
    let input = json!({"action":"remove","groupId":w.handle,"tag":hex::encode([12; 16])});
    assert_eq!(
        call(&mut w.desktop, input).await.unwrap_err(),
        "unreachable"
    );
}

/// `groups.features` with `"accountDevices": true` adds `accountDevices`:
/// whether this Group's server echoed `account-devices`. Without the opt-in
/// the reply is exactly as before, and a malformed opt-in is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn features_report_account_devices_only_when_asked() {
    async fn features(w: &mut World, input: Value) -> Result<Value, &'static str> {
        w.desktop
            .request(Operation::Features, &input.to_string())
            .await
            .map_err(|e| e.code())
    }
    for (accounts, echoed) in [(true, true), (false, false)] {
        let mut w = World::new(accounts).await;
        // Read before `features` borrows `w` mutably.
        let handle = w.handle.clone();
        let plain = features(&mut w, json!({"groupId":handle})).await.unwrap();
        assert!(plain.get("accountDevices").is_none());
        let asked = features(&mut w, json!({"groupId":handle,"accountDevices":true}))
            .await
            .unwrap();
        assert_eq!(asked["accountDevices"], json!(echoed));
        // The opt-in adds that one key and changes nothing else.
        let mut without = asked.clone();
        without.as_object_mut().unwrap().remove("accountDevices");
        assert_eq!(without, plain);
        let off = features(&mut w, json!({"groupId":handle,"accountDevices":false}))
            .await
            .unwrap();
        assert_eq!(off, plain);
        // Not a boolean: refused, as the other opt-ins are.
        let bad = json!({"groupId":handle,"accountDevices":"yes"});
        assert_eq!(features(&mut w, bad).await.unwrap_err(), "invalid_request");
    }
}
