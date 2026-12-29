//! End-to-end test for group membership across devices under one Mousse ID:
//! two desktop profiles (`Profile` with software keys) and one
//! phone-equivalent client (`Profile` with a custom `HostedKeyStore` /
//! `SpaceSigner`), running against a local managed Spaces node with two hosted
//! Groups (`SPACE_A`, `SPACE_B`) and `auto_bind_devices = true`.
//!
//! Covers:
//! - Read-only discovery on Desktop 2 and Phone (no key created on sync)
//! - Second desktop and phone enroll on open as the same `member_id`
//! - Posting across devices
//! - Read-sync: new device seeds at observed head without advancing shared read
//!   state; subsequent read advances synced `maxRead`
//! - Per-device revocation (`revoke_endpoint`) cuts off only the revoked device
//!   while the other devices keep working
//! - Unlink across Groups cuts off the unlinked endpoint on both Groups while
//!   remaining devices keep working
//! - Reinstall with a fresh key reusing an active or revoked `endpoint_ref` is
//!   refused
mod common;

use common::key;
use mousse_net_core::cbor::{self, Fields, Value as CborValue};
use mousse_net_core::identity::{RawSignature, SignerError};
use mousse_spaces::{admin_call, Assignment, Assignments, Managed, Server};
use mousse_spaces_client::{HostedKeyStore, Operation, Profile, SpaceRecord, SpaceSigner};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use serde_json::{json, Value};
use spaces_client::now;
use spaces_core::{
    pass::{issuer_key_id, IssuerKeys, Mode, PassLimits, SignedEnvelope, SpacePass},
    Id, PublicKey,
};
use spaces_store::{GroupLimits, ManagedStore, SoftwareKey, StageRequest};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

const SPACE_A: Id = [0xaa; 16];
const SPACE_B: Id = [0xbb; 16];
const OP_A: &str = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
const OP_B: &str = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";
const OP_A_BYTES: Id = [0x0a; 16];
const OP_B_BYTES: Id = [0x0b; 16];
const BOOT: Id = [0xb0; 16];
const PERSON_REF: [u8; 32] = [0x77; 32];
const EP_DESKTOP_1: [u8; 32] = [0xe1; 32];
const EP_DESKTOP_2: [u8; 32] = [0xe2; 32];
const EP_PHONE: [u8; 32] = [0xe3; 32];

const LIMITS: GroupLimits = GroupLimits {
    version: 2,
    max_people: 10,
    max_bytes: 1 << 20,
    read_only: false,
};

struct MockSigner(SoftwareKey);
impl SpaceSigner for MockSigner {
    fn public_key(&self) -> PublicKey {
        self.0.public_key()
    }
    fn sign(&self, record: &SpaceRecord) -> Result<RawSignature, SignerError> {
        Ok(self.0.sign_raw(record.as_bytes()))
    }
}

#[derive(Default)]
struct MockKeyStore {
    keys: Mutex<HashMap<String, [u8; 32]>>,
}
impl HostedKeyStore for MockKeyStore {
    fn create(&self, space: Id) -> Result<(String, Box<dyn SpaceSigner>), SignerError> {
        let alias = format!("phone-hosted-{}", hex::encode(space));
        let secret = spaces_client::random::<32>().map_err(|_| SignerError("rng".into()))?;
        let key = SoftwareKey::from_secret_bytes(&secret).map_err(|_| SignerError("key".into()))?;
        self.keys.lock().unwrap().insert(alias.clone(), secret);
        Ok((alias, Box::new(MockSigner(key))))
    }
    fn open(&self, alias: &str) -> Result<Box<dyn SpaceSigner>, SignerError> {
        let secret = *self
            .keys
            .lock()
            .unwrap()
            .get(alias)
            .ok_or_else(|| SignerError("missing key".into()))?;
        let key = SoftwareKey::from_secret_bytes(&secret).map_err(|_| SignerError("key".into()))?;
        Ok(Box::new(MockSigner(key)))
    }
    fn delete(&self, alias: &str) {
        self.keys.lock().unwrap().remove(alias);
    }
}

#[allow(clippy::too_many_arguments)]
fn sign_pass(
    issuer: &SoftwareKey,
    server_key: &PublicKey,
    space: Id,
    device: &PublicKey,
    purpose: &str,
    creation_op_id: Option<Id>,
    endpoint_ref: [u8; 32],
    origin: &str,
) -> String {
    let issued = now().unwrap();
    let expires = issued + 120_000;
    let claims = SpacePass {
        issuer_key_id: issuer_key_id(&issuer.public_key()),
        pass_id: spaces_client::random().unwrap(),
        space_id: space,
        node_id: server_key.fingerprint(),
        epoch: 1,
        person_ref: PERSON_REF,
        device_key_hash: device.fingerprint(),
        purpose: purpose.into(),
        issued_at: issued,
        expires,
        mode: Mode::Full,
        limits: PassLimits {
            members: LIMITS.max_people,
            storage_bytes: LIMITS.max_bytes,
            history_days: 0,
        },
        policy_version: LIMITS.version,
        creation_op_id,
        endpoint_ref,
        boot_id: BOOT,
        invite_id: None,
        bot_key_hash: None,
    };
    let raw = SignedEnvelope::sign(claims.encode(), issuer).encode();
    let op_hex = creation_op_id.map(hex::encode);
    json!({
        "spaceId": hex::encode(space),
        "purpose": purpose,
        "creationOpId": op_hex,
        "origin": origin,
        "serverKey": hex::encode(server_key.as_bytes()),
        "pass": hex::encode(raw),
        "expires": expires,
    })
    .to_string()
}

fn admin_pipe_path(dir: &Path) -> PathBuf {
    if cfg!(windows) {
        let n: [u8; 8] = spaces_client::random().unwrap();
        PathBuf::from(format!(r"\\.\pipe\mousse-spaces-e2e-{}", hex::encode(n)))
    } else {
        dir.join("admin.sock")
    }
}

async fn admin_revoke_endpoint(
    admin: &Path,
    space: Id,
    endpoint_ref: [u8; 32],
) -> (String, u64, u64) {
    let req = cbor::encode(&CborValue::Map(vec![
        (1, CborValue::Text("revoke_endpoint".into())),
        (2, CborValue::Bytes(space.to_vec())),
        (3, CborValue::Bytes(endpoint_ref.to_vec())),
    ]));
    let reply = admin_call(admin, &req).await.unwrap();
    let mut f = Fields::decode(&reply).unwrap();
    let outcome = f.text(1).unwrap().to_owned();
    assert_eq!(outcome, "revoked", "expected revoked outcome");
    let _space = f.fixed::<16>(2).unwrap();
    let _ep = f.fixed::<32>(3).unwrap();
    let revoked_devices = f.uint(4).unwrap();
    let _already = f.uint(5).unwrap();
    let _canceled = f.uint(6).unwrap();
    let _disabled_bots = f.uint(7).unwrap();
    let unmapped_legacy = f.uint(8).unwrap();
    f.finish().unwrap();
    (outcome, revoked_devices, unmapped_legacy)
}

async fn start_managed_node(
    root: &Path,
) -> (u16, Vec<u8>, PathBuf, tokio::sync::oneshot::Sender<()>) {
    fs::create_dir(root).unwrap();
    #[cfg(unix)]
    common::protect(root, 0o700);
    {
        let store = ManagedStore::open(root).unwrap();
        for (space_id, job_id) in [(SPACE_A, [3; 16]), (SPACE_B, [4; 16])] {
            store
                .stage(StageRequest {
                    space_id,
                    epoch: 1,
                    job_id,
                    limits: LIMITS,
                })
                .unwrap();
        }
    }
    let assignments = Assignments::default();
    for space_id in [SPACE_A, SPACE_B] {
        assignments.set(
            space_id,
            Assignment {
                epoch: 1,
                lease_until: now().unwrap() + 600_000,
                limits: LIMITS,
                history_days: 0,
            },
        );
    }
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let authority = KeyPair::generate().unwrap();
    let ca_cert = ca.self_signed(&authority).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    leaf.extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let cert = leaf
        .signed_by(&leaf_key, &Issuer::new(ca, authority))
        .unwrap();
    let server = Server::bind_public_managed(
        "127.0.0.1:0".parse().unwrap(),
        "localhost",
        Managed {
            store: ManagedStore::open(root).unwrap(),
            issuers: IssuerKeys::new([key(0x11).public_key()]).into(),
            denials: Default::default(),
            assignments,
            node_id: key(1).public_key().fingerprint(),
            boot_id: BOOT,
            auto_bind_devices: true,
        },
        cert.der().to_vec(),
        leaf_key.serialize_der(),
        key(1),
    )
    .await
    .unwrap();
    let admin = admin_pipe_path(root);
    let listener = server.admin().await.unwrap().bind(&admin).unwrap();
    let port = server.address().unwrap().port();
    let (stop, rx) = tokio::sync::oneshot::channel::<()>();
    let (stop_admin, rx_admin) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(listener.run(async move {
        let _ = rx_admin.await;
    }));
    tokio::spawn(server.run(async move {
        let _ = rx.await;
        let _ = stop_admin.send(());
    }));
    (port, ca_cert.der().to_vec(), admin, stop)
}

fn open_desktop(dir: &Path, account: Id, issuer: &PublicKey, ca: &[u8]) -> Profile {
    let mut p = Profile::open_hosted(dir, account).unwrap();
    p.set_plus_issuers(vec![*issuer]);
    p.set_hosted_roots(Some(vec![ca.to_vec()]));
    p
}

fn open_phone(
    dir: &Path,
    account: Id,
    issuer: &PublicKey,
    ca: &[u8],
    ks: Arc<MockKeyStore>,
) -> Profile {
    let mut p = Profile::open_hosted(dir, account).unwrap();
    p.set_plus_issuers(vec![*issuer]);
    p.set_hosted_roots(Some(vec![ca.to_vec()]));
    p.set_hosted_key_store(Some(ks)).unwrap();
    p
}

fn discovered_handle(list: &Value, name: &str) -> String {
    list["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == name)
        .unwrap()["groupId"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[allow(clippy::too_many_arguments)]
async fn enroll_discovered(
    profile: &mut Profile,
    disc_handle: &str,
    channel_id: &str,
    issuer: &SoftwareKey,
    server_key: &PublicKey,
    space: Id,
    endpoint_ref: [u8; 32],
    origin: &str,
) -> (String, Value) {
    let err = profile
        .request(
            Operation::Open,
            &json!({"groupId": disc_handle, "channelId": channel_id}).to_string(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "pass_required");
    let ev = profile.take_events().into_iter().next().unwrap();
    let dev_pub =
        PublicKey::from_sec1(&hex::decode(ev["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    let group_id = ev["groupId"].as_str().unwrap().to_owned();
    let pass = sign_pass(
        issuer,
        server_key,
        space,
        &dev_pub,
        "open",
        None,
        endpoint_ref,
        origin,
    );
    profile.request(Operation::PassSupply, &pass).await.unwrap();
    let opened = profile
        .request(
            Operation::Open,
            &json!({"groupId": disc_handle, "channelId": channel_id}).to_string(),
        )
        .await
        .unwrap();
    (group_id, opened)
}

/// Page through `groups.list` the way the desktop and phone do: answer a
/// `pass_required` with fresh `open` passes and retry that page once. The
/// retry must succeed: one refused Group never fails the whole directory.
async fn list_all(
    profile: &mut Profile,
    issuer: &SoftwareKey,
    server_key: &PublicKey,
    endpoint_ref: [u8; 32],
    origin: &str,
) -> Vec<Value> {
    let mut groups = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let input = cursor
            .as_ref()
            .map_or("{}".to_owned(), |c| json!({"cursor": c}).to_string());
        let page = match profile.request(Operation::List, &input).await {
            Ok(page) => page,
            Err(error) => {
                assert_eq!(error.code(), "pass_required");
                for ev in profile.take_events() {
                    if ev["purpose"] != "open" {
                        continue;
                    }
                    let space: Id = hex::decode(ev["spaceId"].as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap();
                    let device = PublicKey::from_sec1(
                        &hex::decode(ev["devicePublicKey"].as_str().unwrap()).unwrap(),
                    )
                    .unwrap();
                    let pass = sign_pass(
                        issuer,
                        server_key,
                        space,
                        &device,
                        "open",
                        None,
                        endpoint_ref,
                        origin,
                    );
                    profile.request(Operation::PassSupply, &pass).await.unwrap();
                }
                profile.request(Operation::List, &input).await.unwrap()
            }
        };
        groups.extend(page["groups"].as_array().unwrap().iter().cloned());
        match page["next"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    groups
}

fn named<'a>(groups: &'a [Value], name: &str) -> &'a Value {
    groups.iter().find(|g| g["name"] == name).unwrap()
}

/// Enroll a discovered Group by looking at it (`groups.info`), as a phone or
/// desktop does when its Group page opens, without opening a channel.
async fn enroll_by_info(
    profile: &mut Profile,
    disc_handle: &str,
    issuer: &SoftwareKey,
    server_key: &PublicKey,
    space: Id,
    endpoint_ref: [u8; 32],
    origin: &str,
) -> Value {
    let info = json!({"groupId": disc_handle}).to_string();
    let err = profile.request(Operation::Info, &info).await.unwrap_err();
    assert_eq!(err.code(), "pass_required");
    let ev = profile.take_events().into_iter().next().unwrap();
    let device =
        PublicKey::from_sec1(&hex::decode(ev["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    let pass = sign_pass(
        issuer,
        server_key,
        space,
        &device,
        "open",
        None,
        endpoint_ref,
        origin,
    );
    profile.request(Operation::PassSupply, &pass).await.unwrap();
    profile.request(Operation::Info, &info).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_desktops_and_phone_multi_device_e2e() {
    let data = tempfile::tempdir().unwrap();
    let node_root = data.path().join("node");
    let d1_dir = tempfile::tempdir().unwrap();
    let d2_dir = tempfile::tempdir().unwrap();
    let ph_dir = tempfile::tempdir().unwrap();
    let r1_dir = tempfile::tempdir().unwrap();
    let r2_dir = tempfile::tempdir().unwrap();
    // Profiles and the node keep private keys: owner-only, as in production.
    #[cfg(unix)]
    for dir in [&d1_dir, &d2_dir, &ph_dir, &r1_dir, &r2_dir] {
        common::protect(dir.path(), 0o700);
    }

    let (port, ca, admin, stop) = start_managed_node(&node_root).await;
    let issuer = key(0x11);
    let server_key = key(1).public_key();
    let origin = format!("https://localhost:{port}");

    // 1. Desktop 1 creates Group A (Atlas) and Group B (Beacon) and posts m1 in each.
    let mut d1 = open_desktop(d1_dir.path(), [1; 16], &issuer.public_key(), &ca);
    let mut created_groups = Vec::new();
    for (space, op_hex, op_bytes, name) in [
        (SPACE_A, OP_A, OP_A_BYTES, "Atlas"),
        (SPACE_B, OP_B, OP_B_BYTES, "Beacon"),
    ] {
        let req = json!({
            "target": "hosted",
            "opId": op_hex,
            "name": name,
            "displayName": "Ada"
        })
        .to_string();
        let init = d1.request(Operation::Create, &req).await.unwrap();
        let dev1_pub =
            PublicKey::from_sec1(&hex::decode(init["devicePublicKey"].as_str().unwrap()).unwrap())
                .unwrap();
        d1.request(
            Operation::PassSupply,
            &sign_pass(
                &issuer,
                &server_key,
                space,
                &dev1_pub,
                "initialize",
                Some(op_bytes),
                EP_DESKTOP_1,
                &origin,
            ),
        )
        .await
        .unwrap();
        let created = d1.request(Operation::Create, &req).await.unwrap();
        assert_eq!(created["state"], "created");
        let gid = created["groupId"].as_str().unwrap().to_owned();
        let ch = created["channelId"].as_str().unwrap().to_owned();
        d1.request(
            Operation::PassSupply,
            &sign_pass(
                &issuer,
                &server_key,
                space,
                &dev1_pub,
                "open",
                None,
                EP_DESKTOP_1,
                &origin,
            ),
        )
        .await
        .unwrap();
        let info = d1
            .request(Operation::Info, &json!({"groupId": gid}).to_string())
            .await
            .unwrap();
        d1.request(
            Operation::Send,
            &json!({"groupId": gid, "channelId": ch, "clientMessageId": "m1", "text": format!("hello {name}"), "mentions": []})
                .to_string(),
        )
        .await
        .unwrap();
        // Seed Desktop 1's local channel position so its next open participates in read-sync.
        d1.request(
            Operation::Open,
            &json!({"groupId": gid, "channelId": ch}).to_string(),
        )
        .await
        .unwrap();
        created_groups.push((gid, ch, info["myMemberId"].as_str().unwrap().to_owned()));
    }
    let (g1_a, ch_a, member_a) = created_groups[0].clone();
    let (g1_b, ch_b, member_b) = created_groups[1].clone();

    // 2. Desktop 2 and Phone discover both Groups read-only (no keys generated on sync).
    let sync_payload = json!({
        "spaces": [
            {"spaceId": hex::encode(SPACE_A), "state": "active", "epoch": 1, "owned": true, "name": "Atlas"},
            {"spaceId": hex::encode(SPACE_B), "state": "active", "epoch": 1, "owned": true, "name": "Beacon"}
        ],
        "complete": true
    })
    .to_string();
    let ks = Arc::new(MockKeyStore::default());
    {
        let mut d2 = open_desktop(d2_dir.path(), [1; 16], &issuer.public_key(), &ca);
        let mut ph = open_phone(
            ph_dir.path(),
            [1; 16],
            &issuer.public_key(),
            &ca,
            ks.clone(),
        );
        d2.request(Operation::HostedSync, &sync_payload)
            .await
            .unwrap();
        ph.request(Operation::HostedSync, &sync_payload)
            .await
            .unwrap();
    }

    for dir in [d2_dir.path(), ph_dir.path()] {
        let count: i64 = rusqlite::Connection::open(dir.join("client.sqlite"))
            .unwrap()
            .query_row(
                "SELECT count(*) FROM discovered_hosted WHERE secret IS NOT NULL OR key_alias IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0, "sync must not generate or persist device keys");
    }

    let mut d2 = open_desktop(d2_dir.path(), [1; 16], &issuer.public_key(), &ca);
    let mut ph = open_phone(
        ph_dir.path(),
        [1; 16],
        &issuer.public_key(),
        &ca,
        ks.clone(),
    );

    let d2_list = d2.request(Operation::List, "{}").await.unwrap();
    let ph_list = ph.request(Operation::List, "{}").await.unwrap();
    let d2_disc_a = discovered_handle(&d2_list, "Atlas");
    let ph_disc_a = discovered_handle(&ph_list, "Atlas");
    let ph_disc_b = discovered_handle(&ph_list, "Beacon");

    // 3. Desktop 2 and Phone enroll on open as the same member_id.
    let (g2_a, d2_open_a) = enroll_discovered(
        &mut d2,
        &d2_disc_a,
        &ch_a,
        &issuer,
        &server_key,
        SPACE_A,
        EP_DESKTOP_2,
        &origin,
    )
    .await;
    assert_eq!(d2_open_a["messages"][0]["text"], "hello Atlas");
    assert!(
        d2_open_a.get("maxRead").is_none(),
        "first open on new device must not advance shared read state"
    );
    let d2_info = d2
        .request(Operation::Info, &json!({"groupId": g2_a}).to_string())
        .await
        .unwrap();
    assert_eq!(d2_info["myMemberId"], member_a);

    // R1: Beacon stays listed (discovered) after Atlas was enrolled here.
    let d2_groups = list_all(&mut d2, &issuer, &server_key, EP_DESKTOP_2, &origin).await;
    assert_eq!(d2_groups.len(), 2, "{d2_groups:?}");
    assert_eq!(named(&d2_groups, "Atlas")["groupId"], g2_a);
    assert_eq!(named(&d2_groups, "Beacon")["discovered"], true);

    // R7: enrolling Beacon by viewing it starts with its history read here.
    let d2_disc_b = named(&d2_groups, "Beacon")["groupId"]
        .as_str()
        .unwrap()
        .to_owned();
    let d2_info_b = enroll_by_info(
        &mut d2,
        &d2_disc_b,
        &issuer,
        &server_key,
        SPACE_B,
        EP_DESKTOP_2,
        &origin,
    )
    .await;
    assert_eq!(d2_info_b["myMemberId"], member_b);
    assert_eq!(d2_info_b["channels"][0]["unread"], 0, "{d2_info_b}");
    let g2_b = d2_info_b["groupId"].as_str().unwrap().to_owned();

    let (gp_a, ph_open_a) = enroll_discovered(
        &mut ph,
        &ph_disc_a,
        &ch_a,
        &issuer,
        &server_key,
        SPACE_A,
        EP_PHONE,
        &origin,
    )
    .await;
    assert_eq!(ph_open_a["messages"][0]["text"], "hello Atlas");
    let ph_info_a = ph
        .request(Operation::Info, &json!({"groupId": gp_a}).to_string())
        .await
        .unwrap();
    assert_eq!(ph_info_a["myMemberId"], member_a);
    // Phone key must live in MockKeyStore (key_alias set, raw secret NULL).
    drop(ph);
    let (secret_null, ph_alias): (bool, Option<String>) =
        rusqlite::Connection::open(ph_dir.path().join("client.sqlite"))
            .unwrap()
            .query_row(
                "SELECT secret IS NULL, key_alias FROM discovered_hosted WHERE space=?",
                [SPACE_A],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
    let ph_alias = ph_alias.expect("phone key_alias persisted");
    assert!(secret_null);
    let mut ph = open_phone(
        ph_dir.path(),
        [1; 16],
        &issuer.public_key(),
        &ca,
        ks.clone(),
    );
    // Passes live only in memory, so supply a fresh open pass for SPACE_A using the persisted keystore key.
    let ph_pub_a = ks.open(&ph_alias).unwrap().public_key();
    ph.request(
        Operation::PassSupply,
        &sign_pass(
            &issuer,
            &server_key,
            SPACE_A,
            &ph_pub_a,
            "open",
            None,
            EP_PHONE,
            &origin,
        ),
    )
    .await
    .unwrap();

    // R1 after a restart: the enrolled Atlas and the discovered Beacon both list.
    let ph_groups = list_all(&mut ph, &issuer, &server_key, EP_PHONE, &origin).await;
    assert_eq!(ph_groups.len(), 2, "{ph_groups:?}");
    assert_eq!(named(&ph_groups, "Atlas")["groupId"], gp_a);
    assert_eq!(named(&ph_groups, "Beacon")["discovered"], true);

    let (gp_b, ph_open_b) = enroll_discovered(
        &mut ph,
        &ph_disc_b,
        &ch_b,
        &issuer,
        &server_key,
        SPACE_B,
        EP_PHONE,
        &origin,
    )
    .await;
    assert_eq!(ph_open_b["messages"][0]["text"], "hello Beacon");
    let ph_info_b = ph
        .request(Operation::Info, &json!({"groupId": gp_b}).to_string())
        .await
        .unwrap();
    assert_eq!(ph_info_b["myMemberId"], member_b);

    // 4. Desktop 2 posts; Desktop 1 and Phone observe it. Read state syncs on subsequent open.
    d2.request(
        Operation::Send,
        &json!({"groupId": g2_a, "channelId": ch_a, "clientMessageId": "m2", "text": "hello from d2", "mentions": []})
            .to_string(),
    )
    .await
    .unwrap();
    let d2_reopen = d2
        .request(
            Operation::Open,
            &json!({"groupId": g2_a, "channelId": ch_a}).to_string(),
        )
        .await
        .unwrap();
    assert_eq!(d2_reopen["maxRead"], "2");
    let d1_open = d1
        .request(
            Operation::Open,
            &json!({"groupId": g1_a, "channelId": ch_a}).to_string(),
        )
        .await
        .unwrap();
    assert_eq!(d1_open["messages"].as_array().unwrap().len(), 2);
    assert_eq!(d1_open["messages"][1]["text"], "hello from d2");
    assert_eq!(d1_open["maxRead"], "2");
    let ph_reopen = ph
        .request(
            Operation::Open,
            &json!({"groupId": gp_a, "channelId": ch_a}).to_string(),
        )
        .await
        .unwrap();
    assert_eq!(ph_reopen["messages"][1]["text"], "hello from d2");
    assert_eq!(ph_reopen["maxRead"], "2");

    // R7: a new message in Beacon from Desktop 1 is the member's own, so it
    // is not unread on Desktop 2, and Desktop 2's baseline never moved the
    // member's shared read position.
    d1.request(
        Operation::Send,
        &json!({"groupId": g1_b, "channelId": ch_b, "clientMessageId": "m-b2", "text": "beacon news", "mentions": []})
            .to_string(),
    )
    .await
    .unwrap();
    let d2_groups = list_all(&mut d2, &issuer, &server_key, EP_DESKTOP_2, &origin).await;
    let beacon = named(&d2_groups, "Beacon");
    assert_eq!(beacon["groupId"], g2_b);
    assert_eq!(beacon["channels"][0]["unread"], 0, "{beacon}");
    let d1_info_b = d1
        .request(Operation::Info, &json!({"groupId": g1_b}).to_string())
        .await
        .unwrap();
    assert!(
        d1_info_b["channels"][0].get("maxRead").is_none(),
        "{d1_info_b}"
    );

    // 5. Revoking Desktop 2 via the admin pipe cuts only Desktop 2 off; Desktop 1 and Phone keep working.
    let (outcome_d2, revoked_d2, unmapped_d2) =
        admin_revoke_endpoint(&admin, SPACE_A, EP_DESKTOP_2).await;
    assert_eq!(outcome_d2, "revoked");
    assert_eq!(revoked_d2, 1);
    assert_eq!(unmapped_d2, 0);
    assert!(d2
        .request(Operation::Info, &json!({"groupId": g2_a}).to_string())
        .await
        .is_err());
    assert!(d2
        .request(
            Operation::Send,
            &json!({"groupId": g2_a, "channelId": ch_a, "clientMessageId": "m-dead", "text": "blocked", "mentions": []})
                .to_string(),
        )
        .await
        .is_err());
    d1.request(
        Operation::Send,
        &json!({"groupId": g1_a, "channelId": ch_a, "clientMessageId": "m3", "text": "d1 still alive", "mentions": []})
            .to_string(),
    )
    .await
    .unwrap();
    ph.request(
        Operation::Send,
        &json!({"groupId": gp_a, "channelId": ch_a, "clientMessageId": "m4", "text": "phone still alive", "mentions": []})
            .to_string(),
    )
    .await
    .unwrap();

    // R4: Desktop 2's directory still loads. Atlas, which refuses it, shows
    // as discovered; Beacon keeps working.
    let d2_groups = list_all(&mut d2, &issuer, &server_key, EP_DESKTOP_2, &origin).await;
    assert_eq!(d2_groups.len(), 2, "{d2_groups:?}");
    assert_eq!(named(&d2_groups, "Atlas")["discovered"], true);
    assert_eq!(named(&d2_groups, "Beacon")["groupId"], g2_b);

    // 6. Unlinking Phone via the admin pipe cuts it off across BOTH Groups; Desktop 1 keeps working in both.
    let (_, rev_ph_a, _) = admin_revoke_endpoint(&admin, SPACE_A, EP_PHONE).await;
    let (_, rev_ph_b, _) = admin_revoke_endpoint(&admin, SPACE_B, EP_PHONE).await;
    assert_eq!(rev_ph_a, 1);
    assert_eq!(rev_ph_b, 1);
    assert!(ph
        .request(Operation::Info, &json!({"groupId": gp_a}).to_string())
        .await
        .is_err());
    assert!(ph
        .request(Operation::Info, &json!({"groupId": gp_b}).to_string())
        .await
        .is_err());
    d1.request(Operation::Info, &json!({"groupId": g1_a}).to_string())
        .await
        .unwrap();
    d1.request(Operation::Info, &json!({"groupId": g1_b}).to_string())
        .await
        .unwrap();

    // 7. Reinstall with a fresh key reusing an active or revoked endpoint_ref is refused.
    for (dir, ep) in [(r1_dir.path(), EP_DESKTOP_1), (r2_dir.path(), EP_DESKTOP_2)] {
        let mut reinstall = open_desktop(dir, [1; 16], &issuer.public_key(), &ca);
        reinstall
            .request(Operation::HostedSync, &sync_payload)
            .await
            .unwrap();
        let list = reinstall.request(Operation::List, "{}").await.unwrap();
        let disc_a = discovered_handle(&list, "Atlas");
        let err = reinstall
            .request(
                Operation::Open,
                &json!({"groupId": disc_a, "channelId": ch_a}).to_string(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "pass_required");
        let ev = reinstall.take_events().into_iter().next().unwrap();
        let fresh_pub =
            PublicKey::from_sec1(&hex::decode(ev["devicePublicKey"].as_str().unwrap()).unwrap())
                .unwrap();
        reinstall
            .request(
                Operation::PassSupply,
                &sign_pass(
                    &issuer,
                    &server_key,
                    SPACE_A,
                    &fresh_pub,
                    "open",
                    None,
                    ep,
                    &origin,
                ),
            )
            .await
            .unwrap();
        // Refused: one more pass is asked for, then the refusal is final.
        let open_a = json!({"groupId": disc_a, "channelId": ch_a}).to_string();
        let first = reinstall
            .request(Operation::Open, &open_a)
            .await
            .unwrap_err();
        assert_eq!(first.code(), "pass_required");
        assert_eq!(reinstall.take_events().len(), 1);
        let pass = sign_pass(
            &issuer,
            &server_key,
            SPACE_A,
            &fresh_pub,
            "open",
            None,
            ep,
            &origin,
        );
        reinstall
            .request(Operation::PassSupply, &pass)
            .await
            .unwrap();
        let last = reinstall
            .request(Operation::Open, &open_a)
            .await
            .unwrap_err();
        assert_eq!(
            last.code(),
            "access_denied",
            "reinstall reusing an already-bound or revoked endpoint_ref is refused"
        );
        assert!(reinstall.take_events().is_empty());
    }

    let _ = stop.send(());
}
