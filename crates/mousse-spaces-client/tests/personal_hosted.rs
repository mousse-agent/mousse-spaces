//! D7 on a Plus-hosted Group with a keeper: a personal add that completes.
//! Its own test binary, because the test keeper turns the private gate on
//! for the whole process (`mousse_spaces::test_keeper`), which no other
//! hosted test expects.
mod common;

use common::key;
#[cfg(unix)]
use common::protect;
use mousse_spaces::{test_keeper, Assignment, Assignments, Managed, Server};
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
    fs,
    io::{Read, Write},
    path::Path,
    process::{Child, Stdio},
};

const SPACE: Id = [0x5a; 16];
const OP: &str = "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c";
const BOOT: Id = [0xb0; 16];
const LIMITS: GroupLimits = GroupLimits {
    version: 2,
    max_people: 10,
    max_bytes: 1 << 20,
    read_only: false,
};

struct Pipe(Child, u32);
impl Pipe {
    fn start(dir: &Path) -> Self {
        let child = std::process::Command::new(env!("CARGO_BIN_EXE_mousse-spaces-client"))
            .arg("stdio")
            .current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Self(child, 0)
    }
    fn frame(&mut self) -> Value {
        let reader = self.0.stdout.as_mut().unwrap();
        let mut header = [0; 4];
        reader.read_exact(&mut header).unwrap();
        let len = u32::from_be_bytes(header) as usize;
        let mut data = vec![0; len];
        reader.read_exact(&mut data).unwrap();
        assert_eq!(data[0], 1);
        serde_json::from_slice(&data[1..]).unwrap()
    }
    fn call(&mut self, op: &str, input: &Value) -> Value {
        self.1 += 1;
        let data = serde_json::to_vec(&json!({"id":self.1,"op":op,"input":input})).unwrap();
        let out = self.0.stdin.as_mut().unwrap();
        out.write_all(&((data.len() + 1) as u32).to_be_bytes())
            .unwrap();
        out.write_all(&[1]).unwrap();
        out.write_all(&data).unwrap();
        out.flush().unwrap();
        loop {
            let frame = self.frame();
            if frame.get("ev").is_some() {
                continue;
            }
            assert_eq!(frame["re"], self.1);
            return frame;
        }
    }
}

fn pass(issuer: &SoftwareKey, device: &PublicKey, purpose: &str, lifetime: u64) -> (String, u64) {
    let issued = now().unwrap();
    let claims = SpacePass {
        issuer_key_id: issuer_key_id(&issuer.public_key()),
        pass_id: spaces_client::random().unwrap(),
        space_id: SPACE,
        node_id: key(1).public_key().fingerprint(),
        epoch: 1,
        person_ref: [7; 32],
        device_key_hash: device.fingerprint(),
        purpose: purpose.into(),
        issued_at: issued,
        expires: issued + lifetime,
        mode: Mode::Full,
        limits: PassLimits {
            members: LIMITS.max_people,
            storage_bytes: LIMITS.max_bytes,
            history_days: 0,
        },
        policy_version: LIMITS.version,
        creation_op_id: (purpose == "initialize").then_some([0x0c; 16]),
        endpoint_ref: [0xe0; 32],
        boot_id: BOOT,
        invite_id: None,
        bot_key_hash: (purpose == "bot").then_some(device.fingerprint()),
    };
    let raw = SignedEnvelope::sign(claims.encode(), issuer).encode();
    (hex::encode(raw), claims.expires)
}

async fn node(root: &Path) -> (u16, Vec<u8>, tokio::sync::oneshot::Sender<()>) {
    fs::create_dir(root).unwrap();
    #[cfg(unix)]
    protect(root, 0o700);
    ManagedStore::open(root)
        .unwrap()
        .stage(StageRequest {
            space_id: SPACE,
            epoch: 1,
            job_id: [3; 16],
            limits: LIMITS,
        })
        .unwrap();
    let assignments = Assignments::default();
    assignments.set(
        SPACE,
        Assignment {
            epoch: 1,
            lease_until: now().unwrap() + 600_000,
            limits: LIMITS,
            history_days: 0,
        },
    );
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
            auto_bind_devices: false,
        },
        cert.der().to_vec(),
        leaf_key.serialize_der(),
        key(1),
    )
    .await
    .unwrap();
    let port = server.address().unwrap().port();
    let (stop, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = server
            .run(async move {
                let _ = rx.await;
            })
            .await;
    });
    (port, ca_cert.der().to_vec(), stop)
}

/// A hosted Group with a keeper: the personal bot is registered hidden, its
/// sealed owner record holds, the owner's approval turns it on, and exactly
/// one personal bot is visible, once, with the same receipt on retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs verified role joins: the policy source (stage4-policy5) and the witness's fresh head relay (D6 gap 1)"]
async fn a_hosted_personal_add_completes_with_one_visible_bot() {
    test_keeper::enable();
    let data = tempfile::tempdir().unwrap();
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    #[cfg(unix)]
    protect(data.path(), 0o700);
    let (port, hosted_root, stop) = node(&data.path().join("managed")).await;
    fs::write(dir.join("hosted.der"), hosted_root).unwrap();
    let issuer = key(0x11);
    let server_key = hex::encode(key(1).public_key().as_bytes());
    let origin = format!("https://localhost:{port}");
    fs::write(
        dir.join("profile.json"),
        serde_json::to_vec(&json!({
            "version": 1,
            "profileId": hex::encode([0x44; 16]),
            "hostedRoots": "hosted.der",
            "plusIssuers": [hex::encode(issuer.public_key().as_bytes())]
        }))
        .unwrap(),
    )
    .unwrap();
    let mut p = Pipe::start(dir);
    p.call("hello", &json!({"version": 2}));
    let create = json!({"target": "hosted", "opId": OP, "name": "Team", "displayName": "Ada"});
    let reply = p.call("groups.create", &create);
    let device = PublicKey::from_sec1(
        &hex::decode(reply["result"]["devicePublicKey"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let supply = |purpose: &str, pass: &(String, u64)| {
        let mut input = json!({"spaceId": hex::encode(SPACE), "purpose": purpose,
            "origin": origin, "serverKey": server_key, "pass": pass.0, "expires": pass.1});
        if purpose == "initialize" {
            input["creationOpId"] = json!(OP);
        }
        input
    };
    p.call(
        "groups.pass.supply",
        &supply("initialize", &pass(&issuer, &device, "initialize", 120_000)),
    );
    let created = p.call("groups.create", &create)["result"].clone();
    assert_eq!(created["state"], "created", "{created}");
    let group = created["groupId"].as_str().unwrap().to_owned();
    p.call(
        "groups.pass.supply",
        &supply("open", &pass(&issuer, &device, "open", 120_000)),
    );
    let at = json!({"groupId": group});
    let me = p.call("groups.info", &at)["result"]["myMemberId"].clone();
    let me_id: Id = hex::decode(me.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    // The Group's keeper and witness, from the genesis of the hosted Space.
    test_keeper::open(SPACE, &device, me_id);

    let listed = p.call("groups.personal.list", &at);
    let roster = listed["result"].clone();
    assert!(roster["snapshotId"].is_string(), "{listed}");
    let add = json!({"groupId": group, "channelId": "05".repeat(16), "mousseBotId": "bot-notes",
        "opId": "add-1", "snapshotId": roster["snapshotId"], "rolesVersion": roster["rolesVersion"],
        "digest": "d".repeat(64),
        "admission": {"owner": me, "name": "Notes", "about": "", "skills": [], "grants": []}});
    let added = p.call("groups.personal.add", &add);
    let bot = added["result"]["botId"].clone();
    assert!(bot.is_string(), "{added}");
    // Exactly one bot, visible, personal, this member's own.
    let info = p.call("groups.info", &at)["result"].clone();
    let bots = info["bots"].as_array().unwrap();
    assert_eq!(bots.len(), 1, "{info}");
    assert_eq!(bots[0]["botId"], bot, "{info}");
    let rights = p.call(
        "groups.rights.read",
        &json!({"groupId": group, "botId": bot}),
    )["result"]
        .clone();
    assert_eq!(
        (rights["personal"].clone(), rights["canEdit"].clone()),
        (json!(true), json!(true)),
        "{rights}"
    );
    // A lost reply: the same opId returns the same receipt and no second bot.
    assert_eq!(p.call("groups.personal.add", &add)["result"]["botId"], bot);
    let status = json!({"groupId": group, "opId": "add-1", "digest": "d".repeat(64)});
    let s = p.call("groups.personal.status", &status)["result"].clone();
    assert_eq!(
        (s["state"].clone(), s["botId"].clone()),
        (json!("committed"), bot.clone())
    );
    assert_eq!(
        p.call("groups.personal.list", &at)["result"]["joined"],
        json!(["bot-notes"])
    );
    // Another add for the same bot is refused: one final admission.
    let listed = p.call("groups.personal.list", &at)["result"].clone();
    let mut again = add.clone();
    again["opId"] = json!("add-2");
    again["snapshotId"] = listed["snapshotId"].clone();
    again["rolesVersion"] = listed["rolesVersion"].clone();
    assert_eq!(
        p.call("groups.personal.add", &again)["error"],
        "not_available"
    );
    assert_eq!(
        p.call("groups.info", &at)["result"]["bots"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    drop(p);
    let _ = stop.send(());
}
