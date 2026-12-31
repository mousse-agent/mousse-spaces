//! A fake Mousse Plus parent drives a hosted Group through the desktop child:
//! create, open, send and pass renewal against a local managed node.
mod common;
// Stage 4 features on a Plus-hosted Group, sharing the helpers below.
#[path = "hosted/plus_cov.rs"]
mod plus_cov;

#[cfg(unix)]
use common::protect;
use common::{key, serve};
use mousse_spaces::{Assignment, Assignments, Managed, Server};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use serde_json::{json, Value};
use spaces_client::{now, Trust};
use spaces_core::{
    pass::{issuer_key_id, IssuerKeys, Mode, PassLimits, SignedEnvelope, SpacePass},
    Id, PublicKey,
};
use spaces_store::{GroupLimits, ManagedStore, Service, SoftwareKey, StageRequest};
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
        // No store of this binary is locked while the child may hold a copy.
        let starting = spaces_store::starting_children();
        let child = std::process::Command::new(env!("CARGO_BIN_EXE_mousse-spaces-client"))
            .arg("stdio")
            .current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(starting);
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
    /// The events written before the reply, then the reply.
    fn call(&mut self, op: &str, input: &Value) -> (Vec<Value>, Value) {
        self.1 += 1;
        let data = serde_json::to_vec(&json!({"id":self.1,"op":op,"input":input})).unwrap();
        let out = self.0.stdin.as_mut().unwrap();
        out.write_all(&((data.len() + 1) as u32).to_be_bytes())
            .unwrap();
        out.write_all(&[1]).unwrap();
        out.write_all(&data).unwrap();
        out.flush().unwrap();
        let mut events = Vec::new();
        loop {
            let frame = self.frame();
            if frame.get("ev").is_some() {
                events.push(frame);
                continue;
            }
            assert_eq!(frame["re"], self.1);
            return (events, frame);
        }
    }
    fn finish(self) {
        let output = self.0.wait_with_output().unwrap();
        assert!(output.stderr.is_empty() && output.stdout.is_empty());
    }
}

/// What Plus signs for a device (times in Unix milliseconds).
fn pass(issuer: &SoftwareKey, device: &PublicKey, purpose: &str, lifetime: u64) -> (String, u64) {
    pass_on(issuer, &key(1).public_key(), 1, device, purpose, lifetime)
}

/// A pass naming `node` (by its signing key) at `epoch`.
fn pass_on(
    issuer: &SoftwareKey,
    node: &PublicKey,
    epoch: u64,
    device: &PublicKey,
    purpose: &str,
    lifetime: u64,
) -> (String, u64) {
    sign(
        issuer,
        claims(issuer, node, epoch, device, purpose, lifetime),
    )
}

fn sign(issuer: &SoftwareKey, pass: SpacePass) -> (String, u64) {
    let raw = SignedEnvelope::sign(pass.encode(), issuer).encode();
    (hex::encode(raw), pass.expires)
}

fn claims(
    issuer: &SoftwareKey,
    node: &PublicKey,
    epoch: u64,
    device: &PublicKey,
    purpose: &str,
    lifetime: u64,
) -> SpacePass {
    let issued = now().unwrap();
    let expires = issued + lifetime;
    SpacePass {
        issuer_key_id: issuer_key_id(&issuer.public_key()),
        pass_id: spaces_client::random().unwrap(),
        space_id: SPACE,
        node_id: node.fingerprint(),
        epoch,
        person_ref: [7; 32],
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
        creation_op_id: (purpose == "initialize").then_some([0x0c; 16]),
        endpoint_ref: [0xe0; 32],
        boot_id: BOOT,
        invite_id: None,
        bot_key_hash: (purpose == "bot").then_some(device.fingerprint()),
    }
}

/// A managed node named `localhost`, trusted through a private root.
async fn node(root: &Path) -> (u16, Vec<u8>, tokio::sync::oneshot::Sender<()>) {
    node_of(root, SPACE).await
}

/// A node that serves this Space.
async fn node_of(root: &Path, space: Id) -> (u16, Vec<u8>, tokio::sync::oneshot::Sender<()>) {
    stage_node(root, space);
    let (port, ca, stop, _) = serve_node(root, space).await;
    (port, ca, stop)
}

/// Creates a node's store with `space` staged in it.
fn stage_node(root: &Path, space: Id) {
    fs::create_dir(root).unwrap();
    #[cfg(unix)]
    protect(root, 0o700);
    ManagedStore::open(root)
        .unwrap()
        .stage(StageRequest {
            space_id: space,
            epoch: 1,
            job_id: [3; 16],
            limits: LIMITS,
        })
        .unwrap();
}

/// Serves a staged store. The task ends once the node has stopped and let go
/// of the store, so another node can open it.
async fn serve_node(
    root: &Path,
    space: Id,
) -> (
    u16,
    Vec<u8>,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let assignments = Assignments::default();
    assignments.set(
        space,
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
        },
        cert.der().to_vec(),
        leaf_key.serialize_der(),
        key(1),
    )
    .await
    .unwrap();
    let port = server.address().unwrap().port();
    // The owner-only admin endpoint, as the supervisor uses it; it stops
    // with the node. [`admin_of`] finds it by the store's root.
    let n: [u8; 8] = spaces_client::random().unwrap();
    let admin: std::path::PathBuf = if cfg!(windows) {
        format!(r"\\.\pipe\mousse-spaces-hosted-{}", hex::encode(n)).into()
    } else {
        root.parent()
            .unwrap()
            .join(format!("admin-{}.sock", hex::encode(n)))
    };
    let listener = server.admin().await.unwrap().bind(&admin).unwrap();
    ADMINS.lock().unwrap().push((root.to_owned(), admin));
    let (stop_admin, admin_rx) = tokio::sync::oneshot::channel::<()>();
    let admin_task = tokio::spawn(listener.run(async move {
        let _ = admin_rx.await;
    }));
    let (stop, rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = server
            .run(async move {
                let _ = rx.await;
            })
            .await;
        let _ = stop_admin.send(());
        let _ = admin_task.await;
    });
    (port, ca_cert.der().to_vec(), stop, task)
}

/// The admin endpoint of each node served, by its store root.
static ADMINS: std::sync::Mutex<Vec<(std::path::PathBuf, std::path::PathBuf)>> =
    std::sync::Mutex::new(Vec::new());

/// The admin endpoint of the node last served from `root`.
fn admin_of(root: &Path) -> std::path::PathBuf {
    ADMINS
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|(r, _)| r == root)
        .unwrap()
        .1
        .clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_group_create_open_send_and_renew() {
    let data = tempfile::tempdir().unwrap();
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    // The profile keeps one private Group too; hosted Groups sit beside it.
    let mut store = Service::open(data.path().join("private")).unwrap_or_else(|_| {
        fs::create_dir(data.path().join("private")).unwrap();
        Service::open(data.path().join("private")).unwrap()
    });
    let private = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (e, stop_private, _) = serve(store).await;
    let keyfile = dir.join(format!("{}.key", hex::encode(private.group)));
    fs::write(&keyfile, [3; 32]).unwrap();
    #[cfg(unix)]
    protect(&keyfile, 0o600);
    let Trust::Pinned { ca, spki } = &e.trust else {
        unreachable!()
    };
    fs::write(dir.join("ca.der"), ca).unwrap();
    let (port, hosted_root, stop_node) = node(&data.path().join("managed")).await;
    fs::write(dir.join("hosted.der"), hosted_root).unwrap();
    fs::write(
        dir.join("profile.json"),
        serde_json::to_vec(&json!({
            "version":1,"profileId":hex::encode([9;16]),"address":e.address.to_string(),
            "serverKey":hex::encode(e.server.as_bytes()),"spki":hex::encode(spki),
            "groups":[hex::encode(private.group)],"hostedRoots":"hosted.der",
            "plusIssuers":[hex::encode(key(0x11).public_key().as_bytes())]
        }))
        .unwrap(),
    )
    .unwrap();
    let issuer = key(0x11);
    let origin = format!("https://localhost:{port}");
    let server_key = hex::encode(key(1).public_key().as_bytes());
    let supply = |purpose: &str, pass: &(String, u64)| {
        let mut input = json!({"spaceId":hex::encode(SPACE),"purpose":purpose,
            "origin":origin,"serverKey":server_key,"pass":pass.0,"expires":pass.1});
        if purpose == "initialize" {
            input["creationOpId"] = json!(OP);
        }
        input
    };

    let create = json!({"target":"hosted","opId":OP,"name":"Team","displayName":"Ada"});
    let mut p = Pipe::start(dir);
    p.call("hello", &json!({"version":2}));
    // First call: a device key is journaled and the parent is asked for an
    // initialize pass. Nothing about the key but its public half leaves.
    let (events, reply) = p.call("groups.create", &create);
    assert_eq!(
        events,
        [json!({"ev":"pass.needed","purpose":"initialize","creationOpId":OP})]
    );
    let reserving = &reply["result"];
    assert_eq!(reserving["state"], "reserving");
    let device_hex = reserving["devicePublicKey"].as_str().unwrap().to_owned();
    let device = PublicKey::from_sec1(&hex::decode(&device_hex).unwrap()).unwrap();
    assert_eq!(
        p.call("groups.create.status", &json!({"opId":OP})).1["result"],
        *reserving
    );
    // A changed request cannot reuse the operation.
    let mut changed = create.clone();
    changed["name"] = json!("Other");
    assert_eq!(p.call("groups.create", &changed).1["error"], "id_conflict");

    // An expired pass is refused at supply time.
    let mut stale = supply("initialize", &pass(&issuer, &device, "initialize", 60_000));
    stale["expires"] = json!(now().unwrap() - 1);
    assert_eq!(
        p.call("groups.pass.supply", &stale).1["error"],
        "pass_expired"
    );
    // The child checks the Plus signature, the device and the node itself:
    // a parent alone cannot point it at another server.
    let forged = pass(&key(0x22), &device, "initialize", 120_000);
    assert_eq!(
        p.call("groups.pass.supply", &supply("initialize", &forged))
            .1["error"],
        "pass_invalid"
    );
    let stranger = pass(&issuer, &key(0x66).public_key(), "initialize", 120_000);
    assert_eq!(
        p.call("groups.pass.supply", &supply("initialize", &stranger))
            .1["error"],
        "pass_invalid"
    );
    let elsewhere = pass_on(
        &issuer,
        &key(0x55).public_key(),
        1,
        &device,
        "initialize",
        120_000,
    );
    assert_eq!(
        p.call("groups.pass.supply", &supply("initialize", &elsewhere))
            .1["error"],
        "trust_failed"
    );
    let mut swapped = supply("initialize", &elsewhere);
    swapped["serverKey"] = json!(hex::encode(key(0x55).public_key().as_bytes()));
    p.call("groups.pass.supply", &swapped);
    // The node proves key(1), not the key the pass names, so nothing is sent.
    let (_, reply) = p.call("groups.create", &create);
    assert_eq!(reply["error"], "trust_failed");
    // A connection cut during the TLS handshake says nothing about the node.
    // The create can be tried again, and it succeeds below.
    let cut = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut interrupted = supply("initialize", &pass(&issuer, &device, "initialize", 120_000));
    interrupted["origin"] = json!(format!(
        "https://localhost:{}",
        cut.local_addr().unwrap().port()
    ));
    p.call("groups.pass.supply", &interrupted);
    let dropped = std::thread::spawn(move || {
        let (mut stream, _) = cut.accept().unwrap();
        let mut record = [0; 5];
        stream.read_exact(&mut record).unwrap();
        let len = usize::from(u16::from_be_bytes([record[3], record[4]]));
        stream.read_exact(&mut vec![0; len]).unwrap();
    });
    let (events, reply) = p.call("groups.create", &create);
    dropped.join().unwrap();
    assert!(events.is_empty());
    assert_eq!(reply["error"], "unavailable");
    // The node refuses the pass (stale epoch) after it was sent. That answer
    // is not proof the Space was never initialized (a commit can precede a
    // failed reply), so the child recovers through an open pass and the
    // owner check, never by asking for another initialize pass alone.
    let refused = pass_on(
        &issuer,
        &key(1).public_key(),
        2,
        &device,
        "initialize",
        120_000,
    );
    p.call("groups.pass.supply", &supply("initialize", &refused));
    let (events, reply) = p.call("groups.create", &create);
    assert_eq!(reply["error"], "pass_required");
    assert_eq!(
        events,
        [
            json!({"ev":"pass.needed","purpose":"open","creationOpId":OP,
            "spaceId":hex::encode(SPACE)})
        ]
    );
    // Plus still issues initialize while the Space is not active; that works.

    let init = pass(&issuer, &device, "initialize", 120_000);
    let (events, reply) = p.call("groups.pass.supply", &supply("initialize", &init));
    assert!(events.is_empty());
    assert_eq!(reply["result"], json!({}));
    let (events, reply) = p.call("groups.create", &create);
    assert!(events.is_empty());
    let created = reply["result"].clone();
    assert_eq!(created["state"], "created");
    assert_eq!(created["spaceId"], hex::encode(SPACE));
    // A lost reply: retrying and reading status return the same Group.
    assert_eq!(p.call("groups.create", &create).1["result"], created);
    assert_eq!(
        p.call("groups.create.status", &json!({"opId":OP})).1["result"],
        created
    );
    let group = created["groupId"].as_str().unwrap().to_owned();
    let channel = created["channelId"].as_str().unwrap().to_owned();
    let open = json!({"groupId":group,"channelId":channel});

    // No open pass yet: the child asks for one instead of guessing.
    let (events, reply) = p.call("groups.open", &open);
    assert_eq!(reply["error"], "pass_required");
    let need = json!({"ev":"pass.needed","purpose":"open","groupId":group,
        "spaceId":hex::encode(SPACE)});
    assert_eq!(events, std::slice::from_ref(&need));
    // A pass for an unknown Space is refused.
    let mut elsewhere = supply("open", &pass(&issuer, &device, "open", 120_000));
    elsewhere["spaceId"] = json!(hex::encode([0x77; 16]));
    assert_eq!(
        p.call("groups.pass.supply", &elsewhere).1["error"],
        "access_denied"
    );

    // A pass close to expiry still works once, and asks for renewal.
    let short = pass(&issuer, &device, "open", 30_000);
    p.call("groups.pass.supply", &supply("open", &short));
    let (events, reply) = p.call("groups.open", &open);
    assert_eq!(reply["result"]["messages"], json!([]));
    assert_eq!(events, std::slice::from_ref(&need));
    let send = json!({"groupId":group,"channelId":channel,"clientMessageId":"m-1",
        "text":"hello hosted","mentions":[]});
    let (events, reply) = p.call("groups.send", &send);
    assert_eq!(reply["result"]["sequence"], "1", "{reply}");
    assert_eq!(events, std::slice::from_ref(&need));

    // Renewed: no more requests.
    let renewed = pass(&issuer, &device, "open", 120_000);
    p.call("groups.pass.supply", &supply("open", &renewed));
    let (events, reply) = p.call("groups.open", &json!({"groupId":group,"channelId":channel}));
    assert!(events.is_empty());
    assert_eq!(reply["result"]["head"], "1");
    let (events, reply) = p.call("groups.info", &json!({"groupId":group}));
    assert!(events.is_empty());
    assert_eq!(reply["result"]["name"], "Team");

    // The profile's private loopback endpoint cannot replace the hosted
    // destination, even on a profile with both kinds of Group.
    let expires = now().unwrap() + 60_000;
    let issue = json!({"groupId":group,"opId":"mixed-invite","action":"invite.issue",
        "purpose":"member","expires":expires});
    let (_, reply) = p.call("groups.invite", &issue);
    let locator = reply["result"]["locator"].as_str().unwrap();
    assert_eq!(
        mousse_spaces_client::preview_hosted_join(locator).unwrap(),
        json!({"kind":"managed","expires":expires})
    );

    // A pass the node refuses is forgotten and requested again.
    let forged = pass(&key(0x22), &device, "open", 120_000);
    assert_eq!(
        p.call("groups.pass.supply", &supply("open", &forged)).1["error"],
        "pass_invalid"
    );
    let wrong = pass_on(&issuer, &key(1).public_key(), 2, &device, "open", 120_000);
    p.call("groups.pass.supply", &supply("open", &wrong));
    let (events, reply) = p.call("groups.info", &json!({"groupId":group}));
    assert_eq!(reply["error"], "pass_required");
    assert_eq!(events, std::slice::from_ref(&need));
    drop(p.0.stdin.take());
    p.finish();

    // After a restart the Group is still enrolled; passes are memory only.
    let mut p = Pipe::start(dir);
    p.call("hello", &json!({"version":2}));
    let (events, reply) = p.call("groups.open", &open);
    assert_eq!(reply["error"], "pass_required");
    assert_eq!(events, [need]);
    p.call("groups.pass.supply", &supply("open", &renewed));
    let (events, reply) = p.call(
        "groups.history",
        &json!({"groupId":group,"channelId":channel,"before":"2"}),
    );
    assert!(events.is_empty());
    assert_eq!(reply["result"]["messages"][0]["text"], "hello hosted");
    drop(p.0.stdin.take());
    p.finish();

    // The node committed initialize but the child stopped before recording
    // it. Recovery opens the Space with an open pass and checks ownership.
    {
        let db = rusqlite::Connection::open(dir.join("client.sqlite")).unwrap();
        db.execute(
            "UPDATE hosted SET owner=NULL,general=NULL,state='initializing'",
            [],
        )
        .unwrap();
    }
    let mut p = Pipe::start(dir);
    p.call("hello", &json!({"version":2}));
    let (events, reply) = p.call("groups.create", &create);
    assert_eq!(reply["result"]["state"], "reserving");
    assert_eq!(
        events,
        [
            json!({"ev":"pass.needed","purpose":"open","creationOpId":OP,
            "spaceId":hex::encode(SPACE)})
        ]
    );
    p.call("groups.pass.supply", &supply("open", &renewed));
    let (events, reply) = p.call("groups.create", &create);
    assert!(events.is_empty());
    assert_eq!(reply["result"], created);
    drop(p.0.stdin.take());
    p.finish();
    lose_original_reply(dir);
    let mut p = Pipe::start(dir);
    p.call("hello", &json!({"version":2}));
    let wrong = pass(&issuer, &key(0x66).public_key(), "open", 120_000);
    assert!(p
        .call("groups.pass.supply", &supply("open", &wrong))
        .1
        .get("error")
        .is_some());
    let reply = p.call("groups.pass.supply", &supply("open", &renewed)).1;
    assert_eq!(reply["result"], json!({}), "{reply}");
    assert_eq!(p.call("groups.create", &create).1["result"], created);
    drop(p.0.stdin.take());
    p.finish();
    let _ = stop_node.send(());
    let _ = stop_private.send(());
}

// The first desktop journal recorded grp only after receiving the reply.
fn lose_original_reply(dir: &Path) {
    let db = rusqlite::Connection::open(dir.join("client.sqlite")).unwrap();
    db.execute_batch(
        "ALTER TABLE hosted RENAME TO current_hosted;
         CREATE TABLE hosted (
            op_id BLOB PRIMARY KEY CHECK(length(op_id)=16),
            request TEXT NOT NULL, secret BLOB NOT NULL CHECK(length(secret)=32),
            grp BLOB CHECK(length(grp)=16), owner BLOB CHECK(length(owner)=16),
            general BLOB CHECK(length(general)=16),
            state TEXT NOT NULL CHECK(state IN ('reserving','created'))
         ) STRICT;
         INSERT INTO hosted SELECT op_id,request,secret,NULL,NULL,NULL,'reserving' FROM current_hosted;
         DROP TABLE current_hosted;",
    ).unwrap();
}

fn old_journal(dir: &Path) -> rusqlite::Connection {
    let path = dir.join("client.sqlite");
    let db = rusqlite::Connection::open(&path).unwrap();
    #[cfg(unix)]
    protect(&path, 0o600);
    db.execute_batch(
        "CREATE TABLE hosted (
            op_id BLOB PRIMARY KEY CHECK(length(op_id)=16),
            request TEXT NOT NULL,
            secret BLOB NOT NULL CHECK(length(secret)=32),
            grp BLOB CHECK(length(grp)=16),
            owner BLOB CHECK(length(owner)=16),
            general BLOB CHECK(length(general)=16),
            space BLOB CHECK(length(space)=16),
            attempted INTEGER NOT NULL DEFAULT 0,
            state TEXT NOT NULL CHECK(state IN ('reserving','created'))
        ) STRICT;",
    )
    .unwrap();
    db
}

#[test]
fn conflicting_hosted_upgrade_keeps_the_original_journal() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let db = old_journal(dir);
    db.execute(
        "INSERT INTO hosted VALUES
        (?1,'first',?2,NULL,NULL,NULL,?3,1,'reserving'),
        (?4,'second',?2,NULL,NULL,NULL,?3,1,'reserving')",
        rusqlite::params![[1u8; 16], [2u8; 32], [3u8; 16], [4u8; 16]],
    )
    .unwrap();
    drop(db);
    assert!(mousse_spaces_client::Profile::open_hosted(dir, [9; 16]).is_err());
    let db = rusqlite::Connection::open(dir.join("client.sqlite")).unwrap();
    let count: i64 = db
        .query_row("SELECT count(*) FROM hosted WHERE attempted=1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(count, 2);
}

#[test]
fn hosted_upgrade_preserves_attempts_and_completed_groups() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let db = old_journal(dir);
    db.execute(
        "INSERT INTO hosted VALUES
        (?1,'created',?2,?3,?4,?5,?3,1,'created'),
        (?4,'lost',?2,NULL,NULL,NULL,?5,1,'reserving'),
        (?5,'unsent',?2,NULL,NULL,NULL,?5,0,'reserving')",
        rusqlite::params![[1u8; 16], [2u8; 32], [3u8; 16], [4u8; 16], [5u8; 16]],
    )
    .unwrap();
    drop(db);
    for _ in 0..2 {
        drop(mousse_spaces_client::Profile::open_hosted(dir, [9; 16]).unwrap());
    }
    let db = rusqlite::Connection::open(dir.join("client.sqlite")).unwrap();
    let count: i64 = db
        .query_row(
            "SELECT count(*) FROM hosted WHERE secret=?2 AND (
         (op_id=?1 AND state='created' AND space=?3 AND owner=?4 AND general=?5) OR
         (op_id=?4 AND state='initializing' AND space=?5) OR
         (op_id=?5 AND state='reserving' AND space IS NULL))",
            rusqlite::params![[1u8; 16], [2u8; 32], [3u8; 16], [4u8; 16], [5u8; 16]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 3);
}

/// A Group made here, handed over, left and joined again: the row of its
/// creation keeps the old key, and must not stand in for the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hosted_group_left_and_joined_again_opens_with_the_new_key() {
    use mousse_spaces_client::{Operation, Profile};
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let db = || rusqlite::Connection::open(dir.join("client.sqlite")).unwrap();
    let open = || {
        let mut p = Profile::open_hosted(dir, [9; 16]).unwrap();
        p.set_plus_issuers(vec![key(0x11).public_key()]);
        p
    };
    drop(open());
    db().execute(
        "INSERT INTO hosted(op_id,request,secret,space,owner,general,state)
         VALUES(?,'{}',?,?,?,?,'created')",
        rusqlite::params![[0x0cu8; 16], [2u8; 32], SPACE, [3u8; 16], [4u8; 16]],
    )
    .unwrap();
    let asked = |events: Vec<Value>| {
        assert_eq!(events.len(), 1);
        (events[0]["groupId"].clone(), events[0]["spaceId"].clone())
    };
    let mut p = open();
    assert!(p.request(Operation::List, "{}").await.is_err());
    let (old, _) = asked(p.take_events());
    drop(p);
    db().execute(
        "INSERT INTO departures VALUES(?,'leave-1','{}','{}')",
        [old.as_str().unwrap()],
    )
    .unwrap();
    db().execute(
        "INSERT INTO joins(op_id,request,grp,invite,display,secret,state,destination)
         VALUES('again','{}',?,?,'Jo',?,'joined','managed')",
        rusqlite::params![SPACE, [6u8; 16], [5u8; 32]],
    )
    .unwrap();
    for _ in 0..2 {
        let mut p = open();
        let listed = p.request(Operation::List, "{}").await;
        assert_eq!(listed.unwrap_err().code(), "pass_required");
        let (new, space) = asked(p.take_events());
        assert_ne!(new, old);
        assert_eq!(space, hex::encode(SPACE));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_only_profile_and_issuer_refresh() {
    let data = tempfile::tempdir().unwrap();
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    #[cfg(unix)]
    protect(data.path(), 0o700);
    let (port, hosted_root, stop_node) = node(&data.path().join("managed")).await;
    fs::write(dir.join("hosted.der"), hosted_root).unwrap();
    let write = |config: Value| {
        fs::write(
            dir.join("profile.json"),
            serde_json::to_vec(&config).unwrap(),
        )
        .unwrap()
    };
    // Resume the operation and device recorded before initializing was a state.
    old_journal(dir)
        .execute(
            "INSERT INTO hosted(op_id, request, secret, state) VALUES(?,?,?,'reserving')",
            rusqlite::params![
                hex::decode(OP).unwrap(),
                json!({"name":"Team","displayName":"Ada"}).to_string(),
                [7u8; 32]
            ],
        )
        .unwrap();
    // Neither a private server nor Plus issuers: a fresh install, which
    // opens and can trust a server from a link.
    write(json!({"version":1,"profileId":hex::encode([9;16]),"hostedRoots":"hosted.der"}));
    let mut p = Pipe::start(dir);
    assert_eq!(
        p.call("hello", &json!({"version":2})).1["result"]["version"],
        2
    );
    p.finish();
    // Only Plus issuers: valid. The pinned key is not the one signing yet.
    write(
        json!({"version":1,"profileId":hex::encode([9;16]),"hostedRoots":"hosted.der",
        "plusIssuers":[hex::encode(key(0x22).public_key().as_bytes())]}),
    );
    let mut p = Pipe::start(dir);
    let (_, hello) = p.call("hello", &json!({"version":2}));
    assert_eq!(hello["result"]["version"], 2, "{hello}");
    // Everything is advertised, setup included, before any private server
    // is trusted: a cached hello stays right after the first trust.
    let advertised: Vec<&str> = hello["result"]["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    assert_eq!(advertised, mousse_spaces_client::CAPABILITIES.to_vec());
    for op in [
        "groups.protect",
        "groups.connect",
        "groups.confirm",
        "groups.status",
    ] {
        assert!(advertised.contains(&op), "{op}");
    }
    assert_eq!(
        p.call("groups.list", &json!({})).1["result"],
        json!({"groups":[]})
    );
    // Preview parses input even without a private server.
    assert_eq!(
        p.call("groups.join.preview", &json!({"locator":"x"})).1["error"],
        "invalid_request"
    );
    for op in ["groups.bots.prepare", "groups.bots.approve"] {
        assert_eq!(
            p.call(op, &json!({"groupId":"x"})).1["error"],
            "unsupported",
            "{op}"
        );
    }
    let create = json!({"target":"hosted","opId":OP,"name":"Team","displayName":"Ada"});
    let (_, reply) = p.call("groups.create", &create);
    let device_hex = reply["result"]["devicePublicKey"]
        .as_str()
        .unwrap()
        .to_owned();
    let device = PublicKey::from_sec1(&hex::decode(device_hex).unwrap()).unwrap();
    assert_eq!(device, key(7).public_key());
    let issuer = key(0x11);
    let origin = format!("https://localhost:{port}");
    let server_key = hex::encode(key(1).public_key().as_bytes());
    let supply = |purpose: &str, pass: &(String, u64)| {
        let mut input = json!({"spaceId":hex::encode(SPACE),"purpose":purpose,
            "origin":origin,"serverKey":server_key,"pass":pass.0,"expires":pass.1});
        if purpose == "initialize" {
            input["creationOpId"] = json!(OP);
        }
        input
    };
    let init = pass(&issuer, &device, "initialize", 120_000);
    assert_eq!(
        p.call("groups.pass.supply", &supply("initialize", &init)).1["error"],
        "pass_invalid"
    );
    // The parent refreshes the pinned issuers; the next check uses them.
    let set = |keys: Vec<String>, generation: u64| json!({"issuers":keys,"generation":generation});
    let fresh = vec![hex::encode(issuer.public_key().as_bytes())];
    assert_eq!(
        p.call("groups.issuers.set", &set(fresh.clone(), 2)).1["result"],
        json!({"generation":2})
    );
    assert_eq!(
        p.call("groups.issuers.set", &set(vec![], 3)).1["error"],
        "invalid_request"
    );
    let old = vec![hex::encode(key(0x22).public_key().as_bytes())];
    assert_eq!(
        p.call("groups.issuers.set", &set(old.clone(), 1)).1["error"],
        "stale_generation"
    );
    assert_eq!(
        p.call("groups.issuers.set", &set(old, 2)).1["error"],
        "id_conflict"
    );
    assert_eq!(
        p.call("groups.issuers.set", &set(fresh.clone(), 2)).1["result"],
        json!({"generation":2})
    );
    assert_eq!(
        p.call("groups.pass.supply", &supply("initialize", &init)).1["result"],
        json!({})
    );
    // Rotating away from that issuer drops its cached pass: create asks again.
    let other = vec![hex::encode(key(0x22).public_key().as_bytes())];
    p.call("groups.issuers.set", &set(other.clone(), 3));
    let (events, reply) = p.call("groups.create", &create);
    assert_eq!(reply["result"]["state"], "reserving", "{reply}");
    assert_eq!(events[0]["purpose"], "initialize");
    p.call("groups.issuers.set", &set(fresh.clone(), 4));
    assert_eq!(
        p.call("groups.pass.supply", &supply("initialize", &init)).1["result"],
        json!({})
    );
    let reply = p.call("groups.create", &create).1;
    let created = reply["result"].clone();
    assert_eq!(created["state"], "created", "{reply}");
    let group = created["groupId"].as_str().unwrap().to_owned();
    let channel = created["channelId"].as_str().unwrap().to_owned();
    drop(p.0.stdin.take());
    p.finish();

    // After a restart the refreshed issuers and the Group are still there.
    let mut p = Pipe::start(dir);
    let (_, watcher_hello) = p.call("hello", &json!({"version":2}));
    let watcher_caps: Vec<&str> = watcher_hello["result"]["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    assert!(watcher_caps.contains(&"groups.watch"), "{watcher_caps:?}");
    assert!(watcher_caps.contains(&"groups.unwatch"), "{watcher_caps:?}");
    let open = pass(&issuer, &device, "open", 120_000);
    // Watching before a pass is supplied emits pass.needed before pass_required.
    let watch_req = json!({"groupId":group,"channelIds":[channel]});
    let (events, reply) = p.call("groups.watch", &watch_req);
    assert_eq!(reply["error"], "pass_required", "{reply}");
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["ev"], "pass.needed");
    assert_eq!(events[0]["purpose"], "open");
    assert_eq!(events[0]["groupId"], group);
    assert_eq!(
        p.call("groups.pass.supply", &supply("open", &open)).1["result"],
        json!({})
    );
    let send = json!({"groupId":group,"channelId":channel,"clientMessageId":"m-1",
        "text":"hosted only","mentions":[]});
    assert_eq!(p.call("groups.send", &send).1["result"]["sequence"], "1");
    let (_, list) = p.call("groups.list", &json!({}));
    assert_eq!(list["result"]["groups"][0]["groupId"], group);
    let (events, watched) = p.call("groups.watch", &watch_req);
    assert!(events.is_empty(), "{events:?}");
    assert_eq!(watched["result"]["channels"][0]["head"], "1", "{watched}");
    // A verified hosted Group (its local genesis sent by the list above, a
    // live watch, the owner stream offered) offers requests and the owner
    // methods with ownerTools, as a self-hosted one does.
    assert!(
        watcher_caps.contains(&"groups.owner.tools.observe"),
        "{watcher_caps:?}"
    );
    let (_, features) = p.call("groups.features", &json!({"groupId":group}));
    let methods: Vec<&str> = features["result"]["methods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap())
        .collect();
    for m in [
        "groups.requests.list",
        "groups.requests.confirm",
        "groups.owner.requests",
        "groups.owner.journal.read",
        "groups.owner.tools.observe",
    ] {
        assert!(methods.contains(&m), "{m}: {features}");
    }
    assert_eq!(features["result"]["ownerTools"], true, "{features}");
    // Approvals verify from the same local genesis (native approvals context).
    assert!(methods.contains(&"groups.approvals.list"), "{features}");
    let send2 = json!({"groupId":group,"channelId":channel,"clientMessageId":"m-2",
        "text":"live hosted","mentions":[]});
    let (events, sent2) = p.call("groups.send", &send2);
    assert_eq!(sent2["result"]["sequence"], "2");
    let live = events
        .into_iter()
        .find(|e| e["ev"] == "groups.changed")
        .unwrap_or_else(|| p.frame());
    assert_eq!(live["ev"], "groups.changed", "{live}");
    assert_eq!(live["groupId"], group);
    assert_eq!(live["channelId"], channel);
    assert_eq!(live["reason"], "messages");
    assert_eq!(live["messages"][0]["sequence"], "2");
    let (_, unwatched) = p.call("groups.unwatch", &json!({"groupId":group}));
    assert_eq!(unwatched["result"]["unwatched"], true, "{unwatched}");
    let ended = p.frame();
    assert_eq!(ended["reason"], "ended");
    assert_eq!(ended["error"], "unwatched");
    // A hosted invitation must work without a private server. Its preview
    // identifies Plus and contains no private endpoint or invitation ID.
    let expires = now().unwrap() + 3_600_000;
    let issue = json!({"groupId":group,"opId":"invite-1","action":"invite.issue",
        "purpose":"member","expires":expires});
    let (_, issued) = p.call("groups.invite", &issue);
    let invite = &issued["result"];
    assert_eq!(invite["purpose"], "member", "{issued}");
    assert_eq!(p.call("groups.invite", &issue).1["result"], *invite);
    let preview = json!({"locator":invite["locator"]});
    assert_eq!(
        p.call("groups.join.preview", &preview).1["result"],
        json!({"kind":"managed","expires":expires})
    );
    // Before any profile is provisioned the same preview is available
    // through a single bounded stdin request. No invitation goes in argv.
    let empty_dir = tempfile::tempdir().unwrap();
    let starting = spaces_store::starting_children();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_mousse-spaces-client"))
        .arg("preview-hosted-join")
        .current_dir(empty_dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    drop(starting);
    child
        .stdin
        .take()
        .unwrap()
        .write_all(invite["locator"].as_str().unwrap().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        json!({"kind":"managed","expires":expires})
    );
    assert_eq!(fs::read_dir(empty_dir.path()).unwrap().count(), 0);
    hosted_guest(&mut p, dir, &group, invite, port, true);
    hosted_guest(&mut p, dir, &group, invite, port, false);
    // A cached open pass from an issuer no longer pinned is never used.
    p.call("groups.issuers.set", &set(other.clone(), 5));
    let (events, reply) = p.call("groups.send", &send);
    assert_eq!(reply["error"], "pass_required", "{reply}");
    assert_eq!(events[0]["purpose"], "open");
    // The same generation is the same set in any order.
    let both = vec![fresh[0].clone(), other[0].clone()];
    let swapped = vec![other[0].clone(), fresh[0].clone()];
    assert_eq!(
        p.call("groups.issuers.set", &set(both, 6)).1["result"],
        json!({"generation":6})
    );
    assert_eq!(
        p.call("groups.issuers.set", &set(swapped, 6)).1["result"],
        json!({"generation":6})
    );
    drop(p.0.stdin.take());
    p.finish();
    let _ = stop_node.send(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_bot_lifecycle_and_reauth() {
    let data = tempfile::tempdir().unwrap();
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    #[cfg(unix)]
    protect(data.path(), 0o700);
    let (port, hosted_root, stop_node) = node(&data.path().join("managed")).await;
    fs::write(dir.join("hosted.der"), hosted_root).unwrap();
    let issuer = key(0x11);
    let other_issuer = key(0x22);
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
    let (_, hello) = p.call("hello", &json!({"version": 2}));
    let caps: Vec<&str> = hello["result"]["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    for op in [
        "groups.bots.register",
        "groups.bots.remove",
        "groups.bots.list",
        "groups.bots.pending",
        "groups.bots.mentions",
        "groups.bots.reply",
        "groups.bots.reply.status",
    ] {
        assert!(caps.contains(&op), "missing capability {op}");
    }

    // Create a hosted Group.
    let create = json!({"target": "hosted", "opId": OP, "name": "Team", "displayName": "Ada"});
    let (_, reply) = p.call("groups.create", &create);
    let device = PublicKey::from_sec1(
        &hex::decode(reply["result"]["devicePublicKey"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let supply_open = |purpose: &str, pass: &(String, u64)| {
        let mut input = json!({
            "spaceId": hex::encode(SPACE),
            "purpose": purpose,
            "origin": origin,
            "serverKey": server_key,
            "pass": pass.0,
            "expires": pass.1
        });
        if purpose == "initialize" {
            input["creationOpId"] = json!(OP);
        }
        input
    };
    let init = pass(&issuer, &device, "initialize", 120_000);
    assert_eq!(
        p.call("groups.pass.supply", &supply_open("initialize", &init))
            .1["result"],
        json!({})
    );
    let created = p.call("groups.create", &create).1["result"].clone();
    assert_eq!(created["state"], "created", "{created}");
    let group = created["groupId"].as_str().unwrap().to_owned();
    let channel = created["channelId"].as_str().unwrap().to_owned();

    // Supply an open pass so member ops work.
    let open = pass(&issuer, &device, "open", 120_000);
    assert_eq!(
        p.call("groups.pass.supply", &supply_open("open", &open)).1["result"],
        json!({})
    );

    // Register a bot in the hosted Group.
    let (_, info) = p.call("groups.info", &json!({"groupId": group}));
    let rev = info["result"]["revision"].as_str().unwrap().to_owned();
    let (_, reg) = p.call(
        "groups.bots.register",
        &json!({
            "groupId": group,
            "opId": "reg-1",
            "expectedRevision": rev,
            "name": "Helper"
        }),
    );
    let bot_id = reg["result"]["botId"].as_str().unwrap().to_owned();
    let (_, listed) = p.call("groups.bots.list", &json!({"groupId": group}));
    assert_eq!(
        listed["result"]["bots"],
        json!([{"botId": bot_id, "name": "Helper"}])
    );
    let (_, pending) = p.call("groups.bots.pending", &json!({"groupId": group}));
    assert_eq!(pending["result"]["bots"], json!([]));

    // Asking for mentions without a bot pass fails with pass_required and emits pass.needed.
    let (events, reply) = p.call(
        "groups.bots.mentions",
        &json!({"groupId": group, "botId": bot_id}),
    );
    assert_eq!(reply["error"], "pass_required", "{reply}");
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["ev"], "pass.needed");
    assert_eq!(events[0]["purpose"], "bot");
    assert_eq!(events[0]["groupId"], group);
    assert_eq!(events[0]["spaceId"], hex::encode(SPACE));
    let bot_hash_hex = events[0]["botKeyHash"].as_str().unwrap().to_owned();
    let bot_pub_hex = events[0]["botPublicKey"].as_str().unwrap().to_owned();
    let bot_pub = PublicKey::from_sec1(&hex::decode(&bot_pub_hex).unwrap()).unwrap();
    assert_eq!(hex::encode(bot_pub.fingerprint()), bot_hash_hex);

    let supply_bot = |pass: &(String, u64), bot_hash: &str| {
        json!({
            "spaceId": hex::encode(SPACE),
            "purpose": "bot",
            "botKeyHash": bot_hash,
            "origin": origin,
            "serverKey": server_key,
            "pass": pass.0,
            "expires": pass.1
        })
    };

    // Pass supply validation for purpose "bot".
    let short_bot = pass(&issuer, &bot_pub, "bot", 20_000);
    // Missing botKeyHash is invalid_request.
    assert_eq!(
        p.call(
            "groups.pass.supply",
            &json!({
                "spaceId": hex::encode(SPACE),
                "purpose": "bot",
                "origin": origin,
                "serverKey": server_key,
                "pass": short_bot.0,
                "expires": short_bot.1
            })
        )
        .1["error"],
        "invalid_request"
    );
    // botKeyHash with purpose "open" is invalid_request.
    assert_eq!(
        p.call(
            "groups.pass.supply",
            &json!({
                "spaceId": hex::encode(SPACE),
                "purpose": "open",
                "botKeyHash": bot_hash_hex,
                "origin": origin,
                "serverKey": server_key,
                "pass": open.0,
                "expires": open.1
            })
        )
        .1["error"],
        "invalid_request"
    );
    // Forged issuer is pass_invalid.
    let forged = pass(&other_issuer, &bot_pub, "bot", 120_000);
    assert_eq!(
        p.call("groups.pass.supply", &supply_bot(&forged, &bot_hash_hex))
            .1["error"],
        "pass_invalid"
    );
    // Unknown botKeyHash is access_denied.
    let stranger = key(0x77).public_key();
    let stranger_hash = hex::encode(stranger.fingerprint());
    let stranger_pass = pass(&issuer, &stranger, "bot", 120_000);
    assert_eq!(
        p.call(
            "groups.pass.supply",
            &supply_bot(&stranger_pass, &stranger_hash)
        )
        .1["error"],
        "access_denied"
    );

    // Supply a short-lived bot pass (<= RENEW_MS) so first mentions succeeds and asks for renewal.
    assert_eq!(
        p.call("groups.pass.supply", &supply_bot(&short_bot, &bot_hash_hex))
            .1["result"],
        json!({})
    );
    let (events, reply) = p.call(
        "groups.bots.mentions",
        &json!({"groupId": group, "botId": bot_id}),
    );
    assert_eq!(reply["result"]["mentions"], json!([]), "{reply}");
    assert_eq!(events.len(), 1, "expected early renewal event: {events:?}");
    assert_eq!(events[0]["purpose"], "bot");
    assert_eq!(events[0]["botKeyHash"], bot_hash_hex);

    // Supply a fresh 120s bot pass; the next bot op reauths the live BotClient session.
    let fresh_bot = pass(&issuer, &bot_pub, "bot", 120_000);
    assert_eq!(
        p.call("groups.pass.supply", &supply_bot(&fresh_bot, &bot_hash_hex))
            .1["result"],
        json!({})
    );
    // R3: a delayed pass with an earlier expiry must not overwrite the newer one.
    let delayed_bot = pass(&issuer, &bot_pub, "bot", 80_000);
    assert_eq!(
        p.call(
            "groups.pass.supply",
            &supply_bot(&delayed_bot, &bot_hash_hex)
        )
        .1["result"],
        json!({})
    );

    // Read mentions again (triggers reauth on the live session, no renewal event needed).
    let (events, reply) = p.call(
        "groups.bots.mentions",
        &json!({"groupId": group, "botId": bot_id}),
    );
    assert!(events.is_empty(), "unexpected events: {events:?}");
    assert_eq!(reply["result"]["mentions"], json!([]), "{reply}");

    // A reply where nobody asked is denied, as is one before any right.
    let unasked = json!({
        "groupId": group,
        "botId": bot_id,
        "opId": "rep-unasked",
        "channelId": channel,
        "text": "nobody asked",
        "replyTo": "11".repeat(16),
        "version": "0"
    });
    assert_eq!(
        p.call("groups.bots.reply", &unasked).1["error"],
        "access_denied"
    );
    // The owner lets everyone ask the bot, through the signed setting.
    let (_, info) = p.call("groups.info", &json!({"groupId": group}));
    let version: u64 = info["result"]["revision"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let (_, granted) = p.call(
        "groups.rights.save",
        &json!({
            "groupId": group,
            "opId": "grant-1",
            "expectedVersion": version,
            "botId": bot_id,
            "abilities": [{"abilityId": "answer", "version": 1, "to": [{"kind": "everyone"}]}]
        }),
    );
    assert!(granted["result"].is_object(), "{granted}");
    // Ada asks the bot; it answers that mention.
    let (_, asked) = p.call(
        "groups.send",
        &json!({"groupId": group, "channelId": channel, "clientMessageId": "ask-1",
            "text": "Helper, hello", "mentions": [bot_id]}),
    );
    let ask_id = asked["result"]["messageId"].as_str().unwrap().to_owned();
    assert_eq!(asked["result"]["sequence"], "1", "{asked}");
    // Post a bot reply and check its status.
    let (_, replied) = p.call(
        "groups.bots.reply",
        &json!({
            "groupId": group,
            "botId": bot_id,
            "opId": "rep-1",
            "channelId": channel,
            "text": "hi from hosted bot",
            "replyTo": ask_id,
            "version": "0"
        }),
    );
    assert_eq!(replied["result"]["sequence"], "2", "{replied}");
    let (_, status) = p.call(
        "groups.bots.reply.status",
        &json!({"groupId": group, "botId": bot_id, "opId": "rep-1"}),
    );
    assert_eq!(status["result"]["state"], "committed", "{status}");
    let (_, opened) = p.call(
        "groups.open",
        &json!({"groupId": group, "channelId": channel}),
    );
    let texts: Vec<&str> = opened["result"]["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["text"].as_str().unwrap())
        .collect();
    assert!(texts.contains(&"hi from hosted bot"), "{opened}");

    // R2: posting in an admins-only channel returns access_denied (not pass_required),
    // leaves the valid bot pass intact, and cleans up the refused draft.
    let (_, ch_info) = p.call(
        "groups.channels.info",
        &json!({"groupId": group, "channelId": channel}),
    );
    let ch_rev = ch_info["result"]["revision"].as_str().unwrap().to_owned();
    let (_, set_posting) = p.call(
        "groups.channels.posting",
        &json!({
            "groupId": group,
            "channelId": channel,
            "opId": "post-admins-only",
            "expectedRevision": ch_rev,
            "adminsOnly": true
        }),
    );
    assert!(set_posting["result"].is_object(), "{set_posting}");
    let (events, denied_reply) = p.call(
        "groups.bots.reply",
        &json!({
            "groupId": group,
            "botId": bot_id,
            "opId": "rep-denied",
            "channelId": channel,
            "text": "should be denied",
            "replyTo": ask_id,
            "version": "0"
        }),
    );
    assert_eq!(denied_reply["error"], "access_denied", "{denied_reply}");
    assert!(
        events.is_empty(),
        "valid pass must not be dropped: {events:?}"
    );
    assert_eq!(
        p.call(
            "groups.bots.reply.status",
            &json!({"groupId": group, "botId": bot_id, "opId": "rep-denied"})
        )
        .1["error"],
        "unknown_operation"
    );

    // Rotating away from the issuer drops the cached bot pass and session.
    assert_eq!(
        p.call(
            "groups.issuers.set",
            &json!({
                "issuers": [hex::encode(other_issuer.public_key().as_bytes())],
                "generation": 2
            })
        )
        .1["result"],
        json!({"generation": 2})
    );
    let (events, reply) = p.call(
        "groups.bots.mentions",
        &json!({"groupId": group, "botId": bot_id}),
    );
    assert_eq!(reply["error"], "pass_required", "{reply}");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["purpose"], "bot");

    // Restore issuer, supply open pass, remove the bot -> bot ops return access_denied.
    assert_eq!(
        p.call(
            "groups.issuers.set",
            &json!({
                "issuers": [hex::encode(issuer.public_key().as_bytes())],
                "generation": 3
            })
        )
        .1["result"],
        json!({"generation": 3})
    );
    let open2 = pass(&issuer, &device, "open", 120_000);
    assert_eq!(
        p.call("groups.pass.supply", &supply_open("open", &open2)).1["result"],
        json!({})
    );
    let (_, info2) = p.call("groups.info", &json!({"groupId": group}));
    let rev2 = info2["result"]["revision"].as_str().unwrap().to_owned();
    let (_, removed) = p.call(
        "groups.bots.remove",
        &json!({
            "groupId": group,
            "opId": "rem-1",
            "expectedRevision": rev2,
            "botId": bot_id
        }),
    );
    assert!(removed["result"].is_object(), "{removed}");
    let (_, denied) = p.call(
        "groups.bots.mentions",
        &json!({"groupId": group, "botId": bot_id}),
    );
    assert_eq!(denied["error"], "access_denied", "{denied}");

    drop(p.0.stdin.take());
    p.finish();
    let _ = stop_node.send(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn embedded_plus_recovers_and_opens_after_restart() {
    use mousse_net_core::cbor::{
        self, Fields,
        Value::{Array, Bytes, Map, Text, Uint},
    };
    use mousse_spaces_client::Profile;
    let data = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(data.path(), 0o700);
    let (port, ca, _stop) = node(&data.path().join("node")).await;
    let open = || {
        let mut p = Profile::open_hosted(data.path(), [9; 16]).unwrap();
        p.set_hosted_roots(Some(vec![ca.clone()]));
        p
    };
    let post = |route: &'static str, body: Vec<u8>| async move {
        let mut f = Fields::decode(&body).unwrap();
        let issuer = key(0x11);
        let fields = match route {
            "/v1/spaces/issuers" => vec![
                (1, Uint(1)),
                (
                    2,
                    Array(vec![Map(vec![(
                        2,
                        Bytes(issuer.public_key().as_bytes().to_vec()),
                    )])]),
                ),
            ],
            "/v1/spaces/list" => vec![(1, Uint(0)), (2, Uint(60))],
            "/v1/spaces/reserve" => {
                let state = match f.required(2).unwrap() {
                    Text(t) if t == "cancel" => "cancelled",
                    Bytes(_) => "reserved",
                    _ => panic!(),
                };
                vec![(1, Bytes(SPACE.to_vec())), (2, Text(state.into()))]
            }
            "/v1/spaces/resolve" => {
                let device = PublicKey::from_sec1(&f.bytes(3).unwrap()).unwrap();
                let (signed, expires) = pass(&issuer, &device, &f.text(4).unwrap(), 120000);
                vec![
                    (1, Text(format!("wss://localhost:{port}"))),
                    (2, Bytes(key(1).public_key().as_bytes().to_vec())),
                    (4, Bytes(hex::decode(signed).unwrap())),
                    (5, Uint(expires)),
                ]
            }
            _ => panic!(),
        };
        Some((200, cbor::encode(&Map(fields))))
    };
    let mut p = open();
    assert_eq!(
        p.plus_request("groups.usage", "{}", post).await.unwrap()["limit"],
        60
    );
    let input = json!({"opId":OP,"target":"hosted","name":"Team","displayName":"Kai"});
    let lost = |path, body| async move {
        if path == "/v1/spaces/reserve" {
            None
        } else {
            post(path, body).await
        }
    };
    assert!(p
        .plus_request("groups.create", &input.to_string(), lost)
        .await
        .is_err());
    drop(p);
    let mut p = open();
    assert_eq!(p.pending_hosted().unwrap(), Some(input.clone()));
    let created = p
        .plus_request("groups.create", &input.to_string(), post)
        .await
        .unwrap();
    assert_eq!(created["state"], "created");
    drop(p);
    lose_original_reply(data.path());
    let active = |path, body| async move {
        if path == "/v1/spaces/reserve" {
            Some((
                200,
                cbor::encode(&Map(vec![
                    (1, Bytes(SPACE.to_vec())),
                    (2, Text("active".into())),
                ])),
            ))
        } else {
            post(path, body).await
        }
    };
    let mut p = open();
    assert_eq!(
        p.plus_request("groups.create", &input.to_string(), active)
            .await
            .unwrap(),
        created
    );
    drop(p);
    let mut p = open();
    let list = p.plus_request("groups.list", "{}", post).await.unwrap();
    assert_eq!(list["groups"][0]["groupId"], created["groupId"]);
    drop(p);
    let mut p = open();
    let gone =
        |_, _| async { Some((404, cbor::encode(&Map(vec![(1, Text("not_found".into()))])))) };
    let page = p.plus_request("groups.list", "{}", gone).await.unwrap();
    assert_eq!(page, json!({"groups":[]}));
    let mut second = input;
    second["opId"] = json!(hex::encode([5; 16]));
    assert!(p
        .plus_request("groups.create", &second.to_string(), lost)
        .await
        .is_err());
    assert!(p
        .plus_request("groups.cancel", &second.to_string(), lost)
        .await
        .is_err());
    drop(p);
    let mut p = open();
    assert_eq!(
        p.plus_request("groups.create", &second.to_string(), post)
            .await
            .unwrap()["errorCode"],
        "cancelled"
    );
    assert!(p.pending_hosted().unwrap().is_none());
}

// The guest has its own profile, Plus person and endpoint. Only the parent
// knows how to sign a pass, and only the child has the applicant key.
fn hosted_guest(
    owner: &mut Pipe,
    root: &Path,
    group: &str,
    invite: &Value,
    port: u16,
    withdraw: bool,
) {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(dir.path(), 0o700);
    let issuer = key(0x11);
    fs::copy(root.join("hosted.der"), dir.path().join("hosted.der")).unwrap();
    fs::write(
        dir.path().join("profile.json"),
        serde_json::to_vec(&json!({
            "version":1,"profileId":hex::encode([8;16]),"hostedRoots":"hosted.der",
            "plusIssuers":[hex::encode(issuer.public_key().as_bytes())]
        }))
        .unwrap(),
    )
    .unwrap();
    let start = || {
        let mut g = Pipe::start(dir.path());
        let (_, hello) = g.call("hello", &json!({"version":2}));
        assert!(hello["result"]["capabilities"]
            .as_array()
            .unwrap()
            .contains(&json!("groups.join")));
        g
    };
    let mut g = start();
    let join = json!({"locator":invite["locator"],"operationId":"guest-1","displayName":"Jo"});
    let op = json!({"operationId":"guest-1"});
    let resume = json!({"operationId":"guest-1","resume":true});
    assert_eq!(
        g.call("groups.join", &resume).1["error"],
        "unknown_operation"
    );
    let (events, reply) = g.call("groups.join", &join);
    assert_eq!(reply["error"], "pass_required", "{reply}");
    let need = &events[0];
    assert_eq!(need["joinOpId"], "guest-1");
    assert_eq!(need["inviteId"], invite["inviteId"]);
    assert_eq!(need["spaceId"], hex::encode(SPACE));
    let device =
        PublicKey::from_sec1(&hex::decode(need["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    let id: Id = hex::decode(invite["inviteId"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let guest_pass = |op: &str, device: &PublicKey, purpose: &str, invitation: Option<Id>| {
        let mut pass = claims(&issuer, &key(1).public_key(), 1, device, purpose, 120_000);
        pass.invite_id = invitation;
        pass.person_ref = [8; 32];
        pass.endpoint_ref = [0xe1; 32];
        let (bytes, expires) = sign(&issuer, pass);
        json!({"spaceId":hex::encode(SPACE),"purpose":purpose,"joinOpId":op,
            "serverKey":hex::encode(key(1).public_key().as_bytes()),"origin":format!("https://localhost:{port}"),
            "pass":bytes,"expires":expires})
    };
    let supply = |purpose: &str, invitation| guest_pass("guest-1", &device, purpose, invitation);
    assert_eq!(
        g.call("groups.pass.supply", &supply("join", Some([9; 16])))
            .1["error"],
        "pass_invalid"
    );
    let supply_join = |g: &mut Pipe| {
        let (_, r) = g.call("groups.pass.supply", &supply("join", Some(id)));
        assert_eq!(r["result"], json!({}), "{r}");
    };
    // Status before a submission never sends the application.
    assert_eq!(
        g.call("groups.join.status", &op).1["result"]["state"],
        "retry"
    );
    assert_eq!(
        g.call("groups.pass.supply", &supply("open", None)).1["error"],
        "access_denied"
    );
    supply_join(&mut g);
    let (_, applied) = g.call("groups.join", &join);
    assert_eq!(applied["result"]["state"], "pending", "{applied}");
    supply_join(&mut g);
    assert_eq!(
        g.call("groups.join.status", &op).1["result"],
        applied["result"]
    );
    if withdraw {
        supply_join(&mut g);
        assert_eq!(
            g.call("groups.join.cancel", &op).1["result"]["state"],
            "cancelled"
        );
        assert_eq!(
            g.call("groups.join.status", &op).1["result"]["state"],
            "cancelled"
        );
        assert_eq!(
            owner
                .call("groups.pending.list", &json!({"groupId":group}))
                .1["result"]["requests"],
            json!([])
        );
        drop(g.0.stdin.take());
        g.finish();
        return;
    }
    // A signed open pass alone cannot admit an unapproved applicant.
    assert_eq!(
        g.call("groups.pass.supply", &supply("open", None)).1["result"],
        json!({})
    );
    assert_eq!(
        g.call("groups.join.status", &op).1["error"],
        "access_denied"
    );
    assert_eq!(
        g.call("groups.list", &json!({})).1["result"]["groups"],
        json!([])
    );
    drop(g.0.stdin.take());
    g.finish();
    // Simulate a crash after delivery but before persisting the reply.
    {
        let db = rusqlite::Connection::open(dir.path().join("client.sqlite")).unwrap();
        assert_eq!(
            db.execute(
                "UPDATE joins SET state='new',pending=NULL,expires=NULL WHERE op_id='guest-1'",
                []
            )
            .unwrap(),
            1
        );
    }
    let mut g = start();
    assert_eq!(g.call("groups.join.status", &op).0, events);
    supply_join(&mut g);
    assert_eq!(
        g.call("groups.join.status", &op).1["result"]["state"],
        "replay"
    );
    supply_join(&mut g);
    assert_eq!(g.call("groups.join.cancel", &op).1["error"], "uncertain");
    assert_eq!(g.call("groups.join", &resume).0, events);
    supply_join(&mut g);
    assert_eq!(
        g.call("groups.join", &resume).1["result"],
        applied["result"]
    );
    let scope = json!({"groupId":group});
    let requests = owner.call("groups.pending.list", &scope).1;
    let pending = requests["result"]["requests"].as_array().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["comparison"], applied["result"]["comparison"]);
    let revision = owner.call("groups.info", &scope).1["result"]["revision"].clone();
    let decide = json!({"groupId":group,"opId":"approve","expectedRevision":revision,
        "requestId":pending[0]["requestId"],"approve":true});
    let (_, approved) = owner.call("groups.pending.decide", &decide);
    assert!(approved["result"]["revision"].is_string(), "{approved}");
    // The node approved before Plus received the roster. A later cancel
    // cannot undo that decision, even across an issuer lookup delay.
    supply_join(&mut g);
    let (events, r) = g.call("groups.join.cancel", &op);
    assert_eq!(r["error"], "pass_required", "{r}");
    assert_eq!(events[0]["purpose"], "open");
    assert_eq!(events[0]["devicePublicKey"], need["devicePublicKey"]);
    assert_eq!(g.call("groups.join.status", &op).0, events);
    // Lose the local status receipt too. Once Plus has the roster it may
    // return conflict for join. The broker can then supply open instead.
    drop(g.0.stdin.take());
    g.finish();
    {
        let db = rusqlite::Connection::open(dir.path().join("client.sqlite")).unwrap();
        db.execute(
            "UPDATE joins SET state='new',pending=NULL,expires=NULL WHERE op_id='guest-1'",
            [],
        )
        .unwrap();
    }
    let mut g = start();
    assert_eq!(g.call("groups.join.cancel", &op).0[0], *need);
    let (_, r) = g.call("groups.pass.supply", &supply("open", None));
    assert_eq!(r["result"], json!({}), "{r}");
    let (_, r) = g.call("groups.join.cancel", &op);
    let joined = &r["result"];
    assert_eq!(joined["state"], "joined", "{r}");
    drop(g.0.stdin.take());
    g.finish();
    let mut g = start();
    let (events, r) = g.call("groups.list", &json!({}));
    assert_eq!(r["error"], "pass_required", "{r}");
    assert_eq!(events[0]["devicePublicKey"], need["devicePublicKey"]);
    let mut open = supply("open", None);
    open.as_object_mut().unwrap().remove("joinOpId");
    assert_eq!(g.call("groups.pass.supply", &open).1["result"], json!({}));
    let send = json!({"groupId":joined["groupId"],"channelId":joined["channelId"],"clientMessageId":"guest-message","text":"Hello Ada","mentions":[]});
    let (_, r) = g.call("groups.send", &send);
    assert_eq!(r["result"]["sequence"], "3", "{r}");
    let (_, r) = owner.call(
        "groups.history",
        &json!({"groupId":group,"channelId":joined["channelId"],"after":"2"}),
    );
    assert_eq!(r["result"]["messages"][0]["text"], "Hello Ada", "{r}");
    assert_eq!(g.call("groups.join.status", &op).1["result"], *joined);
    let revision = owner.call("groups.info", &scope).1["result"]["revision"].clone();
    let leave =
        json!({"groupId":joined["groupId"],"opId":"leave-guest","expectedRevision":revision});
    let (_, r) = g.call("groups.leave", &leave);
    assert!(r["result"]["revision"].is_string(), "{r}");
    assert_eq!(
        g.call("groups.join.status", &op).1["result"]["errorCode"],
        "closed"
    );
    drop(g.0.stdin.take());
    g.finish();
    // Recreate the journal before the local departure was recorded. The
    // old key can still open a receipt-only session, never a membership.
    let db_path = dir.path().join("client.sqlite");
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        db.execute("UPDATE departures SET scope='other'", [])
            .unwrap();
        db.execute(
            "UPDATE joins SET state='approved' WHERE op_id='guest-1'",
            [],
        )
        .unwrap();
    }
    let mut g = start();
    assert_eq!(
        g.call("groups.pass.supply", &supply("open", None)).1["result"],
        json!({})
    );
    assert!(g.call("groups.join.status", &op).1.get("error").is_some());
    drop(g.0.stdin.take());
    g.finish();
    let gstate = {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        let saved: String = db
            .query_row("SELECT state FROM joins WHERE op_id='guest-1'", [], |row| {
                row.get(0)
            })
            .unwrap();
        // As after removal by a moderator, the local profile still
        // believes the prior key belongs to the Group.
        db.execute("UPDATE joins SET state='joined' WHERE op_id='guest-1'", [])
            .unwrap();
        saved
    };
    let mut g = start();
    let issue = json!({"groupId":group,"opId":"reinvite","action":"invite.issue",
        "purpose":"member","expires":now().unwrap()+60_000});
    let invitation = owner.call("groups.invite", &issue).1["result"].clone();
    let reapply =
        json!({"locator":invitation["locator"],"operationId":"guest-2","displayName":"Jo"});
    let (events, r) = g.call("groups.join", &reapply);
    assert_eq!(gstate, "approved");
    assert_eq!(r["error"], "pass_required", "{r}");
    let next = &events[0];
    assert_ne!(next["devicePublicKey"], need["devicePublicKey"]);
    let applicant =
        PublicKey::from_sec1(&hex::decode(next["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    let invite_id = hex::decode(invitation["inviteId"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let pass = guest_pass("guest-2", &applicant, "join", Some(invite_id));
    assert_eq!(g.call("groups.pass.supply", &pass).1["result"], json!({}));
    assert_eq!(
        g.call("groups.join", &reapply).1["result"]["state"],
        "pending"
    );
    // A new application alone must never displace an existing binding.
    assert_eq!(
        g.call("groups.list", &json!({})).0[0]["devicePublicKey"],
        need["devicePublicKey"]
    );
    let requests = owner.call("groups.pending.list", &scope).1;
    let revision = owner.call("groups.info", &scope).1["result"]["revision"].clone();
    let decide = json!({"groupId":group,"opId":"readmit","expectedRevision":revision,
        "requestId":requests["result"]["requests"][0]["requestId"],"approve":true});
    assert!(owner.call("groups.pending.decide", &decide).1["result"]["revision"].is_string());
    let pass = guest_pass("guest-2", &applicant, "open", None);
    assert_eq!(g.call("groups.pass.supply", &pass).1["result"], json!({}));
    let op2 = json!({"operationId":"guest-2"});
    let (_, accepted) = g.call("groups.join.status", &op2);
    assert_eq!(accepted["result"]["state"], "joined", "{accepted}");
    assert_ne!(accepted["result"]["groupId"], joined["groupId"]);
    drop(g.0.stdin.take());
    g.finish();
    let mut g = start();
    assert_eq!(
        g.call("groups.join.status", &op).1["result"]["errorCode"],
        "closed"
    );
    assert_eq!(
        g.call("groups.list", &json!({})).0[0]["devicePublicKey"],
        next["devicePublicKey"]
    );
    drop(g.0.stdin.take());
    g.finish();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_discovery_lists_without_login_binds_on_open_and_manages_devices() {
    use mousse_spaces_client::Profile;
    let data = tempfile::tempdir().unwrap();
    let p1_dir = tempfile::tempdir().unwrap();
    let p2_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        protect(p1_dir.path(), 0o700);
        protect(p2_dir.path(), 0o700);
    }
    let (port, ca, stop) = node(&data.path().join("node")).await;
    let issuer = key(0x11);
    let server_key = key(1).public_key();
    let origin = format!("https://localhost:{port}");

    let open_profile = |dir: &Path, pid: Id| {
        let mut p = Profile::open_hosted(dir, pid).unwrap();
        p.set_plus_issuers(vec![issuer.public_key()]);
        p.set_hosted_roots(Some(vec![ca.clone()]));
        p
    };
    let make_pass = |device: &PublicKey, purpose: &str, ep: [u8; 32]| {
        let mut pass = claims(&issuer, &server_key, 1, device, purpose, 120_000);
        pass.endpoint_ref = ep;
        let (bytes, expires) = sign(&issuer, pass);
        json!({
            "spaceId": hex::encode(SPACE),
            "purpose": purpose,
            "creationOpId": (purpose == "initialize").then_some("0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c"),
            "origin": origin,
            "serverKey": hex::encode(server_key.as_bytes()),
            "pass": bytes,
            "expires": expires,
        })
        .to_string()
    };

    // Device 1 creates the hosted Space as owner ([7; 32]).
    let mut p1 = open_profile(p1_dir.path(), [1; 16]);
    let create_req = json!({
        "target": "hosted",
        "opId": "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
        "name": "Atlas",
        "displayName": "Ada"
    })
    .to_string();
    let init = p1
        .request(mousse_spaces_client::Operation::Create, &create_req)
        .await
        .unwrap();
    let dev1_pub =
        PublicKey::from_sec1(&hex::decode(init["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    p1.request(
        mousse_spaces_client::Operation::PassSupply,
        &make_pass(&dev1_pub, "initialize", [0xe1; 32]),
    )
    .await
    .unwrap();
    let created = p1
        .request(mousse_spaces_client::Operation::Create, &create_req)
        .await
        .unwrap();
    assert_eq!(created["state"], "created");
    let g1 = created["groupId"].as_str().unwrap().to_owned();
    let general = created["channelId"].as_str().unwrap().to_owned();
    p1.request(
        mousse_spaces_client::Operation::PassSupply,
        &make_pass(&dev1_pub, "open", [0xe1; 32]),
    )
    .await
    .unwrap();
    let info1 = p1
        .request(
            mousse_spaces_client::Operation::Info,
            &json!({"groupId": g1}).to_string(),
        )
        .await
        .unwrap();
    let member_id = info1["myMemberId"].as_str().unwrap().to_owned();
    p1.request(
        mousse_spaces_client::Operation::Send,
        &json!({"groupId": g1, "channelId": general, "clientMessageId": "m1", "text": "hello from d1", "mentions": []})
            .to_string(),
    )
    .await
    .unwrap();

    // Device 2 discovers the Space read-only: NO login, NO key generated.
    let mut p2 = open_profile(p2_dir.path(), [2; 16]);
    p2.request(
        mousse_spaces_client::Operation::HostedSync,
        &json!({
            "spaces": [{
                "spaceId": hex::encode(SPACE),
                "state": "active",
                "epoch": 1,
                "owned": true,
                "name": "Atlas"
            }],
            "complete": true
        })
        .to_string(),
    )
    .await
    .unwrap();
    let listed = p2
        .request(mousse_spaces_client::Operation::List, "{}")
        .await
        .unwrap();
    let disc = &listed["groups"][0];
    assert_eq!(disc["discovered"], true);
    assert_eq!(disc["name"], "Atlas");
    let disc_handle = disc["groupId"].as_str().unwrap().to_owned();
    // Verify secret is still NULL before opening (drop profile first; client.sqlite is EXCLUSIVE).
    drop(p2);
    let secret_null: bool = rusqlite::Connection::open(p2_dir.path().join("client.sqlite"))
        .unwrap()
        .query_row(
            "SELECT secret IS NULL FROM discovered_hosted WHERE space=?",
            [SPACE],
            |r| r.get(0),
        )
        .unwrap();
    assert!(secret_null);
    let mut p2 = open_profile(p2_dir.path(), [2; 16]);

    // Partial sync (complete: false) keeps discovered row; full scan missing it prunes it.
    p2.request(
        mousse_spaces_client::Operation::HostedSync,
        &json!({"spaces": [], "complete": false}).to_string(),
    )
    .await
    .unwrap();
    assert_eq!(
        p2.request(mousse_spaces_client::Operation::List, "{}")
            .await
            .unwrap()["groups"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Opening generates and persists a key once (same key on retry).
    let open_err = p2
        .request(
            mousse_spaces_client::Operation::Open,
            &json!({"groupId": disc_handle, "channelId": general}).to_string(),
        )
        .await
        .unwrap_err();
    assert_eq!(open_err.code(), "pass_required");
    let ev = p2.take_events().into_iter().next().unwrap();
    let dev2_hex = ev["devicePublicKey"].as_str().unwrap().to_owned();
    let dev2_pub = PublicKey::from_sec1(&hex::decode(&dev2_hex).unwrap()).unwrap();
    let g2 = ev["groupId"].as_str().unwrap().to_owned();
    p2.request(
        mousse_spaces_client::Operation::PassSupply,
        &make_pass(&dev2_pub, "open", [0xe2; 32]),
    )
    .await
    .unwrap();
    let opened = p2
        .request(
            mousse_spaces_client::Operation::Open,
            &json!({"groupId": disc_handle, "channelId": general}).to_string(),
        )
        .await
        .unwrap();
    assert_eq!(opened["groupId"], g2);
    assert_eq!(opened["messages"][0]["text"], "hello from d1");

    // Another Space discovered after this one was enrolled stays listed: the
    // enrolled page points on to the discovered entries.
    const BEACON: [u8; 16] = [0x77; 16];
    p2.request(
        mousse_spaces_client::Operation::HostedSync,
        &json!({
            "spaces": [
                {"spaceId": hex::encode(SPACE), "state": "active", "epoch": 1, "owned": true, "name": "Atlas"},
                {"spaceId": hex::encode(BEACON), "state": "active", "epoch": 1, "owned": false, "name": "Beacon"}
            ],
            "complete": true
        })
        .to_string(),
    )
    .await
    .unwrap();
    let first = p2
        .request(mousse_spaces_client::Operation::List, "{}")
        .await
        .unwrap();
    assert_eq!(first["groups"][0]["groupId"], g2);
    let next = first["next"]
        .as_str()
        .expect("a page after the enrolled Group");
    let rest = p2
        .request(
            mousse_spaces_client::Operation::List,
            &json!({"cursor": next}).to_string(),
        )
        .await
        .unwrap();
    let rest = rest["groups"].as_array().unwrap();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0]["discovered"], true);
    assert_eq!(rest[0]["name"], "Beacon");
    assert!(rest[0].get("next").is_none());

    // Device 2 is bound to the exact same member_id as Device 1.
    let info2 = p2
        .request(
            mousse_spaces_client::Operation::Info,
            &json!({"groupId": g2}).to_string(),
        )
        .await
        .unwrap();
    assert_eq!(info2["myMemberId"], member_id);

    // Hosted groups.devices lists both devices with addedAt and rejects add/approve.
    let devs = p2
        .request(
            mousse_spaces_client::Operation::Devices,
            &json!({"action": "list", "groupId": g2}).to_string(),
        )
        .await
        .unwrap();
    let rows = devs["devices"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|d| d["addedAt"].is_u64()));
    let dev1_id = rows.iter().find(|d| d["current"] == false).unwrap()["deviceId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        p2.request(
            mousse_spaces_client::Operation::Devices,
            &json!({"action": "add", "operationId": "a1", "group": hex::encode(SPACE), "memberId": member_id}).to_string(),
        )
        .await
        .unwrap_err()
        .code(),
        "unsupported"
    );
    assert_eq!(
        p2.request(
            mousse_spaces_client::Operation::Devices,
            &json!({"action": "approve", "groupId": g2, "opId": "a2", "expectedRevision": info2["revision"], "requestId": "01010101010101010101010101010101"}).to_string(),
        )
        .await
        .unwrap_err()
        .code(),
        "unsupported"
    );

    // Device 2 revokes Device 1 in-Group; Device 2 stays working.
    p2.request(
        mousse_spaces_client::Operation::Devices,
        &json!({
            "action": "revoke",
            "groupId": g2,
            "opId": "rev-1",
            "expectedRevision": info2["revision"],
            "deviceId": dev1_id,
        })
        .to_string(),
    )
    .await
    .unwrap();
    assert!(p1
        .request(
            mousse_spaces_client::Operation::Info,
            &json!({"groupId": g1}).to_string(),
        )
        .await
        .is_err());

    // Clear removes hosted bindings and discovered rows cleanly.
    p2.request(mousse_spaces_client::Operation::HostedClear, "{}")
        .await
        .unwrap();
    assert_eq!(
        p2.request(mousse_spaces_client::Operation::List, "{}")
            .await
            .unwrap()["groups"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    let _ = stop.send(());
}

struct TestMockSigner(SoftwareKey);
impl mousse_spaces_client::SpaceSigner for TestMockSigner {
    fn public_key(&self) -> PublicKey {
        self.0.public_key()
    }
    fn sign(
        &self,
        record: &mousse_spaces_client::SpaceRecord,
    ) -> std::result::Result<
        mousse_net_core::identity::RawSignature,
        mousse_net_core::identity::SignerError,
    > {
        Ok(self.0.sign_raw(record.as_bytes()))
    }
}

#[derive(Default)]
struct TestMockKeyStore {
    keys: std::sync::Mutex<std::collections::HashMap<String, [u8; 32]>>,
    deleted: std::sync::Mutex<Vec<String>>,
    created: std::sync::Mutex<Vec<String>>,
}
impl mousse_spaces_client::HostedKeyStore for TestMockKeyStore {
    fn create(
        &self,
        id: Id,
    ) -> std::result::Result<
        (String, Box<dyn mousse_spaces_client::SpaceSigner>),
        mousse_net_core::identity::SignerError,
    > {
        let alias = format!("hosted-{}", hex::encode(id));
        let secret = spaces_client::random::<32>().unwrap();
        let key = SoftwareKey::from_secret_bytes(&secret).unwrap();
        self.keys.lock().unwrap().insert(alias.clone(), secret);
        self.created.lock().unwrap().push(alias.clone());
        Ok((alias, Box::new(TestMockSigner(key))))
    }
    fn open(
        &self,
        alias: &str,
    ) -> std::result::Result<
        Box<dyn mousse_spaces_client::SpaceSigner>,
        mousse_net_core::identity::SignerError,
    > {
        let secret = *self
            .keys
            .lock()
            .unwrap()
            .get(alias)
            .ok_or_else(|| mousse_net_core::identity::SignerError("missing key".into()))?;
        Ok(Box::new(TestMockSigner(
            SoftwareKey::from_secret_bytes(&secret).unwrap(),
        )))
    }
    fn delete(&self, alias: &str) {
        self.keys.lock().unwrap().remove(alias);
        self.deleted.lock().unwrap().push(alias.to_owned());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_new_enrollment_uses_keystore_signer_and_clears_alias() {
    use mousse_spaces_client::Profile;
    use std::sync::Arc;

    type MockKeyStore = TestMockKeyStore;

    let data = tempfile::tempdir().unwrap();
    let p1_dir = tempfile::tempdir().unwrap();
    let p2_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        protect(p1_dir.path(), 0o700);
        protect(p2_dir.path(), 0o700);
    }
    let (port, ca, stop) = node(&data.path().join("node")).await;
    let issuer = key(0x11);
    let server_key = key(1).public_key();
    let origin = format!("https://localhost:{port}");
    let make_pass = |device: &PublicKey, purpose: &str, ep: [u8; 32]| {
        let mut pass = claims(&issuer, &server_key, 1, device, purpose, 120_000);
        pass.endpoint_ref = ep;
        let (bytes, expires) = sign(&issuer, pass);
        json!({
            "spaceId": hex::encode(SPACE),
            "purpose": purpose,
            "creationOpId": (purpose == "initialize").then_some("0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c"),
            "origin": origin,
            "serverKey": hex::encode(server_key.as_bytes()),
            "pass": bytes,
            "expires": expires,
        })
        .to_string()
    };

    // Device 1 creates with legacy software key.
    let mut p1 = Profile::open_hosted(p1_dir.path(), [1; 16]).unwrap();
    p1.set_plus_issuers(vec![issuer.public_key()]);
    p1.set_hosted_roots(Some(vec![ca.clone()]));
    let create_req = json!({
        "target": "hosted",
        "opId": "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
        "name": "Atlas",
        "displayName": "Ada"
    })
    .to_string();
    let init = p1
        .request(mousse_spaces_client::Operation::Create, &create_req)
        .await
        .unwrap();
    let dev1_pub =
        PublicKey::from_sec1(&hex::decode(init["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    p1.request(
        mousse_spaces_client::Operation::PassSupply,
        &make_pass(&dev1_pub, "initialize", [0xe1; 32]),
    )
    .await
    .unwrap();
    let created = p1
        .request(mousse_spaces_client::Operation::Create, &create_req)
        .await
        .unwrap();
    let general = created["channelId"].as_str().unwrap().to_owned();

    // Device 2 uses MockKeyStore for new enrollment.
    let ks = Arc::new(MockKeyStore::default());
    let mut p2 = Profile::open_hosted(p2_dir.path(), [2; 16]).unwrap();
    p2.set_plus_issuers(vec![issuer.public_key()]);
    p2.set_hosted_roots(Some(vec![ca.clone()]));
    p2.set_hosted_key_store(Some(ks.clone())).unwrap();
    p2.request(
        mousse_spaces_client::Operation::HostedSync,
        &json!({
            "spaces": [{"spaceId": hex::encode(SPACE), "state": "active", "epoch": 1, "owned": true, "name": "Atlas"}],
            "complete": true
        })
        .to_string(),
    )
    .await
    .unwrap();
    let disc = p2
        .request(mousse_spaces_client::Operation::List, "{}")
        .await
        .unwrap()["groups"][0]["groupId"]
        .as_str()
        .unwrap()
        .to_owned();
    let err = p2
        .request(
            mousse_spaces_client::Operation::Open,
            &json!({"groupId": disc, "channelId": general}).to_string(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "pass_required");
    let ev = p2.take_events().into_iter().next().unwrap();
    let dev2_pub =
        PublicKey::from_sec1(&hex::decode(ev["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    let g2 = ev["groupId"].as_str().unwrap().to_owned();
    drop(p2);

    // Verify client.sqlite holds key_alias and NO raw secret.
    let (secret_null, alias): (bool, Option<String>) =
        rusqlite::Connection::open(p2_dir.path().join("client.sqlite"))
            .unwrap()
            .query_row(
                "SELECT secret IS NULL, key_alias FROM discovered_hosted WHERE space=?",
                [SPACE],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
    assert!(secret_null);
    let alias = alias.expect("alias persisted");

    // Reopen profile with the same keystore and open the Group.
    let mut p2 = Profile::open_hosted(p2_dir.path(), [2; 16]).unwrap();
    p2.set_plus_issuers(vec![issuer.public_key()]);
    p2.set_hosted_roots(Some(vec![ca]));
    p2.set_hosted_key_store(Some(ks.clone())).unwrap();
    p2.request(
        mousse_spaces_client::Operation::PassSupply,
        &make_pass(&dev2_pub, "open", [0xe2; 32]),
    )
    .await
    .unwrap();
    let info = p2
        .request(
            mousse_spaces_client::Operation::Info,
            &json!({"groupId": g2}).to_string(),
        )
        .await
        .unwrap();
    assert_eq!(info["name"], "Atlas");

    // Clear deletes keystore alias too.
    p2.request(mousse_spaces_client::Operation::HostedClear, "{}")
        .await
        .unwrap();
    assert_eq!(*ks.deleted.lock().unwrap(), vec![alias]);
    let _ = stop.send(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_create_uses_keystore_survives_restart_and_clears_alias() {
    use mousse_spaces_client::{Operation, Profile};
    use std::sync::Arc;

    let data = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(dir.path(), 0o700);
    let (port, ca, stop) = node(&data.path().join("node")).await;
    let issuer = key(0x11);
    let server_key = key(1).public_key();
    let origin = format!("https://localhost:{port}");
    let op_hex = "1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c";
    let op_id: Id = [0x1c; 16];
    let make_pass = |device: &PublicKey, purpose: &str, creation: Option<&str>, ep: [u8; 32]| {
        let mut pass = claims(&issuer, &server_key, 1, device, purpose, 120_000);
        pass.endpoint_ref = ep;
        pass.creation_op_id = creation.map(|_| op_id);
        let (bytes, expires) = sign(&issuer, pass);
        let mut v = json!({
            "spaceId": hex::encode(SPACE),
            "purpose": purpose,
            "origin": origin,
            "serverKey": hex::encode(server_key.as_bytes()),
            "pass": bytes,
            "expires": expires,
        });
        if let Some(c) = creation {
            v["creationOpId"] = json!(c);
        }
        v.to_string()
    };
    let create_req = json!({
        "target": "hosted",
        "opId": op_hex,
        "name": "Keystore Group",
        "displayName": "Ada"
    })
    .to_string();

    let ks = Arc::new(TestMockKeyStore::default());
    let mut p = Profile::open_hosted(dir.path(), [1; 16]).unwrap();
    p.set_plus_issuers(vec![issuer.public_key()]);
    p.set_hosted_roots(Some(vec![ca.clone()]));
    p.set_hosted_key_store(Some(ks.clone())).unwrap();
    let init = p.request(Operation::Create, &create_req).await.unwrap();
    assert_eq!(init["state"], "reserving");
    let dev_pub_hex = init["devicePublicKey"].as_str().unwrap().to_owned();
    let dev_pub = PublicKey::from_sec1(&hex::decode(&dev_pub_hex).unwrap()).unwrap();
    drop(p);

    // Must persist key_alias with secret IS NULL before any network use.
    let (secret_null, alias): (bool, Option<String>) =
        rusqlite::Connection::open(dir.path().join("client.sqlite"))
            .unwrap()
            .query_row(
                "SELECT secret IS NULL, key_alias FROM hosted WHERE op_id=?",
                [op_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
    assert!(secret_null, "hosted create must not persist raw secret");
    let alias = alias.expect("hosted create must persist key_alias");

    // Restart before pass supply and retry with the same opId.
    let mut p = Profile::open_hosted(dir.path(), [1; 16]).unwrap();
    p.set_plus_issuers(vec![issuer.public_key()]);
    p.set_hosted_roots(Some(vec![ca.clone()]));
    p.set_hosted_key_store(Some(ks.clone())).unwrap();
    let retry = p.request(Operation::Create, &create_req).await.unwrap();
    assert_eq!(retry["state"], "reserving");
    assert_eq!(retry["devicePublicKey"], dev_pub_hex);
    assert_eq!(ks.created.lock().unwrap().len(), 1);

    p.request(
        Operation::PassSupply,
        &make_pass(&dev_pub, "initialize", Some(op_hex), [0xe1; 32]),
    )
    .await
    .unwrap();
    let created = p.request(Operation::Create, &create_req).await.unwrap();
    assert_eq!(created["state"], "created");
    let group_id = created["groupId"].as_str().unwrap().to_owned();
    drop(p);

    // Restart after creation; alias row reopens and retry returns created.
    let mut p = Profile::open_hosted(dir.path(), [1; 16]).unwrap();
    p.set_plus_issuers(vec![issuer.public_key()]);
    p.set_hosted_roots(Some(vec![ca]));
    p.set_hosted_key_store(Some(ks.clone())).unwrap();
    let again = p.request(Operation::Create, &create_req).await.unwrap();
    assert_eq!(again, created);

    p.request(
        Operation::PassSupply,
        &make_pass(&dev_pub, "open", None, [0xe1; 32]),
    )
    .await
    .unwrap();
    let info = p
        .request(Operation::Info, &json!({"groupId": group_id}).to_string())
        .await
        .unwrap();
    assert_eq!(info["name"], "Keystore Group");

    // Departure must prevent alias re-enrollment on reload.
    let rev = info["revision"].as_str().unwrap().to_owned();
    p.request(
        Operation::Delete,
        &json!({"groupId": group_id, "opId": "del-ks", "expectedRevision": rev}).to_string(),
    )
    .await
    .unwrap();
    drop(p);

    let mut p = Profile::open_hosted(dir.path(), [1; 16]).unwrap();
    p.set_plus_issuers(vec![issuer.public_key()]);
    p.set_hosted_key_store(Some(ks.clone())).unwrap();
    let list = p.request(Operation::List, "{}").await.unwrap();
    assert_eq!(list["groups"], json!([]));

    // Clear must delete the hosted create alias from the keystore.
    p.request(Operation::HostedClear, "{}").await.unwrap();
    assert!(ks.deleted.lock().unwrap().contains(&alias));
    assert!(!ks.keys.lock().unwrap().contains_key(&alias));
    let _ = stop.send(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn managed_join_uses_keystore_survives_restart_while_pending_and_clears_alias() {
    use mousse_spaces_client::{Operation, Profile};
    use std::sync::Arc;

    let data = tempfile::tempdir().unwrap();
    let owner_dir = tempfile::tempdir().unwrap();
    let guest_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        protect(owner_dir.path(), 0o700);
        protect(guest_dir.path(), 0o700);
    }
    let (port, ca, stop) = node(&data.path().join("node")).await;
    let issuer = key(0x11);
    let server_key = key(1).public_key();
    let origin = format!("https://localhost:{port}");

    let open_owner = || {
        let mut p = Profile::open_hosted(owner_dir.path(), [1; 16]).unwrap();
        p.set_plus_issuers(vec![issuer.public_key()]);
        p.set_hosted_roots(Some(vec![ca.clone()]));
        p
    };
    let mut owner = open_owner();
    let op_hex = "2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c";
    let create_req = json!({
        "target": "hosted",
        "opId": op_hex,
        "name": "JoinKS",
        "displayName": "Ada"
    })
    .to_string();
    let init = owner.request(Operation::Create, &create_req).await.unwrap();
    let owner_pub =
        PublicKey::from_sec1(&hex::decode(init["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    let mut pass = claims(&issuer, &server_key, 1, &owner_pub, "initialize", 120_000);
    pass.creation_op_id = Some([0x2c; 16]);
    pass.endpoint_ref = [0xe1; 32];
    let (bytes, expires) = sign(&issuer, pass);
    owner
        .request(
            Operation::PassSupply,
            &json!({
                "spaceId": hex::encode(SPACE),
                "purpose": "initialize",
                "creationOpId": op_hex,
                "origin": origin,
                "serverKey": hex::encode(server_key.as_bytes()),
                "pass": bytes,
                "expires": expires,
            })
            .to_string(),
        )
        .await
        .unwrap();
    let created = owner.request(Operation::Create, &create_req).await.unwrap();
    let owner_group = created["groupId"].as_str().unwrap().to_owned();
    let mut pass = claims(&issuer, &server_key, 1, &owner_pub, "open", 120_000);
    pass.endpoint_ref = [0xe1; 32];
    let (bytes, expires) = sign(&issuer, pass);
    owner
        .request(
            Operation::PassSupply,
            &json!({
                "spaceId": hex::encode(SPACE),
                "purpose": "open",
                "origin": origin,
                "serverKey": hex::encode(server_key.as_bytes()),
                "pass": bytes,
                "expires": expires,
            })
            .to_string(),
        )
        .await
        .unwrap();
    let invitation = owner
        .request(
            Operation::Invite,
            &json!({
                "groupId": owner_group,
                "opId": "inv-ks",
                "action": "invite.issue",
                "purpose": "member",
                "expires": now().unwrap() + 60_000
            })
            .to_string(),
        )
        .await
        .unwrap();
    let invite_id: Id = hex::decode(invitation["inviteId"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let locator = invitation["locator"].as_str().unwrap().to_owned();

    let guest_ks = Arc::new(TestMockKeyStore::default());
    let open_guest = || {
        let mut p = Profile::open_hosted(guest_dir.path(), [2; 16]).unwrap();
        p.set_plus_issuers(vec![issuer.public_key()]);
        p.set_hosted_roots(Some(vec![ca.clone()]));
        p.set_hosted_key_store(Some(guest_ks.clone())).unwrap();
        p
    };
    let make_guest_pass =
        |device: &PublicKey, purpose: &str, join_op: Option<&str>, invite: Option<Id>| {
            let mut pass = claims(&issuer, &server_key, 1, device, purpose, 120_000);
            pass.invite_id = invite;
            pass.person_ref = [8; 32];
            pass.endpoint_ref = [0xe2; 32];
            let (bytes, expires) = sign(&issuer, pass);
            let mut v = json!({
                "spaceId": hex::encode(SPACE),
                "purpose": purpose,
                "origin": origin,
                "serverKey": hex::encode(server_key.as_bytes()),
                "pass": bytes,
                "expires": expires,
            });
            if let Some(op) = join_op {
                v["joinOpId"] = json!(op);
            }
            v.to_string()
        };

    let join_op = "guest-ks-1";
    let join_req = json!({
        "operationId": join_op,
        "locator": locator,
        "displayName": "Jo"
    })
    .to_string();
    let mut guest = open_guest();
    let err = guest.request(Operation::Join, &join_req).await.unwrap_err();
    assert_eq!(err.code(), "pass_required");
    let ev = guest.take_events().into_iter().next().unwrap();
    assert_eq!(ev["purpose"], "join");
    let guest_pub_hex = ev["devicePublicKey"].as_str().unwrap().to_owned();
    let guest_pub = PublicKey::from_sec1(&hex::decode(&guest_pub_hex).unwrap()).unwrap();
    drop(guest);

    // Alias must be stored with secret IS NULL before sending join.
    let (secret_null, alias): (bool, Option<String>) =
        rusqlite::Connection::open(guest_dir.path().join("client.sqlite"))
            .unwrap()
            .query_row(
                "SELECT secret IS NULL, key_alias FROM joins WHERE op_id=?",
                [join_op],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
    assert!(secret_null, "managed join must not persist raw secret");
    let alias = alias.expect("managed join must persist key_alias");

    let mut guest = open_guest();
    guest
        .request(
            Operation::PassSupply,
            &make_guest_pass(&guest_pub, "join", Some(join_op), Some(invite_id)),
        )
        .await
        .unwrap();
    let applied = guest.request(Operation::Join, &join_req).await.unwrap();
    assert_eq!(applied["state"], "pending");
    drop(guest);

    // Restart while pending.
    let mut guest = open_guest();
    let err = guest
        .request(
            Operation::JoinStatus,
            &json!({"operationId": join_op}).to_string(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "pass_required");
    let ev = guest.take_events().into_iter().next().unwrap();
    assert_eq!(ev["devicePublicKey"], guest_pub_hex);
    guest
        .request(
            Operation::PassSupply,
            &make_guest_pass(&guest_pub, "join", Some(join_op), Some(invite_id)),
        )
        .await
        .unwrap();
    let pending = guest
        .request(
            Operation::JoinStatus,
            &json!({"operationId": join_op}).to_string(),
        )
        .await
        .unwrap();
    assert_eq!(pending, applied);

    // Owner approves the request.
    let reqs = owner
        .request(
            Operation::PendingList,
            &json!({"groupId": owner_group}).to_string(),
        )
        .await
        .unwrap();
    let request_id = reqs["requests"][0]["requestId"]
        .as_str()
        .unwrap()
        .to_owned();
    let rev = owner
        .request(
            Operation::Info,
            &json!({"groupId": owner_group}).to_string(),
        )
        .await
        .unwrap()["revision"]
        .as_str()
        .unwrap()
        .to_owned();
    owner
        .request(
            Operation::PendingDecide,
            &json!({
                "groupId": owner_group,
                "opId": "approve-ks",
                "expectedRevision": rev,
                "requestId": request_id,
                "approve": true
            })
            .to_string(),
        )
        .await
        .unwrap();

    // Guest checks status -> approved -> asks for open pass -> opens.
    guest
        .request(
            Operation::PassSupply,
            &make_guest_pass(&guest_pub, "join", Some(join_op), Some(invite_id)),
        )
        .await
        .unwrap();
    let err = guest
        .request(
            Operation::JoinStatus,
            &json!({"operationId": join_op}).to_string(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "pass_required");
    let ev = guest.take_events().into_iter().next().unwrap();
    assert_eq!(ev["purpose"], "open");
    guest
        .request(
            Operation::PassSupply,
            &make_guest_pass(&guest_pub, "open", Some(join_op), None),
        )
        .await
        .unwrap();
    let joined = guest
        .request(
            Operation::JoinStatus,
            &json!({"operationId": join_op}).to_string(),
        )
        .await
        .unwrap();
    assert_eq!(joined["state"], "joined");
    let guest_group = joined["groupId"].as_str().unwrap().to_owned();
    let general = joined["channelId"].as_str().unwrap().to_owned();
    drop(guest);

    // Restart while joined; alias row reopens and sends message.
    let mut guest = open_guest();
    guest
        .request(
            Operation::PassSupply,
            &make_guest_pass(&guest_pub, "open", None, None),
        )
        .await
        .unwrap();
    let info = guest
        .request(
            Operation::Info,
            &json!({"groupId": guest_group}).to_string(),
        )
        .await
        .unwrap();
    assert_eq!(info["name"], "JoinKS");
    let sent = guest
        .request(
            Operation::Send,
            &json!({
                "groupId": guest_group,
                "channelId": general,
                "clientMessageId": "ks-msg-1",
                "text": "hi from keystore guest",
                "mentions": []
            })
            .to_string(),
        )
        .await
        .unwrap();
    assert!(sent["sequence"].is_string());

    // Clear must delete the managed join alias from the keystore.
    guest.request(Operation::HostedClear, "{}").await.unwrap();
    assert!(guest_ks.deleted.lock().unwrap().contains(&alias));
    assert!(!guest_ks.keys.lock().unwrap().contains_key(&alias));
    let _ = stop.send(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrade_keeps_existing_software_hosted_and_join_rows_working_with_keystore() {
    use mousse_spaces_client::{Operation, Profile};
    use std::sync::Arc;

    let data = tempfile::tempdir().unwrap();
    let owner_dir = tempfile::tempdir().unwrap();
    let guest_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        protect(owner_dir.path(), 0o700);
        protect(guest_dir.path(), 0o700);
    }
    let (port, ca, stop) = node(&data.path().join("node")).await;
    let issuer = key(0x11);
    let server_key = key(1).public_key();
    let origin = format!("https://localhost:{port}");

    // 1. Software-key hosted create in owner_dir.
    let mut owner = Profile::open_hosted(owner_dir.path(), [1; 16]).unwrap();
    owner.set_plus_issuers(vec![issuer.public_key()]);
    owner.set_hosted_roots(Some(vec![ca.clone()]));
    let op_hex = "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c";
    let create_req = json!({
        "target": "hosted",
        "opId": op_hex,
        "name": "Legacy",
        "displayName": "Ada"
    })
    .to_string();
    let init = owner.request(Operation::Create, &create_req).await.unwrap();
    let owner_pub =
        PublicKey::from_sec1(&hex::decode(init["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    let mut pass = claims(&issuer, &server_key, 1, &owner_pub, "initialize", 120_000);
    pass.creation_op_id = Some([0x3c; 16]);
    pass.endpoint_ref = [0xe1; 32];
    let (bytes, expires) = sign(&issuer, pass);
    owner
        .request(
            Operation::PassSupply,
            &json!({
                "spaceId": hex::encode(SPACE),
                "purpose": "initialize",
                "creationOpId": op_hex,
                "origin": origin,
                "serverKey": hex::encode(server_key.as_bytes()),
                "pass": bytes,
                "expires": expires,
            })
            .to_string(),
        )
        .await
        .unwrap();
    let created = owner.request(Operation::Create, &create_req).await.unwrap();
    let owner_group = created["groupId"].as_str().unwrap().to_owned();
    let mut pass = claims(&issuer, &server_key, 1, &owner_pub, "open", 120_000);
    pass.endpoint_ref = [0xe1; 32];
    let (bytes, expires) = sign(&issuer, pass);
    owner
        .request(
            Operation::PassSupply,
            &json!({
                "spaceId": hex::encode(SPACE),
                "purpose": "open",
                "origin": origin,
                "serverKey": hex::encode(server_key.as_bytes()),
                "pass": bytes,
                "expires": expires,
            })
            .to_string(),
        )
        .await
        .unwrap();
    let inv1 = owner
        .request(
            Operation::Invite,
            &json!({
                "groupId": owner_group,
                "opId": "inv-sw-1",
                "action": "invite.issue",
                "purpose": "member",
                "expires": now().unwrap() + 60_000
            })
            .to_string(),
        )
        .await
        .unwrap();
    let inv1_id: Id = hex::decode(inv1["inviteId"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    drop(owner);

    // 2. Software-key joined + software-key pending rows in guest_dir.
    let mut guest = Profile::open_hosted(guest_dir.path(), [2; 16]).unwrap();
    guest.set_plus_issuers(vec![issuer.public_key()]);
    guest.set_hosted_roots(Some(vec![ca.clone()]));
    let guest_pass = |device: &PublicKey, purpose: &str, op: Option<&str>, inv: Option<Id>| {
        let mut p = claims(&issuer, &server_key, 1, device, purpose, 120_000);
        p.invite_id = inv;
        p.person_ref = [8; 32];
        p.endpoint_ref = [0xe2; 32];
        let (bytes, expires) = sign(&issuer, p);
        let mut v = json!({
            "spaceId": hex::encode(SPACE),
            "purpose": purpose,
            "origin": origin,
            "serverKey": hex::encode(server_key.as_bytes()),
            "pass": bytes,
            "expires": expires,
        });
        if let Some(op) = op {
            v["joinOpId"] = json!(op);
        }
        v.to_string()
    };
    let join1_req = json!({
        "operationId": "sw-joined",
        "locator": inv1["locator"],
        "displayName": "Jo"
    })
    .to_string();
    assert_eq!(
        guest
            .request(Operation::Join, &join1_req)
            .await
            .unwrap_err()
            .code(),
        "pass_required"
    );
    let ev1 = guest.take_events().into_iter().next().unwrap();
    let g1_pub =
        PublicKey::from_sec1(&hex::decode(ev1["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    guest
        .request(
            Operation::PassSupply,
            &guest_pass(&g1_pub, "join", Some("sw-joined"), Some(inv1_id)),
        )
        .await
        .unwrap();
    assert_eq!(
        guest.request(Operation::Join, &join1_req).await.unwrap()["state"],
        "pending"
    );

    // Approve sw-joined via owner.
    let mut owner = Profile::open_hosted(owner_dir.path(), [1; 16]).unwrap();
    owner.set_plus_issuers(vec![issuer.public_key()]);
    owner.set_hosted_roots(Some(vec![ca.clone()]));
    let mut pass = claims(&issuer, &server_key, 1, &owner_pub, "open", 120_000);
    pass.endpoint_ref = [0xe1; 32];
    let (bytes, expires) = sign(&issuer, pass);
    owner
        .request(
            Operation::PassSupply,
            &json!({
                "spaceId": hex::encode(SPACE),
                "purpose": "open",
                "origin": origin,
                "serverKey": hex::encode(server_key.as_bytes()),
                "pass": bytes,
                "expires": expires,
            })
            .to_string(),
        )
        .await
        .unwrap();
    let reqs = owner
        .request(
            Operation::PendingList,
            &json!({"groupId": owner_group}).to_string(),
        )
        .await
        .unwrap();
    let req_id = reqs["requests"][0]["requestId"]
        .as_str()
        .unwrap()
        .to_owned();
    let rev = owner
        .request(
            Operation::Info,
            &json!({"groupId": owner_group}).to_string(),
        )
        .await
        .unwrap()["revision"]
        .as_str()
        .unwrap()
        .to_owned();
    owner
        .request(
            Operation::PendingDecide,
            &json!({"groupId": owner_group, "opId": "appr-sw", "expectedRevision": rev, "requestId": req_id, "approve": true}).to_string(),
        )
        .await
        .unwrap();
    // Issue second invite for a pending row in a second legacy profile.
    let inv2 = owner
        .request(
            Operation::Invite,
            &json!({"groupId": owner_group, "opId": "inv-sw-2", "action": "invite.issue", "purpose": "member", "expires": now().unwrap() + 60_000}).to_string(),
        )
        .await
        .unwrap();
    let inv2_id: Id = hex::decode(inv2["inviteId"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    drop(owner);

    guest
        .request(
            Operation::PassSupply,
            &guest_pass(&g1_pub, "join", Some("sw-joined"), Some(inv1_id)),
        )
        .await
        .unwrap();
    assert_eq!(
        guest
            .request(
                Operation::JoinStatus,
                &json!({"operationId": "sw-joined"}).to_string()
            )
            .await
            .unwrap_err()
            .code(),
        "pass_required"
    );
    guest.take_events();
    guest
        .request(
            Operation::PassSupply,
            &guest_pass(&g1_pub, "open", Some("sw-joined"), None),
        )
        .await
        .unwrap();
    let g1_joined = guest
        .request(
            Operation::JoinStatus,
            &json!({"operationId": "sw-joined"}).to_string(),
        )
        .await
        .unwrap();
    let g1_handle = g1_joined["groupId"].as_str().unwrap().to_owned();
    drop(guest);

    let pending_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(pending_dir.path(), 0o700);
    let mut pend = Profile::open_hosted(pending_dir.path(), [3; 16]).unwrap();
    pend.set_plus_issuers(vec![issuer.public_key()]);
    pend.set_hosted_roots(Some(vec![ca.clone()]));
    let join2_req =
        json!({"operationId": "sw-pending", "locator": inv2["locator"], "displayName": "Bo"})
            .to_string();
    assert_eq!(
        pend.request(Operation::Join, &join2_req)
            .await
            .unwrap_err()
            .code(),
        "pass_required"
    );
    let ev2 = pend.take_events().into_iter().next().unwrap();
    let g2_pub =
        PublicKey::from_sec1(&hex::decode(ev2["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    pend.request(
        Operation::PassSupply,
        &guest_pass(&g2_pub, "join", Some("sw-pending"), Some(inv2_id)),
    )
    .await
    .unwrap();
    let applied2 = pend.request(Operation::Join, &join2_req).await.unwrap();
    assert_eq!(applied2["state"], "pending");
    drop(pend);

    // Force legacy NOT NULL schemas without key_alias on all three DBs.
    {
        let db = rusqlite::Connection::open(owner_dir.path().join("client.sqlite")).unwrap();
        db.execute_batch(
            "ALTER TABLE hosted RENAME TO h_new;
             CREATE TABLE hosted (
                op_id BLOB PRIMARY KEY CHECK(length(op_id)=16),
                request TEXT NOT NULL,
                secret BLOB NOT NULL CHECK(length(secret)=32),
                space BLOB UNIQUE CHECK(length(space)=16),
                owner BLOB CHECK(length(owner)=16),
                general BLOB CHECK(length(general)=16),
                state TEXT NOT NULL,
                CHECK((state='cancelling' AND owner IS NULL AND general IS NULL)
                   OR (state IN ('reserving','unconfirmed') AND space IS NULL AND owner IS NULL AND general IS NULL)
                   OR (state='initializing' AND space IS NOT NULL AND owner IS NULL AND general IS NULL)
                   OR (state='created' AND space IS NOT NULL AND owner IS NOT NULL AND general IS NOT NULL))
             ) STRICT;
             INSERT INTO hosted SELECT op_id,request,secret,space,owner,general,state FROM h_new;
             DROP TABLE h_new;",
        )
        .unwrap();
    }
    for d in [guest_dir.path(), pending_dir.path()] {
        let db = rusqlite::Connection::open(d.join("client.sqlite")).unwrap();
        db.execute_batch(
            "ALTER TABLE joins RENAME TO j_new;
             CREATE TABLE joins (
                op_id TEXT PRIMARY KEY, request TEXT NOT NULL,
                grp BLOB NOT NULL CHECK(length(grp)=16),
                invite BLOB NOT NULL CHECK(length(invite)=16),
                display TEXT NOT NULL,
                secret BLOB NOT NULL CHECK(length(secret)=32),
                pending BLOB CHECK(length(pending)=16),
                expires INTEGER,
                state TEXT NOT NULL,
                destination TEXT NOT NULL,
                started INTEGER NOT NULL DEFAULT 0
             ) STRICT;
             INSERT INTO joins SELECT op_id,request,grp,invite,display,secret,pending,expires,state,destination,started FROM j_new;
             DROP TABLE j_new;",
        )
        .unwrap();
    }

    // Reopen all three WITH a keystore configured; none should create a keystore key.
    let ks = Arc::new(TestMockKeyStore::default());

    let mut owner = Profile::open_hosted(owner_dir.path(), [1; 16]).unwrap();
    owner.set_plus_issuers(vec![issuer.public_key()]);
    owner.set_hosted_roots(Some(vec![ca.clone()]));
    owner.set_hosted_key_store(Some(ks.clone())).unwrap();
    let mut pass = claims(&issuer, &server_key, 1, &owner_pub, "open", 120_000);
    pass.endpoint_ref = [0xe1; 32];
    let (bytes, expires) = sign(&issuer, pass);
    owner.request(Operation::PassSupply, &json!({"spaceId": hex::encode(SPACE), "purpose": "open", "origin": origin, "serverKey": hex::encode(server_key.as_bytes()), "pass": bytes, "expires": expires}).to_string()).await.unwrap();
    assert_eq!(
        owner
            .request(
                Operation::Info,
                &json!({"groupId": owner_group}).to_string()
            )
            .await
            .unwrap()["name"],
        "Legacy"
    );
    drop(owner);
    let (sec_ok, alias_null): (bool, bool) =
        rusqlite::Connection::open(owner_dir.path().join("client.sqlite"))
            .unwrap()
            .query_row(
                "SELECT secret IS NOT NULL, key_alias IS NULL FROM hosted",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
    assert!(sec_ok && alias_null);

    let mut guest = Profile::open_hosted(guest_dir.path(), [2; 16]).unwrap();
    guest.set_plus_issuers(vec![issuer.public_key()]);
    guest.set_hosted_roots(Some(vec![ca.clone()]));
    guest.set_hosted_key_store(Some(ks.clone())).unwrap();
    guest
        .request(
            Operation::PassSupply,
            &guest_pass(&g1_pub, "open", None, None),
        )
        .await
        .unwrap();
    assert_eq!(
        guest
            .request(Operation::Info, &json!({"groupId": g1_handle}).to_string())
            .await
            .unwrap()["name"],
        "Legacy"
    );
    drop(guest);
    let (sec_ok, alias_null): (bool, bool) =
        rusqlite::Connection::open(guest_dir.path().join("client.sqlite"))
            .unwrap()
            .query_row(
                "SELECT secret IS NOT NULL, key_alias IS NULL FROM joins WHERE op_id='sw-joined'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
    assert!(sec_ok && alias_null);

    let mut pend = Profile::open_hosted(pending_dir.path(), [3; 16]).unwrap();
    pend.set_plus_issuers(vec![issuer.public_key()]);
    pend.set_hosted_roots(Some(vec![ca]));
    pend.set_hosted_key_store(Some(ks.clone())).unwrap();
    pend.request(
        Operation::PassSupply,
        &guest_pass(&g2_pub, "join", Some("sw-pending"), Some(inv2_id)),
    )
    .await
    .unwrap();
    assert_eq!(
        pend.request(
            Operation::JoinStatus,
            &json!({"operationId": "sw-pending"}).to_string()
        )
        .await
        .unwrap(),
        applied2
    );
    drop(pend);
    let (sec_ok, alias_null): (bool, bool) =
        rusqlite::Connection::open(pending_dir.path().join("client.sqlite"))
            .unwrap()
            .query_row(
                "SELECT secret IS NOT NULL, key_alias IS NULL FROM joins WHERE op_id='sw-pending'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
    assert!(sec_ok && alias_null);

    assert!(
        ks.created.lock().unwrap().is_empty(),
        "legacy software rows must not generate keystore keys"
    );
    let _ = stop.send(());
}

/// A device the node refuses (here: signed in to another Mousse ID) never fails or stalls
/// the directory. Its Group shows as discovered, the rest stays listed, and
/// no further pass is asked for while listing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_hosted_device_keeps_the_rest_of_the_directory() {
    use mousse_spaces_client::{Operation, Profile};
    let data = tempfile::tempdir().unwrap();
    let p1_dir = tempfile::tempdir().unwrap();
    let p2_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        protect(p1_dir.path(), 0o700);
        protect(p2_dir.path(), 0o700);
    }
    let (port, ca, stop) = node(&data.path().join("node")).await;
    let issuer = key(0x11);
    let server_key = key(1).public_key();
    let origin = format!("https://localhost:{port}");
    let open_profile = |dir: &Path, pid: Id| {
        let mut p = Profile::open_hosted(dir, pid).unwrap();
        p.set_plus_issuers(vec![issuer.public_key()]);
        p.set_hosted_roots(Some(vec![ca.clone()]));
        p
    };
    let make_pass = |device: &PublicKey, purpose: &str, ep: [u8; 32], person: [u8; 32]| {
        let mut pass = claims(&issuer, &server_key, 1, device, purpose, 120_000);
        pass.endpoint_ref = ep;
        pass.person_ref = person;
        let (bytes, expires) = sign(&issuer, pass);
        json!({
            "spaceId": hex::encode(SPACE),
            "purpose": purpose,
            "creationOpId": (purpose == "initialize").then_some("0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c"),
            "origin": origin,
            "serverKey": hex::encode(server_key.as_bytes()),
            "pass": bytes,
            "expires": expires,
        })
        .to_string()
    };
    let mut p1 = open_profile(p1_dir.path(), [1; 16]);
    let create_req = json!({"target": "hosted", "opId": "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
        "name": "Atlas", "displayName": "Ada"})
    .to_string();
    let init = p1.request(Operation::Create, &create_req).await.unwrap();
    let dev1 =
        PublicKey::from_sec1(&hex::decode(init["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    p1.request(
        Operation::PassSupply,
        &make_pass(&dev1, "initialize", [0xe1; 32], [7; 32]),
    )
    .await
    .unwrap();
    let created = p1.request(Operation::Create, &create_req).await.unwrap();
    assert_eq!(created["state"], "created");
    let general = created["channelId"].as_str().unwrap().to_owned();

    // Device 2, signed in to another Mousse ID, discovers Atlas and Beacon,
    // then opens Atlas: the node refuses it.
    const BEACON: [u8; 16] = [0x77; 16];
    let mut p2 = open_profile(p2_dir.path(), [2; 16]);
    p2.request(
        Operation::HostedSync,
        &json!({"spaces": [
            {"spaceId": hex::encode(SPACE), "state": "active", "epoch": 1, "owned": true, "name": "Atlas"},
            {"spaceId": hex::encode(BEACON), "state": "active", "epoch": 1, "owned": false, "name": "Beacon"}
        ], "complete": true})
        .to_string(),
    )
    .await
    .unwrap();
    let listed = p2.request(Operation::List, "{}").await.unwrap();
    let atlas = listed["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "Atlas")
        .unwrap()["groupId"]
        .as_str()
        .unwrap()
        .to_owned();
    let open = json!({"groupId": atlas, "channelId": general}).to_string();
    assert_eq!(
        p2.request(Operation::Open, &open).await.unwrap_err().code(),
        "pass_required"
    );
    let event = p2.take_events().into_iter().next().unwrap();
    let dev2 =
        PublicKey::from_sec1(&hex::decode(event["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    // The first refused fresh pass is asked for again (the Space may have
    // just moved); a second one in a row is final.
    p2.request(
        Operation::PassSupply,
        &make_pass(&dev2, "open", [0xe2; 32], [8; 32]),
    )
    .await
    .unwrap();
    assert_eq!(
        p2.request(Operation::Open, &open).await.unwrap_err().code(),
        "pass_required"
    );
    assert_eq!(p2.take_events().len(), 1);
    p2.request(
        Operation::PassSupply,
        &make_pass(&dev2, "open", [0xe2; 32], [8; 32]),
    )
    .await
    .unwrap();
    assert_eq!(
        p2.request(Operation::Open, &open).await.unwrap_err().code(),
        "access_denied"
    );
    assert!(
        p2.take_events().is_empty(),
        "a refused device asks for no pass"
    );

    // The directory still loads: Atlas as discovered, then Beacon.
    let mut names = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let input = match &cursor {
            Some(c) => json!({"cursor": c}).to_string(),
            None => "{}".to_owned(),
        };
        let page = p2.request(Operation::List, &input).await.unwrap();
        for g in page["groups"].as_array().unwrap() {
            assert_eq!(g["discovered"], true);
            names.push(g["name"].as_str().unwrap().to_owned());
        }
        match page["next"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    assert_eq!(names, ["Atlas", "Beacon"]);
    assert!(p2.take_events().is_empty(), "listing asks for no pass");

    // Opening it again asks for a new pass and reports the refusal again.
    assert_eq!(
        p2.request(Operation::Open, &open).await.unwrap_err().code(),
        "pass_required"
    );
    p2.take_events();
    p2.request(
        Operation::PassSupply,
        &make_pass(&dev2, "open", [0xe2; 32], [8; 32]),
    )
    .await
    .unwrap();
    assert_eq!(
        p2.request(Operation::Open, &open).await.unwrap_err().code(),
        "access_denied"
    );
    let _ = stop.send(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leaving_discovered_keystore_group_deletes_row_and_alias_across_restart() {
    use mousse_spaces_client::{Operation, Profile};
    use std::sync::Arc;

    let data = tempfile::tempdir().unwrap();
    let owner_dir = tempfile::tempdir().unwrap();
    let phone_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        protect(owner_dir.path(), 0o700);
        protect(phone_dir.path(), 0o700);
    }
    let (port, ca, stop) = node(&data.path().join("node")).await;
    let issuer = key(0x11);
    let server_key = key(1).public_key();
    let origin = format!("https://localhost:{port}");
    let op_hex = "4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c";
    let make_pass = |device: &PublicKey, purpose: &str, creation: Option<&str>, ep: [u8; 32]| {
        let mut pass = claims(&issuer, &server_key, 1, device, purpose, 120_000);
        pass.endpoint_ref = ep;
        pass.creation_op_id = creation.map(|_| [0x4c; 16]);
        let (bytes, expires) = sign(&issuer, pass);
        let mut v = json!({
            "spaceId": hex::encode(SPACE),
            "purpose": purpose,
            "origin": origin,
            "serverKey": hex::encode(server_key.as_bytes()),
            "pass": bytes,
            "expires": expires,
        });
        if let Some(c) = creation {
            v["creationOpId"] = json!(c);
        }
        v.to_string()
    };

    // Device 1 creates the Space.
    let mut owner = Profile::open_hosted(owner_dir.path(), [1; 16]).unwrap();
    owner.set_plus_issuers(vec![issuer.public_key()]);
    owner.set_hosted_roots(Some(vec![ca.clone()]));
    let create_req = json!({
        "target": "hosted",
        "opId": op_hex,
        "name": "LeaveDisc",
        "displayName": "Ada"
    })
    .to_string();
    let init = owner.request(Operation::Create, &create_req).await.unwrap();
    let owner_pub =
        PublicKey::from_sec1(&hex::decode(init["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    owner
        .request(
            Operation::PassSupply,
            &make_pass(&owner_pub, "initialize", Some(op_hex), [0xe1; 32]),
        )
        .await
        .unwrap();
    let created = owner.request(Operation::Create, &create_req).await.unwrap();
    let general = created["channelId"].as_str().unwrap().to_owned();

    // Add a second owner device? No — a Space owner can't leave if sole owner, so use Delete!
    // Device 2 enrolls from discovery with a keystore.
    let ks = Arc::new(TestMockKeyStore::default());
    let mut phone = Profile::open_hosted(phone_dir.path(), [2; 16]).unwrap();
    phone.set_plus_issuers(vec![issuer.public_key()]);
    phone.set_hosted_roots(Some(vec![ca.clone()]));
    phone.set_hosted_key_store(Some(ks.clone())).unwrap();
    phone
        .request(
            Operation::HostedSync,
            &json!({
                "spaces": [{"spaceId": hex::encode(SPACE), "state": "active", "epoch": 1, "owned": true, "name": "LeaveDisc"}],
                "complete": true
            })
            .to_string(),
        )
        .await
        .unwrap();
    let disc = phone.request(Operation::List, "{}").await.unwrap()["groups"][0]["groupId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        phone
            .request(
                Operation::Open,
                &json!({"groupId": disc, "channelId": general}).to_string(),
            )
            .await
            .unwrap_err()
            .code(),
        "pass_required"
    );
    let ev = phone.take_events().into_iter().next().unwrap();
    let phone_pub =
        PublicKey::from_sec1(&hex::decode(ev["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    let phone_group = ev["groupId"].as_str().unwrap().to_owned();
    phone
        .request(
            Operation::PassSupply,
            &make_pass(&phone_pub, "open", None, [0xe2; 32]),
        )
        .await
        .unwrap();
    let info = phone
        .request(
            Operation::Info,
            &json!({"groupId": phone_group}).to_string(),
        )
        .await
        .unwrap();
    let rev = info["revision"].as_str().unwrap().to_owned();
    let alias = ks.created.lock().unwrap()[0].clone();

    // Retire via Leave (Device 1 is the other active device on the same owner member).
    phone
        .request(
            Operation::Delete,
            &json!({"groupId": phone_group, "opId": "del-disc", "expectedRevision": rev})
                .to_string(),
        )
        .await
        .unwrap();
    drop(phone);

    let row_count: i64 = rusqlite::Connection::open(phone_dir.path().join("client.sqlite"))
        .unwrap()
        .query_row(
            "SELECT count(*) FROM discovered_hosted WHERE space=?",
            [SPACE],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(row_count, 0, "retire must delete discovered_hosted row");
    assert!(
        ks.deleted.lock().unwrap().contains(&alias),
        "retire must delete keystore alias"
    );
    assert!(!ks.keys.lock().unwrap().contains_key(&alias));

    // Restart with the same keystore: retired Group must not reappear.
    let mut phone = Profile::open_hosted(phone_dir.path(), [2; 16]).unwrap();
    phone.set_plus_issuers(vec![issuer.public_key()]);
    phone.set_hosted_roots(Some(vec![ca]));
    phone.set_hosted_key_store(Some(ks)).unwrap();
    assert_eq!(
        phone.request(Operation::List, "{}").await.unwrap()["groups"],
        json!([])
    );
    let _ = stop.send(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn set_hosted_key_store_skips_unopenable_alias_and_keeps_discovered() {
    use mousse_spaces_client::{HostedKeyStore, Operation, Profile, SpaceSigner};
    use std::sync::Arc;

    struct FailingAliasStore {
        inner: Arc<TestMockKeyStore>,
        broken_alias: String,
    }
    impl HostedKeyStore for FailingAliasStore {
        fn create(
            &self,
            id: Id,
        ) -> std::result::Result<
            (String, Box<dyn SpaceSigner>),
            mousse_net_core::identity::SignerError,
        > {
            self.inner.create(id)
        }
        fn open(
            &self,
            alias: &str,
        ) -> std::result::Result<Box<dyn SpaceSigner>, mousse_net_core::identity::SignerError>
        {
            if alias == self.broken_alias {
                return Err(mousse_net_core::identity::SignerError(
                    "key invalidated".into(),
                ));
            }
            self.inner.open(alias)
        }
        fn delete(&self, alias: &str) {
            self.inner.delete(alias);
        }
    }

    let data = tempfile::tempdir().unwrap();
    let owner_dir = tempfile::tempdir().unwrap();
    let phone_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        protect(owner_dir.path(), 0o700);
        protect(phone_dir.path(), 0o700);
    }
    let (port, ca, stop) = node(&data.path().join("node")).await;
    let issuer = key(0x11);
    let server_key = key(1).public_key();
    let origin = format!("https://localhost:{port}");
    let op_hex = "5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c";
    let make_pass = |device: &PublicKey, purpose: &str, creation: Option<&str>, ep: [u8; 32]| {
        let mut pass = claims(&issuer, &server_key, 1, device, purpose, 120_000);
        pass.endpoint_ref = ep;
        pass.creation_op_id = creation.map(|_| [0x5c; 16]);
        let (bytes, expires) = sign(&issuer, pass);
        let mut v = json!({
            "spaceId": hex::encode(SPACE),
            "purpose": purpose,
            "origin": origin,
            "serverKey": hex::encode(server_key.as_bytes()),
            "pass": bytes,
            "expires": expires,
        });
        if let Some(c) = creation {
            v["creationOpId"] = json!(c);
        }
        v.to_string()
    };

    let mut owner = Profile::open_hosted(owner_dir.path(), [1; 16]).unwrap();
    owner.set_plus_issuers(vec![issuer.public_key()]);
    owner.set_hosted_roots(Some(vec![ca.clone()]));
    let create_req = json!({
        "target": "hosted",
        "opId": op_hex,
        "name": "Healthy",
        "displayName": "Ada"
    })
    .to_string();
    let init = owner.request(Operation::Create, &create_req).await.unwrap();
    let owner_pub =
        PublicKey::from_sec1(&hex::decode(init["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    owner
        .request(
            Operation::PassSupply,
            &make_pass(&owner_pub, "initialize", Some(op_hex), [0xe1; 32]),
        )
        .await
        .unwrap();
    let created = owner.request(Operation::Create, &create_req).await.unwrap();
    let general = created["channelId"].as_str().unwrap().to_owned();

    // Enroll both SPACE (healthy) and SPACE_B (will fail open on restart).
    let space_b: Id = [0xbb; 16];
    let ks = Arc::new(TestMockKeyStore::default());
    let mut phone = Profile::open_hosted(phone_dir.path(), [2; 16]).unwrap();
    phone.set_plus_issuers(vec![issuer.public_key()]);
    phone.set_hosted_roots(Some(vec![ca.clone()]));
    phone.set_hosted_key_store(Some(ks.clone())).unwrap();
    phone
        .request(
            Operation::HostedSync,
            &json!({
                "spaces": [
                    {"spaceId": hex::encode(SPACE), "state": "active", "epoch": 1, "owned": true, "name": "Healthy"},
                    {"spaceId": hex::encode(space_b), "state": "active", "epoch": 1, "owned": true, "name": "BrokenKey"}
                ],
                "complete": true
            })
            .to_string(),
        )
        .await
        .unwrap();
    let listed = phone.request(Operation::List, "{}").await.unwrap();
    let groups = listed["groups"].as_array().unwrap();
    let disc_a = groups
        .iter()
        .find(|g| g["spaceId"] == hex::encode(SPACE))
        .unwrap()["groupId"]
        .as_str()
        .unwrap()
        .to_owned();
    let disc_b = groups
        .iter()
        .find(|g| g["spaceId"] == hex::encode(space_b))
        .unwrap()["groupId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        phone
            .request(
                Operation::Open,
                &json!({"groupId": disc_a, "channelId": general}).to_string(),
            )
            .await
            .unwrap_err()
            .code(),
        "pass_required"
    );
    let ev_a = phone.take_events().into_iter().next().unwrap();
    let pub_a =
        PublicKey::from_sec1(&hex::decode(ev_a["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    let handle_a = ev_a["groupId"].as_str().unwrap().to_owned();
    assert_eq!(
        phone
            .request(
                Operation::Open,
                &json!({"groupId": disc_b, "channelId": general}).to_string(),
            )
            .await
            .unwrap_err()
            .code(),
        "pass_required"
    );
    phone.take_events();
    drop(phone);

    let broken_alias: String = rusqlite::Connection::open(phone_dir.path().join("client.sqlite"))
        .unwrap()
        .query_row(
            "SELECT key_alias FROM discovered_hosted WHERE space=?",
            [space_b],
            |r| r.get(0),
        )
        .unwrap();

    // Reopen with FailingAliasStore: must NOT fail set_hosted_key_store.
    let failing = Arc::new(FailingAliasStore {
        inner: ks,
        broken_alias,
    });
    let mut phone = Profile::open_hosted(phone_dir.path(), [2; 16]).unwrap();
    phone.set_plus_issuers(vec![issuer.public_key()]);
    phone.set_hosted_roots(Some(vec![ca]));
    phone.set_hosted_key_store(Some(failing)).unwrap();

    phone
        .request(
            Operation::PassSupply,
            &make_pass(&pub_a, "open", None, [0xe2; 32]),
        )
        .await
        .unwrap();
    let mut all_groups = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let req = match &cursor {
            Some(c) => json!({"cursor": c}).to_string(),
            None => "{}".to_owned(),
        };
        let page = phone.request(Operation::List, &req).await.unwrap();
        all_groups.extend(page["groups"].as_array().unwrap().iter().cloned());
        cursor = page["next"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(
        all_groups.len(),
        2,
        "both spaces must remain listed: {all_groups:?}"
    );
    let entry_a = all_groups
        .iter()
        .find(|g| g["groupId"] == handle_a)
        .unwrap();
    assert!(entry_a.get("discovered").is_none());
    let entry_b = all_groups
        .iter()
        .find(|g| g["spaceId"] == hex::encode(space_b))
        .unwrap();
    assert_eq!(entry_b["discovered"], true);
    let handle_b = entry_b["groupId"].as_str().unwrap().to_owned();

    // Opening the broken Group fails for that Group only; healthy Group still opens.
    assert!(phone
        .request(
            Operation::Open,
            &json!({"groupId": handle_b, "channelId": general}).to_string(),
        )
        .await
        .is_err());
    assert_eq!(
        phone
            .request(Operation::Info, &json!({"groupId": handle_a}).to_string())
            .await
            .unwrap()["name"],
        "Healthy"
    );
    let _ = stop.send(());
}

/// A device enrolled from discovery starts with the history it never saw
/// marked read on this device only; later messages count as unread, and the
/// member's shared read position does not move.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_device_starts_with_history_read() {
    use mousse_spaces_client::{Operation, Profile};
    let data = tempfile::tempdir().unwrap();
    let p1_dir = tempfile::tempdir().unwrap();
    let p2_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        protect(p1_dir.path(), 0o700);
        protect(p2_dir.path(), 0o700);
    }
    let (port, ca, stop) = node(&data.path().join("node")).await;
    let issuer = key(0x11);
    let server_key = key(1).public_key();
    let origin = format!("https://localhost:{port}");
    let open_profile = |dir: &Path, pid: Id| {
        let mut p = Profile::open_hosted(dir, pid).unwrap();
        p.set_plus_issuers(vec![issuer.public_key()]);
        p.set_hosted_roots(Some(vec![ca.clone()]));
        p
    };
    let make_pass = |device: &PublicKey, purpose: &str, ep: [u8; 32]| {
        let mut pass = claims(&issuer, &server_key, 1, device, purpose, 120_000);
        pass.endpoint_ref = ep;
        let (bytes, expires) = sign(&issuer, pass);
        json!({
            "spaceId": hex::encode(SPACE),
            "purpose": purpose,
            "creationOpId": (purpose == "initialize").then_some("0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c"),
            "origin": origin,
            "serverKey": hex::encode(server_key.as_bytes()),
            "pass": bytes,
            "expires": expires,
        })
        .to_string()
    };
    let mut p1 = open_profile(p1_dir.path(), [1; 16]);
    let create_req = json!({"target": "hosted", "opId": "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
        "name": "Atlas", "displayName": "Ada"})
    .to_string();
    let init = p1.request(Operation::Create, &create_req).await.unwrap();
    let dev1 =
        PublicKey::from_sec1(&hex::decode(init["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    p1.request(
        Operation::PassSupply,
        &make_pass(&dev1, "initialize", [0xe1; 32]),
    )
    .await
    .unwrap();
    let created = p1.request(Operation::Create, &create_req).await.unwrap();
    let g1 = created["groupId"].as_str().unwrap().to_owned();
    let general = created["channelId"].as_str().unwrap().to_owned();
    p1.request(Operation::PassSupply, &make_pass(&dev1, "open", [0xe1; 32]))
        .await
        .unwrap();
    for (n, text) in ["one", "two"].iter().enumerate() {
        p1.request(
            Operation::Send,
            &json!({"groupId": g1, "channelId": general, "clientMessageId": format!("m{n}"),
                "text": text, "mentions": []})
            .to_string(),
        )
        .await
        .unwrap();
    }

    // Device 2 discovers Atlas and enrolls by looking at it (no channel opened).
    let mut p2 = open_profile(p2_dir.path(), [2; 16]);
    p2.request(
        Operation::HostedSync,
        &json!({"spaces": [{"spaceId": hex::encode(SPACE), "state": "active", "epoch": 1,
            "owned": true, "name": "Atlas"}], "complete": true})
        .to_string(),
    )
    .await
    .unwrap();
    let listed = p2.request(Operation::List, "{}").await.unwrap();
    let atlas = listed["groups"][0]["groupId"].as_str().unwrap().to_owned();
    let info = json!({"groupId": atlas}).to_string();
    assert_eq!(
        p2.request(Operation::Info, &info).await.unwrap_err().code(),
        "pass_required"
    );
    let event = p2.take_events().into_iter().next().unwrap();
    let dev2 =
        PublicKey::from_sec1(&hex::decode(event["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    p2.request(Operation::PassSupply, &make_pass(&dev2, "open", [0xe2; 32]))
        .await
        .unwrap();
    let seen = p2.request(Operation::Info, &info).await.unwrap();
    assert_eq!(
        seen["channels"][0]["unread"], 0,
        "history starts read: {seen}"
    );

    // A new message from device 1 is the person's own: the server leaves it
    // out on device 2 as well.
    p1.request(
        Operation::Send,
        &json!({"groupId": g1, "channelId": general, "clientMessageId": "m3",
            "text": "three", "mentions": []})
        .to_string(),
    )
    .await
    .unwrap();
    let listed = p2.request(Operation::List, "{}").await.unwrap();
    assert_eq!(listed["groups"][0]["channels"][0]["unread"], 0);

    // Device 1's shared read position never moved.
    let mine = p1
        .request(Operation::Info, &json!({"groupId": g1}).to_string())
        .await
        .unwrap();
    assert!(mine["channels"][0].get("maxRead").is_none(), "{mine}");
    let _ = stop.send(());
}

/// A message from the member's other computer on the same Mousse ID (a
/// managed node binds both devices to one member by the pass's person) adds
/// no unread, however late its event comes: dropped by a node restart and
/// replayed after it, or arriving after the read moved past it. Another
/// member's message still counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_event_from_the_same_mousse_ids_other_device_adds_no_unread() {
    use mousse_spaces_client::{Operation, Profile};
    let data = tempfile::tempdir().unwrap();
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    #[cfg(unix)]
    for dir in &dirs {
        protect(dir.path(), 0o700);
    }
    let root = data.path().join("node");
    let issuer = key(0x11);
    let server_key = key(1).public_key();
    let open_profile = |n: usize, ca: &Vec<u8>| {
        let mut p = Profile::open_hosted(dirs[n].path(), [n as u8 + 1; 16]).unwrap();
        p.set_plus_issuers(vec![issuer.public_key()]);
        p.set_hosted_roots(Some(vec![ca.clone()]));
        p
    };
    // Ada's two computers share person 7; Jo is person 8.
    let (ada, jo_person) = ([7; 32], [8; 32]);
    let make_pass = |port: u16,
                     device: &PublicKey,
                     purpose: &str,
                     ep: [u8; 32],
                     person: [u8; 32],
                     join: Option<(&str, Option<Id>)>| {
        let mut pass = claims(&issuer, &server_key, 1, device, purpose, 120_000);
        pass.endpoint_ref = ep;
        pass.person_ref = person;
        pass.invite_id = join.and_then(|(_, invite)| invite);
        let (bytes, expires) = sign(&issuer, pass);
        let mut v = json!({
            "spaceId": hex::encode(SPACE),
            "purpose": purpose,
            "origin": format!("https://localhost:{port}"),
            "serverKey": hex::encode(server_key.as_bytes()),
            "pass": bytes,
            "expires": expires,
        });
        if purpose == "initialize" {
            v["creationOpId"] = json!(OP);
        }
        if let Some((op, _)) = join {
            v["joinOpId"] = json!(op);
        }
        v.to_string()
    };
    let public = |v: &Value| {
        PublicKey::from_sec1(&hex::decode(v["devicePublicKey"].as_str().unwrap()).unwrap()).unwrap()
    };
    let (ep1, ep2, ep3) = ([0xe1; 32], [0xe2; 32], [0xe3; 32]);

    // Ada's desk creates the Group.
    stage_node(&root, SPACE);
    let (port, ca, stop, node) = serve_node(&root, SPACE).await;
    let mut desk = open_profile(0, &ca);
    let create =
        json!({"target": "hosted", "opId": OP, "name": "Atlas", "displayName": "Ada"}).to_string();
    let dev1 = public(&desk.request(Operation::Create, &create).await.unwrap());
    desk.request(
        Operation::PassSupply,
        &make_pass(port, &dev1, "initialize", ep1, ada, None),
    )
    .await
    .unwrap();
    let created = desk.request(Operation::Create, &create).await.unwrap();
    let group = created["groupId"].as_str().unwrap().to_owned();
    let general = created["channelId"].as_str().unwrap().to_owned();
    desk.request(
        Operation::PassSupply,
        &make_pass(port, &dev1, "open", ep1, ada, None),
    )
    .await
    .unwrap();
    let ada_member = desk
        .request(Operation::Info, &json!({"groupId": group}).to_string())
        .await
        .unwrap()["myMemberId"]
        .clone();

    // Jo joins by invitation, and Ada lets Jo in.
    let invitation = desk
        .request(
            Operation::Invite,
            &json!({"groupId": group, "opId": "inv-1", "action": "invite.issue",
                "purpose": "member", "expires": now().unwrap() + 60_000})
            .to_string(),
        )
        .await
        .unwrap();
    let invite: Id = hex::decode(invitation["inviteId"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let join = json!({"operationId": "jo-1", "locator": invitation["locator"],
        "displayName": "Jo"})
    .to_string();
    let mut jo = open_profile(2, &ca);
    let error = jo.request(Operation::Join, &join).await.unwrap_err();
    assert_eq!(error.code(), "pass_required");
    let dev3 = public(&jo.take_events()[0]);
    let jo_join = |port| {
        make_pass(
            port,
            &dev3,
            "join",
            ep3,
            jo_person,
            Some(("jo-1", Some(invite))),
        )
    };
    jo.request(Operation::PassSupply, &jo_join(port))
        .await
        .unwrap();
    assert_eq!(
        jo.request(Operation::Join, &join).await.unwrap()["state"],
        "pending"
    );
    let pending = desk
        .request(
            Operation::PendingList,
            &json!({"groupId": group}).to_string(),
        )
        .await
        .unwrap();
    let revision = desk
        .request(Operation::Info, &json!({"groupId": group}).to_string())
        .await
        .unwrap()["revision"]
        .clone();
    desk.request(
        Operation::PendingDecide,
        &json!({"groupId": group, "opId": "let-jo-in", "expectedRevision": revision,
            "requestId": pending["requests"][0]["requestId"], "approve": true})
        .to_string(),
    )
    .await
    .unwrap();
    let status = json!({"operationId": "jo-1"}).to_string();
    jo.request(Operation::PassSupply, &jo_join(port))
        .await
        .unwrap();
    let error = jo
        .request(Operation::JoinStatus, &status)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "pass_required");
    jo.take_events();
    let joining = make_pass(port, &dev3, "open", ep3, jo_person, Some(("jo-1", None)));
    jo.request(Operation::PassSupply, &joining).await.unwrap();
    let jo_open = |port| make_pass(port, &dev3, "open", ep3, jo_person, None);
    let joined = jo.request(Operation::JoinStatus, &status).await.unwrap();
    assert_eq!(joined["state"], "joined", "{joined}");
    let jo_group = joined["groupId"].as_str().unwrap().to_owned();

    // Ada's laptop finds the Group under her Mousse ID and opens it as the
    // same member.
    let mut laptop = open_profile(1, &ca);
    laptop
        .request(
            Operation::HostedSync,
            &json!({"spaces": [{"spaceId": hex::encode(SPACE), "state": "active", "epoch": 1,
                "owned": true, "name": "Atlas"}], "complete": true})
            .to_string(),
        )
        .await
        .unwrap();
    let listed = laptop.request(Operation::List, "{}").await.unwrap();
    let handle = listed["groups"][0]["groupId"].as_str().unwrap().to_owned();
    let info = json!({"groupId": handle}).to_string();
    let error = laptop.request(Operation::Info, &info).await.unwrap_err();
    assert_eq!(error.code(), "pass_required");
    let dev2 = public(&laptop.take_events()[0]);
    let laptop_open = |port| make_pass(port, &dev2, "open", ep2, ada, None);
    laptop
        .request(Operation::PassSupply, &laptop_open(port))
        .await
        .unwrap();
    let seen = laptop.request(Operation::Info, &info).await.unwrap();
    assert_eq!(seen["myMemberId"], ada_member, "{seen}");
    // Opening enrolls the discovered row under its own handle.
    let handle = seen["groupId"].as_str().unwrap().to_owned();
    let info = json!({"groupId": handle}).to_string();
    let target = json!({"groupId": handle, "channelId": general}).to_string();
    laptop.request(Operation::Open, &target).await.unwrap();

    // The laptop's count, read three ways.
    async fn unread(p: &mut Profile, target: &str, info: &str) -> [Value; 3] {
        let channel = p.request(Operation::ChannelInfo, target).await.unwrap();
        let group = p.request(Operation::Info, info).await.unwrap();
        let listed = p.request(Operation::List, "{}").await.unwrap();
        [
            channel["unread"].clone(),
            group["channels"][0]["unread"].clone(),
            listed["groups"][0]["channels"][0]["unread"].clone(),
        ]
    }
    let watch = json!({"groupId": handle, "channelIds": [general]});
    async fn message(w: &mut mousse_spaces_client::Watch, seq: &Value) {
        loop {
            let ev = w.next().await.unwrap();
            let messages = ev["messages"].as_array();
            if messages.is_some_and(|all| all.iter().any(|m| m["sequence"] == *seq)) {
                return;
            }
        }
    }
    let say = |text: &str, id: &str, group: &str| {
        json!({"groupId": group, "channelId": general, "clientMessageId": id,
            "text": text, "mentions": []})
        .to_string()
    };
    let (reply, mut w) = laptop.watch(&watch.to_string()).await.unwrap();
    let mut again = watch;
    again["places"] = json!({ general.clone(): reply["channels"][0]["place"] });

    // The desk writes; the node stops before the laptop reads the event.
    let late = desk
        .request(Operation::Send, &say("from the desk", "desk-1", &group))
        .await
        .unwrap()["sequence"]
        .clone();
    let _ = stop.send(());
    node.await.unwrap();
    while w.next().await.is_ok() {}
    drop((desk, laptop, jo, w));

    // The node is back (at another port). The catch-up and the replayed
    // event add nothing.
    let (port, ca, stop, _) = serve_node(&root, SPACE).await;
    let mut desk = open_profile(0, &ca);
    let mut laptop = open_profile(1, &ca);
    let mut jo = open_profile(2, &ca);
    desk.request(
        Operation::PassSupply,
        &make_pass(port, &dev1, "open", ep1, ada, None),
    )
    .await
    .unwrap();
    laptop
        .request(Operation::PassSupply, &laptop_open(port))
        .await
        .unwrap();
    jo.request(Operation::PassSupply, &jo_open(port))
        .await
        .unwrap();
    assert_eq!(unread(&mut laptop, &target, &info).await, [0, 0, 0]);
    let (_, mut w) = laptop.watch(&again.to_string()).await.unwrap();
    message(&mut w, &late).await;
    assert_eq!(unread(&mut laptop, &target, &info).await, [0, 0, 0]);

    // The laptop reads past the desk's next message before its event comes.
    let late = desk
        .request(Operation::Send, &say("again", "desk-2", &group))
        .await
        .unwrap()["sequence"]
        .clone();
    laptop.request(Operation::Open, &target).await.unwrap();
    message(&mut w, &late).await;
    assert_eq!(unread(&mut laptop, &target, &info).await, [0, 0, 0]);

    // Jo's message counts on the laptop.
    let jos = jo
        .request(Operation::Send, &say("from Jo", "jo-msg-1", &jo_group))
        .await
        .unwrap()["sequence"]
        .clone();
    message(&mut w, &jos).await;
    assert_eq!(unread(&mut laptop, &target, &info).await, [1, 1, 1]);
    drop(w);
    let _ = stop.send(());
}

/// On the same Mousse ID's second computer, the handle `groups.list` gives a
/// discovered Group works for every op, before opening enrolls the Group
/// under its binding's handle and after. Either handle works then. A handle
/// the client never gave out is still refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_discovered_groups_listed_handle_works_for_every_op() {
    use mousse_spaces_client::{Operation, Profile};
    let data = tempfile::tempdir().unwrap();
    let desk_dir = tempfile::tempdir().unwrap();
    let laptop_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        protect(desk_dir.path(), 0o700);
        protect(laptop_dir.path(), 0o700);
    }
    let (port, ca, stop) = node(&data.path().join("node")).await;
    let issuer = key(0x11);
    let server_key = key(1).public_key();
    let open_profile = |dir: &Path, pid: Id| {
        let mut p = Profile::open_hosted(dir, pid).unwrap();
        p.set_plus_issuers(vec![issuer.public_key()]);
        p.set_hosted_roots(Some(vec![ca.clone()]));
        p
    };
    let make_pass = |device: &PublicKey, purpose: &str, ep: [u8; 32]| {
        let mut pass = claims(&issuer, &server_key, 1, device, purpose, 120_000);
        pass.endpoint_ref = ep;
        let (bytes, expires) = sign(&issuer, pass);
        json!({
            "spaceId": hex::encode(SPACE),
            "purpose": purpose,
            "creationOpId": (purpose == "initialize").then_some(OP),
            "origin": format!("https://localhost:{port}"),
            "serverKey": hex::encode(server_key.as_bytes()),
            "pass": bytes,
            "expires": expires,
        })
        .to_string()
    };
    let public = |v: &Value| {
        PublicKey::from_sec1(&hex::decode(v["devicePublicKey"].as_str().unwrap()).unwrap()).unwrap()
    };
    let mut desk = open_profile(desk_dir.path(), [1; 16]);
    let create =
        json!({"target": "hosted", "opId": OP, "name": "Atlas", "displayName": "Ada"}).to_string();
    let dev1 = public(&desk.request(Operation::Create, &create).await.unwrap());
    desk.request(
        Operation::PassSupply,
        &make_pass(&dev1, "initialize", [0xe1; 32]),
    )
    .await
    .unwrap();
    let created = desk.request(Operation::Create, &create).await.unwrap();
    let group = created["groupId"].as_str().unwrap().to_owned();
    let general = created["channelId"].as_str().unwrap().to_owned();
    desk.request(Operation::PassSupply, &make_pass(&dev1, "open", [0xe1; 32]))
        .await
        .unwrap();

    // The laptop lists the Group and watches it with the listed handle,
    // with no groups.info first.
    let mut laptop = open_profile(laptop_dir.path(), [2; 16]);
    laptop
        .request(
            Operation::HostedSync,
            &json!({"spaces": [{"spaceId": hex::encode(SPACE), "state": "active", "epoch": 1,
                "owned": true, "name": "Atlas"}], "complete": true})
            .to_string(),
        )
        .await
        .unwrap();
    let listed = laptop.request(Operation::List, "{}").await.unwrap();
    let old = listed["groups"][0]["groupId"].as_str().unwrap().to_owned();
    let watch = |handle: &str| json!({"groupId": handle, "channelIds": [general]}).to_string();
    let refused = |r: mousse_spaces_client::Result<(Value, _)>| r.map(|_| ()).unwrap_err();
    // A malformed watch enrolls nothing.
    let empty = json!({"groupId": old, "channelIds": []}).to_string();
    assert_eq!(
        refused(laptop.watch(&empty).await).code(),
        "invalid_request"
    );
    let still = laptop.request(Operation::List, "{}").await.unwrap();
    assert_eq!(still["groups"][0]["discovered"], true, "{still}");
    assert_eq!(
        refused(laptop.watch(&watch(&old)).await).code(),
        "pass_required"
    );
    let dev2 = public(&laptop.take_events()[0]);
    laptop
        .request(Operation::PassSupply, &make_pass(&dev2, "open", [0xe2; 32]))
        .await
        .unwrap();
    let (watching, mut live) = laptop.watch(&watch(&old)).await.unwrap();
    // Replies name the binding's handle, as groups.info does.
    let bound = watching["groupId"].as_str().unwrap().to_owned();
    assert_ne!(bound, old);
    assert_eq!(laptop.watched_handle(&old), bound);
    let say = |id: &str| {
        json!({"groupId": group, "channelId": general, "clientMessageId": id,
            "text": "hi", "mentions": []})
        .to_string()
    };
    let sent = desk.request(Operation::Send, &say("d1")).await.unwrap();
    let event = live.next().await.unwrap();
    assert_eq!(event["reason"], "messages", "{event}");
    assert_eq!(event["messages"][0]["sequence"], sent["sequence"]);
    assert_eq!(event["groupId"], bound.as_str());

    // Other ops take the listed handle too, and groups.info then names the
    // binding: either handle works for a watch.
    let channel = json!({"groupId": old, "channelId": general}).to_string();
    assert_eq!(
        laptop
            .request(Operation::ChannelInfo, &channel)
            .await
            .unwrap()["groupId"],
        bound.as_str()
    );
    let mine = json!({"groupId": old, "channelId": general, "clientMessageId": "l1",
        "text": "from the laptop", "mentions": []})
    .to_string();
    assert!(laptop.request(Operation::Send, &mine).await.unwrap()["sequence"].is_string());
    for handle in [&old, &bound] {
        let info = json!({"groupId": handle}).to_string();
        let seen = laptop.request(Operation::Info, &info).await.unwrap();
        assert_eq!(seen["groupId"], bound.as_str());
        laptop.watch(&watch(handle)).await.unwrap();
    }

    // A handle this client never gave out is refused, as before.
    let forged = hex::encode([0x42; 16]);
    assert_eq!(laptop.watched_handle(&forged), forged);
    assert_eq!(
        refused(laptop.watch(&watch(&forged)).await).code(),
        "access_denied"
    );
    let info = json!({"groupId": forged}).to_string();
    let error = laptop.request(Operation::Info, &info).await.unwrap_err();
    assert_eq!(error.code(), "access_denied");
    let channel = json!({"groupId": forged, "channelId": general}).to_string();
    let error = laptop
        .request(Operation::ChannelInfo, &channel)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "access_denied");
    let _ = stop.send(());
}

/// A Group opened while the device was signed in to another Mousse ID keeps
/// its saved key. Once the device signs in to the member's Mousse ID, that same
/// key joins the person's own member with the history intact. A device the
/// owner then revokes stays refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_saved_under_another_mousse_id_joins_once_signed_in() {
    use mousse_spaces_client::{Operation, Profile};
    let data = tempfile::tempdir().unwrap();
    let p1_dir = tempfile::tempdir().unwrap();
    let p2_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        protect(p1_dir.path(), 0o700);
        protect(p2_dir.path(), 0o700);
    }
    let root = data.path().join("node");
    let issuer = key(0x11);
    let server_key = key(1).public_key();
    let open_profile = |dir: &Path, pid: Id, ca: &Vec<u8>| {
        let mut p = Profile::open_hosted(dir, pid).unwrap();
        p.set_plus_issuers(vec![issuer.public_key()]);
        p.set_hosted_roots(Some(vec![ca.clone()]));
        p
    };
    let make_pass =
        |port: u16, device: &PublicKey, purpose: &str, ep: [u8; 32], person: [u8; 32]| {
            let mut pass = claims(&issuer, &server_key, 1, device, purpose, 120_000);
            pass.endpoint_ref = ep;
            pass.person_ref = person;
            let (bytes, expires) = sign(&issuer, pass);
            json!({
            "spaceId": hex::encode(SPACE),
            "purpose": purpose,
            "creationOpId": (purpose == "initialize").then_some("0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c"),
            "origin": format!("https://localhost:{port}"),
            "serverKey": hex::encode(server_key.as_bytes()),
            "pass": bytes,
            "expires": expires,
        })
        .to_string()
        };
    let public = |v: &serde_json::Value| {
        PublicKey::from_sec1(&hex::decode(v["devicePublicKey"].as_str().unwrap()).unwrap()).unwrap()
    };
    let (ep1, ep2) = ([0xe1; 32], [0xe2; 32]);

    // Device 1 creates the Group and writes in it.
    stage_node(&root, SPACE);
    let (port, ca, stop, node) = serve_node(&root, SPACE).await;
    let mut p1 = open_profile(p1_dir.path(), [1; 16], &ca);
    let create = json!({"target": "hosted", "opId": "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
        "name": "testing", "displayName": "Ada"})
    .to_string();
    let dev1 = public(&p1.request(Operation::Create, &create).await.unwrap());
    p1.request(
        Operation::PassSupply,
        &make_pass(port, &dev1, "initialize", ep1, [7; 32]),
    )
    .await
    .unwrap();
    let created = p1.request(Operation::Create, &create).await.unwrap();
    let g1 = json!({"groupId": created["groupId"]}).to_string();
    let general = created["channelId"].as_str().unwrap().to_owned();
    p1.request(
        Operation::PassSupply,
        &make_pass(port, &dev1, "open", ep1, [7; 32]),
    )
    .await
    .unwrap();
    let member = p1.request(Operation::Info, &g1).await.unwrap()["myMemberId"].clone();
    p1.request(
        Operation::Send,
        &json!({"groupId": created["groupId"], "channelId": general, "clientMessageId": "m1",
            "text": "before", "mentions": []})
        .to_string(),
    )
    .await
    .unwrap();

    // Device 2, signed in to another Mousse ID, lists it with no name, as Plus
    // answers, and is refused.
    let mut p2 = open_profile(p2_dir.path(), [2; 16], &ca);
    p2.request(
        Operation::HostedSync,
        &json!({"spaces": [{"spaceId": hex::encode(SPACE), "state": "active", "epoch": 0,
            "owned": true}], "complete": true})
        .to_string(),
    )
    .await
    .unwrap();
    let listed = p2.request(Operation::List, "{}").await.unwrap();
    let info = json!({"groupId": listed["groups"][0]["groupId"]}).to_string();
    let mut dev2 = None;
    for _ in 0..2 {
        let error = p2.request(Operation::Info, &info).await.unwrap_err();
        assert_eq!(error.code(), "pass_required");
        dev2 = Some(public(&p2.take_events()[0]));
        p2.request(
            Operation::PassSupply,
            &make_pass(port, dev2.as_ref().unwrap(), "open", ep2, [8; 32]),
        )
        .await
        .unwrap();
    }
    let dev2 = dev2.unwrap();
    let error = p2.request(Operation::Info, &info).await.unwrap_err();
    assert_eq!(error.code(), "access_denied");
    // An empty complete list keeps the row, because it holds a key.
    p2.request(Operation::HostedSync, r#"{"spaces":[],"complete":true}"#)
        .await
        .unwrap();
    let kept = p2.request(Operation::List, "{}").await.unwrap();
    assert_eq!(kept["groups"][0]["discovered"], true);
    let fallback = format!("Group {}", &hex::encode(SPACE)[..6]);
    assert_eq!(kept["groups"][0]["name"], fallback.as_str());
    drop((p1, p2));
    let _ = stop.send(());
    node.await.unwrap();

    // The node restarts, and both devices restart; device 2 is now signed in
    // to the member's Mousse ID.
    let (port, ca, stop, _) = serve_node(&root, SPACE).await;
    let mut p1 = open_profile(p1_dir.path(), [1; 16], &ca);
    let mut p2 = open_profile(p2_dir.path(), [2; 16], &ca);
    let error = p2.request(Operation::List, "{}").await.unwrap_err();
    assert_eq!(error.code(), "pass_required");
    assert_eq!(public(&p2.take_events()[0]).as_bytes(), dev2.as_bytes());
    p2.request(
        Operation::PassSupply,
        &make_pass(port, &dev2, "open", ep2, [7; 32]),
    )
    .await
    .unwrap();
    let joined = p2.request(Operation::List, "{}").await.unwrap()["groups"][0].clone();
    assert!(joined.get("discovered").is_none());
    assert_eq!(joined["name"], "testing");
    assert_eq!(joined["myMemberId"], member);
    let g2 = json!({"groupId": joined["groupId"]}).to_string();
    let opened = p2
        .request(
            Operation::Open,
            &json!({"groupId": joined["groupId"], "channelId": general}).to_string(),
        )
        .await
        .unwrap();
    assert_eq!(opened["messages"][0]["text"], "before");

    // Device 1 revokes device 2: refused for good, and device 1 keeps working.
    p1.request(
        Operation::PassSupply,
        &make_pass(port, &dev1, "open", ep1, [7; 32]),
    )
    .await
    .unwrap();
    let revision = p1.request(Operation::Info, &g1).await.unwrap()["revision"].clone();
    let devices = p1
        .request(
            Operation::Devices,
            &json!({"action": "list", "groupId": created["groupId"]}).to_string(),
        )
        .await
        .unwrap();
    let other = devices["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["current"] == false)
        .unwrap()["deviceId"]
        .clone();
    p1.request(
        Operation::Devices,
        &json!({"action": "revoke", "groupId": created["groupId"], "opId": "rev-1",
            "expectedRevision": revision, "deviceId": other})
        .to_string(),
    )
    .await
    .unwrap();
    let mut last = String::new();
    for _ in 0..4 {
        let error = p2.request(Operation::Info, &g2).await.unwrap_err();
        last = error.code().to_owned();
        if last != "pass_required" {
            break;
        }
        p2.take_events();
        p2.request(
            Operation::PassSupply,
            &make_pass(port, &dev2, "open", ep2, [7; 32]),
        )
        .await
        .unwrap();
    }
    assert_eq!(last, "access_denied");
    p1.request(Operation::Info, &g1).await.unwrap();
    let _ = stop.send(());
}

/// How the stand-in Plus and node treat one Space in the tests below.
#[derive(Clone, Copy, PartialEq)]
enum Space {
    Well,
    /// Plus answers `resolve` with this error.
    Plus(u16, &'static str),
    /// Plus gives no answer at all.
    Silent,
    /// The node Plus names is on this port, where nothing listens.
    Node(u16),
    /// The pass names another node than the one that answers.
    Imposter,
    /// The node refuses the pass.
    Refused,
    /// The pass is good for this long, and close to its end.
    Due(u64),
}

const BEACON: Id = [0x77; 16];
type Answer = std::future::Ready<Option<(u16, Vec<u8>)>>;

/// Plus as a phone sees it. `spaces` says how each Space behaves.
fn phone_plus(
    port: u16,
    spaces: impl Fn(Id) -> Space + Clone,
) -> impl Fn(&'static str, Vec<u8>) -> Answer + Clone {
    use mousse_net_core::cbor::{
        self, Fields,
        Value::{Array, Bytes, Map, Text, Uint},
    };
    move |route, body| {
        let issuer = key(0x11);
        let mut f = Fields::decode(&body).unwrap();
        let ok = |fields| Some((200, cbor::encode(&Map(fields))));
        std::future::ready(match route {
            "/v1/spaces/issuers" => ok(vec![
                (1, Uint(1)),
                (
                    2,
                    Array(vec![Map(vec![(
                        2,
                        Bytes(issuer.public_key().as_bytes().to_vec()),
                    )])]),
                ),
            ]),
            "/v1/spaces/reserve" => ok(vec![
                (1, Bytes(SPACE.to_vec())),
                (2, Text("reserved".into())),
            ]),
            "/v1/spaces/resolve" => {
                let space: Id = f.fixed(2).unwrap();
                let device = PublicKey::from_sec1(&f.bytes(3).unwrap()).unwrap();
                let state = spaces(space);
                let node = if state == Space::Imposter { 2 } else { 1 };
                let node = key(node).public_key();
                let mut pass = claims(&issuer, &node, 1, &device, &f.text(4).unwrap(), 120_000);
                pass.space_id = space;
                pass.endpoint_ref = device.fingerprint();
                if state == Space::Refused {
                    pass.epoch = 2;
                }
                if let Space::Due(left) = state {
                    pass.issued_at -= 80_000;
                    pass.expires = pass.issued_at + 80_000 + left;
                }
                let port = match state {
                    Space::Plus(status, code) => {
                        let body = cbor::encode(&Map(vec![(1, Text(code.into()))]));
                        return std::future::ready(Some((status, body)));
                    }
                    Space::Silent => return std::future::ready(None),
                    Space::Node(port) => port,
                    _ => port,
                };
                let (signed, expires) = sign(&issuer, pass);
                ok(vec![
                    (1, Text(format!("wss://localhost:{port}"))),
                    (2, Bytes(node.as_bytes().to_vec())),
                    (4, Bytes(hex::decode(signed).unwrap())),
                    (5, Uint(expires)),
                ])
            }
            _ => panic!("{route}"),
        })
    }
}

/// Pages through the list as the phone does.
async fn phone_list<F>(p: &mut mousse_spaces_client::Profile, post: F) -> Result<Vec<Value>, String>
where
    F: Fn(&'static str, Vec<u8>) -> Answer + Clone,
{
    let mut groups = Vec::new();
    let mut input = json!({});
    loop {
        let page = p
            .plus_request("groups.list", &input.to_string(), post.clone())
            .await
            .map_err(|e| e.code().to_owned())?;
        groups.extend(page["groups"].as_array().unwrap().iter().cloned());
        match page.get("next") {
            Some(next) => input = json!({ "cursor": next }),
            None => return Ok(groups),
        }
    }
}

/// A node with one Group, "Atlas", made on another device of the same person.
struct Atlas {
    port: u16,
    ca: Vec<u8>,
    /// The device that made it.
    maker: mousse_spaces_client::Profile,
    _stop: tokio::sync::oneshot::Sender<()>,
    _dirs: [tempfile::TempDir; 2],
}

fn hosted_profile(dir: &Path, id: Id, ca: &[u8]) -> mousse_spaces_client::Profile {
    #[cfg(unix)]
    protect(dir, 0o700);
    let mut p = mousse_spaces_client::Profile::open_hosted(dir, id).unwrap();
    p.set_hosted_roots(Some(vec![ca.to_vec()]));
    p
}

async fn atlas(maker: Id) -> Atlas {
    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let (port, ca, stop) = node(&dirs[0].path().join("node")).await;
    let mut maker = hosted_profile(dirs[1].path(), maker, &ca);
    let input = json!({"opId":OP,"target":"hosted","name":"Atlas","displayName":"Ada"});
    let made = maker
        .plus_request(
            "groups.create",
            &input.to_string(),
            phone_plus(port, |_| Space::Well),
        )
        .await
        .unwrap();
    assert_eq!(made["state"], "created");
    Atlas {
        port,
        ca,
        maker,
        _stop: stop,
        _dirs: dirs,
    }
}

/// Plus lists these Spaces for this person, without names, as it does.
async fn discover(p: &mut mousse_spaces_client::Profile, spaces: &[Id]) {
    let spaces: Vec<Value> = spaces
        .iter()
        .map(|s| json!({"spaceId":hex::encode(s),"state":"active","epoch":0}))
        .collect();
    p.request(
        mousse_spaces_client::Operation::HostedSync,
        &json!({"spaces":spaces,"complete":true}).to_string(),
    )
    .await
    .unwrap();
}

/// Taps every Group found on Plus, which gives this device a key for each.
async fn tap_all<F>(p: &mut mousse_spaces_client::Profile, post: F) -> Vec<Result<Value, String>>
where
    F: Fn(&'static str, Vec<u8>) -> Answer + Clone,
{
    let found = p
        .request(mousse_spaces_client::Operation::List, "{}")
        .await
        .unwrap();
    let mut taps = Vec::new();
    for group in found["groups"].as_array().unwrap() {
        let input = json!({ "groupId": group["groupId"] }).to_string();
        taps.push(
            p.plus_request("groups.info", &input, post.clone())
                .await
                .map_err(|e| e.code().to_owned()),
        );
    }
    taps
}

/// A phone that never made a Group has no Plus issuer keys yet. Tapping a
/// Group made elsewhere used to fail, and the list with it from then on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_phone_opens_a_group_made_elsewhere() {
    let atlas = atlas([1; 16]).await;
    let dir = tempfile::tempdir().unwrap();
    let post = phone_plus(atlas.port, |_| Space::Well);
    let mut phone = hosted_profile(dir.path(), [2; 16], &atlas.ca);
    discover(&mut phone, &[SPACE]).await;
    let taps = tap_all(&mut phone, post.clone()).await;
    let list = phone_list(&mut phone, post.clone()).await;
    drop(phone);
    let mut phone = hosted_profile(dir.path(), [2; 16], &atlas.ca);
    let restarted = phone_list(&mut phone, post).await;
    assert_eq!(taps[0].as_ref().map(|g| &g["name"]), Ok(&json!("Atlas")));
    assert_eq!(list.unwrap()[0]["name"], "Atlas");
    let restarted = restarted.unwrap()[0].clone();
    assert_eq!(restarted["name"], "Atlas");

    // While it cannot be reached it keeps its place and its name.
    drop(phone);
    let mut phone = hosted_profile(dir.path(), [2; 16], &atlas.ca);
    let busy = phone_plus(atlas.port, |_| Space::Plus(503, "no_capacity"));
    let list = phone_list(&mut phone, busy).await.unwrap();
    assert_eq!(list[0]["groupId"], restarted["groupId"]);
    assert_eq!(
        (&list[0]["name"], &list[0]["unreachable"]),
        (&json!("Atlas"), &json!("no_capacity"))
    );
}

const RESOLVE: Option<&str> = Some("/v1/spaces/resolve");

/// Counts what reaches Plus on `only` (every route when `None`), then answers
/// as `post` does.
fn counted<'a, F>(
    post: F,
    calls: &'a std::sync::atomic::AtomicUsize,
    only: Option<&'static str>,
) -> impl Fn(&'static str, Vec<u8>) -> Answer + Clone + 'a
where
    F: Fn(&'static str, Vec<u8>) -> Answer + Clone + 'a,
{
    move |route, body| {
        if only.is_none_or(|only| only == route) {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        post(route, body)
    }
}

/// A phone that opened a channel through Plus reads the page below `before`
/// with the Group ID open returned, and again after a restart, when its pass
/// is gone and one renewal brings it back, as for open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_phone_reads_older_history_through_plus() {
    let atlas = atlas([1; 16]).await;
    let dir = tempfile::tempdir().unwrap();
    let well = phone_plus(atlas.port, |_| Space::Well);
    let mut phone = hosted_profile(dir.path(), [2; 16], &atlas.ca);
    discover(&mut phone, &[SPACE]).await;
    let group = tap_all(&mut phone, well.clone()).await.remove(0).unwrap();
    let channel = group["channels"][0]["channelId"].clone();
    for (n, text) in ["one", "two", "three"].iter().enumerate() {
        let send = json!({"groupId":group["groupId"],"channelId":channel,
            "clientMessageId":format!("m{n}"),"text":text,"mentions":[]});
        phone
            .plus_request("groups.send", &send.to_string(), well.clone())
            .await
            .unwrap();
    }
    let open = json!({"groupId":group["groupId"],"channelId":channel}).to_string();
    let opened = phone
        .plus_request("groups.open", &open, well.clone())
        .await
        .unwrap();
    assert_eq!(opened["head"], "3");
    let older = json!({"groupId":opened["groupId"],"channelId":channel,"before":"3"}).to_string();
    let page = phone
        .plus_request("groups.history", &older, well.clone())
        .await
        .unwrap();
    let texts: Vec<_> = page["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| (m["sequence"].clone(), m["text"].clone()))
        .collect();
    assert_eq!(
        texts,
        [(json!("1"), json!("one")), (json!("2"), json!("two"))]
    );
    assert_eq!(page["head"], "3");

    // After a restart the keys are there and the pass is not: one resolve.
    drop(phone);
    let mut phone = hosted_profile(dir.path(), [2; 16], &atlas.ca);
    let resolves = std::sync::atomic::AtomicUsize::new(0);
    let older = json!({"groupId":opened["groupId"],"channelId":channel,"before":"2"}).to_string();
    let page = phone
        .plus_request("groups.history", &older, counted(well, &resolves, RESOLVE))
        .await
        .unwrap();
    assert_eq!(page["messages"][0]["text"], "one");
    assert_eq!(page["messages"].as_array().unwrap().len(), 1);
    assert_eq!(resolves.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(phone.take_events().is_empty(), "the need was met");
}

/// Somebody's phone puts their picture into a Group on Mousse Plus and reads
/// it there, and their computer has it in its list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_phone_sets_and_reads_a_picture_through_plus() {
    use sha2::{Digest, Sha256};
    let mut atlas = atlas([1; 16]).await;
    let dir = tempfile::tempdir().unwrap();
    let well = phone_plus(atlas.port, |_| Space::Well);
    let mut phone = hosted_profile(dir.path(), [2; 16], &atlas.ca);
    discover(&mut phone, &[SPACE]).await;
    let group = tap_all(&mut phone, well.clone()).await.remove(0).unwrap();
    // Four by four pixels.
    let data = "UklGRh4AAABXRUJQVlA4TBEAAAAvA8AAAAdQreIVuf+BiOh/AAA=";
    let raw = "524946461e000000574542505650384c110000002f03c000000750ade215b9ff8188e87f0000";
    let picture = json!(hex::encode(Sha256::digest(hex::decode(raw).unwrap())));
    let set = json!({"groupId":group["groupId"],"opId":"p-1",
        "expectedRevision":group["revision"],"picture":{"data":data}});
    let done = phone
        .plus_request("groups.picture.set", &set.to_string(), well.clone())
        .await
        .unwrap();
    assert_eq!(done["picture"], picture);
    let read = json!({"groupId":group["groupId"],"memberId":group["myMemberId"],
        "picture":picture});
    let got = phone
        .plus_request("groups.picture.read", &read.to_string(), well)
        .await
        .unwrap();
    assert_eq!(got["data"], data);

    let list = phone_plus(atlas.port, |_| Space::Well);
    let group = phone_list(&mut atlas.maker, list.clone()).await.unwrap()[0].clone();
    let input = json!({"groupId":group["groupId"]}).to_string();
    let info = atlas.maker.plus_request("groups.info", &input, list).await;
    assert_eq!(info.unwrap()["members"][0]["picture"], picture);
}

/// A device the node refuses gets `access_denied` from history, as from open,
/// after at most one renewal. A channel it may not read is denied with no
/// renewal at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_phone_is_denied_history_as_open() {
    let atlas = atlas([1; 16]).await;
    let dir = tempfile::tempdir().unwrap();
    let mut phone = hosted_profile(dir.path(), [2; 16], &atlas.ca);
    discover(&mut phone, &[SPACE]).await;
    let well = phone_plus(atlas.port, |_| Space::Well);
    let group = tap_all(&mut phone, well.clone()).await.remove(0).unwrap();
    let channel = group["channels"][0]["channelId"].clone();
    let open = json!({"groupId":group["groupId"],"channelId":channel}).to_string();
    let older = json!({"groupId":group["groupId"],"channelId":channel,"before":"1"}).to_string();
    let input = |method| {
        if method == "groups.open" {
            &open
        } else {
            &older
        }
    };

    // With a good pass, a channel this device is not in.
    let other = hex::encode([3u8; 16]);
    for (method, input) in [
        (
            "groups.open",
            json!({"groupId":group["groupId"],"channelId":other}),
        ),
        (
            "groups.history",
            json!({"groupId":group["groupId"],"channelId":other,"before":"1"}),
        ),
    ] {
        let resolves = std::sync::atomic::AtomicUsize::new(0);
        let error = phone
            .plus_request(
                method,
                &input.to_string(),
                counted(well.clone(), &resolves, RESOLVE),
            )
            .await
            .unwrap_err();
        let resolves = resolves.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!((error.code(), resolves), ("access_denied", 0), "{method}");
    }

    let refused = phone_plus(atlas.port, |_| Space::Refused);
    for (first, then) in [
        ("groups.history", "groups.open"),
        ("groups.open", "groups.history"),
    ] {
        // Each starts without a pass, as after a restart.
        drop(phone);
        phone = hosted_profile(dir.path(), [2; 16], &atlas.ca);
        let mut seen = Vec::new();
        for method in [first, then] {
            let resolves = std::sync::atomic::AtomicUsize::new(0);
            let post = counted(refused.clone(), &resolves, RESOLVE);
            let error = phone
                .plus_request(method, input(method), post)
                .await
                .unwrap_err();
            let resolves = resolves.load(std::sync::atomic::Ordering::SeqCst);
            seen.push((error.code().to_owned(), resolves));
        }
        // The first has no pass and renews once; neither renews again.
        assert_eq!(seen[0], ("access_denied".to_owned(), 1), "{first} first");
        assert_eq!(seen[1].0, "access_denied", "{first} first");
        assert!(seen[1].1 <= 1, "{first} first: {seen:?}");
    }
}

/// A malformed history read is refused before anything reaches Plus or the
/// node, and history does not enrol a discovered Group: callers open first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_history_read_reaches_nothing() {
    let atlas = atlas([1; 16]).await;
    let dir = tempfile::tempdir().unwrap();
    let mut phone = hosted_profile(dir.path(), [2; 16], &atlas.ca);
    discover(&mut phone, &[SPACE]).await;
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let well = phone_plus(atlas.port, |_| Space::Well);
    let found = phone
        .request(mousse_spaces_client::Operation::List, "{}")
        .await
        .unwrap();
    let discovered = found["groups"][0]["groupId"].clone();
    let channel = hex::encode([3u8; 16]);
    let read = |extra: Value| {
        let mut input = json!({"groupId":discovered,"channelId":channel});
        input
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        input.to_string()
    };
    for (input, code) in [
        (read(json!({"before":"01"})), "invalid_request"),
        (read(json!({"before":"-1"})), "invalid_request"),
        (read(json!({"before":"x"})), "invalid_request"),
        (read(json!({"before":2})), "invalid_request"),
        (read(json!({"before":"2","after":"1"})), "invalid_request"),
        (
            read(json!({"before":"2","channelId":"00"})),
            "invalid_request",
        ),
        // A discovered Group is not enrolled by history.
        (read(json!({})), "access_denied"),
        (read(json!({"before":"2"})), "access_denied"),
    ] {
        let error = phone
            .plus_request(
                "groups.history",
                &input,
                counted(well.clone(), &calls, None),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), code, "{input}");
    }
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    let found = phone
        .request(mousse_spaces_client::Operation::List, "{}")
        .await
        .unwrap();
    assert_eq!(found["groups"][0]["groupId"], discovered);
    assert_eq!(found["groups"][0]["discovered"], true);
}

/// A watch is refused without a pass. One renewal asks Plus once, and the
/// watch then starts. A refusal by Plus changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_without_a_pass_starts_after_one_renewal() {
    let atlas = atlas([1; 16]).await;
    let dir = tempfile::tempdir().unwrap();
    let mut phone = hosted_profile(dir.path(), [2; 16], &atlas.ca);
    discover(&mut phone, &[SPACE]).await;
    let well = phone_plus(atlas.port, |_| Space::Well);
    let group = tap_all(&mut phone, well.clone()).await.remove(0).unwrap();
    let handle = group["groupId"].as_str().unwrap().to_owned();
    let input = json!({"groupId":handle,"channelIds":[group["channels"][0]["channelId"]]});
    let input = input.to_string();
    // After a restart the keys are there and the pass is not.
    drop(phone);
    let mut phone = hosted_profile(dir.path(), [2; 16], &atlas.ca);
    let refused = |r: mousse_spaces_client::Result<_>| r.map(|_: (Value, _)| ()).unwrap_err();
    assert_eq!(refused(phone.watch(&input).await).code(), "pass_required");

    let gone = phone_plus(atlas.port, |_| Space::Plus(404, "not_found"));
    let error = phone.plus_renew(&handle, gone).await.unwrap_err();
    assert_eq!(error.code(), "not_found");
    assert_eq!(refused(phone.watch(&input).await).code(), "pass_required");
    let error = phone.plus_renew("other", well.clone()).await.unwrap_err();
    assert_eq!(error.code(), "access_denied");

    let asked = std::sync::atomic::AtomicUsize::new(0);
    let counted = |path: &'static str, body: Vec<u8>| {
        if path == "/v1/spaces/resolve" {
            asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        well(path, body)
    };
    phone.plus_renew(&handle, counted).await.unwrap();
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    phone.watch(&input).await.unwrap();
}

/// The node takes a new pass on the open socket. That ends an earlier refusal,
/// so a later one is again the first, and not the final word.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pass_renewed_on_an_open_watch_ends_an_earlier_refusal() {
    let atlas = atlas([1; 16]).await;
    let dir = tempfile::tempdir().unwrap();
    let mut phone = hosted_profile(dir.path(), [2; 16], &atlas.ca);
    discover(&mut phone, &[SPACE]).await;
    let post = |state| phone_plus(atlas.port, move |_| state);
    let group = tap_all(&mut phone, post(Space::Well)).await.remove(0);
    let group = group.unwrap();
    let handle = group["groupId"].as_str().unwrap();
    let input = json!({"groupId":handle,"channelIds":[group["channels"][0]["channelId"]]});
    let input = input.to_string();
    phone
        .plus_renew(handle, post(Space::Due(16_000)))
        .await
        .unwrap();
    let (_, mut live) = phone.watch(&input).await.unwrap();
    let wait = std::time::Duration::from_secs(5);
    let event = tokio::time::timeout(wait, live.next()).await;
    assert_eq!(event.unwrap().unwrap()["ev"], "pass.needed");

    // A list meets a refusal, and then a good pass comes.
    phone
        .plus_renew(handle, post(Space::Refused))
        .await
        .unwrap();
    phone_list(&mut phone, post(Space::Silent)).await.ok();
    phone
        .plus_renew(handle, post(Space::Due(22_000)))
        .await
        .unwrap();
    // The same watch goes on: it asks for the one after.
    let event = tokio::time::timeout(wait, live.next()).await;
    assert_eq!(event.unwrap().unwrap()["ev"], "pass.needed");

    let refused = |r: mousse_spaces_client::Result<_>| r.map(|_: (Value, _)| ()).unwrap_err();
    phone
        .plus_renew(handle, post(Space::Refused))
        .await
        .unwrap();
    assert_eq!(refused(phone.watch(&input).await).code(), "pass_required");
    // Twice in a row it is the final word.
    phone
        .plus_renew(handle, post(Space::Refused))
        .await
        .unwrap();
    assert_eq!(refused(phone.watch(&input).await).code(), "access_denied");
}

/// Whatever goes wrong with a renewal, the pass that is there stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewal_that_fails_or_comes_too_late_keeps_the_pass() {
    let atlas = atlas([1; 16]).await;
    let dir = tempfile::tempdir().unwrap();
    let mut phone = hosted_profile(dir.path(), [2; 16], &atlas.ca);
    discover(&mut phone, &[SPACE]).await;
    let post = |state| phone_plus(atlas.port, move |_| state);
    let group = tap_all(&mut phone, post(Space::Well)).await.remove(0);
    let group = group.unwrap();
    let handle = group["groupId"].as_str().unwrap();
    let input = json!({"groupId":handle,"channelIds":[group["channels"][0]["channelId"]]});
    let input = input.to_string();
    for (state, code) in [
        (Space::Silent, "offline"),
        (Space::Plus(401, "unauthorized"), "signed_out"),
        (Space::Plus(503, "no_capacity"), "no_capacity"),
        // Three seconds are too few for the next login.
        (Space::Due(3_000), "unavailable"),
    ] {
        let error = phone.plus_renew(handle, post(state)).await.unwrap_err();
        assert_eq!(error.code(), code);
        phone.watch(&input).await.unwrap();
    }
    // The app stopped waiting for it.
    let never = phone.plus_renew(handle, |_, _| std::future::pending());
    let wait = std::time::Duration::from_millis(50);
    assert!(tokio::time::timeout(wait, never).await.is_err());
    phone.watch(&input).await.unwrap();
}

/// A server that answers nothing costs the wait once per listing, however
/// many Groups it holds, and the next listing asks it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_server_is_waited_for_once() {
    let atlas = atlas([1; 16]).await;
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    let dir = tempfile::tempdir().unwrap();
    let mut phone = hosted_profile(dir.path(), [2; 16], &atlas.ca);
    phone.set_plus_issuers(vec![key(0x11).public_key()]);
    discover(&mut phone, &[BEACON, [0x78; 16], [0x79; 16]]).await;
    tap_all(&mut phone, phone_plus(port, |_| Space::Silent)).await;
    for _ in 0..2 {
        let began = std::time::Instant::now();
        let list = phone_list(&mut phone, phone_plus(port, |_| Space::Well)).await;
        let codes: Vec<_> = list
            .unwrap()
            .iter()
            .map(|g| g["unreachable"].clone())
            .collect();
        assert_eq!(codes, ["unavailable"; 3]);
        let waited = began.elapsed().as_secs();
        assert!((5..20).contains(&waited), "{waited}s");
    }
}

/// Whatever is wrong with one Group, the others stay listed, and it stays in
/// the list with the reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_group_with_a_problem_never_hides_the_others() {
    let atlas = atlas([1; 16]).await;
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let nobody = closed.local_addr().unwrap().port();
    drop(closed);
    let mut wrong = Vec::new();
    for (bad, code) in [
        (Space::Plus(503, "no_capacity"), "no_capacity"),
        (Space::Plus(409, "conflict"), "conflict"),
        (Space::Plus(402, "not_plus"), "not_plus"),
        (Space::Plus(503, "issuer_not_ready"), "issuer_not_ready"),
        (Space::Plus(500, "internal"), "internal"),
        (Space::Node(nobody), "unavailable"),
        (Space::Imposter, "trust_failed"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut phone = hosted_profile(dir.path(), [2; 16], &atlas.ca);
        // The keys are pinned already, so only the bad Group differs.
        phone.set_plus_issuers(vec![key(0x11).public_key()]);
        let post = phone_plus(
            atlas.port,
            move |s| {
                if s == BEACON {
                    bad
                } else {
                    Space::Well
                }
            },
        );
        discover(&mut phone, &[SPACE, BEACON]).await;
        tap_all(&mut phone, post.clone()).await;
        let list = phone_list(&mut phone, post).await;
        let shown = list.as_ref().map(|groups| {
            let named = groups.iter().filter(|g| g["name"] == "Atlas").count();
            let reason = groups.iter().find_map(|g| g["unreachable"].as_str());
            (groups.len(), named, reason)
        });
        if shown != Ok((2, 1, Some(code))) {
            wrong.push(format!("{code}: {list:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A Group whose node refuses this device leaves the list, and the next one,
/// which needs a pass too, is still reached.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_group_does_not_use_up_the_next_ones_pass() {
    let mut wrong = Vec::new();
    // The order of the two follows from the profile ID: try both.
    for id in 1..=6 {
        let atlas = atlas([id; 16]).await;
        let mut phone = atlas.maker;
        discover(&mut phone, &[BEACON]).await;
        // Its own Group is admitted for now, so the list reaches Beacon.
        let well = phone_plus(atlas.port, |_| Space::Well);
        let found = phone_list(&mut phone, well).await.unwrap();
        let beacon = found.iter().find(|g| g["discovered"] == true).unwrap();
        let post = phone_plus(atlas.port, |s| match s {
            BEACON => Space::Plus(409, "conflict"),
            _ => Space::Refused,
        });
        let info = json!({ "groupId": beacon["groupId"] }).to_string();
        let tap = phone.plus_request("groups.info", &info, post.clone());
        assert!(tap.await.is_err());
        drop(phone);
        let mut phone = hosted_profile(atlas._dirs[1].path(), [id; 16], &atlas.ca);
        let list = phone_list(&mut phone, post).await;
        let seen: Option<Vec<_>> = list
            .as_ref()
            .ok()
            .map(|l| l.iter().map(|g| g["unreachable"].as_str()).collect());
        if seen != Some(vec![Some("conflict")]) {
            wrong.push(format!("{id}: {list:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Without any answer from Plus nothing can be listed, and the reason says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_answer_or_a_refused_sign_in_fails_the_whole_list() {
    let atlas = atlas([1; 16]).await;
    let dir = tempfile::tempdir().unwrap();
    let mut phone = hosted_profile(dir.path(), [2; 16], &atlas.ca);
    phone.set_plus_issuers(vec![key(0x11).public_key()]);
    discover(&mut phone, &[SPACE]).await;
    tap_all(&mut phone, phone_plus(atlas.port, |_| Space::Silent)).await;
    for (all, code) in [
        (Space::Silent, "offline"),
        (Space::Plus(401, "unauthorized"), "signed_out"),
    ] {
        let post = phone_plus(atlas.port, move |_| all);
        assert_eq!(phone_list(&mut phone, post).await, Err(code.to_owned()));
    }
}

/// A private server and Plus can hold a Group each under one ID. Neither takes
/// the other's place, handle, key or messages, now or after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hosted_group_and_a_private_one_with_its_id_stay_two_groups() {
    use mousse_net_core::cbor::{
        self,
        Value::{Bytes, Map, Text},
    };
    use mousse_spaces_client::{Enrollment, Operation, Profile};
    let dirs = [(); 4].map(|()| tempfile::tempdir().unwrap());
    let [private, node, maker, mine] = &dirs;
    let mut store = Service::open(private.path()).unwrap();
    let local = store.create(&key(3), [1; 16], "Private", "Mina").unwrap();
    let space = local.group;
    let (e, stop, task) = serve(store).await;
    let (port, ca, _stop) = node_of(&node.path().join("node"), space).await;
    let known = phone_plus(port, |_| Space::Well);
    let plus = move |route: &'static str, body: Vec<u8>| match route {
        "/v1/spaces/reserve" => {
            let reply = Map(vec![
                (1, Bytes(space.to_vec())),
                (2, Text("reserved".into())),
            ]);
            std::future::ready(Some((200, cbor::encode(&reply))))
        }
        _ => known(route, body),
    };
    let mut maker = hosted_profile(maker.path(), [1; 16], &ca);
    let input = json!({"opId":OP,"target":"hosted","name":"Atlas","displayName":"Ada"});
    let made = maker
        .plus_request("groups.create", &input.to_string(), plus.clone())
        .await
        .unwrap();
    assert_eq!(made["state"], "created");

    #[cfg(unix)]
    protect(mine.path(), 0o700);
    let open = |groups: &[u8]| {
        let enrolled = groups.iter().map(|&n| Enrollment {
            group: space,
            signer: Box::new(key(n)),
        });
        let mut p = Profile::open(mine.path(), [2; 16], e.clone(), enrolled.collect()).unwrap();
        p.set_hosted_roots(Some(vec![ca.clone()]));
        p.set_plus_issuers(vec![key(0x11).public_key()]);
        p
    };
    // Found on Plus first. Its handle is what the app keeps.
    let mut p = open(&[]);
    discover(&mut p, &[space]).await;
    let found = phone_list(&mut p, plus.clone()).await.unwrap();
    let saved = found[0]["groupId"].clone();
    drop(p);

    // The private one arrives. The other is still in the list, and its handle
    // opens it and nothing else.
    let mut p = open(&[3]);
    let rows = phone_list(&mut p, plus.clone()).await.unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["name"], "Private");
    let of_private = rows[0]["groupId"].clone();
    assert_eq!(rows[1]["groupId"], saved);
    let info = p
        .plus_request(
            "groups.info",
            &json!({"groupId":saved}).to_string(),
            plus.clone(),
        )
        .await
        .unwrap();
    assert_eq!(info["name"], "Atlas");
    let of_hosted = info["groupId"].clone();
    assert_ne!(of_hosted, of_private);
    // Only the private one has a server to name.
    for (handle, named) in [(&of_private, true), (&of_hosted, false)] {
        let list = json!({"action":"list","groupId":handle,"includeServer":true});
        let listed = p
            .plus_request("groups.devices", &list.to_string(), plus.clone())
            .await
            .unwrap();
        assert_eq!(listed.get("server").is_some(), named);
    }
    // A new device is never added on the private server by a hosted Group's ID.
    let add = json!({"action":"add","operationId":"add-1","group":hex::encode(space),
        "memberId":info["myMemberId"]});
    let refused = p.request(Operation::Devices, &add.to_string()).await;
    assert_eq!(refused.unwrap_err().code(), "unsupported");

    let both = [
        (&of_private, hex::encode(local.general), "for the server"),
        (
            &of_hosted,
            made["channelId"].as_str().unwrap().to_owned(),
            "for Plus",
        ),
    ];
    let mut sent = Vec::new();
    for round in 0..3 {
        for (n, (handle, channel, text)) in both.iter().enumerate() {
            let send = json!({"groupId":handle,"channelId":channel,"text":text,
                "clientMessageId":"same","mentions":[]});
            let receipt = p
                .plus_request("groups.send", &send.to_string(), plus.clone())
                .await
                .unwrap();
            if round == 0 {
                sent.push(receipt.clone());
            }
            assert_eq!(receipt, sent[n]);
            let page = json!({"groupId":handle,"channelId":channel});
            let page = p
                .plus_request("groups.open", &page.to_string(), plus.clone())
                .await
                .unwrap();
            let messages = page["messages"].as_array().unwrap();
            assert_eq!(messages.len(), 1);
            assert_eq!(messages[0]["text"], *text);
        }
        drop(p);
        p = open(&[3]);
        let rows = phone_list(&mut p, plus.clone()).await.unwrap();
        let name = |h: &Value| {
            let row = rows.iter().find(|r| r["groupId"] == *h).unwrap();
            row["name"].clone()
        };
        assert_eq!(rows.len(), 2);
        assert_eq!(name(&of_private), "Private");
        assert_eq!(name(&of_hosted), "Atlas");
    }

    // Signing out of Plus takes only the hosted one.
    p.request(Operation::HostedClear, "{}").await.unwrap();
    drop(p);
    let mut p = open(&[3]);
    let rows = phone_list(&mut p, plus.clone()).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["groupId"], of_private);
    let page = json!({"groupId":of_private,"channelId":hex::encode(local.general)});
    let page = p.request(Operation::Open, &page.to_string()).await.unwrap();
    assert_eq!(page["messages"][0]["text"], "for the server");
    drop((p, maker));
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A phone's key is in `client.sqlite` too. An older copy still has it, and the send is recovered. With a new file the
/// phone enrolls again as another device, and the saved send is refused rather than posted a second time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hosted_send_is_recovered_from_an_older_store_and_refused_after_a_new_enrollment() {
    let mut atlas = atlas([1; 16]).await;
    let post = phone_plus(atlas.port, |_| Space::Well);
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("client.sqlite");
    let open = || hosted_profile(dir.path(), [2; 16], &atlas.ca);
    let mut phone = open();
    discover(&mut phone, &[SPACE]).await;
    let group = tap_all(&mut phone, post.clone()).await.remove(0).unwrap();
    let handle = group["groupId"].clone();
    let general = group["channels"][0]["channelId"].clone();
    drop(phone);
    let saved = fs::read(&db).unwrap();
    let send = |n: u8| {
        json!({"groupId":handle,"channelId":general,"clientMessageId":hex::encode([n; 16]),
            "createdAt":now().unwrap() - 5_000,"text":"On my way","mentions":[]})
        .to_string()
    };
    let (first, later) = (send(1), send(2));
    let mut phone = open();
    let receipt = phone
        .plus_request("groups.send", &first, post.clone())
        .await
        .unwrap();
    assert_eq!(receipt["sequence"], "1");
    drop(phone);
    fs::write(&db, &saved).unwrap();

    let mut phone = open();
    let page = json!({"groupId":handle,"channelId":general,"before":"9",
        "clientMessageIds":[hex::encode([1; 16])]})
    .to_string();
    let read = async |phone: &mut mousse_spaces_client::Profile| {
        let page = phone
            .plus_request("groups.history", &page, post.clone())
            .await
            .unwrap();
        page["messages"].as_array().unwrap().clone()
    };
    let before = read(&mut phone).await;
    assert_eq!(before.len(), 1);
    assert!(before[0].get("clientMessageId").is_none());
    let again = phone
        .plus_request("groups.send", &first, post.clone())
        .await
        .unwrap();
    assert_eq!(again, receipt);
    let after = read(&mut phone).await;
    assert_eq!(after[0]["messageId"], receipt["messageId"]);
    assert_eq!(after[0]["clientMessageId"], hex::encode([1; 16]));
    let next = phone
        .plus_request("groups.send", &later, post.clone())
        .await
        .unwrap();
    assert_eq!(next["sequence"], "2");
    drop(phone);

    fs::remove_file(&db).unwrap();
    let mut phone = open();
    discover(&mut phone, &[SPACE]).await;
    let group = tap_all(&mut phone, post.clone()).await.remove(0).unwrap();
    assert_ne!(group["groupId"], handle);
    let refused = phone
        .plus_request("groups.send", &first, post.clone())
        .await
        .unwrap_err();
    assert_eq!(refused.code(), "access_denied");
    drop(phone);
    let made = phone_list(&mut atlas.maker, post.clone()).await.unwrap()[0]["groupId"].clone();
    let read = json!({"groupId":made,"channelId":general}).to_string();
    let there = atlas
        .maker
        .plus_request("groups.open", &read, post)
        .await
        .unwrap();
    assert_eq!(there["head"], "2");
}

/// D7 on a Plus-hosted Group in local mode, through the member's own hosted
/// session: a stale roster is refused with nothing registered, then the add
/// completes with one visible bot in its channel, and a lost reply's retry
/// returns the same bot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hosted_local_mode_personal_add_completes_with_one_visible_bot() {
    let data = tempfile::tempdir().unwrap();
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    #[cfg(unix)]
    protect(data.path(), 0o700);
    let (port, hosted_root, stop_node) = node(&data.path().join("managed")).await;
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
    let (_, reply) = p.call("groups.create", &create);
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
    let init = pass(&issuer, &device, "initialize", 120_000);
    p.call("groups.pass.supply", &supply("initialize", &init));
    let created = p.call("groups.create", &create).1["result"].clone();
    assert_eq!(created["state"], "created", "{created}");
    let group = created["groupId"].as_str().unwrap().to_owned();
    let open = pass(&issuer, &device, "open", 120_000);
    p.call("groups.pass.supply", &supply("open", &open));

    // The first list sends the creating device's genesis (no keepers): the
    // Group is in local mode, with the node as its one authority.
    p.call("groups.list", &json!({}));
    let at = json!({"groupId": group});
    let (_, listed) = p.call("groups.personal.list", &at);
    let roster = listed["result"].clone();
    assert!(roster["snapshotId"].is_string(), "{listed}");
    let me = p.call("groups.info", &at).1["result"]["myMemberId"].clone();
    let general = created["channelId"].as_str().unwrap().to_owned();
    let add = json!({"groupId": group, "channelId": general, "mousseBotId": "bot-notes",
        "opId": "add-1", "snapshotId": roster["snapshotId"], "rolesVersion": roster["rolesVersion"],
        "digest": "d".repeat(64),
        "admission": {"owner": me, "name": "Notes", "about": "", "skills": [], "grants": []}});
    let mut stale = add.clone();
    stale["opId"] = json!("add-0");
    stale["snapshotId"] = json!("0".repeat(64));
    assert_eq!(
        p.call("groups.personal.add", &stale).1["error"],
        "stale_revision"
    );
    assert_eq!(p.call("groups.info", &at).1["result"]["bots"], json!([]));
    let (_, added) = p.call("groups.personal.add", &add);
    let bot = added["result"]["botId"].clone();
    assert!(bot.is_string(), "{added}");
    assert_eq!(added["result"]["placed"], true, "{added}");
    let bots = p.call("groups.info", &at).1["result"]["bots"].clone();
    assert_eq!(bots.as_array().unwrap().len(), 1, "{bots}");
    assert_eq!(
        p.call("groups.personal.add", &add).1["result"]["botId"],
        bot
    );
    let status = json!({"groupId": group, "opId": "add-1", "digest": "d".repeat(64)});
    assert_eq!(
        p.call("groups.personal.status", &status).1["result"]["state"],
        "committed"
    );
    drop(p);
    let _ = stop_node.send(());
}

/// Desktop answers every `pass.needed`, then retries exactly once. So on a
/// fresh process an approvals call asks for the member pass and each run
/// bot's own `bot` pass together, before anything is opened or written;
/// with both supplied, the one retry asks for nothing more. (It then ends
/// at the approvals policy source, which does not verify yet.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cold_approvals_call_asks_for_member_and_bot_passes_together() {
    let data = tempfile::tempdir().unwrap();
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    #[cfg(unix)]
    protect(data.path(), 0o700);
    let (port, hosted_root, stop_node) = node(&data.path().join("managed")).await;
    fs::write(dir.join("hosted.der"), hosted_root).unwrap();
    let issuer = key(0x11);
    let server_key = hex::encode(key(1).public_key().as_bytes());
    let origin = format!("https://localhost:{port}");
    fs::write(
        dir.join("profile.json"),
        serde_json::to_vec(&json!({
            "version": 1,
            "profileId": hex::encode([0x45; 16]),
            "hostedRoots": "hosted.der",
            "plusIssuers": [hex::encode(issuer.public_key().as_bytes())]
        }))
        .unwrap(),
    )
    .unwrap();
    let supply = |purpose: &str, pass: &(String, u64), bot: Option<&str>| {
        let mut input = json!({
            "spaceId": hex::encode(SPACE),
            "purpose": purpose,
            "origin": origin,
            "serverKey": server_key,
            "pass": pass.0,
            "expires": pass.1
        });
        if purpose == "initialize" {
            input["creationOpId"] = json!(OP);
        }
        if let Some(bot) = bot {
            input["botKeyHash"] = json!(bot);
        }
        input
    };

    // A hosted Group with a bot this profile runs.
    let mut p = Pipe::start(dir);
    p.call("hello", &json!({"version": 2}));
    let create = json!({"target": "hosted", "opId": OP, "name": "Team", "displayName": "Ada"});
    let (_, reply) = p.call("groups.create", &create);
    let device = PublicKey::from_sec1(
        &hex::decode(reply["result"]["devicePublicKey"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let init = pass(&issuer, &device, "initialize", 120_000);
    p.call("groups.pass.supply", &supply("initialize", &init, None));
    let created = p.call("groups.create", &create).1["result"].clone();
    let group = created["groupId"].as_str().unwrap().to_owned();
    let open = pass(&issuer, &device, "open", 120_000);
    p.call("groups.pass.supply", &supply("open", &open, None));
    let rev = p.call("groups.info", &json!({"groupId": group})).1["result"]["revision"]
        .as_str()
        .unwrap()
        .to_owned();
    let reg = p.call(
        "groups.bots.register",
        &json!({"groupId": group, "opId": "reg-1", "expectedRevision": rev, "name": "Helper"}),
    );
    assert!(reg.1["result"]["botId"].is_string(), "{:?}", reg.1);
    drop(p.0.stdin.take());
    p.finish();

    // A fresh process: no pass in memory.
    let mut p = Pipe::start(dir);
    p.call("hello", &json!({"version": 2}));
    let (events, reply) = p.call("groups.approvals.list", &json!({}));
    assert_eq!(reply["error"], "pass_required", "{reply}");
    let purposes: Vec<&str> = events
        .iter()
        .filter(|e| e["ev"] == "pass.needed")
        .map(|e| e["purpose"].as_str().unwrap())
        .collect();
    assert!(purposes.contains(&"open"), "{events:?}");
    assert!(purposes.contains(&"bot"), "{events:?}");
    let bot = events
        .iter()
        .find(|e| e["purpose"] == "bot")
        .unwrap()
        .clone();
    assert_eq!(bot["groupId"], group);
    let bot_hash = bot["botKeyHash"].as_str().unwrap().to_owned();
    let bot_pub =
        PublicKey::from_sec1(&hex::decode(bot["botPublicKey"].as_str().unwrap()).unwrap()).unwrap();

    // Both supplied: the single retry asks for no pass at all.
    let open = pass(&issuer, &device, "open", 120_000);
    p.call("groups.pass.supply", &supply("open", &open, None));
    let bot_pass = pass(&issuer, &bot_pub, "bot", 120_000);
    assert_eq!(
        p.call(
            "groups.pass.supply",
            &supply("bot", &bot_pass, Some(&bot_hash))
        )
        .1["result"],
        json!({})
    );
    let (events, reply) = p.call("groups.approvals.list", &json!({}));
    assert!(
        events.iter().all(|e| e["ev"] != "pass.needed"),
        "{events:?}"
    );
    assert_ne!(reply["error"], "pass_required", "{reply}");
    drop(p.0.stdin.take());
    p.finish();
    let _ = stop_node.send(());
}
