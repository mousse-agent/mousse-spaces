//! The supervisor stages Spaces over the owner-only admin socket while
//! `serve --managed` runs.
use mousse_net_core::cbor::{self, Fields, Value};
use mousse_spaces::{admin_call, Assignment, Assignments, Managed, Server};
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair};
use spaces_client::{now, pin, Endpoint};
use spaces_core::{
    pass::{issuer_key_id, IssuerKeys, Mode, PassLimits, SignedEnvelope, SpacePass},
    Id,
};
use spaces_store::{GroupLimits, ManagedStore, SoftwareKey};
use std::path::{Path, PathBuf};

const SPACE: Id = [0x5a; 16];
const OP: Id = [0x0c; 16];
const BOOT: Id = [0xb0; 16];
const JOB: Id = [0x10; 16];
const LIMITS: GroupLimits = GroupLimits {
    version: 1,
    max_people: 10,
    max_bytes: 1 << 20,
    read_only: false,
};

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}
fn node_id() -> [u8; 32] {
    key(1).public_key().fingerprint()
}

/// The `mousse-spaces-assignment-v1` stage record the Plus issuer signs.
fn receipt(issuer: &SoftwareKey, space: Id) -> Vec<u8> {
    let record = cbor::encode(&Value::Map(vec![
        (1, Value::Text("mousse-spaces-assignment-v1".into())),
        (
            2,
            Value::Bytes(issuer_key_id(&issuer.public_key()).to_vec()),
        ),
        (3, Value::Bytes(node_id().to_vec())),
        (4, Value::Bytes(BOOT.to_vec())),
        (5, Value::Bytes(space.to_vec())),
        (6, Value::Uint(1)),
        (7, Value::Text("stage".into())),
        (
            8,
            Value::Map(vec![
                (1, Value::Uint(LIMITS.max_people)),
                (2, Value::Uint(LIMITS.max_bytes)),
            ]),
        ),
        (9, Value::Uint(1)),
        (10, Value::Uint(now().unwrap() + 20_000)),
        (11, Value::Uint(1)),
        (12, Value::Bytes(JOB.to_vec())),
    ]));
    SignedEnvelope::sign(record, issuer).encode()
}

fn stage(space: Id, raw: Vec<u8>) -> Vec<u8> {
    cbor::encode(&Value::Map(vec![
        (1, Value::Text("stage".into())),
        (2, Value::Bytes(space.to_vec())),
        (3, Value::Uint(1)),
        (4, Value::Bytes(raw)),
    ]))
}

fn status(space: Id) -> Vec<u8> {
    cbor::encode(&Value::Map(vec![
        (1, Value::Text("status".into())),
        (2, Value::Bytes(space.to_vec())),
    ]))
}

fn outcome(reply: &[u8]) -> String {
    let mut f = Fields::decode(reply).unwrap();
    match f.text(1).unwrap().as_str() {
        "error" => format!("error:{}", f.text(6).unwrap()),
        s => s.to_owned(),
    }
}

fn admin_path(dir: &Path) -> PathBuf {
    if cfg!(windows) {
        let mut n = [0u8; 8];
        getrandom::fill(&mut n).unwrap();
        format!(r"\\.\pipe\mousse-spaces-admin-test-{}", hex::encode(n)).into()
    } else {
        dir.join("admin.sock")
    }
}

struct Running {
    e: Endpoint,
    spare: std::sync::Mutex<Option<mousse_spaces::Admin>>,
    more: std::sync::Mutex<Vec<mousse_spaces::Admin>>,
    admin: PathBuf,
    server: tokio::task::JoinHandle<std::io::Result<()>>,
    listener: tokio::task::JoinHandle<std::io::Result<()>>,
}

/// An empty managed root, served with its admin socket. Nothing is staged.
async fn start(dir: &Path) -> Running {
    let root = dir.join("managed");
    std::fs::create_dir(&root).unwrap();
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
    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    leaf.extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let cert = leaf.self_signed(&leaf_key).unwrap().der().to_vec();
    let server = Server::bind_managed(
        "127.0.0.1:0".parse().unwrap(),
        Managed {
            store: ManagedStore::open(&root).unwrap(),
            issuers: IssuerKeys::new([key(0x11).public_key()]),
            assignments,
            node_id: node_id(),
            boot_id: BOOT,
        },
        cert.clone(),
        leaf_key.serialize_der(),
        key(1),
    )
    .await
    .unwrap();
    let e = Endpoint::pinned(
        server.address().unwrap(),
        cert.clone(),
        pin(&cert).unwrap(),
        key(1).public_key(),
    );
    let admin = admin_path(dir);
    let listener = server.admin().await.unwrap().bind(&admin).unwrap();
    let spare = server.admin().await;
    let mut more = Vec::new();
    for _ in 0..8 {
        more.push(server.admin().await.unwrap());
    }
    Running {
        e,
        spare: spare.into(),
        more: more.into(),
        admin,
        listener: tokio::spawn(listener.run(std::future::pending())),
        server: tokio::spawn(server.run(std::future::pending())),
    }
}

fn pass(device: &SoftwareKey) -> Vec<u8> {
    let issued = now().unwrap();
    SignedEnvelope::sign(
        SpacePass {
            issuer_key_id: issuer_key_id(&key(0x11).public_key()),
            pass_id: [9; 16],
            space_id: SPACE,
            node_id: node_id(),
            epoch: 1,
            person_ref: [7; 32],
            device_key_hash: device.public_key().fingerprint(),
            purpose: "initialize".into(),
            issued_at: issued,
            expires: issued + 120_000,
            mode: Mode::Full,
            limits: PassLimits {
                members: LIMITS.max_people,
                storage_bytes: LIMITS.max_bytes,
                history_days: 0,
            },
            policy_version: LIMITS.version,
            creation_op_id: Some(OP),
            endpoint_ref: [0xe0; 32],
            boot_id: BOOT,
        }
        .encode(),
        &key(0x11),
    )
    .encode()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stage_while_serving_then_initialize() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    let owner = key(0x33);
    // Nothing staged yet: initialize is refused.
    assert!(r
        .e
        .initialize(&owner, SPACE, pass(&owner), OP, "Team", "Ada")
        .await
        .is_err());
    assert_eq!(
        outcome(&admin_call(&r.admin, &status(SPACE)).await.unwrap()),
        "none"
    );

    let raw = receipt(&key(0x11), SPACE);
    let reply = admin_call(&r.admin, &stage(SPACE, raw.clone()))
        .await
        .unwrap();
    assert_eq!(outcome(&reply), "staged");
    let mut f = Fields::decode(&reply).unwrap();
    f.text(1).unwrap();
    assert_eq!(f.fixed::<16>(2).unwrap(), SPACE);
    assert_eq!(f.uint(3).unwrap(), 1);
    assert_eq!(f.fixed::<16>(4).unwrap(), JOB);
    let handle = f.fixed::<16>(5).unwrap();

    // A duplicate is idempotent and answers the same stage.
    let again = admin_call(&r.admin, &stage(SPACE, raw)).await.unwrap();
    assert_eq!(outcome(&again), "exists");
    let mut f = Fields::decode(&again).unwrap();
    f.text(1).unwrap();
    f.fixed::<16>(2).unwrap();
    f.uint(3).unwrap();
    f.fixed::<16>(4).unwrap();
    assert_eq!(f.fixed::<16>(5).unwrap(), handle);
    assert_eq!(
        outcome(&admin_call(&r.admin, &status(SPACE)).await.unwrap()),
        "staged"
    );

    let created =
        r.e.initialize(&owner, SPACE, pass(&owner), OP, "Team", "Ada")
            .await
            .unwrap();
    assert_eq!(created.group, SPACE);
    r.server.abort();
    r.listener.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_receipts_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    let call = |body: Vec<u8>| {
        let path = r.admin.clone();
        async move { outcome(&admin_call(&path, &body).await.unwrap()) }
    };
    // An unpinned issuer, a receipt for another Space, and a tampered one.
    assert_eq!(
        call(stage(SPACE, receipt(&key(0x22), SPACE))).await,
        "error:invalid_receipt"
    );
    assert_eq!(
        call(stage(SPACE, receipt(&key(0x11), [1; 16]))).await,
        "error:invalid_receipt"
    );
    let mut tampered = receipt(&key(0x11), SPACE);
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert_eq!(call(stage(SPACE, tampered)).await, "error:invalid_receipt");
    assert_eq!(call(status(SPACE)).await, "none");
    r.server.abort();
    r.listener.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_is_never_a_network_listener() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    // Network addresses (and remote pipe names) are refused outright.
    let mut bad = vec!["127.0.0.1:0", "0.0.0.0:7000", "[::1]:7000"];
    if cfg!(windows) {
        bad.extend([r"\\host\pipe\x", r"C:\admin.sock"]);
    }
    let spare = r.spare.lock().unwrap().take().unwrap();
    let mut spare = Some(spare);
    for b in bad {
        let admin = spare.take().unwrap();
        // Admin::bind consumes the handle; take a fresh one per attempt.
        assert!(admin.bind(Path::new(b)).is_err(), "{b}");
        spare = r.more.lock().unwrap().pop();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        let meta = std::fs::metadata(&r.admin).unwrap();
        assert!(meta.file_type().is_socket());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }
    r.server.abort();
    r.listener.abort();
}
