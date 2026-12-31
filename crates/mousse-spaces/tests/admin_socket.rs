//! The supervisor stages Spaces over the owner-only admin socket while
//! `serve --managed` runs.
use mousse_net_core::cbor::{self, Fields, Value};
use mousse_spaces::{admin_call, Assignment, Assignments, Denials, Issuers, Managed, Server};
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair};
use spaces_client::{now, pin, Endpoint};
use spaces_core::{
    pass::{issuer_key_id, IssuerKeys, Mode, PassLimits, SignedEnvelope, SpacePass},
    wire::Action,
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
    receipt_until(issuer, space, now().unwrap() + 20_000)
}

fn receipt_until(issuer: &SoftwareKey, space: Id, until: u64) -> Vec<u8> {
    receipt_with(
        issuer,
        space,
        JOB,
        until,
        (LIMITS.max_people, LIMITS.max_bytes),
    )
}

fn receipt_with(
    issuer: &SoftwareKey,
    space: Id,
    job: Id,
    until: u64,
    (max_people, max_bytes): (u64, u64),
) -> Vec<u8> {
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
                (1, Value::Uint(max_people)),
                (2, Value::Uint(max_bytes)),
            ]),
        ),
        (9, Value::Uint(1)),
        (10, Value::Uint(until)),
        (11, Value::Uint(1)),
        (12, Value::Bytes(job.to_vec())),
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
        (1, Value::Text("settle".into())),
        (2, Value::Bytes(space.to_vec())),
        (3, Value::Uint(1)),
        (4, Value::Text("inspect".into())),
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
    issuers: Issuers,
    assignments: Assignments,
    denials: Denials,
    server: tokio::task::JoinHandle<std::io::Result<()>>,
    listener: tokio::task::JoinHandle<std::io::Result<()>>,
}

/// An empty managed root, served with its admin socket. Nothing is staged.
async fn start(dir: &Path) -> Running {
    let issuers: Issuers = IssuerKeys::new([key(0x11).public_key()]).into();
    let denials = Denials::default();
    let root = dir.join("managed");
    std::fs::create_dir(&root).unwrap();
    // A managed root must be private, whatever the umask.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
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
            issuers: issuers.clone(),
            denials: denials.clone(),
            assignments: assignments.clone(),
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
    for _ in 0..16 {
        more.push(server.admin().await.unwrap());
    }
    Running {
        e,
        spare: spare.into(),
        more: more.into(),
        admin,
        issuers,
        assignments,
        denials,
        listener: tokio::spawn(listener.run(std::future::pending())),
        server: tokio::spawn(server.run(std::future::pending())),
    }
}

fn pass(device: &SoftwareKey) -> Vec<u8> {
    pass_by(&key(0x11), device, "initialize", [0xe0; 32])
}

fn pass_by(
    issuer: &SoftwareKey,
    device: &SoftwareKey,
    purpose: &str,
    endpoint: [u8; 32],
) -> Vec<u8> {
    let issued = now().unwrap();
    SignedEnvelope::sign(
        SpacePass {
            issuer_key_id: issuer_key_id(&issuer.public_key()),
            pass_id: [9; 16],
            space_id: SPACE,
            node_id: node_id(),
            epoch: 1,
            person_ref: [7; 32],
            device_key_hash: device.public_key().fingerprint(),
            purpose: purpose.into(),
            issued_at: issued,
            expires: issued + 120_000,
            mode: Mode::Full,
            limits: PassLimits {
                members: LIMITS.max_people,
                storage_bytes: LIMITS.max_bytes,
                history_days: 0,
            },
            policy_version: LIMITS.version,
            creation_op_id: (purpose == "initialize").then_some(OP),
            endpoint_ref: endpoint,
            boot_id: BOOT,
            invite_id: None,
            bot_key_hash: None,
        }
        .encode(),
        issuer,
    )
    .encode()
}

/// Stage and initialize the Space; returns the created `general` channel.
async fn initialize(r: &Running) -> Id {
    let staged = admin_call(&r.admin, &stage(SPACE, receipt(&key(0x11), SPACE)))
        .await
        .unwrap();
    assert_eq!(outcome(&staged), "staged");
    let owner = key(0x33);
    r.e.initialize(&owner, SPACE, pass(&owner), OP, "Team", "Ada")
        .await
        .unwrap()
        .general
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_reports_the_owner_initialization() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    let general = initialize(&r).await;
    let reply = admin_call(&r.admin, &status(SPACE)).await.unwrap();
    assert_eq!(outcome(&reply), "initialized");
    let mut f = Fields::decode(&reply).unwrap();
    f.text(1).unwrap();
    assert_eq!(f.fixed::<16>(2).unwrap(), SPACE);
    assert_eq!(f.uint(3).unwrap(), 1);
    assert_eq!(f.fixed::<16>(4).unwrap(), JOB);
    f.fixed::<16>(5).unwrap();
    assert_eq!(
        f.fixed::<32>(7).unwrap(),
        key(0x33).public_key().fingerprint()
    );
    assert_eq!(f.fixed::<16>(8).unwrap(), OP);
    f.fixed::<32>(9).unwrap();
    assert_eq!(f.fixed::<16>(10).unwrap(), general);
    let at = f.uint(11).unwrap();
    assert!(at > 0 && at <= now().unwrap(), "{at}");
    f.finish().unwrap();
    r.server.abort();
    r.listener.abort();
}

fn named(name: &str) -> Vec<u8> {
    cbor::encode(&Value::Map(vec![(1, Value::Text(name.into()))]))
}

async fn heard(changes: &mut mousse_spaces::Changes) -> Option<Id> {
    let wait = std::time::Duration::from_secs(5);
    tokio::time::timeout(wait, changes.next()).await.ok()?.ok()
}

/// Nothing is told within a moment.
async fn quiet(changes: &mut mousse_spaces::Changes) -> bool {
    let wait = std::time::Duration::from_millis(300);
    tokio::time::timeout(wait, changes.next()).await.is_err()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_supervisor_is_told_of_each_committed_change() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    // More than the connections that may send requests at once.
    let mut all = Vec::new();
    for _ in 0..12 {
        all.push(mousse_spaces::admin_changes(&r.admin).await.unwrap());
    }
    let staged = admin_call(&r.admin, &stage(SPACE, receipt(&key(0x11), SPACE)))
        .await
        .unwrap();
    assert_eq!(outcome(&staged), "staged");
    let owner = key(0x33);
    // Refused: nothing was committed, so nothing is told.
    let refused = pass_by(&key(0x12), &owner, "initialize", [0xe0; 32]);
    assert!(r
        .e
        .initialize(&owner, SPACE, refused, OP, "Team", "Ada")
        .await
        .is_err());
    assert!(quiet(&mut all[0]).await);
    let created =
        r.e.initialize(&owner, SPACE, pass(&owner), OP, "Team", "Ada")
            .await
            .unwrap();
    for changes in &mut all {
        assert_eq!(heard(changes).await, Some(SPACE));
    }
    // Already committed when it was told.
    let state = admin_call(&r.admin, &status(SPACE)).await.unwrap();
    assert_eq!(outcome(&state), "initialized");

    let open = pass_by(&key(0x11), &owner, "open", [0xe0; 32]);
    let mut client = r.e.open_managed(&owner, SPACE, open).await.unwrap();
    // A message changes nothing that the supervisor keeps.
    let draft = client.prepare(created.general, "hello").unwrap();
    client
        .transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    assert!(quiet(&mut all[0]).await);
    client
        .command([4; 16], Action::Invite(now().unwrap() + 60_000))
        .await
        .unwrap();
    assert_eq!(heard(&mut all[0]).await, Some(SPACE));

    // One that connects again hears what comes after it.
    all.remove(0);
    let mut again = mousse_spaces::admin_changes(&r.admin).await.unwrap();
    assert!(quiet(&mut again).await);
    client.command([5; 16], Action::DeleteGroup).await.unwrap();
    assert_eq!(heard(&mut again).await, Some(SPACE));
    let state = admin_call(&r.admin, &status(SPACE)).await.unwrap();
    assert_eq!(outcome(&state), "deleted");
    // The end of the server is told as a lost connection, never as quiet.
    r.listener.abort();
    assert_eq!(heard(&mut again).await, None);
    r.server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoked_endpoint_loses_its_watch_and_is_told_to_the_supervisor() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    let general = initialize(&r).await;
    let owner = key(0x33);
    let open = pass_by(&key(0x11), &owner, "open", [0xe0; 32]);
    let session = r.e.open_managed(&owner, SPACE, open).await.unwrap();
    let (mut events, _) = session.watch(&[(general, None)], None).await.unwrap();
    let mut changes = mousse_spaces::admin_changes(&r.admin).await.unwrap();
    let revoke = cbor::encode(&Value::Map(vec![
        (1, Value::Text("revoke_endpoint".into())),
        (2, Value::Bytes(SPACE.to_vec())),
        (3, Value::Bytes([0xe0; 32].to_vec())),
    ]));
    let reply = admin_call(&r.admin, &revoke).await.unwrap();
    assert_eq!(outcome(&reply), "revoked");
    assert_eq!(heard(&mut changes).await, Some(SPACE));
    // An idle watch ends too, without a message to wake it.
    let wait = std::time::Duration::from_secs(5);
    let ended = tokio::time::timeout(wait, events.next_live())
        .await
        .unwrap();
    assert!(matches!(ended, Err(spaces_client::Error::Denied)));
    r.server.abort();
    r.listener.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_applies_both_files_before_it_answers() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    let general = initialize(&r).await;
    // Without files, `reload` is refused.
    let reply = admin_call(&r.admin, &named("reload")).await.unwrap();
    assert_eq!(outcome(&reply), "error:invalid_request");

    let (issuers, assigned) = (dir.path().join("issuers"), dir.path().join("assigned"));
    let keys = |k: u8| {
        let entry = hex::encode(key(k).public_key().as_bytes());
        mousse_spaces::seal(mousse_spaces::ISSUER_KEYS_FORMAT, &[entry])
    };
    let lease = |until: u64| {
        let entry = format!(
            "{} 1 {until} {} {} {} 0 full",
            hex::encode(SPACE),
            LIMITS.version,
            LIMITS.max_people,
            LIMITS.max_bytes
        );
        mousse_spaces::seal(mousse_spaces::ASSIGNMENTS_FORMAT, &[entry])
    };
    std::fs::write(&issuers, keys(0x11)).unwrap();
    std::fs::write(&assigned, lease(now().unwrap() + 600_000)).unwrap();
    let admin = admin_path(&dir.path().join("files"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut private = std::fs::DirBuilder::new();
        private
            .mode(0o700)
            .create(dir.path().join("files"))
            .unwrap();
    }
    let spare = r.spare.lock().unwrap().take().unwrap();
    let listener = spare
        .with_files(
            (r.issuers.clone(), issuers.clone()),
            (r.assignments.clone(), assigned.clone()),
        )
        .bind(&admin)
        .unwrap();
    let listener = tokio::spawn(listener.run(std::future::pending()));
    let reload = || async { outcome(&admin_call(&admin, &named("reload")).await.unwrap()) };
    let owner = key(0x33);
    let open = |issuer: u8| {
        let p = pass_by(&key(issuer), &owner, "open", [0xe0; 32]);
        r.e.open_managed(&owner, SPACE, p)
    };
    let watching = open(0x11).await.unwrap();
    let (mut events, _) = watching.watch(&[(general, None)], None).await.unwrap();

    // A new file alone changes nothing: the server never looks by itself.
    std::fs::write(&issuers, keys(0x12)).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
    assert!(open(0x11).await.is_ok());
    // Told, the rotation holds at once. No wait anywhere below.
    assert_eq!(reload().await, "reloaded");
    assert!(open(0x12).await.is_ok());
    assert!(open(0x11).await.is_err());

    // Unreadable and torn files keep what is in use, and are not confirmed.
    let torn = keys(0x13);
    for bad in ["not hex", &torn[..torn.len() - 10]] {
        std::fs::write(&issuers, bad).unwrap();
        assert_eq!(reload().await, "error:invalid_files");
        assert!(open(0x12).await.is_ok());
    }
    // A refused file never holds back a revocation in the other one.
    let none = mousse_spaces::seal(mousse_spaces::ASSIGNMENTS_FORMAT, &[]);
    std::fs::write(&assigned, none).unwrap();
    assert_eq!(reload().await, "error:invalid_files");
    assert!(open(0x12).await.is_err());
    // An idle subscription ends too, without a message to wake it.
    let wait = std::time::Duration::from_secs(5);
    let ended = tokio::time::timeout(wait, events.next_live())
        .await
        .unwrap();
    assert!(matches!(ended, Err(spaces_client::Error::Transport)));
    listener.abort();
    r.server.abort();
    r.listener.abort();
}

fn deny(endpoint: [u8; 32], until: u64) -> Vec<u8> {
    cbor::encode(&Value::Map(vec![
        (1, Value::Text("deny".into())),
        (2, Value::Bytes(endpoint.to_vec())),
        (3, Value::Uint(until)),
    ]))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_denied_endpoint_loses_its_sessions_and_passes() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    initialize(&r).await;
    let owner = key(0x33);
    let open = |endpoint: [u8; 32]| pass_by(&key(0x11), &owner, "open", endpoint);
    let mut session =
        r.e.open_managed(&owner, SPACE, open([0xe0; 32]))
            .await
            .unwrap();
    session.group_info().await.unwrap();

    let until = now().unwrap() + 60_000;
    let reply = admin_call(&r.admin, &deny([0xe0; 32], until))
        .await
        .unwrap();
    assert_eq!(outcome(&reply), "denied");
    assert!(r.denials.denied(&[0xe0; 32], now().unwrap()));
    // The open session is closed and a new pass for that endpoint is refused.
    assert!(session.group_info().await.is_err());
    assert!(r
        .e
        .open_managed(&owner, SPACE, open([0xe0; 32]))
        .await
        .is_err());
    // Same owner key cannot switch endpoint_ref.
    assert!(r
        .e
        .open_managed(&owner, SPACE, open([0xe1; 32]))
        .await
        .is_err());

    // Past, too distant or malformed denials are refused.
    let past = admin_call(&r.admin, &deny([1; 32], 1)).await.unwrap();
    assert_eq!(outcome(&past), "error:invalid_request");
    let far = now().unwrap() + mousse_spaces::DENY_MAX_MS + 60_000;
    let far = admin_call(&r.admin, &deny([1; 32], far)).await.unwrap();
    assert_eq!(outcome(&far), "error:invalid_request");

    let undeny = |e: [u8; 32]| {
        cbor::encode(&Value::Map(vec![
            (1, Value::Text("undeny".into())),
            (2, Value::Bytes(e.to_vec())),
        ]))
    };
    let call = |body: Vec<u8>| {
        let path = r.admin.clone();
        async move { outcome(&admin_call(&path, &body).await.unwrap()) }
    };
    assert_eq!(call(undeny([0xe0; 32])).await, "undenied");
    assert!(r
        .e
        .open_managed(&owner, SPACE, open([0xe0; 32]))
        .await
        .is_ok());

    // Deny then undeny back to back: a session admitted before stays closed.
    let mut old =
        r.e.open_managed(&owner, SPACE, open([0xe0; 32]))
            .await
            .unwrap();
    old.group_info().await.unwrap();
    let until = now().unwrap() + 60_000;
    assert_eq!(call(deny([0xe0; 32], until)).await, "denied");
    assert_eq!(call(undeny([0xe0; 32])).await, "undenied");
    assert!(old.group_info().await.is_err());
    let mut fresh =
        r.e.open_managed(&owner, SPACE, open([0xe0; 32]))
            .await
            .unwrap();
    fresh.group_info().await.unwrap();
    r.server.abort();
    r.listener.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_denial_holds_however_many_there_are() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    initialize(&r).await;
    let owner = key(0x33);
    let open = |endpoint: [u8; 32]| pass_by(&key(0x11), &owner, "open", endpoint);
    let until = now().unwrap() + 60_000;
    // Above the 4,096 a server once held, the session's own endpoint last.
    let nth = |i: u64| {
        let mut e = [2; 32];
        e[..8].copy_from_slice(&i.to_be_bytes());
        e
    };
    for i in 0..5_000 {
        let reply = admin_call(&r.admin, &deny(nth(i), until)).await.unwrap();
        assert_eq!(outcome(&reply), "denied", "denial {i}");
    }
    let reply = admin_call(&r.admin, &deny([0xe0; 32], until))
        .await
        .unwrap();
    assert_eq!(outcome(&reply), "denied");
    assert_eq!(r.denials.len(), 5_001);
    assert!((0..5_000).all(|i| r.denials.denied(&nth(i), now().unwrap())));
    // The denied endpoint is still refused.
    assert!(r
        .e
        .open_managed(&owner, SPACE, open([0xe0; 32]))
        .await
        .is_err());
    r.server.abort();
    r.listener.abort();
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
        "pending"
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
        "pending"
    );

    let created =
        r.e.initialize(&owner, SPACE, pass(&owner), OP, "Team", "Ada")
            .await
            .unwrap();
    assert_eq!(created.group, SPACE);
    r.server.abort();
    r.listener.abort();
}

/// The server has no thread for it until the receipt has expired.
#[test]
fn a_stage_that_could_not_start_in_time_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let r = start(dir.path()).await;
        let started = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
        let threads = [(); 2].map(|()| {
            let (end, ended) = std::sync::mpsc::channel::<()>();
            let started = started.clone();
            tokio::task::spawn_blocking(move || {
                started.add_permits(1);
                let _ = ended.recv();
            });
            end
        });
        drop(started.acquire_many(2).await.unwrap());
        let until = now().unwrap() + 1_000;
        let raw = receipt_until(&key(0x11), SPACE, until);
        let request = stage(SPACE, raw.clone());
        let reply = admin_call(&r.admin, &request);
        let reply = tokio::time::timeout(std::time::Duration::from_secs(4), reply).await;
        let reply = reply.expect("no answer when the receipt expired").unwrap();
        assert_eq!(outcome(&reply), "error:stage_refused");
        assert!(now().unwrap() >= until);
        drop(threads);
        // Neither then nor when a thread is free again.
        let reply = admin_call(&r.admin, &status(SPACE)).await.unwrap();
        assert_eq!(outcome(&reply), "pending");
        let spaces = dir.path().join("managed").join("spaces");
        assert_eq!(std::fs::read_dir(&spaces).unwrap().count(), 0);
        // An expired receipt is told so, and a fresh one is taken.
        let reply = admin_call(&r.admin, &request).await.unwrap();
        assert_eq!(outcome(&reply), "error:invalid_receipt");
        let fresh = stage(SPACE, receipt(&key(0x11), SPACE));
        let reply = admin_call(&r.admin, &fresh).await.unwrap();
        assert_eq!(outcome(&reply), "staged");
        r.server.abort();
        r.listener.abort();
    });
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
    assert_eq!(call(status(SPACE)).await, "pending");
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_is_verified_and_revalidated() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    let raw = receipt(&key(0x11), SPACE);
    let call = |body: Vec<u8>| {
        let path = r.admin.clone();
        async move { outcome(&admin_call(&path, &body).await.unwrap()) }
    };
    assert_eq!(call(stage(SPACE, raw.clone())).await, "staged");
    // A retry with a receipt Plus did not sign is refused, not `exists`.
    assert_eq!(
        call(stage(SPACE, receipt(&key(0x22), SPACE))).await,
        "error:invalid_receipt"
    );
    // A staged file that went missing is never acknowledged.
    let slot = dir.path().join("managed/spaces").join(hex::encode(SPACE));
    std::fs::remove_dir_all(&slot).unwrap();
    let again = call(stage(SPACE, raw)).await;
    assert!(
        again == "error:stage_refused" || again == "error:storage_unavailable",
        "{again}"
    );
    r.server.abort();
    r.listener.abort();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unix_bind_refuses_unsafe_paths() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    let spare = || r.more.lock().unwrap().pop().unwrap();

    // A live listener's socket is not taken over, and it keeps answering.
    assert!(spare().bind(&r.admin).is_err());
    assert_eq!(
        outcome(&admin_call(&r.admin, &status(SPACE)).await.unwrap()),
        "pending"
    );

    // A stale socket of ours is replaced.
    let stale = dir.path().join("stale.sock");
    drop(std::os::unix::net::UnixListener::bind(&stale).unwrap());
    let l = spare().bind(&stale).unwrap();
    let t = tokio::spawn(l.run(std::future::pending()));
    assert_eq!(
        outcome(&admin_call(&stale, &status(SPACE)).await.unwrap()),
        "pending"
    );
    t.abort();

    // Any other file, or a symlink, at the path is refused and left alone.
    let file = dir.path().join("file");
    std::fs::write(&file, b"keep").unwrap();
    assert!(spare().bind(&file).is_err());
    assert_eq!(std::fs::read(&file).unwrap(), b"keep");
    let link = dir.path().join("link.sock");
    symlink(&file, &link).unwrap();
    assert!(spare().bind(&link).is_err());

    // The parent must not be a symlink or open to group or others.
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    let alias = dir.path().join("alias");
    symlink(&real, &alias).unwrap();
    assert!(spare().bind(&alias.join("a.sock")).is_err());
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(spare().bind(&real.join("a.sock")).is_err());
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o702)).unwrap();
    assert!(spare().bind(&real.join("a.sock")).is_err());
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    let ok = spare().bind(&real.join("a.sock")).unwrap();
    // No temporary directory is left behind.
    assert!(std::fs::read_dir(&real).unwrap().all(|e| !e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".admin-")));
    let mode = std::fs::metadata(real.join("a.sock"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    drop(ok);
    r.server.abort();
    r.listener.abort();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unix_bind_refuses_a_writable_ancestor() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    let wide = dir.path().join("wide");
    let real = wide.join("real");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(r
        .more
        .lock()
        .unwrap()
        .pop()
        .unwrap()
        .bind(&real.join("a.sock"))
        .is_err());
    std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(r
        .more
        .lock()
        .unwrap()
        .pop()
        .unwrap()
        .bind(&real.join("a.sock"))
        .is_ok());
    r.server.abort();
    r.listener.abort();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unix_concurrent_binders_get_one_socket() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    let path = dir.path().join("shared.sock");
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let admin = r.more.lock().unwrap().pop().unwrap();
        let (path, barrier) = (path.clone(), barrier.clone());
        tasks.push(tokio::task::spawn_blocking(move || {
            barrier.wait();
            admin.bind(&path)
        }));
    }
    let mut won = Vec::new();
    for t in tasks {
        if let Ok(l) = t.await.unwrap() {
            won.push(l);
        }
    }
    assert_eq!(won.len(), 1);
    // The winner's socket was created 0600 and answers.
    let mode = std::fs::symlink_metadata(&path)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let t = tokio::spawn(won.pop().unwrap().run(std::future::pending()));
    assert_eq!(
        outcome(&admin_call(&path, &status(SPACE)).await.unwrap()),
        "pending"
    );
    t.abort();
    r.server.abort();
    r.listener.abort();
}

#[tokio::test]
async fn a_node_id_that_is_not_the_signing_key_hash_refuses_to_start() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("managed");
    std::fs::create_dir(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    let cert = leaf.self_signed(&leaf_key).unwrap().der().to_vec();
    let managed = |node_id: [u8; 32]| Managed {
        store: ManagedStore::open(&root).unwrap(),
        issuers: IssuerKeys::new([key(0x11).public_key()]).into(),
        denials: Default::default(),
        assignments: Assignments::default(),
        node_id,
        boot_id: BOOT,
    };
    let bind = |node_id| {
        Server::bind_managed(
            "127.0.0.1:0".parse().unwrap(),
            managed(node_id),
            cert.clone(),
            leaf_key.serialize_der(),
            key(1),
        )
    };
    let err = bind(key(2).public_key().fingerprint()).await.err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(bind(node_id()).await.is_ok());
}

fn roster_request(space: Id) -> Vec<u8> {
    roster_request_from(space, None)
}

fn roster_request_from(space: Id, from: Option<u64>) -> Vec<u8> {
    let mut fields = vec![
        (1, Value::Text("settle".into())),
        (2, Value::Bytes(space.to_vec())),
        (3, Value::Uint(1)),
        (4, Value::Text("roster".into())),
    ];
    fields.extend(from.map(|n| (5, Value::Uint(n))));
    cbor::encode(&Value::Map(fields))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roster_lists_person_refs_after_initialization() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    let before = admin_call(&r.admin, &roster_request(SPACE)).await.unwrap();
    assert_eq!(outcome(&before), "pending");
    initialize(&r).await;
    let reply = admin_call(&r.admin, &roster_request(SPACE)).await.unwrap();
    assert_eq!(outcome(&reply), "roster");
    // A roster that fits is its own only part.
    let part = roster_request_from(SPACE, Some(0));
    assert_eq!(admin_call(&r.admin, &part).await.unwrap(), reply);
    let mut f = Fields::decode(&reply).unwrap();
    f.text(1).unwrap();
    assert_eq!(f.fixed::<16>(2).unwrap(), SPACE);
    assert_eq!(f.uint(3).unwrap(), 1);
    assert!(f.uint(4).unwrap() > 0);
    let members = f.array(5).unwrap();
    assert_eq!(members.len(), 1);
    let mut m = Fields::from_value(members[0].clone()).unwrap();
    assert_eq!(m.fixed::<32>(1).unwrap(), [7; 32]);
    assert_eq!(m.text(2).unwrap(), "owner");
    assert!(f.array(6).unwrap().is_empty());
    f.finish().unwrap();
    r.server.abort();
    r.listener.abort();
}

/// The SQLite file of `SPACE` under the managed root in `root`.
fn space_file(root: &Path) -> PathBuf {
    let mut dirs = vec![root.join("managed")];
    while let Some(d) = dirs.pop() {
        for entry in std::fs::read_dir(d).unwrap() {
            let path = entry.unwrap().path();
            let of_space = path.to_string_lossy().contains(&hex::encode(SPACE));
            if path.is_dir() {
                dirs.push(path);
            } else if of_space && path.extension().is_some_and(|e| e == "sqlite") {
                return path;
            }
        }
    }
    panic!("the Space's file")
}

/// Far above the 256 KiB a whole roster reply once had to fit.
const MEMBERS: u32 = 10_000;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_roster_of_any_size_is_read_whole_in_parts() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    initialize(&r).await;
    let person = |n: u32| {
        let mut p = [0x80; 32];
        p[..4].copy_from_slice(&(0x8000_0000 | n).to_be_bytes());
        p
    };
    {
        let mut db = rusqlite::Connection::open(space_file(dir.path())).unwrap();
        db.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
        let tx = db.transaction().unwrap();
        for n in 0..MEMBERS {
            let mut id = [0xa0; 16];
            id[..4].copy_from_slice(&n.to_be_bytes());
            tx.execute(
                "INSERT INTO members(id,display,role) VALUES(?1,?2,'member')",
                rusqlite::params![id.as_slice(), format!("Person {n}")],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO person_refs(member_id,person_ref) VALUES(?1,?2)",
                rusqlite::params![id.as_slice(), person(n).as_slice()],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    // Asked whole, it is too large for one reply and says so, never cut short.
    let whole = admin_call(&r.admin, &roster_request(SPACE)).await.unwrap();
    assert_eq!(outcome(&whole), "error:too_large");
    // Read in parts, every member comes back once, in order.
    let (mut people, mut from, mut seq, mut parts) = (vec![], 0, None, 0);
    loop {
        let reply = admin_call(&r.admin, &roster_request_from(SPACE, Some(from)))
            .await
            .unwrap();
        // `admin_call` reads a part only within the reply bound.
        let mut f = Fields::decode(&reply).unwrap();
        assert_eq!(f.text(1).unwrap(), "roster");
        f.fixed::<16>(2).unwrap();
        f.uint(3).unwrap();
        let s = f.uint(4).unwrap();
        assert_eq!(*seq.get_or_insert(s), s, "one snapshot");
        for m in f.array(5).unwrap() {
            people.push(Fields::from_value(m).unwrap().fixed::<32>(1).unwrap());
        }
        assert!(f.array(6).unwrap().is_empty());
        parts += 1;
        match f.optional(7) {
            Some(Value::Uint(next)) => from = next,
            None => break,
            Some(other) => panic!("next is {other:?}"),
        }
    }
    let expected: Vec<[u8; 32]> = std::iter::once([7; 32])
        .chain((0..MEMBERS).map(person))
        .collect();
    assert_eq!(people.len(), expected.len());
    assert!(people == expected, "complete, in order, without duplicates");
    assert!(parts > 1);
    // A cursor the roster never gave is refused, never an empty roster, and
    // so is one above i64::MAX, before the store is asked.
    for bad in [9_999_999, 1 << 63, u64::MAX] {
        let past = roster_request_from(SPACE, Some(bad));
        assert_eq!(
            outcome(&admin_call(&r.admin, &past).await.unwrap()),
            "error:invalid_request",
            "cursor {bad}"
        );
    }
    r.server.abort();
    r.listener.abort();
}

/// The supervisor never asks again by itself: it is told when a Space whose
/// file could not be read was read for someone else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_space_that_could_not_be_read_is_told_once_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    initialize(&r).await;
    let mut changes = mousse_spaces::admin_changes(&r.admin).await.unwrap();
    let file = space_file(dir.path());
    let whole = std::fs::read(&file).unwrap();
    let mut broken = whole.clone();
    broken[..16].fill(0xff);
    std::fs::write(&file, broken).unwrap();
    let failed = admin_call(&r.admin, &roster_request(SPACE)).await.unwrap();
    assert_eq!(outcome(&failed), "error:storage_unavailable");
    assert!(quiet(&mut changes).await);
    std::fs::write(&file, whole).unwrap();
    // Nobody tries the file for this.
    assert!(quiet(&mut changes).await);
    let owner = key(0x33);
    let open = pass_by(&key(0x11), &owner, "open", [0xe0; 32]);
    let mut client = r.e.open_managed(&owner, SPACE, open).await.unwrap();
    client.group_info().await.unwrap();
    assert_eq!(heard(&mut changes).await, Some(SPACE));
    client.group_info().await.unwrap();
    assert!(quiet(&mut changes).await);
    let reply = admin_call(&r.admin, &roster_request(SPACE)).await.unwrap();
    assert_eq!(outcome(&reply), "roster");
    client.group_info().await.unwrap();
    assert!(quiet(&mut changes).await);
    r.server.abort();
    r.listener.abort();
}

/// `pass_by` for `purpose`, re-signed with another person and, for `join`, an invite.
fn pass_as(device: &SoftwareKey, purpose: &str, person: [u8; 32], invite: Option<Id>) -> Vec<u8> {
    let issuer = key(0x11);
    let ep = [device.public_key().as_bytes()[1]; 32];
    let env = SignedEnvelope::decode(&pass_by(&issuer, device, purpose, ep)).unwrap();
    let mut p = SpacePass::decode(&env.record).unwrap();
    p.person_ref = person;
    p.invite_id = invite;
    SignedEnvelope::sign(p.encode(), &issuer).encode()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roster_lists_a_guest_after_a_managed_join_is_approved() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    initialize(&r).await;
    let (owner, guest) = (key(0x33), key(0x44));
    let mut admin =
        r.e.open_managed(
            &owner,
            SPACE,
            pass_by(&key(0x11), &owner, "open", [0xe0; 32]),
        )
        .await
        .unwrap();
    let invite = admin
        .command([4; 16], Action::Invite(now().unwrap() + 60_000))
        .await
        .unwrap()
        .unwrap();
    r.e.join_managed(
        &guest,
        SPACE,
        invite,
        "Jo",
        pass_as(&guest, "join", [8; 32], Some(invite)),
    )
    .await
    .unwrap();
    let pending = admin.pending(None).await.unwrap().pop().unwrap();
    admin
        .command(
            [5; 16],
            Action::Decide {
                pending,
                approve: true,
            },
        )
        .await
        .unwrap();
    drop(admin);
    let reply = admin_call(&r.admin, &roster_request(SPACE)).await.unwrap();
    assert_eq!(outcome(&reply), "roster");
    let mut f = Fields::decode(&reply).unwrap();
    let members: Vec<([u8; 32], String)> = f
        .array(5)
        .unwrap()
        .into_iter()
        .map(|m| {
            let mut m = Fields::from_value(m).unwrap();
            (m.fixed(1).unwrap(), m.text(2).unwrap())
        })
        .collect();
    assert!(members.contains(&([7; 32], "owner".into())), "{members:?}");
    assert!(members.contains(&([8; 32], "member".into())), "{members:?}");
    // The guest opens with its own person on the pass.
    r.e.open_managed(&guest, SPACE, pass_as(&guest, "open", [8; 32], None))
        .await
        .unwrap();
    r.server.abort();
    r.listener.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deletion_is_explicit_in_the_supervisor_reply() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    initialize(&r).await;
    let owner = key(0x33);
    let seq = |reply: &[u8]| {
        let mut f = Fields::decode(reply).unwrap();
        f.text(1).unwrap();
        f.fixed::<16>(2).unwrap();
        f.uint(3).unwrap();
        (f.uint(4).unwrap(), f.array(5).unwrap(), f.array(6).unwrap())
    };
    let before = admin_call(&r.admin, &roster_request(SPACE)).await.unwrap();
    let (_, members, _) = seq(&before);
    assert_eq!(members.len(), 1);
    let mut client =
        r.e.open_managed(
            &owner,
            SPACE,
            pass_by(&key(0x11), &owner, "open", [0xe0; 32]),
        )
        .await
        .unwrap();
    client.command([4; 16], Action::DeleteGroup).await.unwrap();
    drop(client);
    let after = admin_call(&r.admin, &roster_request(SPACE)).await.unwrap();
    assert_eq!(outcome(&after), "deleted");
    // When to ask again, so nobody asks before the files may go.
    let purge_at = Fields::decode(&after).unwrap().uint(4).unwrap();
    let hour = 3_600_000;
    assert!((now().unwrap() + hour - 60_000..=now().unwrap() + hour).contains(&purge_at));
    r.server.abort();
    r.listener.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_endpoint_admin_op_revokes_durably_and_reports_outcomes() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    initialize(&r).await;
    let owner = key(0x33);
    let revoke = |space: Id, ep: [u8; 32]| {
        cbor::encode(&Value::Map(vec![
            (1, Value::Text("revoke_endpoint".into())),
            (2, Value::Bytes(space.to_vec())),
            (3, Value::Bytes(ep.to_vec())),
        ]))
    };
    let reply = admin_call(&r.admin, &revoke(SPACE, [0xe0; 32]))
        .await
        .unwrap();
    assert_eq!(outcome(&reply), "revoked");
    let mut f = Fields::decode(&reply).unwrap();
    assert_eq!(f.uint(4).unwrap(), 1); // revoked_devices
    assert_eq!(f.uint(5).unwrap(), 0); // already_revoked
    assert_eq!(f.uint(8).unwrap(), 0); // unmapped_legacy_devices
                                       // Owner's old key can no longer open a session.
    assert!(r
        .e
        .open_managed(
            &owner,
            SPACE,
            pass_by(&key(0x11), &owner, "open", [0xe0; 32])
        )
        .await
        .is_err());
    // Retry is idempotent and reports already_revoked = 1.
    let retry = admin_call(&r.admin, &revoke(SPACE, [0xe0; 32]))
        .await
        .unwrap();
    assert_eq!(outcome(&retry), "revoked");
    let mut rf = Fields::decode(&retry).unwrap();
    assert_eq!(rf.uint(4).unwrap(), 0);
    assert_eq!(rf.uint(5).unwrap(), 1);
    r.server.abort();
    r.listener.abort();
}

/// Limits are stored as Plus signs them, never refused: none at all, the
/// largest Plus sends for an unlimited Group, and anything between.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stage_takes_any_limits() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    let call = |body: Vec<u8>| {
        let path = r.admin.clone();
        async move { outcome(&admin_call(&path, &body).await.unwrap()) }
    };
    let until = now().unwrap() + 20_000;
    let unlimited = i64::MAX as u64;
    for (n, (people, bytes)) in [(0, 0), (0, 1 << 20), (10, 0), (unlimited, unlimited)]
        .into_iter()
        .enumerate()
    {
        let space = [0x60 + n as u8; 16];
        let raw = receipt_with(&key(0x11), space, space, until, (people, bytes));
        assert_eq!(call(stage(space, raw)).await, "staged", "{people} {bytes}");
    }
    // The issuer is still checked, whatever the limits.
    let space = [0x70; 16];
    let raw = receipt_with(&key(0x22), space, space, until, (0, 0));
    assert_eq!(call(stage(space, raw)).await, "error:invalid_receipt");
    assert_eq!(call(status(space)).await, "pending");
    r.server.abort();
    r.listener.abort();
}
