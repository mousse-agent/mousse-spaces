//! A managed server accepts only Plus-issued Space passes; a standalone one refuses them.
use mousse_spaces::{Assignment, Assignments, Managed, Server};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use spaces_client::{now, pin, Address, Endpoint, Error, PendingState};
use spaces_core::{
    pass::{issuer_key_id, IssuerKeys, Mode, PassLimits, SignedEnvelope, SpacePass},
    wire::{Action, Owner},
    Id,
};
use spaces_store::{GroupLimits, ManagedStore, Service, SoftwareKey, StageRequest};
use std::{
    net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket},
    path::Path,
    time::Duration,
};
use tokio::{sync::oneshot, task::JoinHandle};

const SPACE: Id = [0x5a; 16];
const OP: Id = [0x0c; 16];
const BOOT: Id = [0xb0; 16];
const LIMITS: GroupLimits = GroupLimits {
    version: 2,
    max_people: 10,
    max_bytes: 1 << 20,
    read_only: false,
};

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

struct Tls {
    ca: Vec<u8>,
    cert: Vec<u8>,
    key: Vec<u8>,
}
fn tls() -> Tls {
    tls_for("127.0.0.1")
}
fn tls_for(name: &str) -> Tls {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let authority = KeyPair::generate().unwrap();
    let root = ca.self_signed(&authority).unwrap();
    let issuer = Issuer::new(ca, authority);
    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf = CertificateParams::new(vec![name.to_owned()]).unwrap();
    leaf.extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
    Tls {
        ca: root.der().to_vec(),
        cert: cert.der().to_vec(),
        key: leaf_key.serialize_der(),
    }
}

fn node_id() -> [u8; 32] {
    key(1).public_key().fingerprint()
}

struct Spec {
    shift_ms: i64,
    lifetime_ms: u64,
    history_days: u64,
}
const NORMAL: Spec = Spec {
    shift_ms: 0,
    lifetime_ms: 120_000,
    history_days: 0,
};

/// What Plus would sign for `device` (times in Unix milliseconds).
fn pass_with(issuer: &SoftwareKey, device: &SoftwareKey, purpose: &str, s: Spec) -> Vec<u8> {
    pass_for(issuer, device, purpose, s, SPACE)
}

fn pass_for(
    issuer: &SoftwareKey,
    device: &SoftwareKey,
    purpose: &str,
    s: Spec,
    space: Id,
) -> Vec<u8> {
    let issued = now().unwrap().saturating_add_signed(s.shift_ms);
    SignedEnvelope::sign(
        SpacePass {
            issuer_key_id: issuer_key_id(&issuer.public_key()),
            pass_id: [9; 16],
            space_id: space,
            node_id: node_id(),
            epoch: 1,
            person_ref: if purpose == "bot" || device.public_key() == key(0x33).public_key() {
                [7; 32]
            } else {
                device.public_key().fingerprint()
            },
            device_key_hash: device.public_key().fingerprint(),
            purpose: purpose.into(),
            issued_at: issued,
            expires: issued + s.lifetime_ms,
            mode: Mode::Full,
            limits: PassLimits {
                members: LIMITS.max_people,
                storage_bytes: LIMITS.max_bytes,
                history_days: s.history_days,
            },
            policy_version: LIMITS.version,
            creation_op_id: (purpose == "initialize").then_some(OP),
            endpoint_ref: if purpose == "bot" || device.public_key() == key(0x33).public_key() {
                [0xe0; 32]
            } else {
                device.public_key().fingerprint()
            },
            boot_id: BOOT,
            invite_id: None,
            bot_key_hash: None,
        }
        .encode(),
        issuer,
    )
    .encode()
}

fn pass(issuer: &SoftwareKey, device: &SoftwareKey, purpose: &str) -> Vec<u8> {
    pass_with(issuer, device, purpose, NORMAL)
}

fn assignment(lease_ms: u64) -> Assignment {
    Assignment {
        epoch: 1,
        lease_until: now().unwrap() + lease_ms,
        limits: LIMITS,
        history_days: 0,
    }
}

fn endpoint(address: SocketAddr, t: &Tls) -> Endpoint {
    Endpoint::pinned(
        address,
        t.ca.clone(),
        pin(&t.cert).unwrap(),
        key(1).public_key(),
    )
}

struct Running {
    e: Endpoint,
    assignments: Assignments,
    denials: mousse_spaces::Denials,
    /// The owner-only admin endpoint of this server.
    admin: std::path::PathBuf,
    stop: oneshot::Sender<()>,
    task: JoinHandle<std::io::Result<()>>,
}
impl Running {
    async fn shutdown(self) {
        self.stop.send(()).unwrap();
        self.task.await.unwrap().unwrap();
    }
}

/// Stage the Space as the supervisor's admin path would, then serve the root.
async fn start(root: &Path) -> Running {
    start_with(root, Default::default()).await
}

async fn start_with(root: &Path, live: mousse_spaces::LiveLimits) -> Running {
    private_dir(root);
    let denials = mousse_spaces::Denials::default();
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
    assignments.set(SPACE, assignment(600_000));
    let t = tls();
    let server = Server::bind_managed(
        "127.0.0.1:0".parse().unwrap(),
        Managed {
            store: ManagedStore::open(root).unwrap(),
            issuers: IssuerKeys::new([key(0x11).public_key()]).into(),
            denials: denials.clone(),
            assignments: assignments.clone(),
            node_id: node_id(),
            boot_id: BOOT,
        },
        t.cert.clone(),
        t.key.clone(),
        key(1),
    )
    .await
    .unwrap()
    .with_live_limits(live);
    let e = endpoint(server.address().unwrap(), &t);
    let admin = if cfg!(windows) {
        let mut n = [0u8; 8];
        getrandom::fill(&mut n).unwrap();
        format!(r"\\.\pipe\mousse-spaces-roundtrip-{}", hex::encode(n)).into()
    } else {
        root.parent().unwrap().join("admin.sock")
    };
    let listener = server.admin().await.unwrap().bind(&admin).unwrap();
    tokio::spawn(listener.run(std::future::pending()));
    let (stop, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    Running {
        e,
        assignments,
        denials,
        admin,
        stop,
        task,
    }
}

async fn initialized(root: &Path) -> Running {
    let r = start(root).await;
    let owner = key(0x33);
    r.e.initialize(
        &owner,
        SPACE,
        pass(&key(0x11), &owner, "initialize"),
        OP,
        "Team",
        "Ada",
    )
    .await
    .unwrap();
    r
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn managed_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(&dir.path().join("managed")).await;
    let e = &r.e;
    let (issuer, owner, other) = (key(0x11), key(0x33), key(0x44));

    // Not enrolled yet, and an open pass cannot initialize.
    let open_pass = pass(&issuer, &owner, "open");
    assert!(e
        .open_managed(&owner, SPACE, open_pass.clone())
        .await
        .is_err());
    assert!(e
        .initialize(&owner, SPACE, open_pass.clone(), OP, "Team", "Ada")
        .await
        .is_err());
    // A pass for another device does not work with the owner's proof.
    assert!(e
        .initialize(
            &owner,
            SPACE,
            pass(&issuer, &other, "initialize"),
            OP,
            "Team",
            "Ada"
        )
        .await
        .is_err());

    let init = pass(&issuer, &owner, "initialize");
    let created = e
        .initialize(&owner, SPACE, init.clone(), OP, "Team", "Ada")
        .await
        .unwrap();
    assert_eq!(created.group, SPACE);
    // A lost reply can be retried with the same operation.
    let again = e
        .initialize(&owner, SPACE, init, OP, "Team", "Ada")
        .await
        .unwrap();
    assert_eq!(
        (again.owner, again.general),
        (created.owner, created.general)
    );

    let mut client = e.open_managed(&owner, SPACE, open_pass).await.unwrap();
    assert_eq!(client.member(), created.owner);
    assert_eq!(client.group_info().await.unwrap().name, "Team");
    drop(client);

    // Expired, wrong issuer, another device, and no pass at all are refused.
    let expired = pass_with(
        &issuer,
        &owner,
        "open",
        Spec {
            shift_ms: -120_001,
            ..NORMAL
        },
    );
    assert!(e.open_managed(&owner, SPACE, expired).await.is_err());
    let forged = pass(&key(0x22), &owner, "open");
    assert!(e.open_managed(&owner, SPACE, forged).await.is_err());
    let stranger = pass(&issuer, &other, "open");
    assert!(e.open_managed(&other, SPACE, stranger).await.is_err());
    assert!(e.open(&owner, SPACE).await.is_err());
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assignment_bounds_access() {
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let (issuer, owner) = (key(0x11), key(0x33));
    let e = &r.e;
    // historyDays must match the assignment at the same policy version.
    let days = pass_with(
        &issuer,
        &owner,
        "open",
        Spec {
            history_days: 30,
            ..NORMAL
        },
    );
    assert!(matches!(
        e.open_managed(&owner, SPACE, days).await,
        Err(Error::Denied)
    ));
    // An ended lease refuses a valid pass.
    r.assignments.set(
        SPACE,
        Assignment {
            lease_until: now().unwrap() - 1,
            ..assignment(0)
        },
    );
    assert!(matches!(
        e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
            .await,
        Err(Error::Denied)
    ));
    // Revoking the assignment refuses the next request of an open session.
    r.assignments.set(SPACE, assignment(600_000));
    let mut client = e
        .open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
        .await
        .unwrap();
    client.group_info().await.unwrap();
    // Same policy version, historyDays 0 -> 30: the open session ends.
    r.assignments.set(
        SPACE,
        Assignment {
            history_days: 30,
            ..assignment(600_000)
        },
    );
    assert!(client.group_info().await.is_err());
    drop(client);
    r.assignments.set(SPACE, assignment(600_000));
    let mut client = e
        .open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
        .await
        .unwrap();
    client.group_info().await.unwrap();
    r.assignments.remove(SPACE);
    assert!(client.group_info().await.is_err());
    drop(client);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_closes_at_pass_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let (issuer, owner) = (key(0x11), key(0x33));
    let short = pass_with(
        &issuer,
        &owner,
        "open",
        Spec {
            lifetime_ms: 1_500,
            ..NORMAL
        },
    );
    let mut client = r.e.open_managed(&owner, SPACE, short).await.unwrap();
    client.group_info().await.unwrap();
    // Idle past expiry: the server has already closed the socket, so the
    // next request finds no connection instead of an authorized reply.
    tokio::time::sleep(Duration::from_millis(2_000)).await;
    assert!(matches!(client.group_info().await, Err(Error::Transport)));
    drop(client);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_closes_at_lease_end() {
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let (issuer, owner) = (key(0x11), key(0x33));
    r.assignments.set(SPACE, assignment(1_500));
    let mut client =
        r.e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
            .await
            .unwrap();
    client.group_info().await.unwrap();
    tokio::time::sleep(Duration::from_millis(2_000)).await;
    assert!(matches!(client.group_info().await, Err(Error::Transport)));
    drop(client);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_refuses_passes() {
    let root = tempfile::tempdir().unwrap();
    let t = tls();
    let (creator, owner, issuer) = (key(2), key(0x33), key(0x11));
    let server = Server::bind(
        "127.0.0.1:0".parse().unwrap(),
        Service::open(root.path()).unwrap(),
        t.cert.clone(),
        t.key.clone(),
        key(1),
        creator.public_key(),
    )
    .await
    .unwrap();
    let e = endpoint(server.address().unwrap(), &t);
    let (stop, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    // The owner is enrolled, so only the pass purpose can cause the refusal.
    let created = e
        .create(
            &creator,
            OP,
            Owner::new(OP, "Team".into(), "Ada".into(), &owner),
        )
        .await
        .unwrap();
    let group = created.group;
    e.open(&owner, group).await.unwrap();
    assert!(matches!(
        e.open_managed(
            &owner,
            group,
            pass_for(&issuer, &owner, "open", NORMAL, group)
        )
        .await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        e.initialize(
            &owner,
            group,
            pass_for(&issuer, &owner, "initialize", NORMAL, group),
            OP,
            "Team",
            "Ada"
        )
        .await,
        Err(Error::Denied)
    ));
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assignments_file_renewal_extends_new_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let (issuer, owner) = (key(0x11), key(0x33));
    let file = dir.path().join("assignments");
    // `days` is historyDays: only a pass with the file's value opens.
    let line = |until: u64, days: u64| {
        format!(
            "{} 1 {until} {} {} {} {days} full",
            hex::encode(SPACE),
            LIMITS.version,
            LIMITS.max_people,
            LIMITS.max_bytes
        )
    };
    let seal = |entries: &[String]| mousse_spaces::seal(mousse_spaces::ASSIGNMENTS_FORMAT, entries);
    let load = |text: &str| {
        std::fs::write(&file, text).unwrap();
        r.assignments.load_file(&file)
    };
    let open = |days: u64| {
        let spec = Spec {
            history_days: days,
            ..NORMAL
        };
        let pass = pass_with(&issuer, &owner, "open", spec);
        r.e.open_managed(&owner, SPACE, pass)
    };
    r.assignments.remove(SPACE);
    assert!(open(0).await.is_err());
    let old_end = now().unwrap() + 3_000;
    load(&seal(&[line(old_end, 0)])).unwrap();
    assert!(open(0).await.is_ok());
    let renewed = seal(&[line(now().unwrap() + 600_000, 30)]);
    load(&renewed).unwrap();
    assert!(open(30).await.is_ok());
    // A malformed, torn or empty (unsealed, after a sealed one) file keeps
    // the last good (renewed) state.
    for bad in ["not an assignment\n", &renewed[..renewed.len() / 2], ""] {
        let seen = r.assignments.rejections();
        assert!(load(bad).is_err());
        assert_eq!(r.assignments.rejections(), seen + 1);
    }
    while now().unwrap() < old_end + 500 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Past the old lease end, a new session still opens on the renewal.
    let info = open(30).await.unwrap().group_info().await.unwrap();
    assert_eq!(info.name, "Team");
    // Revocation through the file: a sealed file without the Space.
    load(&seal(&[])).unwrap();
    assert!(open(30).await.is_err());
    r.shutdown().await;
}

/// The address of the interface used for outbound traffic. No packet is sent.
fn lan_ip() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

/// This machine's host name, when it resolves to `ip`.
fn host_name_for(ip: IpAddr) -> Option<String> {
    let out = std::process::Command::new("hostname").output().ok()?;
    let name = String::from_utf8(out.stdout)
        .ok()?
        .trim()
        .to_ascii_lowercase();
    let resolves = (name.as_str(), 0)
        .to_socket_addrs()
        .ok()?
        .any(|a| a.ip() == ip);
    (!name.is_empty() && resolves).then_some(name)
}

/// Serve a staged Space with `bind_public_managed` on `bind` for `host`,
/// then initialize and open it through `host`.
async fn public_managed_round_trip(bind: IpAddr, host: &str) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("managed");
    private_dir(&root);
    ManagedStore::open(&root)
        .unwrap()
        .stage(StageRequest {
            space_id: SPACE,
            epoch: 1,
            job_id: [3; 16],
            limits: LIMITS,
        })
        .unwrap();
    let assignments = Assignments::default();
    assignments.set(SPACE, assignment(600_000));
    let managed = || Managed {
        store: ManagedStore::open(&root).unwrap(),
        issuers: IssuerKeys::new([key(0x11).public_key()]).into(),
        denials: Default::default(),
        assignments: assignments.clone(),
        node_id: node_id(),
        boot_id: BOOT,
    };
    let t = tls_for(host);
    if !bind.is_loopback() {
        // The loopback-only managed bind refuses this address.
        let refused = Server::bind_managed(
            SocketAddr::new(bind, 0),
            managed(),
            t.cert.clone(),
            t.key.clone(),
            key(1),
        )
        .await;
        assert_eq!(
            refused.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::InvalidInput)
        );
    }
    let server = Server::bind_public_managed(
        SocketAddr::new(bind, 0),
        host,
        managed(),
        t.cert.clone(),
        t.key.clone(),
        key(1),
    )
    .await
    .unwrap();
    let addr = server.address().unwrap();
    assert_eq!(addr.ip(), bind);
    let mut e = endpoint(addr, &t);
    if host.parse::<IpAddr>().is_err() {
        e.address = Address::Name {
            host: host.into(),
            port: addr.port(),
        };
    }
    let (stop, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    let (issuer, owner) = (key(0x11), key(0x33));
    e.initialize(
        &owner,
        SPACE,
        pass(&issuer, &owner, "initialize"),
        OP,
        "Team",
        "Ada",
    )
    .await
    .unwrap();
    e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
        .await
        .unwrap();
    // Passes stay mandatory on the public bind.
    assert!(e
        .open_managed(&owner, SPACE, pass(&key(0x12), &owner, "open"))
        .await
        .is_err());
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A Plus-hosted node serves managed Spaces on a public bind, reached by name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_managed_serves_a_host_name() {
    public_managed_round_trip(IpAddr::from([127, 0, 0, 1]), "localhost").await;
}

/// The combined mode on this machine's LAN IP: by host name when it
/// resolves there, otherwise by the IP itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_managed_serves_a_non_loopback_address() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    match host_name_for(ip) {
        Some(name) => public_managed_round_trip(ip, &name).await,
        None => {
            eprintln!("host name does not resolve to {ip}; connecting by IP");
            public_managed_round_trip(ip, &ip.to_string()).await
        }
    }
}

/// A managed root must deny group and other access, whatever the umask.
fn private_dir(path: &Path) {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscription_delivers_and_closes_at_the_deadline() {
    use spaces_client::Event;
    let dir = tempfile::tempdir().unwrap();
    let r = start(&dir.path().join("managed")).await;
    let (issuer, owner) = (key(0x11), key(0x33));
    let general =
        r.e.initialize(
            &owner,
            SPACE,
            pass(&issuer, &owner, "initialize"),
            OP,
            "Team",
            "Ada",
        )
        .await
        .unwrap()
        .general;
    let short = pass_with(
        &issuer,
        &owner,
        "open",
        Spec {
            lifetime_ms: 3_000,
            ..NORMAL
        },
    );
    let (mut sub, _) =
        r.e.open_managed(&owner, SPACE, short)
            .await
            .unwrap()
            .subscribe(&[(general, 0)])
            .await
            .unwrap();
    let mut writer =
        r.e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
            .await
            .unwrap();
    let draft = writer.prepare(general, "live").unwrap();
    writer
        .transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let wait = Duration::from_secs(10);
    match tokio::time::timeout(wait, sub.next())
        .await
        .unwrap()
        .unwrap()
    {
        Event::Message { seq, message, .. } => {
            assert_eq!((seq, message.text.as_str()), (1, "live"))
        }
        Event::Changed { .. } | Event::Read { .. } => panic!("expected the message"),
    }
    // Idle and subscribed: the pass deadline closes the socket.
    let started = std::time::Instant::now();
    let end = tokio::time::timeout(wait, sub.next()).await.unwrap();
    assert!(matches!(end, Err(Error::Denied)), "{:?}", end.err());
    assert!(started.elapsed() < Duration::from_secs(4));
    drop(writer);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_event_queued_at_the_deadline_is_dropped_not_flushed() {
    use spaces_client::Event;
    let dir = tempfile::tempdir().unwrap();
    // A small buffer stalls the stalled reader quickly; the long send timeout
    // leaves the blocked send waiting until the pass deadline.
    let live = mousse_spaces::LiveLimits {
        send_timeout: Duration::from_secs(30),
        send_buffer: Some(8 * 1024),
        ..Default::default()
    };
    let r = start_with(&dir.path().join("managed"), live).await;
    let (issuer, owner) = (key(0x11), key(0x33));
    let general =
        r.e.initialize(
            &owner,
            SPACE,
            pass(&issuer, &owner, "initialize"),
            OP,
            "Team",
            "Ada",
        )
        .await
        .unwrap()
        .general;
    let short = pass_with(
        &issuer,
        &owner,
        "open",
        Spec {
            lifetime_ms: 8_000,
            ..NORMAL
        },
    );
    let (mut sub, _) =
        r.e.open_managed(&owner, SPACE, short)
            .await
            .unwrap()
            .subscribe(&[(general, 0)])
            .await
            .unwrap();
    let started = std::time::Instant::now();
    let mut writer =
        r.e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
            .await
            .unwrap();
    let text = "x".repeat(15_000);
    for _ in 0..20 {
        let draft = writer.prepare(general, &text).unwrap();
        writer
            .transmit(&draft)
            .await
            .unwrap()
            .acknowledge()
            .await
            .unwrap();
    }
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "too slow to stall before the deadline"
    );
    tokio::time::sleep_until((started + Duration::from_secs(9)).into()).await;
    // Drain after the deadline. A close frame would have flushed the queued
    // event first and arrived as Denied; the dropped socket ends instead.
    let end = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match sub.next().await {
                Ok(Event::Message { .. } | Event::Changed { .. } | Event::Read { .. }) => {}
                Err(e) => return e,
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(end, Error::Transport);
    drop(writer);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_denied_subscriber_gets_no_more_events_and_is_closed() {
    use spaces_client::Event;
    let dir = tempfile::tempdir().unwrap();
    let r = start(&dir.path().join("managed")).await;
    let (issuer, owner) = (key(0x11), key(0x33));
    let general =
        r.e.initialize(
            &owner,
            SPACE,
            pass(&issuer, &owner, "initialize"),
            OP,
            "Team",
            "Ada",
        )
        .await
        .unwrap()
        .general;
    let (mut sub, _) =
        r.e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
            .await
            .unwrap()
            .subscribe(&[(general, 0)])
            .await
            .unwrap();
    let send = |text: &'static str| {
        let e = r.e.clone();
        let (issuer, owner) = (issuer.clone(), owner.clone());
        async move {
            let mut w = e
                .open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
                .await
                .unwrap();
            let draft = w.prepare(general, text).unwrap();
            w.transmit(&draft)
                .await
                .unwrap()
                .acknowledge()
                .await
                .unwrap();
        }
    };
    send("before").await;
    let wait = Duration::from_secs(10);
    match tokio::time::timeout(wait, sub.next())
        .await
        .unwrap()
        .unwrap()
    {
        Event::Message { message, .. } => assert_eq!(message.text, "before"),
        Event::Changed { .. } | Event::Read { .. } => panic!("expected the message"),
    }
    // Deny and lift at once: the subscriber admitted before is still closed.
    let now = spaces_client::now().unwrap();
    r.denials.deny([0xe0; 32], now + 60_000, now).unwrap();
    r.denials.undeny(&[0xe0; 32]);
    // Woken by the denial itself: no other change is needed to close it.
    let end = tokio::time::timeout(Duration::from_secs(3), sub.next())
        .await
        .expect("the denied subscriber was not woken");
    assert!(
        matches!(end, Err(Error::Denied)),
        "expected access_denied, got {:?}",
        end.err()
    );
    send("after").await;
    r.shutdown().await;
}

/// `{1:"deny", 2:endpointRef, 3:untilMs}` over the admin socket.
async fn admin_deny(path: &Path, endpoint: [u8; 32], until: u64) -> String {
    use mousse_net_core::cbor::{self, Fields, Value};
    let body = cbor::encode(&Value::Map(vec![
        (1, Value::Text("deny".into())),
        (2, Value::Bytes(endpoint.to_vec())),
        (3, Value::Uint(until)),
    ]));
    let reply = mousse_spaces::admin_call(path, &body).await.unwrap();
    Fields::decode(&reply).unwrap().text(1).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deny_waits_for_an_authorized_event_and_nothing_follows_it() {
    use spaces_client::Event;
    let dir = tempfile::tempdir().unwrap();
    let pause = std::sync::Arc::new(mousse_spaces::Pause::default());
    let live = mousse_spaces::LiveLimits {
        send_pause: Some(pause.clone()),
        ..Default::default()
    };
    let r = start_with(&dir.path().join("managed"), live).await;
    let (issuer, owner) = (key(0x11), key(0x33));
    let general =
        r.e.initialize(
            &owner,
            SPACE,
            pass(&issuer, &owner, "initialize"),
            OP,
            "Team",
            "Ada",
        )
        .await
        .unwrap()
        .general;
    let (mut sub, _) =
        r.e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
            .await
            .unwrap()
            .subscribe(&[(general, 0)])
            .await
            .unwrap();
    let mut w =
        r.e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
            .await
            .unwrap();
    let draft = w.prepare(general, "authorized").unwrap();
    w.transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    // The event passed its checks and waits to be written.
    tokio::time::timeout(Duration::from_secs(10), pause.reached.notified())
        .await
        .unwrap();
    let path = r.admin.clone();
    let until = now().unwrap() + 60_000;
    let mut deny = tokio::spawn(async move { admin_deny(&path, [0xe0; 32], until).await });
    // `deny` is a barrier: it cannot succeed while that send is in flight.
    assert!(
        tokio::time::timeout(Duration::from_millis(500), &mut deny)
            .await
            .is_err(),
        "deny returned while an authorized event was still unsent"
    );
    pause.resume.notify_one();
    assert_eq!(deny.await.unwrap(), "denied");
    // The event written before `deny` returned arrives; nothing after it.
    let wait = Duration::from_secs(10);
    match tokio::time::timeout(wait, sub.next())
        .await
        .unwrap()
        .unwrap()
    {
        Event::Message { message, .. } => assert_eq!(message.text, "authorized"),
        Event::Changed { .. } | Event::Read { .. } => panic!("expected the message"),
    }
    let end = tokio::time::timeout(wait, sub.next()).await.unwrap();
    assert!(
        matches!(end, Err(Error::Denied)),
        "expected access_denied, got {:?}",
        end.err()
    );
    drop(w);
    r.shutdown().await;
}

/// A request that passed its denial check may still commit. `deny` answers after
/// that, and refuses whatever comes later at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deny_waits_for_a_request_that_still_runs() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("managed");
    let r = start(&root).await;
    let (issuer, owner) = (key(0x11), key(0x33));
    let bound = pass(&issuer, &owner, "initialize");
    let made = r.e.initialize(&owner, SPACE, bound, OP, "Team", "Ada");
    let general = made.await.unwrap().general;
    let open = || async {
        let e = r.e.clone();
        let owner: &'static SoftwareKey = Box::leak(Box::new(key(0x33)));
        let bound = pass(&key(0x11), owner, "open");
        e.open_managed(owner, SPACE, bound).await
    };
    let mut w = open().await.unwrap();
    let mut late = open().await.unwrap();
    let file = root.join("spaces").join(hex::encode(SPACE));
    let blocker = rusqlite::Connection::open(file.join("space.sqlite")).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    let sending = tokio::spawn(async move {
        let draft = w.prepare(general, "running").unwrap();
        w.transmit(&draft).await?.acknowledge().await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;

    let path = r.admin.clone();
    let until = now().unwrap() + 60_000;
    let mut deny = tokio::spawn(async move { admin_deny(&path, [0xe0; 32], until).await });
    let early = tokio::time::timeout(Duration::from_millis(300), &mut deny).await;
    assert!(early.is_err(), "deny returned while a request still ran");
    // It holds already for all others.
    assert!(r.denials.denied(&[0xe0; 32], now().unwrap()));
    assert!(late.history(general, None).await.is_err());
    let messages = || -> i64 {
        blocker
            .query_row("SELECT count(*) FROM messages", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(messages(), 0);
    blocker.execute_batch("ROLLBACK").unwrap();
    assert_eq!(deny.await.unwrap(), "denied");
    // It is committed by now, and its reply does not leave any more.
    assert_eq!(messages(), 1);
    assert!(sending.await.unwrap().is_err());
    assert!(open().await.is_err());
    r.shutdown().await;
}

/// Both threads of the server are held for longer than `deny` waits.
#[test]
fn a_denial_holds_while_the_server_has_no_thread() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("managed");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (polled, mut polls) = tokio::sync::mpsc::unbounded_channel();
        let live = mousse_spaces::LiveLimits {
            polled: Some(polled),
            ..Default::default()
        };
        let r = start_with(&root, live).await;
        let (issuer, owner) = (key(0x11), key(0x33));
        let bound = pass(&issuer, &owner, "initialize");
        let made = r.e.initialize(&owner, SPACE, bound, OP, "Team", "Ada");
        let general = made.await.unwrap().general;
        let open = || {
            r.e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
        };
        let mut writer = open().await.unwrap();
        let (mut sub, _) = open()
            .await
            .unwrap()
            .subscribe(&[(general, 0)])
            .await
            .unwrap();
        // Its first look for messages needs a thread too: only then is it idle.
        assert_eq!(polls.recv().await, Some(SPACE));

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
        // From before the denial, and still without a thread.
        let draft = writer.prepare(general, "queued").unwrap();
        let sending = writer.transmit(&draft).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;

        let began = std::time::Instant::now();
        let until = now().unwrap() + 60_000;
        let endpoint = [0xe0; 32];
        let path = r.admin.clone();
        let deny = tokio::spawn(async move { admin_deny(&path, endpoint, until).await });
        // The session that is idle ends at once.
        let end = tokio::time::timeout(Duration::from_secs(3), sub.next()).await;
        let end = end.expect("the denial waited for a thread");
        assert!(matches!(end, Err(Error::Denied)));
        assert!(r.denials.denied(&endpoint, now().unwrap()));
        // A new sign-in waits for a thread, to be refused.
        let late = {
            let (e, bound) = (r.e.clone(), pass(&issuer, &owner, "open"));
            tokio::spawn(async move { e.open_managed(&key(0x33), SPACE, bound).await.is_ok() })
        };
        assert_eq!(deny.await.unwrap(), "error");
        assert!(began.elapsed() >= Duration::from_secs(5));
        assert!(r.denials.denied(&endpoint, now().unwrap()));

        drop(threads);
        assert_eq!(admin_deny(&r.admin, endpoint, until).await, "denied");
        assert!(sending.acknowledge().await.is_err());
        assert!(!late.await.unwrap(), "a denied endpoint signed in");
        assert!(open().await.is_err());
        let file = root.join("spaces").join(hex::encode(SPACE));
        let messages: i64 = rusqlite::Connection::open(file.join("space.sqlite"))
            .unwrap()
            .query_row("SELECT count(*) FROM messages", [], |r| r.get(0))
            .unwrap();
        assert_eq!(messages, 0, "a request committed after the denial");
        r.shutdown().await;
    });
}

fn short_pass(device: u8, lifetime_ms: u64) -> Vec<u8> {
    pass_with(
        &key(0x11),
        &key(device),
        "open",
        Spec {
            lifetime_ms,
            ..NORMAL
        },
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renewal_keeps_an_idle_session_past_the_first_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let owner = key(0x33);
    let provider =
        || -> spaces_client::PassFuture { Box::pin(async { Ok(short_pass(0x33, 2_000)) }) };
    let opened = now().unwrap();
    let mut client =
        r.e.open_managed_renewing(&owner, SPACE, provider)
            .await
            .unwrap();
    let due = client.renew_at().unwrap();
    assert!(due > opened && due < opened + 2_000);
    // Idle until renewal is due, renew, then stay idle past the first expiry.
    client.renew_when_due().await.unwrap();
    assert!(client.renew_at().unwrap() > due);
    tokio::time::sleep(Duration::from_millis(
        (opened + 2_400).saturating_sub(now().unwrap()),
    ))
    .await;
    client.group_info().await.unwrap();
    drop(client);
    r.shutdown().await;
}

/// A connection kept between requests, for a device that cannot sign in again.
struct Kept {
    place: spaces_client::Kept,
    key: SoftwareKey,
}
impl spaces_client::SignIn<SoftwareKey> for Kept {
    fn sign_in(&self) -> spaces_client::SigningIn<'_, SoftwareKey> {
        Box::pin(async { Err(Error::Denied) })
    }
}
impl Kept {
    async fn open(e: &Endpoint, lifetime_ms: u64) -> Self {
        let kept = Self {
            place: Default::default(),
            key: key(0x33),
        };
        let pass = short_pass(0x33, lifetime_ms);
        let opened = e.open_managed_signer(&kept.key, SPACE, pass).await;
        drop(opened.unwrap().keep(&kept.place, e, &kept));
        kept
    }
    async fn take(&self, e: &Endpoint) -> Option<spaces_client::Client<'_>> {
        self.place.take(e, &self.key, SPACE, self).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_connection_goes_on_with_a_newer_pass_and_ends_without() {
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let (renewed, left, wrong) = tokio::join!(
        Kept::open(&r.e, 2_000),
        Kept::open(&r.e, 2_000),
        Kept::open(&r.e, 60_000)
    );
    renewed.place.renew(short_pass(0x33, 60_000));
    wrong.place.renew(short_pass(0x44, 120_000));
    tokio::time::sleep(Duration::from_millis(2_400)).await;
    // Past the end of its first pass.
    let mut client = renewed.take(&r.e).await.expect("a kept connection");
    client.group_info().await.unwrap();
    assert!(client.pass_ends().unwrap() > now().unwrap() + 30_000);
    drop(client);
    assert!(left.take(&r.e).await.is_none());
    // A pass the server refused ended this one.
    assert!(wrong.take(&r.e).await.is_none());

    // Access that ends while it is kept ends it too.
    let until = now().unwrap() + 60_000;
    assert_eq!(admin_deny(&r.admin, [0xe0; 32], until).await, "denied");
    if let Some(mut client) = renewed.take(&r.e).await {
        assert_eq!(client.group_info().await, Err(Error::Denied));
    }
    assert!(renewed.take(&r.e).await.is_none());
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewed_session_still_closes_on_a_later_denial() {
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let owner = key(0x33);
    let mut client =
        r.e.open_managed(&owner, SPACE, short_pass(0x33, 60_000))
            .await
            .unwrap();
    let until = now().unwrap() + 60_000;
    // A denial of someone else before the renewal leaves this session open.
    assert_eq!(admin_deny(&r.admin, [0x01; 32], until).await, "denied");
    client.reauth(short_pass(0x33, 120_000)).await.unwrap();
    client.group_info().await.unwrap();
    // Past the 660,000 ms history window (read with a later clock), that
    // denial is forgotten and older sessions close. Renewed after it, this
    // one is not older, and stays open.
    let later = now().unwrap() + 660_000 + 60_000;
    assert!(!r.denials.denied(&[0x01; 32], later));
    client.group_info().await.unwrap();
    // A denial of its own endpoint after the renewal closes it.
    assert_eq!(admin_deny(&r.admin, [0xe0; 32], until).await, "denied");
    assert!(client.group_info().await.is_err());
    drop(client);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reauth_refuses_a_wrong_pass() {
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let owner = key(0x33);
    // A pass for another device closes the session.
    let mut client =
        r.e.open_managed(&owner, SPACE, short_pass(0x33, 60_000))
            .await
            .unwrap();
    assert!(client.reauth(short_pass(0x44, 120_000)).await.is_err());
    assert!(client.group_info().await.is_err());
    drop(client);
    // So does a pass that does not extend the session.
    let mut client =
        r.e.open_managed(&owner, SPACE, short_pass(0x33, 60_000))
            .await
            .unwrap();
    assert!(client.reauth(short_pass(0x33, 1_000)).await.is_err());
    drop(client);
    // A newer pass for the same device is accepted and reports the new end.
    let mut client =
        r.e.open_managed(&owner, SPACE, short_pass(0x33, 60_000))
            .await
            .unwrap();
    let end = client.reauth(short_pass(0x33, 120_000)).await.unwrap();
    assert!(end > now().unwrap() + 60_000);
    client.group_info().await.unwrap();
    drop(client);
    r.shutdown().await;
}

/// A `join` pass for `invite`, built from what [`pass_with`] would sign.
fn join_pass(issuer: &SoftwareKey, device: &SoftwareKey, invite: Id, s: Spec) -> Vec<u8> {
    let env = SignedEnvelope::decode(&pass_with(issuer, device, "join", s)).unwrap();
    let mut p = SpacePass::decode(&env.record).unwrap();
    p.invite_id = Some(invite);
    SignedEnvelope::sign(p.encode(), issuer).encode()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn managed_join_waits_for_approval() {
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let (issuer, owner, guest) = (key(0x11), key(0x33), key(0x44));
    let mut admin =
        r.e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
            .await
            .unwrap();
    let invite = admin
        .command([4; 16], Action::Invite(now().unwrap() + 60_000))
        .await
        .unwrap()
        .unwrap();
    let other_invite = admin
        .command([5; 16], Action::Invite(now().unwrap() + 60_000))
        .await
        .unwrap()
        .unwrap();

    // The pass binds one invite; presenting it for another is refused.
    let bound = join_pass(&issuer, &guest, invite, NORMAL);
    assert!(r
        .e
        .join_managed(&guest, SPACE, other_invite, "Jo", bound.clone())
        .await
        .is_err());
    // An expired pass and an open pass cannot join.
    let expired = join_pass(
        &issuer,
        &guest,
        invite,
        Spec {
            shift_ms: -120_001,
            ..NORMAL
        },
    );
    assert!(r
        .e
        .join_managed(&guest, SPACE, invite, "Jo", expired)
        .await
        .is_err());
    assert!(r
        .e
        .join_managed(&guest, SPACE, invite, "Jo", pass(&issuer, &guest, "open"))
        .await
        .is_err());
    assert!(admin.pending(None).await.unwrap().is_empty());

    // A valid pass creates a pending request; the node decides admission.
    let claim =
        r.e.join_managed(&guest, SPACE, invite, "Jo", bound.clone())
            .await
            .unwrap();
    let repeated =
        r.e.join_managed(&guest, SPACE, invite, "Jo", bound)
            .await
            .unwrap();
    assert_eq!(claim.id, repeated.id);
    let open = pass(&issuer, &guest, "open");
    assert!(r.e.open_managed(&guest, SPACE, open.clone()).await.is_err());
    let pending = admin.pending(None).await.unwrap().pop().unwrap();
    assert_eq!(pending.applicant, guest.public_key());
    admin
        .command(
            [6; 16],
            Action::Decide {
                pending,
                approve: true,
            },
        )
        .await
        .unwrap();
    r.e.open_managed(&guest, SPACE, open).await.unwrap();
    drop(admin);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_refuses_join_passes() {
    let root = tempfile::tempdir().unwrap();
    let t = tls();
    let (creator, owner, guest, issuer) = (key(2), key(0x33), key(0x44), key(0x11));
    let server = Server::bind(
        "127.0.0.1:0".parse().unwrap(),
        Service::open(root.path()).unwrap(),
        t.cert.clone(),
        t.key.clone(),
        key(1),
        creator.public_key(),
    )
    .await
    .unwrap();
    let e = endpoint(server.address().unwrap(), &t);
    let (stop, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    let created = e
        .create(
            &creator,
            OP,
            Owner::new(OP, "Team".into(), "Ada".into(), &owner),
        )
        .await
        .unwrap();
    let mut admin = e.open(&owner, created.group).await.unwrap();
    let invite = admin
        .command([4; 16], Action::Invite(now().unwrap() + 60_000))
        .await
        .unwrap()
        .unwrap();
    // The invite is live, so only the pass causes the refusal.
    let env =
        SignedEnvelope::decode(&pass_for(&issuer, &guest, "join", NORMAL, created.group)).unwrap();
    let mut p = SpacePass::decode(&env.record).unwrap();
    p.invite_id = Some(invite);
    let bound = SignedEnvelope::sign(p.encode(), &issuer).encode();
    assert!(matches!(
        e.join_managed(&guest, created.group, invite, "Jo", bound)
            .await,
        Err(Error::Denied)
    ));
    assert!(admin.pending(None).await.unwrap().is_empty());
    drop(admin);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Issue an invite as the owner with operation `op`.
async fn issue_invite(r: &Running, op: Id, expires: u64) -> Id {
    let owner = key(0x33);
    let mut admin =
        r.e.open_managed(&owner, SPACE, pass(&key(0x11), &owner, "open"))
            .await
            .unwrap();
    admin
        .command(op, Action::Invite(expires))
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approval_answers_only_the_approved_invite() {
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let (issuer, owner, guest) = (key(0x11), key(0x33), key(0x44));
    let invite = issue_invite(&r, [4; 16], now().unwrap() + 60_000).await;
    let other = issue_invite(&r, [5; 16], now().unwrap() + 60_000).await;
    let bound = join_pass(&issuer, &guest, invite, NORMAL);
    let claim =
        r.e.join_managed(&guest, SPACE, invite, "Jo", bound.clone())
            .await
            .unwrap();
    let mut admin =
        r.e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
            .await
            .unwrap();
    let pending = admin.pending(None).await.unwrap().pop().unwrap();
    admin
        .command(
            [6; 16],
            Action::Decide {
                pending,
                approve: true,
            },
        )
        .await
        .unwrap();
    drop(admin);
    // A pass for another invite, on the same device, learns nothing.
    let wrong = join_pass(&issuer, &guest, other, NORMAL);
    assert!(r
        .e
        .pending_status_managed(&guest, SPACE, claim.id, wrong.clone())
        .await
        .is_err());
    assert!(r
        .e
        .cancel_pending_managed(&guest, SPACE, claim.id, wrong)
        .await
        .is_err());
    assert_eq!(
        r.e.pending_status_managed(&guest, SPACE, claim.id, bound)
            .await
            .unwrap(),
        PendingState::Approved
    );
    r.shutdown().await;
}

/// Open a managed session as the owner and issue one live invite.
async fn invite_for_guest(r: &Running) -> Id {
    let owner = key(0x33);
    let mut admin =
        r.e.open_managed(&owner, SPACE, pass(&key(0x11), &owner, "open"))
            .await
            .unwrap();
    admin
        .command([4; 16], Action::Invite(now().unwrap() + 60_000))
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn managed_applicant_checks_and_cancels_with_its_join_pass() {
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let (issuer, guest, other) = (key(0x11), key(0x44), key(0x55));
    let invite = invite_for_guest(&r).await;
    let bound = join_pass(&issuer, &guest, invite, NORMAL);
    let claim =
        r.e.join_managed(&guest, SPACE, invite, "Jo", bound.clone())
            .await
            .unwrap();
    // A reconnect with the same key and join pass sees the request.
    assert_eq!(
        r.e.pending_status_managed(&guest, SPACE, claim.id, bound.clone())
            .await
            .unwrap(),
        PendingState::Pending
    );
    // Another key, a pass for another invite, or an open pass is refused.
    assert!(r
        .e
        .pending_status_managed(
            &other,
            SPACE,
            claim.id,
            join_pass(&issuer, &other, invite, NORMAL)
        )
        .await
        .is_err());
    assert!(r
        .e
        .pending_status_managed(
            &guest,
            SPACE,
            claim.id,
            join_pass(&issuer, &guest, [0xee; 16], NORMAL)
        )
        .await
        .is_err());
    assert!(r
        .e
        .pending_status_managed(&guest, SPACE, claim.id, pass(&issuer, &guest, "open"))
        .await
        .is_err());
    assert_eq!(
        r.e.cancel_pending_managed(&guest, SPACE, claim.id, bound.clone())
            .await
            .unwrap(),
        PendingState::Closed
    );
    assert_eq!(
        r.e.pending_status_managed(&guest, SPACE, claim.id, bound)
            .await
            .unwrap(),
        PendingState::Closed
    );
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn join_never_commits_after_the_lease_ends() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("managed");
    let r = initialized(&root).await;
    let (issuer, owner, guest) = (key(0x11), key(0x33), key(0x44));
    let invite = invite_for_guest(&r).await;
    // An invite that expires while the join waits: only a committed prune
    // could delete it.
    issue_invite(&r, [7; 16], now().unwrap() + 300).await;
    let file = root
        .join("spaces")
        .join(hex::encode(SPACE))
        .join("space.sqlite");
    let invites = || -> i64 {
        rusqlite::Connection::open(&file)
            .unwrap()
            .query_row("SELECT count(*) FROM invites", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(invites(), 2);
    // Hold the writer lock so the join waits past the end of its lease.
    let blocker = rusqlite::Connection::open(&file).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    r.assignments.set(SPACE, assignment(700));
    let join = {
        let e = r.e.clone();
        let bound = join_pass(&issuer, &guest, invite, NORMAL);
        tokio::spawn(async move { e.join_managed(&key(0x44), SPACE, invite, "Jo", bound).await })
    };
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    blocker.execute_batch("ROLLBACK").unwrap();
    drop(blocker);
    assert!(join.await.unwrap().is_err());
    // Nothing was written, not even the prune of the expired invite.
    assert_eq!(invites(), 2);
    // With the lease renewed, no request was recorded.
    r.assignments.set(SPACE, assignment(600_000));
    let _ = guest;
    let mut admin =
        r.e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
            .await
            .unwrap();
    assert!(admin.pending(None).await.unwrap().is_empty());
    drop(admin);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_denied_endpoint_gets_no_queued_one_shot_reply() {
    let dir = tempfile::tempdir().unwrap();
    let pause = std::sync::Arc::new(mousse_spaces::Pause::default());
    let live = mousse_spaces::LiveLimits {
        reply_pause: Some(("pending.status".into(), pause.clone())),
        ..Default::default()
    };
    let r = start_with(&dir.path().join("managed"), live).await;
    let (issuer, owner, guest) = (key(0x11), key(0x33), key(0x44));
    r.e.initialize(
        &owner,
        SPACE,
        pass(&issuer, &owner, "initialize"),
        OP,
        "Team",
        "Ada",
    )
    .await
    .unwrap();
    let invite = invite_for_guest(&r).await;
    let bound = join_pass(&issuer, &guest, invite, NORMAL);
    let claim =
        r.e.join_managed(&guest, SPACE, invite, "Jo", bound.clone())
            .await
            .unwrap();
    // The status reply is built and waits to be written.
    let status = {
        let e = r.e.clone();
        tokio::spawn(async move {
            e.pending_status_managed(&key(0x44), SPACE, claim.id, bound)
                .await
        })
    };
    tokio::time::timeout(Duration::from_secs(10), pause.reached.notified())
        .await
        .unwrap();
    // The applicant's endpoint is denied while the reply is held.
    let until = now().unwrap() + 60_000;
    assert_eq!(
        admin_deny(&r.admin, key(0x44).public_key().fingerprint(), until).await,
        "denied"
    );
    pause.resume.notify_one();
    let got = tokio::time::timeout(Duration::from_secs(10), status)
        .await
        .unwrap()
        .unwrap();
    assert!(got.is_err(), "a reply left after deny: {got:?}");
    r.shutdown().await;
}

/// A `bot` pass for `device` that names `bot_key` in key 19.
fn bot_pass(issuer: &SoftwareKey, device: &SoftwareKey, bot_key: &SoftwareKey) -> Vec<u8> {
    let env = SignedEnvelope::decode(&pass(issuer, device, "bot")).unwrap();
    let mut record = SpacePass::decode(&env.record).unwrap();
    record.bot_key_hash = Some(bot_key.public_key().fingerprint());
    SignedEnvelope::sign(record.encode(), issuer).encode()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hosted_bot_opens_only_with_its_bot_pass() {
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let (issuer, owner, bot, other) = (key(0x11), key(0x33), key(0x55), key(0x66));
    let mut client =
        r.e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
            .await
            .unwrap();
    let member = client.member();
    client
        .command(
            [0x21; 16],
            Action::RegisterBot {
                name: "Build".into(),
                key: bot.public_key(),
                owner: member,
            },
        )
        .await
        .unwrap();

    // A bot key never gets a member session, and a bot pass must name the key.
    assert!(r
        .e
        .open_managed(&bot, SPACE, pass(&issuer, &bot, "open"))
        .await
        .is_err());
    assert!(r
        .e
        .open_managed_bot(&bot, SPACE, bot_pass(&issuer, &bot, &other))
        .await
        .is_err());
    // An unregistered key is refused even with a matching bot pass.
    assert!(r
        .e
        .open_managed_bot(&other, SPACE, bot_pass(&issuer, &other, &other))
        .await
        .is_err());
    // A member's device cannot use a bot pass either.
    assert!(r
        .e
        .open_managed_bot(&owner, SPACE, bot_pass(&issuer, &owner, &owner))
        .await
        .is_err());

    let mut session =
        r.e.open_managed_bot(&bot, SPACE, bot_pass(&issuer, &bot, &bot))
            .await
            .unwrap();
    assert_eq!(session.owner(), member);
    assert_eq!(session.channel_list(None, 24).await.unwrap().items.len(), 1);

    // A bot removed after its fresh pass was issued cannot renew its socket.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let fresh = bot_pass(&issuer, &bot, &bot);
    assert!(session.reauth(fresh).await.is_ok());
    let build = session.bot();
    client
        .command([0x22; 16], Action::RemoveBot(build))
        .await
        .unwrap();
    // A newer pass, so only the removal can cause the refusal.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let newer = bot_pass(&issuer, &bot, &bot);
    assert!(session.reauth(newer).await.is_err());
    assert!(matches!(
        session.channel_list(None, 24).await,
        Err(Error::Transport)
    ));
    // Register a second bot to check the denial barrier below.
    let bot = key(0x57);
    client
        .command(
            [0x23; 16],
            Action::RegisterBot {
                name: "Notes".into(),
                key: bot.public_key(),
                owner: member,
            },
        )
        .await
        .unwrap();
    let mut session =
        r.e.open_managed_bot(&bot, SPACE, bot_pass(&issuer, &bot, &bot))
            .await
            .unwrap();
    assert!(session.channel_list(None, 24).await.is_ok());

    // A denied endpoint gets nothing more: the server refuses or closes the socket.
    let now = now().unwrap();
    r.denials.deny([0xe0; 32], now + 60_000, now).unwrap();
    let denied = session.channel_list(None, 24).await;
    assert!(
        matches!(denied, Err(Error::Denied | Error::Transport)),
        "{:?}",
        denied.map(|p| p.items.len())
    );
    assert!(r
        .e
        .open_managed_bot(&bot, SPACE, bot_pass(&issuer, &bot, &bot))
        .await
        .is_err());
    r.shutdown().await;
}

/// The contract: a command the server has read commits whether or not its
/// client stays to read the reply, and a later session recovers the outcome
/// with `status`. The client therefore leaves only once the delete is seen
/// committed: what it sent but the server had not yet read may be lost with
/// the connection (a reset discards unread bytes), and nothing promises
/// otherwise. The reply is never read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn managed_delete_reply_is_recovered_by_status() {
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let (issuer, owner) = (key(0x11), key(0x33));
    let mut client =
        r.e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
            .await
            .unwrap();
    let deleted_at = client.revision().await.unwrap() + 1;
    let delete = client
        .prepare_command([0x0d; 16], spaces_core::wire::Action::DeleteGroup)
        .unwrap();
    let pending = client.transmit_command(&delete).await.unwrap();
    let mut departed = None;
    for _ in 0..500 {
        let mut c =
            r.e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
                .await
                .unwrap();
        if c.revision().await.unwrap() == deleted_at {
            departed = Some(c);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut departed = departed.expect("delete committed");
    drop(pending);
    drop(client);
    // A session opened after the delete is told its outcome, also when it
    // signed in just before the deletion was announced to open sockets.
    assert_eq!(departed.command_status(&delete).await, Ok(None));
    let mut departed =
        r.e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
            .await
            .unwrap();
    assert!(departed.group_info().await.is_err());
    r.shutdown().await;
}

use tokio::time::timeout;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscribed_session_survives_lease_renewals_and_delivers() {
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let owner = key(0x33);
    // Start with a short 1 s lease while the pass is valid for 60 s, and renew
    // it every 250 ms before any handshake so debug jitter cannot expire it.
    r.assignments.set(SPACE, assignment(1_000));
    let assignments = r.assignments.clone();
    let renewer = tokio::spawn(async move {
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            assignments.set(SPACE, assignment(1_000));
        }
    });
    let mut client =
        r.e.open_managed(&owner, SPACE, short_pass(0x33, 60_000))
            .await
            .unwrap();
    let general = client.group_directory().await.unwrap().channels[0].id;
    let (mut sub, _) =
        r.e.open_managed(&owner, SPACE, short_pass(0x33, 60_000))
            .await
            .unwrap()
            .subscribe(&[(general, 0)])
            .await
            .unwrap();
    // Wait until all renewals finished (~2.5 s, well past the initial 1 s lease).
    renewer.await.unwrap();
    // Subscription must still be open and deliver a new message immediately.
    let mut writer =
        r.e.open_managed(&owner, SPACE, short_pass(0x33, 60_000))
            .await
            .unwrap();
    let draft = writer.prepare(general, "after-renewal").unwrap();
    writer
        .transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let ev = timeout(Duration::from_secs(5), sub.next())
        .await
        .expect("timed out waiting for event after lease renewal")
        .expect("subscription closed during lease renewals");
    assert!(matches!(
        ev,
        spaces_client::Event::Message { seq: 1, ref message, .. } if message.text == "after-renewal"
    ));
    drop(sub);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscribed_session_stays_open_across_live_reauth_and_rejects_bad_pass() {
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let owner = key(0x33);
    r.assignments.set(SPACE, assignment(60_000));
    let mut client =
        r.e.open_managed(&owner, SPACE, short_pass(0x33, 1_500))
            .await
            .unwrap();
    let general = client.group_directory().await.unwrap().channels[0].id;
    let (mut sub, _) =
        r.e.open_managed(&owner, SPACE, short_pass(0x33, 1_500))
            .await
            .unwrap()
            .subscribe(&[(general, 0)])
            .await
            .unwrap();
    assert!(sub.can_reauth());
    // Extend in place with a fresh pass before the 1.5 s pass expires.
    let end = sub.reauth(short_pass(0x33, 60_000)).await.unwrap();
    assert!(end > now().unwrap() + 10_000);
    // Wait past the original 1.5 s expiry.
    tokio::time::sleep(Duration::from_millis(1_800)).await;
    let mut writer =
        r.e.open_managed(&owner, SPACE, short_pass(0x33, 60_000))
            .await
            .unwrap();
    let draft = writer.prepare(general, "post-reauth").unwrap();
    writer
        .transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let ev = timeout(Duration::from_secs(5), sub.next())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev,
        spaces_client::Event::Message { seq: 1, ref message, .. } if message.text == "post-reauth"
    ));
    // A non-extending pass closes the subscription at once.
    assert!(sub.reauth(short_pass(0x33, 1_000)).await.is_err());
    assert!(timeout(Duration::from_secs(2), sub.next())
        .await
        .unwrap()
        .is_err());
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscribed_session_still_closes_when_pass_expires_during_lease_renewal() {
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let owner = key(0x33);
    r.assignments.set(SPACE, assignment(60_000));
    let mut client =
        r.e.open_managed(&owner, SPACE, short_pass(0x33, 60_000))
            .await
            .unwrap();
    let general = client.group_directory().await.unwrap().channels[0].id;
    let (mut sub, _) =
        r.e.open_managed(&owner, SPACE, short_pass(0x33, 800))
            .await
            .unwrap()
            .subscribe(&[(general, 0)])
            .await
            .unwrap();
    // Renew the lease continuously; the pass itself is NOT renewed.
    let assignments = r.assignments.clone();
    let renewer = tokio::spawn(async move {
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            assignments.set(SPACE, assignment(60_000));
        }
    });
    let err = timeout(Duration::from_secs(5), sub.next())
        .await
        .expect("subscription stayed open past pass expiry")
        .err();
    assert_eq!(err, Some(Error::Denied));
    renewer.abort();
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscribed_session_ends_at_once_on_assignment_removal_or_changed_terms() {
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let owner = key(0x33);
    let mut client =
        r.e.open_managed(&owner, SPACE, short_pass(0x33, 60_000))
            .await
            .unwrap();
    let general = client.group_directory().await.unwrap().channels[0].id;
    // 1. Direct removal closes idle subscription immediately.
    let (mut sub1, _) =
        r.e.open_managed(&owner, SPACE, short_pass(0x33, 60_000))
            .await
            .unwrap()
            .subscribe(&[(general, 0)])
            .await
            .unwrap();
    r.assignments.remove(SPACE);
    assert_eq!(
        timeout(Duration::from_secs(2), sub1.next())
            .await
            .expect("removed assignment did not close subscriber")
            .err(),
        Some(Error::Denied)
    );
    // 2. Changed terms (history_days) closes idle subscription immediately.
    r.assignments.set(SPACE, assignment(60_000));
    let (mut sub2, _) =
        r.e.open_managed(&owner, SPACE, short_pass(0x33, 60_000))
            .await
            .unwrap()
            .subscribe(&[(general, 0)])
            .await
            .unwrap();
    let mut changed = assignment(60_000);
    changed.history_days = 7;
    r.assignments.set(SPACE, changed);
    assert_eq!(
        timeout(Duration::from_secs(2), sub2.next())
            .await
            .expect("changed terms did not close subscriber")
            .err(),
        Some(Error::Denied)
    );
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn message_in_ninth_unopened_channel_during_lease_rollover() {
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let owner = key(0x33);
    let mut writer =
        r.e.open_managed(&owner, SPACE, short_pass(0x33, 60_000))
            .await
            .unwrap();
    let dir_view = writer.group_directory().await.unwrap();
    let general = dir_view.channels[0].id;
    let me = dir_view.my_member_id;
    // Create 7 more channels with a generous lease so setup never races parallel load.
    let mut first_eight = vec![general];
    for n in 1..=7u8 {
        let ch = writer
            .command(
                [n; 16],
                spaces_core::wire::Action::CreateChannel(spaces_core::Selection {
                    name: format!("c{n}"),
                    members: vec![me],
                    bots: vec![],
                }),
            )
            .await
            .unwrap()
            .unwrap();
        first_eight.push(ch);
    }
    // Now switch to a short 1 s lease and roll it while creating the 9th channel.
    r.assignments.set(SPACE, assignment(1_000));
    let opts: Vec<(Id, Option<u64>)> = first_eight.iter().map(|id| (*id, Some(0))).collect();
    let (mut sub, _) =
        r.e.open_managed(&owner, SPACE, short_pass(0x33, 60_000))
            .await
            .unwrap()
            .subscribe_with(spaces_client::SubscribeOptions {
                channels: &opts,
                revision: None,
                read_marks: &[],
            })
            .await
            .unwrap();
    // Roll the 1 s lease while creating the 9th channel and posting into it.
    tokio::time::sleep(Duration::from_millis(400)).await;
    r.assignments.set(SPACE, assignment(1_000));
    let ninth = writer
        .command(
            [9; 16],
            spaces_core::wire::Action::CreateChannel(spaces_core::Selection {
                name: "ninth".into(),
                members: vec![me],
                bots: vec![],
            }),
        )
        .await
        .unwrap()
        .unwrap();
    let draft = writer.prepare(ninth, "hello-ninth").unwrap();
    writer
        .transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(750)).await;
    r.assignments.set(SPACE, assignment(1_000));
    // Existing subscription stays open across the rollover and reports the 9th channel.
    let ev = timeout(Duration::from_secs(5), sub.next_live())
        .await
        .expect("timed out waiting for changed event across lease rollover")
        .expect("watch closed during lease rollover");
    match ev {
        spaces_client::LiveEvent::Changed {
            channels_added,
            channels_removed,
            ..
        } => {
            assert_eq!(channels_added, vec![ninth]);
            assert!(channels_removed.is_empty());
        }
        other => panic!(
            "expected Changed event, got {:?}",
            std::mem::discriminant(&other)
        ),
    }
    // Re-subscribe to all 9 channels starting at 0 for the new one and receive its message.
    let mut all_nine = opts;
    all_nine.push((ninth, Some(0)));
    let (mut sub9, ack9) =
        r.e.open_managed(&owner, SPACE, short_pass(0x33, 60_000))
            .await
            .unwrap()
            .subscribe_with(spaces_client::SubscribeOptions {
                channels: &all_nine,
                revision: None,
                read_marks: &[],
            })
            .await
            .unwrap();
    assert_eq!(ack9.channels.len(), 9);
    let msg = timeout(Duration::from_secs(5), sub9.next_live())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        msg,
        spaces_client::LiveEvent::Message { channel, seq: 1, ref message, .. }
            if channel == ninth && message.text == "hello-ninth"
    ));
    r.shutdown().await;
}

/// An admin `revoke_endpoint` alone, with no `deny`, closes the revoked
/// device's open live stream and refuses its next open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_endpoint_closes_the_device_stream_without_a_deny() {
    use mousse_net_core::cbor::{self, Fields, Value};
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let (issuer, owner) = (key(0x11), key(0x33));
    let mut c =
        r.e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
            .await
            .unwrap();
    let general = c.group_directory().await.unwrap().channels[0].id;
    let (mut sub, _) = c.subscribe(&[(general, 0)]).await.unwrap();

    let body = cbor::encode(&Value::Map(vec![
        (1, Value::Text("revoke_endpoint".into())),
        (2, Value::Bytes(SPACE.to_vec())),
        (3, Value::Bytes([0xe0; 32].to_vec())),
    ]));
    let reply = mousse_spaces::admin_call(&r.admin, &body).await.unwrap();
    let mut f = Fields::decode(&reply).unwrap();
    assert_eq!(f.text(1).unwrap(), "revoked");
    assert_eq!(f.uint(4).unwrap(), 1);

    let end = timeout(Duration::from_secs(5), async {
        loop {
            if let Err(e) = sub.next().await {
                return e;
            }
        }
    })
    .await
    .expect("the revoked device's stream stayed open");
    assert!(matches!(end, Error::Denied), "{end:?}");
    assert!(r
        .e
        .open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
        .await
        .is_err());
    r.shutdown().await;
}

/// The next event, which must be a change: its revision, gains and losses.
async fn changed(sub: &mut spaces_client::Subscription) -> (u64, Vec<Id>, Vec<Id>) {
    match timeout(Duration::from_secs(5), sub.next_live())
        .await
        .expect("no event")
        .unwrap()
    {
        spaces_client::LiveEvent::Changed {
            revision,
            channels_added,
            channels_removed,
        } => (revision, channels_added, channels_removed),
        _ => panic!("expected a change"),
    }
}

/// Channels written beside the running server, as many as a test needs.
fn fill_channels(root: &Path, me: Id, from: u64, to: u64) {
    let file = root.join("spaces").join(hex::encode(SPACE));
    let mut db = rusqlite::Connection::open(file.join("space.sqlite")).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    let tx = db.transaction().unwrap();
    for n in from..to {
        let mut id = [0xc0; 16];
        id[..8].copy_from_slice(&n.to_be_bytes());
        tx.execute(
            "INSERT INTO channels(id,name,is_general,creator) VALUES(?,?,0,?)",
            rusqlite::params![id, format!("filled {n}"), me],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO channel_members VALUES(?,?)",
            rusqlite::params![id, me],
        )
        .unwrap();
    }
    tx.commit().unwrap();
}

/// With `watch-changes`, a watch over any number of channels is told each
/// revision's visibility changes from the Group's log: nothing for an
/// unrelated change, pages of channels for a large one (seen by the client
/// as one event), and a reset only when it is behind what the log keeps.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_over_many_channels_is_told_changes_from_the_log() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("managed");
    let r = initialized(&root).await;
    let owner = key(0x33);
    let mut writer =
        r.e.open_managed(&owner, SPACE, pass(&key(0x11), &owner, "open"))
            .await
            .unwrap();
    let directory = writer.group_directory().await.unwrap();
    let general = directory.channels[0].id;
    let me = directory.my_member_id;
    fill_channels(&root, me, 0, 1100);
    let watch = || async {
        r.e.open_managed(&owner, SPACE, pass(&key(0x11), &owner, "open"))
            .await
            .unwrap()
            .subscribe_with(spaces_client::SubscribeOptions {
                channels: &[(general, Some(0))],
                revision: None,
                read_marks: &[],
            })
            .await
            .unwrap()
            .0
    };
    let mut sub = watch().await;
    // Unrelated revisions: an empty change each, never a reset.
    let mut last = 0;
    for n in 0..3u8 {
        writer
            .command(
                [0x50 + n; 16],
                spaces_core::wire::Action::Rename(format!("Team {n}")),
            )
            .await
            .unwrap();
        let (revision, added, removed) = changed(&mut sub).await;
        assert!(revision > last);
        last = revision;
        assert!(added.is_empty() && removed.is_empty());
    }
    // 600 channels gained at once, and one more by a command: two pages on
    // the wire, one event for the client.
    fill_channels(&root, me, 2000, 2600);
    let room = writer
        .command(
            [0x60; 16],
            spaces_core::wire::Action::CreateChannel(spaces_core::Selection {
                name: "one more".into(),
                members: vec![me],
                bots: vec![],
            }),
        )
        .await
        .unwrap()
        .unwrap();
    let (revision, added, removed) = changed(&mut sub).await;
    assert_eq!(revision, last + 1);
    assert_eq!(added.len(), 601);
    assert!(added.contains(&room));
    assert!(removed.is_empty());
    // Behind what the log keeps: the next change resets the watch.
    {
        let file = root.join("spaces").join(hex::encode(SPACE));
        let db = rusqlite::Connection::open(file.join("space.sqlite")).unwrap();
        db.busy_timeout(Duration::from_secs(5)).unwrap();
        db.execute("UPDATE visibility_floor SET rev=rev+100", [])
            .unwrap();
    }
    writer
        .command(
            [0x61; 16],
            spaces_core::wire::Action::Rename("Later".into()),
        )
        .await
        .unwrap();
    let reset = timeout(Duration::from_secs(5), sub.next_live())
        .await
        .unwrap();
    assert_eq!(reset.err(), Some(Error::ResetRequired));
    // Starting over works, and every channel can be listed to the end.
    let _again = watch().await;
    let mut seen = 0;
    let mut after = None;
    loop {
        let page = writer.channel_list(after, 24).await.unwrap();
        seen += page.items.len();
        match page.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    assert_eq!(seen, 1 + 1100 + 600 + 1);
    r.shutdown().await;
}

/// A `watch-changes` watch that went away before it was told a change (here
/// with both pages unread) is told it in full when it subscribes again from
/// its revision; from a revision older than the log keeps, it starts over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_resumes_changes_from_its_revision() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("managed");
    let r = initialized(&root).await;
    let owner = key(0x33);
    let mut writer =
        r.e.open_managed(&owner, SPACE, pass(&key(0x11), &owner, "open"))
            .await
            .unwrap();
    let directory = writer.group_directory().await.unwrap();
    let general = directory.channels[0].id;
    let me = directory.my_member_id;
    let watch = |revision: Option<u64>| {
        let pass = pass(&key(0x11), &owner, "open");
        let e = &r.e;
        let owner = &owner;
        async move {
            e.open_managed(owner, SPACE, pass)
                .await
                .unwrap()
                .subscribe_with(spaces_client::SubscribeOptions {
                    channels: &[(general, Some(0))],
                    revision,
                    read_marks: &[],
                })
                .await
        }
    };
    let (sub, ack) = watch(None).await.unwrap();
    let at = ack.revision;
    // 600 channels and one more are gained while the watch reads nothing,
    // then it goes away.
    fill_channels(&root, me, 3000, 3600);
    let room = writer
        .command(
            [0x70; 16],
            spaces_core::wire::Action::CreateChannel(spaces_core::Selection {
                name: "after".into(),
                members: vec![me],
                bots: vec![],
            }),
        )
        .await
        .unwrap()
        .unwrap();
    drop(sub);
    let (mut sub, ack) = watch(Some(at)).await.unwrap();
    assert_eq!(ack.revision, at);
    let (revision, added, removed) = changed(&mut sub).await;
    assert_eq!(revision, at + 1);
    assert_eq!(added.len(), 601);
    assert!(added.contains(&room));
    assert!(removed.is_empty());
    // From the revision it was told: nothing more to tell.
    drop(sub);
    let (mut sub, _) = watch(Some(revision)).await.unwrap();
    assert!(timeout(Duration::from_millis(300), sub.next_live())
        .await
        .is_err());
    // Older than the log keeps: the watch starts over.
    {
        let file = root.join("spaces").join(hex::encode(SPACE));
        let db = rusqlite::Connection::open(file.join("space.sqlite")).unwrap();
        db.busy_timeout(Duration::from_secs(5)).unwrap();
        db.execute("UPDATE visibility_floor SET rev=?", [revision as i64])
            .unwrap();
    }
    assert_eq!(watch(Some(at)).await.err(), Some(Error::ResetRequired));
    r.shutdown().await;
}

/// The revision a caller is shown, in the subscribe reply and on each
/// change, is one it may save: reconnecting from it, also after a watch
/// stopped right after the first page of a change, skips no change and tells
/// none twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_checkpoint_never_skips_or_repeats_a_change() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("managed");
    let r = initialized(&root).await;
    let owner = key(0x33);
    let mut writer =
        r.e.open_managed(&owner, SPACE, pass(&key(0x11), &owner, "open"))
            .await
            .unwrap();
    let directory = writer.group_directory().await.unwrap();
    let general = directory.channels[0].id;
    let me = directory.my_member_id;
    let watch = |revision: Option<u64>| {
        let pass = pass(&key(0x11), &owner, "open");
        let e = &r.e;
        let owner = &owner;
        async move {
            e.open_managed(owner, SPACE, pass)
                .await
                .unwrap()
                .subscribe_with(spaces_client::SubscribeOptions {
                    channels: &[(general, Some(0))],
                    revision,
                    read_marks: &[],
                })
                .await
                .unwrap()
        }
    };
    // What the caller has applied, and the checkpoint it saved.
    let mut applied: std::collections::BTreeSet<Id> = std::collections::BTreeSet::new();
    let (sub, ack) = watch(None).await;
    let mut saved = ack.revision;
    drop(sub);

    // A change of two pages: the watch stops right after decoding the first.
    fill_channels(&root, me, 4000, 4600);
    let first = writer
        .command(
            [0x80; 16],
            spaces_core::wire::Action::CreateChannel(spaces_core::Selection {
                name: "first".into(),
                members: vec![me],
                bots: vec![],
            }),
        )
        .await
        .unwrap()
        .unwrap();
    let (mut sub, ack) = watch(Some(saved)).await;
    assert_eq!(ack.revision, saved, "the reply never runs ahead");
    let page = timeout(Duration::from_secs(5), sub.next_frame())
        .await
        .expect("no page")
        .unwrap();
    assert!(page.is_none(), "the first of two pages is not a change yet");
    assert_eq!(sub.revision(), saved);
    saved = sub.revision();
    drop(sub);

    // Second reconnect, from what was shown: the whole change, once.
    let second = writer
        .command(
            [0x81; 16],
            spaces_core::wire::Action::CreateChannel(spaces_core::Selection {
                name: "second".into(),
                members: vec![me],
                bots: vec![],
            }),
        )
        .await
        .unwrap()
        .unwrap();
    let (mut sub, ack) = watch(Some(saved)).await;
    assert_eq!(ack.revision, saved);
    let (revision, added, removed) = changed(&mut sub).await;
    assert!(removed.is_empty());
    for id in &added {
        assert!(applied.insert(*id), "told twice");
    }
    assert_eq!(applied.len(), 602);
    assert!(applied.contains(&first) && applied.contains(&second));
    assert_eq!(sub.revision(), revision);
    saved = revision;
    drop(sub);

    // Third reconnect, from the checkpoint after the change: nothing again.
    let (mut sub, ack) = watch(Some(saved)).await;
    assert_eq!(ack.revision, saved);
    assert!(timeout(Duration::from_millis(300), sub.next_live())
        .await
        .is_err());
    r.shutdown().await;
}

/// Delete on either side of sign-in, and a reconnect while the old socket
/// closes. A session signed in before the delete is closed by it. One that
/// signs in after it is departed, is told the outcome, and stays open: the
/// deletion it already knew of never closes it, however late it is
/// announced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deletion_closes_sessions_from_before_it_and_spares_those_after() {
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let (issuer, owner) = (key(0x11), key(0x33));
    let open = || {
        r.e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
    };
    let mut before = open().await.unwrap();
    let general = before.group_directory().await.unwrap().channels[0].id;
    let mut writer = open().await.unwrap();
    let deleted_at = writer.revision().await.unwrap() + 1;
    let delete = writer
        .prepare_command([0x0e; 16], spaces_core::wire::Action::DeleteGroup)
        .unwrap();
    assert_eq!(
        writer
            .transmit_command(&delete)
            .await
            .unwrap()
            .acknowledge()
            .await,
        Ok(None)
    );
    // Reconnect at once, while the sockets from before are being closed.
    let mut after = open().await.unwrap();
    assert_eq!(after.revision().await.unwrap(), deleted_at);
    assert_eq!(after.command_status(&delete).await, Ok(None));
    // The session from before is closed by the deletion.
    let closed = timeout(Duration::from_secs(5), async {
        loop {
            if before.history(general, None).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        closed.is_ok(),
        "a session from before the delete stayed open"
    );
    // Well after the announcement, the session from after is still open.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(after.command_status(&delete).await, Ok(None));
    r.shutdown().await;
}

/// The window itself: a socket that connects while a delete commits, and
/// signs in after it, sees the Group as gone and is never closed by that
/// delete's announcement. Each round races a delete against a sign-in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sign_in_racing_a_delete_sees_it_or_is_closed_by_it() {
    for round in 0..8u8 {
        let dir = tempfile::tempdir().unwrap();
        let r = initialized(&dir.path().join("managed")).await;
        let (issuer, owner) = (key(0x11), key(0x33));
        let mut writer =
            r.e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
                .await
                .unwrap();
        let deleted_at = writer.revision().await.unwrap() + 1;
        let delete = writer
            .prepare_command([0x20 + round; 16], spaces_core::wire::Action::DeleteGroup)
            .unwrap();
        let (racer, sent) = tokio::join!(
            r.e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open")),
            writer.transmit_command(&delete),
        );
        let _unread = sent.unwrap();
        let mut c = racer.unwrap();
        if c.revision().await.unwrap() == deleted_at {
            // Signed in after the commit: departed, and never closed by it.
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(c.command_status(&delete).await, Ok(None), "round {round}");
        } else {
            // Signed in before it: the deletion closes this session.
            let gone = timeout(Duration::from_secs(5), async {
                loop {
                    if c.group_info().await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await;
            assert!(gone.is_ok(), "round {round}: stayed open after the delete");
        }
        r.shutdown().await;
    }
}

/// An endpoint revoked on either side of sign-in: a session signed in
/// before it is refused at its next request, and signing in again after it
/// is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoke_refuses_sessions_from_before_it_and_sign_ins_after() {
    use mousse_net_core::cbor::{self, Fields, Value};
    let dir = tempfile::tempdir().unwrap();
    let r = initialized(&dir.path().join("managed")).await;
    let (issuer, owner) = (key(0x11), key(0x33));
    let mut before =
        r.e.open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
            .await
            .unwrap();
    assert!(before.group_info().await.is_ok());
    let body = cbor::encode(&Value::Map(vec![
        (1, Value::Text("revoke_endpoint".into())),
        (2, Value::Bytes(SPACE.to_vec())),
        (3, Value::Bytes([0xe0; 32].to_vec())),
    ]));
    let reply = mousse_spaces::admin_call(&r.admin, &body).await.unwrap();
    assert_eq!(Fields::decode(&reply).unwrap().text(1).unwrap(), "revoked");
    assert!(before.group_info().await.is_err());
    assert!(r
        .e
        .open_managed(&owner, SPACE, pass(&issuer, &owner, "open"))
        .await
        .is_err());
    r.shutdown().await;
}
