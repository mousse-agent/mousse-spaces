use mousse_spaces::Server;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use spaces_client::{pin, Endpoint};
use spaces_core::PublicKey;
use spaces_store::{Service, SoftwareKey};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::{fs, path::Path};
use tokio::sync::oneshot;

pub fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

pub type Running = (
    Endpoint,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
);

/// The certificate of one loopback server, kept so it can start again.
#[allow(dead_code)]
pub struct Loopback {
    ca: Vec<u8>,
    cert: Vec<u8>,
    tls: Vec<u8>,
    /// Which key signs for the server.
    identity: u8,
}
#[allow(dead_code)]
impl Loopback {
    pub fn new() -> Self {
        Self::signing_as(1)
    }

    /// A server of its own: another certificate, CA and signing key.
    pub fn signing_as(identity: u8) -> Self {
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages.push(KeyUsagePurpose::KeyCertSign);
        let issuer_key = KeyPair::generate().unwrap();
        let root = ca.self_signed(&issuer_key).unwrap();
        let tls = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .unwrap()
            .signed_by(&tls, &Issuer::new(ca, issuer_key))
            .unwrap();
        Self {
            ca: root.der().to_vec(),
            cert: cert.der().to_vec(),
            tls: tls.serialize_der(),
            identity,
        }
    }

    async fn bind(&self, addr: SocketAddr, store: Service, creator: Option<PublicKey>) -> Server {
        Server::bind(
            addr,
            store,
            self.cert.clone(),
            self.tls.clone(),
            key(self.identity),
            creator,
        )
        .await
        .unwrap()
    }

    fn run(&self, server: Server) -> Running {
        let endpoint = Endpoint::pinned(
            server.address().unwrap(),
            self.ca.clone(),
            pin(&self.cert).unwrap(),
            key(self.identity).public_key(),
        );
        let (stop, rx) = oneshot::channel();
        let task = tokio::spawn(server.run(async move {
            let _ = rx.await;
        }));
        (endpoint, stop, task)
    }

    /// [`Self::serve`] as a server from before Stage W: no `unbounded-v1` echo.
    #[allow(dead_code)]
    pub async fn serve_legacy(
        &self,
        addr: SocketAddr,
        store: Service,
        creator: PublicKey,
    ) -> Running {
        let server = self.bind(addr, store, Some(creator)).await;
        self.run(server.without_unbounded_echo())
    }

    /// [`Self::serve`] as a server from before Stage L: no `parts-v1` echo.
    #[allow(dead_code)]
    pub async fn serve_without_parts(
        &self,
        addr: SocketAddr,
        store: Service,
        creator: PublicKey,
    ) -> Running {
        let server = self.bind(addr, store, Some(creator)).await;
        self.run(server.without_parts_echo())
    }

    /// [`Self::serve`] as a server from before `guarded-send-v1`.
    #[allow(dead_code)]
    pub async fn serve_without_guarded(
        &self,
        addr: SocketAddr,
        store: Service,
        creator: PublicKey,
    ) -> Running {
        let server = self.bind(addr, store, Some(creator)).await;
        self.run(server.without_guarded_echo())
    }

    /// [`Self::serve`] as a server from before bot limits: no
    /// `bot-limits-v1` echo.
    #[allow(dead_code)]
    pub async fn serve_without_bot_limits(
        &self,
        addr: SocketAddr,
        store: Service,
        creator: PublicKey,
    ) -> Running {
        let server = self.bind(addr, store, Some(creator)).await;
        self.run(server.without_bot_limits_echo())
    }

    /// Serve at `addr` with a known creator.
    pub async fn serve(&self, addr: SocketAddr, store: Service, creator: PublicKey) -> Running {
        self.run(self.bind(addr, store, Some(creator)).await)
    }

    /// Serve at any port with account devices checked by the Net stand-in
    /// (TODO(mousse-net#231)): the server echoes `account-devices`.
    pub async fn serve_accounts(&self, store: Service, creator: PublicKey) -> Running {
        self.serve_verifier(store, creator, Box::new(spaces_store::testing::Double))
            .await
    }

    /// Serve at any port with these account checks.
    pub async fn serve_verifier(
        &self,
        store: Service,
        creator: PublicKey,
        verifier: Box<dyn spaces_store::AccountVerifier>,
    ) -> Running {
        let server = self
            .bind(ANY_PORT, store, Some(creator))
            .await
            .with_account_verifier(verifier);
        self.run(server)
    }

    /// Serve with no creator and one live creator code.
    pub async fn serve_unclaimed(&self, store: Service) -> (mousse_spaces::CreatorCode, Running) {
        let server = self.bind(ANY_PORT, store, None).await;
        let code = server
            .issue_creator_code(Box::new(|_| Ok(())))
            .await
            .unwrap();
        (code, self.run(server))
    }
}

const ANY_PORT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

#[allow(dead_code)]
pub async fn serve(store: Service) -> Running {
    Loopback::new()
        .serve(ANY_PORT, store, key(2).public_key())
        .await
}

/// [`serve`] as a server from before Stage W: no `unbounded-v1` echo.
#[allow(dead_code)]
pub async fn serve_legacy(store: Service) -> Running {
    let loopback = Loopback::new();
    let server = loopback
        .bind(ANY_PORT, store, Some(key(2).public_key()))
        .await
        .without_unbounded_echo();
    loopback.run(server)
}

/// [`serve`] as a server from before bot limits: no `bot-limits-v1` echo.
#[allow(dead_code)]
pub async fn serve_without_bot_limits(store: Service) -> Running {
    let loopback = Loopback::new();
    let server = loopback
        .bind(ANY_PORT, store, Some(key(2).public_key()))
        .await
        .without_bot_limits_echo();
    loopback.run(server)
}

/// The address of the interface used for outbound traffic. No packet is sent.
#[allow(dead_code)]
pub fn lan_ip() -> Option<std::net::IpAddr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

/// Serve on this machine's LAN address with a pinned private CA.
#[allow(dead_code)]
pub async fn serve_lan(
    store: Service,
    ip: std::net::IpAddr,
) -> (
    Endpoint,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    serve_lan_as(store, ip, 1).await
}

/// `serve_lan` with another signing key.
#[allow(dead_code)]
pub async fn serve_lan_as(store: Service, ip: std::net::IpAddr, identity: u8) -> Running {
    serve_lan_at(store, ip, std::net::SocketAddr::new(ip, 0), identity).await
}

/// `serve_lan`, listening at `bind`. Clients dial `ip` at the same port.
async fn serve_lan_at(
    store: Service,
    ip: std::net::IpAddr,
    bind: std::net::SocketAddr,
    identity: u8,
) -> (
    Endpoint,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    serve_as(store, ip, bind, identity, &ip.to_string()).await
}

/// A server at `ip` that expects to be dialed by the name `host` (the
/// WebSocket `Host` it accepts). The endpoint returned names its address;
/// a test reaches it by `host` with the leaf pin.
#[allow(dead_code)]
pub async fn serve_named(store: Service, ip: std::net::IpAddr, host: &str) -> Running {
    serve_as(store, ip, std::net::SocketAddr::new(ip, 0), 1, host).await
}

async fn serve_as(
    store: Service,
    ip: std::net::IpAddr,
    bind: std::net::SocketAddr,
    identity: u8,
    host: &str,
) -> (
    Endpoint,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let issuer_key = KeyPair::generate().unwrap();
    let root = ca.self_signed(&issuer_key).unwrap();
    let tls = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec![ip.to_string()])
        .unwrap()
        .signed_by(&tls, &Issuer::new(ca, issuer_key))
        .unwrap();
    let server = Server::bind_public(
        bind,
        host,
        store,
        cert.der().to_vec(),
        tls.serialize_der(),
        key(identity),
        key(2).public_key(),
    )
    .await
    .unwrap();
    let endpoint = Endpoint::pinned(
        std::net::SocketAddr::new(ip, server.address().unwrap().port()),
        root.der().to_vec(),
        pin(cert.der()).unwrap(),
        key(identity).public_key(),
    );
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    (endpoint, stop, task)
}

/// `serve_lan` behind a relay that can hold an answer back.
#[allow(dead_code)]
pub async fn serve_lan_relayed(
    store: Service,
    ip: std::net::IpAddr,
) -> (
    Endpoint,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
    Relay,
) {
    relayed_at(store, ip, std::net::Ipv4Addr::LOCALHOST.into()).await
}

/// [`serve`] behind a [`Relay`], all on this machine: the relay at
/// 127.0.0.1 and the server at [::1] on the same port. Its
/// [`Relay::connections`] counts what a client opens.
#[allow(dead_code)]
pub async fn serve_relayed(
    store: Service,
) -> (
    Endpoint,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
    Relay,
) {
    let inner = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
    relayed_at(store, Ipv4Addr::LOCALHOST.into(), inner).await
}

/// A relay at `ip` before a server at `inner` that clients reach as `ip`.
#[allow(dead_code)]
async fn relayed_at(
    store: Service,
    ip: std::net::IpAddr,
    inner: std::net::IpAddr,
) -> (
    Endpoint,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
    Relay,
) {
    use std::net::SocketAddr;
    use tokio::net::TcpListener;
    // The server checks the port that clients name: both listen at the same.
    for _ in 0..20 {
        let listener = TcpListener::bind((ip, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let inner = SocketAddr::new(inner, port);
        if std::net::TcpListener::bind(inner).is_err() {
            continue;
        }
        let (endpoint, stop, task) = serve_lan_at(store, ip, inner, 1).await;
        return (endpoint, stop, task, Relay::start(listener, inner));
    }
    panic!("no port free at both addresses");
}

/// Passes bytes on between clients and a server, and holds back one answer
/// when told to. It waits for the time it was given, never for an event.
#[allow(dead_code)]
pub struct Relay {
    plan: std::sync::Arc<std::sync::Mutex<Plan>>,
    /// Connections accepted from clients so far.
    accepted: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Those of them still open.
    open: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Answers passed on so far, on all of them.
    answered: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct Plan {
    /// The answer to hold, counted from the start of a connection, and how long.
    hold: Option<(usize, std::time::Duration)>,
    /// When it came, in Unix milliseconds.
    held: Option<u64>,
    /// The answer at which to close a connection instead, counted the same way.
    cut: Option<usize>,
    /// Count from the answer after this plan was made, also on connections
    /// that are open already.
    next: Option<u64>,
}

#[allow(dead_code)]
impl Relay {
    /// What the server answers on a connection, in order: its TLS handshake,
    /// the WebSocket upgrade, the challenge, and the reply to the login.
    pub const CHALLENGE: usize = 3;
    pub const REPLY: usize = 4;

    fn start(listener: tokio::net::TcpListener, server: std::net::SocketAddr) -> Self {
        let plan = std::sync::Arc::<std::sync::Mutex<Plan>>::default();
        let accepted = std::sync::Arc::<std::sync::atomic::AtomicUsize>::default();
        let answered = std::sync::Arc::<std::sync::atomic::AtomicUsize>::default();
        let open = std::sync::Arc::<std::sync::atomic::AtomicUsize>::default();
        let (shared, count, total) = (plan.clone(), accepted.clone(), answered.clone());
        let still = open.clone();
        let task = tokio::spawn(async move {
            let mut passing = tokio::task::JoinSet::new();
            while let Ok((client, _)) = listener.accept().await {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let server = tokio::net::TcpStream::connect(server).await.unwrap();
                let (shared, total, still) = (shared.clone(), total.clone(), still.clone());
                still.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                passing.spawn(async move {
                    pass(client, server, shared, total).await;
                    still.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                });
            }
        });
        Self {
            plan,
            accepted,
            open,
            answered,
            task,
        }
    }

    /// How many connections clients have opened through this relay.
    pub fn connections(&self) -> usize {
        self.accepted.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Wait until only `n` connections are open.
    pub async fn left_open(&self, n: usize) {
        use std::time::Duration;
        tokio::time::timeout(Duration::from_secs(10), async {
            while self.open.load(std::sync::atomic::Ordering::SeqCst) != n {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("connections stayed open");
    }

    /// How many answers clients got through this relay.
    pub fn answers(&self) -> usize {
        self.answered.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Wait until clients ask nothing more: what a started watch still owes
    /// its Group is done, and counts for nothing that comes after.
    pub async fn quiet(&self) {
        let mut answers = usize::MAX;
        while std::mem::replace(&mut answers, self.answers()) != answers {
            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        }
    }

    /// Count the answers of the plan made last from now on, not from the
    /// start of a connection: for one that is kept.
    pub fn count_from_now(&self) {
        static PLANS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let plan = PLANS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.plan.lock().unwrap().next = Some(plan);
    }

    /// Hold this answer back, on the next connection that gets that far.
    pub fn hold(&self, answer: usize, time: std::time::Duration) {
        *self.plan.lock().unwrap() = Plan {
            hold: Some((answer, time)),
            ..Plan::default()
        };
    }

    /// Close the next connection that gets to this answer, before passing it on.
    pub fn cut(&self, answer: usize) {
        *self.plan.lock().unwrap() = Plan {
            cut: Some(answer),
            ..Plan::default()
        };
    }

    /// Bound the wait even if the client fails before requesting the answer.
    pub async fn wait_for_hold(&self) {
        use std::time::Duration;
        tokio::time::timeout(Duration::from_secs(20), async {
            while self.plan.lock().unwrap().held.is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the answer to hold back never came");
    }

    /// Wait until the connection to cut was closed.
    pub async fn wait_for_cut(&self) {
        use std::time::Duration;
        tokio::time::timeout(Duration::from_secs(20), async {
            while self.plan.lock().unwrap().cut.is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the answer to cut at never came");
    }

    /// When the held answer came. Fails if there was none.
    pub fn held(&self) -> u64 {
        let held = self.plan.lock().unwrap().held.take();
        held.expect("the answer to hold back never came")
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn pass(
    mut client: tokio::net::TcpStream,
    mut server: tokio::net::TcpStream,
    plan: std::sync::Arc<std::sync::Mutex<Plan>>,
    answered: std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // What a WebSocket pong takes: it is no answer.
    const PONG: usize = 24;
    let (mut asked, mut answers, mut counted) = (false, 0, None);
    let (mut up, mut down) = (vec![0; 16_384], vec![0; 16_384]);
    loop {
        let sent = tokio::select! {
            read = client.read(&mut up) => match read {
                Ok(n) if n > 0 => {
                    asked = true;
                    server.write_all(&up[..n]).await
                }
                _ => return,
            },
            read = server.read(&mut down) => match read {
                Ok(n) if n > 0 => {
                    let wait = {
                        let mut plan = plan.lock().unwrap();
                        if plan.next.is_some() && plan.next != counted {
                            (counted, answers) = (plan.next, 0);
                        }
                        if n > PONG && std::mem::take(&mut asked) {
                            answers += 1;
                            answered.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                        if plan.cut.take_if(|answer| *answer == answers).is_some() {
                            return;
                        }
                        let due = plan.hold.take_if(|(answer, _)| *answer == answers);
                        if due.is_some() {
                            let now = std::time::SystemTime::now();
                            let now = now.duration_since(std::time::UNIX_EPOCH).unwrap();
                            plan.held = Some(now.as_millis() as u64);
                        }
                        due
                    };
                    if let Some((_, time)) = wait {
                        tokio::time::sleep(time).await;
                    }
                    client.write_all(&down[..n]).await
                }
                _ => return,
            },
        };
        if sent.is_err() {
            return;
        }
    }
}

#[cfg(unix)]
#[allow(dead_code)] // not every test binary uses it
pub fn protect(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A loopback server with no creator and one live creator code.
#[allow(dead_code)]
pub async fn serve_unclaimed(
    store: Service,
) -> (
    Endpoint,
    mousse_spaces::CreatorCode,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let (code, (endpoint, stop, task)) = Loopback::new().serve_unclaimed(store).await;
    (endpoint, code, stop, task)
}
