//! Bounded native TLS listener. Loopback by default; a public bind is explicit.
//! No cleartext upgrade or browser endpoint.
mod admin;
mod approvals;
mod body;
mod bot;
mod dispatch;
mod files;
mod gate;
pub mod gate_config;
mod genesis;
mod hooks;
mod log_relay;
mod messages;
mod owner;
mod pairing;
mod private;
mod requests;
#[cfg(feature = "test-keeper")]
pub mod test_keeper;
pub use pairing::{CreatorCode, OnPaired};
mod live;
mod local;
mod threads;
mod turns;
pub use admin::{call as admin_call, changes as admin_changes, Admin, AdminListener, Changes};
pub use dispatch::{Assignment, Assignments, Managed};
use dispatch::{Backend, EffectiveDeadline, Engine, State, Subscription};
use futures_util::{SinkExt, StreamExt};
pub use live::{
    seal, Denials, DenyError, Issuers, ASSIGNMENTS_FORMAT, DENY_MAX_MS, ISSUER_KEYS_FORMAT,
};
use spaces_core::{
    wire::{self, Frame, FRAME, PATH, PROTOCOL},
    PublicKey,
};
use spaces_store::{Service, SoftwareKey};
use std::{future::Future, io, net::SocketAddr, sync::Arc, time::Duration};
pub use threads::runtime;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{watch, OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::{timeout, timeout_at},
};
use tokio_rustls::{
    rustls::{
        self,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    },
    TlsAcceptor,
};
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{Callback, ErrorResponse, Request, Response},
        http::StatusCode,
        protocol::{frame::coding::CloseCode, CloseFrame, WebSocketConfig},
        Message,
    },
};

const DEADLINE: Duration = Duration::from_secs(5);
/// Sockets that have not signed in yet. A signed-in session gives its place
/// back, so this never limits how many devices are connected or live.
const SIGNING_IN: usize = 64;
/// How long to wait before accepting again when the system has no room for
/// another socket.
const ACCEPT_AGAIN: Duration = Duration::from_millis(100);
/// Largest frame a socket reads, except those of `files-v1` that may fill a
/// whole `FRAME` ([`read_bound`]).
const SMALL: usize = spaces_core::wire::SEND;

/// The most bytes read for one frame of `kind` (`None`: undecodable) on a
/// session in `state`. Only a signed-in session that agreed `files-v1` sends
/// one of [`spaces_core::wire::is_large`] up to a whole `FRAME`; any other
/// frame, any frame before sign-in and any frame on a subscribed socket stays
/// within `SMALL`.
fn read_bound(state: &State, kind: Option<&str>, subscribed: bool) -> usize {
    let large = kind.is_some_and(spaces_core::wire::is_large);
    if large && state.files() && !subscribed {
        FRAME
    } else {
        SMALL
    }
}
/// How long one event may wait for a subscriber's socket. A subscriber that
/// falls further behind loses its connection and resumes from its cursors.
const EVENT_SEND: Duration = Duration::from_secs(2);
/// Keep idle subscribed sockets alive across proxies (e.g. Cloudflare's ~100 s idle timeout).
const KEEPALIVE: Duration = Duration::from_secs(25);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

pub struct Server {
    listener: TcpListener,
    tls: TlsAcceptor,
    engine: Arc<Engine>,
    /// Public host name or IP clients dial. `None` keeps the loopback-only mode.
    public: Option<String>,
    /// SHA-256 of the leaf's DER SubjectPublicKeyInfo, for setup links.
    pin: [u8; 32],
    /// Told after every committed write; that Group's subscribers then poll.
    changes: GroupWakes,
    /// Per-(group, member) wakeups for synced read positions.
    read_wakes: ReadWakes,
    live: LiveLimits,
    fences: Fences,
    /// A managed server's deny list; a denied session closes at once.
    denials: Option<Denials>,
    /// Tells the supervisor which Spaces changed.
    hooks: hooks::Hooks,
}

/// A frame read from a socket at the session's `send` bound: [`spaces_core::wire::SEND`],
/// or [`spaces_core::wire::FRAME`] on a signed-in `files-v1` session ([`read_bound`]).
/// Anything larger is refused here, before any handler decodes or verifies what it carries.
fn inbound(raw: &[u8], send: usize) -> Option<Frame> {
    Frame::decode_with(raw, send).ok()
}

/// Whether accepting can go on after `e`: that one peer left, or the system
/// has no room for another socket until one closes.
fn can_accept_again(e: &io::Error) -> bool {
    use io::ErrorKind::{ConnectionAborted, ConnectionReset, Interrupted, OutOfMemory};
    // No file descriptors or socket buffers left.
    #[cfg(windows)]
    const FULL: &[i32] = &[10024, 10055];
    #[cfg(target_os = "linux")]
    const FULL: &[i32] = &[23, 24, 105];
    #[cfg(not(any(windows, target_os = "linux")))]
    const FULL: &[i32] = &[23, 24, 55];
    matches!(
        e.kind(),
        ConnectionAborted | ConnectionReset | Interrupted | OutOfMemory
    ) || e.raw_os_error().is_some_and(|n| FULL.contains(&n))
}

/// How far a subscriber may fall behind before its connection is dropped.
#[derive(Clone, Debug)]
pub struct LiveLimits {
    /// How long one event may wait for the subscriber's socket.
    pub send_timeout: Duration,
    /// Kernel send buffer for each accepted socket; `None` keeps the default.
    pub send_buffer: Option<usize>,
    /// Test hook: pause after a batch is authorized, before it is sent.
    #[doc(hidden)]
    pub pause: Option<Arc<Pause>>,
    /// Test hook: pause after an event passed its fence and denial checks,
    /// before it is written.
    #[doc(hidden)]
    pub send_pause: Option<Arc<Pause>>,
    /// Test hook: pause after the reply to this request kind is built,
    /// before it is sent.
    #[doc(hidden)]
    pub reply_pause: Option<(String, Arc<Pause>)>,
    /// Test hook: told the Group after each poll of a subscription.
    #[doc(hidden)]
    pub polled: Option<tokio::sync::mpsc::UnboundedSender<spaces_core::Id>>,
}

/// Test hook for [`LiveLimits::pause`].
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct Pause {
    pub reached: tokio::sync::Notify,
    pub resume: tokio::sync::Notify,
}

/// The revocation fence for one Group. Every committed command takes the gate
/// for writing and bumps the generation before releasing it. A subscriber
/// writes each event under the read gate, and only if the generation still
/// matches the one its batch was authorized at.
#[derive(Default)]
struct Fence {
    gate: tokio::sync::RwLock<()>,
    generation: std::sync::atomic::AtomicU64,
}
/// Wakes subscribers by key. An entry lives only while a subscriber waits on
/// it, so the map is bounded by open connections.
pub(crate) struct Wakes<K>(Arc<std::sync::Mutex<WakeMap<K>>>);
/// Each key's subscribers, counted under the map's lock, and what wakes them.
type WakeMap<K> = std::collections::HashMap<K, (usize, watch::Sender<u64>)>;
/// Every committed write wakes the subscribers of its own Group.
pub(crate) type GroupWakes = Wakes<spaces_core::Id>;
/// Synced read positions wake by (Group, member).
type ReadWakes = Wakes<(spaces_core::Id, spaces_core::Id)>;

impl<K> Clone for Wakes<K> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}
impl<K> Default for Wakes<K> {
    fn default() -> Self {
        Self(Default::default())
    }
}
impl<K: Copy + Eq + std::hash::Hash> Wakes<K> {
    fn map(&self) -> std::sync::MutexGuard<'_, WakeMap<K>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Hear of every `notify` from now on, until dropped.
    fn subscribe(&self, key: K) -> Wake<K> {
        let mut map = self.map();
        let (count, tx) = map.entry(key).or_insert_with(|| (0, watch::channel(0).0));
        *count += 1;
        let rx = tx.subscribe();
        drop(map);
        Wake {
            all: self.clone(),
            key,
            rx,
        }
    }
    /// Call after the commit.
    pub(crate) fn notify(&self, key: K) {
        if let Some((_, tx)) = self.map().get(&key) {
            tx.send_modify(|n| *n = n.wrapping_add(1));
        }
    }
    pub(crate) fn notify_all(&self) {
        for (_, tx) in self.map().values() {
            tx.send_modify(|n| *n = n.wrapping_add(1));
        }
    }
}

/// One subscriber's place in [`Wakes`].
struct Wake<K: Copy + Eq + std::hash::Hash> {
    all: Wakes<K>,
    key: K,
    rx: watch::Receiver<u64>,
}
impl<K: Copy + Eq + std::hash::Hash> Wake<K> {
    async fn changed(&mut self) -> Result<(), watch::error::RecvError> {
        self.rx.changed().await
    }
}
impl<K: Copy + Eq + std::hash::Hash> Drop for Wake<K> {
    fn drop(&mut self) {
        let mut map = self.all.map();
        // The last subscriber takes the entry along. The receiver is dropped
        // only after this lock, so its own count would come too late.
        if let Some((count, _)) = map.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                map.remove(&self.key);
            }
        }
    }
}

/// The fence of each Group that an established session is authorized for.
pub(crate) type Fences = turns::Keyed<spaces_core::Id, Fence>;
impl Default for LiveLimits {
    fn default() -> Self {
        Self {
            send_timeout: EVENT_SEND,
            send_buffer: None,
            pause: None,
            send_pause: None,
            reply_pause: None,
            polled: None,
        }
    }
}

struct Upgrade(String);
impl Callback for Upgrade {
    fn on_request(self, r: &Request, mut response: Response) -> Result<Response, ErrorResponse> {
        let h = r.headers();
        let single = |name: &str| {
            (h.get_all(name).iter().count() == 1)
                .then(|| h.get(name))
                .flatten()
        };
        let exact = |name: &str, value: &str| {
            single(name).is_some_and(|v| v.as_bytes() == value.as_bytes())
        };
        // Host names are case-insensitive; `self.0` is already lowercase.
        let host =
            single("host").is_some_and(|v| v.as_bytes().to_ascii_lowercase() == self.0.as_bytes());
        if r.uri().path() != PATH
            || r.uri().scheme().is_some()
            || r.uri().authority().is_some()
            || r.uri().query().is_some()
            || !host
            || !exact("sec-websocket-protocol", PROTOCOL)
            || [
                "origin",
                "cookie",
                "authorization",
                "sec-websocket-extensions",
            ]
            .iter()
            .any(|name| h.contains_key(*name))
        {
            let mut error = ErrorResponse::new(None);
            *error.status_mut() = StatusCode::FORBIDDEN;
            return Err(error);
        }
        response.headers_mut().insert(
            "sec-websocket-protocol",
            PROTOCOL.parse().expect("fixed token"),
        );
        Ok(response)
    }
}
fn public_host(host: &str) -> io::Result<String> {
    let valid = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']');
    if host.is_empty() || host.len() > 253 || !host.chars().all(valid) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(host.to_ascii_lowercase())
}

/// Split a certificate file of concatenated DER certificates, leaf first and
/// then any intermediates, so the server sends the full chain.
fn leaf_pin(raw: &[u8]) -> io::Result<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
    let certs = chain(raw).map_err(|_| invalid())?;
    let leaf = certs.first().ok_or_else(invalid)?;
    let cert = webpki::EndEntityCert::try_from(leaf).map_err(|_| invalid())?;
    Ok(Sha256::digest(cert.subject_public_key_info().as_ref()).into())
}

fn chain(raw: &[u8]) -> Result<Vec<CertificateDer<'static>>, rustls::Error> {
    const MAX: usize = 8;
    let bad = || rustls::Error::General("invalid certificate chain".into());
    let mut rest = raw;
    let mut certs = Vec::new();
    while !rest.is_empty() {
        let (&tag, tail) = rest.split_first().ok_or_else(bad)?;
        let (&first, tail) = tail.split_first().ok_or_else(bad)?;
        let (len, tail) = match first {
            n if n < 0x80 => (usize::from(n), tail),
            0x81..=0x83 => {
                let n = usize::from(first & 0x7f);
                let bytes = tail.get(..n).ok_or_else(bad)?;
                let len = bytes.iter().fold(0, |acc, b| acc << 8 | usize::from(*b));
                (len, &tail[n..])
            }
            _ => return Err(bad()),
        };
        if tag != 0x30 || len > tail.len() || certs.len() == MAX {
            return Err(bad());
        }
        let end = raw.len() - tail.len() + len;
        let start = raw.len() - rest.len();
        certs.push(CertificateDer::from(raw[start..end].to_vec()));
        rest = &tail[len..];
    }
    if certs.is_empty() {
        return Err(bad());
    }
    Ok(certs)
}

impl Server {
    /// Use `verifier` for account devices on this not yet running server.
    /// Tests only until the Net functions exist (TODO(mousse-net#231)).
    #[cfg(feature = "test-verifier")]
    pub fn with_account_verifier(
        mut self,
        verifier: Box<dyn spaces_store::AccountVerifier>,
    ) -> Self {
        Arc::get_mut(&mut self.engine)
            .expect("a server that is not running yet")
            .backend
            .set_account_verifier(verifier);
        self
    }

    pub async fn bind(
        addr: SocketAddr,
        store: Service,
        cert: Vec<u8>,
        pkcs8: Vec<u8>,
        signing: SoftwareKey,
        creator: impl Into<Option<PublicKey>>,
    ) -> io::Result<Self> {
        let creator = creator.into();
        if !addr.ip().is_loopback() || Some(signing.public_key()) == creator {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let backend = Backend::standalone(store, creator);
        Self::bind_backend(addr, None, backend, cert, pkcs8, signing).await
    }

    /// Bind any address, including a public or LAN one, and accept peers from
    /// any network. `host` is the name or IP clients dial (bracket IPv6); the
    /// expected WebSocket `Host` is `host:<bound port>`.
    pub async fn bind_public(
        addr: SocketAddr,
        host: &str,
        store: Service,
        cert: Vec<u8>,
        pkcs8: Vec<u8>,
        signing: SoftwareKey,
        creator: impl Into<Option<PublicKey>>,
    ) -> io::Result<Self> {
        let creator = creator.into();
        if Some(signing.public_key()) == creator {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let backend = Backend::standalone(store, creator);
        Self::bind_backend(
            addr,
            Some(public_host(host)?),
            backend,
            cert,
            pkcs8,
            signing,
        )
        .await
    }

    /// Serve Spaces hosted by Mousse Plus on loopback. Only sessions with a
    /// valid Space pass from one of `managed.issuers` are accepted.
    pub async fn bind_managed(
        addr: SocketAddr,
        managed: Managed,
        cert: Vec<u8>,
        pkcs8: Vec<u8>,
        signing: SoftwareKey,
    ) -> io::Result<Self> {
        if !addr.ip().is_loopback() || managed.issuers.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Self::bind_backend(addr, None, Backend::Managed(managed), cert, pkcs8, signing).await
    }

    /// Serve Spaces hosted by Mousse Plus on a public or LAN address, as
    /// [`Server::bind_public`] does for a standalone server.
    pub async fn bind_public_managed(
        addr: SocketAddr,
        host: &str,
        managed: Managed,
        cert: Vec<u8>,
        pkcs8: Vec<u8>,
        signing: SoftwareKey,
    ) -> io::Result<Self> {
        if managed.issuers.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let backend = Backend::Managed(managed);
        Self::bind_backend(
            addr,
            Some(public_host(host)?),
            backend,
            cert,
            pkcs8,
            signing,
        )
        .await
    }

    async fn bind_backend(
        addr: SocketAddr,
        public: Option<String>,
        backend: Backend,
        cert: Vec<u8>,
        pkcs8: Vec<u8>,
        signing: SoftwareKey,
    ) -> io::Result<Self> {
        // A pass names the node by SHA-256 of its SEC1 signing key.
        if let Backend::Managed(m) = &backend {
            if m.node_id != signing.public_key().fingerprint() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "node ID must be SHA-256 of the server signing key",
                ));
            }
        }
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .and_then(|builder| {
            builder
                .with_no_client_auth()
                .with_single_cert(chain(&cert)?, PrivatePkcs8KeyDer::from(pkcs8).into())
        })
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let pin = leaf_pin(&cert)?;
        config.send_tls13_tickets = 0;
        config.max_early_data_size = 0;
        let listener = TcpListener::bind(addr).await?;
        let denials = match &backend {
            Backend::Managed(m) => Some(m.denials.clone()),
            Backend::Standalone { .. } => None,
        };
        let hooks = hooks::Hooks::default();
        Ok(Self {
            hooks: hooks.clone(),
            denials,
            listener,
            tls: TlsAcceptor::from(Arc::new(config)),
            engine: Arc::new(Engine {
                backend,
                signing,
                closed: tokio::sync::broadcast::channel(64).0,
                hooks,
                turns: Default::default(),
                work: Default::default(),
                unbounded: true,
                parts: true,
                guarded: true,
            }),
            public,
            pin,
            changes: GroupWakes::default(),
            read_wakes: ReadWakes::default(),
            live: LiveLimits::default(),
            fences: Fences::default(),
        })
    }
    /// The owner-only local admin interface of a managed server.
    pub async fn admin(&self) -> Option<Admin> {
        matches!(self.engine.backend, Backend::Managed(_)).then(|| Admin {
            engine: self.engine.clone(),
            denials: self.denials.clone(),
            fences: self.fences.clone(),
            changes: self.changes.clone(),
            hooks: self.hooks.clone(),
            files: None,
        })
    }
    /// Act as a server from before replies and changes, and from before Stage
    /// W: never echo `message-changes-v1` nor `unbounded-v1`. Every server
    /// echoes both; integration tests use this to check what a client does
    /// with an older one.
    #[cfg(feature = "test-legacy-server")]
    pub fn before_changes(mut self) -> Self {
        Arc::get_mut(&mut self.engine)
            .expect("before serving")
            .unbounded = false;
        self
    }
    /// Act as a server from before Stage L: never echo `parts-v1`, so no
    /// connection sends or reads long bodies and every reader gets lead-ins.
    /// Integration tests only, like [`Self::before_changes`].
    #[cfg(feature = "test-legacy-server")]
    pub fn without_parts_echo(mut self) -> Self {
        Arc::get_mut(&mut self.engine)
            .expect("before serving")
            .parts = false;
        self
    }
    /// Act as a server from before `guarded-send-v1`: never echo it, so no
    /// bot sends a revision to commit at. Integration tests only, like
    /// [`Self::before_changes`].
    #[cfg(feature = "test-legacy-server")]
    pub fn without_guarded_echo(mut self) -> Self {
        Arc::get_mut(&mut self.engine)
            .expect("before serving")
            .guarded = false;
        self
    }
    /// Tighten or relax the slow-subscriber bounds.
    pub fn with_live_limits(mut self, live: LiveLimits) -> Self {
        self.live = live;
        self
    }
    /// Issue a single-use creator code for a standalone server started without
    /// a creator. Deliver the code privately and separately from the link.
    /// `on_paired` must durably save the confirmed key; it becomes the only creator.
    pub async fn issue_creator_code(&self, on_paired: OnPaired) -> io::Result<CreatorCode> {
        let addr = self.address()?;
        let host = match &self.public {
            Some(name) => name.clone(),
            None => match addr.ip() {
                std::net::IpAddr::V6(ip) => format!("[{ip}]"),
                ip => ip.to_string(),
            },
        };
        let origin = format!("https://{host}:{}", addr.port());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|t| u64::try_from(t.as_millis()).ok())
            .ok_or(io::ErrorKind::InvalidInput)?;
        let loopback = self.public.is_none();
        let signing = &self.engine.signing;
        let issued = pairing::Pairing::issue(signing, &origin, self.pin, loopback, now, on_paired)?;
        let (mut pairing, _) = self
            .engine
            .backend
            .unclaimed()
            .ok_or(io::ErrorKind::AlreadyExists)?;
        // An unused code that has expired can be replaced.
        if let Some(slot) = pairing.as_mut() {
            slot.expire(now);
        }
        if pairing.as_ref().is_some_and(|p| p.live()) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let (slot, code) = issued;
        *pairing = Some(Box::new(slot));
        Ok(code)
    }

    pub fn address(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
    pub async fn run(self, stop: impl Future<Output = ()>) -> io::Result<()> {
        let addr = self.address()?;
        let host = match &self.public {
            Some(name) => format!("{name}:{}", addr.port()),
            None => addr.to_string(),
        }
        .to_ascii_lowercase();
        let mut tasks = JoinSet::new();
        let signing_in = Arc::new(Semaphore::new(SIGNING_IN));
        // The first tick is at once.
        let mut daily = tokio::time::interval(DAY);
        tokio::pin!(stop);
        loop {
            tokio::select! {
                _ = &mut stop => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                _ = daily.tick() => {
                    let engine = self.engine.clone();
                    tasks.spawn(async move {
                        // What fails is tried again a day later.
                        let _ = engine.run(|e| match &e.backend {
                            Backend::Standalone { store, .. } => store.remove_old_copies(),
                            Backend::Managed(_) => Ok(()),
                        }).await;
                    });
                }
                (place, accepted) = async {
                    let place = signing_in.clone().acquire_owned().await;
                    (place, accept(&self.listener).await)
                } => {
                    let place = place.map_err(io::Error::other)?;
                    let (stream, peer) = match accepted {
                        Ok(accepted) => accepted,
                        Err(e) if can_accept_again(&e) => {
                            tokio::select! {
                                _ = &mut stop => break,
                                () = tokio::time::sleep(ACCEPT_AGAIN) => continue,
                            }
                        }
                        Err(e) => return Err(e),
                    };
                    if self.public.is_some() || peer.ip().is_loopback() {
                        if let Some(size) = self.live.send_buffer {
                            socket2::SockRef::from(&stream).set_send_buffer_size(size)?;
                        }
                        tasks.spawn(connection(
                            stream,
                            host.clone(),
                            self.tls.clone(),
                            self.engine.clone(),
                            Shared {
                                changes: self.changes.clone(),
                                read_wakes: self.read_wakes.clone(),
                                limits: self.live.clone(),
                                fences: self.fences.clone(),
                                denials: self.denials.clone(),
                                hooks: self.hooks.clone(),
                                place,
                            },
                        ));
                    }
                }
            }
        }
        tasks.shutdown().await;
        // A cancelled socket may have an in-flight blocking commit.
        self.engine.work.finished().await;
        Ok(())
    }
}

/// The next connection, sending each small frame at once. Answers to requests
/// that came together would otherwise each wait for the client to confirm the
/// one before.
async fn accept(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    let (stream, peer) = listener.accept().await?;
    // It only fails on a connection that already broke, which ends by itself.
    let _ = stream.set_nodelay(true);
    Ok((stream, peer))
}

/// Live-delivery state shared by every connection of a server.
struct Shared {
    changes: GroupWakes,
    read_wakes: ReadWakes,
    limits: LiveLimits,
    fences: Fences,
    denials: Option<Denials>,
    hooks: hooks::Hooks,
    /// This socket's place among those still signing in.
    place: OwnedSemaphorePermit,
}

async fn connection(
    stream: TcpStream,
    host: String,
    tls: TlsAcceptor,
    engine: Arc<Engine>,
    shared: Shared,
) {
    let mut pairing = None;
    session(stream, host, tls, engine.clone(), shared, &mut pairing).await;
    // A socket that leaves mid-exchange frees the creator code slot.
    if let Some(channel) = pairing {
        let _ = engine.run(move |engine| engine.abandon(channel)).await;
    }
}

async fn deleted(
    closed: &mut tokio::sync::broadcast::Receiver<spaces_core::Id>,
    group: Option<spaces_core::Id>,
) {
    use tokio::sync::broadcast::error::RecvError;
    let Some(group) = group else {
        return std::future::pending().await;
    };
    loop {
        match closed.recv().await {
            Ok(g) if g == group => return,
            // A missed announcement may have been this Group; the client reconnects.
            Err(RecvError::Lagged(_)) => return,
            Err(RecvError::Closed) => return std::future::pending().await,
            Ok(_) => {}
        }
    }
}

async fn session(
    stream: TcpStream,
    host: String,
    tls: TlsAcceptor,
    engine: Arc<Engine>,
    shared: Shared,
    pairing: &mut Option<spaces_core::Id>,
) {
    let Shared {
        changes,
        read_wakes,
        limits,
        fences,
        denials,
        hooks,
        place,
    } = shared;
    let mut place = Some(place);
    let config = WebSocketConfig::default()
        .read_buffer_size(8192)
        .write_buffer_size(8192)
        .max_frame_size(Some(FRAME))
        .max_message_size(Some(FRAME))
        .max_write_buffer_size(1024 * 1024);
    let Ok(Ok(tls)) = timeout(DEADLINE, tls.accept(stream)).await else {
        return;
    };
    let Ok(Ok(mut socket)) = timeout(
        DEADLINE,
        accept_hdr_async_with_config(tls, Upgrade(host), Some(config)),
    )
    .await
    else {
        return;
    };
    let mut state = State::New;
    let (assignments, mut assignments_rx) = match &engine.backend {
        Backend::Managed(m) => (Some(m.assignments.clone()), Some(m.assignments.subscribe())),
        Backend::Standalone { .. } => (None, None),
    };
    let mut closed = engine.closed.subscribe();
    loop {
        let idle = tokio::time::Instant::now() + Duration::from_secs(60);
        let expiry = match state.effective_deadline(assignments.as_ref()) {
            EffectiveDeadline::None => None,
            EffectiveDeadline::Until(t) => Some(tokio::time::Instant::from_std(t)),
            EffectiveDeadline::Expired => {
                expired(&mut socket).await;
                return;
            }
        };
        // A denied endpoint closes its session at once, idle or not.
        let revoked = async {
            match (&denials, state.endpoint()) {
                (Some(d), Some((e, seen))) => d.wait(e, seen).await,
                _ => std::future::pending().await,
            }
        };
        let narrowed = async {
            match assignments_rx.as_mut() {
                Some(rx) if state.endpoint().is_some() => {
                    let _ = rx.changed().await;
                }
                _ => std::future::pending().await,
            }
        };
        let next = tokio::select! {
            next = timeout_at(expiry.map_or(idle, |e| e.min(idle)), socket.next()) => next,
            () = revoked => {
                denied(&mut socket).await;
                return;
            }
            () = narrowed => {
                match state.effective_deadline(assignments.as_ref()) {
                    EffectiveDeadline::Expired => {
                        expired(&mut socket).await;
                        return;
                    }
                    _ => continue,
                }
            }
            // The Group was deleted: end this session now, not at its next request.
            () = deleted(&mut closed, state.member_of()) => {
                let _ = timeout(
                    DEADLINE,
                    socket.close(Some(CloseFrame {
                        code: CloseCode::Policy,
                        reason: "group deleted".into(),
                    })),
                )
                .await;
                return;
            }
        };
        let msg = match next {
            Ok(Some(Ok(msg))) => msg,
            // The pass or the assignment lease ended (or was renewed meanwhile).
            Err(_) if expiry.is_some_and(|e| e <= tokio::time::Instant::now()) => {
                match state.effective_deadline(assignments.as_ref()) {
                    EffectiveDeadline::Until(_) => continue,
                    EffectiveDeadline::Expired | EffectiveDeadline::None => {
                        expired(&mut socket).await;
                        return;
                    }
                }
            }
            Ok(Some(Err(tokio_tungstenite::tungstenite::Error::Capacity(_)))) => {
                let _ = timeout(
                    DEADLINE,
                    socket.close(Some(CloseFrame {
                        code: CloseCode::Size,
                        reason: "frame too large".into(),
                    })),
                )
                .await;
                return;
            }
            _ => return,
        };
        if matches!(msg, Message::Ping(_) | Message::Pong(_)) {
            continue;
        }
        let frame = match msg {
            Message::Binary(raw) => {
                let frame = inbound(&raw, spaces_core::wire::send_bound(state.files()));
                let kind = frame.as_ref().map(|f| f.kind.as_str());
                if raw.len() > read_bound(&state, kind, false) {
                    let _ = timeout(
                        DEADLINE,
                        socket.close(Some(CloseFrame {
                            code: CloseCode::Size,
                            reason: "frame too large".into(),
                        })),
                    )
                    .await;
                    return;
                }
                frame
            }
            _ => None,
        };
        let Some(frame) = frame.filter(|f| served(&f.kind)) else {
            let _ = timeout(
                DEADLINE,
                socket.close(Some(CloseFrame {
                    code: CloseCode::Protocol,
                    reason: "invalid frame".into(),
                })),
            )
            .await;
            return;
        };
        if frame.kind == wire::messages::WATCH {
            // Register before the first poll so no commit is missed.
            let group = established(&state, &frame);
            let wake = group.map(|g| changes.subscribe(g));
            // Hold the gate until the ack is written: no revocation commits
            // between authorizing the subscription and acknowledging it.
            let fence = group.map(|g| fences.get(g));
            let open = match &fence {
                Some(f) => Some(f.gate.read().await),
                None => None,
            };
            let turn = engine.turn(&state, &frame).await;
            let subscribed = engine.run(move |engine| {
                let _turn = turn;
                let (reply, sub) = engine.subscribe(&mut state, frame);
                (state, reply.encode(), sub)
            });
            let Ok((next, reply, sub)) = subscribed.await else {
                return;
            };
            let expiry = match next.effective_deadline(assignments.as_ref()) {
                EffectiveDeadline::None => None,
                EffectiveDeadline::Until(t) => Some(tokio::time::Instant::from_std(t)),
                EffectiveDeadline::Expired => {
                    expired(&mut socket).await;
                    return;
                }
            };
            let Some(send_by) = release_by(expiry, tokio::time::Instant::now()) else {
                expired(&mut socket).await;
                return;
            };
            pause_reply(&limits, wire::messages::WATCH).await;
            // No ack for a session whose endpoint was denied meanwhile; a
            // denial waits until this ack is written.
            let held = hold(&denials).await;
            if revoked_now(&denials, &next) {
                denied(&mut socket).await;
                return;
            }
            // On any failure, including the deadline, drop the socket
            // without flushing.
            if !matches!(
                timeout_at(send_by, socket.send(Message::Binary(reply.into()))).await,
                Ok(Ok(()))
            ) {
                return;
            }
            drop(held);
            drop(open);
            if sub.is_none() && !matches!(next, State::Closed) {
                // The next part of a long watch follows.
                state = next;
                continue;
            }
            if let (Some(sub), Some(fence), Some(wake)) = (sub, fence, wake) {
                let read_wake = sub
                    .member_id()
                    .map(|m| read_wakes.subscribe((sub.group(), m)));
                let revocation = Revocation { fence, denials };
                live(
                    socket, next, sub, engine, wake, read_wake, limits, revocation,
                )
                .await;
            }
            return;
        }
        // Writes whose subscribers must poll: channel messages, commands, and
        // the private writes that start a conversation, add a reply or change
        // its readers or keys (the `private` live event follows them).
        let write = matches!(
            frame.kind.as_str(),
            "send"
                | "command"
                | wire::messages::CHANGE
                | "react"
                | "account.remove"
                | "private.start"
                | "private.send"
                | "private.add"
                | "private.remove"
                | "private.rekey"
                | "private.advance"
                | "private.enroll"
        );
        let kind = frame.kind.clone();
        let frame_group = frame.group;
        let revoking = kind == "auth" && spaces_core::wire::account::revokes_device(&frame.body);
        // The last `list.part` of a `device.ticket` runs the login that adds
        // the device.
        let linking = revoking
            || kind == "list.part"
            || (kind == "auth" && spaces_core::wire::account::adds_device(&frame.body));
        let reply_limit = Frame::reply_limit(&frame.kind);
        // Serialize response release with mutations. No successful revocation
        // can overtake an older authorized response queued for this socket.
        // A command may narrow access: hold the Group's fence for writing
        // until the commit and the generation bump are both done.
        // Only an established session's own Group gets a fence entry.
        let group = established(&state, &frame);
        let fence = match (frame.kind.as_str(), group) {
            // Removing an account device revokes it, as a command may.
            ("command" | "account.remove", Some(group)) => Some(fences.get(group)),
            // A revoke statement narrows access before any session exists.
            ("auth", None) if revoking => frame.group.map(|g| fences.get(g)),
            _ => None,
        };
        let barrier = match &fence {
            Some(f) => Some(f.gate.write().await),
            None => None,
        };
        // Any other Group request holds the gate for reading until its reply
        // is sent, so no revocation commits while an older reply is in flight.
        let reader = match (fence.is_none(), group) {
            (true, Some(group)) => Some(fences.get(group)),
            _ => None,
        };
        let mut open = match &reader {
            Some(f) => Some(f.gate.read().await),
            None => None,
        };
        let turn = engine.turn(&state, &frame).await;
        let signed_in = state.member_of().is_some();
        let responded = engine.run(move |engine| {
            let reply = engine.respond(&mut state, frame);
            let committed = reply.kind == "ok";
            // The Group's file was read: tell a supervisor it failed before.
            if let (Some(group), true) = (group, reply.kind != "error") {
                engine.hooks.read(group, None);
            }
            (turn, state, (reply.encode(), committed))
        });
        let Ok((turn, next, reply)) = responded.await else {
            return;
        };
        state = next;
        // Just signed in, still in the Group's turn: a deletion announced
        // before it (also one that committed before and is why this session
        // is departed) is not this session's to close on. One after it, made
        // in a later turn, is.
        if !signed_in && state.member_of().is_some() {
            closed = closed.resubscribe();
        }
        if matches!(state, State::Active { .. } | State::Departed(..)) {
            drop(place.take());
        }
        *pairing = match &state {
            State::Pairing(channel) => Some(*channel),
            _ => None,
        };
        let (reply, committed) = reply;
        if let (Some(f), true) = (&fence, committed) {
            f.generation
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        // The command keeps its gate, downgraded to shared, until its ack
        // is written.
        if let Some(b) = barrier {
            open = Some(b.downgrade());
        }
        // Build in the turn, send after it: a slow reader never holds up
        // other sessions.
        drop(turn);
        if let (true, true, Some(group)) = (write, committed, group) {
            changes.notify(group);
        }
        // Members, bots, the owner or the Group itself may have changed.
        if let ("command" | "account.remove", true, Some(group)) = (kind.as_str(), committed, group)
        {
            hooks.changed(group);
        }
        // A redeemed device ticket or a revoke statement changed the Group's
        // devices before any session existed.
        if let (true, true, Some(group)) = (linking, committed, frame_group) {
            changes.notify(group);
            hooks.changed(group);
        }
        if kind == "read.advance" && committed {
            if let (Some(group), Some(member)) = (group, state.read_member()) {
                read_wakes.notify((group, member));
            }
        }
        // A reply prepared before the session deadline never leaves after it.
        let expiry = match state.effective_deadline(assignments.as_ref()) {
            EffectiveDeadline::None => None,
            EffectiveDeadline::Until(t) => Some(tokio::time::Instant::from_std(t)),
            EffectiveDeadline::Expired => {
                expired(&mut socket).await;
                return;
            }
        };
        if reply.len() > reply_limit {
            return;
        }
        let Some(send_by) = release_by(expiry, tokio::time::Instant::now()) else {
            expired(&mut socket).await;
            return;
        };
        let once = matches!(state, State::Finished(..));
        if open.is_some() || once {
            pause_reply(&limits, &kind).await;
        }
        let held = hold(&denials).await;
        if revoked_now(&denials, &state) {
            denied(&mut socket).await;
            return;
        }
        match timeout_at(send_by, socket.send(Message::Binary(reply.into()))).await {
            Ok(Ok(())) => {}
            // A reply queued at the deadline is dropped with the socket,
            // never flushed behind a close frame.
            _ => return,
        }
        drop(held);
        drop(open);
        if matches!(state, State::Closed | State::Finished(..)) {
            return;
        }
    }
}

/// What ends a subscription early: the Group's revocation fence and, on a
/// managed server, a denial of the session's endpoint.
struct Revocation {
    fence: Arc<Fence>,
    denials: Option<Denials>,
}

/// The denial gate, held for reading by a managed send.
async fn hold(denials: &Option<Denials>) -> Option<tokio::sync::OwnedRwLockReadGuard<()>> {
    match denials {
        Some(d) => Some(d.hold().await),
        None => None,
    }
}

/// Close a session whose endpoint was denied. Nothing is queued: every send
/// checks the denial before writing.
async fn denied<S>(socket: &mut tokio_tungstenite::WebSocketStream<S>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let reason = CloseFrame {
        code: CloseCode::Policy,
        reason: "access_denied".into(),
    };
    let _ = timeout(DEADLINE, socket.close(Some(reason))).await;
}

/// Whether this managed session's endpoint was denied after it was admitted.
fn revoked_now(denials: &Option<Denials>, state: &State) -> bool {
    match (denials, state.endpoint()) {
        (Some(d), Some((e, seen))) => d.denied_since(&e, seen),
        _ => false,
    }
}

/// Push events to a subscribed socket until access ends, the session
/// deadline passes, the peer leaves or it falls behind.
#[allow(clippy::too_many_arguments)]
async fn live<S>(
    socket: tokio_tungstenite::WebSocketStream<S>,
    state: State,
    sub: Subscription,
    engine: Arc<Engine>,
    wake: Wake<spaces_core::Id>,
    read_wake: Option<Wake<(spaces_core::Id, spaces_core::Id)>>,
    limits: LiveLimits,
    revocation: Revocation,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    live_with_keepalive(
        socket, state, sub, engine, wake, read_wake, limits, revocation, KEEPALIVE,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn live_with_keepalive<S>(
    mut socket: tokio_tungstenite::WebSocketStream<S>,
    mut state: State,
    mut sub: Subscription,
    engine: Arc<Engine>,
    mut wake: Wake<spaces_core::Id>,
    mut read_wake: Option<Wake<(spaces_core::Id, spaces_core::Id)>>,
    limits: LiveLimits,
    revocation: Revocation,
    keepalive: Duration,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let Revocation { fence, denials } = revocation;
    let (assignments, mut assignments_rx) = match &engine.backend {
        Backend::Managed(m) => (Some(m.assignments.clone()), Some(m.assignments.subscribe())),
        Backend::Standalone { .. } => (None, None),
    };
    let close = |code: CloseCode, reason: &'static str| CloseFrame {
        code,
        reason: reason.into(),
    };
    let refresh_expiry = |state: &State, assignments: &Option<Assignments>| match state
        .effective_deadline(assignments.as_ref())
    {
        EffectiveDeadline::None => Ok(None),
        EffectiveDeadline::Until(t) => Ok(Some(tokio::time::Instant::from_std(t))),
        EffectiveDeadline::Expired => Err(()),
    };
    let mut expiry;
    let mut poll = true;
    let mut ping = tokio::time::Instant::now() + keepalive;
    loop {
        expiry = match refresh_expiry(&state, &assignments) {
            Ok(e) => e,
            Err(()) => {
                expired(&mut socket).await;
                return;
            }
        };
        if poll {
            // Authorize and read in the Group's turn, then end it: a slow
            // socket never holds up other sessions. Wait for the turn before
            // moving `state` and `sub` so a timeout can safely retry after
            // checking a renewed lease.
            let turn = engine.turns.group(sub.group());
            let turn = match expiry {
                Some(e) => match timeout_at(e, turn).await {
                    Ok(turn) => turn,
                    Err(_) => continue,
                },
                None => turn.await,
            };
            // Commands bump the generation before their turn ends, so this
            // matches the state the batch is read from.
            let authorized = fence.generation.load(std::sync::atomic::Ordering::SeqCst);
            let polled = engine.run(move |engine| {
                let _turn = turn;
                let result = engine.events(&state, &mut sub);
                (state, sub, result)
            });
            let Ok((next, s, result)) = polled.await else {
                return;
            };
            (state, sub) = (next, s);
            if let Some(polled) = &limits.polled {
                let _ = polled.send(sub.group());
            }
            let (frames, more) = match result {
                Ok(events) => events,
                Err(_) if revoked_now(&denials, &state) => {
                    denied(&mut socket).await;
                    return;
                }
                Err(error) => {
                    let end = match dispatch::refusal(error.as_ref()) {
                        Some(reason) => close(CloseCode::Policy, reason),
                        None => close(CloseCode::Again, "unavailable"),
                    };
                    let _ = timeout(DEADLINE, socket.close(Some(end))).await;
                    return;
                }
            };
            if let (Some(p), false) = (&limits.pause, frames.is_empty()) {
                p.reached.notify_one();
                p.resume.notified().await;
            }
            let sent = !frames.is_empty();
            let mut fenced = false;
            for (frame, mark) in frames {
                // No event authorized before a barrier leaves after it commits.
                // The wait for the gate ends at the session deadline too.
                let _open = match expiry {
                    Some(e) => match timeout_at(e, fence.gate.read()).await {
                        Ok(open) => open,
                        Err(_) => match refresh_expiry(&state, &assignments) {
                            Ok(new_e) => {
                                expiry = new_e;
                                fenced = true;
                                break;
                            }
                            Err(()) => {
                                expired(&mut socket).await;
                                return;
                            }
                        },
                    },
                    None => fence.gate.read().await,
                };
                if fence.generation.load(std::sync::atomic::Ordering::SeqCst) != authorized {
                    fenced = true;
                    break;
                }
                // Like the generation: no event leaves after a denial of
                // this session's endpoint, even one lifted since. The denial
                // waits for this check and write to finish.
                let _held = hold(&denials).await;
                if revoked_now(&denials, &state) {
                    denied(&mut socket).await;
                    return;
                }
                expiry = match refresh_expiry(&state, &assignments) {
                    Ok(e) => e,
                    Err(()) => {
                        expired(&mut socket).await;
                        return;
                    }
                };
                if let Some(p) = &limits.send_pause {
                    p.reached.notify_one();
                    p.resume.notified().await;
                }
                let now = tokio::time::Instant::now();
                let Some(send_by) = release_by(expiry, now) else {
                    expired(&mut socket).await;
                    return;
                };
                let send_by = send_by.min(now + limits.send_timeout);
                let raw = Message::Binary(frame.into());
                match timeout_at(send_by, socket.send(raw)).await {
                    Ok(Ok(())) => {}
                    // Deadline or slow reader: drop the socket with the
                    // queued event. A close frame would flush it first.
                    Err(_) | Ok(Err(_)) => return,
                }
                sub.delivered(mark);
            }
            // Re-authorize; unsent events are read again if access remains.
            poll = more || fenced;
            if poll {
                continue;
            }
            if sent {
                ping = tokio::time::Instant::now() + keepalive;
            }
        }
        let deadline = expiry.unwrap_or_else(|| tokio::time::Instant::now() + DEADLINE * 1000);
        let revoked = async {
            match (&denials, state.endpoint()) {
                (Some(d), Some((e, seen))) => d.wait(e, seen).await,
                _ => std::future::pending().await,
            }
        };
        let narrowed = async {
            match assignments_rx.as_mut() {
                Some(rx) if state.endpoint().is_some() => {
                    let _ = rx.changed().await;
                }
                _ => std::future::pending().await,
            }
        };
        // By the wall clock, looked at again with every ping.
        let expires = sub.expires_in();
        let expired_message = async {
            match expires {
                Some(left) => tokio::time::sleep(left).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = revoked => {
                denied(&mut socket).await;
                return;
            }
            () = expired_message => {
                poll = true;
            }
            () = narrowed => {
                poll = true;
            }
            _ = tokio::time::sleep_until(deadline) => {
                if refresh_expiry(&state, &assignments).is_err() {
                    expired(&mut socket).await;
                    return;
                }
            }
            _ = tokio::time::sleep_until(ping) => {
                expiry = match refresh_expiry(&state, &assignments) {
                    Ok(e) => e,
                    Err(()) => {
                        expired(&mut socket).await;
                        return;
                    }
                };
                let now = tokio::time::Instant::now();
                let Some(send_by) = release_by(expiry, now) else {
                    expired(&mut socket).await;
                    return;
                };
                let send_by = send_by.min(now + limits.send_timeout);
                match timeout_at(send_by, socket.send(Message::Ping(Default::default()))).await {
                    Ok(Ok(())) => ping = tokio::time::Instant::now() + keepalive,
                    Err(_) | Ok(Err(_)) => return,
                }
            }
            changed = wake.changed() => {
                if changed.is_err() {
                    return;
                }
                poll = true;
            }
            read_changed = async {
                match read_wake.as_mut() {
                    Some(wake) => wake.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                if read_changed.is_err() {
                    return;
                }
                poll = true;
            }
            msg = socket.next() => match msg {
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                    ping = tokio::time::Instant::now() + keepalive;
                }
                Some(Ok(Message::Binary(raw))) if state.live_reauth() => {
                    let frame = match inbound(&raw, spaces_core::wire::SEND) {
                        Some(f)
                            if raw.len() <= read_bound(&state, Some(&f.kind), true)
                                && f.kind == "reauth"
                                && f.group == Some(sub.group()) =>
                        {
                            f
                        }
                        _ => {
                            let reason = close(CloseCode::Protocol, "subscribed");
                            let _ = timeout(DEADLINE, socket.close(Some(reason))).await;
                            return;
                        }
                    };
                    let prev_endpoint = state.endpoint();
                    let turn = engine.turns.group(sub.group()).await;
                    let renewed = engine.run(move |engine| {
                        let _turn = turn;
                        let (reply, ok) = engine.reauth_live(&mut state, frame);
                        (state, reply.encode(), ok)
                    });
                    let Ok((next, reply, ok)) = renewed.await else {
                        return;
                    };
                    state = next;
                    if !ok {
                        let _held = hold(&denials).await;
                        if matches!((&denials, prev_endpoint), (Some(d), Some((e, seen))) if d.denied_since(&e, seen)) {
                            denied(&mut socket).await;
                            return;
                        }
                        let _ = timeout(DEADLINE, socket.send(Message::Binary(reply.into()))).await;
                        expired(&mut socket).await;
                        return;
                    }
                    let _held = hold(&denials).await;
                    if revoked_now(&denials, &state) {
                        denied(&mut socket).await;
                        return;
                    }
                    expiry = match refresh_expiry(&state, &assignments) {
                        Ok(e) => e,
                        Err(()) => {
                            expired(&mut socket).await;
                            return;
                        }
                    };
                    let now = tokio::time::Instant::now();
                    let Some(send_by) = release_by(expiry, now) else {
                        expired(&mut socket).await;
                        return;
                    };
                    if !matches!(
                        timeout_at(send_by, socket.send(Message::Binary(reply.into()))).await,
                        Ok(Ok(()))
                    ) {
                        return;
                    }
                    ping = tokio::time::Instant::now() + keepalive;
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                // A subscribed socket carries only events (and `reauth` when negotiated).
                Some(Ok(_)) => {
                    let reason = close(CloseCode::Protocol, "subscribed");
                    let _ = timeout(DEADLINE, socket.close(Some(reason))).await;
                    return;
                }
            },
        }
    }
}

/// The Group of an established session, when `frame` is for it.
/// The frame kinds a socket takes; any other closes it.
fn served(kind: &str) -> bool {
    matches!(
        kind,
        "hello"
            | "auth"
            | "list.part"
            | "command"
            | "command.part"
            | "status"
            | "send"
            | "group.info"
            | "group.roster"
            | wire::pictures::READ
            | "channel.list"
            | "channel.info"
            | "role.list"
            | "right.read"
            | "group.genesis"
            | "channel.roster"
            | "channel.unread"
            | "pending.list"
            | "device.list"
            | "account.register"
            | "account.ticket"
            | "account.refresh"
            | "account.remove"
            | "pending.status"
            | "pending.cancel"
            | "pair.hello"
            | "pair.begin"
            | "pair.finish"
            | wire::messages::LIST
            | wire::messages::GET
            | wire::messages::REACTIONS
            | wire::messages::CHANGE
            | wire::messages::WATCH
            | "pending.find"
            | "reauth"
            | "bot.pending"
            | wire::bots::FEED
            | wire::bots::CHECK
            | "send.status"
            | "read.advance"
            | "react"
            // Files (`files-v1`).
            | "file.begin"
            | "file.part"
            | "file.read"
            // Long bodies (`parts-v1`).
            | "body.read"
            | "private.list"
            | "private.start"
            | "private.send"
            | "private.open"
            | "private.find"
            | "private.add"
            | "private.remove"
            | "private.rekey"
            | "private.advance"
            | "private.devices"
            // Key records by epoch (`private-keys`).
            | "private.keys"
            | "private.enroll"
            // Device abilities (S1, `sealed-unbounded-v1`).
            | "private.abilities"
            | "bot.bind"
            | "bot.keys"
            | "owner.load"
            | "owner.append"
            | "owner.current"
            | "owner.lookup"
            | "approval.publish"
            | "approval.lookup"
            | "requests.check"
            | "log.since"
            | "log.head"
    )
}

fn established(state: &State, frame: &Frame) -> Option<spaces_core::Id> {
    state.group().filter(|g| frame.group == Some(*g))
}

async fn pause_reply(limits: &LiveLimits, kind: &str) {
    if let Some((k, p)) = &limits.reply_pause {
        if k == kind {
            p.reached.notify_one();
            p.resume.notified().await;
        }
    }
}

/// Close a managed session whose pass or assignment has ended: the app signs
/// in again and hears whether it still may. A queued reply is dropped, not
/// flushed.
async fn expired<S>(socket: &mut tokio_tungstenite::WebSocketStream<S>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let _ = timeout(
        DEADLINE,
        socket.close(Some(CloseFrame {
            code: CloseCode::Again,
            reason: "pass expired".into(),
        })),
    )
    .await;
}

/// The latest moment a reply may still be sent: the send timeout, cut short
/// by the session deadline. `None` once the deadline has passed.
fn release_by(
    expiry: Option<tokio::time::Instant>,
    now: tokio::time::Instant,
) -> Option<tokio::time::Instant> {
    match expiry {
        Some(e) if e <= now => None,
        Some(e) => Some(e.min(now + DEADLINE)),
        None => Some(now + DEADLINE),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_full_system_or_a_lost_peer_never_stops_the_listener() {
        #[cfg(windows)]
        let full = [10024, 10055];
        #[cfg(not(windows))]
        let full = [23, 24];
        for code in full {
            assert!(super::can_accept_again(&std::io::Error::from_raw_os_error(
                code
            )));
        }
        use std::io::ErrorKind::{ConnectionAborted, InvalidInput, PermissionDenied};
        assert!(super::can_accept_again(&ConnectionAborted.into()));
        assert!(!super::can_accept_again(&InvalidInput.into()));
        assert!(!super::can_accept_again(&PermissionDenied.into()));
    }

    /// A `send` frame of exactly `wire::SEND` bytes is read from the socket;
    /// one byte more is refused before any handler sees it.
    #[test]
    fn the_socket_refuses_a_send_frame_over_the_bound() {
        let frame = |n: usize| Frame {
            kind: "send".into(),
            id: [1; 16],
            group: Some([2; 16]),
            body: vec![0; n],
        };
        let bound = spaces_core::wire::SEND;
        let n = (0..bound)
            .rev()
            .find(|n| frame(*n).encode().len() == bound)
            .unwrap();
        assert!(inbound(&frame(n).encode(), spaces_core::wire::SEND).is_some());
        assert!(inbound(&frame(n + 1).encode(), spaces_core::wire::SEND).is_none());
    }

    use super::*;

    /// The account-device frames reach the server over a real socket; a
    /// socket that sends a kind the server does not serve still closes.
    #[test]
    fn the_socket_serves_the_account_frames() {
        for kind in [
            "account.register",
            "account.ticket",
            "account.refresh",
            "account.remove",
        ] {
            assert!(served(kind), "{kind}");
        }
        assert!(served("auth") && served("device.list") && served("list.part"));
        assert!(!served("account.unknown") && !served(""));
    }
    use tokio::time::Instant;

    #[test]
    fn fences_live_only_while_a_session_holds_them() {
        let fences = Fences::default();
        let held = fences.get([1; 16]);
        assert!(Arc::ptr_eq(&held, &fences.get([1; 16])));
        for n in 2..100 {
            drop(fences.get([n; 16]));
        }
        let size = fences.0.lock().unwrap().len();
        // Only the held fence and the last unheld entry remain.
        assert!(size <= 2, "{size} entries");
        drop(held);
        drop(fences.get([200; 16]));
        assert_eq!(fences.0.lock().unwrap().len(), 1);
    }

    #[test]
    fn replies_never_leave_after_the_session_deadline() {
        let now = Instant::now();
        assert_eq!(release_by(None, now), Some(now + DEADLINE));
        let soon = now + Duration::from_millis(10);
        assert_eq!(release_by(Some(soon), now), Some(soon));
        assert_eq!(release_by(Some(now), now), None);
        assert_eq!(
            release_by(Some(now + DEADLINE * 2), now),
            Some(now + DEADLINE)
        );
    }

    #[tokio::test]
    async fn a_wake_reaches_only_its_group_and_the_last_to_leave_cleans_up() {
        use futures_util::FutureExt;
        let wakes = GroupWakes::default();
        let (a, b) = ([1; 16], [2; 16]);
        let (mut a1, mut a2, mut quiet) =
            (wakes.subscribe(a), wakes.subscribe(a), wakes.subscribe(b));
        wakes.notify(a);
        assert!(a1.changed().now_or_never().is_some());
        assert!(a2.changed().now_or_never().is_some());
        assert!(quiet.changed().now_or_never().is_none());
        wakes.notify_all();
        assert!(a1.changed().now_or_never().is_some());
        assert!(quiet.changed().now_or_never().is_some());

        // One of two leaving takes nothing from the other.
        drop(a1);
        wakes.notify(a);
        assert!(a2.changed().now_or_never().is_some());
        drop((a2, quiet));
        assert!(wakes.map().is_empty());
        // Nobody listens: nothing is kept for later.
        wakes.notify(a);
        assert!(wakes.map().is_empty());
        assert!(wakes.subscribe(a).changed().now_or_never().is_none());
    }

    /// A leaving subscriber's receiver outlives its turn at the map. Held here,
    /// so that both have had their turn before either receiver is gone.
    #[test]
    fn receivers_not_dropped_yet_never_keep_an_entry() {
        use futures_util::FutureExt;
        let wakes = GroupWakes::default();
        let group = [1; 16];
        let (a, b) = (wakes.subscribe(group), wakes.subscribe(group));
        let _late = (a.rx.clone(), b.rx.clone());
        drop(a);
        drop(b);
        assert!(wakes.map().is_empty());

        // Another arrives between the two: it keeps the entry, and only it.
        let (a, b) = (wakes.subscribe(group), wakes.subscribe(group));
        let _late = (a.rx.clone(), b.rx.clone());
        drop(a);
        let mut newcomer = wakes.subscribe(group);
        drop(b);
        wakes.notify(group);
        assert!(newcomer.changed().now_or_never().is_some());
        drop(newcomer);
        assert!(wakes.map().is_empty());

        // Another arrives after both: it starts an entry of its own.
        let mut newcomer = wakes.subscribe(group);
        assert!(newcomer.changed().now_or_never().is_none());
        wakes.notify(group);
        assert!(newcomer.changed().now_or_never().is_some());
    }

    /// The last two leave at the same moment, alone or while another arrives.
    #[test]
    fn subscribers_leaving_at_once_clean_up_and_keep_a_newcomer() {
        use futures_util::FutureExt;
        let wakes = GroupWakes::default();
        let group = [1; 16];
        for round in 0..500 {
            let start = std::sync::Barrier::new(3);
            let leaving = [wakes.subscribe(group), wakes.subscribe(group)];
            let newcomer = std::thread::scope(|s| {
                for wake in leaving {
                    let start = &start;
                    s.spawn(move || {
                        start.wait();
                        drop(wake);
                    });
                }
                start.wait();
                (round % 2 == 1).then(|| wakes.subscribe(group))
            });
            assert_eq!(wakes.map().len(), usize::from(newcomer.is_some()));
            if let Some(mut newcomer) = newcomer {
                wakes.notify(group);
                assert!(newcomer.changed().now_or_never().is_some());
            }
            assert!(wakes.map().is_empty(), "left behind in round {round}");
        }
    }

    #[tokio::test]
    async fn small_answers_are_sent_at_once() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted, _client) = tokio::join!(accept(&listener), TcpStream::connect(addr));
        assert!(accepted.unwrap().0.nodelay().unwrap());
    }

    /// A server with one Group, in a folder of its own.
    struct Room {
        dir: tempfile::TempDir,
        engine: Arc<Engine>,
        owner: SoftwareKey,
        group: spaces_core::Id,
        general: spaces_core::Id,
        wakes: GroupWakes,
    }

    impl Room {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let owner = SoftwareKey::from_secret_bytes(&[2; 32]).unwrap();
            let mut store = Service::open(dir.path()).unwrap();
            let created = store.create(&owner, [1; 16], "Atlas", "Mina").unwrap();
            let engine = Engine {
                backend: Backend::standalone(store, None),
                signing: SoftwareKey::from_secret_bytes(&[1; 32]).unwrap(),
                closed: tokio::sync::broadcast::channel(4).0,
                hooks: Default::default(),
                turns: Default::default(),
                work: Default::default(),
                unbounded: false,
                parts: true,
                guarded: true,
            };
            Self {
                dir,
                engine: Arc::new(engine),
                owner,
                group: created.group,
                general: created.general,
                wakes: GroupWakes::default(),
            }
        }

        fn command(&self, op: u8, revision: u64, command: spaces_core::Command) -> spaces_core::Id {
            let Backend::Standalone { store, .. } = &self.engine.backend else {
                unreachable!()
            };
            let owner = store.session(self.group, &self.owner).unwrap();
            owner.apply([op; 16], revision, command).unwrap().id
        }

        /// The app's end of an open watch of `who`.
        async fn watch(
            &self,
            who: &SoftwareKey,
            keepalive: Duration,
        ) -> tokio_tungstenite::WebSocketStream<TcpStream> {
            let mut state = State::New;
            session_declaring(&self.engine, who, self.group, &[], &mut state, true);
            let request = Frame {
                id: [3; 16],
                group: Some(self.group),
                kind: wire::messages::WATCH.into(),
                body: wire::messages::watch(&[(self.general, None).into()], None, false),
            };
            let (reply, sub) = self.engine.subscribe(&mut state, request);
            assert_eq!(reply.kind, "ok");
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (engine, wake) = (self.engine.clone(), self.wakes.subscribe(self.group));
            tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                let revocation = Revocation {
                    fence: Arc::new(Fence::default()),
                    denials: None,
                };
                let limits = LiveLimits::default();
                let sub = sub.unwrap();
                live_with_keepalive(
                    ws, state, sub, engine, wake, None, limits, revocation, keepalive,
                )
                .await;
            });
            let tcp = TcpStream::connect(addr).await.unwrap();
            let url = format!("ws://{addr}/");
            tokio_tungstenite::client_async(url, tcp).await.unwrap().0
        }
    }

    #[tokio::test]
    async fn idle_live_socket_sends_ping() {
        let room = Room::new();
        let mut client = room.watch(&room.owner, Duration::from_millis(50)).await;
        let msg = timeout(Duration::from_millis(500), client.next())
            .await
            .expect("server must send a WebSocket ping while idle")
            .expect("stream open")
            .expect("valid frame");
        assert!(
            matches!(msg, Message::Ping(_)),
            "expected Ping frame, got {msg:?}"
        );
    }

    /// An app throws away what it keeps of a Group when a watch ends as a
    /// refusal. So only the end of access is one, and a fault never is: the
    /// app connects again and goes on once the server can.
    #[tokio::test]
    async fn an_open_watch_ends_as_a_refusal_only_when_access_ends() {
        use spaces_core::Command;
        async fn end(
            room: &Room,
            mut watch: tokio_tungstenite::WebSocketStream<TcpStream>,
        ) -> (CloseCode, String) {
            room.wakes.notify(room.group);
            let end = async {
                loop {
                    if let Message::Close(end) = watch.next().await.unwrap().unwrap() {
                        break end.unwrap();
                    }
                }
            };
            let end = timeout(Duration::from_secs(5), end).await.unwrap();
            (end.code, end.reason.to_string())
        }
        let room = Room::new();
        let jo = SoftwareKey::from_secret_bytes(&[4; 32]).unwrap();
        let admit = |name: &str, key: &SoftwareKey| Command::Admit {
            display: name.into(),
            key: key.public_key(),
            admin: false,
        };
        let member = room.command(5, 1, admit("Jo", &jo));

        let watch = room.watch(&jo, KEEPALIVE).await;
        let spaces = room.dir.path().join("spaces");
        let (folder, away) = (
            spaces.join(hex::encode(room.group)),
            room.dir.path().join("away"),
        );
        std::fs::rename(&folder, &away).unwrap();
        let fault = end(&room, watch).await;
        assert_eq!(fault, (CloseCode::Again, "unavailable".into()));

        std::fs::rename(&away, &folder).unwrap();
        let watch = room.watch(&jo, KEEPALIVE).await;
        room.command(6, 2, Command::RemoveMember(member));
        let refused = (CloseCode::Policy, "access_denied".into());
        assert_eq!(end(&room, watch).await, refused);
    }

    /// A session authenticated on `engine` as `owner`, declaring
    /// `private-v0` in hello or not.
    fn private_session(
        engine: &Engine,
        owner: &SoftwareKey,
        group: spaces_core::Id,
        declare_private: bool,
    ) -> State {
        let features: &[&str] = if declare_private {
            &[spaces_core::wire::FEATURE_PRIVATE]
        } else {
            &[]
        };
        let mut state = State::New;
        session_declaring(engine, owner, group, features, &mut state, true);
        state
    }

    /// Say hello on `state` declaring `features` and what every client
    /// declares, then sign in as `owner` when `sign_in`.
    fn session_declaring(
        engine: &Engine,
        owner: &SoftwareKey,
        group: spaces_core::Id,
        features: &[&str],
        state: &mut State,
        sign_in: bool,
    ) {
        use spaces_core::wire::{bytes, pack, Value};
        let client_id = [9u8; 32];
        let names = features
            .iter()
            .chain(&[spaces_core::wire::FEATURE_CHANGES])
            .map(|f| Value::Text((*f).into()))
            .collect();
        let hello = vec![
            (1, bytes(&client_id)),
            (2, Value::Array(vec![Value::Uint(1)])),
            (3, Value::Array(names)),
        ];
        let reply = engine.respond(
            state,
            Frame {
                id: [1; 16],
                group: None,
                kind: "hello".into(),
                body: pack(hello),
            },
        );
        assert_eq!(reply.kind, "challenge");
        if !sign_in {
            return;
        }
        let signed = spaces_core::wire::Fields::decode(&reply.body)
            .unwrap()
            .bytes(1)
            .unwrap();
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let ch = spaces_core::wire::Challenge::verify(
            &signed,
            engine.signing.public_key(),
            client_id,
            now_ms,
        )
        .unwrap();
        let auth = engine.respond(
            state,
            Frame {
                id: [2; 16],
                group: Some(group),
                kind: "auth".into(),
                body: spaces_core::wire::Login::open_body(&ch, group, [2; 16], owner).unwrap(),
            },
        );
        assert_eq!(auth.kind, "ok");
    }

    /// A frame over `SMALL` is read only as a file chunk or a send with its
    /// file record, on a signed-in session that agreed `files-v1`, and never
    /// on a subscribed socket. Before sign-in, a hello declaring `files-v1`
    /// changes nothing; a legacy peer keeps the old bound.
    #[test]
    fn only_a_signed_in_files_session_reads_a_chunk_or_a_record_up_to_a_frame() {
        use spaces_core::wire::{bytes, files::CHUNK, pack, Value::Uint, FEATURE_FILES};
        let dir = tempfile::tempdir().unwrap();
        let owner = SoftwareKey::from_secret_bytes(&[2; 32]).unwrap();
        let signing = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let mut store = Service::open(dir.path()).unwrap();
        let group = store
            .create(&owner, [1; 16], "Atlas", "Mina")
            .unwrap()
            .group;
        drop(store);
        let engine = Engine {
            backend: Backend::standalone(Service::open(dir.path()).unwrap(), None),
            signing,
            closed: tokio::sync::broadcast::channel(4).0,
            hooks: Default::default(),
            turns: Default::default(),
            work: Default::default(),
            unbounded: false,
            parts: true,
            guarded: true,
        };
        const KINDS: [&str; 9] = [
            "file.part",
            "send",
            "file.begin",
            "file.read",
            wire::messages::LIST,
            "command",
            "hello",
            "auth",
            "reauth",
        ];
        assert_eq!(SMALL, spaces_core::wire::SEND);
        let small_everywhere = |state: &State, why: &str| {
            assert_eq!(read_bound(state, None, false), SMALL, "{why}: undecodable");
            for kind in KINDS {
                for subscribed in [false, true] {
                    assert_eq!(
                        read_bound(state, Some(kind), subscribed),
                        SMALL,
                        "{why}: {kind}"
                    );
                }
            }
        };

        // Before hello, and after a hello declaring files-v1 but before auth.
        let mut state = State::New;
        small_everywhere(&state, "before hello");
        session_declaring(&engine, &owner, group, &[FEATURE_FILES], &mut state, false);
        assert!(matches!(state, State::Challenged(..)));
        small_everywhere(&state, "before auth");

        // A legacy peer, signed in without files-v1.
        let mut legacy = State::New;
        session_declaring(&engine, &owner, group, &[], &mut legacy, true);
        assert!(matches!(legacy, State::Active { .. }) && !legacy.files());
        small_everywhere(&legacy, "legacy");

        // Signed in with files-v1: only a chunk, a send, or a command, which
        // may bring a picture. And not live.
        let mut files = State::New;
        session_declaring(&engine, &owner, group, &[FEATURE_FILES], &mut files, true);
        assert!(files.files());
        for kind in KINDS {
            let want = if matches!(kind, "file.part" | "send" | "command") {
                FRAME
            } else {
                SMALL
            };
            assert_eq!(read_bound(&files, Some(kind), false), want, "{kind}");
            assert_eq!(read_bound(&files, Some(kind), true), SMALL, "live {kind}");
        }
        assert_eq!(read_bound(&files, None, false), SMALL);
        // A whole chunk, framed, is within that bound and over the small one.
        let chunk = Frame {
            id: [3; 16],
            group: Some(group),
            kind: "file.part".into(),
            body: pack(vec![
                (1, bytes(&[4; 16])),
                (2, Uint(0)),
                (3, bytes(&vec![0; CHUNK])),
            ]),
        }
        .encode();
        assert!(chunk.len() > SMALL && chunk.len() <= FRAME);
    }

    /// A `hello` takes any number of feature names that fits a `CONTROL`
    /// frame, still honours a known name after many unknown ones, and the
    /// challenge says so with `hello-names-v1`. A larger `hello` is refused.
    #[test]
    fn hello_takes_more_than_sixteen_names_within_a_control_frame() {
        use spaces_core::wire::{
            bytes, pack, Fields, Value, CONTROL, FEATURE_HELLO_NAMES, FEATURE_LIVE_REAUTH,
            OLD_HELLO_NAMES,
        };
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine {
            backend: Backend::standalone(Service::open(dir.path()).unwrap(), None),
            signing: SoftwareKey::from_secret_bytes(&[1; 32]).unwrap(),
            closed: tokio::sync::broadcast::channel(4).0,
            hooks: Default::default(),
            turns: Default::default(),
            work: Default::default(),
            unbounded: false,
            parts: true,
            guarded: true,
        };
        let hello = |names: Vec<Value>| {
            let mut state = State::New;
            let reply = engine.respond(
                &mut state,
                Frame {
                    id: [1; 16],
                    group: None,
                    kind: "hello".into(),
                    body: pack(vec![
                        (1, bytes(&[9; 32])),
                        (2, Value::Array(vec![Value::Uint(1)])),
                        (3, Value::Array(names)),
                    ]),
                },
            );
            (reply, state)
        };
        let echoed = |reply: &Frame| -> Vec<String> {
            let Some(Value::Array(names)) = Fields::decode(&reply.body).unwrap().optional(2) else {
                panic!("challenge echoes features");
            };
            names
                .into_iter()
                .map(|n| match n {
                    Value::Text(t) => t,
                    other => panic!("feature name {other:?}"),
                })
                .collect()
        };
        for unknown in [OLD_HELLO_NAMES, OLD_HELLO_NAMES * 4] {
            let mut names: Vec<Value> = (0..unknown)
                .map(|i| Value::Text(format!("future-{i}")))
                .collect();
            names.push(Value::Text(FEATURE_LIVE_REAUTH.into()));
            let (reply, state) = hello(names);
            assert_eq!(reply.kind, "challenge", "{} names", unknown + 1);
            let echoed = echoed(&reply);
            assert!(echoed.iter().any(|n| n == FEATURE_HELLO_NAMES));
            assert!(echoed.iter().any(|n| n == FEATURE_LIVE_REAUTH));
            assert!(matches!(state, State::Challenged(_, f) if f.live_reauth));
        }
        // No names at all: still echoed, so a client learns it on any hello.
        let (reply, _) = hello(Vec::new());
        assert!(echoed(&reply).iter().any(|n| n == FEATURE_HELLO_NAMES));
        // Past the frame bound: refused, as any oversized control frame.
        let name = "x".repeat(64);
        let over = (0..CONTROL / 64 + 1)
            .map(|_| Value::Text(name.clone()))
            .collect();
        let (reply, state) = hello(over);
        assert_eq!(reply.kind, "error");
        assert!(!matches!(state, State::Challenged(..)));
    }

    /// Private frames and bot keys are served only to a session that
    /// declared `private-v0`; any other gets the unknown-frame refusal.
    #[test]
    fn private_frames_and_bot_keys_need_a_session_that_declared_private() {
        use spaces_core::wire::{bot_keys::Lookup, genesis::GenesisRecord, private::List};
        let dir = tempfile::tempdir().unwrap();
        let owner = SoftwareKey::from_secret_bytes(&[2; 32]).unwrap();
        let signing = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let mut store = Service::open(dir.path()).unwrap();
        let created = store.create(&owner, [1; 16], "Atlas", "Mina").unwrap();
        // Local authority, with this server as the writer: private is served.
        let genesis = GenesisRecord {
            group: created.group,
            owner_device: owner.public_key(),
            owner_stay: created.owner,
            writer: signing.public_key().fingerprint(),
            created_at: 1,
            keepers: None,
            local: true,
        }
        .signed_with(&owner)
        .unwrap();
        store
            .session(created.group, &owner)
            .unwrap()
            .submit_genesis(&genesis)
            .unwrap();
        drop(store);
        let engine = Engine {
            backend: Backend::standalone(Service::open(dir.path()).unwrap(), None),
            signing,
            closed: tokio::sync::broadcast::channel(4).0,
            hooks: Default::default(),
            turns: Default::default(),
            work: Default::default(),
            unbounded: false,
            parts: true,
            guarded: true,
        };
        let ask = |state: &mut State, n: u8, kind: &str, body: Vec<u8>| {
            engine.respond(
                state,
                Frame {
                    id: [n; 16],
                    group: Some(created.group),
                    kind: kind.into(),
                    body,
                },
            )
        };
        let list = List {
            channel: created.general,
        }
        .encode();
        let keys = Lookup {
            place: created.general,
            bots: vec![[7; 16]],
        }
        .encode();

        // An error closes the session, so each refusal gets a session of its own.
        let unknown = ask(
            &mut private_session(&engine, &owner, created.group, false),
            3,
            "nothing.here",
            vec![],
        );
        assert_eq!(unknown.kind, "error");
        for (n, kind, body) in [(4, "private.list", &list), (5, "bot.keys", &keys)] {
            let mut older = private_session(&engine, &owner, created.group, false);
            let refused = ask(&mut older, n, kind, body.clone());
            assert_eq!(
                (refused.kind.as_str(), refused.body.as_slice()),
                ("error", unknown.body.as_slice()),
                "{kind}"
            );
            assert!(matches!(older, State::Closed), "{kind}");
        }

        let mut current = private_session(&engine, &owner, created.group, true);
        assert_eq!(ask(&mut current, 6, "private.list", list).kind, "ok");
        assert_eq!(ask(&mut current, 7, "bot.keys", keys).kind, "ok");
    }
}
