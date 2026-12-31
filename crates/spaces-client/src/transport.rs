use crate::{locator, now, random, Address, Endpoint, Error, Reach, Result, SoftwareKey, Trust};
use futures_util::{SinkExt, StreamExt};
use sha2::{Digest, Sha256};
use spaces_core::{
    wire::{
        bytes, pack, Challenge, Fields, Frame, Login, Value::*, CONTROL, FRAME, PATH, PROTOCOL,
    },
    Id,
};
use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::{
    net::{lookup_host, TcpStream},
    time::{timeout, timeout_at, Instant},
};
use tokio_rustls::{
    client::TlsStream,
    rustls::{
        self,
        pki_types::{CertificateDer, ServerName},
    },
    TlsConnector,
};
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{
        client::IntoClientRequest,
        protocol::{frame::coding::CloseCode, WebSocketConfig},
        Message,
    },
    WebSocketStream,
};

/// Keep idle subscribed sockets alive across proxies (e.g. Cloudflare's ~100 s idle timeout).
const KEEPALIVE: Duration = Duration::from_secs(25);
const TIMEOUT: Duration = Duration::from_secs(10);
/// How soon a connection that was not used for a while must show that it
/// still reaches the server. A ping is answered between two requests, so this
/// is one round trip, whatever the server has to do for the request.
const PROOF: Duration = Duration::from_secs(3);
/// Heard this recently, a connection needs no proof. The parts of a file go
/// one after another and would each wait for a round trip more.
const RECENT: Duration = Duration::from_secs(1);
/// The server closes a connection it did not hear for 60 s.
const IDLE: Duration = Duration::from_secs(55);

/// When the server was last heard. Some clocks stand still while the computer
/// sleeps, so the time of day is looked at too.
struct Heard(Instant, SystemTime);
impl Heard {
    fn now() -> Self {
        Self(Instant::now(), SystemTime::now())
    }
    fn ago(&self) -> Duration {
        self.0.elapsed().max(self.1.elapsed().unwrap_or_default())
    }
}

/// A question sent before its answer is asked for ([`Transport::ask_ahead`]).
struct Sent {
    /// Empty once nothing may use the answer any more.
    kind: &'static str,
    body: Vec<u8>,
    id: Id,
    answer: Option<Fields>,
}

type Socket = WebSocketStream<TlsStream<TcpStream>>;
pub(crate) struct Transport {
    socket: Socket,
    /// Answers still to come.
    owed: u32,
    /// Sent ahead and not used yet, in the order sent. The server answers in
    /// that order.
    ahead: Vec<Sent>,
    /// An answer was an error, or none came: nothing more is asked here.
    ended: bool,
    /// Taken from [`crate::Kept`], and nothing heard on it since: whether it
    /// still reaches the server is not known.
    unheard: bool,
    /// When the server was last heard.
    heard: Heard,
    /// The feature names its `hello` carried.
    names: Option<&'static [&'static str]>,
    group: Option<Id>,
    pub(crate) server_read_sync: bool,
    /// The server serves rosters of any size.
    pub(crate) large_rosters: bool,
    /// The server takes a large signed command in parts.
    pub(crate) large_commands: bool,
    /// The server counts unread messages without the member's own.
    pub(crate) unread_own: bool,
    pub(crate) server_live_reauth: bool,
    pub(crate) server_watch_resume: bool,
    /// The server pages `device.list` requests.
    pub(crate) server_device_request_pages: bool,
    /// The server tells watches changes from its visibility log.
    pub(crate) server_watch_changes: bool,
    /// The server keeps roles and answer rights (`roles-v1`).
    pub(crate) server_roles: bool,
    /// The server echoed `unbounded-v1` on this connection: a send may carry
    /// the mentions extension (Stage W).
    pub(crate) server_unbounded: bool,
    /// The server keeps sealed private conversations (`private-v0`).
    pub(crate) server_private: bool,
    /// The server echoed `owner-stream-v0` (with private, gate open).
    pub(crate) server_owner_stream: bool,
    /// PENDING architecture review (D7): the server records a bot's signed
    /// kind (`personal-v0`).
    pub(crate) server_personal: bool,
    /// The server keeps reactions and sends their live event (`reactions-v1`).
    pub(crate) server_reactions: bool,
    /// The server keeps files in channel messages (`files-v1`).
    pub(crate) server_files: bool,
    /// The server echoed `parts-v1` (Stage L long bodies).
    pub(crate) server_parts: bool,
    /// The server echoed `account-devices`.
    pub(crate) server_account: bool,
    /// The request in flight is an account-device frame or login: its named
    /// refusals (`spaces_core::wire::account::CODES`) stay named. Any other
    /// request reads them as `access_denied`, as before.
    pub(crate) named: bool,
    /// The server echoed `long-names-v1`: it sends and takes names past the
    /// old limits on this connection.
    pub(crate) server_long_names: bool,
    /// The server serves bots' mentions of other bots on request
    /// (`bot-asks-v1`).
    pub(crate) server_bot_asks: bool,
    /// The server echoed `guarded-send-v1`: a `send`, a bot's or a
    /// person's, may name the Group revision it commits at only.
    pub(crate) server_guarded: bool,
    /// The server keeps bot limits (`bot-limits-v1`).
    pub(crate) server_bot_limits: bool,
    /// The server echoed `role-pages`: `role.list` reads in pages.
    pub(crate) server_role_pages: bool,
    /// The server echoed `sealed-unbounded-v1` (S1): it takes device
    /// abilities declarations and epoch abilities records on this connection.
    pub(crate) server_sealed: bool,
    /// The server echoed `private-pages`: `private.devices` reads in pages.
    pub(crate) server_private_pages: bool,
    /// This session asked the server which features it has: without that,
    /// a missing feature says nothing.
    pub(crate) features_asked: bool,
}

async fn connect(endpoint: &Endpoint) -> Result<Socket> {
    connect_via(endpoint, None).await
}

/// Connect to `endpoint`, dialing exactly `dial` when given: addresses the
/// caller already checked for the name, which is still the TLS name.
/// Without them the name is resolved here.
async fn connect_via(endpoint: &Endpoint, dial: Option<&[SocketAddr]>) -> Result<Socket> {
    let name = match &endpoint.address {
        Address::Socket(addr) => {
            if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
                return Err(Error::Trust);
            }
            ServerName::IpAddress(addr.ip().into())
        }
        Address::Name { host, port } => {
            let Ok(name @ ServerName::DnsName(_)) = ServerName::try_from(host.clone()) else {
                return Err(Error::Trust);
            };
            if *port == 0 {
                return Err(Error::Trust);
            }
            name
        }
    };
    let mut roots = rustls::RootCertStore::empty();
    let mut leaf_only = false;
    let pinned = match &endpoint.trust {
        // The pinned leaf alone: `setup` checks its SPKI after the handshake.
        Trust::Pinned { ca, spki } if ca.is_empty() => {
            leaf_only = true;
            Some(*spki)
        }
        Trust::Pinned { ca, spki } => {
            roots
                .add(CertificateDer::from(ca.clone()))
                .map_err(|_| Error::Trust)?;
            Some(*spki)
        }
        // Public roots only vouch for host names, never bare IP addresses.
        Trust::WebPki {
            spki,
            roots: custom,
        } => {
            if !matches!(name, ServerName::DnsName(_)) {
                return Err(Error::Trust);
            }
            match custom {
                None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
                Some(custom) => {
                    for der in custom {
                        roots
                            .add(CertificateDer::from(der.clone()))
                            .map_err(|_| Error::Trust)?;
                    }
                }
            }
            *spki
        }
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::Trust)?;
    let config = if leaf_only {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(LeafOnly(provider)))
            .with_no_client_auth()
    } else {
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    let connector = TlsConnector::from(Arc::new(config));
    // Every address the name has: a hosted server behind several machines
    // stays reachable while one of them is down.
    let addrs: Vec<SocketAddr> = match (dial, &endpoint.address) {
        (Some([]), _) => return Err(Error::Transport),
        (Some(dial), _) => dial.to_vec(),
        (None, Address::Socket(addr)) => vec![*addr],
        (None, Address::Name { host, port }) => {
            let found = resolve(host, *port).await?;
            match endpoint.reach {
                Reach::Checked { private } => allowed(host, *port, private, found)?,
                Reach::Any => found,
            }
        }
    };
    eyeballs::race(addrs, |addr| {
        setup(addr, endpoint, name.clone(), connector.clone(), pinned)
    })
    .await
}

/// Test builds of dependents only: what a host name resolves to.
#[cfg(feature = "test-names")]
static TEST_NAMES: std::sync::Mutex<Vec<(String, Vec<std::net::IpAddr>)>> =
    std::sync::Mutex::new(Vec::new());

/// Make `host` resolve to `ips` in this process (feature `test-names`).
#[cfg(feature = "test-names")]
pub fn resolve_name_for_tests(host: &str, ips: Vec<std::net::IpAddr>) {
    let mut names = TEST_NAMES.lock().unwrap_or_else(|e| e.into_inner());
    names.retain(|(name, _)| name != host);
    names.push((host.to_owned(), ips));
}

/// Every address `host` has.
async fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    #[cfg(feature = "test-names")]
    {
        let named = TEST_NAMES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(name, _)| name == host)
            .map(|(_, ips)| ips.clone());
        if let Some(ips) = named {
            return Ok(ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect());
        }
    }
    Ok(lookup_host((host, port))
        .await
        .map_err(|_| Error::Transport)?
        .collect())
}

/// For a server trusted by host name: only the resolved addresses the link
/// address rules allow, a private one only for a server reviewed as private.
fn allowed(
    host: &str,
    port: u16,
    private: bool,
    found: Vec<SocketAddr>,
) -> Result<Vec<SocketAddr>> {
    let origin = if port == 443 {
        format!("https://{host}")
    } else {
        format!("https://{host}:{port}")
    };
    let origin: locator::Origin = origin.parse().map_err(|_| Error::Blocked)?;
    let kept: Vec<SocketAddr> = found
        .into_iter()
        .filter(|a| match origin.check_resolved(a.ip()) {
            Ok(locator::AddressPolicy::Public | locator::AddressPolicy::Resolve) => true,
            Ok(locator::AddressPolicy::ConfirmPrivate | locator::AddressPolicy::SameMachine) => {
                private
            }
            Err(_) => false,
        })
        .collect();
    if kept.is_empty() {
        return Err(Error::Blocked);
    }
    Ok(kept)
}

/// Accepts any certificate chain and name, and still checks the handshake
/// signature with the leaf's key. Only with a pin, which `setup` checks
/// against that leaf before anything is sent: an spki-mode link's trust.
#[derive(Debug)]
struct LeafOnly(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for LeafOnly {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        // TLS 1.3 only.
        Err(rustls::Error::General("TLS 1.2 is not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Whether a failed TLS handshake lost its connection or was refused. Only the
/// socket failures listed here are a lost connection. All else is a refusal:
/// what rustls rejects (certificate, name, protocol, alert) and anything
/// unknown.
fn handshake_error(error: &io::Error) -> Error {
    use io::ErrorKind::*;
    match error.kind() {
        UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe | NotConnected
        | TimedOut | NetworkDown | NetworkUnreachable | HostUnreachable => Error::Transport,
        _ => Error::Trust,
    }
}

/// A TCP connection that sends each small frame at once. Signing in is a row of
/// them, and each would otherwise wait for the server to confirm the one before.
async fn dial(addr: SocketAddr) -> Result<TcpStream> {
    let stream = TcpStream::connect(addr)
        .await
        .map_err(|_| Error::Transport)?;
    stream.set_nodelay(true).map_err(|_| Error::Transport)?;
    Ok(stream)
}

/// TCP, pinned TLS and the WebSocket upgrade to one address of `endpoint`.
async fn setup(
    addr: SocketAddr,
    endpoint: &Endpoint,
    name: ServerName<'static>,
    connector: TlsConnector,
    pinned: Option<[u8; 32]>,
) -> Result<Socket> {
    let stream = dial(addr).await?;
    let tls = connector
        .connect(name, stream)
        .await
        .map_err(|e| handshake_error(&e))?;
    let der = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or(Error::Trust)?;
    if pinned.is_some_and(|spki| crate::pin(der.as_ref()).ok() != Some(spki)) {
        return Err(Error::Trust);
    }
    let mut request = format!("wss://{}{PATH}", endpoint.address)
        .into_client_request()
        .map_err(|_| Error::Transport)?;
    request.headers_mut().insert(
        "sec-websocket-protocol",
        PROTOCOL.parse().expect("fixed token"),
    );
    let config = WebSocketConfig::default()
        .max_frame_size(Some(FRAME))
        .max_message_size(Some(FRAME))
        .max_write_buffer_size(1024 * 1024);
    let (socket, response) = client_async_with_config(request, tls, Some(config))
        .await
        .map_err(|_| Error::Transport)?;
    if response
        .headers()
        .get("sec-websocket-protocol")
        .map(|v| v.as_bytes())
        != Some(PROTOCOL.as_bytes())
        || response.headers().contains_key("sec-websocket-extensions")
    {
        return Err(Error::Trust);
    }
    Ok(socket)
}

/// Happy Eyeballs across a server's addresses: start the first; whenever the
/// newest attempt has not finished within [`eyeballs::STAGGER`] or one fails,
/// start the next beside it. The first finished setup wins. An address that
/// failed, or was still not ready when a later one won, cools off for
/// [`eyeballs::COOL_OFF`]: it is tried last until then, so a dead machine
/// costs one stagger, not one per connection.
pub(crate) mod eyeballs {
    use crate::{Error, Result};
    use futures_util::{stream::FuturesUnordered, StreamExt};
    use std::{future::Future, net::SocketAddr, sync::Mutex, time::Duration};
    use tokio::time::{sleep, Instant};

    pub(crate) const STAGGER: Duration = Duration::from_millis(750);
    pub(crate) const COOL_OFF: Duration = Duration::from_secs(300);

    static COOLING: Mutex<Vec<(SocketAddr, Instant)>> = Mutex::new(Vec::new());

    fn cool(addr: SocketAddr) {
        let mut cooling = COOLING.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        cooling.retain(|(a, until)| *until > now && *a != addr);
        if cooling.len() < 256 {
            cooling.push((addr, now + COOL_OFF));
        }
    }

    fn warm(addr: SocketAddr) {
        let mut cooling = COOLING.lock().unwrap_or_else(|e| e.into_inner());
        cooling.retain(|(a, _)| *a != addr);
    }

    /// Distinct addresses in resolver order, cooling ones last (soonest
    /// back first).
    pub(crate) fn order(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
        let mut cooling = COOLING.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        cooling.retain(|(_, until)| *until > now);
        let mut out: Vec<SocketAddr> = Vec::with_capacity(addrs.len());
        for a in addrs {
            if !out.contains(&a) {
                out.push(a);
            }
        }
        out.sort_by_key(|a| {
            cooling
                .iter()
                .find(|(c, _)| c == a)
                .map(|(_, until)| *until)
        });
        out
    }

    pub(crate) async fn race<T, F, Fut>(addrs: Vec<SocketAddr>, mut dial: F) -> Result<T>
    where
        F: FnMut(SocketAddr) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let mut queue = order(addrs).into_iter();
        let mut started: Vec<(SocketAddr, bool)> = Vec::new();
        let mut running = FuturesUnordered::new();
        let mut start = |queue: &mut std::vec::IntoIter<SocketAddr>,
                         started: &mut Vec<(SocketAddr, bool)>,
                         running: &mut FuturesUnordered<_>| {
            let Some(addr) = queue.next() else {
                return false;
            };
            let at = started.len();
            started.push((addr, false));
            let attempt = dial(addr);
            running.push(async move { (at, attempt.await) });
            true
        };
        let mut error = Error::Transport;
        if !start(&mut queue, &mut started, &mut running) {
            return Err(error);
        }
        loop {
            tokio::select! {
                Some((at, result)) = running.next() => {
                    started[at].1 = true;
                    match result {
                        Ok(won) => {
                            warm(started[at].0);
                            for (addr, done) in &started[..at] {
                                if !done {
                                    cool(*addr);
                                }
                            }
                            return Ok(won);
                        }
                        Err(e) => {
                            cool(started[at].0);
                            // A refused certificate says more than a refused connection.
                            if matches!(e, Error::Trust) || !matches!(error, Error::Trust) {
                                error = e;
                            }
                            if !start(&mut queue, &mut started, &mut running) && running.is_empty() {
                                return Err(error);
                            }
                        }
                    }
                }
                _ = sleep(STAGGER), if queue.len() > 0 => {
                    start(&mut queue, &mut started, &mut running);
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::future::pending;

        fn addr(n: u8) -> SocketAddr {
            SocketAddr::from(([192, 0, 2, n], 443))
        }

        #[tokio::test(start_paused = true)]
        async fn stalled_first_address_loses_after_one_stagger_and_cools_off() {
            let t0 = Instant::now();
            let won = race(vec![addr(1), addr(2)], |a| async move {
                if a == addr(1) {
                    pending::<Result<SocketAddr>>().await
                } else {
                    Ok(a)
                }
            })
            .await
            .unwrap();
            assert_eq!(won, addr(2));
            assert_eq!(t0.elapsed(), STAGGER);
            // The stalled one is tried last now, and again after the cool-off.
            assert_eq!(order(vec![addr(1), addr(2)]), vec![addr(2), addr(1)]);
            tokio::time::advance(COOL_OFF).await;
            assert_eq!(order(vec![addr(1), addr(2)]), vec![addr(1), addr(2)]);
        }

        #[tokio::test(start_paused = true)]
        async fn a_refused_address_starts_the_next_at_once() {
            let t0 = Instant::now();
            let won = race(vec![addr(3), addr(4)], |a| async move {
                if a == addr(3) {
                    Err(Error::Transport)
                } else {
                    Ok(a)
                }
            })
            .await
            .unwrap();
            assert_eq!(won, addr(4));
            assert_eq!(t0.elapsed(), Duration::ZERO);
        }

        #[tokio::test(start_paused = true)]
        async fn all_failing_reports_trust_over_transport() {
            let r = race(vec![addr(5), addr(6), addr(5)], |a| async move {
                if a == addr(5) {
                    Err::<(), _>(Error::Trust)
                } else {
                    Err(Error::Transport)
                }
            })
            .await;
            assert!(matches!(r, Err(Error::Trust)));
            assert!(matches!(
                race(Vec::new(), |_| async { Ok(()) }).await,
                Err(Error::Transport)
            ));
        }
    }
}

pub fn pin(certificate: &[u8]) -> Result<[u8; 32]> {
    let der = CertificateDer::from(certificate);
    let cert = webpki::EndEntityCert::try_from(&der).map_err(|_| Error::Trust)?;
    Ok(Sha256::digest(cert.subject_public_key_info().as_ref()).into())
}

impl Transport {
    pub async fn authenticate(
        endpoint: &Endpoint,
        device: &SoftwareKey,
        group: Option<Id>,
        login: Login,
    ) -> Result<(Self, Fields)> {
        Self::authenticate_with(endpoint, group, login, |login, challenge, request| {
            Ok(login.body(challenge, group, request, device))
        })
        .await
    }

    /// A connection before its `hello`: nothing asked or offered yet.
    fn new(socket: Socket) -> Self {
        Self {
            socket,
            owed: 0,
            ahead: Vec::new(),
            ended: false,
            unheard: false,
            heard: Heard::now(),
            names: None,
            group: None,
            server_read_sync: false,
            large_rosters: false,
            large_commands: false,
            unread_own: false,
            server_unbounded: false,
            server_long_names: false,
            server_role_pages: false,
            server_sealed: false,
            server_private_pages: false,
            server_live_reauth: false,
            server_watch_resume: false,
            server_device_request_pages: false,
            server_watch_changes: false,
            server_roles: false,
            server_private: false,
            server_owner_stream: false,
            server_personal: false,
            server_reactions: false,
            server_files: false,
            server_parts: false,
            server_account: false,
            named: false,
            server_bot_asks: false,
            server_guarded: false,
            server_bot_limits: false,
            features_asked: false,
        }
    }

    /// A connection with no Group, for the creator code exchange.
    pub(crate) async fn connect_only(endpoint: &Endpoint) -> Result<Self> {
        let socket = timeout(TIMEOUT, connect(endpoint))
            .await
            .map_err(|_| Error::Transport)??;
        Ok(Self::new(socket))
    }

    /// Connect and send `hello`, declaring `names` as optional features when given.
    pub(crate) async fn hello(
        endpoint: &Endpoint,
        client: [u8; 32],
        names: Option<&[&str]>,
    ) -> Result<(Self, Fields)> {
        Self::hello_via(endpoint, client, names, None).await
    }

    /// `hello`, dialing exactly `dial` when given (see `connect_via`).
    pub(crate) async fn hello_via(
        endpoint: &Endpoint,
        client: [u8; 32],
        names: Option<&[&str]>,
        dial: Option<&[SocketAddr]>,
    ) -> Result<(Self, Fields)> {
        let socket = timeout(TIMEOUT, connect_via(endpoint, dial))
            .await
            .map_err(|_| Error::Transport)??;
        let mut t = Self::new(socket);
        let mut hello = vec![(1, bytes(&client)), (2, Array(vec![Uint(1)]))];
        if let Some(names) = names {
            hello.push((3, Array(names.iter().map(|n| Text((*n).into())).collect())));
        }
        let response = t.exchange("hello", pack(hello), "challenge").await?;
        Ok((t, response))
    }

    pub(super) async fn authenticate_with(
        endpoint: &Endpoint,
        group: Option<Id>,
        login: Login,
        proof: impl FnOnce(&Login, &Challenge, Id) -> Result<Vec<u8>>,
    ) -> Result<(Self, Fields)> {
        let client = random()?;
        let server = legacy::Server::of(endpoint);
        let declare = endpoint.declare_features && !legacy::is_legacy(&server);
        let few = declare && legacy::takes_few(&server);
        let hello = |names: Option<&'static [&'static str]>| async move {
            // Boxed: the TLS connect future is large and debug builds on
            // Windows have small thread stacks.
            let (t, mut response) = Box::pin(Self::hello(endpoint, client, names)).await?;
            let challenge = Challenge::verify(&response.bytes(1)?, endpoint.server, client, now()?)
                .map_err(|_| Error::Trust)?;
            let features = response.optional(2);
            let wide = echoes(&features, spaces_core::wire::FEATURE_HELLO_NAMES);
            Ok(names::Answer {
                value: (t, challenge, features),
                wide,
            })
        };
        let order = names::order();
        // Boxed: negotiating holds one connection while it opens the next,
        // which would double this future on small debug-build stacks.
        let negotiating = names::negotiate(order, declare, few, hello);
        let negotiated = Box::pin(negotiating).await?;
        let (mut t, challenge, server_features) = negotiated.value;
        let refused = match negotiated.sent {
            _ if !declare => None,
            None => Some(legacy::Takes::None),
            Some(sent) if sent.len() < order.len() && !negotiated.wide => Some(legacy::Takes::Few),
            Some(_) => None,
        };
        // A name this client declares counts only if this hello carried it.
        let has_feature = |name: &str| {
            declare
                && echoes(&server_features, name)
                && (!order.contains(&name)
                    || negotiated.sent.is_some_and(|sent| sent.contains(&name)))
        };
        t.server_read_sync = has_feature(spaces_core::wire::FEATURE_READ_SYNC);
        t.server_live_reauth = has_feature(spaces_core::wire::FEATURE_LIVE_REAUTH);
        t.server_watch_resume = has_feature(spaces_core::wire::FEATURE_WATCH_RESUME);
        t.server_device_request_pages =
            has_feature(spaces_core::wire::FEATURE_DEVICE_REQUEST_PAGES);
        t.server_watch_changes = has_feature(spaces_core::wire::FEATURE_WATCH_CHANGES);
        t.server_roles = has_feature(spaces_core::wire::FEATURE_ROLES);
        t.server_private = has_feature(spaces_core::wire::FEATURE_PRIVATE);
        t.server_owner_stream =
            t.server_private && has_feature(spaces_core::wire::owner::FEATURE_OWNER_STREAM);
        t.server_personal = has_feature(spaces_core::wire::FEATURE_PERSONAL);
        t.server_reactions = has_feature(spaces_core::wire::reactions::FEATURE_REACTIONS);
        t.server_files = has_feature(spaces_core::wire::FEATURE_FILES);
        t.server_parts = has_feature(spaces_core::wire::FEATURE_PARTS);
        t.server_account = has_feature(spaces_core::wire::account::FEATURE_ACCOUNT_DEVICES);
        // An account-device login goes only to a server that serves it.
        if account_login(&login) && !t.server_account {
            return Err(Error::Unsupported);
        }
        t.server_bot_asks = has_feature(spaces_core::wire::FEATURE_BOT_ASKS);
        t.server_guarded = has_feature(spaces_core::wire::FEATURE_GUARDED_SEND);
        t.server_bot_limits = has_feature(spaces_core::wire::FEATURE_BOT_LIMITS);
        // A known-legacy server, or one that refused the feature list, has no
        // private-v0: that is an answer too.
        t.features_asked = endpoint.declare_features;
        t.large_rosters = has_feature(spaces_core::wire::FEATURE_LARGE_ROSTERS);
        t.large_commands = has_feature(spaces_core::wire::FEATURE_LARGE_COMMANDS);
        t.unread_own = has_feature(spaces_core::wire::FEATURE_UNREAD);
        t.server_unbounded = has_feature(spaces_core::wire::FEATURE_UNBOUNDED);
        t.server_long_names = has_feature(spaces_core::wire::FEATURE_LONG_NAMES);
        t.server_role_pages = has_feature(spaces_core::wire::FEATURE_ROLE_PAGES);
        t.server_sealed = has_feature(spaces_core::wire::private::SEALED_UNBOUNDED);
        t.server_private_pages = has_feature(spaces_core::wire::FEATURE_PRIVATE_PAGES);
        // A longer name only to a server that takes it: any other would
        // refuse the login and close the socket.
        if !t.server_long_names && login.within_name_limits().is_err() {
            return Err(Error::InvalidName);
        }
        t.group = group;
        t.names = negotiated.sent;
        let request = random()?;
        let body = proof(&login, &challenge, request)?;
        t.named = account_login(&login);
        t.write(login.request_kind(), request, body).await?;
        let expected = if matches!(login, Login::Join { .. } | Login::ManagedJoin { .. }) {
            "pending"
        } else {
            "ok"
        };
        let response = t.read(request, expected).await;
        t.named = false;
        let response = response?;
        // Only a fallback whose signed challenge and login both verified
        // marks the server as older, and only for a while.
        if let Some(takes) = refused {
            legacy::remember(server, takes);
        }
        Ok((t, response))
    }

    /// Send a request whose answer is read next.
    pub async fn write(&mut self, kind: &str, id: Id, body: Vec<u8>) -> Result<()> {
        // What was sent ahead is answered first.
        self.hear_ahead().await?;
        let request = self.request(kind, id, body)?;
        self.owed += 1;
        self.push(request).await
    }

    fn request(&self, kind: &str, id: Id, body: Vec<u8>) -> Result<Message> {
        let raw = Frame {
            kind: kind.into(),
            id,
            group: self.group,
            body,
        }
        .encode();
        if raw.len() > FRAME || (matches!(kind, "command" | "status") && raw.len() > CONTROL) {
            return Err(Error::Invalid);
        }
        Ok(Message::Binary(raw.into()))
    }

    async fn push(&mut self, message: Message) -> Result<()> {
        timeout(TIMEOUT, self.socket.send(message))
            .await
            .map_err(|_| Error::Transport)?
            .map_err(|_| Error::Transport)
    }

    pub async fn read(&mut self, id: Id, expected: &str) -> Result<Fields> {
        self.read_bounded(id, expected, FRAME).await
    }

    async fn read_bounded(&mut self, id: Id, expected: &str, limit: usize) -> Result<Fields> {
        let answer = self.answer(id, expected, limit).await;
        match &answer {
            Ok(_) => self.owed = self.owed.saturating_sub(1),
            Err(_) => self.ended = true,
        }
        answer
    }

    /// The next answer. On a connection not heard since it was taken, the
    /// server must be heard within [`PROOF`]; the answer itself may take as
    /// long as on any other.
    async fn answer(&mut self, id: Id, expected: &str, limit: usize) -> Result<Fields> {
        let asked = Instant::now();
        let data = loop {
            let wait = if self.unheard { PROOF } else { TIMEOUT };
            let next = timeout_at(asked + wait, self.next()).await;
            match next.map_err(|_| Error::Transport)?? {
                Message::Binary(data) => break data,
                Message::Ping(_) | Message::Pong(_) => {}
                _ => return Err(Error::Transport),
            }
        };
        if data.len() > limit {
            return Err(Error::Invalid);
        }
        let response = Frame::decode(&data)?;
        if response.id != id || response.group != self.group {
            return Err(Error::Invalid);
        }
        let mut fields = Fields::decode(&response.body)?;
        match response.kind.as_str() {
            "error" => Err(match diag(fields.text(1)?).as_str() {
                "access_denied" => Error::Denied,
                "name_unavailable" => Error::NameUnavailable,
                "invalid_name" => Error::InvalidName,
                "storage_unavailable" => Error::StorageUnavailable,
                "busy" => Error::Busy,
                "id_conflict" => Error::Conflict,
                "stale_revision" => Error::Stale,
                "readers_changed" => Error::ReadersChanged,
                "limit" => Error::Limit,
                "pairing_failed" => Error::Pairing,
                "update_required" => Error::UpdateRequired,
                "reset_required" => Error::ResetRequired,
                "invalid_request" => Error::Request,
                "gone" => Error::Gone,
                code => match account_code(code) {
                    Some(code) if self.named => Error::Account(code),
                    Some(_) => Error::Denied,
                    None => Error::Invalid,
                },
            }),
            kind if kind == expected => Ok(fields),
            _ => Err(Error::Invalid),
        }
    }

    /// What the server sends next. That it closed the connection is no sign
    /// that it is still there: a sign-in then tells why.
    async fn next(&mut self) -> Result<Message> {
        match self.socket.next().await {
            Some(Ok(Message::Close(_)) | Err(_)) | None => Err(Error::Transport),
            Some(Ok(message)) => {
                self.unheard = false;
                self.heard = Heard::now();
                Ok(message)
            }
        }
    }

    /// Whether another request may go on this connection: every answer came,
    /// and none was an error. A request dropped halfway still owes one.
    pub(crate) fn settled(&self) -> bool {
        self.owed == 0 && !self.ended
    }

    /// Whether a new connection would offer the server the same names. False
    /// after the host declared another one, and for a server that did not
    /// take them all.
    pub(crate) fn offers_all(&self) -> bool {
        self.names == Some(names::order())
    }

    /// Taken for a new request. False when the server has closed it by now:
    /// this computer slept, so its ping never went out.
    pub(crate) fn taken(&mut self) -> bool {
        self.ahead.clear();
        self.unheard = true;
        self.heard.ago() < IDLE
    }

    /// Whether this was taken from [`crate::Kept`] and never heard since.
    pub(crate) fn unheard(&self) -> bool {
        self.unheard
    }

    /// Ask on a connection that may be lost: the ping before the request is
    /// answered at once, however long the answer itself takes.
    pub(crate) async fn ask_unheard(&mut self, kind: &str, body: Vec<u8>) -> Result<Fields> {
        // Questions sent ahead have one before them already.
        if self.ahead.is_empty() {
            self.ping_first().await?;
        }
        self.ask(kind, body).await
    }

    async fn ping_first(&mut self) -> Result<()> {
        let ping = self.socket.feed(Message::Ping(Default::default()));
        ping.await.map_err(|_| {
            self.ended = true;
            Error::Transport
        })
    }

    /// Send reads together, each a request of its own. [`Self::ask`] finds
    /// the answers. One that is sent and not used yet is not sent again. A
    /// failure shows when the answer is asked for.
    pub(crate) async fn ask_ahead(&mut self, mut questions: Vec<(&'static str, Vec<u8>)>) {
        for sent in &self.ahead {
            let same = |(kind, body): &(_, _)| *kind == sent.kind && *body == sent.body;
            if let Some(at) = questions.iter().position(same) {
                questions.remove(at);
            }
        }
        let sending = timeout(TIMEOUT, async {
            if self.unheard && self.ahead.is_empty() {
                self.ping_first().await?;
            }
            for (kind, body) in questions {
                let id = random()?;
                let request = self.request(kind, id, body.clone())?;
                let answer = None;
                self.ahead.push(Sent {
                    kind,
                    body,
                    id,
                    answer,
                });
                self.owed += 1;
                let fed = self.socket.feed(request).await;
                fed.map_err(|_| Error::Transport)?;
            }
            self.socket.flush().await.map_err(|_| Error::Transport)
        });
        self.ended |= !matches!(sending.await, Ok(Ok(())));
    }

    /// The answer to one read, sent now or ahead.
    pub(crate) async fn ask(&mut self, kind: &str, body: Vec<u8>) -> Result<Fields> {
        let same = |a: &Sent| a.kind == kind && a.body == body;
        let Some(at) = self.ahead.iter().position(same) else {
            return self.exchange(kind, body, "ok").await;
        };
        self.hear_first(at + 1).await?;
        self.ahead.remove(at).answer.ok_or(Error::Invalid)
    }

    /// Read every answer to what was sent ahead.
    pub(crate) async fn hear_ahead(&mut self) -> Result<()> {
        self.hear_first(self.ahead.len()).await
    }

    async fn hear_first(&mut self, n: usize) -> Result<()> {
        for at in 0..n {
            let Sent { kind, id, .. } = self.ahead[at];
            if self.ahead[at].answer.is_none() {
                let limit = Frame::reply_limit(kind);
                self.ahead[at].answer = Some(self.read_bounded(id, "ok", limit).await?);
            }
        }
        Ok(())
    }

    /// No answer to what was sent ahead is used any more: one of them was of
    /// another version. They still come, and are read past.
    pub(crate) fn drop_ahead(&mut self) {
        self.ahead.retain(|a| a.answer.is_none());
        self.ahead.iter_mut().for_each(|a| a.kind = "");
    }

    /// The questions sent ahead, to send on another connection.
    pub(crate) fn take_ahead(&mut self) -> Vec<(&'static str, Vec<u8>)> {
        self.ahead.drain(..).map(|a| (a.kind, a.body)).collect()
    }

    /// Hear the server before something that must not be sent twice, unless
    /// it was heard just now.
    pub(crate) async fn prove(&mut self) -> Result<()> {
        if self.heard.ago() < RECENT {
            self.unheard = false;
        }
        if !self.unheard {
            return Ok(());
        }
        let heard = async {
            self.push(Message::Ping(Default::default())).await?;
            let next = timeout(PROOF, self.next()).await;
            match next.map_err(|_| Error::Transport)?? {
                Message::Ping(_) | Message::Pong(_) => Ok(()),
                _ => Err(Error::Transport),
            }
        }
        .await;
        self.ended |= heard.is_err();
        heard
    }

    /// Hold the connection open between requests. Ends when it is lost: the
    /// server closed it, or left a ping without an answer. May be dropped and
    /// called again at any point.
    pub(crate) async fn idle(&mut self) {
        loop {
            // Quiet for a while, then a ping that must be answered.
            if let Ok(message) = timeout(KEEPALIVE, self.next()).await {
                match message {
                    Ok(Message::Ping(_) | Message::Pong(_)) => continue,
                    _ => return,
                }
            }
            if self.push(Message::Ping(Default::default())).await.is_err() {
                return;
            }
            match timeout(TIMEOUT, self.next()).await {
                Ok(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                _ => return,
            }
        }
    }

    /// Wait without a time limit for the next pushed event on a subscription,
    /// sending WebSocket pings while quiet so proxies do not drop idle watches.
    pub async fn event(&mut self, id: Id) -> Result<Fields> {
        recv_event(&mut self.socket, self.group, id, KEEPALIVE).await
    }

    /// Read the next frame on a subscribed socket while waiting for a `reauth`
    /// reply (`reauth_id`). Returns either an event frame or the reply fields.
    pub async fn event_or_reply(&mut self, sub_id: Id, reauth_id: Id) -> Result<LiveFrame> {
        recv_event_or_reply(
            &mut self.socket,
            self.group,
            sub_id,
            Some(reauth_id),
            TIMEOUT,
        )
        .await
    }

    pub async fn exchange(&mut self, kind: &str, body: Vec<u8>, expected: &str) -> Result<Fields> {
        let id = random()?;
        self.write(kind, id, body).await?;
        self.read_bounded(id, expected, Frame::reply_limit(kind))
            .await
    }
}

pub(crate) enum LiveFrame {
    Event(Fields),
    Reply(Fields),
}

async fn recv_event<S>(
    socket: &mut WebSocketStream<S>,
    group: Option<Id>,
    id: Id,
    keepalive: Duration,
) -> Result<Fields>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    match recv_event_or_reply(socket, group, id, None, keepalive).await? {
        LiveFrame::Event(f) => Ok(f),
        LiveFrame::Reply(_) => Err(Error::Invalid),
    }
}

async fn recv_event_or_reply<S>(
    socket: &mut WebSocketStream<S>,
    group: Option<Id>,
    id: Id,
    reply_id: Option<Id>,
    keepalive: Duration,
) -> Result<LiveFrame>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let deadline = reply_id.map(|_| tokio::time::Instant::now() + keepalive);
    let ping = tokio::time::sleep(keepalive);
    tokio::pin!(ping);
    loop {
        let data = tokio::select! {
            () = &mut ping => {
                if deadline.is_some() {
                    return Err(Error::Transport);
                }
                timeout(TIMEOUT, socket.send(Message::Ping(Default::default())))
                    .await
                    .map_err(|_| Error::Transport)?
                    .map_err(|_| Error::Transport)?;
                ping.as_mut().reset(tokio::time::Instant::now() + keepalive);
                continue;
            }
            msg = socket.next() => match msg {
                Some(Ok(Message::Binary(data))) => data,
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                    if deadline.is_none() {
                        ping.as_mut().reset(tokio::time::Instant::now() + keepalive);
                    }
                    continue;
                }
                Some(Ok(Message::Close(Some(close)))) => {
                    return Err(match close.code {
                        CloseCode::Policy if close.reason == "update_required" => {
                            Error::UpdateRequired
                        }
                        CloseCode::Policy if close.reason == "reset_required" => {
                            Error::ResetRequired
                        }
                        CloseCode::Policy => Error::Denied,
                        _ => Error::Transport,
                    })
                }
                _ => return Err(Error::Transport),
            },
        };
        let frame = Frame::decode(&data)?;
        if frame.group != group {
            return Err(Error::Invalid);
        }
        if frame.id == id && frame.kind == "event" {
            return Ok(LiveFrame::Event(Fields::decode(&frame.body)?));
        }
        if reply_id == Some(frame.id) {
            let mut fields = Fields::decode(&frame.body)?;
            return match frame.kind.as_str() {
                "ok" => Ok(LiveFrame::Reply(fields)),
                "error" => Err(match diag(fields.text(1)?).as_str() {
                    "access_denied" => Error::Denied,
                    "name_unavailable" => Error::NameUnavailable,
                    "invalid_name" => Error::InvalidName,
                    "storage_unavailable" => Error::StorageUnavailable,
                    "busy" => Error::Busy,
                    "id_conflict" => Error::Conflict,
                    "stale_revision" => Error::Stale,
                    "readers_changed" => Error::ReadersChanged,
                    "limit" => Error::Limit,
                    "pairing_failed" => Error::Pairing,
                    "update_required" => Error::UpdateRequired,
                    code => account_code(code).map_or(Error::Invalid, |_| Error::Denied),
                }),
                _ => Err(Error::Invalid),
            };
        }
        return Err(Error::Invalid);
    }
}

/// A login only a server that echoes `account-devices` takes.
fn account_login(login: &Login) -> bool {
    matches!(
        login,
        Login::TicketChallenge { .. }
            | Login::DeviceTicket(_)
            | Login::AccountOpen(_)
            | Login::RevokeStatement(_)
    )
}

/// The account-device refusals a server names, as their own codes.
pub(crate) fn account_code(code: &str) -> Option<&'static str> {
    spaces_core::wire::account::CODES
        .iter()
        .find(|c| **c == code)
        .copied()
}

/// Whether a `challenge` field 2 echo names `name`.
fn echoes(features: &Option<spaces_core::wire::Value>, name: &str) -> bool {
    matches!(
        features,
        Some(Array(names)) if names.iter().any(|n| matches!(n, Text(s) if s == name))
    )
}

/// The feature names declared in `hello` field 3, and how many a server
/// gets: all of them in its one `hello`. A server from before
/// `hello-names-v1` refuses more than [`OLD_HELLO_NAMES`] and then gets the
/// first of them, all of [`ORDER`]. It is remembered for a while
/// ([`super::legacy`]) and asked with those at once.
pub(crate) mod names {
    use crate::Result;
    use spaces_core::wire::{self, OLD_HELLO_NAMES};

    /// Every name this client declares, in the order the first `hello` of a
    /// connection carries them. The first ten were declared before
    /// `hello-names-v1`. A new name joins the end, after these in this order
    /// (docs/groups-wire-caps.md section 3): `unbounded-v1`,
    /// `device-request-pages`, the watch-changes feature, `files-v1`,
    /// `reactions-v1`, `account-devices`, then the names an old server never
    /// gets ([`ORDER_ALL`]): `parts-v1`, `long-names-v1` (only for
    /// a host that opted in, [`ORDER_LONG_NAMES`]), `sealed-unbounded-v1`,
    /// `sealed-long-v1`. This first list stays within [`OLD_HELLO_NAMES`], so
    /// today's names reach an old server unchanged.
    pub(crate) const ORDER: &[&str] = &[
        wire::FEATURE_RETENTION_FLOOR,
        wire::FEATURE_LIVE_ANNOTATIONS,
        wire::FEATURE_DEVICE_ADDED_AT,
        wire::FEATURE_READ_SYNC,
        wire::FEATURE_INACTIVE_BOTS,
        wire::FEATURE_LIVE_REAUTH,
        wire::FEATURE_WATCH_RESUME,
        wire::FEATURE_ROLES,
        wire::FEATURE_PRIVATE,
        wire::FEATURE_PERSONAL,
        wire::FEATURE_UNBOUNDED,
        wire::FEATURE_DEVICE_REQUEST_PAGES,
        wire::FEATURE_WATCH_CHANGES,
        wire::FEATURE_FILES,
        wire::reactions::FEATURE_REACTIONS,
        wire::account::FEATURE_ACCOUNT_DEVICES,
    ];

    // A server that takes [`OLD_HELLO_NAMES`] names gets all of [`ORDER`], so
    // none of the first names is ever left out for an old server.
    const _: () = assert!(ORDER.len() == OLD_HELLO_NAMES && ORDER_ALL.len() == ORDER.len() + 1);

    /// [`ORDER`] and `parts-v1` (Stage L long bodies): the names a server
    /// with `hello-names-v1` gets. A server older than that predates files, so
    /// it has no long bodies to lose.
    pub(crate) const ORDER_ALL: &[&str] = &[
        wire::FEATURE_RETENTION_FLOOR,
        wire::FEATURE_LIVE_ANNOTATIONS,
        wire::FEATURE_DEVICE_ADDED_AT,
        wire::FEATURE_READ_SYNC,
        wire::FEATURE_INACTIVE_BOTS,
        wire::FEATURE_LIVE_REAUTH,
        wire::FEATURE_WATCH_RESUME,
        wire::FEATURE_ROLES,
        wire::FEATURE_PRIVATE,
        wire::FEATURE_PERSONAL,
        wire::FEATURE_UNBOUNDED,
        wire::FEATURE_DEVICE_REQUEST_PAGES,
        wire::FEATURE_WATCH_CHANGES,
        wire::FEATURE_FILES,
        wire::reactions::FEATURE_REACTIONS,
        wire::account::FEATURE_ACCOUNT_DEVICES,
        wire::FEATURE_PARTS,
    ];

    /// [`ORDER_ALL`] and `long-names-v1`, for a host that reads long names.
    pub(crate) const ORDER_LONG_NAMES: &[&str] = &[
        wire::FEATURE_RETENTION_FLOOR,
        wire::FEATURE_LIVE_ANNOTATIONS,
        wire::FEATURE_DEVICE_ADDED_AT,
        wire::FEATURE_READ_SYNC,
        wire::FEATURE_INACTIVE_BOTS,
        wire::FEATURE_LIVE_REAUTH,
        wire::FEATURE_WATCH_RESUME,
        wire::FEATURE_ROLES,
        wire::FEATURE_PRIVATE,
        wire::FEATURE_PERSONAL,
        wire::FEATURE_UNBOUNDED,
        wire::FEATURE_DEVICE_REQUEST_PAGES,
        wire::FEATURE_WATCH_CHANGES,
        wire::FEATURE_FILES,
        wire::reactions::FEATURE_REACTIONS,
        wire::account::FEATURE_ACCOUNT_DEVICES,
        wire::FEATURE_PARTS,
        wire::FEATURE_LONG_NAMES,
    ];

    /// [`ORDER_ALL`] and `sealed-unbounded-v1`, for a host that reads sealed
    /// content past the old count caps.
    pub(crate) const ORDER_SEALED: &[&str] = &[
        wire::FEATURE_RETENTION_FLOOR,
        wire::FEATURE_LIVE_ANNOTATIONS,
        wire::FEATURE_DEVICE_ADDED_AT,
        wire::FEATURE_READ_SYNC,
        wire::FEATURE_INACTIVE_BOTS,
        wire::FEATURE_LIVE_REAUTH,
        wire::FEATURE_WATCH_RESUME,
        wire::FEATURE_ROLES,
        wire::FEATURE_PRIVATE,
        wire::FEATURE_PERSONAL,
        wire::FEATURE_UNBOUNDED,
        wire::FEATURE_DEVICE_REQUEST_PAGES,
        wire::FEATURE_WATCH_CHANGES,
        wire::FEATURE_FILES,
        wire::reactions::FEATURE_REACTIONS,
        wire::account::FEATURE_ACCOUNT_DEVICES,
        wire::FEATURE_PARTS,
        wire::private::SEALED_UNBOUNDED,
    ];

    /// [`ORDER_LONG_NAMES`] and `sealed-unbounded-v1`.
    pub(crate) const ORDER_LONG_SEALED: &[&str] = &[
        wire::FEATURE_RETENTION_FLOOR,
        wire::FEATURE_LIVE_ANNOTATIONS,
        wire::FEATURE_DEVICE_ADDED_AT,
        wire::FEATURE_READ_SYNC,
        wire::FEATURE_INACTIVE_BOTS,
        wire::FEATURE_LIVE_REAUTH,
        wire::FEATURE_WATCH_RESUME,
        wire::FEATURE_ROLES,
        wire::FEATURE_PRIVATE,
        wire::FEATURE_PERSONAL,
        wire::FEATURE_UNBOUNDED,
        wire::FEATURE_DEVICE_REQUEST_PAGES,
        wire::FEATURE_WATCH_CHANGES,
        wire::FEATURE_FILES,
        wire::reactions::FEATURE_REACTIONS,
        wire::account::FEATURE_ACCOUNT_DEVICES,
        wire::FEATURE_PARTS,
        wire::FEATURE_LONG_NAMES,
        wire::private::SEALED_UNBOUNDED,
    ];

    /// Set once this process's host reads long names (`declare_long_names`).
    static LONG_NAMES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    /// Set once this process's host reads sealed content past the old caps
    /// (`declare_sealed_unbounded`).
    static SEALED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    pub(crate) fn declare_long_names() {
        LONG_NAMES.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn declare_sealed_unbounded() {
        SEALED.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(feature = "test-hooks")]
    thread_local! {
        static TEST_ORDER: std::cell::Cell<Option<&'static [&'static str]>> =
            const { std::cell::Cell::new(None) };
    }

    /// Tests only (feature `test-hooks`): declare `order` instead of
    /// [`ORDER`] on this thread.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn set_test_order(order: Option<&'static [&'static str]>) {
        TEST_ORDER.set(order);
    }

    /// The names this connection declares: [`ORDER_ALL`], with
    /// `long-names-v1` once the host reads long names and
    /// `sealed-unbounded-v1` once it reads sealed content past the old caps.
    /// Each begins with [`ORDER`], all an old server gets.
    pub(crate) fn order() -> &'static [&'static str] {
        #[cfg(feature = "test-hooks")]
        if let Some(order) = TEST_ORDER.get() {
            return order;
        }
        chosen(
            LONG_NAMES.load(std::sync::atomic::Ordering::Relaxed),
            SEALED.load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    pub(crate) fn chosen(long_names: bool, sealed: bool) -> &'static [&'static str] {
        match (long_names, sealed) {
            (false, false) => ORDER_ALL,
            (true, false) => ORDER_LONG_NAMES,
            (false, true) => ORDER_SEALED,
            (true, true) => ORDER_LONG_SEALED,
        }
    }

    /// A `hello` answered with a verified challenge.
    pub(crate) struct Answer<T> {
        pub(crate) value: T,
        /// The challenge echoed `hello-names-v1`.
        pub(crate) wide: bool,
    }

    pub(crate) struct Negotiated<T> {
        pub(crate) value: T,
        /// The names the answered `hello` carried; `None` when it carried no
        /// field 3.
        pub(crate) sent: Option<&'static [&'static str]>,
        /// The challenge echoed `hello-names-v1`.
        pub(crate) wide: bool,
    }

    /// Say `hello` for one connection: with all of `order`; if that is refused,
    /// with the first [`OLD_HELLO_NAMES`]; and if that is refused too (a server
    /// from before feature names), with no field 3. A server known to take
    /// `few` names gets the second at once, and without `declare` the last.
    pub(crate) async fn negotiate<T, F>(
        order: &'static [&'static str],
        declare: bool,
        few: bool,
        mut hello: impl FnMut(Option<&'static [&'static str]>) -> F,
    ) -> Result<Negotiated<T>>
    where
        F: std::future::Future<Output = Result<Answer<T>>>,
    {
        let first = &order[..order.len().min(OLD_HELLO_NAMES)];
        let all = (!few && first.len() < order.len()).then_some(order);
        for names in all.into_iter().chain([first]).filter(|_| declare) {
            match hello(Some(names)).await {
                Ok(a) => {
                    return Ok(Negotiated {
                        value: a.value,
                        sent: Some(names),
                        wide: a.wide,
                    })
                }
                Err(crate::Error::Denied) => {}
                Err(e) => return Err(e),
            }
        }
        let a = hello(None).await?;
        Ok(Negotiated {
            value: a.value,
            sent: None,
            wide: a.wide,
        })
    }
}

/// Servers, by address and signing key, that refused hello feature
/// declarations, or more than [`names::ORDER`] of them, and then verified
/// without. Sessions leave out what they refused until the probe interval
/// passes, so a server upgraded in place regains features.
pub(crate) mod legacy {
    use crate::{Address, Endpoint};
    use spaces_core::PublicKey;
    use std::{
        sync::{
            atomic::{AtomicU64, Ordering::Relaxed},
            Mutex,
        },
        time::{Duration, Instant},
    };

    #[derive(PartialEq)]
    pub(crate) struct Server(Address, PublicKey);
    impl Server {
        pub(crate) fn of(endpoint: &Endpoint) -> Self {
            Self(endpoint.address.clone(), endpoint.server)
        }
    }

    /// The names an older server takes.
    #[derive(Clone, Copy, PartialEq)]
    pub(crate) enum Takes {
        None,
        /// As many as [`spaces_core::wire::OLD_HELLO_NAMES`].
        Few,
    }

    static SERVERS: Mutex<Vec<(Server, Takes, Instant)>> = Mutex::new(Vec::new());
    static INTERVAL_MS: AtomicU64 = AtomicU64::new(10 * 60 * 1000);

    pub(crate) fn set_interval(interval: Duration) {
        INTERVAL_MS.store(
            u64::try_from(interval.as_millis()).unwrap_or(u64::MAX),
            Relaxed,
        );
    }

    fn fresh(at: Instant) -> bool {
        at.elapsed() < Duration::from_millis(INTERVAL_MS.load(Relaxed))
    }

    fn takes(server: &Server) -> Option<Takes> {
        let mut servers = SERVERS.lock().unwrap_or_else(|e| e.into_inner());
        servers.retain(|(.., at)| fresh(*at));
        let found = servers.iter().find(|(s, ..)| s == server);
        found.map(|(_, takes, _)| *takes)
    }

    pub(crate) fn is_legacy(server: &Server) -> bool {
        takes(server) == Some(Takes::None)
    }

    pub(crate) fn takes_few(server: &Server) -> bool {
        takes(server) == Some(Takes::Few)
    }

    pub(crate) fn remember(server: Server, takes: Takes) {
        let mut servers = SERVERS.lock().unwrap_or_else(|e| e.into_inner());
        servers.retain(|(s, _, at)| fresh(*at) && *s != server);
        if servers.len() < 256 {
            servers.push((server, takes, Instant::now()));
        }
    }
}

/// Debug builds only, and only with `MOUSSE_SPACES_DIAG` set: name each
/// server error code on stderr, as codes this client does not know all read
/// as `Invalid`.
fn diag(code: String) -> String {
    #[cfg(debug_assertions)]
    if std::env::var_os("MOUSSE_SPACES_DIAG").is_some() {
        eprintln!("mousse-spaces diag: server error {code}");
    }
    code
}

#[cfg(test)]
mod tests {
    /// A computer that slept: its clock for waiting may have stood still, the
    /// time of day did not. And one whose time of day was set back.
    #[test]
    fn a_connection_unheard_through_a_sleep_is_not_used() {
        use super::{Duration, Heard, Instant, SystemTime, IDLE};
        let minute = Duration::from_secs(60);
        assert!(Heard::now().ago() < IDLE);
        assert!(Heard(Instant::now(), SystemTime::now() - minute).ago() > IDLE);
        assert!(Heard(Instant::now(), SystemTime::now() + minute).ago() < IDLE);
    }

    /// Each account-device refusal a server names stays that code; any other
    /// unknown code is still an invalid answer.
    #[test]
    fn account_codes_keep_their_names() {
        for code in spaces_core::wire::account::CODES {
            assert_eq!(super::account_code(code), Some(*code));
        }
        assert_eq!(super::account_code("something_else"), None);
    }

    /// The account-device logins go only to a server that serves them.
    #[test]
    fn account_logins_are_recognized() {
        use spaces_core::wire::Login;
        assert!(super::account_login(&Login::TicketChallenge {
            member: [1; 16],
            ticket: [2; 16],
        }));
        assert!(!super::account_login(&Login::Open));
    }

    use super::*;
    use tokio::net::TcpListener;
    use tokio_tungstenite::{accept_async, client_async};

    fn at(ip: &str) -> SocketAddr {
        SocketAddr::new(ip.parse().unwrap(), 8443)
    }

    /// A server trusted by host name is reached only where the link
    /// address rules allow, and on a private address only if it was
    /// reviewed there.
    #[test]
    fn a_trusted_name_reaches_only_the_addresses_the_rules_allow() {
        let host = "spaces.example.com";
        for blocked in ["127.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1"] {
            assert!(
                matches!(
                    allowed(host, 8443, true, vec![at(blocked)]),
                    Err(Error::Blocked)
                ),
                "{blocked}"
            );
        }
        assert!(matches!(
            allowed(host, 8443, true, vec![]),
            Err(Error::Blocked)
        ));
        // An allowed address is kept and a blocked one beside it dropped.
        assert_eq!(
            allowed(
                host,
                8443,
                false,
                vec![at("127.0.0.1"), at("93.184.216.34")]
            )
            .unwrap(),
            vec![at("93.184.216.34")]
        );
        // Reviewed public: a private address is not reached. Reviewed private: it is.
        assert!(matches!(
            allowed(host, 8443, false, vec![at("192.168.1.10")]),
            Err(Error::Blocked)
        ));
        assert_eq!(
            allowed(host, 8443, true, vec![at("192.168.1.10")]).unwrap(),
            vec![at("192.168.1.10")]
        );
        // The default port is named the way origins name it.
        assert!(allowed(
            host,
            443,
            false,
            vec![SocketAddr::new("93.184.216.34".parse().unwrap(), 443)]
        )
        .is_ok());
    }

    /// How a fake server answers `hello`.
    #[derive(Clone, Copy)]
    enum Fake {
        /// Refuses field 3 entirely.
        BeforeNames,
        /// Takes at most 16 names and does not echo `hello-names-v1`.
        Old,
        /// Takes any number and echoes `hello-names-v1`.
        New,
        /// Refuses more than 16 names this once, though it echoes
        /// `hello-names-v1`.
        Refuses,
    }

    /// Negotiate one connection with `fake`, returning each `hello`'s name
    /// count (`None`: no field 3) and the outcome. The value is the index of
    /// the `hello` whose answer is used. `few`: the server is remembered to
    /// take only the first names.
    async fn negotiate_with(
        order: &'static [&'static str],
        fake: Fake,
        few: bool,
    ) -> (Vec<Option<usize>>, names::Negotiated<usize>) {
        let mut hellos = Vec::new();
        let out = names::negotiate(order, true, few, |names: Option<&[&str]>| {
            hellos.push(names.map(<[_]>::len));
            let n = names.map_or(0, <[_]>::len);
            let (takes, echo) = match fake {
                Fake::BeforeNames => (names.is_none(), false),
                Fake::Old => (n <= 16, false),
                Fake::New => (true, true),
                Fake::Refuses => (n <= 16, true),
            };
            std::future::ready(if takes {
                Ok(names::Answer {
                    value: hellos.len() - 1,
                    wide: echo,
                })
            } else {
                Err(Error::Denied)
            })
        })
        .await
        .unwrap();
        (hellos, out)
    }

    const NAMES: [&str; 19] = [
        "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q", "r",
        "s",
    ];
    const EIGHTEEN: &[&str] = NAMES.split_at(18).0;

    /// A server that takes every name gets them in one `hello`, one connection.
    #[tokio::test]
    async fn a_server_gets_every_name_in_one_hello() {
        for order in [&NAMES[..16], EIGHTEEN, &NAMES] {
            let (hellos, out) = negotiate_with(order, Fake::New, false).await;
            assert_eq!(hellos, [Some(order.len())]);
            assert_eq!((out.sent.unwrap(), out.value), (order, 0));
        }
    }

    /// A server that refuses them gets the first 16, and once remembered only
    /// those. One from before names gets a last `hello` without any.
    #[tokio::test]
    async fn an_older_server_gets_the_names_it_takes() {
        for fake in [Fake::Old, Fake::Refuses] {
            let (hellos, out) = negotiate_with(EIGHTEEN, fake, false).await;
            assert_eq!(hellos, [Some(18), Some(16)]);
            assert_eq!((out.sent.unwrap(), out.value), (&EIGHTEEN[..16], 1));
        }
        let (hellos, out) = negotiate_with(EIGHTEEN, Fake::Old, true).await;
        assert_eq!(hellos, [Some(16)]);
        assert_eq!(out.sent.unwrap(), &EIGHTEEN[..16]);
        let (hellos, out) = negotiate_with(EIGHTEEN, Fake::BeforeNames, false).await;
        assert_eq!(hellos, [Some(18), Some(16), None]);
        assert!(out.sent.is_none());
        // Sixteen or fewer: never the same `hello` twice.
        let (hellos, _) = negotiate_with(names::ORDER, Fake::BeforeNames, false).await;
        assert_eq!(hellos, [Some(names::ORDER.len()), None]);
    }

    /// `long-names-v1` is [`names::ORDER_ALL`] plus one name at the end, past
    /// the 16 an old server takes. Such a server has no long names to offer,
    /// so it loses nothing.
    #[test]
    fn long_names_only_add_one_name_at_the_end() {
        let (last, rest) = names::ORDER_LONG_NAMES.split_last().unwrap();
        assert_eq!(*last, spaces_core::wire::FEATURE_LONG_NAMES);
        assert_eq!(rest, names::ORDER_ALL);
        let (parts, base) = names::ORDER_ALL.split_last().unwrap();
        assert_eq!(*parts, spaces_core::wire::FEATURE_PARTS);
        assert_eq!(base, names::ORDER);
        assert!(!names::ORDER.contains(last));
        assert!(names::ORDER.len() <= spaces_core::wire::OLD_HELLO_NAMES);
        assert_eq!(
            &names::ORDER_LONG_NAMES[..spaces_core::wire::OLD_HELLO_NAMES],
            names::ORDER
        );
        assert_eq!(names::chosen(false, false), names::ORDER_ALL);
        assert_eq!(names::chosen(true, false), names::ORDER_LONG_NAMES);
    }

    /// `sealed-unbounded-v1` is the last name of either list, after
    /// `long-names-v1` when both are declared, and never in
    /// [`names::ORDER`].
    #[test]
    fn sealed_unbounded_adds_one_name_at_the_very_end() {
        let sealed = spaces_core::wire::private::SEALED_UNBOUNDED;
        for (list, base) in [
            (names::ORDER_SEALED, names::ORDER_ALL),
            (names::ORDER_LONG_SEALED, names::ORDER_LONG_NAMES),
        ] {
            let (last, rest) = list.split_last().unwrap();
            assert_eq!((*last, rest), (sealed, base));
        }
        assert!(!names::ORDER.contains(&sealed));
        assert_eq!(names::chosen(false, true), names::ORDER_SEALED);
        assert_eq!(names::chosen(true, true), names::ORDER_LONG_SEALED);
    }

    #[tokio::test]
    async fn small_frames_are_sent_at_once() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = dial(listener.local_addr().unwrap()).await.unwrap();
        assert!(stream.nodelay().unwrap());
    }

    #[tokio::test]
    async fn idle_event_socket_sends_ping_and_delivers_event() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let group = Some([1u8; 16]);
        let id = [2u8; 16];

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            let msg = timeout(Duration::from_millis(500), ws.next())
                .await
                .expect("client must send a WebSocket ping while idle")
                .expect("stream open")
                .expect("valid frame");
            assert!(
                matches!(msg, Message::Ping(_)),
                "expected Ping frame, got {msg:?}"
            );
            let event = Frame {
                id,
                group,
                kind: "event".into(),
                body: pack(vec![(1, Text("ok".into()))]),
            }
            .encode();
            ws.send(Message::Binary(event.into())).await.unwrap();
            // Keep socket open briefly so client finishes reading the event.
            let _ = ws.next().await;
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut ws, _) = client_async(format!("ws://{addr}/"), tcp).await.unwrap();
        let mut fields = recv_event(&mut ws, group, id, Duration::from_millis(50))
            .await
            .unwrap();
        assert_eq!(fields.text(1).unwrap(), "ok");
        drop(ws);
        server.await.unwrap();
    }
}
