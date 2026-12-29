use crate::{locator, now, random, Address, Endpoint, Error, Reach, Result, SoftwareKey, Trust};
use futures_util::{SinkExt, StreamExt};
use sha2::{Digest, Sha256};
use spaces_core::{
    wire::{
        bytes, pack, Challenge, Fields, Frame, Login, Value::*, CONTROL, FRAME, PATH, PROTOCOL,
    },
    Id,
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{lookup_host, TcpStream},
    time::timeout,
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
    tungstenite::{client::IntoClientRequest, protocol::WebSocketConfig, Message},
    WebSocketStream,
};

/// Keep idle subscribed sockets alive across proxies (e.g. Cloudflare's ~100 s idle timeout).
const KEEPALIVE: Duration = Duration::from_secs(25);
const TIMEOUT: Duration = Duration::from_secs(10);
type Socket = WebSocketStream<TlsStream<TcpStream>>;
pub(crate) struct Transport {
    socket: Socket,
    group: Option<Id>,
    pub(crate) server_read_sync: bool,
    /// The server serves rosters of any size.
    pub(crate) large_rosters: bool,
    /// The server takes a large signed command in parts.
    pub(crate) large_commands: bool,
    pub(crate) server_live_reauth: bool,
    pub(crate) server_watch_resume: bool,
    /// The server keeps roles and answer rights (`roles-v1`).
    pub(crate) server_roles: bool,
    /// The server keeps sealed private conversations (`private-v0`).
    pub(crate) server_private: bool,
    /// The server echoed `owner-stream-v0` (with private, gate open).
    pub(crate) server_owner_stream: bool,
    /// PENDING architecture review (D7): the server records a bot's signed
    /// kind (`personal-v0`).
    pub(crate) server_personal: bool,
    /// The server keeps files in channel messages (`files-v1`).
    pub(crate) server_files: bool,
    /// The server keeps reactions and sends their live event (`reactions-v1`).
    pub(crate) server_reactions: bool,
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

/// TCP, pinned TLS and the WebSocket upgrade to one address of `endpoint`.
async fn setup(
    addr: SocketAddr,
    endpoint: &Endpoint,
    name: ServerName<'static>,
    connector: TlsConnector,
    pinned: Option<[u8; 32]>,
) -> Result<Socket> {
    let stream = TcpStream::connect(addr)
        .await
        .map_err(|_| Error::Transport)?;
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

    /// A connection with no Group, for the creator code exchange.
    pub(crate) async fn connect_only(endpoint: &Endpoint) -> Result<Self> {
        let socket = timeout(TIMEOUT, connect(endpoint))
            .await
            .map_err(|_| Error::Transport)??;
        Ok(Self {
            socket,
            group: None,
            server_read_sync: false,
            large_rosters: false,
            large_commands: false,
            server_live_reauth: false,
            server_watch_resume: false,
            server_roles: false,
            server_private: false,
            server_owner_stream: false,
            server_personal: false,
            server_files: false,
            server_reactions: false,
            features_asked: false,
        })
    }

    /// Connect and send `hello`, declaring optional features when asked.
    pub(crate) async fn hello(
        endpoint: &Endpoint,
        client: [u8; 32],
        declare: bool,
    ) -> Result<(Self, Fields)> {
        Self::hello_via(endpoint, client, declare, None).await
    }

    /// `hello`, dialing exactly `dial` when given (see `connect_via`).
    pub(crate) async fn hello_via(
        endpoint: &Endpoint,
        client: [u8; 32],
        declare: bool,
        dial: Option<&[SocketAddr]>,
    ) -> Result<(Self, Fields)> {
        let socket = timeout(TIMEOUT, connect_via(endpoint, dial))
            .await
            .map_err(|_| Error::Transport)??;
        let mut t = Self {
            socket,
            group: None,
            server_read_sync: false,
            large_rosters: false,
            large_commands: false,
            server_live_reauth: false,
            server_watch_resume: false,
            server_roles: false,
            server_private: false,
            server_owner_stream: false,
            server_personal: false,
            server_files: false,
            server_reactions: false,
            features_asked: false,
        };
        let mut hello = vec![(1, bytes(&client)), (2, Array(vec![Uint(1)]))];
        if declare {
            hello.push((
                3,
                Array(vec![
                    Text(spaces_core::wire::FEATURE_RETENTION_FLOOR.into()),
                    Text(spaces_core::wire::FEATURE_LIVE_ANNOTATIONS.into()),
                    Text(spaces_core::wire::FEATURE_DEVICE_ADDED_AT.into()),
                    Text(spaces_core::wire::FEATURE_READ_SYNC.into()),
                    Text(spaces_core::wire::FEATURE_INACTIVE_BOTS.into()),
                    Text(spaces_core::wire::FEATURE_LIVE_REAUTH.into()),
                    Text(spaces_core::wire::FEATURE_WATCH_RESUME.into()),
                    Text(spaces_core::wire::FEATURE_ROLES.into()),
                    Text(spaces_core::wire::FEATURE_PRIVATE.into()),
                    Text(spaces_core::wire::FEATURE_PERSONAL.into()),
                    // New names go after today's ten in the fixed order of
                    // "Hello names" (docs/groups-files-reactions.md, with #152):
                    // unbounded-v1, device-request-pages, watch-changes,
                    // long-body-v1, files-v1, reactions-v1, sealed-unbounded-v1,
                    // sealed-long-v1; at most 16 until the server echoes
                    // hello-names-v1 (#152 lane).
                    Text(spaces_core::wire::FEATURE_FILES.into()),
                    Text(spaces_core::wire::reactions::FEATURE_REACTIONS.into()),
                ]),
            ));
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
        // Boxed: the TLS connect future is large and debug builds on Windows
        // have small thread stacks.
        let mut fell_back = false;
        let (mut t, mut response) = match Box::pin(Self::hello(endpoint, client, declare)).await {
            // A server from before feature negotiation refuses hello field 3
            // with access_denied. Retry once without it.
            Err(Error::Denied) if declare => {
                fell_back = true;
                Box::pin(Self::hello(endpoint, client, false)).await?
            }
            other => other?,
        };
        let challenge = Challenge::verify(&response.bytes(1)?, endpoint.server, client, now()?)
            .map_err(|_| Error::Trust)?;
        let server_features = response.optional(2);
        let has_feature = |name: &str| {
            declare
                && matches!(
                    &server_features,
                    Some(Array(names)) if names.iter().any(|n| matches!(n, Text(s) if s == name))
                )
        };
        t.server_read_sync = has_feature(spaces_core::wire::FEATURE_READ_SYNC);
        t.server_live_reauth = has_feature(spaces_core::wire::FEATURE_LIVE_REAUTH);
        t.server_watch_resume = has_feature(spaces_core::wire::FEATURE_WATCH_RESUME);
        t.server_roles = has_feature(spaces_core::wire::FEATURE_ROLES);
        t.server_private = has_feature(spaces_core::wire::FEATURE_PRIVATE);
        t.server_owner_stream =
            t.server_private && has_feature(spaces_core::wire::owner::FEATURE_OWNER_STREAM);
        t.server_personal = has_feature(spaces_core::wire::FEATURE_PERSONAL);
        t.server_files = has_feature(spaces_core::wire::FEATURE_FILES);
        t.server_reactions = has_feature(spaces_core::wire::reactions::FEATURE_REACTIONS);
        // A known-legacy server, or one that refused the feature list, has no
        // private-v0: that is an answer too.
        t.features_asked = endpoint.declare_features;
        t.large_rosters = has_feature(spaces_core::wire::FEATURE_LARGE_ROSTERS);
        t.large_commands = has_feature(spaces_core::wire::FEATURE_LARGE_COMMANDS);
        t.group = group;
        let request = random()?;
        let body = proof(&login, &challenge, request)?;
        t.write(login.request_kind(), request, body).await?;
        let expected = if matches!(login, Login::Join { .. } | Login::ManagedJoin { .. }) {
            "pending"
        } else {
            "ok"
        };
        let response = t.read(request, expected).await?;
        // Only a fallback whose signed challenge and login both verified
        // marks the server as older, and only for a while.
        if fell_back {
            legacy::remember(server);
        }
        Ok((t, response))
    }

    pub async fn write(&mut self, kind: &str, id: Id, body: Vec<u8>) -> Result<()> {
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
        timeout(TIMEOUT, self.socket.send(Message::Binary(raw.into())))
            .await
            .map_err(|_| Error::Transport)?
            .map_err(|_| Error::Transport)
    }

    pub async fn read(&mut self, id: Id, expected: &str) -> Result<Fields> {
        self.read_bounded(id, expected, FRAME).await
    }

    async fn read_bounded(&mut self, id: Id, expected: &str, limit: usize) -> Result<Fields> {
        let Some(Ok(Message::Binary(data))) = timeout(TIMEOUT, self.socket.next())
            .await
            .map_err(|_| Error::Transport)?
        else {
            return Err(Error::Transport);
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
                _ => Error::Invalid,
            }),
            kind if kind == expected => Ok(fields),
            _ => Err(Error::Invalid),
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
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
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
                        CloseCode::Policy if close.reason == "update_required" => Error::UpdateRequired,
                        CloseCode::Policy if close.reason == "reset_required" => Error::ResetRequired,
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
                    _ => Error::Invalid,
                }),
                _ => Err(Error::Invalid),
            };
        }
        return Err(Error::Invalid);
    }
}

/// Servers, by address and signing key, that refused hello feature
/// declarations and then verified without them. Sessions skip the
/// declaration for them until the probe interval passes, so a server
/// upgraded in place regains features.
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

    static SERVERS: Mutex<Vec<(Server, Instant)>> = Mutex::new(Vec::new());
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

    pub(crate) fn is_legacy(server: &Server) -> bool {
        let mut servers = SERVERS.lock().unwrap_or_else(|e| e.into_inner());
        servers.retain(|(_, at)| fresh(*at));
        servers.iter().any(|(s, _)| s == server)
    }

    pub(crate) fn remember(server: Server) {
        let mut servers = SERVERS.lock().unwrap_or_else(|e| e.into_inner());
        servers.retain(|(s, at)| fresh(*at) && *s != server);
        if servers.len() < 256 {
            servers.push((server, Instant::now()));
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
