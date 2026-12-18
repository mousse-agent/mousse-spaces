use crate::{now, random, Address, Endpoint, Error, Result, SoftwareKey, Trust};
use futures_util::{SinkExt, StreamExt};
use sha2::{Digest, Sha256};
use spaces_core::{
    wire::{
        bytes, pack, Challenge, Fields, Frame, Login, Value::*, CONTROL, FRAME, PATH, PROTOCOL,
    },
    Id,
};
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpStream, time::timeout};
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

const TIMEOUT: Duration = Duration::from_secs(10);
type Socket = WebSocketStream<TlsStream<TcpStream>>;
pub(crate) struct Transport {
    socket: Socket,
    group: Option<Id>,
}

async fn connect(endpoint: &Endpoint) -> Result<Socket> {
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
    let pinned = match &endpoint.trust {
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
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|_| Error::Trust)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let stream = match &endpoint.address {
        Address::Socket(addr) => TcpStream::connect(addr).await,
        Address::Name { host, port } => TcpStream::connect((host.as_str(), *port)).await,
    }
    .map_err(|_| Error::Transport)?;
    let tls = TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
        .map_err(|_| Error::Trust)?;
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
        })
    }

    /// Connect and send `hello`, declaring optional features when asked.
    async fn hello(endpoint: &Endpoint, client: [u8; 32], declare: bool) -> Result<(Self, Fields)> {
        let socket = timeout(TIMEOUT, connect(endpoint))
            .await
            .map_err(|_| Error::Transport)??;
        let mut t = Self {
            socket,
            group: None,
        };
        let mut hello = vec![(1, bytes(&client)), (2, Array(vec![Uint(1)]))];
        if declare {
            hello.push((
                3,
                Array(vec![
                    Text(spaces_core::wire::FEATURE_RETENTION_FLOOR.into()),
                    Text(spaces_core::wire::FEATURE_LIVE_ANNOTATIONS.into()),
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
            "error" => Err(match fields.text(1)?.as_str() {
                "access_denied" => Error::Denied,
                "name_unavailable" => Error::NameUnavailable,
                "invalid_name" => Error::InvalidName,
                "storage_unavailable" => Error::StorageUnavailable,
                "busy" => Error::Busy,
                "id_conflict" => Error::Conflict,
                "stale_revision" => Error::Stale,
                "limit" => Error::Limit,
                "pairing_failed" => Error::Pairing,
                "update_required" => Error::UpdateRequired,
                _ => Error::Invalid,
            }),
            kind if kind == expected => Ok(fields),
            _ => Err(Error::Invalid),
        }
    }

    /// Wait without a time limit for the next pushed event on a subscription.
    pub async fn event(&mut self, id: Id) -> Result<Fields> {
        use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
        loop {
            let data = match self.socket.next().await {
                Some(Ok(Message::Binary(data))) => data,
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                Some(Ok(Message::Close(Some(close)))) => {
                    return Err(match close.code {
                        CloseCode::Policy if close.reason == "update_required" => {
                            Error::UpdateRequired
                        }
                        CloseCode::Policy => Error::Denied,
                        _ => Error::Transport,
                    })
                }
                _ => return Err(Error::Transport),
            };
            let frame = Frame::decode(&data)?;
            if frame.id != id || frame.group != self.group || frame.kind != "event" {
                return Err(Error::Invalid);
            }
            return Ok(Fields::decode(&frame.body)?);
        }
    }

    pub async fn exchange(&mut self, kind: &str, body: Vec<u8>, expected: &str) -> Result<Fields> {
        let id = random()?;
        self.write(kind, id, body).await?;
        self.read_bounded(id, expected, Frame::reply_limit(kind))
            .await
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
