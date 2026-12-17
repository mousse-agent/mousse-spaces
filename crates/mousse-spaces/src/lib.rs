//! Bounded native TLS listener. Loopback by default; a public bind is explicit.
//! No cleartext upgrade or browser endpoint.
mod admin;
mod dispatch;
pub use admin::{call as admin_call, Admin, AdminListener};
pub use dispatch::{Assignment, Assignments, Managed};
use dispatch::{Backend, Engine, State};
use futures_util::{SinkExt, StreamExt};
use spaces_core::{
    wire::{Frame, MESSAGE, PATH, PROTOCOL},
    PublicKey,
};
use spaces_store::{Service, SoftwareKey};
use std::{future::Future, io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Mutex,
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
const CONNECTIONS: usize = 16;
pub struct Server {
    listener: TcpListener,
    tls: TlsAcceptor,
    engine: Arc<Mutex<Engine>>,
    /// Public host name or IP clients dial. `None` keeps the loopback-only mode.
    public: Option<String>,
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
    pub async fn bind(
        addr: SocketAddr,
        store: Service,
        cert: Vec<u8>,
        pkcs8: Vec<u8>,
        signing: SoftwareKey,
        creator: PublicKey,
    ) -> io::Result<Self> {
        if !addr.ip().is_loopback() || signing.public_key() == creator {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let backend = Backend::Standalone { store, creator };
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
        creator: PublicKey,
    ) -> io::Result<Self> {
        if signing.public_key() == creator {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let backend = Backend::Standalone { store, creator };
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
        config.send_tls13_tickets = 0;
        config.max_early_data_size = 0;
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            tls: TlsAcceptor::from(Arc::new(config)),
            engine: Arc::new(Mutex::new(Engine { backend, signing })),
            public,
        })
    }
    /// The owner-only local admin interface of a managed server.
    pub async fn admin(&self) -> Option<Admin> {
        matches!(self.engine.lock().await.backend, Backend::Managed(_)).then(|| Admin {
            engine: self.engine.clone(),
        })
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
        tokio::pin!(stop);
        loop {
            tokio::select! {
                _ = &mut stop => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                accepted = self.listener.accept(), if tasks.len() < CONNECTIONS => {
                    let (stream, peer) = accepted?;
                    if self.public.is_some() || peer.ip().is_loopback() {
                        tasks.spawn(connection(stream, host.clone(), self.tls.clone(), self.engine.clone()));
                    }
                }
            }
        }
        tasks.shutdown().await;
        // A cancelled socket may have an in-flight blocking commit.
        drop(self.engine.lock().await);
        Ok(())
    }
}

async fn connection(stream: TcpStream, host: String, tls: TlsAcceptor, engine: Arc<Mutex<Engine>>) {
    let config = WebSocketConfig::default()
        .read_buffer_size(8192)
        .write_buffer_size(8192)
        .max_frame_size(Some(MESSAGE + 1024))
        .max_message_size(Some(MESSAGE + 1024))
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
    for _ in 0..256 {
        let idle = tokio::time::Instant::now() + Duration::from_secs(60);
        let expiry = state.deadline().map(tokio::time::Instant::from_std);
        let msg = match timeout_at(expiry.map_or(idle, |e| e.min(idle)), socket.next()).await {
            Ok(Some(Ok(msg))) => msg,
            // The pass or the assignment lease ended: close an idle session.
            Err(_) if expiry.is_some_and(|e| e <= tokio::time::Instant::now()) => {
                expired(&mut socket).await;
                return;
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
            Message::Binary(raw) => Frame::decode(&raw).ok(),
            _ => None,
        };
        let Some(frame) = frame.filter(|f| {
            matches!(
                f.kind.as_str(),
                "hello"
                    | "auth"
                    | "command"
                    | "status"
                    | "send"
                    | "history"
                    | "group.info"
                    | "group.roster"
                    | "channel.list"
                    | "channel.info"
                    | "pending.list"
                    | "pending.status"
                    | "pending.cancel"
            )
        }) else {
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
        let reply_limit = Frame::reply_limit(&frame.kind);
        // Serialize response release with mutations. No successful revocation
        // can overtake an older authorized response queued for this socket.
        let mut guard = engine.clone().lock_owned().await;
        let Ok((guard, next, reply)) = tokio::task::spawn_blocking(move || {
            let reply = guard.respond(&mut state, frame).encode();
            (guard, state, reply)
        })
        .await
        else {
            return;
        };
        state = next;
        // A reply prepared before the session deadline never leaves after it.
        let expiry = state.deadline().map(tokio::time::Instant::from_std);
        if reply.len() > reply_limit {
            return;
        }
        let Some(send_by) = release_by(expiry, tokio::time::Instant::now()) else {
            expired(&mut socket).await;
            return;
        };
        match timeout_at(send_by, socket.send(Message::Binary(reply.into()))).await {
            Ok(Ok(())) => {}
            Err(_) if expiry.is_some_and(|e| e <= tokio::time::Instant::now()) => {
                expired(&mut socket).await;
                return;
            }
            _ => return,
        }
        drop(guard);
        if matches!(state, State::Closed) {
            return;
        }
    }
}

/// Close a managed session whose pass or assignment lease has ended. A
/// queued reply is dropped, not flushed.
async fn expired<S>(socket: &mut tokio_tungstenite::WebSocketStream<S>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let _ = timeout(
        DEADLINE,
        socket.close(Some(CloseFrame {
            code: CloseCode::Policy,
            reason: "pass expired".into(),
        })),
    )
    .await;
}

/// Re-read an assignments file every `interval` and apply it to `live`,
/// renewals and revocations alike. A file that fails to parse keeps the last
/// good state and logs one line without its contents.
pub fn watch_assignments(
    live: Assignments,
    path: std::path::PathBuf,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut failing = false;
        loop {
            tick.tick().await;
            let p = path.clone();
            match tokio::task::spawn_blocking(move || Assignments::parse_file(&p)).await {
                Ok(Ok(next)) => {
                    live.replace(next);
                    failing = false;
                }
                _ if !failing => {
                    failing = true;
                    eprintln!("assignments file unreadable; keeping the last good assignments");
                }
                _ => {}
            }
        }
    })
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
    use super::*;
    use tokio::time::Instant;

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
}
