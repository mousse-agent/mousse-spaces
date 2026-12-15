//! Bounded native loopback listener. No cleartext upgrade or browser endpoint.
mod dispatch;
use dispatch::{Engine, State};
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
    time::timeout,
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
}

struct Upgrade(SocketAddr);
impl Callback for Upgrade {
    fn on_request(self, r: &Request, mut response: Response) -> Result<Response, ErrorResponse> {
        let h = r.headers();
        let exact = |name: &str, value: &str| {
            h.get_all(name).iter().count() == 1
                && h.get(name)
                    .is_some_and(|v| v.as_bytes() == value.as_bytes())
        };
        if r.uri().path() != PATH
            || r.uri().scheme().is_some()
            || r.uri().authority().is_some()
            || r.uri().query().is_some()
            || !exact("host", &self.0.to_string())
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
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .and_then(|builder| {
            builder.with_no_client_auth().with_single_cert(
                vec![CertificateDer::from(cert)],
                PrivatePkcs8KeyDer::from(pkcs8).into(),
            )
        })
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        config.send_tls13_tickets = 0;
        config.max_early_data_size = 0;
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            tls: TlsAcceptor::from(Arc::new(config)),
            engine: Arc::new(Mutex::new(Engine {
                store,
                signing,
                creator,
            })),
        })
    }
    pub fn address(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
    pub async fn run(self, stop: impl Future<Output = ()>) -> io::Result<()> {
        let addr = self.address()?;
        let mut tasks = JoinSet::new();
        tokio::pin!(stop);
        loop {
            tokio::select! {
                _ = &mut stop => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                accepted = self.listener.accept(), if tasks.len() < CONNECTIONS => {
                    let (stream, peer) = accepted?;
                    if peer.ip().is_loopback() {
                        tasks.spawn(connection(stream, addr, self.tls.clone(), self.engine.clone()));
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

async fn connection(
    stream: TcpStream,
    addr: SocketAddr,
    tls: TlsAcceptor,
    engine: Arc<Mutex<Engine>>,
) {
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
        accept_hdr_async_with_config(tls, Upgrade(addr), Some(config)),
    )
    .await
    else {
        return;
    };
    let mut state = State::New;
    for _ in 0..256 {
        let msg = match timeout(Duration::from_secs(60), socket.next()).await {
            Ok(Some(Ok(msg))) => msg,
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
        if reply.len() > reply_limit
            || !matches!(
                timeout(DEADLINE, socket.send(Message::Binary(reply.into()))).await,
                Ok(Ok(()))
            )
        {
            return;
        }
        drop(guard);
        if matches!(state, State::Closed) {
            return;
        }
    }
}
