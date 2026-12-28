//! Serves the confirmed access logs of Groups to one Spaces server, over the
//! keeper protocol of [`groups_log::net`].
//!
//! - **Who gets in.** After TLS and the WebSocket upgrade the service sends
//!   a nonce and its own public key; only the one allowed server key, signing
//!   both, gets in. Others are closed before any request.
//! - **One log per Group.** A connection opens each Group it asks about with
//!   its genesis first; a log made for another genesis is refused. Each
//!   Group's log lives on a thread of its own, which owns it and runs one
//!   request at a time. Requests of all connections for that Group queue
//!   there, in order.
//! - **Lost answers.** A request whose connection goes away still runs to its
//!   end. The server asks again by op or message and gets the first answer.
//!
//! - **Only the writer submits.** An append or send must be signed by the
//!   current writer: the key whose fingerprint is `AccessState::writer` in
//!   the state this keeper confirmed. Anyone else, the allowed server
//!   included once it is fenced, gets `Fenced`. Asking again for what is
//!   already recorded gets its first answer, as from the keeper itself.
//!
//! A service is a keeper or a witness: what [`Open`] returns decides which
//! requests it answers. Its key (the one each challenge announces) must be
//! the key that log signs with. A keeper and the witness for it must run in
//! different restore domains, never from one backup or one disk, or a
//! restore can roll both back together.

use futures_util::{SinkExt, StreamExt};
use groups_log::entry::Entry;
use groups_log::fold::{fold, AccessState};
use groups_log::keeper::{Keeper, KeeperError, Receipt};
use groups_log::net::{
    check_hello, decode_request, encode_answer, sign_send_ack, Answer, Genesis, Handshake, Request,
    FRAME, PAGE, PATH, PROTOCOL,
};
use groups_log::witness::Witness;
use groups_log::{Error, GroupId};
use mousse_net_core::identity::{PublicKey, SoftwareKey};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{mpsc, Arc, Mutex};
use std::{io, net::SocketAddr, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{oneshot, OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{
    rustls::{
        self,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    },
    server::TlsStream,
    TlsAcceptor,
};
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{Callback, ErrorResponse, Request as Upgrading, Response},
        http::StatusCode,
        protocol::WebSocketConfig,
        Message,
    },
    WebSocketStream,
};

/// TLS, upgrade, hello and each answer must each finish within this.
const DEADLINE: Duration = Duration::from_secs(5);
/// A connection with no request for this long is closed; the server dials again.
const IDLE: Duration = Duration::from_secs(600);
/// Sockets that have not authenticated yet.
const SIGNING_IN: usize = 16;
/// How long to wait before accepting again after a failed accept.
const ACCEPT_AGAIN: Duration = Duration::from_millis(100);
/// What one page of entries may take, well inside [`FRAME`].
const PAGE_BYTES: usize = FRAME / 2;
/// A generous bound on one encoded receipt with its framing.
const RECEIPT_BYTES: usize = 512;

type Socket = WebSocketStream<TlsStream<TcpStream>>;

/// A Group's log, as this service holds it.
pub enum Held {
    Keeper(Box<dyn Keeper>),
    Witness(Box<dyn Witness>),
}

/// Opens or creates the log of `genesis`, on that Group's own thread.
/// Called again on the next request if it fails.
pub type Open = Arc<dyn Fn(&Genesis) -> Result<Held, KeeperError> + Send + Sync>;

type Job = Box<dyn FnOnce(Result<&mut Served, KeeperError>) + Send>;

/// The thread that owns one Group's log.
struct Log {
    genesis: Genesis,
    jobs: mpsc::Sender<Job>,
}

impl Log {
    fn start(genesis: Genesis, open: Open, signer: SoftwareKey) -> io::Result<Self> {
        let (jobs, rx) = mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("mousse-keeper-log".into())
            .spawn(move || {
                let mut held: Option<Served> = None;
                // Ends once the Log and every queued job are gone.
                for job in rx {
                    if held.is_none() {
                        match open(&genesis) {
                            Ok(h) => held = Some(Served::new(h, &genesis, signer.clone())),
                            Err(e) => {
                                job(Err(e));
                                continue;
                            }
                        }
                    }
                    match held.as_mut() {
                        Some(h) => job(Ok(h)),
                        None => job(Err(KeeperError::Unavailable)),
                    }
                }
            })?;
        Ok(Self { genesis, jobs })
    }
}

/// Confirmed entries for one answer: at most [`PAGE`], and only as many as
/// fit in [`PAGE_BYTES`] (always at least one). `more` when any were left.
fn page(mut entries: Vec<(Entry, Receipt)>) -> Answer {
    let mut size = 0;
    let mut n = 0;
    for (entry, _) in &entries {
        size += entry.encode().len() + RECEIPT_BYTES;
        if n == PAGE || (n > 0 && size > PAGE_BYTES) {
            break;
        }
        n += 1;
    }
    let more = n < entries.len();
    entries.truncate(n);
    Answer::Entries { entries, more }
}

/// A Group's log, as this service serves it.
pub struct Served {
    held: Held,
    /// The keeper's confirmed state as of the last submission, for who the
    /// writer is.
    state: AccessState,
    /// The service's key: what the log signs with, and what signs a
    /// witness's send acknowledgements.
    signer: SoftwareKey,
}

impl Served {
    pub fn new(held: Held, genesis: &Genesis, signer: SoftwareKey) -> Self {
        Self {
            held,
            state: AccessState::genesis(
                genesis.group,
                &genesis.owner,
                genesis.owner_stay,
                genesis.writer,
            ),
            signer,
        }
    }

    /// The keeper's confirmed state now: what it confirmed since the last
    /// look, folded and checked under the service's key.
    fn current(&mut self) -> Result<&AccessState, KeeperError> {
        if let Held::Keeper(k) = &self.held {
            let delta = k.since(self.state.position)?;
            if !delta.is_empty() {
                self.state = fold(&self.state, &delta, &self.signer.public_key())
                    .map_err(KeeperError::Refused)?;
            }
        }
        Ok(&self.state)
    }

    /// Take an append or a send only from the current writer. Requests run
    /// one at a time on this log's thread, so the writer can't change
    /// between this check and the keeper's own.
    fn admit(&mut self, request: &Request) -> Result<(), KeeperError> {
        let Held::Keeper(k) = &self.held else {
            return Ok(());
        };
        let (signed, recorded) = match request {
            Request::Append {
                entry,
                generation,
                by,
            } => (
                by.check_append(entry, *generation),
                k.receipt(&entry.op)?.is_some(),
            ),
            Request::CommitSend { intent, by } => {
                (by.check_send(intent), k.sent(&intent.message)?.is_some())
            }
            _ => return Ok(()),
        };
        let writer = signed.map_err(KeeperError::Refused)?;
        // Already recorded: the keeper answers with the first receipt, or a
        // conflict, and records nothing.
        if recorded {
            return Ok(());
        }
        let state = self.current()?;
        if writer != state.writer {
            return Err(KeeperError::Fenced {
                generation: state.generation,
            });
        }
        Ok(())
    }

    /// One request against the log. A request the log doesn't serve (a
    /// witness request to a keeper, or the other way) is refused.
    pub fn handle(&mut self, request: Request) -> Answer {
        let out = self.admit(&request).and_then(|()| self.dispatch(request));
        out.unwrap_or_else(Answer::Failed)
    }

    fn dispatch(&mut self, request: Request) -> Result<Answer, KeeperError> {
        let signer = &self.signer;
        match (&mut self.held, request) {
            (_, Request::Open(_)) => Ok(Answer::Opened),
            (
                Held::Keeper(k),
                Request::Append {
                    entry, generation, ..
                },
            ) => k.append(&entry, generation).map(Answer::Receipt),
            (Held::Keeper(k), Request::Receipt { op, .. }) => {
                k.receipt(&op).map(Answer::MaybeReceipt)
            }
            (Held::Keeper(k), Request::Head { nonce, .. }) => k.head(nonce).map(Answer::Head),
            (Held::Keeper(k), Request::CommitSend { intent, .. }) => {
                k.commit_send(&intent).map(Answer::Send)
            }
            (Held::Keeper(k), Request::Sent { message, .. }) => {
                k.sent(&message).map(Answer::MaybeSend)
            }
            (Held::Keeper(k), Request::Since { position, .. }) => k.since(position).map(page),
            (
                Held::Witness(w),
                Request::Acknowledge {
                    entry,
                    receipt,
                    nonce,
                },
            ) => w
                .acknowledge(&entry, &receipt)
                .and_then(|()| w.head(nonce))
                .map(Answer::Acknowledged),
            (Held::Witness(w), Request::AcknowledgeSend { receipt, nonce }) => w
                .acknowledge_send(&receipt)
                .map(|()| Answer::SendAcknowledged(sign_send_ack(signer, &receipt, &nonce))),
            (Held::Witness(w), Request::WitnessHead { nonce, .. }) => {
                w.head(nonce).map(Answer::Head)
            }
            (Held::Witness(w), Request::WitnessSince { position, .. }) => {
                w.since(position).map(page)
            }
            _ => Err(KeeperError::Refused(Error::Invalid)),
        }
    }
}

/// The logs this service holds, and who may use them.
pub struct Service {
    /// Announced in every challenge; the key its receipts or proofs are
    /// signed with.
    key: PublicKey,
    signer: SoftwareKey,
    allowed: PublicKey,
    open: Open,
    logs: Mutex<HashMap<GroupId, Log>>,
}

impl Service {
    pub fn new(signer: SoftwareKey, allowed: PublicKey, open: Open) -> Self {
        Self {
            key: signer.public_key(),
            signer,
            allowed,
            open,
            logs: Mutex::new(HashMap::new()),
        }
    }

    fn logs(&self) -> std::sync::MutexGuard<'_, HashMap<GroupId, Log>> {
        self.logs.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Open the log of `genesis`, or check it is the one already open.
    pub async fn open(&self, genesis: Genesis) -> Result<(), KeeperError> {
        {
            let mut logs = self.logs();
            match logs.get(&genesis.group) {
                Some(log) if log.genesis != genesis => {
                    return Err(KeeperError::Refused(Error::Invalid))
                }
                Some(_) => {}
                None => {
                    let log = Log::start(genesis, self.open.clone(), self.signer.clone())
                        .map_err(|_| KeeperError::Unavailable)?;
                    logs.insert(genesis.group, log);
                }
            }
        }
        match self.run(&genesis.group, Request::Open(genesis)).await {
            Answer::Opened => Ok(()),
            Answer::Failed(e) => {
                // A file made for another genesis must not hold the Group's
                // place: a later, right genesis opens it again.
                let mut logs = self.logs();
                if logs
                    .get(&genesis.group)
                    .is_some_and(|l| l.genesis == genesis)
                {
                    logs.remove(&genesis.group);
                }
                Err(e)
            }
            _ => Err(KeeperError::Unavailable),
        }
    }

    /// Run `request` on its Group's thread.
    pub async fn run(&self, group: &GroupId, request: Request) -> Answer {
        let Some(jobs) = self.logs().get(group).map(|l| l.jobs.clone()) else {
            return Answer::Failed(KeeperError::Unavailable);
        };
        let (tx, rx) = oneshot::channel();
        let job: Job = Box::new(move |served: Result<&mut Served, KeeperError>| {
            let _ = tx.send(match served {
                Ok(s) => s.handle(request),
                Err(e) => Answer::Failed(e),
            });
        });
        if jobs.send(job).is_err() {
            return Answer::Failed(KeeperError::Unavailable);
        }
        rx.await.unwrap_or(Answer::Failed(KeeperError::Unavailable))
    }
}

/// Accept only the keeper path and subprotocol, from no browser.
struct Upgrade;
impl Callback for Upgrade {
    fn on_request(self, r: &Upgrading, mut response: Response) -> Result<Response, ErrorResponse> {
        let h = r.headers();
        let protocol = h.get_all("sec-websocket-protocol").iter().count() == 1
            && h.get("sec-websocket-protocol")
                .is_some_and(|v| v.as_bytes() == PROTOCOL.as_bytes());
        if r.uri().path() != PATH
            || r.uri().query().is_some()
            || !protocol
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

/// Split a certificate file of concatenated DER certificates, leaf first.
/// The same format `mousse-spaces serve` reads.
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

pub struct Server {
    listener: TcpListener,
    tls: TlsAcceptor,
    service: Arc<Service>,
}

impl Server {
    /// `cert`: DER certificates, leaf first. `pkcs8`: the leaf's key.
    pub async fn bind(
        addr: SocketAddr,
        cert: &[u8],
        pkcs8: Vec<u8>,
        service: Service,
    ) -> io::Result<Self> {
        if service.key == service.allowed {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the keeper and the server need keys of their own",
            ));
        }
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .and_then(|builder| {
            builder
                .with_no_client_auth()
                .with_single_cert(chain(cert)?, PrivatePkcs8KeyDer::from(pkcs8).into())
        })
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        config.send_tls13_tickets = 0;
        config.max_early_data_size = 0;
        Ok(Self {
            listener: TcpListener::bind(addr).await?,
            tls: TlsAcceptor::from(Arc::new(config)),
            service: Arc::new(service),
        })
    }

    pub fn address(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn run(self, stop: impl Future<Output = ()>) -> io::Result<()> {
        let mut tasks = JoinSet::new();
        let signing_in = Arc::new(Semaphore::new(SIGNING_IN));
        tokio::pin!(stop);
        loop {
            tokio::select! {
                _ = &mut stop => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                (place, accepted) = async {
                    let place = signing_in.clone().acquire_owned().await;
                    (place, self.listener.accept().await)
                } => {
                    let place = place.map_err(io::Error::other)?;
                    match accepted {
                        Ok((stream, _)) => {
                            tasks.spawn(connection(
                                stream,
                                self.tls.clone(),
                                self.service.clone(),
                                place,
                            ));
                        }
                        // A peer that left, or no room for a socket yet.
                        Err(_) => tokio::select! {
                            _ = &mut stop => break,
                            () = tokio::time::sleep(ACCEPT_AGAIN) => {}
                        },
                    }
                }
            }
        }
        tasks.shutdown().await;
        Ok(())
    }
}

async fn send(socket: &mut Socket, raw: Vec<u8>) -> bool {
    matches!(
        timeout(DEADLINE, socket.send(Message::Binary(raw.into()))).await,
        Ok(Ok(()))
    )
}

/// The next binary message. Pings are answered by the socket itself.
async fn recv(socket: &mut Socket) -> Option<Vec<u8>> {
    loop {
        match socket.next().await {
            Some(Ok(Message::Binary(raw))) => return Some(raw.to_vec()),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            _ => return None,
        }
    }
}

async fn connection(
    stream: TcpStream,
    tls: TlsAcceptor,
    service: Arc<Service>,
    place: OwnedSemaphorePermit,
) {
    let config = WebSocketConfig::default()
        .max_frame_size(Some(FRAME))
        .max_message_size(Some(FRAME))
        .max_write_buffer_size(2 * FRAME);
    let Ok(Ok(tls)) = timeout(DEADLINE, tls.accept(stream)).await else {
        return;
    };
    let Ok(Ok(mut socket)) = timeout(
        DEADLINE,
        accept_hdr_async_with_config(tls, Upgrade, Some(config)),
    )
    .await
    else {
        return;
    };
    let mut nonce = [0; 32];
    if getrandom::fill(&mut nonce).is_err() {
        return;
    }
    let challenge = Handshake::Challenge {
        nonce,
        service: service.key,
    };
    if !send(&mut socket, challenge.encode()).await {
        return;
    }
    let Ok(Some(raw)) = timeout(DEADLINE, recv(&mut socket)).await else {
        return;
    };
    let allowed = Handshake::decode(&raw)
        .and_then(|hello| check_hello(&hello, &nonce, &service.key, &service.allowed));
    if allowed.is_err() {
        let _ = timeout(DEADLINE, socket.close(None)).await;
        return;
    }
    if !send(&mut socket, Handshake::Ready.encode()).await {
        return;
    }
    drop(place);
    let mut opened = HashSet::new();
    loop {
        let Ok(Some(raw)) = timeout(IDLE, recv(&mut socket)).await else {
            break;
        };
        let Ok((id, request)) = decode_request(&raw) else {
            break;
        };
        let group = request.group();
        let answer = match request {
            Request::Open(genesis) => match service.open(genesis).await {
                Ok(()) => {
                    opened.insert(group);
                    Answer::Opened
                }
                Err(e) => Answer::Failed(e),
            },
            request if opened.contains(&group) => service.run(&group, request).await,
            // Every connection opens a Group before using it.
            _ => Answer::Failed(KeeperError::Refused(Error::NotAllowed)),
        };
        if !send(&mut socket, encode_answer(id, &answer)).await {
            break;
        }
    }
    let _ = timeout(DEADLINE, socket.close(None)).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use groups_log::entry::Change;
    use groups_log::fold::AccessState;
    use groups_log::keeper::{MemoryKeeper, SendIntent};
    use groups_log::net::Signed;
    use groups_log::Stay;
    use mousse_net_core::identity::SoftwareKey;

    const G: GroupId = [9; 16];
    const ANA: Stay = [1; 16];

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    fn genesis() -> Genesis {
        Genesis {
            group: G,
            owner: key(1).public_key(),
            owner_stay: ANA,
            writer: key(60).public_key().fingerprint(),
        }
    }

    fn state(g: &Genesis) -> AccessState {
        AccessState::genesis(g.group, &g.owner, g.owner_stay, g.writer)
    }

    fn memory() -> Open {
        Arc::new(|g: &Genesis| -> Result<Held, KeeperError> {
            Ok(Held::Keeper(Box::new(MemoryKeeper::new(key(99), state(g)))))
        })
    }

    /// The op and stay of the `n`th new member, never the owner's.
    fn id(n: u16) -> [u8; 16] {
        let mut id = [0xee; 16];
        id[..2].copy_from_slice(&n.to_be_bytes());
        id
    }

    fn member(seen: &AccessState, n: u16) -> Entry {
        Entry::sign(
            &key(1),
            G,
            id(n),
            seen.seen(),
            Change::Member {
                stay: id(n),
                present: true,
            },
        )
    }

    fn served() -> Served {
        let g = genesis();
        let keeper = MemoryKeeper::new(key(99), state(&g));
        Served::new(Held::Keeper(Box::new(keeper)), &g, key(99))
    }

    fn append(served: &mut Served, entry: &Entry, generation: u64, by: u8) -> Answer {
        served.handle(Request::Append {
            entry: entry.clone(),
            generation,
            by: Signed::append(&key(by), entry, generation),
        })
    }

    #[test]
    fn a_keeper_answers_keeper_requests_and_refuses_witness_ones() {
        let mut served = served();
        let entry = member(&state(&genesis()), 2);
        let Answer::Receipt(receipt) = append(&mut served, &entry, 1, 60) else {
            panic!("no receipt")
        };
        assert_eq!(
            served.handle(Request::Receipt {
                group: G,
                op: id(2)
            }),
            Answer::MaybeReceipt(Some(receipt.clone()))
        );
        assert_eq!(
            served.handle(Request::Since {
                group: G,
                position: 0
            }),
            Answer::Entries {
                entries: vec![(entry, receipt)],
                more: false
            }
        );
        assert_eq!(
            served.handle(Request::WitnessHead {
                group: G,
                nonce: [1; 32]
            }),
            Answer::Failed(KeeperError::Refused(Error::Invalid))
        );
    }

    #[test]
    fn a_writer_of_an_old_generation_gets_the_keepers_own_error() {
        let mut served = served();
        let entry = member(&state(&genesis()), 2);
        assert_eq!(
            append(&mut served, &entry, 7, 60),
            Answer::Failed(KeeperError::Fenced { generation: 1 })
        );
    }

    #[test]
    fn only_the_current_writer_submits_even_over_an_open_channel() {
        let mut served = served();
        let g = genesis();
        let entry = member(&state(&g), 2);
        // An impostor's own valid signature: not the writer.
        assert_eq!(
            append(&mut served, &entry, 1, 61),
            Answer::Failed(KeeperError::Fenced { generation: 1 })
        );
        // The writer's signature over something else.
        let forged = served.handle(Request::Append {
            entry: entry.clone(),
            generation: 1,
            by: Signed::append(&key(60), &entry, 2),
        });
        assert_eq!(forged, Answer::Failed(KeeperError::Refused(Error::Invalid)));
        let sending = SendIntent {
            group: G,
            message: [5; 16],
            content: [6; 32],
            readers: vec![ANA],
            head: state(&g).head,
            generation: 1,
        };
        assert_eq!(
            served.handle(Request::CommitSend {
                by: Signed::send(&key(61), &sending),
                intent: sending.clone(),
            }),
            Answer::Failed(KeeperError::Fenced { generation: 1 })
        );
        assert!(matches!(
            served.handle(Request::CommitSend {
                by: Signed::send(&key(60), &sending),
                intent: sending,
            }),
            Answer::Send(_)
        ));
    }

    #[test]
    fn a_fenced_writer_is_refused_and_the_new_one_takes_over() {
        let mut served = served();
        let next = key(62).public_key().fingerprint();
        let fence = Entry::sign(
            &key(1),
            G,
            id(1),
            state(&genesis()).seen(),
            Change::Fence {
                generation: 2,
                writer: next,
            },
        );
        assert!(matches!(
            append(&mut served, &fence, 1, 60),
            Answer::Receipt(_)
        ));
        let seen = served.current().unwrap().clone();
        assert_eq!(seen.writer, next);
        let entry = member(&seen, 2);
        // The old writer, at the old or the new generation.
        for generation in [1, 2] {
            assert_eq!(
                append(&mut served, &entry, generation, 60),
                Answer::Failed(KeeperError::Fenced { generation: 2 })
            );
        }
        assert!(matches!(
            append(&mut served, &entry, 2, 62),
            Answer::Receipt(_)
        ));
        // Asking again for what is recorded gets its first answer, from
        // anyone the channel lets in; nothing new is recorded.
        let Answer::Receipt(first) = append(&mut served, &fence, 1, 60) else {
            panic!("no first receipt")
        };
        assert_eq!(first.position, 1);
    }

    #[test]
    fn a_long_log_is_answered_in_pages() {
        let g = genesis();
        let mut keeper = MemoryKeeper::new(key(99), state(&g));
        let mut s = state(&g);
        for n in 0..PAGE as u16 + 3 {
            let entry = member(&s, n);
            keeper.append(&entry, 1).unwrap();
            s = keeper.state().clone();
        }
        let all = keeper.since(0).unwrap();
        let Answer::Entries { entries, more } = page(all.clone()) else {
            panic!("no page")
        };
        assert_eq!(more, all.len() > PAGE);
        assert_eq!(entries.len(), all.len().min(PAGE));
    }

    #[tokio::test]
    async fn a_group_opened_with_another_genesis_is_refused() {
        let service = Service::new(key(99), key(5).public_key(), memory());
        assert_eq!(service.open(genesis()).await, Ok(()));
        let mut other = genesis();
        other.owner_stay = [7; 16];
        assert_eq!(
            service.open(other).await,
            Err(KeeperError::Refused(Error::Invalid))
        );
        assert_eq!(
            service
                .run(
                    &G,
                    Request::Since {
                        group: G,
                        position: 0
                    }
                )
                .await,
            Answer::Entries {
                entries: vec![],
                more: false
            }
        );
    }

    #[tokio::test]
    async fn a_failed_open_leaves_the_group_free_to_open_again() {
        let failing: Open = Arc::new(|g: &Genesis| -> Result<Held, KeeperError> {
            if g.owner_stay == [7; 16] {
                Err(KeeperError::Refused(Error::Invalid))
            } else {
                Ok(Held::Keeper(Box::new(MemoryKeeper::new(key(99), state(g)))))
            }
        });
        let service = Service::new(key(99), key(5).public_key(), failing);
        let mut wrong = genesis();
        wrong.owner_stay = [7; 16];
        assert_eq!(
            service.open(wrong).await,
            Err(KeeperError::Refused(Error::Invalid))
        );
        assert_eq!(service.open(genesis()).await, Ok(()));
    }

    #[test]
    fn a_certificate_file_is_split_into_its_chain() {
        // Two minimal SEQUENCEs, short and long form lengths.
        let mut raw = vec![0x30, 0x01, 0x00];
        raw.extend([0x30, 0x81, 0x80]);
        raw.extend([0u8; 0x80]);
        assert_eq!(chain(&raw).unwrap().len(), 2);
        assert!(chain(&[]).is_err());
        assert!(chain(&[0x31, 0x00]).is_err());
        assert!(chain(&[0x30, 0x05, 0x00]).is_err());
    }
}
