//! Owner-only local admin socket for `serve --managed`. The colocated Plus
//! supervisor stages Spaces through it while the server holds the managed
//! root. A Unix domain socket (mode 0600, same-uid peers only) or, on
//! Windows, a local named pipe with an owner-only DACL. Never TCP.
//!
//! Frames: 4-byte big-endian length, then one canonical CBOR map. Requests
//! are 1..=4096 bytes, replies at most 1024. See the README for the fields.
use crate::{
    dispatch::{Backend, Engine},
    hooks::Hooks,
    turns::Work,
    Assignments, Issuers,
};
use mousse_net_core::cbor::{self, Fields, Value};
use spaces_core::{
    pass::{IssuerKeys, SignedEnvelope},
    Id,
};
use spaces_store::{GroupLimits, StageReceipt, StageRequest};
use std::{
    future::Future,
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{OwnedRwLockWriteGuard, OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::{timeout, timeout_at, Instant},
};

pub const REQUEST_MAX: usize = 4096;
pub const REPLY_MAX: usize = 1024;
/// Largest reply that carries roster rows. A roster has no size limit: one
/// that does not fit a reply whole answers `too_large` when asked whole and
/// is read in parts of `ROSTER_PART` rows, from the first row to the last.
pub const ROSTER_REPLY_MAX: usize = 256 * 1024;
/// The most members and bots together in one part of a roster. The longest
/// row takes 71 bytes, so a part always fits a reply.
pub const ROSTER_PART: usize = 3_000;
/// Largest signed assignment receipt accepted, as for `plus-space-store`.
pub const RECEIPT_MAX: usize = 2048;
const DEADLINE: Duration = Duration::from_secs(5);
/// Longest wait for in-flight managed sends before `deny` answers `busy`.
const BARRIER_WAIT: Duration = Duration::from_secs(60);
const CONNECTIONS: usize = 4;
const REQUESTS: usize = 16;

/// The managed engine, shared with the admin listener.
pub struct Admin {
    pub(crate) engine: Arc<Engine>,
    pub(crate) denials: Option<crate::Denials>,
    pub(crate) fences: crate::Fences,
    pub(crate) changes: crate::GroupWakes,
    pub(crate) hooks: Hooks,
    pub(crate) files: Option<Files>,
}

/// The supervisor's files, read again when it says that it replaced them.
#[derive(Clone)]
pub(crate) struct Files {
    issuers: (Issuers, PathBuf),
    assignments: (Assignments, PathBuf),
    /// One reload at a time: an older copy never replaces a newer one.
    turn: Arc<std::sync::Mutex<()>>,
}

impl Files {
    /// Read both files; a refused one keeps what is in use. The first is true
    /// when a Space lost its assignment or its terms changed, false when at
    /// most leases were renewed. The second is true when both were accepted.
    fn reload(&self) -> (bool, bool) {
        let _turn = self.turn.lock().unwrap_or_else(|e| e.into_inner());
        let issuers = self.issuers.0.load_file(&self.issuers.1);
        let narrowed = self.assignments.0.reload_file(&self.assignments.1);
        (
            matches!(narrowed, Ok(true)),
            issuers.is_ok() && narrowed.is_ok(),
        )
    }
}

/// A bound admin listener; `run` serves it until `stop`.
pub struct AdminListener {
    engine: Arc<Engine>,
    denials: Option<crate::Denials>,
    fences: crate::Fences,
    changes: crate::GroupWakes,
    hooks: Hooks,
    files: Option<Files>,
    inner: platform::Listener,
}

impl Admin {
    /// Answer `reload` by reading these files again. Without them `reload`
    /// is refused.
    pub fn with_files(
        mut self,
        issuers: (Issuers, PathBuf),
        assignments: (Assignments, PathBuf),
    ) -> Self {
        self.files = Some(Files {
            issuers,
            assignments,
            turn: Default::default(),
        });
        self
    }

    /// Bind the admin endpoint at `path`: a filesystem path on Unix, a
    /// `\\.\pipe\NAME` on Windows. A network address is refused.
    pub fn bind(self, path: &Path) -> io::Result<AdminListener> {
        let text = path.to_str().ok_or(io::ErrorKind::InvalidInput)?;
        if text.parse::<std::net::SocketAddr>().is_ok() || text.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(AdminListener {
            engine: self.engine,
            denials: self.denials,
            fences: self.fences,
            changes: self.changes,
            hooks: self.hooks,
            files: self.files,
            inner: platform::Listener::bind(path)?,
        })
    }
}

impl AdminListener {
    pub async fn run(mut self, stop: impl Future<Output = ()>) -> io::Result<()> {
        let mut tasks = JoinSet::new();
        // Held while a connection sends requests, not while it listens.
        let slots = Arc::new(Semaphore::new(CONNECTIONS));
        tokio::pin!(stop);
        loop {
            tokio::select! {
                _ = &mut stop => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                (slot, accepted) = async {
                    let slot = slots.clone().acquire_owned().await;
                    (slot, self.inner.accept().await)
                } => {
                    if let (Ok(slot), Some(stream)) = (slot, accepted?) {
                        tasks.spawn(serve(
                            stream,
                            slot,
                            self.engine.clone(),
                            self.denials.clone(),
                            self.fences.clone(),
                            self.changes.clone(),
                            self.hooks.clone(),
                            self.files.clone(),
                        ));
                    }
                }
            }
        }
        tasks.shutdown().await;
        self.engine.work.finished().await;
        Ok(())
    }
}

async fn send<S: AsyncWrite + Unpin>(stream: &mut S, message: &Value) -> bool {
    let body = cbor::encode(message);
    matches!(
        timeout(DEADLINE, write_frame(stream, &body)).await,
        Ok(Ok(()))
    )
}

/// Tell this connection of each Space that changed, until it closes.
async fn listen<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, hooks: Hooks) {
    // Listening before the reply: the supervisor asks about everything once
    // it has the reply, so no change falls in between.
    let listener = hooks.listen();
    let mut message = named("listening");
    let mut byte = [0; 1];
    while send(&mut stream, &message).await {
        tokio::select! {
            space = listener.next() => {
                message = Value::Map(vec![
                    (1, Value::Text("changed".into())),
                    (2, Value::Bytes(space.to_vec())),
                ]);
            }
            // The supervisor closed it, or sent what is never read here.
            _ = stream.read(&mut byte) => return,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    slot: OwnedSemaphorePermit,
    engine: Arc<Engine>,
    denials: Option<crate::Denials>,
    fences: crate::Fences,
    changes: crate::GroupWakes,
    hooks: Hooks,
    files: Option<Files>,
) {
    for _ in 0..REQUESTS {
        let Ok(Ok(Some(body))) = timeout(DEADLINE, read_frame(&mut stream, REQUEST_MAX)).await
        else {
            return;
        };
        if body == cbor::encode(&named("listen")) {
            drop(slot);
            return listen(stream, hooks).await;
        }
        if body == cbor::encode(&named("reload")) {
            let read = files.clone();
            let read = tokio::task::spawn_blocking(move || read.map(|f| f.reload())).await;
            let reply = match read {
                Ok(Some((narrowed, accepted))) => {
                    // The file covers every Space: all open subscriptions are
                    // authorized again now.
                    if narrowed {
                        changes.notify_all();
                    }
                    if accepted {
                        named("reloaded")
                    } else {
                        error("invalid_files")
                    }
                }
                Ok(None) => error("invalid_request"),
                Err(_) => return,
            };
            if !send(&mut stream, &reply).await {
                return;
            }
            continue;
        }
        let reply_op = Fields::decode(&body).ok().and_then(|mut f| f.text(1).ok());
        if op_is(&reply_op, "deny") || op_is(&reply_op, "undeny") {
            let (reply, barrier) = deny(denials.as_ref(), &engine.work, &body).await;
            if !send(&mut stream, &reply).await {
                return;
            }
            drop(barrier);
            continue;
        }
        let is_revoke_ep = op_is(&reply_op, "revoke_endpoint");
        // The Space that this is about.
        let space = Fields::decode(&body)
            .ok()
            .and_then(|mut f| f.fixed::<16>(2).ok());
        let revoked_in = space.filter(|_| is_revoke_ep);
        let revoke_fence = revoked_in.map(|space| fences.get(space));
        // The Space that the supervisor asks about.
        let asked = space.filter(|_| op_is(&reply_op, "settle"));
        // Never start past the receipt's own deadline. One that has passed
        // already is told so, when it is verified.
        let receipt = receipt_deadline(&body);
        let left = receipt.map(|until| until.saturating_sub(now_ms()));
        let wait = left.filter(|ms| *ms > 0).map(Duration::from_millis);
        let until = Instant::now() + wait.unwrap_or(DEADLINE).min(DEADLINE);
        let ready = async {
            let fence_guard = match &revoke_fence {
                Some(f) => Some(f.gate.write().await),
                None => None,
            };
            let turn = match space {
                Some(space) => Some(engine.turns.group(space).await),
                None => None,
            };
            (fence_guard, turn)
        };
        let (fence_guard, answer) = match timeout_at(until, ready).await {
            Ok((fence_guard, turn)) => {
                let responded = engine.run_by(until, move |engine| {
                    let _turn = turn;
                    let value = respond(engine, &body, &now_ms);
                    let reply = cbor::encode(&value);
                    let changed = is_revoke_ep
                        && (status_is(&reply, "revoked") || status_is(&reply, "purged"));
                    (reply, changed)
                });
                let Ok(answer) = responded.await else {
                    return;
                };
                (fence_guard, answer)
            }
            Err(_) => (None, None),
        };
        let reply = match answer {
            Some((reply, changed)) => {
                if changed {
                    if let Some(f) = &revoke_fence {
                        f.generation
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    if let Some(space) = revoked_in {
                        changes.notify(space);
                        hooks.changed(space);
                    }
                }
                reply
            }
            // It did not start in time, and does not start later either.
            None if receipt.is_some() => cbor::encode(&error("stage_refused")),
            None => {
                if let Some(space) = asked.filter(|space| hooks.busy(*space)) {
                    // Told when the Space and a thread are free, not asked
                    // meanwhile.
                    let (turns, hooks) = (engine.turns.clone(), hooks.clone());
                    tokio::spawn(async move {
                        drop(turns.group(space).await);
                        let _ = tokio::task::spawn_blocking(|| ()).await;
                        hooks.free(space);
                    });
                }
                cbor::encode(&error("busy"))
            }
        };
        let limit = if op_is(&reply_op, "settle") {
            ROSTER_REPLY_MAX
        } else {
            REPLY_MAX
        };
        // Too long now is too long the next time: nothing is told.
        if reply.len() > limit {
            return;
        }
        let arrived = matches!(
            timeout(DEADLINE, write_frame(&mut stream, &reply)).await,
            Ok(Ok(()))
        );
        if let Some(space) = asked {
            delivered(&hooks, space, &reply, arrived);
        }
        if !arrived {
            return;
        }
        drop(fence_guard);
    }
}

/// Answer `deny` or `undeny`. These change memory only, so they need no thread
/// of the store: a denial holds at once, however busy that is.
///
/// `deny` is a barrier. From the denial on, what starts is refused. Wait for
/// the work from before it, which may have passed its check, while everything
/// else goes on, and then for such sends. New sends are held for as long as the
/// caller keeps the guard, which is until the reply is written.
async fn deny(
    denials: Option<&crate::Denials>,
    work: &Work,
    body: &[u8],
) -> (Value, Option<OwnedRwLockWriteGuard<()>>) {
    let Some(denials) = denials else {
        return (error("not_managed"), None);
    };
    let reply = respond_denial(denials, body, now_ms());
    if !status_is(&cbor::encode(&reply), "denied") {
        return (reply, None);
    }
    if timeout(DEADLINE, work.finished()).await.is_err() {
        return (error("busy"), None);
    }
    match timeout(BARRIER_WAIT, denials.barrier()).await {
        Ok(barrier) => (reply, Some(barrier)),
        Err(_) => (error("busy"), None),
    }
}

/// What became of a reply to `settle`. A roster in parts is an answer only with
/// its last part: were a part one, a roster that always loses a later part
/// would be told of, and read, for ever.
fn delivered(hooks: &Hooks, space: Id, reply: &[u8], arrived: bool) {
    let more = Fields::decode(reply).is_ok_and(|mut f| match f.text(1).as_deref() {
        Ok("roster") => f.optional(7).is_some(),
        Ok("error") => f.text(6).is_ok_and(|code| code == "too_large"),
        _ => false,
    });
    if !(arrived && more) {
        hooks.answered(space, arrived);
    }
}

/// Read one frame; `None` on a clean end of stream.
pub async fn read_frame<S: AsyncRead + Unpin>(
    s: &mut S,
    max: usize,
) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0; 4];
    match s.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u32::from_be_bytes(header) as usize;
    if !(1..=max).contains(&n) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; n];
    s.read_exact(&mut body).await?;
    Ok(Some(body))
}

pub async fn write_frame<S: AsyncWrite + Unpin>(s: &mut S, body: &[u8]) -> io::Result<()> {
    s.write_all(&(body.len() as u32).to_be_bytes()).await?;
    s.write_all(body).await?;
    s.flush().await
}

/// Send one request to the admin endpoint at `path` and return the reply.
pub async fn call(path: &Path, request: &[u8]) -> io::Result<Vec<u8>> {
    let mut s = platform::connect(path).await?;
    write_frame(&mut s, request).await?;
    read_frame(&mut s, ROSTER_REPLY_MAX)
        .await?
        .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
}

/// The Spaces that changed, as the server at an admin endpoint tells them.
pub struct Changes(Box<dyn Stream>);
trait Stream: AsyncRead + Send + Unpin {}
impl<S: AsyncRead + Send + Unpin> Stream for S {}

/// Send `listen` to the admin endpoint at `path`. Every change committed
/// after this returns is told: ask about each Space once now, and again
/// after every reconnect.
pub async fn changes(path: &Path) -> io::Result<Changes> {
    let mut s = platform::connect(path).await?;
    write_frame(&mut s, &cbor::encode(&named("listen"))).await?;
    let mut changes = Changes(Box::new(s));
    let ready = read_frame(&mut changes.0, REPLY_MAX).await?;
    if ready != Some(cbor::encode(&named("listening"))) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(changes)
}

impl Changes {
    /// The next Space that changed; an error once the connection ended.
    pub async fn next(&mut self) -> io::Result<Id> {
        let body = read_frame(&mut self.0, REPLY_MAX)
            .await?
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        let space = || {
            let mut f = Fields::decode(&body).ok()?;
            (f.text(1).ok()? == "changed").then(|| f.fixed(2).ok())?
        };
        space().ok_or_else(|| io::ErrorKind::InvalidData.into())
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| d.as_millis().try_into().ok())
        .unwrap_or(0)
}

/// A message that is only its name.
fn named(name: &str) -> Value {
    Value::Map(vec![(1, Value::Text(name.into()))])
}

fn error(code: &str) -> Value {
    Value::Map(vec![
        (1, Value::Text("error".into())),
        (6, Value::Text(code.into())),
    ])
}

fn receipt(status: &str, r: StageReceipt) -> Value {
    Value::Map(vec![
        (1, Value::Text(status.into())),
        (2, Value::Bytes(r.space_id.to_vec())),
        (3, Value::Uint(r.epoch)),
        (4, Value::Bytes(r.job_id.to_vec())),
        (5, Value::Bytes(r.handle.to_vec())),
    ])
}

/// Key 10 of a stage request's receipt, read without verifying it. Used
/// only to bound waiting; the full check happens in the Space's turn.
fn receipt_deadline(body: &[u8]) -> Option<u64> {
    let mut f = Fields::decode(body).ok()?;
    if f.text(1).ok()? != "stage" {
        return None;
    }
    let env = SignedEnvelope::decode(&f.bytes(4).ok()?).ok()?;
    Fields::decode(&env.record).ok()?.uint(10).ok()
}

/// Stage a verified request. Nothing is acknowledged once the receipt's
/// deadline has passed, as in the Plus worker.
fn finish_stage(
    store: &spaces_store::ManagedStore,
    request: StageRequest,
    until: u64,
    clock: &dyn Fn() -> u64,
) -> Value {
    let prior = match store.assignment(request.space_id) {
        Ok(p) => p,
        Err(_) => return error("storage_unavailable"),
    };
    if clock() >= until {
        return error("stage_refused");
    }
    // `stage` reverifies a completed file for the same request and
    // refuses a missing, altered or differently bound one.
    match store.stage(request) {
        Ok(_) if clock() >= until => error("stage_refused"),
        Ok(r) if prior == Some(r) => receipt("exists", r),
        Ok(r) => receipt("staged", r),
        Err(spaces_store::Error::Busy) => error("busy"),
        Err(spaces_store::Error::Io(_) | spaces_store::Error::Storage(_)) => {
            error("storage_unavailable")
        }
        Err(_) => error("stage_refused"),
    }
}

/// Settlement once the owner has initialized the Space: the stage plus the
/// first receipt, which Plus checks against its reservation.
fn initialized(i: &spaces_store::Initialization) -> Value {
    let Ok(device) = spaces_core::PublicKey::from_sec1(&i.device) else {
        return error("storage_unavailable");
    };
    let Value::Map(mut v) = receipt("initialized", i.receipt) else {
        unreachable!()
    };
    v.extend([
        (7, Value::Bytes(device.fingerprint().to_vec())),
        (8, Value::Bytes(i.op.to_vec())),
        (9, Value::Bytes(i.intent.to_vec())),
        (10, Value::Bytes(i.general.to_vec())),
        (11, Value::Uint(i.initialized_at)),
    ]);
    Value::Map(v)
}

/// A roster asked whole that does not fit one reply answers `too_large`,
/// never a truncated list: the caller reads it in parts instead.
fn bounded(reply: Value) -> Value {
    if cbor::encode(&reply).len() > ROSTER_REPLY_MAX {
        error("too_large")
    } else {
        reply
    }
}

fn status_is(reply: &[u8], name: &str) -> bool {
    Fields::decode(reply).is_ok_and(|mut f| f.text(1).is_ok_and(|status| status == name))
}

fn op_is(op: &Option<String>, name: &str) -> bool {
    op.as_deref() == Some(name)
}

/// `roster` in Plus's terms: person refs and bot key hashes.
fn roster(space: Id, r: &spaces_store::ManagedRoster) -> Value {
    let mut bots = Vec::with_capacity(r.bots.len());
    for (key, owner) in &r.bots {
        let Ok(key) = spaces_core::PublicKey::from_sec1(key) else {
            return error("storage_unavailable");
        };
        bots.push(Value::Map(vec![
            (1, Value::Bytes(key.fingerprint().to_vec())),
            (2, Value::Bytes(owner.to_vec())),
        ]));
    }
    let members = r
        .members
        .iter()
        .map(|(person, role)| {
            Value::Map(vec![
                (1, Value::Bytes(person.to_vec())),
                (2, Value::Text(role.clone())),
            ])
        })
        .collect();
    Value::Map(vec![
        (1, Value::Text("roster".into())),
        (2, Value::Bytes(space.to_vec())),
        (3, Value::Uint(r.epoch)),
        (4, Value::Uint(r.seq)),
        (5, Value::Array(members)),
        (6, Value::Array(bots)),
    ])
}

/// The rows of a roster from row `from` on, members before bots, and where
/// the next part starts (key 7) when there is one. Parts of one `seq` make
/// up one snapshot.
fn roster_part(space: Id, mut r: spaces_store::ManagedRoster, from: u64) -> Value {
    let rows = r.members.len() + r.bots.len();
    let Some(from) = usize::try_from(from).ok().filter(|n| *n <= rows) else {
        return error("invalid_request");
    };
    let end = rows.min(from + ROSTER_PART);
    let members = r.members.len();
    r.bots = r.bots[from.max(members) - members..end.max(members) - members].to_vec();
    r.members = r.members[from.min(members)..end.min(members)].to_vec();
    let Value::Map(mut v) = roster(space, &r) else {
        unreachable!()
    };
    let read = matches!(&v[0].1, Value::Text(t) if t == "roster");
    if read && end < rows {
        v.push((7, Value::Uint(end as u64)));
    }
    Value::Map(v)
}

/// `deny` and `undeny`. This gets the deny list only, never the store.
fn respond_denial(denials: &crate::Denials, body: &[u8], now: u64) -> Value {
    let invalid = || error("invalid_request");
    let Ok(mut f) = Fields::decode(body) else {
        return invalid();
    };
    let (Ok(op), Ok(endpoint)) = (f.text(1), f.fixed::<32>(2)) else {
        return invalid();
    };
    let reply = |status: &str, extra: Option<u64>| {
        let mut v = vec![
            (1, Value::Text(status.into())),
            (2, Value::Bytes(endpoint.to_vec())),
        ];
        v.extend(extra.map(|u| (3, Value::Uint(u))));
        Value::Map(v)
    };
    if op == "undeny" {
        if f.finish().is_err() {
            return invalid();
        }
        denials.undeny(&endpoint);
        return reply("undenied", None);
    }
    let Ok(until) = f.uint(3) else {
        return invalid();
    };
    if f.finish().is_err() {
        return invalid();
    }
    match denials.deny(endpoint, until, now) {
        Ok(()) => reply("denied", Some(until)),
        Err(crate::DenyError::Invalid) => invalid(),
    }
}

fn respond(engine: &Engine, body: &[u8], clock: &dyn Fn() -> u64) -> Value {
    let Backend::Managed(m) = &engine.backend else {
        return error("not_managed");
    };
    let Ok(mut f) = Fields::decode(body) else {
        return error("invalid_request");
    };
    let Ok(op) = f.text(1) else {
        return error("invalid_request");
    };
    let Ok(space) = f.fixed::<16>(2) else {
        return error("invalid_request");
    };
    match op.as_str() {
        "settle" => {
            use spaces_store::Settlement;
            let (Ok(epoch), Ok(intent)) = (f.uint(3), f.text(4)) else {
                return error("invalid_request");
            };
            let from = match f.optional(5) {
                None => None,
                Some(Value::Uint(n)) if intent == "roster" => Some(n),
                Some(_) => return error("invalid_request"),
            };
            if f.finish().is_err() {
                return error("invalid_request");
            }
            let settled = m.store.settle(space, epoch, &intent, clock());
            match &settled {
                Ok(_) => engine.hooks.read(space, Some(&intent)),
                // It may work later. Refused for good is not owed: another
                // epoch, or a file that is not this Space's.
                Err(
                    spaces_store::Error::Storage(_)
                    | spaces_store::Error::Io(_)
                    | spaces_store::Error::Busy
                    | spaces_store::Error::Random,
                ) => engine.hooks.unread(space, &intent),
                Err(_) => {}
            }
            let state = match settled {
                Ok(Settlement::Roster(r)) => {
                    return match from {
                        None => bounded(roster(space, &r)),
                        Some(from) => roster_part(space, r, from),
                    }
                }
                Ok(Settlement::Active(i)) => return initialized(&i),
                Ok(Settlement::Pending) => "pending".to_owned(),
                Ok(Settlement::Deleted(until)) => {
                    return Value::Map(vec![
                        (1, Value::Text("deleted".into())),
                        (2, Value::Bytes(space.to_vec())),
                        (3, Value::Uint(epoch)),
                        (4, Value::Uint(until)),
                    ])
                }
                Ok(Settlement::Purged(reason)) => format!("purged_{reason}"),
                Err(_) => return error("storage_unavailable"),
            };
            Value::Map(vec![
                (1, Value::Text(state)),
                (2, Value::Bytes(space.to_vec())),
                (3, Value::Uint(epoch)),
            ])
        }
        "revoke_endpoint" => {
            let Ok(endpoint_ref) = f.fixed::<32>(3) else {
                return error("invalid_request");
            };
            if f.finish().is_err() {
                return error("invalid_request");
            }
            match m.store.revoke_endpoint(space, endpoint_ref, clock()) {
                Ok(out) => Value::Map(vec![
                    (
                        1,
                        Value::Text(if out.purged { "purged" } else { "revoked" }.into()),
                    ),
                    (2, Value::Bytes(space.to_vec())),
                    (3, Value::Bytes(endpoint_ref.to_vec())),
                    (4, Value::Uint(out.revoked_devices)),
                    (5, Value::Uint(out.already_revoked)),
                    (6, Value::Uint(out.canceled_requests)),
                    (7, Value::Uint(out.disabled_bots)),
                    (8, Value::Uint(out.unmapped_legacy_devices)),
                ]),
                Err(spaces_store::Error::Busy) => error("busy"),
                Err(_) => error("storage_unavailable"),
            }
        }
        "stage" => {
            let (Ok(epoch), Ok(raw)) = (f.uint(3), f.bytes(4)) else {
                return error("invalid_request");
            };
            if f.finish().is_err() || raw.len() > RECEIPT_MAX {
                return error("invalid_request");
            }
            // A retry is checked exactly as a fresh stage.
            let Some((request, until)) =
                verify(&raw, &m.issuers.current(), &m.node_id, &m.boot_id, clock())
                    .filter(|(r, _)| r.space_id == space && r.epoch == epoch)
            else {
                return error("invalid_receipt");
            };
            finish_stage(&m.store, request, until, clock)
        }
        // Whether this Space's private gate is open on verified keeper and
        // witness proofs. Owner-only, host-local: this socket. Never enables:
        // with the gate launched, it configures and starts a Space with a
        // verified genesis as a first private request would, so the host
        // sees ready without waiting for a client.
        "private_gate" => {
            if f.finish().is_err() {
                return error("invalid_request");
            }
            // A Space whose owner chose local authority, naming this
            // server's key: its own state, bound to the Space and its store
            // revision. A keeper-named Space never reads as local, whatever
            // the keeper configuration.
            if let Ok(Some((spaces_store::GroupAuthority::Local { writer }, revision))) =
                m.store.authority(space)
            {
                if writer == engine.signing.public_key().fingerprint() {
                    return crate::local::readiness_reply(space, revision);
                }
            }
            let readiness = crate::gate_config::readiness(space, || {
                crate::genesis::gate_genesis_stored(space, m.store.genesis(space).ok()?)
            });
            crate::gate::reply(space, readiness)
        }
        _ => error("invalid_request"),
    }
}

/// Verify a `mousse-spaces-assignment-v1` stage record exactly as
/// `plus-space-store` does, with the issuer chosen by key ID among the
/// pinned keys.
pub(crate) fn verify(
    raw: &[u8],
    issuers: &IssuerKeys,
    node: &[u8; 32],
    boot: &Id,
    now: u64,
) -> Option<(StageRequest, u64)> {
    let env = SignedEnvelope::decode(raw).ok()?;
    let mut f = Fields::decode(&env.record).ok()?;
    if f.text(1).ok()? != "mousse-spaces-assignment-v1" {
        return None;
    }
    let issuer = issuers.find(&f.fixed::<8>(2).ok()?)?;
    env.verify(issuer).ok()?;
    if f.fixed::<32>(3).ok()? != *node || f.fixed::<16>(4).ok()? != *boot {
        return None;
    }
    let space_id = f.fixed(5).ok()?;
    let epoch = f.uint(6).ok()?;
    if f.text(7).ok()? != "stage" {
        return None;
    }
    let mut limits = Fields::decode(&cbor::encode(&f.optional(8)?)).ok()?;
    let max_people = limits.uint(1).ok()?;
    let max_bytes = limits.uint(2).ok()?;
    limits.finish().ok()?;
    let version = f.uint(9).ok()?;
    let until = f.uint(10).ok()?;
    if epoch != 1
        || version != 1
        || max_people == 0
        || max_bytes == 0
        || now == 0
        || !(1..=30_000).contains(&until.checked_sub(now)?)
        || f.uint(11).ok()? != 1
    {
        return None;
    }
    let job_id = f.fixed(12).ok()?;
    f.finish().ok()?;
    Some((
        StageRequest {
            space_id,
            epoch,
            job_id,
            limits: GroupLimits {
                version,
                max_people,
                max_bytes,
                read_only: false,
            },
        },
        until,
    ))
}

// geteuid and flock need libc; the scope is this module only.
#[cfg(unix)]
#[allow(unsafe_code)]
mod platform {
    use super::*;
    use std::os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        io::AsRawFd,
    };
    use tokio::net::{UnixListener, UnixStream};

    pub struct Listener {
        listener: UnixListener,
        uid: u32,
        // Held for the listener's lifetime: only the holder may bind here.
        _lock: std::fs::File,
    }

    fn refuse(why: &str) -> io::Error {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("admin socket: {why}"),
        )
    }

    fn euid() -> u32 {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() }
    }

    /// Safe-path walk. The parent is a real directory owned by this uid and
    /// closed to group and others. Every ancestor of its resolved path is
    /// owned by root or this uid and not group or world writable; a
    /// root-owned sticky directory such as /tmp is accepted.
    fn check_dirs(path: &Path, uid: u32) -> io::Result<()> {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let meta = std::fs::symlink_metadata(parent)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(refuse("parent is not a directory"));
        }
        if meta.uid() != uid || meta.mode() & 0o022 != 0 {
            return Err(refuse(
                "parent must be owned by this user and not group or world writable",
            ));
        }
        let real = std::fs::canonicalize(parent)?;
        for dir in real.ancestors() {
            let m = std::fs::symlink_metadata(dir)?;
            let owner = m.uid() == uid || m.uid() == 0;
            let closed = m.mode() & 0o022 == 0 || (m.uid() == 0 && m.mode() & 0o1000 != 0);
            if !m.is_dir() || !owner || !closed {
                return Err(refuse(&format!(
                    "{} must be owned by root or this user and not group or world writable",
                    dir.display()
                )));
            }
        }
        Ok(())
    }

    /// `<socket>.lock`, created 0600 without following links, locked
    /// exclusively. A second binder fails here.
    fn lock(path: &Path, uid: u32) -> io::Result<std::fs::File> {
        let mut name = path.as_os_str().to_owned();
        name.push(".lock");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&name)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.uid() != uid {
            return Err(refuse("lock file is not this user's"));
        }
        // SAFETY: a valid open descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "admin socket: another listener holds this path",
            ));
        }
        Ok(file)
    }

    /// Under the lock: remove a stale socket of ours. A live one, a
    /// symlink, another user's socket or any other file is refused.
    fn clear(path: &Path, uid: u32) -> io::Result<()> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        if !meta.file_type().is_socket() || meta.uid() != uid {
            return Err(refuse("path exists and is not a socket of this user"));
        }
        match std::os::unix::net::UnixStream::connect(path) {
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "admin socket: another listener answers on this path",
            )),
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => std::fs::remove_file(path),
            Err(_) => Err(refuse("cannot tell whether the existing socket is live")),
        }
    }

    /// Bind inside a fresh 0700 directory, set 0600, then rename into
    /// place. The umask is never changed and no looser mode is reachable.
    fn bind_private(path: &Path) -> io::Result<std::os::unix::net::UnixListener> {
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        let parent = parent.unwrap_or(Path::new("."));
        let mut tag = [0u8; 8];
        getrandom::fill(&mut tag).map_err(|_| refuse("randomness unavailable"))?;
        let dir = parent.join(format!(".admin-{}", hex::encode(tag)));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let temp = dir.join("s");
        let result = (|| {
            let listener = std::os::unix::net::UnixListener::bind(&temp)?;
            std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600))?;
            std::fs::rename(&temp, path)?;
            Ok(listener)
        })();
        let _ = std::fs::remove_file(&temp);
        let _ = std::fs::remove_dir(&dir);
        result
    }

    impl Listener {
        pub fn bind(path: &Path) -> io::Result<Self> {
            let uid = euid();
            check_dirs(path, uid)?;
            let lock = lock(path, uid)?;
            clear(path, uid)?;
            let listener = bind_private(path)?;
            let meta = std::fs::symlink_metadata(path)?;
            if !meta.file_type().is_socket() || meta.uid() != uid || meta.mode() & 0o777 != 0o600 {
                return Err(refuse("socket was replaced while binding"));
            }
            listener.set_nonblocking(true)?;
            Ok(Self {
                listener: UnixListener::from_std(listener)?,
                uid,
                _lock: lock,
            })
        }
        pub async fn accept(&mut self) -> io::Result<Option<UnixStream>> {
            let (stream, _) = self.listener.accept().await?;
            // Refuse every other user, root included.
            Ok(stream
                .peer_cred()
                .is_ok_and(|c| c.uid() == self.uid)
                .then_some(stream))
        }
    }
    pub async fn connect(path: &Path) -> io::Result<UnixStream> {
        UnixStream::connect(path).await
    }
}

// The owner-only pipe DACL needs Win32 FFI; the scope is this module only.
#[cfg(windows)]
#[allow(unsafe_code)]
mod platform {
    use super::*;
    use std::{ffi::c_void, os::windows::ffi::OsStrExt, path::PathBuf};
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
    };

    /// A protected DACL with one entry: this process's user SID. Not
    /// `OW`, which follows the object owner (possibly Administrators).
    pub fn owner_sddl() -> io::Result<String> {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, HANDLE},
            Security::{
                Authorization::ConvertSidToStringSidW, GetTokenInformation, TokenUser, TOKEN_QUERY,
                TOKEN_USER,
            },
            System::Threading::{GetCurrentProcess, OpenProcessToken},
        };
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: the pseudo-handle is always valid; token is an out pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u64; 64];
        let mut len = 0u32;
        // SAFETY: the buffer is 512 bytes, 8-aligned, and its size is passed.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr() as *mut c_void,
                (buf.len() * 8) as u32,
                &mut len,
            )
        };
        let err = io::Error::last_os_error();
        // SAFETY: token came from OpenProcessToken.
        unsafe { CloseHandle(token) };
        if ok == 0 {
            return Err(err);
        }
        // SAFETY: on success the buffer starts with a TOKEN_USER.
        let sid = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
        let mut text: *mut u16 = std::ptr::null_mut();
        // SAFETY: sid points into buf, which is alive.
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a NUL-terminated string allocated by the call.
        let sid = unsafe {
            let n = (0..).take_while(|&i| *text.add(i) != 0).count();
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
            LocalFree(text as _);
            s
        };
        Ok(format!("D:P(A;;GA;;;{sid})"))
    }

    struct Descriptor(PSECURITY_DESCRIPTOR);
    unsafe impl Send for Descriptor {}
    unsafe impl Sync for Descriptor {}
    impl Drop for Descriptor {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0 as _) };
        }
    }

    pub struct Listener {
        name: PathBuf,
        next: NamedPipeServer,
        sd: Descriptor,
    }

    fn local(path: &Path) -> io::Result<()> {
        let text = path.to_str().ok_or(io::ErrorKind::InvalidInput)?;
        let name = text
            .strip_prefix(r"\\.\pipe\")
            .ok_or(io::ErrorKind::InvalidInput)?;
        if name.is_empty() || name.contains('\\') {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(())
    }

    fn create(name: &Path, sd: &Descriptor, first: bool) -> io::Result<NamedPipeServer> {
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        let mut options = ServerOptions::new();
        options
            .first_pipe_instance(first)
            .reject_remote_clients(true);
        // SAFETY: attrs and the descriptor outlive the call.
        unsafe {
            options.create_with_security_attributes_raw(
                name,
                &mut attrs as *mut SECURITY_ATTRIBUTES as *mut c_void,
            )
        }
    }

    impl Listener {
        pub fn bind(path: &Path) -> io::Result<Self> {
            local(path)?;
            let sddl = owner_sddl()?;
            let wide: Vec<u16> = std::ffi::OsStr::new(&sddl)
                .encode_wide()
                .chain([0])
                .collect();
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            // SAFETY: a valid NUL-terminated string and an out pointer.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            let sd = Descriptor(sd);
            let next = create(path, &sd, true)?;
            Ok(Self {
                name: path.into(),
                next,
                sd,
            })
        }
        pub async fn accept(&mut self) -> io::Result<Option<NamedPipeServer>> {
            self.next.connect().await?;
            let fresh = create(&self.name, &self.sd, false)?;
            Ok(Some(std::mem::replace(&mut self.next, fresh)))
        }
    }
    pub async fn connect(path: &Path) -> io::Result<NamedPipeClient> {
        local(path)?;
        ClientOptions::new().open(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn nothing_is_acknowledged_after_the_receipt_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("managed");
        std::fs::create_dir(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let store = spaces_store::ManagedStore::open(&root).unwrap();
        let request = StageRequest {
            space_id: [1; 16],
            epoch: 1,
            job_id: [2; 16],
            limits: GroupLimits {
                version: 1,
                max_people: 5,
                max_bytes: 1 << 20,
                read_only: false,
            },
        };
        // The deadline passes while staging runs.
        let ticks = Cell::new(0u64);
        let clock = || {
            ticks.set(ticks.get() + 1);
            999 + ticks.get()
        };
        let reply = cbor::encode(&finish_stage(&store, request, 1001, &clock));
        assert_eq!(reply, cbor::encode(&error("stage_refused")));
        // With time left, the same request is answered.
        let reply = finish_stage(&store, request, u64::MAX, &|| 1);
        let mut f = Fields::decode(&cbor::encode(&reply)).unwrap();
        assert_ne!(f.text(1).unwrap(), "error");
    }

    #[test]
    fn an_oversized_roster_is_refused_whole() {
        let small = spaces_store::ManagedRoster {
            epoch: 1,
            seq: 1,
            members: vec![([1; 32], "owner".into())],
            bots: vec![],
        };
        let reply = bounded(roster([2; 16], &small));
        assert_eq!(
            Fields::decode(&cbor::encode(&reply))
                .unwrap()
                .text(1)
                .unwrap(),
            "roster"
        );
        let big = spaces_store::ManagedRoster {
            members: (0..6000u32)
                .map(|i| {
                    let mut r = [0; 32];
                    r[..4].copy_from_slice(&i.to_be_bytes());
                    (r, "member".into())
                })
                .collect(),
            ..small
        };
        assert!(cbor::encode(&roster([2; 16], &big)).len() > ROSTER_REPLY_MAX);
        assert_eq!(
            cbor::encode(&bounded(roster([2; 16], &big))),
            cbor::encode(&error("too_large"))
        );
    }

    /// A connection of the supervisor to a server whose engine is `engine`.
    fn supervisor(engine: &Arc<Engine>, hooks: &Hooks, room: usize) -> tokio::io::DuplexStream {
        supervisor_of(engine, hooks, room, None)
    }

    fn supervisor_of(
        engine: &Arc<Engine>,
        hooks: &Hooks,
        room: usize,
        denials: Option<crate::Denials>,
    ) -> tokio::io::DuplexStream {
        let (ours, theirs) = tokio::io::duplex(room);
        let slot = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        tokio::spawn(serve(
            theirs,
            slot,
            engine.clone(),
            denials,
            crate::Fences::default(),
            crate::GroupWakes::default(),
            hooks.clone(),
            None,
        ));
        ours
    }

    fn settle_request(space: Id) -> Vec<u8> {
        cbor::encode(&Value::Map(vec![
            (1, Value::Text("settle".into())),
            (2, Value::Bytes(space.to_vec())),
            (3, Value::Uint(1)),
            (4, Value::Text("roster".into())),
        ]))
    }

    fn standalone(dir: &Path, hooks: &Hooks) -> Arc<Engine> {
        Arc::new(Engine {
            backend: Backend::standalone(spaces_store::Service::open(dir).unwrap(), None),
            signing: spaces_store::SoftwareKey::from_secret_bytes(&[1; 32]).unwrap(),
            closed: tokio::sync::broadcast::channel(4).0,
            hooks: hooks.clone(),
            turns: Default::default(),
            work: Default::default(),
        })
    }

    /// Limit the pool to the two store threads that `occupy` can hold.
    fn serving(test: impl Future<Output = ()>) {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(test);
    }

    /// Work that occupies both threads until it is told to end.
    async fn occupy(engine: &Arc<Engine>) -> [std::sync::mpsc::Sender<()>; 2] {
        let started = Arc::new(Semaphore::new(0));
        let ends = [(); 2].map(|()| {
            let (end, ended) = std::sync::mpsc::channel::<()>();
            let (engine, started) = (engine.clone(), started.clone());
            tokio::spawn(async move {
                let work = engine.run(move |_| {
                    started.add_permits(1);
                    let _ = ended.recv();
                });
                work.await.unwrap();
            });
            end
        });
        let both = timeout(DEADLINE, started.acquire_many(2)).await;
        drop(both.unwrap().unwrap());
        ends
    }

    #[test]
    fn a_denial_holds_at_once_and_is_confirmed_after_older_work() {
        let dir = tempfile::tempdir().unwrap();
        serving(async {
            let hooks = Hooks::default();
            let engine = standalone(dir.path(), &hooks);
            let denials = crate::Denials::default();
            let mut s = supervisor_of(&engine, &hooks, 4096, Some(denials.clone()));
            let [first, second] = occupy(&engine).await;
            let until = now_ms() + 60_000;
            let request = |op: &str, endpoint: [u8; 32], until: Option<u64>| {
                let mut v = vec![
                    (1, Value::Text(op.into())),
                    (2, Value::Bytes(endpoint.to_vec())),
                ];
                v.extend(until.map(|u| (3, Value::Uint(u))));
                cbor::encode(&Value::Map(v))
            };
            // Lifting a denial waits for nothing.
            let (e, other) = ([7; 32], [8; 32]);
            denials.deny(other, until, now_ms()).unwrap();
            let lift = request("undeny", other, None);
            write_frame(&mut s, &lift).await.unwrap();
            let lifted = timeout(DEADLINE / 2, read_frame(&mut s, REPLY_MAX)).await;
            let lifted = lifted.unwrap().unwrap().unwrap();
            assert!(status_is(&lifted, "undenied"));
            assert!(!denials.denied(&other, now_ms()));

            let seen = denials.seq();
            let began = Instant::now();
            let deny = request("deny", e, Some(until));
            write_frame(&mut s, &deny).await.unwrap();
            let holds = timeout(DEADLINE / 2, denials.wait(e, seen)).await;
            assert!(holds.is_ok(), "the denial waited for a thread");
            assert!(denials.denied(&e, now_ms()));
            // Other sends are not held up meanwhile.
            assert!(timeout(DEADLINE / 5, denials.hold()).await.is_ok());

            let reply = read_frame(&mut s, REPLY_MAX).await.unwrap().unwrap();
            assert_eq!(reply, cbor::encode(&error("busy")));
            assert!(began.elapsed() >= DEADLINE);
            assert!(denials.denied(&e, now_ms()));

            // Sent again: confirmed once all of the older work is over.
            write_frame(&mut s, &deny).await.unwrap();
            let mut reply = std::pin::pin!(read_frame(&mut s, REPLY_MAX));
            drop(first);
            let early = timeout(Duration::from_millis(200), &mut reply).await;
            assert!(early.is_err(), "confirmed while older work ran");
            drop(second);
            let reply = timeout(DEADLINE, reply).await.unwrap().unwrap().unwrap();
            assert!(status_is(&reply, "denied"));
        });
    }

    #[test]
    fn a_question_without_a_thread_is_turned_away_in_time() {
        let dir = tempfile::tempdir().unwrap();
        serving(async {
            let hooks = Hooks::default();
            let engine = standalone(dir.path(), &hooks);
            let l = hooks.listen();
            let threads = occupy(&engine).await;
            let mut s = supervisor(&engine, &hooks, 4096);
            write_frame(&mut s, &settle_request([1; 16])).await.unwrap();
            let reply = timeout(DEADLINE * 2, read_frame(&mut s, REPLY_MAX)).await;
            let reply = reply.expect("no answer in time").unwrap().unwrap();
            assert_eq!(reply, cbor::encode(&error("busy")));
            // It let go of the Space, though both threads are still in use, and
            // is not told before one is free.
            let turn = timeout(DEADLINE / 2, engine.turns.group([1; 16])).await;
            drop(turn.expect("the Space is still taken"));
            assert_eq!(told(&l).await, None);
            drop(threads);
            let free = timeout(DEADLINE, l.next()).await;
            assert_eq!(free.unwrap(), [1; 16]);
            assert_eq!(told(&l).await, None);
        });
    }

    #[test]
    fn a_job_runs_whole_or_never() {
        let dir = tempfile::tempdir().unwrap();
        serving(async {
            let engine = standalone(dir.path(), &Hooks::default());
            // Started in time: its result counts, however late it is.
            let until = Instant::now() + Duration::from_secs(1);
            let slow = engine.run_by(until, move |_| {
                while Instant::now() < until + Duration::from_millis(100) {
                    std::thread::sleep(Duration::from_millis(50));
                }
                1
            });
            assert_eq!(slow.await.unwrap(), Some(1));

            let threads = occupy(&engine).await;
            let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let held = ran.clone();
            let soon = Instant::now() + Duration::from_millis(100);
            let late = engine.run_by(soon, move |_| {
                held.store(true, std::sync::atomic::Ordering::SeqCst)
            });
            assert_eq!(late.await.unwrap(), None);
            assert_eq!(Arc::strong_count(&ran), 1, "it still holds something");
            drop(threads);
            // Both threads took what was queued before this, and it is no more.
            engine.work.finished().await;
            tokio::join!(engine.run(|_| ()), engine.run(|_| ()))
                .0
                .unwrap();
            assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));
        });
    }

    async fn told(l: &crate::hooks::Listener) -> Option<Id> {
        timeout(Duration::from_millis(100), l.next()).await.ok()
    }

    #[tokio::test]
    async fn a_busy_space_is_waited_for_and_told_of_once() {
        let dir = tempfile::tempdir().unwrap();
        let hooks = Hooks::default();
        let engine = standalone(dir.path(), &hooks);
        let l = hooks.listen();
        let held = (
            engine.turns.group([1; 16]).await,
            engine.turns.group([2; 16]).await,
        );
        // Two askers about one Space, one about another, all turned away.
        let ask = |n: u8| {
            let mut s = supervisor(&engine, &hooks, 4096);
            async move {
                write_frame(&mut s, &settle_request([n; 16])).await.unwrap();
                let reply = read_frame(&mut s, REPLY_MAX).await.unwrap().unwrap();
                assert_eq!(reply, cbor::encode(&error("busy")));
            }
        };
        tokio::join!(ask(1), ask(1), ask(2));
        assert_eq!(told(&l).await, None, "nothing is told while it is busy");
        drop(held);
        let mut spaces = [told(&l).await, told(&l).await];
        spaces.sort();
        assert_eq!(spaces, [Some([1; 16]), Some([2; 16])]);
        assert_eq!(told(&l).await, None);
    }

    #[tokio::test]
    async fn a_lost_answer_is_told_of_once_until_one_arrives() {
        let dir = tempfile::tempdir().unwrap();
        let hooks = Hooks::default();
        let engine = standalone(dir.path(), &hooks);
        let l = hooks.listen();
        for first in [true, false, false] {
            let held = engine.turns.group([1; 16]).await;
            let mut s = supervisor(&engine, &hooks, 4096);
            write_frame(&mut s, &settle_request([1; 16])).await.unwrap();
            // Taken: it waits for the turn that the test has.
            let taken = async {
                while engine.turns.queued([1; 16]) < 2 {
                    tokio::task::yield_now().await;
                }
            };
            timeout(DEADLINE, taken).await.unwrap();
            // The supervisor waited long enough.
            drop(s);
            drop(held);
            assert_eq!(told(&l).await, first.then_some([1; 16]));
            assert_eq!(told(&l).await, None);
        }
    }

    /// A roster in parts of which one is always lost: the parts before it do
    /// arrive, and yet the supervisor is told once, not for ever.
    #[tokio::test]
    async fn a_roster_that_never_arrives_whole_is_told_of_once() {
        let whole = spaces_store::ManagedRoster {
            epoch: 1,
            seq: 1,
            members: vec![([1; 32], "member".into()); ROSTER_PART + 1],
            bots: vec![],
        };
        let space = [1; 16];
        let part = |from| cbor::encode(&roster_part(space, whole.clone(), from));
        let hooks = Hooks::default();
        let l = hooks.listen();
        for first in [true, false, false] {
            delivered(&hooks, space, &cbor::encode(&error("too_large")), true);
            delivered(&hooks, space, &part(0), true);
            assert_eq!(told(&l).await, None);
            delivered(&hooks, space, &part(ROSTER_PART as u64), false);
            assert_eq!(told(&l).await, first.then_some(space));
        }
        // The last part arrived: the next lost one is news again.
        delivered(&hooks, space, &part(ROSTER_PART as u64), true);
        delivered(&hooks, space, &part(0), false);
        assert_eq!(told(&l).await, Some(space));
    }

    #[test]
    fn the_parts_of_a_large_roster_join_into_all_of_it() {
        let id = |n: u32| {
            let mut id = [0; 32];
            id[..4].copy_from_slice(&n.to_be_bytes());
            id
        };
        let bot = |n: u32| {
            let mut secret = [7; 32];
            secret[..4].copy_from_slice(&n.to_be_bytes());
            let key = spaces_store::SoftwareKey::from_secret_bytes(&secret).unwrap();
            (key.public_key().as_bytes().to_vec(), id(n))
        };
        let whole = spaces_store::ManagedRoster {
            epoch: 1,
            seq: 9,
            members: (0..7_000).map(|n| (id(n), "member".into())).collect(),
            bots: (0..200).map(bot).collect(),
        };
        let (mut members, mut bots, mut from, mut parts) = (vec![], vec![], 0, 0);
        loop {
            let raw = cbor::encode(&roster_part([2; 16], whole.clone(), from));
            assert!(raw.len() <= ROSTER_REPLY_MAX);
            let mut f = Fields::decode(&raw).unwrap();
            assert_eq!(f.text(1).unwrap(), "roster");
            assert_eq!(f.uint(4).unwrap(), 9);
            members.extend(f.array(5).unwrap());
            bots.extend(f.array(6).unwrap());
            parts += 1;
            match f.optional(7) {
                Some(Value::Uint(next)) => from = next,
                _ => break,
            }
        }
        assert_eq!((parts, members.len(), bots.len()), (3, 7_000, 200));
        let Value::Map(all) = roster([2; 16], &whole) else {
            unreachable!()
        };
        assert_eq!(all[4].1, Value::Array(members));
        assert_eq!(all[5].1, Value::Array(bots));
        // A part of the longest rows, bots, fits too.
        let only_bots = spaces_store::ManagedRoster {
            members: vec![],
            bots: vec![bot(1); ROSTER_PART],
            ..whole.clone()
        };
        let raw = cbor::encode(&roster_part([2; 16], only_bots, 0));
        assert!(raw.len() <= ROSTER_REPLY_MAX);
        // Past the end is a bad request, never an empty roster.
        let past = roster_part([2; 16], whole, 7_201);
        assert_eq!(cbor::encode(&past), cbor::encode(&error("invalid_request")));
    }

    #[test]
    fn a_stage_request_bounds_its_wait_by_the_receipt() {
        let record = cbor::encode(&Value::Map(vec![(10, Value::Uint(1234))]));
        let key = spaces_store::SoftwareKey::from_secret_bytes(&[3; 32]).unwrap();
        let env = SignedEnvelope::sign(record, &key).encode();
        let body = cbor::encode(&Value::Map(vec![
            (1, Value::Text("stage".into())),
            (4, Value::Bytes(env)),
        ]));
        assert_eq!(receipt_deadline(&body), Some(1234));
        let status = cbor::encode(&Value::Map(vec![(1, Value::Text("status".into()))]));
        assert_eq!(receipt_deadline(&status), None);
    }

    #[cfg(windows)]
    #[test]
    fn the_pipe_grants_only_this_user() {
        let sddl = platform::owner_sddl().unwrap();
        assert!(sddl.starts_with("D:P(A;;GA;;;S-1-5-"), "{sddl}");
        assert!(!sddl.contains("OW"), "{sddl}");
        assert_eq!(sddl.matches('(').count(), 1);
    }
}
