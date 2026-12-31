//! One trusted working directory, one ordered pipe, one live request at a time.
mod desktop;
mod paths;
#[cfg(test)]
mod tests;

use mousse_spaces_client::{Operation, Owed, Profile, CAPABILITIES, CAPABILITIES_V1, FRAME, LIMIT};
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};
use std::{
    collections::HashSet,
    io::{self, Read, Write},
    process::ExitCode,
    sync::mpsc,
    time::Duration,
};
use tokio::time::Instant;

const INVALID: &str = "invalid_request";
const STORAGE: &str = "storage_unavailable";
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request<'a> {
    id: u32,
    op: String,
    #[serde(borrow)]
    input: &'a RawValue,
    /// The parent joins a reply too large for one frame from its parts.
    #[serde(default)]
    parts: bool,
}

/// One piece of a request whose input is too large for a frame. The pieces of
/// a request come one after another, the last with `more` false.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Piece {
    id: u32,
    op: String,
    part: String,
    n: u32,
    more: bool,
    #[serde(default)]
    parts: bool,
}

/// What a request asks, besides its input.
struct Envelope {
    id: u32,
    op: String,
    parts: bool,
}

/// The pieces so far of a request.
struct Joining {
    id: u32,
    op: String,
    /// The next piece: a missing one could leave text that is still JSON.
    next: u32,
    /// `None` once it is more than an operation takes: the rest is dropped,
    /// and the request is answered `limit`.
    input: Option<String>,
}
impl Joining {
    fn add(&mut self, part: &str) {
        self.next += 1;
        let fits = |input: &String| input.len() + part.len() < LIMIT;
        self.input = self.input.take().filter(fits).map(|mut input| {
            input.push_str(part);
            input
        });
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Unwatch {
    group_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    version: u32,
    /// What the desktop's readers take past old caps (version 2): announced
    /// to the member's other devices. A desktop sends it only once its
    /// readers take larger values.
    #[serde(default)]
    abilities: Vec<String>,
}

fn object<'a, T: Deserialize<'a>>(raw: &'a str) -> Result<T> {
    if !raw.trim_start().starts_with('{') {
        return Err(INVALID);
    }
    serde_json::from_str(raw).map_err(|_| INVALID)
}

/// The reply, the version, and the abilities the desktop declared (set on
/// the profile once it is loaded).
fn hello(input: &str) -> Result<(Value, u32, Vec<String>)> {
    // Version 1 keeps its original list. Version 2 adds the Group edit ops
    // and `groups.watch`.
    let h = object::<Hello>(input)?;
    match h.version {
        1 if h.abilities.is_empty() => Ok((
            json!({"version":1, "capabilities":CAPABILITIES_V1}),
            1,
            Vec::new(),
        )),
        2 => Ok((
            json!({"version":2, "capabilities":CAPABILITIES.as_slice()}),
            2,
            h.abilities,
        )),
        _ => Err("unsupported"),
    }
}

fn frame(reader: &mut impl Read, first: u8) -> io::Result<Vec<u8>> {
    let mut header = [first, 0, 0, 0];
    reader.read_exact(&mut header[1..])?;
    let len = u32::from_be_bytes(header) as usize;
    if !(3..=FRAME).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = vec![0; len];
    reader.read_exact(&mut data)?;
    if data[0] != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(data)
}

fn write(out: &mut impl Write, value: &Value) -> io::Result<()> {
    let data = serde_json::to_vec(value)?;
    out.write_all(&((data.len() + 1) as u32).to_be_bytes())?;
    out.write_all(&[1])?;
    out.write_all(&data)?;
    out.flush()
}

/// Result bytes in one part. Escaping JSON text inside a JSON string at most
/// doubles it, which still fits a frame.
const PART: usize = 100 * 1024;

fn reply(out: &mut impl Write, id: u32, result: Result<Value>, parts: bool) -> io::Result<()> {
    let result = match result {
        Ok(value) => value,
        Err(err) => return write(out, &json!({"re": id, "error":err})),
    };
    let value = json!({"re": id, "result":result});
    if serde_json::to_vec(&value)?.len() < FRAME {
        return write(out, &value);
    }
    if !parts {
        return write(out, &json!({"re":id,"error":"limit"}));
    }
    let whole = serde_json::to_string(&value["result"])?;
    let mut rest = whole.as_str();
    // Numbered: text without one of its parts can still be valid JSON.
    let mut n = 0;
    while !rest.is_empty() {
        let (part, after) = rest.split_at(rest.floor_char_boundary(PART));
        rest = after;
        write(
            out,
            &json!({"re":id,"part":part,"n":n,"more":!rest.is_empty()}),
        )?;
        n += 1;
    }
    Ok(())
}

/// The hard deadline for startup, a partial frame, a request and every
/// stdout write. Tests may only shorten it.
fn deadline() -> Duration {
    let full = Duration::from_secs(45);
    test_override("MOUSSE_SPACES_STDIO_DEADLINE_MS", full).unwrap_or(full)
}

/// A test-only override in milliseconds, read only in debug builds. A value
/// that does not parse, is zero or exceeds `max` is ignored.
fn test_override(name: &str, max: Duration) -> Option<Duration> {
    if !cfg!(debug_assertions) {
        return None;
    }
    let ms: u64 = std::env::var(name).ok()?.parse().ok()?;
    let value = Duration::from_millis(ms);
    (ms > 0 && value <= max).then_some(value)
}

enum Tick {
    Arm(u64),
    Disarm(u64),
}

/// Exits the process when any armed generation outlives the deadline. Each
/// arm gets its own generation, so a stale disarm never cancels a newer arm.
#[derive(Clone)]
struct Watchdog {
    ticks: mpsc::Sender<Tick>,
    next: std::sync::Arc<std::sync::atomic::AtomicU64>,
}
impl Watchdog {
    fn start() -> Self {
        let limit = deadline();
        let (ticks, rx) = mpsc::channel::<Tick>();
        std::thread::spawn(move || {
            let mut armed: std::collections::HashMap<u64, std::time::Instant> = Default::default();
            loop {
                let now = std::time::Instant::now();
                if armed.values().any(|&until| until <= now) {
                    std::process::exit(1);
                }
                let wait = armed.values().min().map(|&until| until - now);
                let tick = match wait {
                    Some(wait) => match rx.recv_timeout(wait) {
                        Ok(tick) => tick,
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(_) => return,
                    },
                    None => match rx.recv() {
                        Ok(tick) => tick,
                        Err(_) => return,
                    },
                };
                match tick {
                    Tick::Arm(g) => {
                        armed.insert(g, std::time::Instant::now() + limit);
                    }
                    Tick::Disarm(g) => {
                        armed.remove(&g);
                    }
                }
            }
        });
        Self {
            ticks,
            next: Default::default(),
        }
    }
    fn arm(&self) -> u64 {
        let g = self.next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let _ = self.ticks.send(Tick::Arm(g));
        g
    }
    fn disarm(&self, g: u64) {
        let _ = self.ticks.send(Tick::Disarm(g));
    }
}

fn run() -> io::Result<()> {
    // Include startup, partial pipe reads, synchronous storage and every
    // stdout write in the hard deadline. Between complete calls the parent
    // may leave us idle, but never stop draining our output.
    let dog = Watchdog::start();
    let startup = dog.arm();
    // Frames are read on their own thread so pushed events can be written
    // while the parent is idle. A partial frame arms its own generation.
    let (frames, mut incoming) = tokio::sync::mpsc::channel::<io::Result<(u64, Vec<u8>)>>(1);
    let reader_dog = dog.clone();
    std::thread::spawn(move || {
        let mut reader = io::stdin().lock();
        loop {
            let mut first = [0];
            match reader.read(&mut first) {
                Ok(0) => return,
                Ok(_) => {}
                Err(e) => {
                    let _ = frames.blocking_send(Err(e));
                    return;
                }
            }
            let g = reader_dog.arm();
            let frame = frame(&mut reader, first[0]).map(|f| (g, f));
            let failed = frame.is_err();
            if frames.blocking_send(frame).is_err() || failed {
                return;
            }
        }
    });
    // Serve on a thread with a fixed stack. Windows gives the main thread
    // only 1 MiB (Linux 8 MiB), and deep operations such as a journaled
    // command replay overflowed it there.
    std::thread::Builder::new()
        .name("serve".into())
        .stack_size(STACK)
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(serve(&mut incoming, &dog, startup))
        })?
        .join()
        .map_err(|_| io::Error::other("serve thread panicked"))?
}

/// The serving thread's stack: the Linux main-thread default on every platform.
const STACK: usize = 8 << 20;

/// Write one frame under its own watchdog generation.
fn guarded(dog: &Watchdog, out: &mut impl Write, value: &Value) -> io::Result<()> {
    let g = dog.arm();
    let result = write(out, value);
    dog.disarm(g);
    result
}

async fn serve(
    incoming: &mut tokio::sync::mpsc::Receiver<io::Result<(u64, Vec<u8>)>>,
    dog: &Watchdog,
    startup: u64,
) -> io::Result<()> {
    let mut writer = io::stdout().lock();
    let mut ids = HashSet::new();
    let mut profile: Option<Profile> = None;
    let mut version = 0;
    let queue = Queue::default();
    let mut watches = tokio::task::JoinSet::new();
    let mut next_watch = 0u64;
    let mut running = std::collections::HashMap::new();
    let mut unwatched: Vec<u64> = Vec::new();
    let delay = test_event_delay();
    let mut joining: Option<Joining> = None;
    let mut later = Later::default();
    // The last request may still have pieces to come.
    while ids.len() < 65_536 || joining.is_some() {
        let next = async {
            tokio::select! {
                data = incoming.recv() => Next::Request(data),
                event = queue.next() => Next::Event(event),
            }
        };
        let next = tokio::select! {
            biased;
            () = later.overdue() => Next::Owed,
            next = next => next,
            () = later.quiet() => Next::Owed,
        };
        let (generation, data) = match next {
            Next::Request(Some(data)) => data?,
            Next::Request(None) => break,
            Next::Owed => {
                if let (Some(p), Some((watch, owed))) = (profile.as_mut(), later.take()) {
                    if queue.live(watch) {
                        if let Some(mut event) = p.settle(&owed).await {
                            event["watchId"] = json!(watch.to_string());
                            queue.push(watch, event);
                        }
                        for ev in p.take_events() {
                            guarded(dog, &mut writer, &ev)?;
                        }
                    }
                }
                continue;
            }
            Next::Event(event) => {
                later.waited += 1;
                if let Some(delay) = delay {
                    tokio::time::sleep(delay).await;
                }
                // Taken again after the pause: a barrier may have dropped it.
                if let Some(event) = queue.take_if_current(event) {
                    guarded(dog, &mut writer, &event)?;
                    // A private change may be a request for this owner's
                    // personal bot: raise its approval card, once.
                    if let (Some(p), Some((group, conversation))) =
                        (profile.as_mut(), private_change(&event))
                    {
                        p.raise_approvals(&group, Some(&conversation)).await;
                        for ev in p.take_events() {
                            if version >= 2 {
                                guarded(dog, &mut writer, &ev)?;
                            }
                        }
                    }
                }
                while watches.try_join_next().is_some() {}
                continue;
            }
        };
        let raw = std::str::from_utf8(&data[1..]).map_err(|_| io::ErrorKind::InvalidData)?;
        let whole: String;
        let (req, input) = if let Ok(piece) = object::<Piece>(raw) {
            let same = |j: &Joining| (j.id, &j.op, j.next) == (piece.id, &piece.op, piece.n);
            if !joining.as_ref().map_or_else(
                || piece.id != 0 && piece.n == 0 && ids.insert(piece.id),
                same,
            ) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let held = joining.get_or_insert_with(|| Joining {
                id: piece.id,
                op: piece.op.clone(),
                next: 0,
                input: Some(String::new()),
            });
            held.add(&piece.part);
            if piece.more {
                dog.disarm(generation);
                continue;
            }
            let joined = joining.take().and_then(|j| j.input);
            whole = joined.unwrap_or_default();
            (
                Envelope {
                    id: piece.id,
                    op: piece.op,
                    parts: piece.parts,
                },
                whole.as_str(),
            )
        } else {
            let req: Request = object(raw).map_err(|_| io::ErrorKind::InvalidData)?;
            if joining.is_some() || req.id == 0 || !ids.insert(req.id) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let input = req.input.get();
            (
                Envelope {
                    id: req.id,
                    op: req.op,
                    parts: req.parts,
                },
                input,
            )
        };
        let result = if input.is_empty() {
            // A request in one frame always has an input.
            Err("limit")
        } else if let Some(p) = profile.as_mut() {
            if req.op == "hello" {
                Err(INVALID)
            } else if req.op == "groups.watch" {
                // Pushed events go only to a parent that said hello v2.
                if version < 2 {
                    Err("unsupported")
                } else {
                    let result = p.start_watch(input).await.map_err(|e| e.code()).map(
                        |(mut value, w, owed)| {
                            next_watch += 1;
                            value["watchId"] = json!(next_watch.to_string());
                            queue.open(next_watch, w.group_id());
                            let task = watches.spawn(forward(w, next_watch, queue.clone()));
                            running.insert(next_watch, task);
                            later.owe(next_watch, owed);
                            value
                        },
                    );
                    // Hosted Groups raise pass events before the reply to `groups.watch`.
                    for ev in p.take_events() {
                        if version >= 2 {
                            guarded(dog, &mut writer, &ev)?;
                        }
                    }
                    result
                }
            } else if req.op == "groups.unwatch" {
                if version < 2 {
                    Err("unsupported")
                } else {
                    object::<Unwatch>(input).map(|u| {
                        unwatched.clear();
                        // Same barrier as an ended watch: queued notices are
                        // dropped and `ended` is its last frame, after this reply.
                        let ended = queue.unwatch(&p.watched_handle(&u.group_id));
                        unwatched.extend(ended.iter().copied());
                        for id in &ended {
                            if let Some(task) = running.remove(id) {
                                task.abort();
                            }
                        }
                        json!({"groupId":u.group_id,"unwatched":!ended.is_empty()})
                    })
                }
            } else {
                let op = serde::de::value::StrDeserializer::<serde::de::value::Error>::new(&req.op);
                let result = match Operation::deserialize(op) {
                    // The runner's view of a personal bot: version 2 only.
                    Ok(Operation::RightsRead)
                        if version < 2 && mousse_spaces_client::runner_asked(input) =>
                    {
                        Err("access_denied")
                    }
                    // Hosted Groups need events, so their operations are version 2 only.
                    Ok(op)
                        if version >= 2
                            || !matches!(
                                op,
                                Operation::Create
                                    | Operation::CreateStatus
                                    | Operation::PassSupply
                                    | Operation::IssuersSet
                                    | Operation::BotsPrepare
                                    | Operation::BotsRegister
                                    | Operation::BotsApprove
                                    | Operation::BotsRemove
                                    | Operation::BotsList
                                    | Operation::BotsPending
                                    | Operation::BotsMentions
                                    | Operation::BotsReply
                                    | Operation::BotsReplyStatus
                                    | Operation::BotsLimitsRead
                                    | Operation::BotsLimitsSet
                                    | Operation::Retention
                                    | Operation::ChannelPosting
                                    | Operation::ChannelMute
                                    | Operation::Leave
                                    | Operation::Delete
                                    | Operation::TransferOffer
                                    | Operation::TransferPending
                                    | Operation::TransferAccept
                                    | Operation::TransferStatus
                                    | Operation::ApprovalsDraftContext
                                    | Operation::ApprovalsDraftSupply
                                    | Operation::ApprovalsDraftFail
                                    | Operation::OwnerRequests
                                    | Operation::OwnerCommit
                                    | Operation::OwnerJournalRead
                                    | Operation::OwnerJournalAppend
                                    | Operation::OwnerReceipts
                                    | Operation::OwnerReceiptsRecord
                                    | Operation::OwnerPublicationLookup
                                    | Operation::OwnerPublicationCommit
                                    | Operation::OwnerCurrent
                                    | Operation::OwnerVerified
                                    | Operation::WakeTake
                                    | Operation::WakeVerified
                                    | Operation::WakeOpen
                                    | Operation::OwnerToolsObserve
                                    | Operation::OwnerSession
                                    | Operation::OwnerAccess
                                    | Operation::OwnerReceipt
                                    | Operation::PersonalList
                                    | Operation::PersonalAdd
                                    | Operation::PersonalStatus
                                    | Operation::PhonePersonalReserve
                                    | Operation::PhonePersonalConfirm
                                    | Operation::PhonePersonalEnd
                                    | Operation::PhonePersonalExpire
                                    | Operation::PhonePersonalStatus
                                    | Operation::PhonePersonalPending
                                    | Operation::PhonePersonalRevoke
                                    | Operation::ServersList
                                    | Operation::ServersRemove
                                    | Operation::ServerReview
                                    | Operation::ServerTrust
                                    | Operation::Reactions
                                    | Operation::React
                                    | Operation::Abilities
                            ) =>
                    {
                        p.request(op, input).await.map_err(|e| e.code())
                    }
                    _ => Err("unsupported"),
                };
                // Pass events go just before the reply that raised them.
                for ev in p.take_events() {
                    if version >= 2 {
                        guarded(dog, &mut writer, &ev)?;
                    }
                }
                // Wakes only to a version 2 desktop session; taken only then,
                // so they wait for one rather than being lost.
                if version >= 2 {
                    for ev in p.take_wakes() {
                        guarded(dog, &mut writer, &ev)?;
                    }
                }
                result
            }
        } else if req.op == "hello" {
            hello(input).and_then(|(mut response, v, declared)| {
                let mut loaded = desktop::load()?;
                version = v;
                if version >= 2 {
                    response["capabilities"] = json!(loaded.capabilities());
                }
                // Only when declared: the reply stays as it was for others.
                if !declared.is_empty() {
                    response["abilities"] = json!(loaded.declare_abilities(&declared));
                }
                profile = Some(loaded);
                if version < 2 {
                    if let Some(p) = profile.as_mut() {
                        p.hide_hosted();
                        p.without_floor();
                    }
                }
                Ok(response)
            })
        } else {
            Err(INVALID)
        };
        let greeted = req.op == "hello" && result.is_ok();
        let g = dog.arm();
        reply(&mut writer, req.id, result, req.parts)?;
        dog.disarm(g);
        // An unwatch's final frames follow its reply before anything else,
        // so they can never be read as the end of a later watch.
        for event in queue.take_watches(&std::mem::take(&mut unwatched)) {
            guarded(dog, &mut writer, &event)?;
        }
        // After the first version 2 hello (so after a restart): draft jobs
        // still waiting for this owner's desktop are announced again, with
        // no watch needed. After the reply, never part of it; bounded.
        if greeted && version >= 2 {
            if let Some(p) = profile.as_mut() {
                p.announce_drafts().await;
                for ev in p.take_events() {
                    guarded(dog, &mut writer, &ev)?;
                }
            }
        }
        if profile.is_none() {
            break;
        }
        dog.disarm(startup);
        dog.disarm(generation);
        later.served();
        while watches.try_join_next().is_some() {}
    }
    Ok(())
}

/// What the serving loop does next.
enum Next {
    Request(Option<io::Result<(u64, Vec<u8>)>>),
    Event((u64, Value)),
    Owed,
}

/// What started watches still owe their Groups, each with its watch. One at a
/// time is done, once the parent asked nothing for [`QUIET`], so a request
/// waits for one at most. After [`TURNS`] requests and events one is done
/// anyway: those that never stop do not hold it off.
struct Later {
    owed: std::collections::VecDeque<(u64, Owed)>,
    /// Requests and events since the last one was done.
    waited: u32,
    answered: Instant,
}
/// Longer than an app needs between two requests of the same screen: the
/// desktop took 107 ms while it drew its first channel.
const QUIET: Duration = Duration::from_millis(300);
const TURNS: u32 = 16;

impl Default for Later {
    fn default() -> Self {
        Self {
            owed: Default::default(),
            waited: 0,
            answered: Instant::now(),
        }
    }
}
impl Later {
    /// A newer watch of a Group takes over what an older one still owes it.
    fn owe(&mut self, watch: u64, owed: Vec<Owed>) {
        if self.owed.is_empty() {
            self.waited = 0;
        }
        self.owed.retain(|(_, o)| !owed.contains(o));
        self.owed.extend(owed.into_iter().map(|o| (watch, o)));
    }
    fn served(&mut self) {
        self.waited += 1;
        self.answered = Instant::now();
    }
    /// Resolves when something owed waited long enough.
    async fn overdue(&self) {
        if self.owed.is_empty() || self.waited < TURNS {
            std::future::pending::<()>().await;
        }
    }
    /// Resolves when something is owed and the parent is quiet.
    async fn quiet(&self) {
        if self.owed.is_empty() {
            std::future::pending::<()>().await;
        }
        tokio::time::sleep_until(self.answered + QUIET).await;
    }
    fn take(&mut self) -> Option<(u64, Owed)> {
        self.waited = 0;
        self.owed.pop_front()
    }
}

/// Soft threshold per watch before queued mention messages also coalesce to
/// the newest head per channel. Plain messages, revisions, read marks and floor
/// resets always coalesce so memory stays bounded without ending the watch.
const QUEUED: usize = 256;

fn decimal_field(event: &Value, key: &str) -> u64 {
    event
        .get(key)
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

#[derive(Default)]
struct Pending {
    /// Notices in write order, tagged with their watch.
    items: std::collections::VecDeque<(u64, Value)>,
    /// Watches that have not ended yet, with their Group handle.
    live: std::collections::HashMap<u64, String>,
}

/// The IPC event queue. Memory is bounded by merging updates to the newest
/// state per watch/channel rather than dropping notices or ending the watch.
/// When a watch ends (for example on `access_denied`), its unwritten notices
/// are dropped and its `ended` notice is the next and last one written for it:
/// a revocation barrier per watch.
#[derive(Clone, Default)]
struct Queue(std::sync::Arc<(std::sync::Mutex<Pending>, tokio::sync::Notify)>);
impl Queue {
    fn lock(&self) -> std::sync::MutexGuard<'_, Pending> {
        self.0 .0.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn open(&self, watch: u64, group: &str) {
        self.lock().live.insert(watch, group.to_owned());
    }
    fn live(&self, watch: u64) -> bool {
        self.lock().live.contains_key(&watch)
    }
    /// End every live watch of `group` as `unwatched`; returns their IDs.
    fn unwatch(&self, group: &str) -> Vec<u64> {
        let ids: Vec<u64> = {
            let p = self.lock();
            let mut ids: Vec<u64> = p
                .live
                .iter()
                .filter(|(_, g)| g.as_str() == group)
                .map(|(id, _)| *id)
                .collect();
            ids.sort_unstable();
            ids
        };
        for id in &ids {
            self.end(*id, "unwatched", &json!(group));
        }
        ids
    }
    /// Queue a notice, merging redundant updates in place instead of ending
    /// the watch on backpressure. Returns `false` once the watch has ended.
    fn push(&self, watch: u64, event: Value) -> bool {
        let mut p = self.lock();
        if !p.live.contains_key(&watch) {
            return false;
        }
        let reason = event.get("reason").and_then(Value::as_str);
        let channel = event.get("channelId").and_then(Value::as_str);
        let merged = match (event.get("ev").and_then(Value::as_str), reason) {
            (Some("groups.changed"), Some("revision")) => {
                if let Some((_, existing)) = p.items.iter_mut().find(|(w, v)| {
                    *w == watch && v.get("reason").and_then(Value::as_str) == Some("revision")
                }) {
                    let mut merged = event.clone();
                    let ids = |v: &Value, key: &str| -> std::collections::BTreeSet<String> {
                        v.get(key)
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default()
                    };
                    let old_added = ids(existing, "channelsAdded");
                    let old_removed = ids(existing, "channelsRemoved");
                    let new_added = ids(&event, "channelsAdded");
                    let new_removed = ids(&event, "channelsRemoved");
                    let net_added: Vec<String> = old_added
                        .union(&new_added)
                        .filter(|id| !new_removed.contains(*id))
                        .cloned()
                        .collect();
                    let net_removed: Vec<String> = old_removed
                        .union(&new_removed)
                        .filter(|id| !new_added.contains(*id))
                        .cloned()
                        .collect();
                    if net_added.is_empty() {
                        merged.as_object_mut().unwrap().remove("channelsAdded");
                    } else {
                        merged["channelsAdded"] = json!(net_added);
                    }
                    if net_removed.is_empty() {
                        merged.as_object_mut().unwrap().remove("channelsRemoved");
                    } else {
                        merged["channelsRemoved"] = json!(net_removed);
                    }
                    *existing = merged;
                    true
                } else {
                    false
                }
            }
            (Some("groups.changed"), Some("read")) if channel.is_some() => {
                if let Some((_, existing)) = p.items.iter_mut().find(|(w, v)| {
                    *w == watch
                        && v.get("reason").and_then(Value::as_str) == Some("read")
                        && v.get("channelId").and_then(Value::as_str) == channel
                }) {
                    if decimal_field(&event, "maxRead") >= decimal_field(existing, "maxRead") {
                        *existing = event.clone();
                    }
                    true
                } else {
                    false
                }
            }
            (Some("groups.changed"), Some("reset")) if channel.is_some() => {
                let floor = decimal_field(&event, "floor");
                p.items.retain(|(w, v)| {
                    !(*w == watch
                        && v.get("reason").and_then(Value::as_str) == Some("message")
                        && v.get("channelId").and_then(Value::as_str) == channel
                        && decimal_field(v, "head") <= floor)
                });
                if let Some((_, existing)) = p.items.iter_mut().find(|(w, v)| {
                    *w == watch
                        && v.get("reason").and_then(Value::as_str) == Some("reset")
                        && v.get("channelId").and_then(Value::as_str) == channel
                }) {
                    if floor >= decimal_field(existing, "floor") {
                        *existing = event.clone();
                    }
                    true
                } else {
                    false
                }
            }
            // One notice per message, at its highest version: notices for
            // different messages never replace each other.
            (Some("groups.changed"), Some("reaction")) if channel.is_some() => {
                let message = event.get("messageId").and_then(Value::as_str);
                if let Some((_, existing)) = p.items.iter_mut().find(|(w, v)| {
                    *w == watch
                        && v.get("reason").and_then(Value::as_str) == Some("reaction")
                        && v.get("channelId").and_then(Value::as_str) == channel
                        && v.get("messageId").and_then(Value::as_str) == message
                }) {
                    if decimal_field(&event, "version") >= decimal_field(existing, "version") {
                        *existing = event.clone();
                    }
                    true
                } else {
                    false
                }
            }
            (Some("groups.changed"), Some("message")) if channel.is_some() => {
                let has_mentions = event.get("mentions").is_some();
                let over_soft_cap = p.items.iter().filter(|(w, _)| *w == watch).count() >= QUEUED;
                let existing = p.items.iter_mut().find(|(w, v)| {
                    *w == watch
                        && v.get("reason").and_then(Value::as_str) == Some("message")
                        && v.get("channelId").and_then(Value::as_str) == channel
                        && (over_soft_cap || v.get("mentions").is_none() || has_mentions)
                });
                if let Some((_, existing)) = existing {
                    if decimal_field(&event, "head") >= decimal_field(existing, "head") {
                        *existing = event.clone();
                    }
                    if over_soft_cap {
                        // Collapse all earlier queued messages for this channel
                        // down to the single newest entry so memory stays bounded.
                        let newest_head = decimal_field(existing, "head");
                        let kept = existing.clone();
                        let mut placed = false;
                        p.items.retain_mut(|(w, v)| {
                            let same = *w == watch
                                && v.get("reason").and_then(Value::as_str) == Some("message")
                                && v.get("channelId").and_then(Value::as_str) == channel;
                            if !same {
                                return true;
                            }
                            if !placed && decimal_field(v, "head") == newest_head {
                                *v = kept.clone();
                                placed = true;
                                true
                            } else {
                                false
                            }
                        });
                    }
                    true
                } else {
                    false
                }
            }
            _ => false,
        };
        if !merged {
            p.items.push_back((watch, event));
        }
        drop(p);
        self.0 .1.notify_one();
        true
    }
    /// End a watch: drop its unwritten notices and queue its end notice.
    fn end(&self, watch: u64, error: &str, group: &Value) -> bool {
        let mut p = self.lock();
        if p.live.remove(&watch).is_some() {
            p.items.retain(|(w, _)| *w != watch);
            p.items.push_back((
                watch,
                json!({"ev":"groups.changed","groupId":group,"watchId":watch.to_string(),
                    "reason":"ended","error":error}),
            ));
        }
        drop(p);
        self.0 .1.notify_one();
        false
    }
    /// Remove and return every queued notice of `watches`, in order.
    fn take_watches(&self, watches: &[u64]) -> Vec<Value> {
        if watches.is_empty() {
            return Vec::new();
        }
        let mut p = self.lock();
        let mut taken = Vec::new();
        p.items.retain(|(w, v)| {
            let mine = watches.contains(w);
            if mine {
                taken.push(v.clone());
            }
            !mine
        });
        taken
    }
    /// Wait for the oldest notice without removing it.
    async fn next(&self) -> (u64, Value) {
        loop {
            let notified = self.0 .1.notified();
            if let Some(front) = self.lock().items.front().cloned() {
                return front;
            }
            notified.await;
        }
    }
    /// Remove and return `event` if it is still the oldest notice.
    fn take_if_current(&self, event: (u64, Value)) -> Option<Value> {
        let mut p = self.lock();
        if p.items.front() == Some(&event) {
            p.items.pop_front().map(|(_, v)| v)
        } else {
            None
        }
    }
}

/// Test hook: pause before each pushed event is written.
fn test_event_delay() -> Option<Duration> {
    test_override(
        "MOUSSE_SPACES_STDIO_TEST_EVENT_DELAY_MS",
        Duration::from_secs(2),
    )
}

/// The Group and conversation of a watch's private-change notice.
fn private_change(event: &Value) -> Option<(String, String)> {
    if event["ev"] != "groups.changed"
        || event["reason"] != "permissions"
        || event["what"] != "private"
    {
        return None;
    }
    Some((
        event["groupId"].as_str()?.to_owned(),
        event["conversationId"].as_str()?.to_owned(),
    ))
}

/// Queue one watch's events until it ends.
async fn forward(mut watch: mousse_spaces_client::Watch, id: u64, queue: Queue) {
    loop {
        match watch.next().await {
            Ok(mut event) => {
                if event["ev"] == "groups.changed" {
                    event["watchId"] = json!(id.to_string());
                }
                if !queue.push(id, event) {
                    return;
                }
            }
            Err(e) => {
                queue.end(id, e.code(), &json!(watch.group_id()));
                return;
            }
        }
    }
}

/// A bounded, one-shot offline preview before desktop provisions a profile.
fn preview_hosted_join() -> io::Result<()> {
    let mut locator = String::new();
    io::stdin()
        .take(spaces_client::locator::MAX_INPUT as u64 + 1)
        .read_to_string(&mut locator)?;
    let value = mousse_spaces_client::preview_hosted_join(&locator)
        .unwrap_or_else(|e| json!({"error":e.code()}));
    serde_json::to_writer(io::stdout(), &value)?;
    Ok(())
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    if args.next().is_some() {
        return ExitCode::FAILURE;
    }
    match command.as_deref().and_then(|arg| arg.to_str()) {
        Some("stdio") if run().is_ok() => ExitCode::SUCCESS,
        Some("preview-hosted-join") if preview_hosted_join().is_ok() => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}
