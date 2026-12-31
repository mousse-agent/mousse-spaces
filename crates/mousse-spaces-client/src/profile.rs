use crate::{
    paths::check, Endpoint, Id, PublicKey, RawSignature, Result, SignerError, SpaceRecord,
    SpaceSigner, Trust, STORAGE,
};
use mousse_net_core::identity::SoftwareKey;
use rusqlite::{Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use spaces_client::{Address, Connections, Kept};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, RwLock,
    },
    time::Duration,
};
use zeroize::Zeroizing;

/// Trusted local provisioning. The device must already belong to this Group.
pub struct Enrollment {
    pub group: Id,
    pub signer: Box<dyn SpaceSigner>,
}

/// One private server the host trusts, and the Groups provisioned on it.
pub struct PrivateServer {
    pub endpoint: Endpoint,
    pub enrollments: Vec<Enrollment>,
}

/// Where a Group lives. A login reads only this, so one Group's requests and
/// proofs never reach the server of another.
pub(crate) enum Home {
    Private(Arc<Endpoint>),
    /// Hosted by Mousse Plus. Its node and passes come from the parent; the
    /// key never leaves `client.sqlite`.
    Plus(Box<Hosted>),
}

pub(crate) struct Binding {
    pub handle: String,
    pub group: Id,
    pub(crate) public: PublicKey,
    signer: Box<dyn SpaceSigner>,
    pub(crate) home: Home,
    /// This device's connection to this Group between two requests. It ends
    /// with the binding: when the Group is left, the account signs out or the
    /// profile closes.
    pub(crate) kept: Kept,
}

impl Binding {
    pub(crate) fn hosted(&self) -> Option<&Hosted> {
        match &self.home {
            Home::Plus(hosted) => Some(hosted),
            Home::Private(_) => None,
        }
    }
    /// Whether this is the hosted Group on this Space. A private Group can
    /// have the same ID: whatever concerns Plus must ask here.
    pub(crate) fn hosts(&self, space: Id) -> bool {
        self.group == space && self.hosted().is_some()
    }
    /// Whether this is on the private server with this signing key.
    pub(crate) fn on(&self, server: &PublicKey) -> bool {
        matches!(&self.home, Home::Private(e) if e.server == *server)
    }
}

/// What the parent supplied for one hosted Space or creation.
#[derive(Clone)]
pub(crate) struct Supplied {
    pub endpoint: Endpoint,
    pub pass: Vec<u8>,
    pub expires: u64,
    /// The pinned key that signed the pass. Rechecked at every use.
    pub issuer: PublicKey,
}

/// The pinned Mousse Plus issuer keys, shared with every hosted binding so a
/// refresh takes effect at the next use of any cached pass.
pub(crate) type Pins = Arc<RwLock<Vec<PublicKey>>>;

pub(crate) fn pinned(pins: &Pins, key: &PublicKey) -> bool {
    pins.read().is_ok_and(|p| p.contains(key))
}

/// Refuse a pass this close to expiry, and ask for a new one this early.
pub(crate) const MARGIN_MS: u64 = 5_000;
const RENEW_MS: u64 = 60_000;
pub(crate) const PASS_REQUIRED: crate::Failure = crate::Failure("pass_required");

/// Live bot sessions kept open per hosted Group, so a bot can `reauth` in
/// place. A cache, not a limit: the least recently used session is closed
/// first, and a bot without one opens a new session on its next request.
pub(crate) const MAX_BOT_SESSIONS: usize = 4;

/// One live hosted bot session, kept across requests so it can `reauth` in place.
pub(crate) struct BotSession {
    pub client: spaces_client::BotClient<'static>,
    pub address: Address,
    pub server: PublicKey,
    pub pass: Vec<u8>,
    pub expires: u64,
    pub used: u64,
}

/// Optional platform keystore backing newly enrolled hosted Group device keys
/// (iOS Secure Enclave / Android Keystore). Grandfathered software keys stored
/// as 32-byte secrets in `client.sqlite` keep working untouched.
pub trait HostedKeyStore: Send + Sync {
    /// Create and durably persist a new key for `space`, returning `(alias, signer)`.
    fn create(&self, space: Id)
        -> std::result::Result<(String, Box<dyn SpaceSigner>), SignerError>;
    /// Reopen an existing key previously created under `alias`.
    fn open(&self, alias: &str) -> std::result::Result<Box<dyn SpaceSigner>, SignerError>;
    /// Delete a key created under `alias` (called on unlink/sign-out).
    fn delete(&self, alias: &str);
}

/// How long a Group whose fresh pass the node refused stays out of
/// `groups.list` logins. Opening it always tries again.
pub(crate) const REFUSED_MS: u64 = 60_000;

/// Whether the node admits this device, as its answers told so far. An open
/// watch that renews its pass learns it too.
#[derive(Default)]
pub(crate) struct Admission(Mutex<Admitted>);

#[derive(Default)]
struct Admitted {
    /// The supplied pass has not been presented to the node yet.
    fresh: bool,
    /// Fresh passes the node refused in a row since it last admitted us.
    refusals: u64,
    /// All of them ever. It never goes back.
    refused: u64,
    /// When the node last refused a fresh pass for the final time (0: never).
    refused_at: u64,
}

impl Admission {
    fn state(&self) -> std::sync::MutexGuard<'_, Admitted> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// The node accepted a login.
    fn accepted(&self) {
        let mut state = self.state();
        (state.fresh, state.refusals, state.refused_at) = (false, 0, 0);
    }
    /// The node refused a fresh pass. True when it did so twice in a row.
    fn refuse(&self, now: u64) -> bool {
        let mut state = self.state();
        state.fresh = false;
        state.refusals += 1;
        state.refused += 1;
        let last = state.refusals > 1;
        if last {
            state.refused_at = now.max(1);
        }
        last
    }
    /// All refusals so far: what an open socket passes to [`Self::renewed`]
    /// when it begins to renew.
    pub(crate) fn refused(&self) -> u64 {
        self.state().refused
    }
    /// The node took a pass on an open socket. That ends the refusals from
    /// before it was sent, unless another came while the answer was on its
    /// way. `current` when it is the supplied pass, and no newer one is.
    pub(crate) fn renewed(&self, refused: u64, current: bool) {
        let mut state = self.state();
        if state.refused != refused {
            return;
        }
        (state.refusals, state.refused_at) = (0, 0);
        if current {
            state.fresh = false;
        }
    }
}

pub(crate) struct Hosted {
    /// Joined members have no creation journal in the parent.
    pub(crate) joined: bool,
    supplied: Mutex<Option<Supplied>>,
    need: AtomicBool,
    admission: Arc<Admission>,
    bot_supplied: Mutex<HashMap<[u8; 32], Supplied>>,
    bot_needs: Mutex<Vec<([u8; 32], PublicKey)>>,
    bot_sessions: tokio::sync::Mutex<HashMap<[u8; 32], BotSession>>,
    pins: Pins,
    pass_tx: tokio::sync::watch::Sender<Option<Supplied>>,
    /// The hello-time draft announcement skipped this Group (no live member
    /// pass then); the first matching live `open` pass runs it, once.
    announce_waiting: AtomicBool,
}
impl Hosted {
    /// Whether a live member pass is held now that no call would ask to
    /// renew: an `open` pass from a pinned issuer, further from expiry than
    /// the renewal window. Asks for nothing and changes nothing.
    pub(crate) fn holds_live_pass(&self) -> bool {
        let Ok(now) = spaces_client::now() else {
            return false;
        };
        self.supplied.lock().is_ok_and(|s| {
            s.as_ref().is_some_and(|s| {
                pinned(&self.pins, &s.issuer) && s.expires > now.saturating_add(RENEW_MS)
            })
        })
    }
    /// The draft announcement waits for this Group's next live member pass.
    pub(crate) fn wait_announce(&self) {
        self.announce_waiting.store(true, Ordering::Relaxed);
    }
    /// Whether an announcement was waiting; it waits no longer.
    pub(crate) fn take_announce(&self) -> bool {
        self.announce_waiting.swap(false, Ordering::Relaxed)
    }
    /// A live `open` pass and its node, or `pass_required` after asking the
    /// parent for one. A pass close to expiry is used once more while a
    /// renewal is requested.
    pub fn usable(&self) -> Result<Supplied> {
        let now = spaces_client::now().map_err(|_| crate::UNAVAILABLE)?;
        let current = self.supplied.lock().map_err(|_| STORAGE)?.clone();
        match current {
            Some(s) if !pinned(&self.pins, &s.issuer) => {
                // Its issuer is no longer pinned: never use it.
                self.reject();
                Err(PASS_REQUIRED)
            }
            Some(s) if s.expires > now.saturating_add(MARGIN_MS) => {
                if s.expires <= now.saturating_add(RENEW_MS) {
                    self.need.store(true, Ordering::Relaxed);
                }
                Ok(s)
            }
            _ => {
                self.need.store(true, Ordering::Relaxed);
                Err(PASS_REQUIRED)
            }
        }
    }
    /// A live `bot` pass for the bot with key hash `hash`, or `pass_required`
    /// after asking the parent for one. A pass close to expiry is used once
    /// more while a renewal is requested.
    pub fn bot_usable(&self, hash: [u8; 32], public: PublicKey) -> Result<Supplied> {
        let now = spaces_client::now().map_err(|_| crate::UNAVAILABLE)?;
        let current = self
            .bot_supplied
            .lock()
            .map_err(|_| STORAGE)?
            .get(&hash)
            .cloned();
        match current {
            Some(s) if !pinned(&self.pins, &s.issuer) => {
                self.bot_reject(hash, public);
                Err(PASS_REQUIRED)
            }
            Some(s) if s.expires > now.saturating_add(MARGIN_MS) => {
                if s.expires <= now.saturating_add(RENEW_MS) {
                    self.need_bot(hash, public);
                }
                Ok(s)
            }
            _ => {
                self.need_bot(hash, public);
                Err(PASS_REQUIRED)
            }
        }
    }
    fn need_bot(&self, hash: [u8; 32], public: PublicKey) {
        if let Ok(mut needs) = self.bot_needs.lock() {
            if !needs.iter().any(|(h, _)| *h == hash) {
                needs.push((hash, public));
            }
        }
    }
    /// Forget any cached passes (member or bot) whose issuer is no longer pinned.
    pub fn drop_unpinned(&self) {
        let stale = self
            .supplied
            .lock()
            .is_ok_and(|s| s.as_ref().is_some_and(|s| !pinned(&self.pins, &s.issuer)));
        if stale {
            self.reject();
        }
        let mut stale_bots = Vec::new();
        if let Ok(mut bots) = self.bot_supplied.lock() {
            bots.retain(|hash, s| {
                let keep = pinned(&self.pins, &s.issuer);
                if !keep {
                    stale_bots.push(*hash);
                }
                keep
            });
        }
        if !stale_bots.is_empty() {
            if let Ok(mut sessions) = self.bot_sessions.try_lock() {
                for hash in stale_bots {
                    sessions.remove(&hash);
                }
            }
        }
    }
    /// The node the current pass names.
    pub(crate) fn address(&self) -> Option<Address> {
        let supplied = self.supplied.lock().ok()?;
        supplied.as_ref().map(|s| s.endpoint.address.clone())
    }
    /// True when the pass about to be presented was never presented before.
    pub(crate) fn is_fresh(&self) -> bool {
        self.admission.state().fresh
    }
    /// The node accepted this device: it is no longer refused.
    pub(crate) fn accepted(&self) {
        self.admission.accepted();
    }
    pub(crate) fn admission(&self) -> Arc<Admission> {
        self.admission.clone()
    }
    /// The node refused a pass Plus had just issued. The first time, forget
    /// it and ask for another (the Space may have just moved). Twice in a
    /// row, the node does not admit this device (revoked, not enrolled, or
    /// enrollment is off): forget the pass without asking again and return
    /// true.
    pub(crate) fn refuse(&self, now: u64) -> bool {
        if !self.admission.refuse(now) {
            self.reject();
            return false;
        }
        if let Ok(mut s) = self.supplied.lock() {
            *s = None;
        }
        self.need.store(false, Ordering::Relaxed);
        true
    }
    /// Refused by the node within the last [`REFUSED_MS`].
    pub(crate) fn refused_recently(&self, now: u64) -> bool {
        let at = self.admission.state().refused_at;
        at != 0 && now < at.saturating_add(REFUSED_MS)
    }
    /// The node refused the pass: forget it and ask for another.
    pub fn reject(&self) {
        if let Ok(mut s) = self.supplied.lock() {
            *s = None;
        }
        self.need.store(true, Ordering::Relaxed);
    }
    /// The node refused a bot pass: forget it, drop its live session, and ask for another.
    pub fn bot_reject(&self, hash: [u8; 32], public: PublicKey) {
        if let Ok(mut bots) = self.bot_supplied.lock() {
            bots.remove(&hash);
        }
        if let Ok(mut sessions) = self.bot_sessions.try_lock() {
            sessions.remove(&hash);
        }
        self.need_bot(hash, public);
    }
    /// Forget a removed bot's pass, pending need and live session.
    pub fn bot_forget(&self, hash: [u8; 32]) {
        if let Ok(mut bots) = self.bot_supplied.lock() {
            bots.remove(&hash);
        }
        if let Ok(mut needs) = self.bot_needs.lock() {
            needs.retain(|(h, _)| *h != hash);
        }
        if let Ok(mut sessions) = self.bot_sessions.try_lock() {
            sessions.remove(&hash);
        }
    }
    pub fn supply(&self, s: Supplied) -> Result<()> {
        *self.supplied.lock().map_err(|_| STORAGE)? = Some(s.clone());
        self.need.store(false, Ordering::Relaxed);
        // Sent first: an older pass that is taken just now is then seen to be
        // older, and leaves `fresh` alone.
        let _ = self.pass_tx.send(Some(s));
        self.admission.state().fresh = true;
        Ok(())
    }
    /// Subscribe to freshly supplied `open` passes for an in-place live renewal.
    pub(crate) fn watch_passes(&self) -> (tokio::sync::watch::Receiver<Option<Supplied>>, Pins) {
        (self.pass_tx.subscribe(), self.pins.clone())
    }
    pub fn bot_supply(&self, hash: [u8; 32], s: Supplied) -> Result<()> {
        let mut bots = self.bot_supplied.lock().map_err(|_| STORAGE)?;
        let keep_existing = bots.get(&hash).is_some_and(|existing| {
            pinned(&self.pins, &existing.issuer)
                && existing.endpoint.address == s.endpoint.address
                && existing.endpoint.server == s.endpoint.server
                && existing.expires >= s.expires
        });
        if !keep_existing {
            bots.insert(hash, s);
        }
        drop(bots);
        if let Ok(mut needs) = self.bot_needs.lock() {
            needs.retain(|(h, _)| *h != hash);
        }
        Ok(())
    }
    pub fn take_need(&self) -> bool {
        self.need.swap(false, Ordering::Relaxed)
    }
    pub fn take_bot_needs(&self) -> Vec<([u8; 32], PublicKey)> {
        self.bot_needs
            .lock()
            .map(|mut n| std::mem::take(&mut *n))
            .unwrap_or_default()
    }
    pub fn bot_sessions(&self) -> &tokio::sync::Mutex<HashMap<[u8; 32], BotSession>> {
        &self.bot_sessions
    }
}

// Never silently follow a rotated keystore alias under the old handle.
impl SpaceSigner for Binding {
    fn public_key(&self) -> PublicKey {
        self.public
    }
    fn sign(&self, record: &SpaceRecord) -> std::result::Result<RawSignature, SignerError> {
        if record.group() != self.group || self.signer.public_key() != self.public {
            return Err(SignerError("device binding changed".into()));
        }
        self.signer.sign(record)
    }
}

/// A reviewed setup link and its code, held in memory until confirmed.
pub(crate) struct Candidate {
    pub id: String,
    pub link: String,
    pub code: zeroize::Zeroizing<String>,
    /// The private server the link names, if this profile has it.
    pub server: Option<Arc<Endpoint>>,
}

/// Items held in memory for a while, oldest first. Deadlines are on the
/// monotonic clock, so moving the wall clock never extends one. Each
/// collection holds everything for one fixed lifetime, so the oldest item
/// always expires first and dropping the expired ones pops from the front:
/// a burst of additions costs time in proportion to its size.
pub(crate) struct Held<T> {
    pub(crate) items: std::collections::VecDeque<(std::time::Instant, T)>,
}

impl<T> Default for Held<T> {
    fn default() -> Self {
        Self {
            items: std::collections::VecDeque::new(),
        }
    }
}

impl<T> Held<T> {
    /// Drop everything whose deadline passed by `now`.
    pub(crate) fn prune(&mut self, now: std::time::Instant) {
        while self.items.front().is_some_and(|(d, _)| *d <= now) {
            self.items.pop_front();
        }
    }

    /// Hold `item` for `life` from `now`, after dropping the expired ones.
    pub(crate) fn push(&mut self, item: T, now: std::time::Instant, life: std::time::Duration) {
        self.prune(now);
        self.items.push_back((now + life, item));
    }

    /// The first item `f` picks, with its deadline, expired or not.
    pub(crate) fn get(&self, f: impl Fn(&T) -> bool) -> Option<(std::time::Instant, &T)> {
        self.items.iter().find(|(_, t)| f(t)).map(|(d, t)| (*d, t))
    }

    /// Remove and return the first item `f` picks, with its deadline.
    pub(crate) fn take(&mut self, f: impl Fn(&T) -> bool) -> Option<(std::time::Instant, T)> {
        let at = self.items.iter().position(|(_, t)| f(t))?;
        self.items.remove(at)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.items.len()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn iter(&self) -> impl Iterator<Item = &T> {
        self.items.iter().map(|(_, t)| t)
    }
}

/// One exclusively opened database and its trusted Group bindings.
pub struct Profile {
    /// The private servers to join and create on, each with its own signing
    /// key. Empty for a profile with only hosted Groups.
    pub(crate) servers: Vec<Arc<Endpoint>>,
    pub(crate) groups: Vec<Binding>,
    pub(crate) connections: Connections,
    pub(crate) db: Connection,
    pub(crate) profile_id: Id,
    /// DER roots for hosted nodes; `None` uses the public WebPKI roots.
    pub(crate) hosted_roots: Option<Vec<Vec<u8>>>,
    /// Passes for unfinished creations by operation: the Space, the pass and
    /// whether it is an `open` pass for recovery.
    pub(crate) initializing: HashMap<Id, (Id, Supplied, bool)>,
    /// Creations waiting for a pass, in request order. A creation whose
    /// `initialize` may have committed asks for an `open` pass on its Space.
    pub(crate) wanted: Vec<(Id, Option<Id>)>,
    /// One-use applicant passes by operation. True for an open after approval.
    pub(crate) joining: HashMap<String, (Supplied, bool)>,
    pub(crate) join_need: Option<serde_json::Value>,
    /// Pinned Mousse Plus issuer keys. Without them hosted Groups are off.
    pub(crate) plus_issuers: Pins,
    /// Download checks for `groups.files.read`, memory only.
    pub(crate) file_checks: crate::groups::FileChecks,
    /// Generation of issuer keys set through `groups.issuers.set`, if any.
    pub(crate) issuer_generation: Option<u64>,
    /// Optional platform keystore used only for *new* hosted enrollments.
    pub(crate) hosted_key_store: Option<Arc<dyn HostedKeyStore>>,
    /// One-use protected inputs: handle and value. Never written to disk or
    /// logged.
    pub(crate) secrets: Held<(String, zeroize::Zeroizing<String>)>,
    pub(crate) candidates: Held<Candidate>,
    /// Servers reviewed from links (`groups.server.review`), memory only.
    pub(crate) server_candidates: Held<ServerCandidate>,
    /// The servers that did not answer the current listing in time.
    pub(crate) silent: Vec<Address>,
    /// `groups.changed` notices raised by the last request, written before its reply.
    pub(crate) permission_events: Vec<serde_json::Value>,
    /// Each Group's last watched `limits` (`unbounded`, `longBody`), to tell
    /// the parent when they change (`groups.changed` reason `capabilities`).
    /// Memory only.
    pub(crate) limits: HashMap<String, (bool, bool)>,
    /// Each Group's `uncapped` as [`Profile::watch`] answered it last, to tell
    /// the parent when it changes (`groups.changed` reason `uncapped`).
    pub(crate) uncapped: HashMap<String, serde_json::Value>,
    /// What the host declared its readers take past old caps
    /// ([`Profile::declare_abilities`]); known names only. `None`: never
    /// declared, so nothing is written. Memory only.
    pub(crate) declared: Option<std::collections::BTreeSet<String>>,
    /// Groups this profile announced `declared` in since it was declared.
    pub(crate) announced_in: std::collections::BTreeSet<String>,
    /// Drawn when this runner loads the profile; memory only. A new login
    /// (hello) or a restart gives a new one (`groups.owner.session`).
    pub(crate) login_epoch: [u8; 32],
}

/// The reviewed destination of a join: origin, server signing key
/// fingerprint and TLS pin. Saved with the operation and checked on
/// recovery and at every start.
pub(crate) fn destination(endpoint: &spaces_client::Endpoint) -> Result<String> {
    use sha2::{Digest, Sha256};
    let origin: spaces_client::locator::Origin = format!("https://{}", endpoint.address)
        .parse()
        .map_err(|_| crate::Failure("unsupported"))?;
    let pin = match &endpoint.trust {
        Trust::Pinned { spki, .. }
        | Trust::WebPki {
            spki: Some(spki), ..
        } => hex::encode(spki),
        Trust::WebPki { spki: None, .. } => "ca".into(),
    };
    let fingerprint: [u8; 32] = Sha256::digest(endpoint.server.as_bytes()).into();
    Ok(format!(
        "{} {} {pin}",
        origin.https(),
        hex::encode(fingerprint)
    ))
}

/// A server a link names, held until the person confirms it (or not).
#[derive(Clone)]
pub(crate) struct ServerCandidate {
    pub id: String,
    pub origin: spaces_client::locator::Origin,
    pub fingerprint: [u8; 32],
    pub pin: Option<[u8; 32]>,
    /// The server as `groups.server.review` reached it, key proven.
    pub reviewed: Option<Arc<Endpoint>>,
    /// Whether review reached it on a private address.
    pub private: bool,
}

/// How to reach a server a link names: its TLS leaf pin, or the public CA
/// roots for a host name. `None` for a bare address without a pin, which
/// nothing could vouch for.
pub(crate) fn link_trust(
    origin: &spaces_client::locator::Origin,
    pin: Option<[u8; 32]>,
) -> Option<(Address, Trust)> {
    let host = origin.host();
    let ip = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .ok();
    let address = match ip {
        Some(ip) => Address::Socket(std::net::SocketAddr::new(ip, origin.port())),
        None => Address::Name {
            host: host.to_owned(),
            port: origin.port(),
        },
    };
    let trust = match (pin, ip) {
        (Some(spki), _) => Trust::Pinned {
            ca: Vec::new(),
            spki,
        },
        (None, None) => Trust::WebPki {
            spki: None,
            roots: None,
        },
        (None, Some(_)) => return None,
    };
    Some((address, trust))
}

/// A server trusted from a link: a host name is checked against the link
/// address rules at every connection, with the network it was reviewed on;
/// an address literal is the address itself.
pub(crate) fn link_reach(address: &Address, private: bool) -> spaces_client::Reach {
    match address {
        Address::Name { .. } => spaces_client::Reach::Checked { private },
        Address::Socket(_) => spaces_client::Reach::Any,
    }
}

/// Add the servers a person confirmed (`groups.server.trust`) to the
/// provisioned ones. One the host also provisions is there already.
fn load_trusted(db: &Connection, servers: &mut Vec<Arc<Endpoint>>) -> Result<()> {
    let rows = db
        .prepare("SELECT origin,pin,server,network FROM trusted_servers ORDER BY added,origin")?
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<[u8; 32]>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (origin, pin, server, network) in rows {
        let origin: spaces_client::locator::Origin = origin.parse().map_err(|_| STORAGE)?;
        let server = PublicKey::from_sec1(&server).map_err(|_| STORAGE)?;
        let (address, trust) = link_trust(&origin, pin).ok_or(STORAGE)?;
        if servers.iter().any(|s| s.server == server) {
            continue;
        }
        let reach = link_reach(&address, network == "private");
        servers.push(Arc::new(Endpoint {
            address,
            trust,
            server,
            declare_features: true,
            reach,
        }));
    }
    Ok(())
}

fn reviewed_server<'a>(servers: &'a [Arc<Endpoint>], reviewed: &str) -> Option<&'a Arc<Endpoint>> {
    servers
        .iter()
        .find(|s| destination(s).is_ok_and(|d| d == reviewed))
}

/// Bind one enrolled Group under its stable, profile-scoped handle.
fn enroll(
    groups: &mut Vec<Binding>,
    connections: &Connections,
    profile_id: Id,
    endpoint: &Arc<Endpoint>,
    group: Id,
    signer: Box<dyn SpaceSigner>,
) -> Result<()> {
    let public = signer.public_key();
    push(
        groups,
        Binding {
            handle: private_handle(profile_id, endpoint, group, &public),
            group,
            public,
            signer,
            home: Home::Private(endpoint.clone()),
            kept: Kept::among(connections),
        },
    )
}

fn private_handle(profile_id: Id, server: &Endpoint, group: Id, public: &PublicKey) -> String {
    let digest = Sha256::new()
        .chain_update(b"spaces-profile-group-v1")
        .chain_update(profile_id)
        .chain_update(server.server.as_bytes())
        .chain_update(group)
        .chain_update(public.as_bytes())
        .finalize();
    hex::encode(&digest[..16])
}

/// The handles this profile confirmed leaving or deleting. Their receipts stay.
fn departed(db: &Connection) -> Result<HashSet<String>> {
    Ok(db
        .prepare("SELECT scope FROM departures")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

/// A server picks its own Group IDs, so the same ID on two private servers, or
/// on one of them and on Plus, is two Groups.
fn push(groups: &mut Vec<Binding>, binding: Binding) -> Result<()> {
    if groups.iter().any(|b| {
        b.handle == binding.handle
            || b.group == binding.group
                && match (&b.home, &binding.home) {
                    (Home::Private(a), Home::Private(b)) => a.server == b.server,
                    (Home::Plus(_), Home::Plus(_)) => true,
                    _ => false,
                }
    }) {
        return Err(crate::FULL);
    }
    groups.push(binding);
    Ok(())
}

/// Device key material persisted in `client.sqlite`: either a grandfathered
/// raw 32-byte software secret or a platform keystore alias.
pub(crate) enum StoredKey {
    Secret(Zeroizing<[u8; 32]>),
    Alias(String),
}

impl StoredKey {
    pub(crate) fn from_row(secret: Option<[u8; 32]>, alias: Option<String>) -> Result<Self> {
        match (secret, alias) {
            (Some(bytes), None) => Ok(Self::Secret(Zeroizing::new(bytes))),
            (None, Some(alias)) => {
                let len = alias.chars().count();
                if (1..=256).contains(&len) {
                    Ok(Self::Alias(alias))
                } else {
                    Err(STORAGE)
                }
            }
            _ => Err(STORAGE),
        }
    }

    pub(crate) fn open_signer(&self, profile: &Profile) -> Result<Box<dyn SpaceSigner>> {
        match self {
            Self::Secret(bytes) => Ok(Box::new(
                SoftwareKey::from_secret_bytes(bytes).map_err(|_| STORAGE)?,
            )),
            Self::Alias(alias) => profile
                .hosted_key_store
                .as_ref()
                .ok_or(STORAGE)?
                .open(alias)
                .map_err(|_| STORAGE),
        }
    }

    pub(crate) fn public_key(&self, profile: &Profile) -> Result<PublicKey> {
        Ok(self.open_signer(profile)?.public_key())
    }
}

pub(crate) fn hosted_handle(profile_id: Id, group: Id, public: &PublicKey) -> String {
    let digest = Sha256::new()
        .chain_update(b"spaces-profile-hosted-v1")
        .chain_update(profile_id)
        .chain_update(group)
        .chain_update(public.as_bytes())
        .finalize();
    hex::encode(&digest[..16])
}

pub(crate) fn hosted_binding_signer(
    connections: &Connections,
    profile_id: Id,
    group: Id,
    signer: Box<dyn SpaceSigner>,
    pins: &Pins,
    joined: bool,
) -> Binding {
    let public = signer.public_key();
    let hosted = Hosted {
        joined,
        supplied: Mutex::new(None),
        need: AtomicBool::new(false),
        admission: Arc::default(),
        bot_supplied: Mutex::new(HashMap::new()),
        bot_needs: Mutex::new(Vec::new()),
        bot_sessions: tokio::sync::Mutex::new(HashMap::new()),
        pins: pins.clone(),
        pass_tx: tokio::sync::watch::channel(None).0,
        announce_waiting: AtomicBool::new(false),
    };
    Binding {
        handle: hosted_handle(profile_id, group, &public),
        group,
        public,
        signer,
        home: Home::Plus(Box::new(hosted)),
        kept: Kept::among(connections),
    }
}

/// Bind a Group hosted by Mousse Plus backed by a [`SpaceSigner`] handle
/// (such as a platform keystore key) instead of a raw 32-byte secret. Its
/// handle does not depend on the node serving it, so it stays stable when the
/// Space moves.
pub(crate) fn enroll_hosted_signer(
    groups: &mut Vec<Binding>,
    connections: &Connections,
    profile_id: Id,
    group: Id,
    signer: Box<dyn SpaceSigner>,
    pins: &Pins,
    joined: bool,
) -> Result<()> {
    push(
        groups,
        hosted_binding_signer(connections, profile_id, group, signer, pins, joined),
    )
}

fn hosted_binding(
    connections: &Connections,
    profile_id: Id,
    group: Id,
    secret: &[u8; 32],
    pins: &Pins,
    joined: bool,
) -> Result<Binding> {
    let signer = SoftwareKey::from_secret_bytes(secret).map_err(|_| STORAGE)?;
    Ok(hosted_binding_signer(
        connections,
        profile_id,
        group,
        Box::new(signer),
        pins,
        joined,
    ))
}

pub(crate) fn fixed<const N: usize>(s: &str) -> Result<[u8; N]> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(crate::INVALID);
    }
    let mut bytes = [0; N];
    hex::decode_to_slice(s, &mut bytes).map_err(|_| crate::INVALID)?;
    Ok(bytes)
}

/// A fixed port. An IP address always needs a provisioned CA and SPKI pin.
fn trusted(endpoint: &Endpoint) -> bool {
    let pinned = matches!(&endpoint.trust,
        Trust::Pinned { ca, .. } if (1..=65_536).contains(&ca.len()));
    match &endpoint.address {
        Address::Socket(a) => a.port() != 0 && !a.ip().is_unspecified() && pinned,
        Address::Name { port, .. } => {
            *port != 0 && (pinned || matches!(endpoint.trust, Trust::WebPki { .. }))
        }
    }
}

// Runs inside the profile's exclusive setup transaction. CREATE IF NOT
// EXISTS alone leaves old CHECK constraints that reject initializing and
// cancelling. A failed copy rolls back with the rest of setup.
fn prepare_hosted(db: &Connection) -> Result<()> {
    const CREATE: &str = "CREATE TABLE hosted (
        op_id BLOB PRIMARY KEY CHECK(length(op_id)=16),
        request TEXT NOT NULL,
        secret BLOB CHECK(secret IS NULL OR length(secret)=32),
        key_alias TEXT CHECK(key_alias IS NULL OR (length(key_alias) BETWEEN 1 AND 256 AND secret IS NULL)),
        space BLOB UNIQUE CHECK(length(space)=16),
        owner BLOB CHECK(length(owner)=16),
        general BLOB CHECK(length(general)=16),
        state TEXT NOT NULL,
        CHECK((secret IS NULL) != (key_alias IS NULL)),
        CHECK((state='cancelling' AND owner IS NULL AND general IS NULL)
           OR (state IN ('reserving','unconfirmed') AND space IS NULL AND owner IS NULL AND general IS NULL)
           OR (state='initializing' AND space IS NOT NULL AND owner IS NULL AND general IS NULL)
           OR (state='created' AND space IS NOT NULL AND owner IS NOT NULL AND general IS NOT NULL))
    ) STRICT;";
    let Some(sql) = db
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE type='table' AND name='hosted'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()?
    else {
        db.execute_batch(CREATE)?;
        return Ok(());
    };
    if sql.contains("'cancelling'") && sql.contains("key_alias") {
        return Ok(());
    }
    let columns: String = db.query_row(
        "SELECT group_concat(name, ',') FROM (SELECT name FROM pragma_table_info('hosted') ORDER BY cid)",
        [], |r| r.get(0),
    )?;
    let copy = match columns.as_str() {
        "op_id,request,secret,grp,owner,general,state" => {
            // The first journal had no attempt marker. An open pass may
            // be the only way to recover a committed creation after a crash.
            "SELECT op_id,request,secret,NULL,grp,owner,general,
                    CASE WHEN state='reserving' THEN 'unconfirmed' ELSE state END
             FROM hosted_previous"
        }
        // Only an attempted initialization needs an open pass for recovery.
        // A trust failure could leave a space behind with attempted=0.
        "op_id,request,secret,grp,owner,general,space,attempted,state" => {
            "SELECT op_id,request,secret,NULL,
                    CASE WHEN state='created' THEN grp WHEN attempted=1 THEN space END,
                    owner,general,
                    CASE WHEN state='reserving' AND attempted=1 THEN 'initializing' ELSE state END
             FROM hosted_previous"
        }
        "op_id,request,secret,space,owner,general,state" => {
            "SELECT op_id,request,secret,NULL,space,owner,general,state FROM hosted_previous"
        }
        _ => return Err(STORAGE),
    };
    db.execute_batch("ALTER TABLE hosted RENAME TO hosted_previous")?;
    db.execute_batch(CREATE)?;
    let insert = format!(
        "INSERT INTO hosted(op_id,request,secret,key_alias,space,owner,general,state)
         {copy} ORDER BY rowid"
    );
    db.execute(&insert, [])?;
    db.execute_batch("DROP TABLE hosted_previous")?;
    Ok(())
}

// Runs inside the profile's exclusive setup transaction so existing software
// rows stay intact while managed joins gain nullable secret + key_alias.
fn prepare_joins(db: &Connection) -> Result<()> {
    const CREATE: &str = "CREATE TABLE joins (
        op_id TEXT PRIMARY KEY, request TEXT NOT NULL,
        grp BLOB NOT NULL CHECK(length(grp)=16),
        invite BLOB NOT NULL CHECK(length(invite)=16),
        display TEXT NOT NULL,
        secret BLOB CHECK(secret IS NULL OR length(secret)=32),
        key_alias TEXT CHECK(key_alias IS NULL OR (length(key_alias) BETWEEN 1 AND 256 AND secret IS NULL)),
        pending BLOB CHECK(length(pending)=16),
        expires INTEGER,
        state TEXT NOT NULL,
        destination TEXT NOT NULL,
        started INTEGER NOT NULL DEFAULT 0,
        CHECK((secret IS NULL) != (key_alias IS NULL)),
        CHECK(destination='managed' OR secret IS NOT NULL)
    ) STRICT;";
    let Some(sql) = db
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE type='table' AND name='joins'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()?
    else {
        db.execute_batch(CREATE)?;
        return Ok(());
    };
    if sql.contains("key_alias") {
        return Ok(());
    }
    let columns: String = db.query_row(
        "SELECT group_concat(name, ',') FROM (SELECT name FROM pragma_table_info('joins') ORDER BY cid)",
        [], |r| r.get(0),
    )?;
    let copy = match columns.as_str() {
        // Profiles created before `started` existed record no challenge time
        // and count as long expired.
        "op_id,request,grp,invite,display,secret,pending,expires,state,destination" => {
            "SELECT op_id,request,grp,invite,display,secret,NULL,pending,expires,state,destination,0
             FROM joins_previous"
        }
        "op_id,request,grp,invite,display,secret,pending,expires,state,destination,started" => {
            "SELECT op_id,request,grp,invite,display,secret,NULL,pending,expires,state,destination,started
             FROM joins_previous"
        }
        _ => return Err(STORAGE),
    };
    db.execute_batch("ALTER TABLE joins RENAME TO joins_previous")?;
    db.execute_batch(CREATE)?;
    let insert = format!(
        "INSERT INTO joins(op_id,request,grp,invite,display,secret,key_alias,pending,expires,state,destination,started)
         {copy} ORDER BY rowid"
    );
    db.execute(&insert, [])?;
    db.execute_batch("DROP TABLE joins_previous")?;
    Ok(())
}

impl Profile {
    /// Open an existing absolute, private directory. No key files are read.
    /// Keep profile_id and the signer bindings stable across restarts.
    pub fn open(
        root: &Path,
        profile_id: Id,
        endpoint: Endpoint,
        enrollments: Vec<Enrollment>,
    ) -> Result<Self> {
        Self::open_servers(
            root,
            profile_id,
            vec![PrivateServer {
                endpoint,
                enrollments,
            }],
        )
    }

    /// Open a profile with no private server, holding only Groups hosted by
    /// Mousse Plus. Pin issuer keys before hosted operations can work.
    pub fn open_hosted(root: &Path, profile_id: Id) -> Result<Self> {
        Self::open_servers(root, profile_id, Vec::new())
    }

    /// Open a profile whose Groups live on any number of private servers,
    /// next to hosted ones. Each server is trusted on its own and named once.
    /// A Group saved on a server that is not given stays saved, unused.
    pub fn open_servers(
        root: &Path,
        profile_id: Id,
        provisioned: Vec<PrivateServer>,
    ) -> Result<Self> {
        let mut servers: Vec<Arc<Endpoint>> = Vec::with_capacity(provisioned.len());
        for PrivateServer { endpoint, .. } in &provisioned {
            if !trusted(endpoint) || servers.iter().any(|s| s.server == endpoint.server) {
                return Err(STORAGE);
            }
            servers.push(Arc::new(endpoint.clone()));
        }
        if !root.is_absolute() {
            return Err(STORAGE);
        }
        check(root, true, false, true)?;
        let pins: Pins = Arc::default();
        for suffix in ["", "-wal", "-shm", "-journal"] {
            check(
                &root.join(format!("client.sqlite{suffix}")),
                false,
                true,
                false,
            )?;
        }
        let mut db = Connection::open(root.join("client.sqlite"))?;
        db.busy_timeout(Duration::from_millis(250))?;
        crate::scrub::leave_no_traces(&db)?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF;
            PRAGMA synchronous=FULL;
            PRAGMA locking_mode=EXCLUSIVE;
            BEGIN EXCLUSIVE;
            CREATE TABLE IF NOT EXISTS positions (
                scope TEXT NOT NULL, channel BLOB NOT NULL, head INTEGER NOT NULL,
                PRIMARY KEY(scope,channel)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS drafts (
                scope TEXT NOT NULL, client_id TEXT NOT NULL,
                channel BLOB NOT NULL CHECK(length(channel)=16),
                record BLOB NOT NULL CHECK(length(record)<18000),
                seq INTEGER CHECK(seq>0),
                PRIMARY KEY(scope,client_id)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS commands (
                scope TEXT NOT NULL, op_id TEXT NOT NULL, request TEXT NOT NULL,
                record BLOB NOT NULL CHECK(length(record)<18000),
                expected INTEGER NOT NULL CHECK(expected>=0),
                settled INTEGER NOT NULL,
                PRIMARY KEY(scope,op_id)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS large_commands (
                scope TEXT NOT NULL, op_id TEXT NOT NULL, record BLOB NOT NULL,
                PRIMARY KEY(scope,op_id)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS issuers (
                id INTEGER PRIMARY KEY CHECK(id=1),
                generation INTEGER NOT NULL CHECK(generation>0),
                keys TEXT NOT NULL
            ) STRICT;
            CREATE TABLE IF NOT EXISTS account_links (
                op_id TEXT PRIMARY KEY,
                grp BLOB NOT NULL CHECK(length(grp)=16),
                member BLOB NOT NULL CHECK(length(member)=16),
                ticket BLOB NOT NULL CHECK(length(ticket)=16),
                secret BLOB NOT NULL CHECK(length(secret)=32),
                destination TEXT NOT NULL
            ) STRICT;
            CREATE TABLE IF NOT EXISTS account_statements (
                grp BLOB NOT NULL CHECK(length(grp)=16),
                destination TEXT NOT NULL,
                statement BLOB NOT NULL,
                PRIMARY KEY(grp,destination)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS device_adds (
                op_id TEXT PRIMARY KEY, request TEXT NOT NULL,
                grp BLOB NOT NULL CHECK(length(grp)=16),
                member BLOB NOT NULL CHECK(length(member)=16),
                secret BLOB NOT NULL CHECK(length(secret)=32),
                request_id BLOB CHECK(length(request_id)=16),
                expires INTEGER,
                state TEXT NOT NULL,
                destination TEXT NOT NULL
            ) STRICT;
            CREATE TABLE IF NOT EXISTS servers (
                handle TEXT PRIMARY KEY, op_id TEXT NOT NULL,
                creator BLOB NOT NULL CHECK(length(creator)=32),
                claim BLOB NOT NULL CHECK(length(claim)=16),
                state TEXT NOT NULL,
                started INTEGER NOT NULL,
                destination TEXT NOT NULL
            ) STRICT;
            CREATE TABLE IF NOT EXISTS departures (
                scope TEXT PRIMARY KEY, op_id TEXT NOT NULL,
                request TEXT NOT NULL, result TEXT NOT NULL
            ) STRICT;
            CREATE TABLE IF NOT EXISTS bot_keys (
                scope TEXT NOT NULL, op_id TEXT NOT NULL, name TEXT NOT NULL,
                secret BLOB CHECK(length(secret)=32),
                bot BLOB CHECK(length(bot)=16),
                removed INTEGER NOT NULL DEFAULT 0 CHECK(removed IN (0,1)),
                PRIMARY KEY(scope,op_id)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS bot_starts (
                scope TEXT NOT NULL, bot BLOB NOT NULL CHECK(length(bot)=16),
                start INTEGER NOT NULL CHECK(start>=0), place BLOB,
                PRIMARY KEY(scope,bot)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS bot_asks (
                scope TEXT NOT NULL, bot BLOB NOT NULL CHECK(length(bot)=16),
                message BLOB NOT NULL CHECK(length(message)=16),
                asker BLOB NOT NULL CHECK(length(asker)=16),
                PRIMARY KEY(scope,bot,message)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS bot_replies (
                scope TEXT NOT NULL, bot BLOB NOT NULL CHECK(length(bot)=16),
                op_id TEXT NOT NULL,
                channel BLOB NOT NULL CHECK(length(channel)=16),
                digest BLOB NOT NULL CHECK(length(digest)=32),
                message BLOB NOT NULL CHECK(length(message)=16),
                draft BLOB CHECK(length(draft)<18000),
                text TEXT,
                seq INTEGER CHECK(seq>0),
                purged INTEGER NOT NULL DEFAULT 0 CHECK(purged IN (0,1)),
                PRIMARY KEY(scope,bot,op_id)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS creations (
                op_id TEXT PRIMARY KEY, request TEXT NOT NULL,
                secret BLOB NOT NULL CHECK(length(secret)=32),
                grp BLOB CHECK(length(grp)=16),
                state TEXT NOT NULL,
                destination TEXT NOT NULL
            ) STRICT;
            CREATE TABLE IF NOT EXISTS transfers (
                scope TEXT NOT NULL, op_id TEXT NOT NULL, request TEXT NOT NULL,
                transfer_op BLOB NOT NULL CHECK(length(transfer_op)=16),
                successor BLOB NOT NULL CHECK(length(successor)=16),
                expected INTEGER NOT NULL CHECK(expected>=0),
                expires INTEGER NOT NULL,
                channel BLOB NOT NULL CHECK(length(channel)=16),
                offer_text TEXT NOT NULL,
                offer_draft BLOB NOT NULL CHECK(length(offer_draft)<18000),
                offer_seq INTEGER CHECK(offer_seq>0),
                submit_record BLOB CHECK(length(submit_record)<18000),
                PRIMARY KEY(scope,op_id)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS transfer_accepts (
                scope TEXT NOT NULL, op_id TEXT NOT NULL, request TEXT NOT NULL,
                transfer_op BLOB NOT NULL CHECK(length(transfer_op)=16),
                expected INTEGER NOT NULL CHECK(expected>=0),
                expires INTEGER NOT NULL,
                channel BLOB NOT NULL CHECK(length(channel)=16),
                reply_text TEXT NOT NULL,
                reply_draft BLOB NOT NULL CHECK(length(reply_draft)<18000),
                reply_seq INTEGER CHECK(reply_seq>0),
                PRIMARY KEY(scope,op_id)
            ) STRICT;
            -- Answers kept by an app from before messages could change, the
            -- first time this one opens the profile (`groups/bots.rs`).
            UPDATE bot_replies SET digest=zeroblob(32)
                WHERE NOT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='removals');
            -- Where a channel was when what is kept of it was read, and what
            -- this device removed there, which may be back if `again`
            -- (`groups/restored.rs`).
            CREATE TABLE IF NOT EXISTS heard (
                scope TEXT NOT NULL, channel BLOB NOT NULL CHECK(length(channel)=16),
                run BLOB NOT NULL CHECK(length(run)=16), clock INTEGER NOT NULL,
                PRIMARY KEY(scope,channel,run)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS removals (
                scope TEXT NOT NULL, channel BLOB NOT NULL CHECK(length(channel)=16),
                message BLOB NOT NULL CHECK(length(message)=16), record BLOB NOT NULL,
                again INTEGER NOT NULL CHECK(again IN (0,1)),
                PRIMARY KEY(scope,message)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS baselines (scope TEXT PRIMARY KEY) STRICT;
            CREATE TABLE IF NOT EXISTS names (scope TEXT PRIMARY KEY, name TEXT NOT NULL) STRICT;
            CREATE TABLE IF NOT EXISTS server_trusts (
                op_id TEXT PRIMARY KEY,
                origin TEXT NOT NULL,
                fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS trusted_servers (
                origin TEXT PRIMARY KEY,
                fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),
                pin BLOB CHECK(pin IS NULL OR length(pin)=32),
                server BLOB NOT NULL CHECK(length(server)=65),
                added INTEGER NOT NULL,
                network TEXT NOT NULL DEFAULT 'public' CHECK(network IN ('public','private'))
            ) STRICT;
            CREATE TABLE IF NOT EXISTS discovered_hosted (
                space BLOB PRIMARY KEY CHECK(length(space)=16),
                state TEXT NOT NULL,
                epoch INTEGER NOT NULL CHECK(epoch>=0),
                owned INTEGER NOT NULL CHECK(owned IN (0,1)),
                name TEXT,
                secret BLOB CHECK(secret IS NULL OR length(secret)=32),
                key_alias TEXT CHECK(key_alias IS NULL OR (length(key_alias) BETWEEN 1 AND 256 AND secret IS NULL)),
                updated_at INTEGER NOT NULL CHECK(updated_at>=0)
            ) STRICT;",
        )?;
        prepare_hosted(&db)?;
        prepare_joins(&db)?;
        crate::scrub::watch(&db)?;
        db.execute_batch("COMMIT;")?;
        let has_alias: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('discovered_hosted') WHERE name='key_alias')",
            [],
            |r| r.get(0),
        )?;
        if !has_alias {
            db.execute_batch(
                "ALTER TABLE discovered_hosted ADD COLUMN key_alias TEXT CHECK(key_alias IS NULL OR (length(key_alias) BETWEEN 1 AND 256 AND secret IS NULL));",
            )?;
        }
        crate::scrub::remove_text(&mut db)?;
        // Rows kept before the review's network was: the stricter public.
        let has_network: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('trusted_servers') WHERE name='network')",
            [],
            |r| r.get(0),
        )?;
        if !has_network {
            db.execute_batch(
                "ALTER TABLE trusted_servers ADD COLUMN network TEXT NOT NULL DEFAULT 'public' CHECK(network IN ('public','private'));",
            )?;
        }
        if !crate::groups::has_column(&db, "bot_starts", "place")? {
            db.execute_batch("ALTER TABLE bot_starts ADD COLUMN place BLOB")?;
        }
        if !crate::groups::has_column(&db, "drafts", "committed")? {
            db.execute_batch("ALTER TABLE drafts ADD COLUMN committed INTEGER")?;
        }
        // Servers a person added from a link, before the Groups bound to them.
        load_trusted(&db, &mut servers)?;
        // A Group left or deleted here stays retired, whichever key it had. It
        // is passed over before anything else, so the key of a later join of
        // the same Group finds its place free.
        let retired = departed(&db)?;
        let mut groups: Vec<Binding> = Vec::new();
        let connections = Connections::default();
        for (server, PrivateServer { enrollments, .. }) in servers.iter().zip(provisioned) {
            for Enrollment { group, signer } in enrollments {
                let handle = private_handle(profile_id, server, group, &signer.public_key());
                if !retired.contains(&handle) {
                    enroll(&mut groups, &connections, profile_id, server, group, signer)?;
                }
            }
        }
        // A Group joined through this profile signs with the key it applied with.
        // Only on the server it was reviewed for. A key joined elsewhere stays
        // in the journal, unenrolled, so its Group ID and proofs are never sent.
        let joined: Vec<(Id, [u8; 32], String)> = db
            .prepare(
                "SELECT grp,secret,destination FROM joins WHERE state='joined' AND destination!='managed'
                 UNION ALL SELECT grp,secret,destination FROM device_adds WHERE state='added'
                 UNION ALL SELECT grp,secret,destination FROM creations WHERE state='created'
                 ORDER BY 1",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (group, secret, reviewed) in joined {
            let Some(server) = reviewed_server(&servers, &reviewed) else {
                continue;
            };
            let key = SoftwareKey::from_secret_bytes(&secret).map_err(|_| STORAGE)?;
            let handle = private_handle(profile_id, server, group, &key.public_key());
            if retired.contains(&handle)
                || groups
                    .iter()
                    .any(|g| g.group == group && g.on(&server.server))
            {
                continue;
            }
            enroll(
                &mut groups,
                &connections,
                profile_id,
                server,
                group,
                Box::new(key),
            )?;
        }
        // Hosted creations and approved applicants use the original device key.
        let hosted: Vec<(Id, [u8; 32], bool)> = db
            .prepare(
                "SELECT space,secret,0 FROM hosted WHERE state='created' AND secret IS NOT NULL
                      UNION ALL SELECT grp,secret,1 FROM joins
                      WHERE state='joined' AND destination='managed' AND secret IS NOT NULL
                      UNION ALL SELECT space,secret,1 FROM discovered_hosted
                      WHERE secret IS NOT NULL ORDER BY 1, 3",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (group, secret, joined) in hosted {
            let binding = hosted_binding(
                &connections,
                profile_id,
                group,
                &Zeroizing::new(secret),
                &pins,
                joined,
            )?;
            if retired.contains(&binding.handle) || groups.iter().any(|g| g.hosts(group)) {
                continue;
            }
            push(&mut groups, binding)?;
        }
        let mut profile = Self {
            servers,
            groups,
            connections,
            db,
            profile_id,
            hosted_roots: None,
            initializing: HashMap::new(),
            joining: HashMap::new(),
            join_need: None,
            wanted: Vec::new(),
            plus_issuers: pins,
            file_checks: Default::default(),
            issuer_generation: None,
            hosted_key_store: None,
            secrets: Held::default(),
            candidates: Held::default(),
            server_candidates: Held::default(),
            uncapped: HashMap::new(),
            declared: Default::default(),
            announced_in: Default::default(),
            limits: HashMap::new(),
            silent: Vec::new(),
            permission_events: Vec::new(),
            login_epoch: spaces_client::random::<32>()?,
        };
        // Issuer keys the parent set earlier win over provisioned ones.
        let saved: Option<(i64, String)> = profile
            .db
            .query_row("SELECT generation,keys FROM issuers WHERE id=1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        if let Some((generation, keys)) = saved {
            let keys = keys
                .split(',')
                .map(|k| PublicKey::from_sec1(&fixed::<65>(k)?).map_err(|_| STORAGE))
                .collect::<Result<_>>()
                .map_err(|_| STORAGE)?;
            profile.set_pins(keys)?;
            profile.issuer_generation = Some(generation as u64);
        }
        profile.sort();
        Ok(profile)
    }

    /// Configure a platform keystore for newly enrolled hosted Group device
    /// keys. Existing software-key rows keep working untouched; keystore-backed
    /// rows persisted with `key_alias` are reopened automatically.
    pub fn set_hosted_key_store(&mut self, store: Option<Arc<dyn HostedKeyStore>>) -> Result<()> {
        self.hosted_key_store = store.clone();
        let Some(store) = store else {
            return Ok(());
        };
        let retired = departed(&self.db)?;
        let rows: Vec<(Id, String, bool)> = self
            .db
            .prepare(
                "SELECT space, key_alias, 0 FROM hosted
                 WHERE state='created' AND key_alias IS NOT NULL
                 UNION ALL SELECT grp, key_alias, 1 FROM joins
                 WHERE state='joined' AND destination='managed' AND key_alias IS NOT NULL
                 UNION ALL SELECT space, key_alias, 1 FROM discovered_hosted
                 WHERE key_alias IS NOT NULL
                 ORDER BY 1, 3",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (group, alias, joined) in rows {
            if self.groups.iter().any(|g| g.hosts(group)) {
                continue;
            }
            // Skip aliases the keystore cannot open (e.g. invalidated key) so
            // one broken Group never blocks loading the rest.
            let Ok(signer) = store.open(&alias) else {
                continue;
            };
            let handle = hosted_handle(self.profile_id, group, &signer.public_key());
            if retired.contains(&handle) {
                continue;
            }
            enroll_hosted_signer(
                &mut self.groups,
                &self.connections,
                self.profile_id,
                group,
                signer,
                &self.plus_issuers,
                joined,
            )?;
        }
        self.sort();
        Ok(())
    }

    /// Trust hosted nodes through these DER roots instead of the public
    /// WebPKI roots (a private PKI or tests).
    /// Test and debug builds only; a release build ignores it.
    pub fn set_hosted_roots(&mut self, roots: Option<Vec<Vec<u8>>>) {
        if cfg!(any(test, debug_assertions)) {
            self.hosted_roots = roots;
        }
    }

    /// Pin the Mousse Plus issuer keys that sign Space passes. Hosted Groups
    /// stay unavailable until at least one is set.
    /// Keys set later through `groups.issuers.set` take precedence.
    pub fn set_plus_issuers(&mut self, keys: Vec<PublicKey>) {
        if self.issuer_generation.is_none() {
            let _ = self.set_pins(keys);
        }
    }

    /// Whether hosted Groups can work: at least one pinned issuer key.
    pub fn has_plus_issuers(&self) -> bool {
        !self.pins().is_empty()
    }

    pub(crate) fn pins(&self) -> Vec<PublicKey> {
        self.plus_issuers
            .read()
            .map(|p| p.clone())
            .unwrap_or_default()
    }

    /// Replace the pinned keys and drop every cached pass they no longer cover.
    pub(crate) fn set_pins(&mut self, keys: Vec<PublicKey>) -> Result<()> {
        *self.plus_issuers.write().map_err(|_| STORAGE)? = keys;
        for b in &self.groups {
            if let Some(h) = b.hosted() {
                h.drop_unpinned();
                // Its pass may be from an issuer that is no longer pinned.
                b.kept.close();
            }
        }
        let pins = self.plus_issuers.clone();
        self.joining.retain(|_, (s, _)| pinned(&pins, &s.issuer));
        self.initializing
            .retain(|_, (_, s, _)| pinned(&pins, &s.issuer));
        Ok(())
    }

    /// The capabilities `hello` advertises for this profile:
    /// all of them. Any profile can trust a private server from a link at
    /// any time, so the setup operations are there before the first trust,
    /// and a session that cached its hello needs no restart after it. Each
    /// call still needs explicit trust, and a Group's `groups.features`
    /// decides what it offers.
    pub fn capabilities(&self) -> Vec<&'static str> {
        crate::CAPABILITIES.to_vec()
    }

    /// What the host's readers take past old caps (`approvals-uncapped`,
    /// `bot-text-uncapped`, `receipts-uncapped`), for a library host
    /// (Android); `hello` `abilities` does the same over stdio. This device
    /// announces the known names in each Group's owner stream at that
    /// Group's next watch, and returns them, sorted. Declare before watching, and only once the
    /// host's readers take larger values; declaring again (fewer names
    /// withdraws them) applies at each Group's next watch. Memory only:
    /// declare again after opening the profile.
    pub fn declare_abilities(&mut self, abilities: &[String]) -> Vec<String> {
        let known = crate::groups::known_abilities(abilities);
        self.announced_in.clear();
        let out = known.iter().cloned().collect();
        self.declared = Some(known);
        out
    }

    /// Events raised by the last request, in order: one `pass.needed` per
    /// Space, join or creation. Private keys and passes are never included.
    pub fn take_events(&mut self) -> Vec<serde_json::Value> {
        let mut events: Vec<serde_json::Value> = std::mem::take(&mut self.wanted)
            .into_iter()
            .map(|(op, space)| match space {
                None => serde_json::json!({"ev":"pass.needed","purpose":"initialize",
                    "creationOpId":hex::encode(op)}),
                Some(space) => serde_json::json!({"ev":"pass.needed","purpose":"open",
                    "creationOpId":hex::encode(op),"spaceId":hex::encode(space)}),
            })
            .collect();
        events.extend(self.join_need.take());
        events.append(&mut self.permission_events);
        for b in &self.groups {
            if let Some(h) = b.hosted() {
                if h.take_need() {
                    let mut event = serde_json::json!({"ev":"pass.needed","purpose":"open",
                        "groupId":b.handle,"spaceId":hex::encode(b.group)});
                    if h.joined {
                        event["devicePublicKey"] =
                            serde_json::json!(hex::encode(b.public.as_bytes()));
                    }
                    events.push(event);
                }
                for (hash, pubkey) in h.take_bot_needs() {
                    events.push(serde_json::json!({"ev":"pass.needed","purpose":"bot",
                        "groupId":b.handle,"spaceId":hex::encode(b.group),
                        "botKeyHash":hex::encode(hash),
                        "botPublicKey":hex::encode(pubkey.as_bytes())}));
                }
            }
        }
        events
    }

    /// The private server an operation was reviewed for, or `trust_failed`
    /// when this profile no longer has it. Never another one in its place.
    pub(crate) fn server_for(&self, reviewed: &str) -> Result<Arc<Endpoint>> {
        reviewed_server(&self.servers, reviewed)
            .cloned()
            .ok_or(crate::Failure("trust_failed"))
    }

    /// This profile's binding of a Group on one private server.
    pub(crate) fn on_server(&self, server: &Endpoint, group: Id) -> Option<&Binding> {
        self.groups
            .iter()
            .find(|g| g.group == group && g.on(&server.server))
    }

    /// Bind a Group to the private server that let this key in, unless it is
    /// bound there already. Returns its handle, also of a Group this profile
    /// has left with this key, which stays unbound.
    pub(crate) fn bind(
        &mut self,
        server: &Arc<Endpoint>,
        group: Id,
        key: SoftwareKey,
    ) -> Result<String> {
        let handle = private_handle(self.profile_id, server, group, &key.public_key());
        if departed(&self.db)?.contains(&handle) {
            return Ok(handle);
        }
        if self.on_server(server, group).is_none() {
            enroll(
                &mut self.groups,
                &self.connections,
                self.profile_id,
                server,
                group,
                Box::new(key),
            )?;
            self.sort();
        }
        let bound = self.on_server(server, group).ok_or(STORAGE)?;
        Ok(bound.handle.clone())
    }

    pub(crate) fn sort(&mut self) {
        self.groups.sort_by(|a, b| a.handle.cmp(&b.handle));
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;

    /// Logins go on while the node's answer to a renewal is on its way.
    #[test]
    fn a_renewal_ends_only_the_refusals_from_before_it() {
        let again = |before: u64, during: &[bool]| {
            let admission = Admission::default();
            for _ in 0..before {
                admission.refuse(7);
            }
            let known = admission.refused();
            for accepted in during {
                if *accepted {
                    admission.accepted();
                } else {
                    admission.refuse(7);
                }
            }
            admission.renewed(known, true);
            // Whether one more refusal is the final word.
            admission.refuse(7)
        };
        assert!(!again(0, &[]));
        assert!(!again(1, &[]));
        assert!(!again(1, &[true]));
        assert!(again(0, &[false]));
        assert!(again(1, &[false]));
        // One before and one after, with a login between them: as many as before.
        assert!(again(1, &[true, false]));
    }

    #[test]
    fn an_older_pass_that_is_taken_leaves_a_newer_one_fresh() {
        let admission = Admission::default();
        admission.state().fresh = true;
        admission.renewed(0, false);
        assert!(admission.state().fresh);
        admission.renewed(0, true);
        assert!(!admission.state().fresh);
    }
}

#[cfg(test)]
mod binding_tests {
    use super::*;

    fn key(n: u8) -> Box<SoftwareKey> {
        Box::new(SoftwareKey::from_secret_bytes(&[n; 32]).unwrap())
    }

    /// A server picks its own Group IDs, also one that is taken elsewhere.
    #[test]
    fn a_group_id_is_told_apart_by_its_server_and_from_a_hosted_group() {
        let server = |n| {
            let at = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
            Arc::new(Endpoint::pinned(at, vec![1], [0; 32], key(n).public_key()))
        };
        let (a, b) = (server(1), server(2));
        let mut groups = Vec::new();
        let all = Connections::default();
        enroll(&mut groups, &all, [0; 16], &a, [5; 16], key(3)).unwrap();
        enroll(&mut groups, &all, [0; 16], &b, [5; 16], key(3)).unwrap();
        assert_ne!(groups[0].handle, groups[1].handle);
        assert!(groups[0].on(&a.server) && groups[1].on(&b.server));
        assert_eq!(
            enroll(&mut groups, &all, [0; 16], &a, [5; 16], key(4)),
            Err(crate::FULL)
        );
        let pins = Pins::default();
        let hosted = |n| hosted_binding(&all, [0; 16], [5; 16], &[n; 32], &pins, false).unwrap();
        push(&mut groups, hosted(3)).unwrap();
        assert_eq!(push(&mut groups, hosted(4)), Err(crate::FULL));
        let found: Vec<bool> = groups.iter().map(|g| g.hosts([5; 16])).collect();
        assert_eq!(found, [false, false, true]);
        assert!(groups
            .iter()
            .all(|g| g.handle != groups[2].handle || g.hosts([5; 16])));
    }
}

#[cfg(test)]
mod held_tests {
    use super::Held;
    use std::time::{Duration, Instant};

    #[test]
    fn a_large_burst_is_held_in_order_and_expires_from_the_front() {
        let life = Duration::from_secs(600);
        let t0 = Instant::now();
        let mut held = Held::default();
        // 100,000 additions in one burst: each drops only what expired.
        for n in 0..100_000u32 {
            held.push(n, t0 + Duration::from_micros(u64::from(n)), life);
        }
        assert_eq!(held.len(), 100_000);
        assert!(held.iter().copied().eq(0..100_000));
        // Halfway through the burst's deadlines, exactly the older half goes.
        held.prune(t0 + life + Duration::from_micros(49_999));
        assert_eq!(held.len(), 50_000);
        assert_eq!(held.iter().next(), Some(&50_000));
        // Taking one by value leaves the rest in order.
        assert_eq!(held.take(|n| *n == 70_000).map(|(_, n)| n), Some(70_000));
        assert_eq!(held.len(), 49_999);
        held.prune(t0 + 2 * life);
        assert!(held.is_empty());
    }
}
