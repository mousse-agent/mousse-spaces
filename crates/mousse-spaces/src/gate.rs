//! The server side of private conversations: nothing is served unless the
//! Group's confirmed access log says so, now.
//!
//! Off unless the server runs with `MOUSSE_SPACES_PRIVATE=1` **and** a
//! [`PrivateGate`] was installed with a keeper and an independent witness for
//! the Group **and** that Group's [`ServerGate`] opened on a fresh proof from
//! both. Every check asks the keeper again under a new nonce, so a recorded
//! answer can't be replayed and a removal or fence the keeper confirmed in
//! the meantime stops the check until the server catches up.
//!
//! A Group's gate starts from its verified genesis (owner key, owner
//! membership, first writer): the signed record stored at creation, checked
//! by [`crate::genesis::gate_genesis`] and nothing inferred. `gate_config`
//! configures each Group from it lazily; see [`PrivateGate::open_new`].

// Called by the private frame handlers, which land separately.
#![cfg_attr(not(test), allow(dead_code))]

use groups_log::fold::AccessState;
use groups_log::gate::{fresh, Answer, Check, Closed, ServerGate, Witness as Seen};
use groups_log::keeper::{HeadProof, Keeper};
use groups_log::witness::Witness;
use groups_log::{DeviceId, Error, Stay};
use mousse_net_core::cbor::Value;
use mousse_net_core::identity::PublicKey;
use spaces_core::Id;
use spaces_store::{Answers, Authority, Commit, Confirm, ConfirmError, Refused, Release, Releaser};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

/// Rounds of catching up one `start` may take before it gives up as `Behind`.
const CATCH_UP_ROUNDS: usize = 4;

static GATE: OnceLock<PrivateGate> = OnceLock::new();

fn flag() -> bool {
    #[cfg(feature = "test-keeper")]
    if TEST_ON.load(std::sync::atomic::Ordering::SeqCst) {
        return true;
    }
    std::env::var("MOUSSE_SPACES_PRIVATE").as_deref() == Ok("1")
}

/// Set by `test_keeper::enable` (feature `test-keeper`, tests only) instead
/// of the environment flag.
#[cfg(feature = "test-keeper")]
static TEST_ON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(feature = "test-keeper")]
pub(crate) fn enable_for_tests() {
    TEST_ON.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Install the process's gate, once. A second install is refused, so a
/// fenced Group can't be reopened by configuring it again.
pub(crate) fn install(gate: PrivateGate) -> Result<(), PrivateGate> {
    GATE.set(gate)
}

/// The installed gate, while `MOUSSE_SPACES_PRIVATE=1`.
pub(crate) fn installed() -> Option<&'static PrivateGate> {
    if !flag() {
        return None;
    }
    GATE.get()
}

fn with_gate<T>(f: impl FnOnce(&PrivateGate) -> Result<T, Error>) -> Result<T, Error> {
    f(installed().ok_or(Error::Unconfirmed)?)
}

/// Whether private conversations are on at all: the flag is set, a gate is
/// installed and at least one Group's gate opened. Each request still checks
/// its own Group with [`private_allowed`].
pub(crate) fn enabled() -> bool {
    with_gate(|g| Ok(g.any_open())).unwrap_or(false)
}

/// Whether `reader`, on `device`, may be served private content of `group`
/// now. Fails closed whenever [`enabled`] would be false for this Group.
pub(crate) fn private_allowed(group: Id, reader: Id, device: DeviceId) -> Result<(), Error> {
    with_gate(|g| g.check_release(group, reader, device))
}

/// The readiness of `group`'s gate, for the managed host only: answer it on
/// the owner-only admin socket (`admin.rs`), never on the client wire.
/// `ready` only while the gate opened on keeper and independent witness
/// proofs for this Group and the keeper confirms the same state now.
pub(crate) fn readiness(group: Id) -> Readiness {
    with_gate(|g| Ok(g.readiness(group))).unwrap_or(Readiness::Off)
}

/// [`readiness`] as an admin socket reply: `{1: "private_gate", 2: group,
/// 3: state}`, with `4: position, 5: generation` when `ready`.
pub(crate) fn readiness_reply(group: Id) -> Value {
    reply(group, readiness(group))
}

/// The admin socket reply for a readiness already found.
pub(crate) fn reply(group: Id, readiness: Readiness) -> Value {
    let state = match readiness {
        Readiness::Off => "off",
        Readiness::NotConfigured => "not_configured",
        Readiness::Closed(Closed::Unconfirmed) => "unconfirmed",
        Readiness::Closed(Closed::NoWitness) => "no_witness",
        Readiness::Closed(Closed::Behind) => "behind",
        Readiness::Closed(Closed::Fenced) => "fenced",
        Readiness::Ready {
            position,
            generation,
        } => {
            return Value::Map(vec![
                (1, Value::Text("private_gate".into())),
                (2, Value::Bytes(group.to_vec())),
                (3, Value::Text("ready".into())),
                (4, Value::Uint(position)),
                (5, Value::Uint(generation)),
            ])
        }
    };
    Value::Map(vec![
        (1, Value::Text("private_gate".into())),
        (2, Value::Bytes(group.to_vec())),
        (3, Value::Text(state.into())),
    ])
}

/// Serve `stored.group` through the installed gate; see
/// [`PrivateGate::configure`]. Refused when the gate is off.
#[allow(dead_code)] // kept for the keeper launch path and its tests
pub(crate) fn configure(
    stored: AccessState,
    keeper_key: PublicKey,
    keeper: Box<dyn Keeper + Send>,
    witness: Box<dyn Witness + Send>,
) -> Result<(), Error> {
    with_gate(|g| g.configure(stored, keeper_key, keeper, witness))
}

/// Open (or reopen) `group`'s gate against its keeper and witness.
#[allow(dead_code)] // kept for the keeper launch path and its tests
pub(crate) fn start(group: Id) -> Result<(), Closed> {
    installed().map_or(Err(Closed::Unconfirmed), |g| g.start(group))
}

/// Who reads a Group's confirmed log through the relay (`log_relay.rs`),
/// least first. Decided per request, at the confirmed head, under the
/// Group's lock: see [`PrivateGate::read_log`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Audience {
    Guest,
    Member,
    /// The owner's device or a confirmed admin device, that the store also
    /// knows as the owner or an admin.
    Editor,
}

/// [`PrivateGate::read_log`] on the installed gate. Refused while the gate
/// is off or the Group has no keeper configured.
pub(crate) fn read_log<T>(
    group: Id,
    reader: Stay,
    device: DeviceId,
    store: Audience,
    f: impl FnOnce(Audience, u64, &dyn Keeper) -> T,
) -> Result<T, Error> {
    with_gate(|g| g.read_log(group, reader, device, store, f))
}

/// Confirms `group`'s `owner.*` effect entries with its installed keeper.
/// It holds no lock: each confirmation takes the gate briefly and checks it
/// again, so a gate that closed meanwhile confirms nothing.
pub(crate) struct GateConfirm {
    group: Id,
}

/// A confirmer for `group` while its gate is open on verified keeper and
/// witness proofs; otherwise `None`, and effect entries stay unconfirmed.
/// Keeper calls block: call it, and the store with it, on a blocking thread
/// (`Engine::run`), never holding the gate across an await.
pub(crate) fn confirm_for(group: Id) -> Option<GateConfirm> {
    let open = with_gate(|g| Ok(g.is_open(group)));
    open.unwrap_or(false).then_some(GateConfirm { group })
}

impl Confirm for GateConfirm {
    fn confirm(&mut self, c: &Commit) -> Result<Vec<u8>, ConfirmError> {
        installed().map_or(Err(ConfirmError::Unavailable), |g| g.confirm(self.group, c))
    }
}

/// The gate's answer for one reader's device, asked by the store inside the
/// transaction that serves restricted content (keys, entries, rows), so a
/// revocation never falls between the check and the release.
pub(crate) struct GateReader {
    pub group: Id,
    pub device: DeviceId,
}

impl Authority for GateReader {
    fn reader(&mut self, member: Id) -> Result<(), Refused> {
        match private_allowed(self.group, member, self.device) {
            Ok(()) => Ok(()),
            Err(Error::NotAllowed) => Err(Refused::Denied),
            Err(_) => Err(Refused::Unconfirmed),
        }
    }
}

/// Whether `member` may ask `bot` for an answer by a right confirmed at the
/// gate's fresh head (D5). Rights found only on the serving disk never
/// count: with no confirmed `answer` right for the bot holding the member,
/// it is `Unconfirmed` (cannot_check); a member absent or with a removal
/// pending is `NotAllowed`. Never a pass on the disk's word.
pub(crate) fn may_ask_confirmed(group: Id, bot: Id, member: Id) -> Result<(), Error> {
    with_gate(|g| g.may_ask(group, bot, member))
}

/// A bot reply's right, confirmed at the gate's verified head: asked by the
/// store inside the committing transaction for a Group whose genesis names a
/// keeper. Anything the gate cannot confirm is cannot_check.
pub(crate) struct GateAnswers {
    pub group: Id,
}

impl Answers for GateAnswers {
    fn may_ask(&mut self, bot: Id, member: Id) -> Result<(), Refused> {
        match may_ask_confirmed(self.group, bot, member) {
            Ok(()) => Ok(()),
            Err(Error::NotAllowed) => Err(Refused::Denied),
            Err(_) => Err(Refused::Unconfirmed),
        }
    }
}

/// Approval publications: released to every reader, never the owner alone.
impl Releaser for GateConfirm {
    fn release(&mut self, r: &Release) -> Result<Vec<u8>, ConfirmError> {
        installed().map_or(Err(ConfirmError::Unavailable), |g| g.release(self.group, r))
    }
}

/// The server recorded the removal of `member` from `group` and sent it to
/// the keeper: refuse them private content at once, before the keeper
/// confirms. Call this for Group membership removals, which go through the
/// keeper. It is cleared when the server catches up past the confirmed
/// removal, or by [`removal_refused`].
pub(crate) fn removal_pending(group: Id, member: Stay) {
    if let Some(g) = installed() {
        g.removal_pending(group, member);
    }
}

/// The keeper refused that removal: the member is served again.
#[allow(dead_code)] // kept for the keeper launch path and its tests
pub(crate) fn removal_refused(group: Id, member: Stay) {
    if let Some(g) = installed() {
        g.removal_refused(group, member);
    }
}

/// The server recorded a device change of `member` and it goes to the
/// keeper, as a removal does. A revoked device is refused at once, until
/// the keeper's head carries the revocation (then the confirmed state
/// refuses it) or the keeper refuses it ([`device_refused`]). An admitted
/// device needs no mark: nothing is released to a device the confirmed
/// state doesn't hold, so it waits for the keeper anyway.
pub(crate) fn device_pending(group: Id, member: Stay, device: DeviceId, present: bool) {
    if let Some(g) = installed() {
        g.device_pending(group, member, device, present);
    }
}

/// The keeper refused that revocation: the device is served again, as far
/// as the confirmed state allows.
#[allow(dead_code)] // kept for the keeper launch path and its tests
pub(crate) fn device_refused(group: Id, member: Stay, device: DeviceId) {
    if let Some(g) = installed() {
        g.device_refused(group, member, device);
    }
}

struct GroupGate {
    gate: ServerGate,
    keeper_key: PublicKey,
    keeper: Box<dyn Keeper + Send>,
    witness: Box<dyn Witness + Send>,
    /// Mirrors the gate's own pending removals: its release needs a send
    /// receipt, and this check runs before one exists.
    pending: BTreeSet<Stay>,
    /// Revocations the server recorded that the confirmed state doesn't
    /// carry yet: these devices get nothing meanwhile.
    revoking: BTreeSet<(Stay, DeviceId)>,
    /// Why the last start didn't open, for the readiness report.
    last: Option<Closed>,
}

/// One Group's gate behind a lock of its own: a slow keeper or witness holds
/// up only its own Group.
struct Entry {
    /// `gate.is_open()` as of the last time the Group's lock was let go.
    open: AtomicBool,
    group: Mutex<GroupGate>,
}

/// One [`ServerGate`] per Group, with that Group's keeper and witness.
///
/// No keeper or witness is ever asked while `groups` is held: it is taken
/// only to find a Group or add one. Each Group's calls hold that Group's own
/// lock, nothing else.
pub(crate) struct PrivateGate {
    /// This server's device: the writer it must be named as.
    me: DeviceId,
    groups: Mutex<BTreeMap<Id, Arc<Entry>>>,
}

fn nonce() -> Option<[u8; 32]> {
    let mut n = [0; 32];
    getrandom::fill(&mut n).ok()?;
    Some(n)
}

impl PrivateGate {
    pub(crate) fn new(me: DeviceId) -> Self {
        Self {
            me,
            groups: Mutex::new(BTreeMap::new()),
        }
    }

    /// A panic while the list was held leaves it unchecked: find nothing.
    fn entry(&self, group: Id) -> Option<Arc<Entry>> {
        self.groups.lock().ok()?.get(&group).cloned()
    }

    /// Run `f` on `group`'s gate under that Group's lock alone. A Group
    /// whose lock was poisoned stays closed.
    fn with_group<T>(&self, group: Id, f: impl FnOnce(&mut GroupGate) -> T) -> Option<T> {
        let entry = self.entry(group)?;
        let mut g = entry.group.lock().ok()?;
        let out = f(&mut g);
        entry.open.store(g.gate.is_open(), Ordering::SeqCst);
        Some(out)
    }

    fn build(
        &self,
        stored: AccessState,
        keeper_key: PublicKey,
        keeper: Box<dyn Keeper + Send>,
        witness: Box<dyn Witness + Send>,
    ) -> GroupGate {
        let gate = ServerGate::new(keeper_key, Some(witness.public_key()), self.me, stored);
        GroupGate {
            gate,
            keeper_key,
            keeper,
            witness,
            pending: BTreeSet::new(),
            revoking: BTreeSet::new(),
            last: None,
        }
    }

    /// Add `g` for `group` unless the Group is configured already; then `g`
    /// is dropped and refused, so a fence the other one saw is never lost.
    fn insert(&self, group: Id, g: GroupGate) -> Result<(), Error> {
        let mut groups = self.groups.lock().map_err(|_| Error::Unconfirmed)?;
        if groups.contains_key(&group) {
            return Err(Error::Invalid);
        }
        let entry = Entry {
            open: AtomicBool::new(g.gate.is_open()),
            group: Mutex::new(g),
        };
        groups.insert(group, Arc::new(entry));
        Ok(())
    }

    /// Serve `stored.group` through `keeper` and `witness`. `stored` is the
    /// last state this server confirmed, or for a new server the Group's
    /// genesis, `AccessState::genesis(group, owner key, owner stay, first
    /// writer)`, from configuration. `keeper_key` is configured too: a keeper
    /// doesn't vouch for its own key. The gate stays closed until
    /// [`Self::start`]. A Group already configured is refused.
    pub(crate) fn configure(
        &self,
        stored: AccessState,
        keeper_key: PublicKey,
        keeper: Box<dyn Keeper + Send>,
        witness: Box<dyn Witness + Send>,
    ) -> Result<(), Error> {
        let group = stored.group;
        let g = self.build(stored, keeper_key, keeper, witness);
        self.insert(group, g)
    }

    /// [`Self::configure`] and [`Self::start`] in one, asking the keeper and
    /// witness before the Group is added, under no shared lock. It is added,
    /// open or not, only if nobody configured the Group meanwhile; otherwise
    /// this one is dropped and the answer is `Unconfirmed`.
    pub(crate) fn open_new(
        &self,
        stored: AccessState,
        keeper_key: PublicKey,
        keeper: Box<dyn Keeper + Send>,
        witness: Box<dyn Witness + Send>,
    ) -> Result<(), Closed> {
        let group = stored.group;
        let mut g = self.build(stored, keeper_key, keeper, witness);
        let opened = open(self.me, &mut g);
        g.last = opened.err();
        self.insert(group, g).map_err(|_| Closed::Unconfirmed)?;
        opened
    }

    /// Run `f` with `group`'s keeper for `reader` on `device`, under that
    /// Group's lock alone, only after the same authoritative check as a
    /// release ([`Self::check_release`]): the keeper confirms this server's
    /// state under a new nonce now, `reader` is a present member whose
    /// removal isn't pending, and `device` is one of their confirmed devices,
    /// its revocation not pending. `f` gets the reader's [`Audience`] at that
    /// confirmed head and the head's position, and runs before the lock is
    /// let go, so a demotion confirmed meanwhile applies to the next request.
    ///
    /// Editor only when the confirmed state names `device` as the owner's
    /// or an admin's **and** the store says owner or admin (`store`): the
    /// lesser of the two counts. The owner's later devices are not editors
    /// here: fail closed.
    pub(crate) fn read_log<T>(
        &self,
        group: Id,
        reader: Stay,
        device: DeviceId,
        store: Audience,
        f: impl FnOnce(Audience, u64, &dyn Keeper) -> T,
    ) -> Result<T, Error> {
        self.with_group(group, |g| {
            admitted(g, reader, device)?;
            let state = g.gate.state();
            let logged = if device == state.owner || state.admins.contains(&device) {
                Audience::Editor
            } else {
                Audience::Member
            };
            Ok(f(logged.min(store), state.position, &*g.keeper))
        })
        .unwrap_or(Err(Error::Unconfirmed))
    }

    fn any_open(&self) -> bool {
        self.groups
            .lock()
            .is_ok_and(|groups| groups.values().any(|e| e.open.load(Ordering::SeqCst)))
    }

    fn is_open(&self, group: Id) -> bool {
        self.entry(group)
            .is_some_and(|e| e.open.load(Ordering::SeqCst))
    }

    /// Ask the keeper and witness under a fresh nonce and open when both
    /// confirm this server's state. When either is ahead, fold what it
    /// confirmed and ask again. A fence naming another writer closes the
    /// Group for good.
    pub(crate) fn start(&self, group: Id) -> Result<(), Closed> {
        let me = self.me;
        self.with_group(group, |g| {
            let opened = open(me, g);
            g.last = opened.err();
            opened
        })
        .unwrap_or(Err(Closed::Unconfirmed))
    }

    /// Whether the managed host may count on private conversations of
    /// `group`: the gate opened on keeper and witness proofs for it, and the
    /// keeper confirms the same state again now.
    pub(crate) fn readiness(&self, group: Id) -> Readiness {
        if self.entry(group).is_none() {
            return Readiness::NotConfigured;
        }
        let me = self.me;
        self.with_group(group, |g| {
            if g.gate.state().writer != me {
                return Readiness::Closed(Closed::Fenced);
            }
            if confirmed(g).is_ok() {
                let s = g.gate.state();
                return Readiness::Ready {
                    position: s.position,
                    generation: s.generation,
                };
            }
            Readiness::Closed(g.last.unwrap_or(Closed::Unconfirmed))
        })
        .unwrap_or(Readiness::Closed(Closed::Unconfirmed))
    }

    /// Whether `reader`, on `device`, may be served `group`'s private
    /// content now: the gate is open, the keeper just confirmed this
    /// server's state under a new nonce, the reader is a member whose
    /// removal isn't pending, and `device` is one of the reader's devices in
    /// that confirmed state, its revocation not pending. The server's own
    /// store, which may be older, never adds a device here. A keeper that
    /// moved ahead refuses everyone until [`Self::start`] catches up.
    pub(crate) fn check_release(
        &self,
        group: Id,
        reader: Id,
        device: DeviceId,
    ) -> Result<(), Error> {
        self.with_group(group, |g| admitted(g, reader, device))
            .unwrap_or(Err(Error::Unconfirmed))
    }

    pub(crate) fn device_pending(&self, group: Id, member: Stay, device: DeviceId, present: bool) {
        self.with_group(group, |g| {
            if present {
                // Served once confirmed; a revocation it replaces stays
                // until the keeper's head says otherwise.
                return;
            }
            g.revoking.insert((member, device));
        });
    }

    pub(crate) fn device_refused(&self, group: Id, member: Stay, device: DeviceId) {
        self.with_group(group, |g| {
            g.revoking.remove(&(member, device));
        });
    }

    /// The server recorded `member`'s removal: they get nothing until the
    /// keeper refuses it.
    pub(crate) fn removal_pending(&self, group: Id, member: Stay) {
        self.with_group(group, |g| {
            g.gate.removal_pending(member);
            g.pending.insert(member);
        });
    }

    pub(crate) fn removal_refused(&self, group: Id, member: Stay) {
        self.with_group(group, |g| {
            g.gate.removal_refused(member);
            g.pending.remove(&member);
        });
    }

    /// See [`may_ask_confirmed`].
    pub(crate) fn may_ask(&self, group: Id, bot: Id, member: Id) -> Result<(), Error> {
        self.with_group(group, |g| {
            confirmed(g)?;
            let state = g.gate.state();
            if !state.members.contains(&member) || g.pending.contains(&member) {
                return Err(Error::NotAllowed);
            }
            let held = state
                .rights
                .values()
                .any(|r| r.bot == bot && r.ability == "answer" && state.holds(&r.id, &member));
            if held {
                Ok(())
            } else {
                Err(Error::Unconfirmed)
            }
        })
        .unwrap_or(Err(Error::Unconfirmed))
    }

    /// Release an approval publication with `group`'s keeper: a restricted
    /// send to every reader named, as for any private send. Only while the
    /// gate is open and the keeper confirms this server's state again, and
    /// only when every reader is a present member whose removal isn't
    /// pending. A member's `Stay` in the keeper's log is their member ID.
    pub(crate) fn release(&self, group: Id, r: &Release) -> Result<Vec<u8>, ConfirmError> {
        if r.group != group {
            return Err(ConfirmError::Unavailable);
        }
        // Under this Group's lock alone, like `confirm`.
        self.with_group(group, |g| {
            confirmed(g).map_err(|_| ConfirmError::Unavailable)?;
            let readers: Vec<Stay> = r.readers.clone();
            let members = &g.gate.state().members;
            if readers
                .iter()
                .any(|s| !members.contains(s) || g.pending.contains(s))
            {
                return Err(ConfirmError::Unavailable);
            }
            let state = g.gate.state();
            let at = (state.head, state.generation);
            crate::owner::commit_send_at(
                &mut *g.keeper,
                &g.keeper_key,
                at,
                crate::owner::SendTo {
                    group,
                    message: r.message,
                    content: r.content,
                    readers,
                },
            )
        })
        .unwrap_or(Err(ConfirmError::Unavailable))
    }

    /// Confirm an `owner.*` effect entry with `group`'s keeper. Only while
    /// the gate is open and the keeper confirms this server's state again,
    /// and only for a present member whose removal isn't pending. A member's
    /// `Stay` in the keeper's log is their member ID. The receipt is checked
    /// against the configured keeper key before it is returned.
    pub(crate) fn confirm(&self, group: Id, c: &Commit) -> Result<Vec<u8>, ConfirmError> {
        if c.group != group {
            return Err(ConfirmError::Unavailable);
        }
        self.with_group(group, |g| {
            confirmed(g).map_err(|_| ConfirmError::Unavailable)?;
            let stay: Stay = c.owner;
            if !g.gate.state().members.contains(&stay) || g.pending.contains(&stay) {
                return Err(ConfirmError::Unavailable);
            }
            let state = g.gate.state();
            let at = (state.head, state.generation);
            crate::owner::KeeperConfirm {
                keeper: &mut *g.keeper,
                key: g.keeper_key,
                stay,
                at,
            }
            .confirm(c)
        })
        .unwrap_or(Err(ConfirmError::Unavailable))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Readiness {
    /// `MOUSSE_SPACES_PRIVATE` isn't `1`, or no gate is installed.
    Off,
    NotConfigured,
    Closed(Closed),
    Ready {
        position: u64,
        generation: u64,
    },
}

fn open(me: DeviceId, g: &mut GroupGate) -> Result<(), Closed> {
    for _ in 0..CATCH_UP_ROUNDS {
        if g.gate.state().writer != me {
            return Err(Closed::Fenced);
        }
        let nonce = nonce().ok_or(Closed::Unconfirmed)?;
        g.gate.ask(nonce);
        let kp = g.keeper.head(nonce).map_err(|_| Closed::Unconfirmed)?;
        let wp = g.witness.head(nonce).ok();
        // The witness holds less than the keeper confirmed: hand it the
        // keeper's entries first, then ask both again. Nothing the witness
        // hasn't acknowledged counts as confirmed here.
        if let Some(wp) = &wp {
            if lags(g, &kp, wp, &nonce) {
                bring_up(g, wp.position)?;
                continue;
            }
        }
        let keeper = Answer {
            proof: &kp,
            nonce: &nonce,
        };
        let witness = wp.as_ref().map(|proof| Answer {
            proof,
            nonce: &nonce,
        });
        match g.gate.start(keeper, witness) {
            Err(Closed::Behind) => {
                let at = g.gate.state().position;
                let mut confirmed = g.keeper.since(at).map_err(|_| Closed::Unconfirmed)?;
                if confirmed.is_empty() {
                    // Only the witness is ahead. Its entries carry the
                    // keeper's receipts and are checked the same way.
                    confirmed = g.witness.since(at).map_err(|_| Closed::Unconfirmed)?;
                }
                g.gate
                    .catch_up(&confirmed)
                    .map_err(|_| Closed::Unconfirmed)?;
                let state = g.gate.state();
                g.pending.retain(|m| state.members.contains(m));
                // A revocation the keeper confirmed is now the state's to
                // refuse; one it hasn't yet stays marked.
                g.revoking.retain(|(m, d)| state.device_present(m, d));
            }
            other => return other,
        }
    }
    Err(Closed::Behind)
}

/// Both proofs are genuine answers to `nonce` for this Group, and the
/// witness's position is below the keeper's.
fn lags(g: &GroupGate, kp: &HeadProof, wp: &HeadProof, nonce: &[u8; 32]) -> bool {
    let group = g.gate.state().group;
    let genuine = |p: &HeadProof, key: &PublicKey| {
        p.verify(key).is_ok() && p.nonce == *nonce && p.group == group
    };
    genuine(kp, &g.keeper_key) && genuine(wp, &g.witness.public_key()) && wp.position < kp.position
}

/// Deliver to the witness, in order, every entry the keeper confirmed after
/// `from`, each with the keeper's receipt checked first. One the witness
/// already holds is acknowledged again; one it refuses (another history at
/// that position) keeps the gate closed.
fn bring_up(g: &mut GroupGate, from: u64) -> Result<(), Closed> {
    let confirmed = g.keeper.since(from).map_err(|_| Closed::Unconfirmed)?;
    let mut prev = None;
    for (n, (entry, receipt)) in (1u64..).zip(&confirmed) {
        let follows = receipt.position == from.saturating_add(n)
            && receipt.group == g.gate.state().group
            && receipt.entry == entry.hash()
            && receipt.op == entry.op
            && prev.is_none_or(|p| receipt.prev == p)
            && receipt.verify(&g.keeper_key).is_ok();
        if !follows {
            return Err(Closed::Unconfirmed);
        }
        g.witness
            .acknowledge(entry, receipt)
            .map_err(|_| Closed::NoWitness)?;
        prev = Some(receipt.head);
    }
    Ok(())
}

/// The gate opened on keeper and witness proofs, and the keeper confirms the
/// same state again now, under a nonce used once.
/// [`confirmed`], and `reader` on `device` is served at that head: see
/// [`PrivateGate::check_release`].
fn admitted(g: &GroupGate, reader: Stay, device: DeviceId) -> Result<(), Error> {
    confirmed(g)?;
    let state = g.gate.state();
    if !state.members.contains(&reader)
        || g.pending.contains(&reader)
        || !state.device_present(&reader, &device)
        || g.revoking.contains(&(reader, device))
    {
        return Err(Error::NotAllowed);
    }
    Ok(())
}

fn confirmed(g: &GroupGate) -> Result<(), Error> {
    if !g.gate.is_open() {
        return Err(Error::Unconfirmed);
    }
    let nonce = nonce().ok_or(Error::Unconfirmed)?;
    let proof = g.keeper.head(nonce).map_err(|_| Error::Unconfirmed)?;
    let state = g.gate.state();
    fresh(
        state,
        &Check {
            proof: &proof,
            nonce: &nonce,
            keeper: &g.keeper_key,
            witness: &Seen {
                position: state.position,
            },
        },
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use groups_log::entry::{Change, Entry};
    use groups_log::keeper::{
        HeadProof, KeeperError, MemoryKeeper, Receipt, SendIntent, SendReceipt,
    };
    use groups_log::witness::MemoryWitness;
    use groups_log::{MessageId, OpId};
    use mousse_net_core::identity::SoftwareKey;
    use std::cell::RefCell;

    pub(crate) const G: Id = [9; 16];
    pub(crate) const ANA: Stay = [1; 16];
    pub(crate) const PRIYA: Stay = [2; 16];
    pub(crate) const ME: DeviceId = [60; 32];
    pub(crate) const OTHER: DeviceId = [61; 32];

    // The doubles aren't `Send` (the keeper may hold a witness that isn't),
    // and each test runs on its own thread: keep them there and hand the
    // gate handles that reach them.
    thread_local! {
        static KEEPER: RefCell<Option<MemoryKeeper>> = const { RefCell::new(None) };
        static WITNESS: RefCell<Option<MemoryWitness>> = const { RefCell::new(None) };
    }

    pub(crate) fn keeper<T>(f: impl FnOnce(&mut MemoryKeeper) -> T) -> T {
        KEEPER.with_borrow_mut(|k| f(k.as_mut().unwrap()))
    }

    pub(crate) fn witness<T>(f: impl FnOnce(&mut MemoryWitness) -> T) -> T {
        WITNESS.with_borrow_mut(|w| f(w.as_mut().unwrap()))
    }

    pub(crate) struct K;
    impl Keeper for K {
        fn append(&mut self, entry: &Entry, generation: u64) -> Result<Receipt, KeeperError> {
            keeper(|k| k.append(entry, generation))
        }
        fn receipt(&self, op: &OpId) -> Result<Option<Receipt>, KeeperError> {
            keeper(|k| k.receipt(op))
        }
        fn head(&self, nonce: [u8; 32]) -> Result<HeadProof, KeeperError> {
            keeper(|k| k.head(nonce))
        }
        fn commit_send(&mut self, intent: &SendIntent) -> Result<SendReceipt, KeeperError> {
            keeper(|k| k.commit_send(intent))
        }
        fn sent(&self, message: &MessageId) -> Result<Option<SendReceipt>, KeeperError> {
            keeper(|k| k.sent(message))
        }
        fn since(&self, position: u64) -> Result<Vec<(Entry, Receipt)>, KeeperError> {
            keeper(|k| k.since(position))
        }
    }

    pub(crate) struct W;
    impl Witness for W {
        fn acknowledge(&mut self, entry: &Entry, receipt: &Receipt) -> Result<(), KeeperError> {
            witness(|w| w.acknowledge(entry, receipt))
        }
        fn acknowledge_send(&mut self, receipt: &SendReceipt) -> Result<(), KeeperError> {
            witness(|w| w.acknowledge_send(receipt))
        }
        fn head(&self, nonce: [u8; 32]) -> Result<HeadProof, KeeperError> {
            witness(|w| w.head(nonce))
        }
        fn public_key(&self) -> PublicKey {
            witness(|w| w.public_key())
        }
        fn since(&self, position: u64) -> Result<Vec<(Entry, Receipt)>, KeeperError> {
            witness(|w| w.since(position))
        }
    }

    pub(crate) fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    pub(crate) fn genesis() -> AccessState {
        AccessState::genesis(G, &key(1).public_key(), ANA, ME)
    }

    /// A fresh keeper (key 99) and witness (key 97) on this thread that agree
    /// on genesis.
    pub(crate) fn doubles() {
        KEEPER.set(Some(MemoryKeeper::new(key(99), genesis())));
        WITNESS.set(Some(MemoryWitness::new(
            key(97),
            key(99).public_key(),
            genesis(),
        )));
    }

    /// A gate for G over [`doubles`].
    pub(crate) fn setup() -> PrivateGate {
        doubles();
        let gate = PrivateGate::new(ME);
        gate.configure(genesis(), key(99).public_key(), Box::new(K), Box::new(W))
            .unwrap();
        gate
    }

    /// The owner confirms `change` at the keeper; the witness holds it too
    /// unless `witness_too` is false.
    pub(crate) fn confirm(op: u8, change: Change, witness_too: bool) {
        let entry = keeper(|k| Entry::sign(&key(1), G, [op; 16], k.state().seen(), change));
        let receipt = keeper(|k| {
            let generation = k.state().generation;
            k.append(&entry, generation).unwrap()
        });
        if witness_too {
            witness(|w| w.acknowledge(&entry, &receipt)).unwrap();
        }
    }

    pub(crate) fn member(stay: Stay, present: bool) -> Change {
        Change::Member { stay, present }
    }

    /// Ana's device: the owner's creating device.
    pub(crate) fn ana() -> DeviceId {
        key(1).public_key().fingerprint()
    }

    /// Priya's first device.
    pub(crate) fn priya() -> DeviceId {
        key(2).public_key().fingerprint()
    }

    pub(crate) fn device(stay: Stay, device: DeviceId, present: bool) -> Change {
        Change::Device {
            stay,
            device,
            present,
        }
    }

    /// Priya joins with her first device, confirmed at the keeper only.
    fn priya_joins_keeper_only(op: u8) {
        confirm(op, member(PRIYA, true), false);
        confirm(op + 1, device(PRIYA, priya(), true), false);
    }

    /// Priya joins with her first device, confirmed at keeper and witness.
    fn priya_joins(op: u8) {
        confirm(op, member(PRIYA, true), true);
        confirm(op + 1, device(PRIYA, priya(), true), true);
    }

    #[test]
    fn off_by_default() {
        // Nothing in the tests installs the process gate.
        assert!(!enabled());
        assert_eq!(private_allowed(G, ANA, ana()), Err(Error::Unconfirmed));
        assert_eq!(readiness(G), Readiness::Off);
        assert_eq!(
            readiness_reply(G),
            Value::Map(vec![
                (1, Value::Text("private_gate".into())),
                (2, Value::Bytes(G.to_vec())),
                (3, Value::Text("off".into())),
            ])
        );
        let gate = setup();
        assert!(!gate.any_open());
        // Configured but never started: closed.
        assert_eq!(gate.check_release(G, ANA, ana()), Err(Error::Unconfirmed));
        assert_eq!(
            gate.check_release([7; 16], ANA, ana()),
            Err(Error::Unconfirmed)
        );
        assert_eq!(gate.readiness(G), Readiness::Closed(Closed::Unconfirmed));
        assert_eq!(gate.readiness([7; 16]), Readiness::NotConfigured);
    }

    #[test]
    fn ready_only_while_keeper_and_witness_confirm_it() {
        let gate = setup();
        witness(|w| w.down = true);
        assert_eq!(gate.start(G), Err(Closed::NoWitness));
        assert_eq!(gate.readiness(G), Readiness::Closed(Closed::NoWitness));
        witness(|w| w.down = false);
        assert_eq!(gate.start(G), Ok(()));
        assert_eq!(
            gate.readiness(G),
            Readiness::Ready {
                position: 0,
                generation: 1
            }
        );
        // Opened once is not enough: a keeper that moved on, or one that
        // doesn't answer, makes it not ready until the server starts again.
        confirm(1, member(PRIYA, true), true);
        assert_eq!(gate.readiness(G), Readiness::Closed(Closed::Unconfirmed));
        assert_eq!(gate.start(G), Ok(()));
        keeper(|k| k.down = true);
        assert_eq!(gate.readiness(G), Readiness::Closed(Closed::Unconfirmed));
    }

    #[test]
    fn opens_only_with_keeper_and_witness() {
        let gate = setup();
        keeper(|k| k.down = true);
        assert_eq!(gate.start(G), Err(Closed::Unconfirmed));
        keeper(|k| k.down = false);
        witness(|w| w.down = true);
        assert_eq!(gate.start(G), Err(Closed::NoWitness));
        assert_eq!(gate.check_release(G, ANA, ana()), Err(Error::Unconfirmed));
        witness(|w| w.down = false);
        assert_eq!(gate.start(G), Ok(()));
        assert!(gate.any_open());
        assert_eq!(gate.check_release(G, ANA, ana()), Ok(()));
        assert_eq!(
            gate.check_release(G, PRIYA, priya()),
            Err(Error::NotAllowed)
        );
        // A Group configured twice could forget a fence: refused.
        assert_eq!(
            gate.configure(genesis(), key(99).public_key(), Box::new(K), Box::new(W)),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn a_witness_with_the_keepers_key_is_no_witness() {
        // A copy signing with the keeper's own key is the same copy.
        KEEPER.set(Some(MemoryKeeper::new(key(99), genesis())));
        WITNESS.set(Some(MemoryWitness::new(
            key(99),
            key(99).public_key(),
            genesis(),
        )));
        let gate = PrivateGate::new(ME);
        gate.configure(genesis(), key(99).public_key(), Box::new(K), Box::new(W))
            .unwrap();
        assert_eq!(gate.start(G), Err(Closed::NoWitness));
        assert!(!gate.any_open());
        assert_eq!(gate.readiness(G), Readiness::Closed(Closed::NoWitness));
    }

    #[test]
    fn catches_up_then_opens() {
        let gate = setup();
        priya_joins(1);
        assert_eq!(gate.start(G), Ok(()));
        assert_eq!(gate.check_release(G, PRIYA, priya()), Ok(()));
    }

    #[test]
    fn a_lagging_witness_is_brought_up_before_it_opens() {
        let gate = setup();
        // The keeper confirmed two entries the witness never got.
        priya_joins_keeper_only(1);
        assert_eq!(witness(|w| w.state().position), 0);
        assert_eq!(gate.start(G), Ok(()));
        // The witness now holds them, and only then did the gate fold them.
        assert_eq!(witness(|w| w.state().position), 2);
        assert_eq!(gate.check_release(G, PRIYA, priya()), Ok(()));
    }

    #[test]
    fn never_open_on_the_keeper_alone() {
        let gate = setup();
        priya_joins_keeper_only(1);
        witness(|w| w.down = true);
        assert_eq!(gate.start(G), Err(Closed::NoWitness));
        assert!(!gate.any_open());
        assert_eq!(
            gate.check_release(G, PRIYA, priya()),
            Err(Error::Unconfirmed)
        );
    }

    #[test]
    fn a_witness_that_refuses_the_keepers_entries_keeps_it_closed() {
        // The witness holds another entry at position 2; the keeper's
        // entries 2 and 3 don't follow it.
        doubles();
        confirm(1, member(PRIYA, true), true);
        let at = keeper(|k| k.state().seen());
        let theirs = Entry::sign(&key(1), G, [9; 16], at, member(PRIYA, false));
        let mut fork = MemoryKeeper::new(key(99), genesis());
        fork.catch_up(keeper(|k| k.since(0).unwrap())).unwrap();
        let receipt = fork.append(&theirs, 1).unwrap();
        witness(|w| w.acknowledge(&theirs, &receipt)).unwrap();
        confirm(2, device(PRIYA, priya(), true), false);
        confirm(
            3,
            device(PRIYA, key(3).public_key().fingerprint(), true),
            false,
        );
        let gate = PrivateGate::new(ME);
        gate.configure(genesis(), key(99).public_key(), Box::new(K), Box::new(W))
            .unwrap();
        assert_eq!(gate.start(G), Err(Closed::NoWitness));
        assert!(!gate.any_open());
        // Nothing the witness refused was folded as confirmed.
        assert_eq!(witness(|w| w.state().position), 2);
        assert_eq!(gate.check_release(G, ANA, ana()), Err(Error::Unconfirmed));
    }

    #[test]
    fn a_fence_closes_it_for_good() {
        let gate = setup();
        assert_eq!(gate.start(G), Ok(()));
        confirm(
            1,
            Change::Fence {
                generation: 2,
                writer: OTHER,
            },
            true,
        );
        // The fence is ahead of this server: nothing is released.
        assert_eq!(gate.check_release(G, ANA, ana()), Err(Error::Unconfirmed));
        assert_eq!(gate.start(G), Err(Closed::Fenced));
        assert!(!gate.any_open());
        assert_eq!(gate.start(G), Err(Closed::Fenced));
        assert_eq!(gate.check_release(G, ANA, ana()), Err(Error::Unconfirmed));
        assert_eq!(gate.readiness(G), Readiness::Closed(Closed::Fenced));
    }

    #[test]
    fn release_is_refused_while_the_keeper_is_ahead() {
        let gate = setup();
        priya_joins(1);
        assert_eq!(gate.start(G), Ok(()));
        confirm(3, member(PRIYA, false), true);
        // Priya's removal is confirmed but not yet folded here: nobody gets
        // anything, Ana included, until the server catches up.
        assert_eq!(
            gate.check_release(G, PRIYA, priya()),
            Err(Error::Unconfirmed)
        );
        assert_eq!(gate.check_release(G, ANA, ana()), Err(Error::Unconfirmed));
        assert_eq!(gate.start(G), Ok(()));
        assert_eq!(
            gate.check_release(G, PRIYA, priya()),
            Err(Error::NotAllowed)
        );
        assert_eq!(gate.check_release(G, ANA, ana()), Ok(()));
    }

    #[test]
    fn a_pending_removal_is_served_nothing_until_refused() {
        let gate = setup();
        priya_joins(1);
        assert_eq!(gate.start(G), Ok(()));
        gate.removal_pending(G, PRIYA);
        assert_eq!(
            gate.check_release(G, PRIYA, priya()),
            Err(Error::NotAllowed)
        );
        assert_eq!(gate.check_release(G, ANA, ana()), Ok(()));
        gate.removal_refused(G, PRIYA);
        assert_eq!(gate.check_release(G, PRIYA, priya()), Ok(()));
    }

    #[test]
    fn a_member_without_a_confirmed_device_is_served_nothing() {
        let gate = setup();
        confirm(1, member(PRIYA, true), true);
        assert_eq!(gate.start(G), Ok(()));
        // A member, but no device of hers is confirmed yet: the admission
        // the server stored isn't served until the keeper carries it.
        gate.device_pending(G, PRIYA, priya(), true);
        assert_eq!(
            gate.check_release(G, PRIYA, priya()),
            Err(Error::NotAllowed)
        );
        confirm(2, device(PRIYA, priya(), true), true);
        // Confirmed but not yet folded here: refused, as everyone is.
        assert_eq!(
            gate.check_release(G, PRIYA, priya()),
            Err(Error::Unconfirmed)
        );
        assert_eq!(gate.start(G), Ok(()));
        assert_eq!(gate.check_release(G, PRIYA, priya()), Ok(()));
        // Ana's device doesn't stand in for Priya, nor Priya's for Ana.
        assert_eq!(gate.check_release(G, PRIYA, ana()), Err(Error::NotAllowed));
        assert_eq!(gate.check_release(G, ANA, priya()), Err(Error::NotAllowed));
    }

    #[test]
    fn a_revoked_device_is_refused_before_the_keeper_confirms() {
        let gate = setup();
        priya_joins(1);
        confirm(
            3,
            device(PRIYA, key(3).public_key().fingerprint(), true),
            true,
        );
        assert_eq!(gate.start(G), Ok(()));
        let other = key(3).public_key().fingerprint();
        assert_eq!(gate.check_release(G, PRIYA, priya()), Ok(()));
        // The server revoked Priya's first device; the keeper hasn't yet.
        gate.device_pending(G, PRIYA, priya(), false);
        assert_eq!(
            gate.check_release(G, PRIYA, priya()),
            Err(Error::NotAllowed)
        );
        // Her other device, and Ana, are served meanwhile.
        assert_eq!(gate.check_release(G, PRIYA, other), Ok(()));
        assert_eq!(gate.check_release(G, ANA, ana()), Ok(()));
        // Once the keeper carries it, the confirmed state refuses it; the
        // mark is gone and can't be refused back into service.
        confirm(4, device(PRIYA, priya(), false), true);
        assert_eq!(gate.start(G), Ok(()));
        gate.device_refused(G, PRIYA, priya());
        assert_eq!(
            gate.check_release(G, PRIYA, priya()),
            Err(Error::NotAllowed)
        );
        assert_eq!(gate.check_release(G, PRIYA, other), Ok(()));
    }

    #[test]
    fn a_revocation_the_keeper_refuses_is_served_again() {
        let gate = setup();
        priya_joins(1);
        assert_eq!(gate.start(G), Ok(()));
        gate.device_pending(G, PRIYA, priya(), false);
        assert_eq!(
            gate.check_release(G, PRIYA, priya()),
            Err(Error::NotAllowed)
        );
        gate.device_refused(G, PRIYA, priya());
        assert_eq!(gate.check_release(G, PRIYA, priya()), Ok(()));
    }

    #[test]
    fn a_server_restored_from_before_a_revocation_refuses_that_device() {
        // The keeper and witness carry Priya's revocation. A server whose
        // own store is older, and still lists the device, starts from its
        // genesis as any restored server does.
        doubles();
        priya_joins(1);
        confirm(3, device(PRIYA, priya(), false), true);
        let gate = PrivateGate::new(ME);
        gate.configure(genesis(), key(99).public_key(), Box::new(K), Box::new(W))
            .unwrap();
        // Before it catches up, nothing at all.
        assert_eq!(
            gate.check_release(G, PRIYA, priya()),
            Err(Error::Unconfirmed)
        );
        assert_eq!(gate.start(G), Ok(()));
        // The confirmed state decides, not the restored store.
        assert_eq!(
            gate.check_release(G, PRIYA, priya()),
            Err(Error::NotAllowed)
        );
        assert_eq!(gate.check_release(G, ANA, ana()), Ok(()));
    }

    #[test]
    fn a_restored_server_brings_the_witness_up_and_still_refuses_the_device() {
        // The keeper carries the revocation but the witness never got it.
        // The server hands it over first; the confirmed state then refuses
        // the device, whatever the restored store says.
        doubles();
        priya_joins(1);
        confirm(3, device(PRIYA, priya(), false), false);
        let gate = PrivateGate::new(ME);
        gate.configure(genesis(), key(99).public_key(), Box::new(K), Box::new(W))
            .unwrap();
        assert_eq!(gate.start(G), Ok(()));
        assert_eq!(witness(|w| w.state().position), 3);
        assert_eq!(
            gate.check_release(G, PRIYA, priya()),
            Err(Error::NotAllowed)
        );
        assert_eq!(gate.check_release(G, ANA, ana()), Ok(()));
        // With the witness unreachable instead, it stays closed.
        doubles();
        priya_joins(1);
        confirm(3, device(PRIYA, priya(), false), false);
        witness(|w| w.down = true);
        let gate = PrivateGate::new(ME);
        gate.configure(genesis(), key(99).public_key(), Box::new(K), Box::new(W))
            .unwrap();
        assert_eq!(gate.start(G), Err(Closed::NoWitness));
        assert_eq!(gate.check_release(G, ANA, ana()), Err(Error::Unconfirmed));
    }

    #[test]
    fn a_witness_on_another_history_keeps_it_closed() {
        // The witness holds a different device change at the same position.
        doubles();
        priya_joins(1);
        let at = keeper(|k| k.state().seen());
        let theirs = Entry::sign(&key(1), G, [9; 16], at, device(PRIYA, priya(), false));
        let mut fork = MemoryKeeper::new(key(99), genesis());
        let all = keeper(|k| k.since(0).unwrap());
        fork.catch_up(all).unwrap();
        let receipt = fork.append(&theirs, 1).unwrap();
        witness(|w| w.acknowledge(&theirs, &receipt)).unwrap();
        confirm(
            3,
            device(PRIYA, key(3).public_key().fingerprint(), true),
            false,
        );
        let gate = PrivateGate::new(ME);
        gate.configure(genesis(), key(99).public_key(), Box::new(K), Box::new(W))
            .unwrap();
        assert_ne!(gate.start(G), Ok(()));
        assert_eq!(
            gate.check_release(G, PRIYA, priya()),
            Err(Error::Unconfirmed)
        );
    }

    fn effect(owner: Id, intent: u8) -> Commit {
        use spaces_core::wire::owner::{commit_content, entry_id};
        let (stream, intent) = ([3; 16], [intent; 32]);
        Commit {
            group: G,
            owner,
            stream,
            intent,
            entry: entry_id(G, owner, stream, &intent),
            content: commit_content(G, owner, stream, &intent, b"sealed", true),
            revision: 1,
        }
    }

    #[test]
    fn effects_are_confirmed_only_through_an_open_gate() {
        // Nothing installed in the process: no confirmer at all.
        assert!(confirm_for(G).is_none());
        let gate = setup();
        confirm(1, member(PRIYA, true), true);
        // Configured but not open.
        assert_eq!(
            gate.confirm(G, &effect(ANA, 1)),
            Err(ConfirmError::Unavailable)
        );
        assert_eq!(gate.start(G), Ok(()));
        let first = gate.confirm(G, &effect(ANA, 1)).unwrap();
        let r = spaces_core::wire::owner::KeeperReceipt::decode(&first).unwrap();
        assert_eq!((r.group, r.readers.clone()), (G, vec![ANA]));
        // The same entry again: the first receipt.
        assert_eq!(gate.confirm(G, &effect(ANA, 1)), Ok(first));
        // Not of this Group, or not a member: nothing.
        let mut other = effect(ANA, 2);
        other.group = [7; 16];
        assert_eq!(gate.confirm(G, &other), Err(ConfirmError::Unavailable));
        assert_eq!(
            gate.confirm(G, &effect([4; 16], 3)),
            Err(ConfirmError::Unavailable)
        );
        // A pending removal confirms nothing for that member.
        gate.removal_pending(G, PRIYA);
        assert_eq!(
            gate.confirm(G, &effect(PRIYA, 4)),
            Err(ConfirmError::Unavailable)
        );
    }

    #[test]
    fn no_effect_is_confirmed_while_the_keeper_is_ahead_or_fenced() {
        let gate = setup();
        assert_eq!(gate.start(G), Ok(()));
        confirm(1, member(PRIYA, true), true);
        assert_eq!(
            gate.confirm(G, &effect(ANA, 1)),
            Err(ConfirmError::Unavailable)
        );
        assert_eq!(gate.start(G), Ok(()));
        assert!(gate.confirm(G, &effect(ANA, 1)).is_ok());
        confirm(
            2,
            Change::Fence {
                generation: 2,
                writer: OTHER,
            },
            true,
        );
        assert_eq!(gate.start(G), Err(Closed::Fenced));
        assert_eq!(
            gate.confirm(G, &effect(ANA, 2)),
            Err(ConfirmError::Unavailable)
        );
    }

    fn publication(message: u8, readers: Vec<Stay>) -> Release {
        Release {
            group: G,
            message: [message; 16],
            content: [message; 32],
            epoch: 1,
            readers,
            bots: vec![],
            revision: 1,
        }
    }

    #[test]
    fn a_publication_is_released_to_every_reader_or_not_at_all() {
        let gate = setup();
        confirm(1, member(PRIYA, true), true);
        assert_eq!(gate.start(G), Ok(()));
        let both = publication(9, vec![ANA, PRIYA]);
        let first = gate.release(G, &both).unwrap();
        let r = spaces_core::wire::owner::KeeperReceipt::decode(&first).unwrap();
        assert_eq!(r.readers, vec![ANA, PRIYA]);
        // The same release again: the first receipt.
        assert_eq!(gate.release(G, &both), Ok(first));
        // The owner's journal receipt names her alone: never a release.
        let journal = gate.confirm(G, &effect(ANA, 5)).unwrap();
        let j = spaces_core::wire::owner::KeeperReceipt::decode(&journal).unwrap();
        assert_ne!(j.readers, r.readers);
        // Other readers under the same message conflict.
        assert_eq!(
            gate.release(G, &publication(9, vec![ANA])),
            Err(ConfirmError::Conflict)
        );
        // A reader who is not a member, or unsorted readers: nothing.
        assert_eq!(
            gate.release(G, &publication(10, vec![ANA, [4; 16]])),
            Err(ConfirmError::Unavailable)
        );
        assert_eq!(
            gate.release(G, &publication(11, vec![PRIYA, ANA])),
            Err(ConfirmError::Unavailable)
        );
        // A reader whose removal is pending: nothing for anyone.
        gate.removal_pending(G, PRIYA);
        assert_eq!(
            gate.release(G, &publication(12, vec![ANA, PRIYA])),
            Err(ConfirmError::Unavailable)
        );
    }

    fn answer(id: u8, version: u32, bot: [u8; 16], to: Vec<groups_log::entry::Subject>) -> Change {
        Change::Right(groups_log::entry::Right {
            id: [id; 16],
            version,
            bot,
            ability: "answer".into(),
            to,
        })
    }

    #[test]
    fn may_ask_counts_only_rights_confirmed_at_the_head() {
        use groups_log::entry::Subject;
        const BOT: [u8; 16] = [70; 16];
        let gate = setup();
        priya_joins(1);
        assert_eq!(gate.start(G), Ok(()));
        // Whatever the serving disk says, no confirmed right: cannot_check.
        assert_eq!(gate.may_ask(G, BOT, PRIYA), Err(Error::Unconfirmed));
        // Confirmed for Priya at the keeper and witness: she may ask.
        confirm(3, answer(80, 1, BOT, vec![Subject::Person(PRIYA)]), true);
        // Not yet folded here: the keeper is ahead, nothing passes.
        assert_eq!(gate.may_ask(G, BOT, PRIYA), Err(Error::Unconfirmed));
        assert_eq!(gate.start(G), Ok(()));
        assert_eq!(gate.may_ask(G, BOT, PRIYA), Ok(()));
        assert_eq!(gate.may_ask(G, BOT, ANA), Err(Error::Unconfirmed));
        assert_eq!(gate.may_ask(G, [71; 16], PRIYA), Err(Error::Unconfirmed));
        // A pending removal stops it at once, before the keeper confirms.
        gate.removal_pending(G, PRIYA);
        assert_eq!(gate.may_ask(G, BOT, PRIYA), Err(Error::NotAllowed));
        gate.removal_refused(G, PRIYA);
        assert_eq!(gate.may_ask(G, BOT, PRIYA), Ok(()));
        // Revoked at the keeper: refused before and after this server folds it.
        confirm(
            4,
            Change::RightRevoked {
                right: [80; 16],
                version: 2,
            },
            true,
        );
        assert_eq!(gate.may_ask(G, BOT, PRIYA), Err(Error::Unconfirmed));
        assert_eq!(gate.start(G), Ok(()));
        assert_eq!(gate.may_ask(G, BOT, PRIYA), Err(Error::Unconfirmed));
        // Rejoining later is a new membership period: no grant comes back.
        confirm(5, member(PRIYA, false), true);
        assert_eq!(gate.start(G), Ok(()));
        assert_eq!(gate.may_ask(G, BOT, PRIYA), Err(Error::NotAllowed));
    }

    #[test]
    fn the_log_reader_is_decided_at_the_confirmed_head() {
        let gate = setup();
        assert_eq!(gate.start(G), Ok(()));
        let read = |stay: Stay, dev: DeviceId, store: Audience| {
            gate.read_log(G, stay, dev, store, |audience, head, _| (audience, head))
        };
        // The owner's creating device, owner in the store too: an editor.
        assert_eq!(
            read(ANA, ana(), Audience::Editor),
            Ok((Audience::Editor, 0))
        );
        // The store already says less: the lesser of the two counts.
        assert_eq!(
            read(ANA, ana(), Audience::Member),
            Ok((Audience::Member, 0))
        );
        assert_eq!(read(ANA, ana(), Audience::Guest), Ok((Audience::Guest, 0)));
        // Not a member, or not one of the member's confirmed devices.
        assert_eq!(
            read(PRIYA, priya(), Audience::Editor),
            Err(Error::NotAllowed)
        );
        assert_eq!(read(ANA, priya(), Audience::Editor), Err(Error::NotAllowed));
        // Priya joins on a device: a member, even if the store says admin.
        confirm(1, member(PRIYA, true), true);
        confirm(2, device(PRIYA, priya(), true), true);
        // The keeper moved on: nobody is served until the server catches up.
        assert_eq!(read(ANA, ana(), Audience::Editor), Err(Error::Unconfirmed));
        assert_eq!(gate.start(G), Ok(()));
        assert_eq!(
            read(PRIYA, priya(), Audience::Editor),
            Ok((Audience::Member, 2))
        );
        // Made an admin by the owner: an editor at the new head.
        confirm(
            3,
            Change::Admin {
                device: priya(),
                present: true,
            },
            true,
        );
        assert_eq!(gate.start(G), Ok(()));
        assert_eq!(
            read(PRIYA, priya(), Audience::Editor),
            Ok((Audience::Editor, 3))
        );
        // Demoted: refused until caught up, then a member.
        confirm(
            4,
            Change::Admin {
                device: priya(),
                present: false,
            },
            true,
        );
        assert_eq!(
            read(PRIYA, priya(), Audience::Editor),
            Err(Error::Unconfirmed)
        );
        assert_eq!(gate.start(G), Ok(()));
        assert_eq!(
            read(PRIYA, priya(), Audience::Editor),
            Ok((Audience::Member, 4))
        );
        // A removal pending at the keeper refuses her at once.
        gate.removal_pending(G, PRIYA);
        assert_eq!(
            read(PRIYA, priya(), Audience::Editor),
            Err(Error::NotAllowed)
        );
        // No Group, no keeper lent.
        assert_eq!(
            gate.read_log([7; 16], ANA, ana(), Audience::Editor, |_, _, _| ()),
            Err(Error::Unconfirmed)
        );
    }

    /// The keeper double, except that appending an access change fails the
    /// test: the server only commits sends, never log entries.
    struct NoAppend;
    impl Keeper for NoAppend {
        fn append(&mut self, _: &Entry, _: u64) -> Result<Receipt, KeeperError> {
            panic!("the server appended an access-log entry");
        }
        fn receipt(&self, op: &OpId) -> Result<Option<Receipt>, KeeperError> {
            K.receipt(op)
        }
        fn head(&self, nonce: [u8; 32]) -> Result<HeadProof, KeeperError> {
            K.head(nonce)
        }
        fn commit_send(&mut self, intent: &SendIntent) -> Result<SendReceipt, KeeperError> {
            K.commit_send(intent)
        }
        fn sent(&self, message: &MessageId) -> Result<Option<SendReceipt>, KeeperError> {
            K.sent(message)
        }
        fn since(&self, position: u64) -> Result<Vec<(Entry, Receipt)>, KeeperError> {
            K.since(position)
        }
    }

    #[test]
    fn the_server_writes_no_access_log_entry_so_no_holder_list() {
        doubles();
        let gate = PrivateGate::new(ME);
        gate.configure(
            genesis(),
            key(99).public_key(),
            Box::new(NoAppend),
            Box::new(W),
        )
        .unwrap();
        confirm(1, member(PRIYA, true), true);
        assert_eq!(gate.start(G), Ok(()));
        let _ = gate.readiness(G);
        let _ = gate.check_release(G, ANA, ana());
        assert!(gate.confirm(G, &effect(ANA, 1)).is_ok());
        assert!(gate.release(G, &publication(9, vec![ANA, PRIYA])).is_ok());
        let _ = gate.read_log(G, ANA, ana(), Audience::Editor, |_, _, k| k.since(0));
        // Everything in the log came from elsewhere: the owner's one entry.
        assert_eq!(keeper(|k| k.state().position), 1);
    }
}
