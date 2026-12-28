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
//! The Group's genesis (owner key, owner membership, first writer) can't be
//! read from the store: it holds no memberships or writer devices of the
//! confirmed log. Whoever installs the gate passes it in; see
//! [`PrivateGate::configure`].

// Called by the private frame handlers, which land separately.
#![cfg_attr(not(test), allow(dead_code))]

use groups_log::fold::AccessState;
use groups_log::gate::{fresh, Answer, Check, Closed, ServerGate, Witness as Seen};
use groups_log::keeper::Keeper;
use groups_log::witness::Witness;
use groups_log::{DeviceId, Error, Stay};
use mousse_net_core::cbor::Value;
use mousse_net_core::identity::PublicKey;
use spaces_core::Id;
use spaces_store::{Commit, Confirm, ConfirmError, Release, Releaser};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, OnceLock};

/// Rounds of catching up one `start` may take before it gives up as `Behind`.
const CATCH_UP_ROUNDS: usize = 4;

static GATE: OnceLock<Mutex<PrivateGate>> = OnceLock::new();

fn flag() -> bool {
    std::env::var("MOUSSE_SPACES_PRIVATE").as_deref() == Ok("1")
}

/// Install the process's gate, once. A second install is refused, so a
/// fenced Group can't be reopened by configuring it again.
pub(crate) fn install(gate: PrivateGate) -> Result<(), PrivateGate> {
    GATE.set(Mutex::new(gate)).map_err(|m| {
        m.into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    })
}

fn with_gate<T>(f: impl FnOnce(&mut PrivateGate) -> Result<T, Error>) -> Result<T, Error> {
    if !flag() {
        return Err(Error::Unconfirmed);
    }
    let gate = GATE.get().ok_or(Error::Unconfirmed)?;
    // A panic while holding it leaves state nobody checked: stay closed.
    let mut gate = gate.lock().map_err(|_| Error::Unconfirmed)?;
    f(&mut gate)
}

/// Whether private conversations are on at all: the flag is set, a gate is
/// installed and at least one Group's gate opened. Each request still checks
/// its own Group with [`private_allowed`].
pub(crate) fn enabled() -> bool {
    with_gate(|g| Ok(g.any_open())).unwrap_or(false)
}

/// Whether `reader` may be served private content of `group` now. Fails
/// closed whenever [`enabled`] would be false for this Group.
pub(crate) fn private_allowed(group: Id, reader: Id) -> Result<(), Error> {
    with_gate(|g| g.check_release(group, reader))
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
    let state = match readiness(group) {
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
pub(crate) fn configure(
    stored: AccessState,
    keeper_key: PublicKey,
    keeper: Box<dyn Keeper + Send>,
    witness: Box<dyn Witness + Send>,
) -> Result<(), Error> {
    with_gate(|g| g.configure(stored, keeper_key, keeper, witness))
}

/// Open (or reopen) `group`'s gate against its keeper and witness.
pub(crate) fn start(group: Id) -> Result<(), Closed> {
    let mut result = Err(Closed::Unconfirmed);
    let _ = with_gate(|g| {
        result = g.start(group);
        Ok(())
    });
    result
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
    let open = with_gate(|g| Ok(g.groups.get(&group).is_some_and(|g| g.gate.is_open())));
    open.unwrap_or(false).then_some(GateConfirm { group })
}

impl Confirm for GateConfirm {
    fn confirm(&mut self, c: &Commit) -> Result<Vec<u8>, ConfirmError> {
        let mut out = Err(ConfirmError::Unavailable);
        let _ = with_gate(|g| {
            out = g.confirm(self.group, c);
            Ok(())
        });
        out
    }
}

/// Approval publications: released to every reader, never the owner alone.
impl Releaser for GateConfirm {
    fn release(&mut self, r: &Release) -> Result<Vec<u8>, ConfirmError> {
        let mut out = Err(ConfirmError::Unavailable);
        let _ = with_gate(|g| {
            out = g.release(self.group, r);
            Ok(())
        });
        out
    }
}

/// The server recorded the removal of `member` from `group` and sent it to
/// the keeper: refuse them private content at once, before the keeper
/// confirms. Call this for Group membership removals, which go through the
/// keeper. It is cleared when the server catches up past the confirmed
/// removal, or by [`removal_refused`].
pub(crate) fn removal_pending(group: Id, member: Stay) {
    let _ = with_gate(|g| {
        g.removal_pending(group, member);
        Ok(())
    });
}

/// The keeper refused that removal: the member is served again.
pub(crate) fn removal_refused(group: Id, member: Stay) {
    let _ = with_gate(|g| {
        g.removal_refused(group, member);
        Ok(())
    });
}

struct GroupGate {
    gate: ServerGate,
    keeper_key: PublicKey,
    keeper: Box<dyn Keeper + Send>,
    witness: Box<dyn Witness + Send>,
    /// Mirrors the gate's own pending removals: its release needs a send
    /// receipt, and this check runs before one exists.
    pending: BTreeSet<Stay>,
    /// Why the last start didn't open, for the readiness report.
    last: Option<Closed>,
}

/// One [`ServerGate`] per Group, with that Group's keeper and witness.
pub(crate) struct PrivateGate {
    /// This server's device: the writer it must be named as.
    me: DeviceId,
    groups: BTreeMap<Id, GroupGate>,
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
            groups: BTreeMap::new(),
        }
    }

    /// Serve `stored.group` through `keeper` and `witness`. `stored` is the
    /// last state this server confirmed, or for a new server the Group's
    /// genesis, `AccessState::genesis(group, owner key, owner stay, first
    /// writer)`, from configuration. `keeper_key` is configured too: a keeper
    /// doesn't vouch for its own key. The gate stays closed until
    /// [`Self::start`]. A Group already configured is refused.
    pub(crate) fn configure(
        &mut self,
        stored: AccessState,
        keeper_key: PublicKey,
        keeper: Box<dyn Keeper + Send>,
        witness: Box<dyn Witness + Send>,
    ) -> Result<(), Error> {
        let group = stored.group;
        if self.groups.contains_key(&group) {
            return Err(Error::Invalid);
        }
        let gate = ServerGate::new(
            keeper_key.clone(),
            Some(witness.public_key()),
            self.me,
            stored,
        );
        self.groups.insert(
            group,
            GroupGate {
                gate,
                keeper_key,
                keeper,
                witness,
                pending: BTreeSet::new(),
                last: None,
            },
        );
        Ok(())
    }

    fn any_open(&self) -> bool {
        self.groups.values().any(|g| g.gate.is_open())
    }

    /// Ask the keeper and witness under a fresh nonce and open when both
    /// confirm this server's state. When either is ahead, fold what it
    /// confirmed and ask again. A fence naming another writer closes the
    /// Group for good.
    pub(crate) fn start(&mut self, group: Id) -> Result<(), Closed> {
        let me = self.me;
        let g = self.groups.get_mut(&group).ok_or(Closed::Unconfirmed)?;
        let opened = open(me, g);
        g.last = opened.err();
        opened
    }

    /// Whether the managed host may count on private conversations of
    /// `group`: the gate opened on keeper and witness proofs for it, and the
    /// keeper confirms the same state again now.
    pub(crate) fn readiness(&self, group: Id) -> Readiness {
        let Some(g) = self.groups.get(&group) else {
            return Readiness::NotConfigured;
        };
        if g.gate.state().writer != self.me {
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
    }

    /// Whether `reader` may be served `group`'s private content now: the
    /// gate is open, the keeper just confirmed this server's state under a
    /// new nonce, and the reader is a member whose removal isn't pending.
    /// A keeper that moved ahead refuses everyone until [`Self::start`]
    /// catches up.
    pub(crate) fn check_release(&self, group: Id, reader: Id) -> Result<(), Error> {
        let g = self.groups.get(&group).ok_or(Error::Unconfirmed)?;
        confirmed(g)?;
        let state = g.gate.state();
        if !state.members.contains(&reader) || g.pending.contains(&reader) {
            return Err(Error::NotAllowed);
        }
        Ok(())
    }

    /// The server recorded `member`'s removal: they get nothing until the
    /// keeper refuses it.
    pub(crate) fn removal_pending(&mut self, group: Id, member: Stay) {
        if let Some(g) = self.groups.get_mut(&group) {
            g.gate.removal_pending(member);
            g.pending.insert(member);
        }
    }

    pub(crate) fn removal_refused(&mut self, group: Id, member: Stay) {
        if let Some(g) = self.groups.get_mut(&group) {
            g.gate.removal_refused(member);
            g.pending.remove(&member);
        }
    }

    /// Release an approval publication with `group`'s keeper: a restricted
    /// send to every reader named, as for any private send. Only while the
    /// gate is open and the keeper confirms this server's state again, and
    /// only when every reader is a present member whose removal isn't
    /// pending. A member's `Stay` in the keeper's log is their member ID.
    pub(crate) fn release(&mut self, group: Id, r: &Release) -> Result<Vec<u8>, ConfirmError> {
        if r.group != group {
            return Err(ConfirmError::Unavailable);
        }
        let g = self
            .groups
            .get_mut(&group)
            .ok_or(ConfirmError::Unavailable)?;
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
    }

    /// Confirm an `owner.*` effect entry with `group`'s keeper. Only while
    /// the gate is open and the keeper confirms this server's state again,
    /// and only for a present member whose removal isn't pending. A member's
    /// `Stay` in the keeper's log is their member ID. The receipt is checked
    /// against the configured keeper key before it is returned.
    pub(crate) fn confirm(&mut self, group: Id, c: &Commit) -> Result<Vec<u8>, ConfirmError> {
        if c.group != group {
            return Err(ConfirmError::Unavailable);
        }
        let g = self
            .groups
            .get_mut(&group)
            .ok_or(ConfirmError::Unavailable)?;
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
                let members = &g.gate.state().members;
                g.pending.retain(|m| members.contains(m));
            }
            other => return other,
        }
    }
    Err(Closed::Behind)
}

/// The gate opened on keeper and witness proofs, and the keeper confirms the
/// same state again now, under a nonce used once.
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
mod tests {
    use super::*;
    use groups_log::entry::{Change, Entry};
    use groups_log::keeper::{
        HeadProof, KeeperError, MemoryKeeper, Receipt, SendIntent, SendReceipt,
    };
    use groups_log::witness::MemoryWitness;
    use groups_log::{MessageId, OpId};
    use mousse_net_core::identity::SoftwareKey;
    use std::cell::RefCell;

    const G: Id = [9; 16];
    const ANA: Stay = [1; 16];
    const PRIYA: Stay = [2; 16];
    const ME: DeviceId = [60; 32];
    const OTHER: DeviceId = [61; 32];

    // The doubles aren't `Send` (the keeper may hold a witness that isn't),
    // and each test runs on its own thread: keep them there and hand the
    // gate handles that reach them.
    thread_local! {
        static KEEPER: RefCell<Option<MemoryKeeper>> = const { RefCell::new(None) };
        static WITNESS: RefCell<Option<MemoryWitness>> = const { RefCell::new(None) };
    }

    fn keeper<T>(f: impl FnOnce(&mut MemoryKeeper) -> T) -> T {
        KEEPER.with_borrow_mut(|k| f(k.as_mut().unwrap()))
    }

    fn witness<T>(f: impl FnOnce(&mut MemoryWitness) -> T) -> T {
        WITNESS.with_borrow_mut(|w| f(w.as_mut().unwrap()))
    }

    struct K;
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

    struct W;
    impl Witness for W {
        fn acknowledge(&mut self, entry: &Entry, receipt: &Receipt) -> Result<(), KeeperError> {
            witness(|w| w.acknowledge(entry, receipt))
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

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    fn genesis() -> AccessState {
        AccessState::genesis(G, &key(1).public_key(), ANA, ME)
    }

    /// A gate for G over a fresh keeper and witness that agree on genesis.
    fn setup() -> PrivateGate {
        KEEPER.set(Some(MemoryKeeper::new(key(99), genesis())));
        WITNESS.set(Some(MemoryWitness::new(
            key(97),
            key(99).public_key(),
            genesis(),
        )));
        let mut gate = PrivateGate::new(ME);
        gate.configure(genesis(), key(99).public_key(), Box::new(K), Box::new(W))
            .unwrap();
        gate
    }

    /// The owner confirms `change` at the keeper; the witness holds it too
    /// unless `witness_too` is false.
    fn confirm(op: u8, change: Change, witness_too: bool) {
        let entry = keeper(|k| Entry::sign(&key(1), G, [op; 16], k.state().seen(), change));
        let receipt = keeper(|k| {
            let generation = k.state().generation;
            k.append(&entry, generation).unwrap()
        });
        if witness_too {
            witness(|w| w.acknowledge(&entry, &receipt)).unwrap();
        }
    }

    fn member(stay: Stay, present: bool) -> Change {
        Change::Member { stay, present }
    }

    #[test]
    fn off_by_default() {
        // Nothing in the tests installs the process gate.
        assert!(!enabled());
        assert_eq!(private_allowed(G, ANA), Err(Error::Unconfirmed));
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
        assert_eq!(gate.check_release(G, ANA), Err(Error::Unconfirmed));
        assert_eq!(gate.check_release([7; 16], ANA), Err(Error::Unconfirmed));
        assert_eq!(gate.readiness(G), Readiness::Closed(Closed::Unconfirmed));
        assert_eq!(gate.readiness([7; 16]), Readiness::NotConfigured);
    }

    #[test]
    fn ready_only_while_keeper_and_witness_confirm_it() {
        let mut gate = setup();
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
        let mut gate = setup();
        keeper(|k| k.down = true);
        assert_eq!(gate.start(G), Err(Closed::Unconfirmed));
        keeper(|k| k.down = false);
        witness(|w| w.down = true);
        assert_eq!(gate.start(G), Err(Closed::NoWitness));
        assert_eq!(gate.check_release(G, ANA), Err(Error::Unconfirmed));
        witness(|w| w.down = false);
        assert_eq!(gate.start(G), Ok(()));
        assert!(gate.any_open());
        assert_eq!(gate.check_release(G, ANA), Ok(()));
        assert_eq!(gate.check_release(G, PRIYA), Err(Error::NotAllowed));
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
        let mut gate = PrivateGate::new(ME);
        gate.configure(genesis(), key(99).public_key(), Box::new(K), Box::new(W))
            .unwrap();
        assert_eq!(gate.start(G), Err(Closed::NoWitness));
        assert!(!gate.any_open());
        assert_eq!(gate.readiness(G), Readiness::Closed(Closed::NoWitness));
    }

    #[test]
    fn catches_up_then_opens() {
        let mut gate = setup();
        confirm(1, member(PRIYA, true), true);
        assert_eq!(gate.start(G), Ok(()));
        assert_eq!(gate.check_release(G, PRIYA), Ok(()));
    }

    #[test]
    fn a_witness_that_lags_the_keeper_keeps_it_closed() {
        let mut gate = setup();
        confirm(1, member(PRIYA, true), false);
        assert_eq!(gate.start(G), Err(Closed::Unconfirmed));
        assert!(!gate.any_open());
    }

    #[test]
    fn a_fence_closes_it_for_good() {
        let mut gate = setup();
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
        assert_eq!(gate.check_release(G, ANA), Err(Error::Unconfirmed));
        assert_eq!(gate.start(G), Err(Closed::Fenced));
        assert!(!gate.any_open());
        assert_eq!(gate.start(G), Err(Closed::Fenced));
        assert_eq!(gate.check_release(G, ANA), Err(Error::Unconfirmed));
        assert_eq!(gate.readiness(G), Readiness::Closed(Closed::Fenced));
    }

    #[test]
    fn release_is_refused_while_the_keeper_is_ahead() {
        let mut gate = setup();
        confirm(1, member(PRIYA, true), true);
        assert_eq!(gate.start(G), Ok(()));
        confirm(2, member(PRIYA, false), true);
        // Priya's removal is confirmed but not yet folded here: nobody gets
        // anything, Ana included, until the server catches up.
        assert_eq!(gate.check_release(G, PRIYA), Err(Error::Unconfirmed));
        assert_eq!(gate.check_release(G, ANA), Err(Error::Unconfirmed));
        assert_eq!(gate.start(G), Ok(()));
        assert_eq!(gate.check_release(G, PRIYA), Err(Error::NotAllowed));
        assert_eq!(gate.check_release(G, ANA), Ok(()));
    }

    #[test]
    fn a_pending_removal_is_served_nothing_until_refused() {
        let mut gate = setup();
        confirm(1, member(PRIYA, true), true);
        assert_eq!(gate.start(G), Ok(()));
        gate.removal_pending(G, PRIYA);
        assert_eq!(gate.check_release(G, PRIYA), Err(Error::NotAllowed));
        assert_eq!(gate.check_release(G, ANA), Ok(()));
        gate.removal_refused(G, PRIYA);
        assert_eq!(gate.check_release(G, PRIYA), Ok(()));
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
        }
    }

    #[test]
    fn effects_are_confirmed_only_through_an_open_gate() {
        // Nothing installed in the process: no confirmer at all.
        assert!(confirm_for(G).is_none());
        let mut gate = setup();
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
        let mut gate = setup();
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
        }
    }

    #[test]
    fn a_publication_is_released_to_every_reader_or_not_at_all() {
        let mut gate = setup();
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
}
