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
use mousse_net_core::identity::PublicKey;
use spaces_core::Id;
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

/// Open (or reopen) `group`'s gate against its keeper and witness.
pub(crate) fn start(group: Id) -> Result<(), Closed> {
    let mut result = Err(Closed::Unconfirmed);
    let _ = with_gate(|g| {
        result = g.start(group);
        Ok(())
    });
    result
}

pub(crate) fn removal_pending(group: Id, member: Stay) {
    let _ = with_gate(|g| {
        g.removal_pending(group, member);
        Ok(())
    });
}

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

    /// Whether `reader` may be served `group`'s private content now: the
    /// gate is open, the keeper just confirmed this server's state under a
    /// new nonce, and the reader is a member whose removal isn't pending.
    /// A keeper that moved ahead refuses everyone until [`Self::start`]
    /// catches up.
    pub(crate) fn check_release(&mut self, group: Id, reader: Id) -> Result<(), Error> {
        let g = self.groups.get_mut(&group).ok_or(Error::Unconfirmed)?;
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
        )?;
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
}
