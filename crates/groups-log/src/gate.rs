//! What a sender and a server check before restricted content goes anywhere.
//!
//! Both fail closed: without a fresh head proof from the keeper that matches
//! their folded state, nothing restricted is sealed or released. A server
//! also needs an independent witness to open, and must be the named writer.

use crate::entry::Entry;
use crate::fold::{fold, AccessState};
use crate::keeper::{HeadProof, Receipt, SendIntent, SendReceipt};
use crate::{DeviceId, Error, Hash, MessageId, Stay};
use mousse_net_core::identity::PublicKey;

/// The newest confirmed position this device has seen, from any source. A
/// keeper that answers with less has been rolled back.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Witness {
    pub position: u64,
}

impl Witness {
    pub fn saw(&mut self, position: u64) {
        self.position = self.position.max(position);
    }
}

/// A head proof the keeper just gave, and what to check it against.
pub struct Check<'a> {
    pub proof: &'a HeadProof,
    /// The nonce this device sent when it asked.
    pub nonce: &'a [u8; 32],
    pub keeper: &'a PublicKey,
    pub witness: &'a Witness,
}

/// Check a head proof against the asker's nonce, folded state and witness.
pub fn fresh(state: &AccessState, check: &Check) -> Result<(), Error> {
    let proof = check.proof;
    proof.verify(check.keeper).map_err(|_| Error::Unconfirmed)?;
    let current = proof.group == state.group
        && proof.nonce == *check.nonce
        && proof.position >= check.witness.position
        && proof.position == state.position
        && proof.head == state.head
        && proof.generation == state.generation;
    current.then_some(()).ok_or(Error::Unconfirmed)
}

/// The sender's step before sealing: the readers must all be present at a
/// head the keeper just confirmed. The content key is then sealed to exactly
/// these readers, and the intent names that head.
pub fn authorize_send(
    state: &AccessState,
    check: &Check,
    message: MessageId,
    content: Hash,
    readers: &[Stay],
) -> Result<SendIntent, Error> {
    fresh(state, check)?;
    let mut readers = readers.to_vec();
    readers.sort();
    readers.dedup();
    if readers.is_empty() || readers.iter().any(|r| !state.members.contains(r)) {
        return Err(Error::NotAllowed);
    }
    Ok(SendIntent {
        group: state.group,
        message,
        content,
        readers,
        head: state.head,
        generation: state.generation,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Closed {
    /// No fresh proof yet, or it didn't match.
    Unconfirmed,
    /// No independent witness agreed. A server and keeper restored together
    /// from one old copy agree with each other, so their word alone isn't enough.
    NoWitness,
    /// The keeper or witness is ahead: fold what it confirmed, then start again.
    Behind,
    /// Another writer took over. This one never opens again.
    Fenced,
}

/// A head proof and the nonce it was asked with.
#[derive(Clone, Copy)]
pub struct Answer<'a> {
    pub proof: &'a HeadProof,
    pub nonce: &'a [u8; 32],
}

impl Answer<'_> {
    fn check(&self, key: &PublicKey, state: &AccessState) -> bool {
        self.proof.verify(key).is_ok()
            && self.proof.nonce == *self.nonce
            && self.proof.group == state.group
    }
}

fn matches(proof: &HeadProof, state: &AccessState) -> bool {
    proof.position == state.position
        && proof.head == state.head
        && proof.generation == state.generation
}

/// A server's view of one Group, as the writer `me`. It opens only on every
/// start after a fresh keeper proof and an independent witness agree with its
/// state, and it releases restricted content only with a keeper send receipt
/// and another fresh proof.
pub struct ServerGate {
    keeper: PublicKey,
    /// An independent copy that signs head proofs over the same log, such as
    /// a second keeper in another failure domain. Without one the server
    /// never opens.
    witness: Option<PublicKey>,
    me: DeviceId,
    state: AccessState,
    open: bool,
    fenced: bool,
    /// The nonce this gate last asked with. Each answer is taken once.
    asked: Option<[u8; 32]>,
    /// Members whose removal this server recorded but the keeper has not
    /// confirmed yet. They get nothing meanwhile (base plan 11.3, step 1).
    pending: std::collections::BTreeSet<Stay>,
}

impl ServerGate {
    /// A server starting from its stored state: closed until [`Self::start`].
    pub fn new(
        keeper: PublicKey,
        witness: Option<PublicKey>,
        me: DeviceId,
        stored: AccessState,
    ) -> Self {
        // A witness with the keeper's own key is the same copy, not a second one.
        let witness = witness.filter(|w| *w != keeper);
        Self {
            keeper,
            witness,
            me,
            state: stored,
            open: false,
            fenced: false,
            asked: None,
            pending: std::collections::BTreeSet::new(),
        }
    }

    pub fn state(&self) -> &AccessState {
        &self.state
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    /// Record the nonce about to be sent to the keeper (and witness). The
    /// caller draws it from a secure random source. The next `start` or
    /// `release` accepts only proofs for this nonce, and only once, so a
    /// recorded old proof can't be replayed.
    pub fn ask(&mut self, nonce: [u8; 32]) {
        self.asked = Some(nonce);
    }

    /// The server recorded a removal and stops serving that member at once,
    /// before the keeper confirms it.
    pub fn removal_pending(&mut self, member: Stay) {
        self.pending.insert(member);
    }

    /// The keeper refused that removal: the member is served again.
    pub fn removal_refused(&mut self, member: Stay) {
        self.pending.remove(&member);
    }

    fn take(&mut self, nonce: &[u8; 32]) -> bool {
        self.asked.take().is_some_and(|asked| asked == *nonce)
    }

    fn writer_check(&mut self) -> Result<(), Closed> {
        if self.state.writer != self.me {
            self.fenced = true;
        }
        if self.fenced {
            self.open = false;
            return Err(Closed::Fenced);
        }
        Ok(())
    }

    /// Open only when this device is the current writer, and a fresh keeper
    /// proof and a fresh proof from the independent witness both equal the
    /// stored state.
    pub fn start(&mut self, keeper: Answer, witness: Option<Answer>) -> Result<(), Closed> {
        self.open = false;
        let asked = self.take(keeper.nonce);
        self.writer_check()?;
        if !asked || !keeper.check(&self.keeper, &self.state) {
            return Err(Closed::Unconfirmed);
        }
        let (Some(key), Some(witness)) = (self.witness, witness) else {
            return Err(Closed::NoWitness);
        };
        if witness.nonce != keeper.nonce || !witness.check(&key, &self.state) {
            return Err(Closed::NoWitness);
        }
        if keeper.proof.position.max(witness.proof.position) > self.state.position {
            return Err(Closed::Behind);
        }
        if !matches(keeper.proof, &self.state) || !matches(witness.proof, &self.state) {
            return Err(Closed::Unconfirmed);
        }
        self.open = true;
        Ok(())
    }

    /// Take confirmed entries from the keeper. A fence that names another
    /// writer closes this server for good; it can't say otherwise.
    pub fn catch_up(&mut self, confirmed: &[(Entry, Receipt)]) -> Result<(), Error> {
        let next = fold(&self.state, confirmed, &self.keeper)?;
        self.open = false;
        self.state = next;
        // A confirmed removal no longer needs holding.
        let members = &self.state.members;
        self.pending.retain(|m| members.contains(m));
        let _ = self.writer_check();
        Ok(())
    }

    /// Whether to hand `content` to `reader`, now. Needs a keeper receipt for
    /// exactly this content naming this reader, and a fresh keeper proof that
    /// nothing was confirmed since this server's state: a removal or a fence
    /// confirmed meanwhile stops the release until the server catches up.
    pub fn release(
        &mut self,
        receipt: &SendReceipt,
        content: &Hash,
        reader: &Stay,
        now: Answer,
    ) -> Result<(), Error> {
        let asked = self.take(now.nonce);
        if !self.open || self.fenced || self.state.writer != self.me {
            return Err(Error::Unconfirmed);
        }
        if !asked || !now.check(&self.keeper, &self.state) || !matches(now.proof, &self.state) {
            return Err(Error::Unconfirmed);
        }
        receipt.verify(&self.keeper)?;
        let i = &receipt.intent;
        if i.group != self.state.group || i.content != *content {
            return Err(Error::Invalid);
        }
        if receipt.position > self.state.position {
            return Err(Error::Unconfirmed);
        }
        // A reader who has left since, or whose removal is pending, gets
        // nothing more, also of older sends.
        if i.readers.binary_search(reader).is_err()
            || !self.state.members.contains(reader)
            || self.pending.contains(reader)
        {
            return Err(Error::NotAllowed);
        }
        Ok(())
    }
}
