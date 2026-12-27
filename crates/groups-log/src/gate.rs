//! What a sender and a server check before restricted content goes anywhere.
//!
//! Both fail closed: without a fresh head proof from the keeper that matches
//! their folded state, nothing restricted is sealed or released.

use crate::entry::Entry;
use crate::fold::{fold, AccessState};
use crate::keeper::{HeadProof, Receipt, SendIntent, SendReceipt};
use crate::{Error, Hash, MessageId, Stay};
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
    /// The keeper is ahead: fold what it confirmed, then start again.
    Behind,
    /// Another writer took over. This one never opens again.
    Fenced,
}

/// A server's view of one Group. It opens only after a fresh proof, on every
/// start, and serves restricted content only with a keeper send receipt.
pub struct ServerGate {
    keeper: PublicKey,
    state: AccessState,
    open: bool,
    fenced: bool,
}

impl ServerGate {
    /// A server starting from its stored state: closed until [`Self::start`].
    pub fn new(keeper: PublicKey, stored: AccessState) -> Self {
        Self {
            keeper,
            state: stored,
            open: false,
            fenced: false,
        }
    }

    pub fn state(&self) -> &AccessState {
        &self.state
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    /// Open only when the keeper's fresh proof equals the stored state.
    pub fn start(&mut self, proof: &HeadProof, nonce: &[u8; 32]) -> Result<(), Closed> {
        self.open = false;
        if self.fenced {
            return Err(Closed::Fenced);
        }
        if proof.verify(&self.keeper).is_err()
            || proof.nonce != *nonce
            || proof.group != self.state.group
        {
            return Err(Closed::Unconfirmed);
        }
        if proof.position > self.state.position {
            return Err(Closed::Behind);
        }
        if proof.position < self.state.position
            || proof.head != self.state.head
            || proof.generation != self.state.generation
        {
            return Err(Closed::Unconfirmed);
        }
        self.open = true;
        Ok(())
    }

    /// Take confirmed entries from the keeper. A fence moves the generation
    /// past this server's, which then stays closed; `successor` is how the new
    /// writer, which made the fence, says so.
    pub fn catch_up(
        &mut self,
        confirmed: &[(Entry, Receipt)],
        successor: bool,
    ) -> Result<(), Error> {
        let before = self.state.generation;
        let next = fold(&self.state, confirmed, &self.keeper)?;
        self.open = false;
        if next.generation != before && !successor {
            self.fenced = true;
        }
        self.state = next;
        Ok(())
    }

    /// Whether to hand `content` to `reader`. Only with a keeper receipt for
    /// exactly this content, naming this reader, at a head this server has.
    pub fn release(
        &self,
        receipt: &SendReceipt,
        content: &Hash,
        reader: &Stay,
    ) -> Result<(), Error> {
        if !self.open {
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
        // A reader who has left since gets nothing more, also of older sends.
        if i.readers.binary_search(reader).is_err() || !self.state.members.contains(reader) {
            return Err(Error::NotAllowed);
        }
        Ok(())
    }
}
