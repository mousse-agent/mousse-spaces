//! The keeper's contract, and an in-memory double for tests.
//!
//! The keeper serializes two things on one head: changes of access, and
//! commits of restricted sends (candidate S1). A send names the head its
//! readers were checked at. If a change was confirmed after that head, the
//! send is refused and the sender checks its readers again. A removal and a
//! send are therefore always in one order, also while ciphertext is uploading.

use crate::entry::Entry;
use crate::fold::AccessState;
use crate::{digest, Error, GroupId, Hash, MessageId, OpId, Stay};
use mousse_net_core::identity::{PublicKey, RawSignature, SoftwareKey};
use std::collections::BTreeMap;

const RECEIPT: &[u8] = b"mousse groups-log receipt v1";
const PROOF: &[u8] = b"mousse groups-log head proof v1";
const SEND: &[u8] = b"mousse groups-log send v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeeperError {
    /// The head or generation moved on. Fold to `head` and try again.
    #[error("stale")]
    Stale { head: Hash, generation: u64 },
    /// The writer's generation is not the current one: another writer took
    /// over. This writer must stop.
    #[error("fenced")]
    Fenced { generation: u64 },
    /// The same ID was used before for something else.
    #[error("conflict")]
    Conflict,
    /// The witness has confirmed more than this keeper holds: this keeper was
    /// restored or lost writes. Nothing is confirmed until it catches up.
    #[error("rolled_back")]
    RolledBack,
    /// The keeper's own rules refuse it (signature, authority, readers).
    #[error("refused")]
    Refused(Error),
    #[error("unavailable")]
    Unavailable,
}

/// A head proof of `state`, signed with `key`. Keepers and witnesses sign the
/// same way, each with its own key.
pub(crate) fn sign_proof(key: &SoftwareKey, state: &AccessState, nonce: [u8; 32]) -> HeadProof {
    let mut proof = HeadProof {
        group: state.group,
        position: state.position,
        head: state.head,
        generation: state.generation,
        nonce,
        // Replaced below, once the other fields are set.
        signature: key.sign_raw(&[]),
    };
    proof.signature = sign(key, PROOF, &proof.bytes());
    proof
}

fn sign(key: &SoftwareKey, domain: &[u8], bytes: &[u8]) -> RawSignature {
    key.sign_raw(&digest(domain, bytes))
}

fn check(key: &PublicKey, domain: &[u8], bytes: &[u8], sig: &RawSignature) -> Result<(), Error> {
    key.verify(&digest(domain, bytes), sig)
        .map_err(|_| Error::Invalid)
}

/// The keeper recorded `entry` durably at `position`, after `prev`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub group: GroupId,
    pub op: OpId,
    pub position: u64,
    pub prev: Hash,
    pub entry: Hash,
    pub head: Hash,
    /// The writer generation it was appended under.
    pub generation: u64,
    pub signature: RawSignature,
}

impl Receipt {
    fn bytes(&self) -> Vec<u8> {
        let mut b = self.group.to_vec();
        b.extend_from_slice(&self.op);
        b.extend_from_slice(&self.position.to_be_bytes());
        b.extend_from_slice(&self.prev);
        b.extend_from_slice(&self.entry);
        b.extend_from_slice(&self.head);
        b.extend_from_slice(&self.generation.to_be_bytes());
        b
    }
    pub fn verify(&self, keeper: &PublicKey) -> Result<(), Error> {
        check(keeper, RECEIPT, &self.bytes(), &self.signature)
    }
}

/// The keeper's current head, bound to a nonce of the asker's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadProof {
    pub group: GroupId,
    pub position: u64,
    pub head: Hash,
    pub generation: u64,
    pub nonce: [u8; 32],
    pub signature: RawSignature,
}

impl HeadProof {
    fn bytes(&self) -> Vec<u8> {
        let mut b = self.group.to_vec();
        b.extend_from_slice(&self.position.to_be_bytes());
        b.extend_from_slice(&self.head);
        b.extend_from_slice(&self.generation.to_be_bytes());
        b.extend_from_slice(&self.nonce);
        b
    }
    pub fn verify(&self, keeper: &PublicKey) -> Result<(), Error> {
        check(keeper, PROOF, &self.bytes(), &self.signature)
    }
}

/// A restricted send, as committed: exact content for exact readers, checked
/// at one head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendIntent {
    pub group: GroupId,
    pub message: MessageId,
    /// Hash of the exact ciphertext and its key records.
    pub content: Hash,
    /// Sorted, without repeats.
    pub readers: Vec<Stay>,
    pub head: Hash,
    pub generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendReceipt {
    pub intent: SendIntent,
    /// The number of confirmed changes before it.
    pub position: u64,
    pub signature: RawSignature,
}

impl SendReceipt {
    fn bytes(intent: &SendIntent, position: u64) -> Vec<u8> {
        let mut b = intent.group.to_vec();
        b.extend_from_slice(&intent.message);
        b.extend_from_slice(&intent.content);
        b.extend_from_slice(&(intent.readers.len() as u64).to_be_bytes());
        for r in &intent.readers {
            b.extend_from_slice(r);
        }
        b.extend_from_slice(&intent.head);
        b.extend_from_slice(&intent.generation.to_be_bytes());
        b.extend_from_slice(&position.to_be_bytes());
        b
    }
    pub fn verify(&self, keeper: &PublicKey) -> Result<(), Error> {
        check(
            keeper,
            SEND,
            &Self::bytes(&self.intent, self.position),
            &self.signature,
        )
    }
}

/// What a keeper does, for one Group. A real keeper commits durably, in a
/// failure domain apart from the server, before it answers.
pub trait Keeper {
    /// Append `entry` if it was made at the current head and passes the
    /// Group's rules. The same op with the same entry returns the first
    /// receipt, even after the head moved; with another entry it conflicts.
    /// `generation` is the writer's own: a writer fenced off gets `Fenced`.
    fn append(&mut self, entry: &Entry, generation: u64) -> Result<Receipt, KeeperError>;
    fn receipt(&self, op: &OpId) -> Result<Option<Receipt>, KeeperError>;
    fn head(&self, nonce: [u8; 32]) -> Result<HeadProof, KeeperError>;
    /// Commit a restricted send at the current head. The same message with
    /// the same content and readers returns the first receipt, even after the
    /// head moved: it was ordered before that change.
    fn commit_send(&mut self, intent: &SendIntent) -> Result<SendReceipt, KeeperError>;
    /// The committed send of `message`, after a lost answer or a conflict.
    fn sent(&self, message: &MessageId) -> Result<Option<SendReceipt>, KeeperError>;
    /// Confirmed entries after `position`, for devices to fold.
    fn since(&self, position: u64) -> Result<Vec<(Entry, Receipt)>, KeeperError>;
}

/// In-memory keeper for tests. It keeps no copy on disk.
pub struct MemoryKeeper {
    key: SoftwareKey,
    state: AccessState,
    log: Vec<(Entry, Receipt)>,
    ops: BTreeMap<OpId, usize>,
    sends: BTreeMap<MessageId, SendReceipt>,
    /// When set, an entry is confirmed only after the witness acknowledged it.
    witness: Option<Box<dyn crate::witness::Witness>>,
    /// Set by tests: the keeper does not answer.
    pub down: bool,
}

/// What an append or send would do, before anything is recorded.
pub(crate) enum Prepared<R> {
    /// Already recorded under this ID: the first answer.
    Replay(R),
    New(R),
}

impl MemoryKeeper {
    pub fn new(key: SoftwareKey, genesis: AccessState) -> Self {
        Self {
            key,
            state: genesis,
            log: Vec::new(),
            ops: BTreeMap::new(),
            sends: BTreeMap::new(),
            witness: None,
            down: false,
        }
    }

    pub fn public_key(&self) -> PublicKey {
        self.key.public_key()
    }

    /// Take confirmed entries this keeper lost, from the witness, checked
    /// the same way as any fold.
    pub fn catch_up(&mut self, confirmed: Vec<(Entry, Receipt)>) -> Result<(), KeeperError> {
        let next = crate::fold::fold(&self.state, &confirmed, &self.key.public_key())
            .map_err(KeeperError::Refused)?;
        self.record(confirmed, next);
        Ok(())
    }

    /// Confirm nothing the witness has not acknowledged first (W1).
    pub fn with_witness(mut self, witness: Box<dyn crate::witness::Witness>) -> Self {
        self.witness = Some(witness);
        self
    }

    /// The witness, for tests that stop or inspect it.
    pub fn witness_mut(&mut self) -> Option<&mut (dyn crate::witness::Witness + 'static)> {
        self.witness.as_deref_mut()
    }

    /// The state this keeper has confirmed.
    pub fn state(&self) -> &AccessState {
        &self.state
    }

    fn up(&self) -> Result<(), KeeperError> {
        if self.down {
            Err(KeeperError::Unavailable)
        } else {
            Ok(())
        }
    }

    pub(crate) fn stale(&self) -> KeeperError {
        KeeperError::Stale {
            head: self.state.head,
            generation: self.state.generation,
        }
    }

    /// Check an append against the current state without changing anything.
    pub(crate) fn prepare_append(
        &self,
        entry: &Entry,
    ) -> Result<Prepared<(Receipt, AccessState)>, KeeperError> {
        self.up()?;
        if let Some(&at) = self.ops.get(&entry.op) {
            let (first, receipt) = &self.log[at];
            return if first.hash() == entry.hash() {
                Ok(Prepared::Replay((receipt.clone(), self.state.clone())))
            } else {
                Err(KeeperError::Conflict)
            };
        }
        if entry.seen != self.state.seen() {
            return Err(self.stale());
        }
        let next = self.state.apply(entry).map_err(KeeperError::Refused)?;
        let mut receipt = Receipt {
            group: self.state.group,
            op: entry.op,
            position: next.position,
            prev: self.state.head,
            entry: entry.hash(),
            head: next.head,
            generation: self.state.generation,
            // Replaced below, once the other fields are set.
            signature: self.key.sign_raw(&[]),
        };
        receipt.signature = sign(&self.key, RECEIPT, &receipt.bytes());
        Ok(Prepared::New((receipt, next)))
    }

    /// Take confirmed entries and the state after them, once they are stored.
    pub(crate) fn record(&mut self, confirmed: Vec<(Entry, Receipt)>, state: AccessState) {
        for (entry, receipt) in confirmed {
            self.ops.insert(entry.op, self.log.len());
            self.log.push((entry, receipt));
        }
        self.state = state;
    }

    /// A proof of `state`, which the caller has checked is current.
    pub(crate) fn proof(
        &self,
        state: &AccessState,
        nonce: [u8; 32],
    ) -> Result<HeadProof, KeeperError> {
        self.up()?;
        Ok(sign_proof(&self.key, state, nonce))
    }

    /// Check a send against the current state without recording it.
    pub(crate) fn prepare_send(
        &self,
        intent: &SendIntent,
    ) -> Result<Prepared<SendReceipt>, KeeperError> {
        self.up()?;
        if let Some(first) = self.sends.get(&intent.message) {
            return if same_send(&first.intent, intent) {
                Ok(Prepared::Replay(first.clone()))
            } else {
                Err(KeeperError::Conflict)
            };
        }
        if intent.group != self.state.group {
            return Err(KeeperError::Refused(Error::Invalid));
        }
        if intent.generation != self.state.generation {
            return Err(KeeperError::Fenced {
                generation: self.state.generation,
            });
        }
        if intent.head != self.state.head {
            return Err(self.stale());
        }
        let sorted = intent.readers.windows(2).all(|w| w[0] < w[1]);
        if !sorted || intent.readers.is_empty() {
            return Err(KeeperError::Refused(Error::Invalid));
        }
        // Only present members can be readers at this head.
        if intent
            .readers
            .iter()
            .any(|r| !self.state.members.contains(r))
        {
            return Err(KeeperError::Refused(Error::NotAllowed));
        }
        let position = self.state.position;
        let signature = sign(&self.key, SEND, &SendReceipt::bytes(intent, position));
        Ok(Prepared::New(SendReceipt {
            intent: intent.clone(),
            position,
            signature,
        }))
    }

    pub(crate) fn record_send(&mut self, receipt: SendReceipt) {
        self.sends.insert(receipt.intent.message, receipt);
    }
}

/// A retry of the same send: same Group, content and readers.
pub(crate) fn same_send(first: &SendIntent, again: &SendIntent) -> bool {
    first.group == again.group && first.content == again.content && first.readers == again.readers
}

impl Keeper for MemoryKeeper {
    fn append(&mut self, entry: &Entry, generation: u64) -> Result<Receipt, KeeperError> {
        self.up()?;
        if generation != self.state.generation && !self.ops.contains_key(&entry.op) {
            return Err(KeeperError::Fenced {
                generation: self.state.generation,
            });
        }
        match self.prepare_append(entry)? {
            Prepared::Replay((receipt, _)) => Ok(receipt),
            Prepared::New((receipt, next)) => {
                // W1: the witness holds the same prefix, durably, before
                // anything is confirmed here.
                if let Some(w) = self.witness.as_mut() {
                    w.acknowledge(entry, &receipt)?;
                }
                self.record(vec![(entry.clone(), receipt.clone())], next);
                Ok(receipt)
            }
        }
    }

    fn receipt(&self, op: &OpId) -> Result<Option<Receipt>, KeeperError> {
        self.up()?;
        Ok(self.ops.get(op).map(|&at| self.log[at].1.clone()))
    }

    fn head(&self, nonce: [u8; 32]) -> Result<HeadProof, KeeperError> {
        self.proof(&self.state, nonce)
    }

    fn commit_send(&mut self, intent: &SendIntent) -> Result<SendReceipt, KeeperError> {
        match self.prepare_send(intent)? {
            Prepared::Replay(receipt) => Ok(receipt),
            Prepared::New(receipt) => {
                // The witness holds the send before it is committed here.
                if let Some(w) = self.witness.as_mut() {
                    w.acknowledge_send(&receipt)?;
                }
                self.record_send(receipt.clone());
                Ok(receipt)
            }
        }
    }

    fn sent(&self, message: &MessageId) -> Result<Option<SendReceipt>, KeeperError> {
        self.up()?;
        Ok(self.sends.get(message).cloned())
    }

    fn since(&self, position: u64) -> Result<Vec<(Entry, Receipt)>, KeeperError> {
        self.up()?;
        let from = usize::try_from(position).map_err(|_| KeeperError::Refused(Error::Invalid))?;
        Ok(self.log.get(from..).unwrap_or_default().to_vec())
    }
}
