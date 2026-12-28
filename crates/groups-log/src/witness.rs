//! The independent witness (W1): a second, separately persisted copy of the
//! confirmed log, under its own key.
//!
//! A keeper confirms an entry only after the witness has acknowledged it. The
//! witness checks the keeper's receipt on its own, holds exactly the same
//! ordered prefix, and never moves backwards:
//!
//! - **Same prefix.** It acknowledges an entry only if the receipt names its
//!   own head as `prev`, the next position and the current generation, and the
//!   entry passes the Group's rules on its own copy.
//! - **Lagging.** A receipt for a later position than it expects means it
//!   missed entries: `Unavailable`, and nothing is confirmed until it catches
//!   up from the keeper's confirmed log ([`MemoryWitness::catch_up`]).
//! - **Divergent or behind.** A receipt for a position it already holds, or
//!   a different `prev`, means the keeper lost writes or was restored:
//!   `RolledBack`. Nothing is confirmed until the keeper catches up from the
//!   witness, which only then serves as the newer copy.
//! - **Partial writes.** It acknowledges after its own write is durable. If
//!   the keeper fails after that, the witness is one entry ahead: the keeper
//!   sees `RolledBack` on its next append and catches up from the witness.
//! - **Restart.** A witness reopened from its store keeps its head; one
//!   reopened from an older copy is caught by devices' witnesses, as a keeper
//!   would be ([`crate::gate::Witness`]).
//!
//! Removed members stay out on catch-up because catching up folds the same
//! confirmed entries, removal included, through the same rules.
//!
//! [`MemoryWitness`] is a test double. `durable::SqliteWitness` (feature
//! `sqlite`) keeps the same rules in its own file. Either proves the ordering,
//! not that a real witness is independent: that depends on where it runs.

use crate::entry::Entry;
use crate::fold::{fold, AccessState};
use crate::keeper::{sign_proof, HeadProof, KeeperError, Receipt};
use crate::Error;
use mousse_net_core::identity::{PublicKey, SoftwareKey};

pub trait Witness {
    /// Durably hold `entry` at the receipt's position, or say why not.
    fn acknowledge(&mut self, entry: &Entry, receipt: &Receipt) -> Result<(), KeeperError>;
    /// A head proof under the witness's own key, bound to the asker's nonce.
    fn head(&self, nonce: [u8; 32]) -> Result<HeadProof, KeeperError>;
    fn public_key(&self) -> PublicKey;
    /// Its confirmed entries after `position`, for a keeper that fell behind.
    fn since(&self, position: u64) -> Result<Vec<(Entry, Receipt)>, KeeperError>;
}

/// An in-memory witness for tests.
pub struct MemoryWitness {
    key: SoftwareKey,
    keeper: PublicKey,
    state: AccessState,
    log: Vec<(Entry, Receipt)>,
    /// Set by tests: the witness does not answer.
    pub down: bool,
}

impl MemoryWitness {
    pub fn new(key: SoftwareKey, keeper: PublicKey, genesis: AccessState) -> Self {
        Self {
            key,
            keeper,
            state: genesis,
            log: Vec::new(),
            down: false,
        }
    }

    pub fn state(&self) -> &AccessState {
        &self.state
    }

    /// Take confirmed entries it missed, checked the same way.
    pub fn catch_up(&mut self, confirmed: &[(Entry, Receipt)]) -> Result<(), KeeperError> {
        let next = fold(&self.state, confirmed, &self.keeper).map_err(KeeperError::Refused)?;
        self.log.extend_from_slice(confirmed);
        self.state = next;
        Ok(())
    }
}

impl Witness for MemoryWitness {
    fn acknowledge(&mut self, entry: &Entry, receipt: &Receipt) -> Result<(), KeeperError> {
        if self.down {
            return Err(KeeperError::Unavailable);
        }
        receipt.verify(&self.keeper).map_err(KeeperError::Refused)?;
        let expected = self.state.position + 1;
        if receipt.position > expected {
            return Err(KeeperError::Unavailable);
        }
        if receipt.position < expected || receipt.prev != self.state.head {
            return Err(KeeperError::RolledBack);
        }
        let next = fold(
            &self.state,
            &[(entry.clone(), receipt.clone())],
            &self.keeper,
        )
        .map_err(|e| match e {
            Error::OutOfOrder => KeeperError::RolledBack,
            other => KeeperError::Refused(other),
        })?;
        self.log.push((entry.clone(), receipt.clone()));
        self.state = next;
        Ok(())
    }

    fn head(&self, nonce: [u8; 32]) -> Result<HeadProof, KeeperError> {
        if self.down {
            return Err(KeeperError::Unavailable);
        }
        Ok(sign_proof(&self.key, &self.state, nonce))
    }

    fn public_key(&self) -> PublicKey {
        self.key.public_key()
    }

    fn since(&self, position: u64) -> Result<Vec<(Entry, Receipt)>, KeeperError> {
        if self.down {
            return Err(KeeperError::Unavailable);
        }
        let from = usize::try_from(position).map_err(|_| KeeperError::Refused(Error::Invalid))?;
        Ok(self.log.get(from..).unwrap_or_default().to_vec())
    }
}
