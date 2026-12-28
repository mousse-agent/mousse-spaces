//! The confirmed access log of a Group, candidate S1 of
//! `docs/plans/groups-keeper-interface.md` in mousse.
//!
//! - [`entry`]: signed changes of access, in one canonical encoding.
//! - [`keeper`]: the keeper's contract (conditional append, receipts,
//!   head proofs, fencing and committed sends) and an in-memory double.
//! - [`fold`]: the pure decision from confirmed entries to [`fold::AccessState`].
//! - [`gate`]: what a server and a sender check before content is released.
//!
//! Nothing here does I/O or reads a clock. No server path uses it yet.

#[cfg(feature = "sqlite")]
pub mod durable;
pub mod entry;
pub mod fold;
pub mod gate;
pub mod keeper;
#[cfg(feature = "net")]
pub mod net;
pub mod witness;

/// SHA-256 over a domain tag and canonical bytes.
pub type Hash = [u8; 32];
/// A membership: one person from joining to leaving.
pub type Stay = [u8; 16];
pub type GroupId = [u8; 16];
pub type OpId = [u8; 16];
pub type RoleId = [u8; 16];
pub type RightId = [u8; 16];
pub type MessageId = [u8; 16];
/// A device, named by the fingerprint of its public key.
pub type DeviceId = [u8; 32];

pub(crate) fn digest(domain: &[u8], bytes: &[u8]) -> Hash {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update((domain.len() as u64).to_be_bytes());
    h.update(domain);
    h.update(bytes);
    h.finalize().into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A signature, hash or encoding does not check out.
    #[error("invalid")]
    Invalid,
    /// The entry or receipt does not follow the state it is applied to.
    #[error("out of order")]
    OutOfOrder,
    /// The author may not make this change.
    #[error("not allowed")]
    NotAllowed,
    /// A version did not move forward.
    #[error("stale version")]
    StaleVersion,
    /// Current state could not be established. Restricted work holds.
    #[error("unconfirmed")]
    Unconfirmed,
}
