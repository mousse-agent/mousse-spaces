//! Account devices on standalone servers (`docs/groups-account-devices.md`).
//!
//! A device of a member registers a tag for itself, issues device tickets to
//! the member's other computers, and leaves a revoke statement the server can
//! act on after every key of that device is gone. A device without verified
//! Mousse ID linkage stays its own member: nothing here ever matches names or
//! any other attribute.
//!
//! Frames, only when the server echoes [`FEATURE_ACCOUNT_DEVICES`]:
//! `account.register` ([`Register`]) and `account.remove` ([`Remove`]).
use super::{bytes, checked, ensure, pack, sign, text, Fields, Invalid, Result, Value};
use crate::{Id, PublicKey};
use mousse_net_core::identity::SoftwareKey;
use sha2::{Digest, Sha256};
use Value::*;

/// Echoed in `challenge` field 2 by servers that serve the account-device
/// actions and logins.
pub const FEATURE_ACCOUNT_DEVICES: &str = "account-devices";

/// Bytes of a tag and of a tag key id.
pub const TAG: usize = 16;

/// `SHA-256("spaces/ticket-hash/v1" ‖ secret)`: what the server keeps of a
/// ticket secret.
pub fn ticket_hash(secret: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"spaces/ticket-hash/v1");
    h.update(secret);
    h.finalize().into()
}

/// `{v:1, "spaces/revoke/v1", group, member, device}`, signed by that
/// device's key. It can only revoke that one device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeStatement {
    pub group: Id,
    pub member: Id,
    pub device: Id,
}

impl RevokeStatement {
    fn record(&self) -> Vec<u8> {
        pack(vec![
            (1, text("spaces/revoke/v1")),
            (2, Uint(1)),
            (3, bytes(&self.group)),
            (4, bytes(&self.member)),
            (5, bytes(&self.device)),
        ])
    }

    pub fn signed(&self, k: &SoftwareKey) -> Vec<u8> {
        sign(self.record(), k)
    }

    /// The statement as it claims to be, before its signature is checked
    /// against the named device's stored key.
    pub fn claimed(raw: &[u8]) -> Result<Self> {
        let env = mousse_net_core::relay_hosted::records::SignedEnvelope::decode(raw)
            .map_err(|_| Invalid)?;
        Self::decode(&env.record)
    }

    pub fn verify(raw: &[u8], k: PublicKey) -> Result<Self> {
        Self::decode(&checked(raw, k)?)
    }

    fn decode(record: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(record)?;
        ensure(f.text(1)? == "spaces/revoke/v1" && f.uint(2)? == 1)?;
        let s = Self {
            group: f.fixed(3)?,
            member: f.fixed(4)?,
            device: f.fixed(5)?,
        };
        f.finish()?;
        Ok(s)
    }
}

/// `account.register`: bind the caller's device to `tag` under the member's
/// tag key id, storing its revoke statement and its Net identity binding
/// (`mousse-account-groups-device-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Register {
    pub tag: [u8; TAG],
    pub tag_key_id: [u8; TAG],
    pub statement: Vec<u8>,
    pub binding: Vec<u8>,
}

impl Register {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            (1, bytes(&self.tag)),
            (2, bytes(&self.tag_key_id)),
            (3, bytes(&self.statement)),
            (4, bytes(&self.binding)),
        ])
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let r = Self {
            tag: f.fixed(1)?,
            tag_key_id: f.fixed(2)?,
            statement: f.bytes(3)?,
            binding: f.bytes(4)?,
        };
        f.finish()?;
        Ok(r)
    }
}

/// `account.remove`: the computer with `tag` left the account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Remove {
    pub tag: [u8; TAG],
}

impl Remove {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, bytes(&self.tag))])
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let r = Self { tag: f.fixed(1)? };
        f.finish()?;
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_hash_is_domain_separated() {
        let secret = [7u8; 32];
        let mut plain = Sha256::new();
        plain.update(secret);
        let plain: [u8; 32] = plain.finalize().into();
        assert_ne!(ticket_hash(&secret), plain);
        let mut h = Sha256::new();
        h.update(b"spaces/ticket-hash/v1");
        h.update(secret);
        assert_eq!(ticket_hash(&secret), <[u8; 32]>::from(h.finalize()));
    }

    #[test]
    fn a_revoke_statement_verifies_only_under_its_own_key() {
        let k = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let other = SoftwareKey::from_secret_bytes(&[2; 32]).unwrap();
        let s = RevokeStatement {
            group: [1; 16],
            member: [2; 16],
            device: [3; 16],
        };
        let raw = s.signed(&k);
        assert_eq!(RevokeStatement::verify(&raw, k.public_key()).unwrap(), s);
        assert_eq!(RevokeStatement::claimed(&raw).unwrap(), s);
        assert!(RevokeStatement::verify(&raw, other.public_key()).is_err());
    }

    #[test]
    fn bodies_round_trip() {
        let r = Register {
            tag: [1; 16],
            tag_key_id: [2; 16],
            statement: vec![3],
            binding: vec![4],
        };
        assert_eq!(Register::decode(&r.encode()).unwrap(), r);
        let r = Remove { tag: [5; 16] };
        assert_eq!(Remove::decode(&r.encode()).unwrap(), r);
    }
}
