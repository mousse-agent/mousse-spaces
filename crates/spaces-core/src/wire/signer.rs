//! Typed signing boundary for enrolled devices. No caller-supplied record bytes.
use super::{Id, Invalid, PublicKey, Result, SignedEnvelope, SoftwareKey};
use mousse_net_core::identity::{RawSignature, SignerError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Open,
    Message,
    /// A signed Group command (invite, decision, channel or permission edit).
    Command,
    /// A device binding its seal key for private conversations.
    Enroll,
}

/// Only the wire encoders can construct this canonical signing input.
pub struct SpaceRecord {
    group: Id,
    purpose: Purpose,
    bytes: Vec<u8>,
}

impl SpaceRecord {
    pub fn group(&self) -> Id {
        self.group
    }
    pub fn purpose(&self) -> Purpose {
        self.purpose
    }
    /// Sign once with ECDSA P-256 and SHA-256. Do not log or retain these bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

pub trait SpaceSigner: Send + Sync {
    fn public_key(&self) -> PublicKey;
    fn sign(&self, record: &SpaceRecord) -> std::result::Result<RawSignature, SignerError>;
}

impl SpaceSigner for SoftwareKey {
    fn public_key(&self) -> PublicKey {
        SoftwareKey::public_key(self)
    }
    fn sign(&self, record: &SpaceRecord) -> std::result::Result<RawSignature, SignerError> {
        Ok(self.sign_raw(record.as_bytes()))
    }
}

pub(super) fn envelope(
    signer: &(impl SpaceSigner + ?Sized),
    public: PublicKey,
    group: Id,
    purpose: Purpose,
    bytes: Vec<u8>,
) -> Result<Vec<u8>> {
    let record = SpaceRecord {
        group,
        purpose,
        bytes,
    };
    let signature = signer.sign(&record).map_err(|_| Invalid)?;
    // A changed platform key or malformed signature must never enter an outbox.
    public
        .verify(&record.bytes, &signature)
        .map_err(|_| Invalid)?;
    Ok(SignedEnvelope {
        record: record.bytes,
        signature,
    }
    .encode())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Challenge, Login, Message};

    struct Mismatched(SoftwareKey);
    impl SpaceSigner for Mismatched {
        fn public_key(&self) -> PublicKey {
            self.0.public_key()
        }
        fn sign(&self, record: &SpaceRecord) -> std::result::Result<RawSignature, SignerError> {
            let other = SoftwareKey::from_secret_bytes(&[2; 32]).unwrap();
            Ok(other.sign_raw(record.as_bytes()))
        }
    }

    #[test]
    fn open_bytes_are_compatible_and_wrong_keys_fail_before_use() {
        let key = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let c = Challenge {
            client: [3; 32],
            nonce: [4; 32],
            expires: 100,
        };
        let group = [5; 16];
        let id = [6; 16];
        assert_eq!(
            Login::open_body(&c, group, id, &key).unwrap(),
            Login::Open.body(&c, Some(group), id, &key)
        );
        let bad = Mismatched(key);
        assert!(Login::open_body(&c, group, id, &bad).is_err());
        let message = Message {
            group,
            id,
            channel: [7; 16],
            member: [8; 16],
            author: bad.public_key(),
            created: 1,
            text: "Test".into(),
        };
        assert!(message.signed_with(&bad).is_err());
    }
}
