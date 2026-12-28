//! PENDING REVIEW (D2/D3, personal bots): the one encoding of an answer
//! authorization. Change it here only.
//!
//! The server keeps no holder list for a personal bot: who may ask it is its
//! owner's private grant. Each answer instead carries the owner's own
//! authorization for that one asker and mention, signed by one of the
//! owner's active devices and bound to the bot's current rights version. A
//! bump of that version (`personal.rights.version`) ends every earlier
//! authorization at once.
//!
//! Carried as bot `send` body field 4, next to field 3 (the mention it
//! answers), which must equal [`AnswerAuthorization::mention`].
//!
//! Envelope: a `SignedEnvelope` (the record and a raw ECDSA P-256 / SHA-256
//! signature) made with a `SpaceSigner`, purpose `Command`. The record is a
//! canonical CBOR map:
//!
//! | key | value |
//! |---|---|
//! | 1 | text [`DOMAIN`] |
//! | 2 | bytes(16) Group |
//! | 3 | bytes(16) bot |
//! | 4 | bytes(16) asker: the member who wrote the mention |
//! | 5 | bytes(16) channel |
//! | 6 | bytes(16) mention message ID |
//! | 7 | uint rights version |
//! | 8 | uint expires, Unix milliseconds |
//! | 9 | bytes(65) SEC1 public key of the signing device |
use super::{
    bytes, count, ensure, key, pack, public, signer, text, Fields, Invalid, Purpose, Result,
    SpaceSigner, Value,
};
use crate::{Id, PublicKey};
use mousse_net_core::relay_hosted::records::SignedEnvelope;

pub const DOMAIN: &str = "mousse-spaces-answer-authorization-v1";
/// Largest encoded authorization.
pub const MAX: usize = 1024;

/// The bot owner's authorization of one answer to one asker's mention.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnswerAuthorization {
    pub group: Id,
    pub bot: Id,
    /// The member who wrote the mention.
    pub asker: Id,
    pub channel: Id,
    /// The mention this answer replies to.
    pub mention: Id,
    /// The bot's rights version it was made under; any later bump ends it.
    pub rights_version: u64,
    /// Unix milliseconds; refused from then on.
    pub expires: u64,
    /// The signing device: one of the bot owner's active devices.
    pub device: PublicKey,
}

impl AnswerAuthorization {
    fn record(&self) -> Vec<u8> {
        pack(vec![
            (1, text(DOMAIN)),
            (2, bytes(&self.group)),
            (3, bytes(&self.bot)),
            (4, bytes(&self.asker)),
            (5, bytes(&self.channel)),
            (6, bytes(&self.mention)),
            (7, Value::Uint(self.rights_version)),
            (8, Value::Uint(self.expires)),
            (9, key(self.device)),
        ])
    }

    /// Sign with the device named in [`Self::device`]; any other signer is
    /// refused.
    pub fn signed_with(&self, k: &(impl SpaceSigner + ?Sized)) -> Result<Vec<u8>> {
        ensure(k.public_key() == self.device)?;
        let raw = signer::envelope(k, self.device, self.group, Purpose::Command, self.record())?;
        ensure(raw.len() <= MAX)?;
        Ok(raw)
    }

    /// Decode and check the signature by the device it names. Whether that
    /// device may authorize this answer is the store's question.
    pub fn verify(raw: &[u8]) -> Result<Self> {
        ensure(raw.len() <= MAX)?;
        let env = SignedEnvelope::decode(raw).map_err(|_| Invalid)?;
        let mut f = Fields::decode(&env.record)?;
        ensure(f.text(1)? == DOMAIN)?;
        let a = Self {
            group: f.fixed(2)?,
            bot: f.fixed(3)?,
            asker: f.fixed(4)?,
            channel: f.fixed(5)?,
            mention: f.fixed(6)?,
            rights_version: count(&mut f, 7)?,
            expires: count(&mut f, 8)?,
            device: public(&mut f, 9)?,
        };
        f.finish()?;
        env.verify(&a.device).map_err(|_| Invalid)?;
        Ok(a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::identity::SoftwareKey;

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    fn authorization(device: &SoftwareKey) -> AnswerAuthorization {
        AnswerAuthorization {
            group: [1; 16],
            bot: [2; 16],
            asker: [3; 16],
            channel: [4; 16],
            mention: [5; 16],
            rights_version: 7,
            expires: 1_000,
            device: device.public_key(),
        }
    }

    #[test]
    fn it_reads_back_and_only_its_device_signs_it() {
        let a = authorization(&key(9));
        let raw = a.signed_with(&key(9)).unwrap();
        assert_eq!(AnswerAuthorization::verify(&raw).unwrap(), a);
        // Another device cannot sign for the one named.
        assert!(a.signed_with(&key(8)).is_err());
        // Changed bytes no longer verify.
        let mut forged = raw.clone();
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert!(AnswerAuthorization::verify(&forged).is_err());
        // An envelope of another record kind is no authorization.
        let other = crate::wire::Message {
            group: [1; 16],
            id: [5; 16],
            channel: [4; 16],
            member: [3; 16],
            author: key(9).public_key(),
            created: 1,
            text: "Hi".into(),
        }
        .signed(&key(9))
        .unwrap();
        assert!(AnswerAuthorization::verify(&other).is_err());
    }
}
