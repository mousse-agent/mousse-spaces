//! The first entry of a Group's access log, signed at creation by the
//! device that created it (Groups stage 4).
//!
//! It names the Group, its owner's device and membership and the server key
//! that writes the confirmed log, so devices and the server can agree on
//! `groups_log::fold::AccessState::genesis` without trusting configuration.
//! It is the Group's only authority for private actions: a Group without a
//! verified one has them denied, under the same rules as every Group.
//!
//! Signed under [`Purpose::Command`] with its own domain string in field 1,
//! like an owner acceptance: no command, acceptance or message decoder takes
//! these bytes, and these bytes take no other record.
use super::{
    bytes, checked, count, ensure, key, pack, public, signer, text, Fields, Invalid, Purpose,
    Result, SignedEnvelope, SpaceSigner, Value, Value::*,
};
use crate::{Id, PublicKey};

const DOMAIN: &str = "mousse-spaces-genesis-v1";

/// Record fields: 1 domain, 2 group, 3 owner device key (SEC1), 4 owner
/// member ID, 5 writer key fingerprint, 6 created at (Unix ms).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisRecord {
    pub group: Id,
    /// The creating device, which signs this record.
    pub owner_device: PublicKey,
    /// The owner's member ID: their membership (`Stay`) in the log.
    pub owner_stay: Id,
    /// SHA-256 of the server's signing key, the log's first writer.
    pub writer: [u8; 32],
    pub created_at: u64,
}

impl GenesisRecord {
    fn record(&self) -> Vec<u8> {
        pack(vec![
            (1, text(DOMAIN)),
            (2, bytes(&self.group)),
            (3, key(self.owner_device)),
            (4, bytes(&self.owner_stay)),
            (5, bytes(&self.writer)),
            (6, Uint(self.created_at)),
        ])
    }

    /// Sign with the owner's device. Refused unless `k` is `owner_device`.
    pub fn signed_with(&self, k: &(impl SpaceSigner + ?Sized)) -> Result<Vec<u8>> {
        ensure(k.public_key() == self.owner_device)?;
        signer::envelope(
            k,
            self.owner_device,
            self.group,
            Purpose::Command,
            self.record(),
        )
    }

    /// Check the signature against `device`, the key expected to have signed
    /// it, and decode. The record must name that same key as the owner's.
    pub fn verify(raw: &[u8], device: PublicKey) -> Result<Self> {
        let mut f = Fields::decode(&checked(raw, device)?)?;
        ensure(f.text(1)? == DOMAIN)?;
        let g = Self {
            group: f.fixed(2)?,
            owner_device: public(&mut f, 3)?,
            owner_stay: f.fixed(4)?,
            writer: f.fixed(5)?,
            created_at: count(&mut f, 6)?,
        };
        f.finish()?;
        ensure(g.owner_device == device)?;
        Ok(g)
    }

    /// Verify a stored record against the owner device key it names itself.
    /// Only for bytes a caller already accepted through [`Self::verify`]:
    /// this proves integrity, not who sent them.
    pub fn verify_stored(raw: &[u8]) -> Result<Self> {
        let env = SignedEnvelope::decode(raw).map_err(|_| Invalid)?;
        let device = public(&mut Fields::decode(&env.record)?, 3)?;
        Self::verify(raw, device)
    }
}

/// `group.genesis` request: field 1 is the signed record. The reply is an
/// empty `ok`.
pub fn request(signed: &[u8]) -> Vec<u8> {
    pack(vec![(1, bytes(signed))])
}

/// The signed record from a `group.genesis` request.
pub fn target(body: &[u8]) -> Result<Vec<u8>> {
    let mut f = Fields::decode(body)?;
    let signed = f.bytes(1)?;
    f.finish()?;
    Ok(signed)
}

/// An empty `ok` reply.
pub fn reply() -> Vec<u8> {
    pack(Vec::<(u64, Value)>::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::identity::SoftwareKey;

    fn k(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    fn record(device: &SoftwareKey) -> GenesisRecord {
        GenesisRecord {
            group: [1; 16],
            owner_device: device.public_key(),
            owner_stay: [2; 16],
            writer: k(9).public_key().fingerprint(),
            created_at: 1_700_000_000_000,
        }
    }

    #[test]
    fn signs_and_verifies_against_the_owner_device_only() {
        let owner = k(1);
        let g = record(&owner);
        let signed = g.signed_with(&owner).unwrap();
        assert_eq!(
            GenesisRecord::verify(&signed, owner.public_key()).unwrap(),
            g
        );
        assert!(GenesisRecord::verify(&signed, k(2).public_key()).is_err());
        // Another device can't sign it in the owner's name.
        assert!(g.signed_with(&k(2)).is_err());
        assert_eq!(GenesisRecord::verify_stored(&signed).unwrap(), g);
    }

    #[test]
    fn a_record_naming_another_device_is_refused() {
        let signer = k(1);
        let mut g = record(&signer);
        g.owner_device = k(2).public_key();
        // Signed by key 1 but naming key 2: bypass signed_with's check.
        let raw = signer::envelope(
            &signer,
            signer.public_key(),
            g.group,
            Purpose::Command,
            g.record(),
        )
        .unwrap();
        assert!(GenesisRecord::verify(&raw, signer.public_key()).is_err());
    }

    #[test]
    fn tampered_or_foreign_bytes_are_refused() {
        let owner = k(1);
        let mut signed = record(&owner).signed_with(&owner).unwrap();
        let last = signed.len() - 1;
        signed[last] ^= 1;
        assert!(GenesisRecord::verify(&signed, owner.public_key()).is_err());
        // An owner acceptance is not a genesis record.
        let acceptance = crate::wire::Acceptance {
            group: [1; 16],
            op: [3; 16],
            successor: [2; 16],
            revision: 1,
            expires: 1,
        }
        .signed_with(&owner)
        .unwrap();
        assert!(GenesisRecord::verify(&acceptance, owner.public_key()).is_err());
    }

    #[test]
    fn request_round_trips() {
        assert_eq!(target(&request(b"abc")).unwrap(), b"abc");
        assert!(target(&reply()).is_err());
    }
}
