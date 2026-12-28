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
    bytes, checked, count, ensure, key, optional_public, pack, public, signer, text, Fields,
    Invalid, Purpose, Result, SignedEnvelope, SpaceSigner, Value, Value::*,
};
use crate::{Id, PublicKey};

const DOMAIN: &str = "mousse-spaces-genesis-v1";

/// The keeper and witness the owner named for a Group's confirmed log.
///
/// PENDING independent review (new wire format): record fields 7 keeper key
/// and 8 witness key (SEC1, 65 bytes each), both present or both absent,
/// under the record's one owner signature. A record without them stays valid
/// and means "no keeper": private conversations stay off for that Group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keepers {
    /// Signs receipts and head proofs of the confirmed log.
    pub keeper: PublicKey,
    /// Holds what the keeper confirmed, apart from it.
    pub witness: PublicKey,
}

/// Record fields: 1 domain, 2 group, 3 owner device key (SEC1), 4 owner
/// member ID, 5 writer key fingerprint, 6 created at (Unix ms), and, only
/// when [`Keepers`] are named, 7 keeper key and 8 witness key (SEC1); or,
/// only for a local-authority Group, 9 local = 1.
///
/// PENDING independent review (new field): field 9 is the owner's explicit
/// choice of local authority: this server decides releases and
/// confirmations from live state and signs local receipts
/// (`wire::local`) with the writer key field 5 names. Never together with
/// keepers. A record with neither is [`Authority::Unspecified`]: not local,
/// whatever a server asserts, so an older or partial record never becomes
/// local by omission.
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
    /// The owner-named keeper and witness. `None`: no keeper.
    pub keepers: Option<Keepers>,
    /// The owner chose local authority (field 9). Never with `keepers`.
    pub local: bool,
}

/// Who vouches for a Group's releases and confirmations, as its owner signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authority {
    /// Neither keepers nor local: an older or partial record. Nothing
    /// private runs on it, local or keeper.
    Unspecified,
    /// This server, from live state, signing as the named writer.
    Local,
    /// The owner-named keeper and witness.
    Keepers(Keepers),
}

impl GenesisRecord {
    fn record(&self) -> Vec<u8> {
        let mut fields = vec![
            (1, text(DOMAIN)),
            (2, bytes(&self.group)),
            (3, key(self.owner_device)),
            (4, bytes(&self.owner_stay)),
            (5, bytes(&self.writer)),
            (6, Uint(self.created_at)),
        ];
        if let Some(k) = self.keepers {
            fields.push((7, key(k.keeper)));
            fields.push((8, key(k.witness)));
        }
        if self.local {
            fields.push((9, Uint(1)));
        }
        pack(fields)
    }

    /// The authority the owner signed for this Group.
    pub fn authority(&self) -> Authority {
        match (self.keepers, self.local) {
            (Some(k), false) => Authority::Keepers(k),
            (None, true) => Authority::Local,
            _ => Authority::Unspecified,
        }
    }

    /// Sign with the owner's device. Refused unless `k` is `owner_device`.
    /// Also refused when the keeper and witness share a key, or either is
    /// the owner device's: such a witness or keeper is not apart.
    pub fn signed_with(&self, k: &(impl SpaceSigner + ?Sized)) -> Result<Vec<u8>> {
        ensure(k.public_key() == self.owner_device)?;
        ensure(self.keepers_apart())?;
        ensure(!(self.local && self.keepers.is_some()))?;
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
            keepers: match (optional_public(&mut f, 7)?, optional_public(&mut f, 8)?) {
                (Some(keeper), Some(witness)) => Some(Keepers { keeper, witness }),
                (None, None) => None,
                _ => return Err(Invalid),
            },
            local: match f.optional(9) {
                None => false,
                Some(Uint(1)) => true,
                Some(_) => return Err(Invalid),
            },
        };
        f.finish()?;
        ensure(g.owner_device == device && g.keepers_apart())?;
        ensure(!(g.local && g.keepers.is_some()))?;
        Ok(g)
    }

    fn keepers_apart(&self) -> bool {
        self.keepers.is_none_or(|k| {
            k.keeper != k.witness && k.keeper != self.owner_device && k.witness != self.owner_device
        })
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
            keepers: None,
            local: false,
        }
    }

    fn keepers() -> Keepers {
        Keepers {
            keeper: k(10).public_key(),
            witness: k(11).public_key(),
        }
    }

    #[test]
    fn owner_named_keepers_are_signed_and_read_back() {
        let owner = k(1);
        let g = GenesisRecord {
            keepers: Some(keepers()),
            local: false,
            ..record(&owner)
        };
        let signed = g.signed_with(&owner).unwrap();
        assert_eq!(
            GenesisRecord::verify(&signed, owner.public_key()).unwrap(),
            g
        );
        assert_eq!(GenesisRecord::verify_stored(&signed).unwrap(), g);
        // An old record without them stays valid and names no keeper.
        let old = record(&owner).signed_with(&owner).unwrap();
        assert_eq!(GenesisRecord::verify_stored(&old).unwrap().keepers, None);
        // The keepers are under the owner's signature: changing one breaks it.
        let other = GenesisRecord {
            keepers: Some(Keepers {
                keeper: k(12).public_key(),
                ..keepers()
            }),
            local: false,
            ..record(&owner)
        };
        let mut forged = SignedEnvelope::decode(&signed).unwrap();
        forged.record = other.record();
        assert!(GenesisRecord::verify(&forged.encode(), owner.public_key()).is_err());
    }

    #[test]
    fn a_keeper_without_a_witness_or_not_apart_is_refused() {
        let owner = k(1);
        let base = record(&owner);
        let raw = |fields: Vec<(u64, Value)>| {
            let mut all = vec![
                (1, text(DOMAIN)),
                (2, bytes(&base.group)),
                (3, key(base.owner_device)),
                (4, bytes(&base.owner_stay)),
                (5, bytes(&base.writer)),
                (6, Uint(base.created_at)),
            ];
            all.extend(fields);
            signer::envelope(
                &owner,
                owner.public_key(),
                base.group,
                Purpose::Command,
                pack(all),
            )
            .unwrap()
        };
        let verify = |b: Vec<u8>| GenesisRecord::verify(&b, owner.public_key());
        assert!(verify(raw(vec![(7, key(k(10).public_key()))])).is_err());
        assert!(verify(raw(vec![(8, key(k(11).public_key()))])).is_err());
        assert!(verify(raw(vec![
            (7, key(k(10).public_key())),
            (8, key(k(10).public_key()))
        ]))
        .is_err());
        assert!(verify(raw(vec![
            (7, key(owner.public_key())),
            (8, key(k(11).public_key()))
        ]))
        .is_err());
        assert!(verify(raw(vec![
            (7, key(k(10).public_key())),
            (8, key(k(11).public_key()))
        ]))
        .is_ok());
        // Nor will the owner's device sign one.
        let same = GenesisRecord {
            keepers: Some(Keepers {
                keeper: k(10).public_key(),
                witness: k(10).public_key(),
            }),
            local: false,
            ..base.clone()
        };
        assert!(same.signed_with(&owner).is_err());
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

    #[test]
    fn local_authority_is_explicit_signed_and_never_with_keepers() {
        let owner = k(1);
        let mut g = GenesisRecord {
            group: [1; 16],
            owner_device: owner.public_key(),
            owner_stay: [2; 16],
            writer: k(9).public_key().fingerprint(),
            created_at: 5,
            keepers: None,
            local: true,
        };
        let raw = g.signed_with(&owner).unwrap();
        let back = GenesisRecord::verify(&raw, owner.public_key()).unwrap();
        assert_eq!(back.authority(), Authority::Local);
        // Without the marker: unspecified, not local.
        g.local = false;
        let raw = g.signed_with(&owner).unwrap();
        assert_eq!(
            GenesisRecord::verify(&raw, owner.public_key())
                .unwrap()
                .authority(),
            Authority::Unspecified
        );
        // Local and keepers together: refused.
        g.local = true;
        g.keepers = Some(Keepers {
            keeper: k(3).public_key(),
            witness: k(4).public_key(),
        });
        assert!(g.signed_with(&owner).is_err());
    }
}
