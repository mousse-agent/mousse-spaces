//! Local receipts: how a Group whose verified genesis names no keeper has a
//! private release or an owner confirmation vouched for (local authority
//! mode). The server decides it inside the committing store transaction,
//! from live state, and signs it with its own signing key, the writer the
//! owner's genesis names. Never a keeper's receipt, and never accepted as
//! one: it has another shape, and a Group whose genesis names a keeper
//! accepts only the keeper's.
//!
//! PENDING independent review (new format), all of it here:
//!
//! A local receipt is a signed envelope `{1: record, 2: signature}`:
//! `signature` is ECDSA P-256 / SHA-256 over the `record` bytes, raw `r || s`
//! (64 bytes), by the key in field 9. `record` is the canonical CBOR map:
//!
//! | key | field | value |
//! |---|---|---|
//! | 1 | kind | text `"mousse.spaces.local-receipt.v1"` |
//! | 2 | group | 16 bytes |
//! | 3 | message | 16 bytes: the reply or publication ID, or the owner entry ID |
//! | 4 | content | 32 bytes: what was released or confirmed (as for a keeper) |
//! | 5 | readers | array of 16-byte member IDs, strictly ascending, at least one |
//! | 6 | bots | array of 16-byte bot IDs, strictly ascending, may be empty |
//! | 7 | epoch | uint: the conversation epoch; 0 for an owner confirmation |
//! | 8 | revision | uint: the Group's store revision it was decided at |
//! | 9 | writer | SEC1 public key (65 bytes): the server signing key |
//!
//! A verifier accepts it only when the record decodes strictly, field 1 is
//! exactly the kind above, SHA-256 of field 9 equals the `writer` of the
//! Group's verified genesis, the signature checks with field 9, and every
//! field equals what it expected (group, message, content, exact readers
//! and bots, epoch).
use super::{bytes, count, ensure, pack, public, text, Fields, Hash, Invalid, Result, Value};
use crate::{Id, PublicKey};
use mousse_net_core::{identity::SoftwareKey, relay_hosted::records::SignedEnvelope};
use Value::*;

/// Field 1 of every local receipt record.
pub const KIND: &str = "mousse.spaces.local-receipt.v1";

/// Most readers or bots one receipt names.
pub const MAX_NAMED: usize = super::approvals::MAX_READERS;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalReceipt {
    pub group: Id,
    pub message: Id,
    pub content: Hash,
    pub readers: Vec<Id>,
    pub bots: Vec<Id>,
    pub epoch: u64,
    pub revision: u64,
    /// The server signing key; its fingerprint is the genesis writer.
    pub writer: PublicKey,
}

fn ids(list: &[Id]) -> Value {
    Array(list.iter().map(|id| bytes(id)).collect())
}

fn read_ids(f: &mut Fields, n: u64, at_least: usize) -> Result<Vec<Id>> {
    let items = f.array(n)?;
    ensure(items.len() >= at_least && items.len() <= MAX_NAMED)?;
    let mut out: Vec<Id> = Vec::with_capacity(items.len());
    for item in items {
        let Bytes(raw) = item else {
            return Err(Invalid);
        };
        let id: Id = raw.try_into().map_err(|_| Invalid)?;
        ensure(out.last().is_none_or(|last| *last < id))?;
        out.push(id);
    }
    Ok(out)
}

impl LocalReceipt {
    fn record(&self) -> Vec<u8> {
        pack(vec![
            (1, text(KIND)),
            (2, bytes(&self.group)),
            (3, bytes(&self.message)),
            (4, bytes(&self.content)),
            (5, ids(&self.readers)),
            (6, ids(&self.bots)),
            (7, Uint(self.epoch)),
            (8, Uint(self.revision)),
            (9, bytes(self.writer.as_bytes())),
        ])
    }

    fn decode_record(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        ensure(f.text(1)? == KIND)?;
        let receipt = Self {
            group: f.fixed(2)?,
            message: f.fixed(3)?,
            content: f.fixed(4)?,
            readers: read_ids(&mut f, 5, 1)?,
            bots: read_ids(&mut f, 6, 0)?,
            epoch: count(&mut f, 7)?,
            revision: count(&mut f, 8)?,
            writer: public(&mut f, 9)?,
        };
        f.finish()?;
        // One encoding only.
        ensure(receipt.record() == raw)?;
        Ok(receipt)
    }

    /// Sign with `key`, which must be this receipt's `writer`.
    pub fn sign(&self, key: &SoftwareKey) -> Result<Vec<u8>> {
        ensure(key.public_key() == self.writer)?;
        Ok(SignedEnvelope::sign(self.record(), key).encode())
    }

    /// Decode and check a local receipt signed by the server whose key's
    /// fingerprint is `writer` (the Group's genesis writer).
    pub fn open(raw: &[u8], writer: &[u8; 32]) -> Result<Self> {
        let envelope = SignedEnvelope::decode(raw).map_err(|_| Invalid)?;
        let receipt = Self::decode_record(&envelope.record)?;
        ensure(receipt.writer.fingerprint() == *writer)?;
        envelope.verify(&receipt.writer).map_err(|_| Invalid)?;
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::owner::KeeperReceipt;

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    fn receipt(writer: &SoftwareKey) -> LocalReceipt {
        LocalReceipt {
            group: [1; 16],
            message: [2; 16],
            content: [3; 32],
            readers: vec![[4; 16], [5; 16]],
            bots: vec![[6; 16]],
            epoch: 2,
            revision: 9,
            writer: writer.public_key(),
        }
    }

    #[test]
    fn signed_by_the_named_writer_it_opens_and_round_trips() {
        let server = key(7);
        let r = receipt(&server);
        let raw = r.sign(&server).unwrap();
        assert_eq!(
            LocalReceipt::open(&raw, &server.public_key().fingerprint()).unwrap(),
            r
        );
        // The same receipt again: the same bytes (deterministic signature).
        assert_eq!(r.sign(&server).unwrap(), raw);
    }

    #[test]
    fn another_writer_or_a_changed_field_is_refused() {
        let server = key(7);
        let raw = receipt(&server).sign(&server).unwrap();
        // Not the writer the genesis names.
        assert!(LocalReceipt::open(&raw, &key(8).public_key().fingerprint()).is_err());
        // A writer can't sign for another key.
        assert!(receipt(&server).sign(&key(8)).is_err());
        // A key that names itself writer but isn't the genesis writer.
        let other = key(8);
        let forged = receipt(&other).sign(&other).unwrap();
        assert!(LocalReceipt::open(&forged, &server.public_key().fingerprint()).is_err());
        // Any byte of the record changed breaks the signature.
        let mut env = SignedEnvelope::decode(&raw).unwrap();
        let last = env.record.len() - 70;
        env.record[last] ^= 1;
        assert!(LocalReceipt::open(&env.encode(), &server.public_key().fingerprint()).is_err());
    }

    #[test]
    fn a_local_receipt_is_never_a_keeper_receipt_or_the_other_way() {
        let server = key(7);
        let raw = receipt(&server).sign(&server).unwrap();
        assert!(KeeperReceipt::decode(&raw).is_err());
        let keeper = KeeperReceipt {
            group: [1; 16],
            message: [2; 16],
            content: [3; 32],
            readers: vec![[4; 16]],
            head: [0; 32],
            generation: 1,
            position: 1,
            signature: vec![1; 64],
        }
        .encode();
        assert!(LocalReceipt::open(&keeper, &server.public_key().fingerprint()).is_err());
    }

    #[test]
    fn unsorted_or_repeated_names_and_another_kind_are_refused() {
        let server = key(7);
        let mut r = receipt(&server);
        r.readers = vec![[5; 16], [4; 16]];
        let raw = r.sign(&server).unwrap();
        assert!(LocalReceipt::open(&raw, &server.public_key().fingerprint()).is_err());
        let mut r = receipt(&server);
        r.readers = vec![];
        let raw = r.sign(&server).unwrap();
        assert!(LocalReceipt::open(&raw, &server.public_key().fingerprint()).is_err());
        let mut record = receipt(&server).record();
        let at = record
            .windows(KIND.len())
            .position(|w| w == KIND.as_bytes())
            .unwrap();
        record[at] = b'x';
        let raw = SignedEnvelope::sign(record, &server).encode();
        assert!(LocalReceipt::open(&raw, &server.public_key().fingerprint()).is_err());
    }
}
