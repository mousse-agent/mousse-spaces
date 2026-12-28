//! Private conversation keys for Groups (stage 4, draft).
//!
//! A [`ConversationKey`] is sealed to every reader device with RFC 9180 HPKE
//! (base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305)
//! inside a [`KeyRecord`] the sender's device signs. Messages are encrypted
//! under the key with ChaCha20-Poly1305. Nothing here talks to a server,
//! stores anything, or decides who may read: callers check that the record's
//! author and readers are allowed.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use mousse_net_core::cbor::{self, Fields, Value};
use mousse_net_core::identity::{PublicKey, RawSignature, SoftwareKey, RAW_SIGNATURE_LEN};
use spaces_core::Id;
use zeroize::Zeroize;

mod hpke;

/// Why sealing, opening or checking failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The system random source failed.
    #[error("randomness unavailable")]
    Random,
    /// A key could not be derived or parsed.
    #[error("invalid key")]
    Key,
    /// Sealed bytes did not open: wrong key, wrong binding, or tampered.
    #[error("sealed data does not open")]
    Open,
    /// A key record is not well-formed CBOR of the expected shape.
    #[error("malformed key record")]
    Format,
    /// A key record has no readers or no devices, readers, bots or devices
    /// out of order or repeated, or a sealed key of the wrong length.
    #[error("invalid key record")]
    Invalid,
    /// The key record's signature does not verify under its author.
    #[error("key record signature does not verify")]
    Signature,
    /// This device has no sealed key in the record.
    #[error("this device is not a recipient of the key record")]
    NotRecipient,
}

pub type Result<T> = std::result::Result<T, Error>;

/// A device public key a conversation key is sealed to.
pub type DeviceKey = PublicKey;

/// Domain string at key 1 of a key record; also the start of every HPKE
/// `info`, so a sealed key cannot be read as anything else.
const RECORD_DOMAIN: &str = "mousse-groups-private-key-v0";
const KEY_LEN: usize = 32;
/// One sealed key: HPKE `enc || ct`, `ct` being the 32-byte key plus a tag.
const SEALED_KEY_LEN: usize = hpke::N_ENC + KEY_LEN + hpke::N_T;
/// ChaCha20-Poly1305 nonce, prefixed to every message ciphertext.
const NONCE_LEN: usize = 12;

/// A random symmetric key for one conversation epoch. Zeroized on drop.
pub struct ConversationKey([u8; KEY_LEN]);

impl ConversationKey {
    /// A fresh key from the system random source.
    pub fn generate() -> Result<Self> {
        let mut key = Self([0u8; KEY_LEN]);
        getrandom::fill(&mut key.0).map_err(|_| Error::Random)?;
        Ok(key)
    }

    fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new((&self.0).into())
    }
}

impl Drop for ConversationKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for ConversationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConversationKey(..)")
    }
}

/// A conversation key sealed to each reader device for one epoch, signed by
/// the sender's device. `readers` and `bots` are sorted and unique, and so
/// are the device keys in `sealed`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRecord {
    pub group: Id,
    pub conversation: Id,
    pub epoch: u64,
    /// Member IDs.
    pub readers: Vec<Id>,
    /// Bot IDs.
    pub bots: Vec<Id>,
    /// (recipient device public key, HPKE `enc || ct`).
    pub sealed: Vec<(DeviceKey, Vec<u8>)>,
    pub author: PublicKey,
    pub signature: RawSignature,
}

fn ids(list: &[Id]) -> Value {
    Value::Array(list.iter().map(|id| Value::Bytes(id.to_vec())).collect())
}

fn strictly_sorted<T: Ord>(list: &[T]) -> bool {
    list.windows(2).all(|pair| pair[0] < pair[1])
}

impl KeyRecord {
    /// Every field but `sealed` and `signature`: the HPKE `info` each key is
    /// sealed under, so a sealed key is bound to this group, conversation,
    /// epoch, reader set and author.
    fn header(&self) -> Vec<(u64, Value)> {
        vec![
            (1, Value::Text(RECORD_DOMAIN.into())),
            (2, Value::Bytes(self.group.to_vec())),
            (3, Value::Bytes(self.conversation.to_vec())),
            (4, Value::Uint(self.epoch)),
            (5, ids(&self.readers)),
            (6, ids(&self.bots)),
            (8, Value::Bytes(self.author.as_bytes().to_vec())),
        ]
    }

    fn info(&self) -> Vec<u8> {
        cbor::encode(&Value::Map(self.header()))
    }

    /// Every field but `signature`, as canonical CBOR: the signed bytes.
    fn body(&self) -> Vec<(u64, Value)> {
        let mut body = self.header();
        let sealed = self
            .sealed
            .iter()
            .map(|(device, key)| {
                Value::Array(vec![
                    Value::Bytes(device.as_bytes().to_vec()),
                    Value::Bytes(key.clone()),
                ])
            })
            .collect();
        body.insert(6, (7, Value::Array(sealed)));
        body
    }

    fn signed_bytes(&self) -> Vec<u8> {
        cbor::encode(&Value::Map(self.body()))
    }

    /// Canonical CBOR of the whole record.
    pub fn encode(&self) -> Vec<u8> {
        let mut map = self.body();
        map.push((9, Value::Bytes(self.signature.as_bytes().to_vec())));
        cbor::encode(&Value::Map(map))
    }

    /// Parse a record. Checks shape only; call [`KeyRecord::verify`] before
    /// trusting it.
    pub fn decode(b: &[u8]) -> Result<Self> {
        fn id(value: Value) -> Result<Id> {
            match value {
                Value::Bytes(bytes) => bytes.as_slice().try_into().map_err(|_| Error::Format),
                _ => Err(Error::Format),
            }
        }
        fn sealed_entry(value: Value) -> Result<(DeviceKey, Vec<u8>)> {
            let Value::Array(pair) = value else {
                return Err(Error::Format);
            };
            let mut pair = pair.into_iter();
            match (pair.next(), pair.next(), pair.next()) {
                (Some(Value::Bytes(device)), Some(Value::Bytes(key)), None) => Ok((
                    PublicKey::from_sec1(&device).map_err(|_| Error::Format)?,
                    key,
                )),
                _ => Err(Error::Format),
            }
        }
        let format = |_: cbor::FieldError| Error::Format;
        let mut f = Fields::decode(b).map_err(format)?;
        if f.text(1).map_err(format)? != RECORD_DOMAIN {
            return Err(Error::Format);
        }
        let record = Self {
            group: f.fixed::<16>(2).map_err(format)?,
            conversation: f.fixed::<16>(3).map_err(format)?,
            epoch: f.uint(4).map_err(format)?,
            readers: f
                .array(5)
                .map_err(format)?
                .into_iter()
                .map(id)
                .collect::<Result<_>>()?,
            bots: f
                .array(6)
                .map_err(format)?
                .into_iter()
                .map(id)
                .collect::<Result<_>>()?,
            sealed: f
                .array(7)
                .map_err(format)?
                .into_iter()
                .map(sealed_entry)
                .collect::<Result<_>>()?,
            author: PublicKey::from_sec1(&f.bytes(8).map_err(format)?)
                .map_err(|_| Error::Format)?,
            signature: RawSignature::from_slice(&f.fixed::<RAW_SIGNATURE_LEN>(9).map_err(format)?)
                .map_err(|_| Error::Format)?,
        };
        f.finish().map_err(format)?;
        Ok(record)
    }

    /// Check the record is canonical and signed by `author`. Says nothing
    /// about whether the author or readers are allowed: the caller checks
    /// that against the Group.
    pub fn verify(&self) -> Result<()> {
        if self.readers.is_empty()
            || self.sealed.is_empty()
            || !strictly_sorted(&self.readers)
            || !strictly_sorted(&self.bots)
            || !self.sealed.windows(2).all(|pair| pair[0].0 < pair[1].0)
            || self
                .sealed
                .iter()
                .any(|(_, key)| key.len() != SEALED_KEY_LEN)
        {
            return Err(Error::Invalid);
        }
        self.author
            .verify(&self.signed_bytes(), &self.signature)
            .map_err(|_| Error::Signature)
    }
}

/// Seal `key` to every device in `devices` for `epoch` and sign the record
/// with `signer` (the sender's device). Readers, bots and devices are sorted
/// and de-duplicated; there must be at least one reader and one device.
#[allow(clippy::too_many_arguments)]
pub fn seal(
    key: &ConversationKey,
    group: Id,
    conversation: Id,
    epoch: u64,
    readers: &[Id],
    bots: &[Id],
    devices: &[PublicKey],
    signer: &SoftwareKey,
) -> Result<KeyRecord> {
    let sorted = |list: &[Id]| {
        let mut list = list.to_vec();
        list.sort_unstable();
        list.dedup();
        list
    };
    let mut devices = devices.to_vec();
    devices.sort_unstable();
    devices.dedup();
    if readers.is_empty() || devices.is_empty() {
        return Err(Error::Invalid);
    }
    let mut record = KeyRecord {
        group,
        conversation,
        epoch,
        readers: sorted(readers),
        bots: sorted(bots),
        sealed: Vec::with_capacity(devices.len()),
        author: signer.public_key(),
        // Replaced below once the body is complete.
        signature: signer.sign_raw(&[]),
    };
    let info = record.info();
    for device in devices {
        let sealed = hpke::seal(&device, &info, b"", &key.0)?;
        record.sealed.push((device, sealed));
    }
    record.signature = signer.sign_raw(&record.signed_bytes());
    Ok(record)
}

/// Verify `record` and open the key sealed to `device`.
pub fn open(record: &KeyRecord, device: &SoftwareKey) -> Result<ConversationKey> {
    record.verify()?;
    let public = device.public_key();
    let index = record
        .sealed
        .binary_search_by(|(key, _)| key.cmp(&public))
        .map_err(|_| Error::NotRecipient)?;
    let plain = hpke::open(device, &record.info(), b"", &record.sealed[index].1)?;
    if plain.len() != KEY_LEN {
        return Err(Error::Open);
    }
    let mut key = ConversationKey([0u8; KEY_LEN]);
    key.0.copy_from_slice(&plain);
    Ok(key)
}

/// Content AAD = group || conversation || message id || epoch (8 bytes,
/// big-endian).
fn content_aad(group: Id, conversation: Id, message: Id, epoch: u64) -> [u8; 56] {
    let mut aad = [0u8; 56];
    aad[..16].copy_from_slice(&group);
    aad[16..32].copy_from_slice(&conversation);
    aad[32..48].copy_from_slice(&message);
    aad[48..].copy_from_slice(&epoch.to_be_bytes());
    aad
}

/// Encrypt a message: `nonce (12 random bytes) || ChaCha20-Poly1305 ct`,
/// bound to its group, conversation, message id and epoch.
pub fn encrypt(
    key: &ConversationKey,
    group: Id,
    conversation: Id,
    message: Id,
    epoch: u64,
    plain: &[u8],
) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| Error::Random)?;
    let aad = content_aad(group, conversation, message, epoch);
    let ct = key
        .cipher()
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plain,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Open)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt what [`encrypt`] produced, with the same bindings.
pub fn decrypt(
    key: &ConversationKey,
    group: Id,
    conversation: Id,
    message: Id,
    epoch: u64,
    sealed: &[u8],
) -> Result<Vec<u8>> {
    if sealed.len() < NONCE_LEN + hpke::N_T {
        return Err(Error::Open);
    }
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("split at NONCE_LEN");
    let aad = content_aad(group, conversation, message, epoch);
    key.cipher()
        .decrypt(&Nonce::from(nonce), Payload { msg: ct, aad: &aad })
        .map_err(|_| Error::Open)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUP: Id = [1; 16];
    const CONVERSATION: Id = [2; 16];
    const MESSAGE: Id = [3; 16];

    fn device(seed: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[seed; 32]).expect("valid scalar")
    }

    fn record(key: &ConversationKey, signer: &SoftwareKey, devices: &[PublicKey]) -> KeyRecord {
        seal(
            key,
            GROUP,
            CONVERSATION,
            1,
            &[[9; 16], [8; 16]],
            &[[7; 16]],
            devices,
            signer,
        )
        .unwrap()
    }

    fn same(a: &ConversationKey, b: &ConversationKey) -> bool {
        a.0 == b.0
    }

    #[test]
    fn two_devices_open_the_same_key() {
        let key = ConversationKey::generate().unwrap();
        let (sender, a, b) = (device(1), device(2), device(3));
        let r = record(&key, &sender, &[b.public_key(), a.public_key()]);
        assert_eq!(r.readers, vec![[8; 16], [9; 16]]);
        assert!(same(&open(&r, &a).unwrap(), &key));
        assert!(same(&open(&r, &b).unwrap(), &key));
    }

    #[test]
    fn encode_decode_round_trip() {
        let key = ConversationKey::generate().unwrap();
        let (sender, a) = (device(1), device(2));
        let r = record(&key, &sender, &[a.public_key()]);
        let decoded = KeyRecord::decode(&r.encode()).unwrap();
        assert_eq!(decoded, r);
        decoded.verify().unwrap();
        assert!(same(&open(&decoded, &a).unwrap(), &key));
    }

    #[test]
    fn a_device_not_in_the_record_cannot_open() {
        let key = ConversationKey::generate().unwrap();
        let (sender, a, outsider) = (device(1), device(2), device(4));
        let r = record(&key, &sender, &[a.public_key()]);
        assert_eq!(open(&r, &outsider).unwrap_err(), Error::NotRecipient);
        assert_eq!(open(&r, &sender).unwrap_err(), Error::NotRecipient);
    }

    #[test]
    fn a_sealed_key_moved_to_another_device_does_not_open() {
        let key = ConversationKey::generate().unwrap();
        let (sender, a, b) = (device(1), device(2), device(3));
        let mut r = record(&key, &sender, &[a.public_key(), b.public_key()]);
        // Give b the key sealed to a, and re-sign so only HPKE stands in the way.
        let (i, j) = if r.sealed[0].0 == a.public_key() {
            (0, 1)
        } else {
            (1, 0)
        };
        r.sealed[j].1 = r.sealed[i].1.clone();
        r.signature = sender.sign_raw(&r.signed_bytes());
        assert_eq!(open(&r, &b).unwrap_err(), Error::Open);
    }

    #[test]
    fn tampered_records_fail() {
        let key = ConversationKey::generate().unwrap();
        let (sender, a) = (device(1), device(2));
        let r = record(&key, &sender, &[a.public_key()]);

        let mut epoch = r.clone();
        epoch.epoch = 2;
        assert_eq!(epoch.verify(), Err(Error::Signature));
        assert_eq!(open(&epoch, &a).unwrap_err(), Error::Signature);

        let mut readers = r.clone();
        readers.readers.push([10; 16]);
        assert_eq!(readers.verify(), Err(Error::Signature));

        let mut sealed = r.clone();
        sealed.sealed[0].1[hpke::N_ENC] ^= 1;
        assert_eq!(sealed.verify(), Err(Error::Signature));

        let mut author = r.clone();
        author.author = a.public_key();
        assert_eq!(author.verify(), Err(Error::Signature));

        // A record re-signed by another device with a changed header still
        // does not open: the sealed key is bound to the original header.
        let mut resigned = r.clone();
        resigned.readers.push([10; 16]);
        resigned.author = a.public_key();
        resigned.signature = a.sign_raw(&resigned.signed_bytes());
        resigned.verify().unwrap();
        assert_eq!(open(&resigned, &a).unwrap_err(), Error::Open);

        let mut bytes = r.encode();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        assert!(!matches!(
            KeyRecord::decode(&bytes).map(|d| d.verify()),
            Ok(Ok(()))
        ));
    }

    #[test]
    fn unsorted_repeated_or_empty_lists_are_invalid() {
        let key = ConversationKey::generate().unwrap();
        let (sender, a, b) = (device(1), device(2), device(3));
        let r = record(&key, &sender, &[a.public_key(), b.public_key()]);
        let resign = |mut r: KeyRecord| {
            r.signature = sender.sign_raw(&r.signed_bytes());
            r.verify()
        };

        let mut readers = r.clone();
        readers.readers.reverse();
        assert_eq!(resign(readers), Err(Error::Invalid));
        let mut readers = r.clone();
        readers.readers.push(readers.readers[1]);
        assert_eq!(resign(readers), Err(Error::Invalid));
        let mut readers = r.clone();
        readers.readers.clear();
        assert_eq!(resign(readers), Err(Error::Invalid));
        let mut bots = r.clone();
        bots.bots.push(bots.bots[0]);
        assert_eq!(resign(bots), Err(Error::Invalid));
        let mut sealed = r.clone();
        sealed.sealed.reverse();
        assert_eq!(resign(sealed), Err(Error::Invalid));
        let mut sealed = r.clone();
        sealed.sealed.clear();
        assert_eq!(resign(sealed), Err(Error::Invalid));
        let mut short = r.clone();
        short.sealed[0].1.pop();
        assert_eq!(resign(short), Err(Error::Invalid));
        assert_eq!(resign(r), Ok(()));

        assert_eq!(
            seal(
                &key,
                GROUP,
                CONVERSATION,
                1,
                &[],
                &[],
                &[a.public_key()],
                &sender
            )
            .unwrap_err(),
            Error::Invalid
        );
        assert_eq!(
            seal(&key, GROUP, CONVERSATION, 1, &[[1; 16]], &[], &[], &sender).unwrap_err(),
            Error::Invalid
        );
    }

    #[test]
    fn decode_rejects_other_shapes() {
        assert_eq!(KeyRecord::decode(&[]), Err(Error::Format));
        let other = cbor::encode(&Value::Map(vec![(1, Value::Text("other".into()))]));
        assert_eq!(KeyRecord::decode(&other), Err(Error::Format));
    }

    #[test]
    fn encrypt_decrypt_round_trip_and_bindings() {
        let key = ConversationKey::generate().unwrap();
        let sealed = encrypt(&key, GROUP, CONVERSATION, MESSAGE, 4, b"hello").unwrap();
        assert_eq!(
            decrypt(&key, GROUP, CONVERSATION, MESSAGE, 4, &sealed).unwrap(),
            b"hello"
        );
        let fails = |group, conversation, message, epoch, bytes: &[u8]| {
            decrypt(&key, group, conversation, message, epoch, bytes) == Err(Error::Open)
        };
        assert!(fails(GROUP, CONVERSATION, [4; 16], 4, &sealed));
        assert!(fails(GROUP, CONVERSATION, MESSAGE, 5, &sealed));
        assert!(fails(GROUP, [5; 16], MESSAGE, 4, &sealed));
        assert!(fails([5; 16], CONVERSATION, MESSAGE, 4, &sealed));
        let mut flipped = sealed.clone();
        flipped[NONCE_LEN] ^= 1;
        assert!(fails(GROUP, CONVERSATION, MESSAGE, 4, &flipped));
        assert!(fails(
            GROUP,
            CONVERSATION,
            MESSAGE,
            4,
            &sealed[..NONCE_LEN + 15]
        ));
        let other = ConversationKey::generate().unwrap();
        assert_eq!(
            decrypt(&other, GROUP, CONVERSATION, MESSAGE, 4, &sealed),
            Err(Error::Open)
        );
    }
}
