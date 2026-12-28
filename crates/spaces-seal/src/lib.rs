//! Private conversation keys for Groups (stage 4, draft).
//!
//! A [`ConversationKey`] is sealed to every reader device with RFC 9180 HPKE (the `hpke` crate)
//! (base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, and the key's [`Aead`])
//! inside a [`KeyRecord`] the sender's device signs. Messages are encrypted
//! under the key with the same AEAD. The AEAD is an explicit suite
//! identifier, signed into the record and into the HPKE suite_id, so a record
//! never opens under another suite. Nothing here talks to a server,
//! stores anything, or decides who may read: callers check that the record's
//! author and readers are allowed.

use std::fmt;

use chacha20poly1305::aead::{Aead as _, KeyInit, Payload};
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
/// AEAD nonce, prefixed to every message ciphertext (Nn = 12 for both
/// suites).
const NONCE_LEN: usize = 12;

/// The AEAD of a suite, by its RFC 9180 aead_id (§7.3). The KEM and KDF are
/// fixed: DHKEM(P-256, HKDF-SHA256) and HKDF-SHA256.
///
/// AES-256-GCM is the default (plan §11.4's approved suite);
/// ChaCha20-Poly1305 is a second suite a caller may select.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum Aead {
    /// AES-256-GCM, aead_id 0x0002. The default.
    Aes256Gcm = 0x0002,
    /// ChaCha20-Poly1305, aead_id 0x0003.
    ChaCha20Poly1305 = 0x0003,
}

impl Aead {
    /// The suite [`ConversationKey::generate`] uses.
    pub const DEFAULT: Self = Self::Aes256Gcm;

    /// The RFC 9180 aead_id.
    pub const fn id(self) -> u16 {
        self as u16
    }

    /// The suite with this aead_id.
    pub fn from_id(id: u64) -> Option<Self> {
        match id {
            0x0002 => Some(Self::Aes256Gcm),
            0x0003 => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    pub(crate) fn seal(
        self,
        key: &[u8; KEY_LEN],
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        plain: &[u8],
    ) -> Result<Vec<u8>> {
        match self {
            Self::ChaCha20Poly1305 => ChaCha20Poly1305::new(key.into())
                .encrypt(&Nonce::from(nonce), Payload { msg: plain, aad })
                .map_err(|_| Error::Open),
            // aes-gcm 0.11 shares aead 0.6 (traits, key and nonce types)
            // with chacha20poly1305.
            Self::Aes256Gcm => aes_gcm::Aes256Gcm::new(key.into())
                .encrypt(&Nonce::from(nonce), Payload { msg: plain, aad })
                .map_err(|_| Error::Open),
        }
    }

    pub(crate) fn open(
        self,
        key: &[u8; KEY_LEN],
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Vec<u8>> {
        match self {
            Self::ChaCha20Poly1305 => ChaCha20Poly1305::new(key.into())
                .decrypt(&Nonce::from(nonce), Payload { msg: sealed, aad })
                .map_err(|_| Error::Open),
            Self::Aes256Gcm => aes_gcm::Aes256Gcm::new(key.into())
                .decrypt(&Nonce::from(nonce), Payload { msg: sealed, aad })
                .map_err(|_| Error::Open),
        }
    }
}

/// A random symmetric key for one conversation epoch, used only with its
/// suite's AEAD. Zeroized on drop.
pub struct ConversationKey {
    aead: Aead,
    key: [u8; KEY_LEN],
}

impl ConversationKey {
    /// A fresh key for [`Aead::DEFAULT`] from the system random source.
    pub fn generate() -> Result<Self> {
        Self::generate_for(Aead::DEFAULT)
    }

    /// A fresh key for `aead`.
    pub fn generate_for(aead: Aead) -> Result<Self> {
        let mut key = Self {
            aead,
            key: [0u8; KEY_LEN],
        };
        getrandom::fill(&mut key.key).map_err(|_| Error::Random)?;
        Ok(key)
    }

    /// The suite this key belongs to.
    pub fn aead(&self) -> Aead {
        self.aead
    }
}

impl Drop for ConversationKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl fmt::Debug for ConversationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ConversationKey({:?}, ..)", self.aead)
    }
}

/// A conversation key sealed to each reader device for one epoch, signed by
/// the sender's device. `readers` and `bots` are sorted and unique, and so
/// are the device keys in `sealed`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRecord {
    /// The suite the keys are sealed under and the conversation key is for.
    pub aead: Aead,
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
    /// sealed under, so a sealed key is bound to this suite, group,
    /// conversation, epoch, reader set and author.
    fn header(&self) -> Vec<(u64, Value)> {
        vec![
            (1, Value::Text(RECORD_DOMAIN.into())),
            (2, Value::Uint(self.aead.id().into())),
            (3, Value::Bytes(self.group.to_vec())),
            (4, Value::Bytes(self.conversation.to_vec())),
            (5, Value::Uint(self.epoch)),
            (6, ids(&self.readers)),
            (7, ids(&self.bots)),
            (9, Value::Bytes(self.author.as_bytes().to_vec())),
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
        body.insert(7, (8, Value::Array(sealed)));
        body
    }

    fn signed_bytes(&self) -> Vec<u8> {
        cbor::encode(&Value::Map(self.body()))
    }

    /// Canonical CBOR of the whole record.
    pub fn encode(&self) -> Vec<u8> {
        let mut map = self.body();
        map.push((10, Value::Bytes(self.signature.as_bytes().to_vec())));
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
            aead: Aead::from_id(f.uint(2).map_err(format)?).ok_or(Error::Format)?,
            group: f.fixed::<16>(3).map_err(format)?,
            conversation: f.fixed::<16>(4).map_err(format)?,
            epoch: f.uint(5).map_err(format)?,
            readers: f
                .array(6)
                .map_err(format)?
                .into_iter()
                .map(id)
                .collect::<Result<_>>()?,
            bots: f
                .array(7)
                .map_err(format)?
                .into_iter()
                .map(id)
                .collect::<Result<_>>()?,
            sealed: f
                .array(8)
                .map_err(format)?
                .into_iter()
                .map(sealed_entry)
                .collect::<Result<_>>()?,
            author: PublicKey::from_sec1(&f.bytes(9).map_err(format)?)
                .map_err(|_| Error::Format)?,
            signature: RawSignature::from_slice(&f.fixed::<RAW_SIGNATURE_LEN>(10).map_err(format)?)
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

    /// Whether this record is sealed to exactly `devices`: none missing,
    /// none extra. `devices` may be in any order; repeats count once.
    pub fn sealed_to_exactly(&self, devices: &[PublicKey]) -> bool {
        let mut want = devices.to_vec();
        want.sort();
        want.dedup();
        let mut have: Vec<&PublicKey> = self.sealed.iter().map(|(d, _)| d).collect();
        have.sort();
        have.len() == want.len() && have.iter().zip(&want).all(|(h, w)| *h == w)
    }
}

/// Seal `key` to every device in `devices` for `epoch` and sign the record
/// with `signer` (the sender's device), under the key's suite. Readers, bots and devices are sorted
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
        aead: key.aead,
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
        let sealed = hpke::seal(key.aead, &device, &info, b"", &key.key)?;
        record.sealed.push((device, sealed));
    }
    record.signature = signer.sign_raw(&record.signed_bytes());
    Ok(record)
}

/// Verify `record` and open the key sealed to `device`, under the record's
/// suite.
pub fn open(record: &KeyRecord, device: &SoftwareKey) -> Result<ConversationKey> {
    record.verify()?;
    let public = device.public_key();
    let index = record
        .sealed
        .binary_search_by(|(key, _)| key.cmp(&public))
        .map_err(|_| Error::NotRecipient)?;
    let plain = hpke::open(
        record.aead,
        device,
        &record.info(),
        b"",
        &record.sealed[index].1,
    )?;
    if plain.len() != KEY_LEN {
        return Err(Error::Open);
    }
    let mut key = ConversationKey {
        aead: record.aead,
        key: [0u8; KEY_LEN],
    };
    key.key.copy_from_slice(&plain);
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

/// Encrypt a message: `nonce (12 random bytes) || ct` under the key's
/// suite AEAD, bound to its group, conversation, message id and epoch.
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
    let ct = key.aead.seal(&key.key, nonce, &aad, plain)?;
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
    key.aead.open(&key.key, nonce, &aad, ct)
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

    /// A record and a message sealed by the earlier hand-rolled HPKE (before
    /// the `hpke` crate), captured as bytes: each suite still verifies and
    /// opens on both recipient devices, and the old ciphertext decrypts.
    #[test]
    fn records_and_ciphertexts_from_the_hand_rolled_code_still_open() {
        let old = [
            (
                Aead::Aes256Gcm,
                concat!(
            "aa01781c6d6f757373652d67726f7570732d707269766174652d6b65792d76300202035001010101",
            "01010101010101010101010104500202020202020202020202020202020205010682500808080808",
            "08080808080808080808085009090909090909090909090909090909078150070707070707070707",
            "07070707070707088282584104550f471003f3df97c3df506ac797f6721fb1a1fb7b8f6f83d22449",
            "8a65c88e24136093d7012e509a73715cbd0b00a3cc0ff4b5c01b3ffa196ab1fb327036b8e6587104",
            "02df1accecd39ef2e9aac8f0ff60cef8ef4939c544c30a2a5b7e4d979e5cd8b85a38e52fd2d91640",
            "979d5086a5a0791bae269e970260318ab6ade1f02d9e4b7bd3ae59b9325883ae4c352cf46778c901",
            "e335dd6cb8eb1861b92d0bc101d94c9a10dcd31190886c58f352c41a1d115c9182584104591ab771",
            "ebbcfd6d9cb9094d106528add1a69d44c2c1f627f089ec58b9c61adf9f4e6abf0d045c0c693a3c68",
            "ad7c97ca72be64def4a26fecd263dd98a92780f0587104c17644862e309280d61b0e7cfc5a399e77",
            "459e9ea44d7d0a401ac95ddd46def513f5e9b5a2dd961cfa7edd6c817d14b3eb213018fa95d41cf6",
            "022e8b01b7a8ece7fa1274a24488722c788bb78e040489d11615540ead49fdfc702cc6ecfaebf5e4",
            "df557d2941d08176a1318be620415f095841046ff03b949241ce1dadd43519e6960e0a85b41a69a0",
            "5c328103aa2bce1594ca163c4f753a55bf01dc53f6c0b0c7eee78b40c6ff7d25a96e2282b989cef7",
            "1c144a0a584084af734596444aa9b3d96b1b86a6168eacc6eeb31b72c1d7a3a7fdb871b2e2ca0704",
            "bedb4c039fbda828b61f1457e4b0d8048cdafe136c3cc90d6996516d6958",
        ),
                concat!(
            "14ec3325d39ee098ff8fb657f8041edd7559ea602f125a5cbfd88a6cd31ba65687a1a84f2e5df605",
            "2849",
        ),
            ),
            (
                Aead::ChaCha20Poly1305,
                concat!(
            "aa01781c6d6f757373652d67726f7570732d707269766174652d6b65792d76300203035001010101",
            "01010101010101010101010104500202020202020202020202020202020205010682500808080808",
            "08080808080808080808085009090909090909090909090909090909078150070707070707070707",
            "07070707070707088282584104550f471003f3df97c3df506ac797f6721fb1a1fb7b8f6f83d22449",
            "8a65c88e24136093d7012e509a73715cbd0b00a3cc0ff4b5c01b3ffa196ab1fb327036b8e6587104",
            "df0233c2d9e818c0328971ac9d1b7f8b7a76196f3a6f3805029b1caa03d9804902263cc8a13b0a7e",
            "70952590521346e495b5a5385bc5904726551974a01849407191b6f7f8878701c7ea0a1963ecb307",
            "7535f1cf20c366574107a1ff920b1f3443b7aa3e52a774847e47cc904a8bb92082584104591ab771",
            "ebbcfd6d9cb9094d106528add1a69d44c2c1f627f089ec58b9c61adf9f4e6abf0d045c0c693a3c68",
            "ad7c97ca72be64def4a26fecd263dd98a92780f0587104035aef6d6bc4fbb78dd598bd21752a9bfa",
            "a20b7f86ac600a44edded223227036a658843ca666ef49a545275dd0675fe466a7230bfe9b3cc5c8",
            "68b870d176715c31d4c708f09f7d84f19f35799fc0a16d588ef581352fcc397c4a3713e59aeda813",
            "ec29aee333fe87db742fd2f1d10d37095841046ff03b949241ce1dadd43519e6960e0a85b41a69a0",
            "5c328103aa2bce1594ca163c4f753a55bf01dc53f6c0b0c7eee78b40c6ff7d25a96e2282b989cef7",
            "1c144a0a5840f1e61181b568b8e5c42bdb17d12afcc65d9209e27b2135f1da587bb0daa90657487e",
            "f3c353ca27938de1adac8950967dbf819f20f7fb8c6b40ca1cf6abe26614",
        ),
                concat!(
            "1af93a152a902df571ab34218e8c3de6a098f718d6bf7f76b9ecffda26ccca12d59ac557055881f6",
            "9f7c",
        ),
            ),
        ];
        for (aead, record, ct) in old {
            let r = KeyRecord::decode(&hex::decode(record).unwrap()).unwrap();
            r.verify().unwrap();
            assert_eq!(r.aead, aead);
            for d in [device(2), device(3)] {
                let key = open(&r, &d).unwrap();
                assert_eq!((key.aead, key.key), (aead, [5; KEY_LEN]));
                let plain = decrypt(
                    &key,
                    GROUP,
                    CONVERSATION,
                    MESSAGE,
                    1,
                    &hex::decode(ct).unwrap(),
                )
                .unwrap();
                assert_eq!(plain, b"old ciphertext");
            }
            assert_eq!(open(&r, &device(4)).unwrap_err(), Error::NotRecipient);
        }
    }

    #[test]
    fn sealed_to_exactly_names_every_device_and_no_other() {
        let key = ConversationKey::generate().unwrap();
        let (sender, a, b, c) = (device(1), device(2), device(3), device(4));
        let r = record(&key, &sender, &[a.public_key(), b.public_key()]);
        assert!(r.sealed_to_exactly(&[b.public_key(), a.public_key()]));
        assert!(r.sealed_to_exactly(&[a.public_key(), b.public_key(), a.public_key()]));
        assert!(!r.sealed_to_exactly(&[a.public_key()]), "one missing");
        assert!(
            !r.sealed_to_exactly(&[a.public_key(), b.public_key(), c.public_key()]),
            "one extra"
        );
        assert!(!r.sealed_to_exactly(&[a.public_key(), c.public_key()]));
    }

    fn same(a: &ConversationKey, b: &ConversationKey) -> bool {
        a.aead == b.aead && a.key == b.key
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
    fn aes_256_gcm_is_the_default_and_the_suite_is_signed() {
        let key = ConversationKey::generate().unwrap();
        assert_eq!(key.aead(), Aead::Aes256Gcm);
        let (sender, a) = (device(1), device(2));
        let r = record(&key, &sender, &[a.public_key()]);
        assert_eq!(r.aead, Aead::Aes256Gcm);
        assert_eq!(KeyRecord::decode(&r.encode()).unwrap().aead, r.aead);

        // Switching the suite breaks the signature...
        let mut switched = r.clone();
        switched.aead = Aead::ChaCha20Poly1305;
        assert_eq!(switched.verify(), Err(Error::Signature));
        // ...and once re-signed, the sealed key still does not open: the
        // suite is in the HPKE suite_id and info.
        switched.signature = sender.sign_raw(&switched.signed_bytes());
        switched.verify().unwrap();
        assert_eq!(open(&switched, &a).unwrap_err(), Error::Open);

        // An unknown aead_id does not decode.
        let Ok(Value::Map(mut map)) = cbor::decode(&r.encode()) else {
            panic!("a record is a map");
        };
        assert_eq!(map[1].0, 2);
        map[1].1 = Value::Uint(0x0001);
        assert_eq!(
            KeyRecord::decode(&cbor::encode(&Value::Map(map))),
            Err(Error::Format)
        );
    }

    #[test]
    fn both_suites_seal_open_and_encrypt() {
        let (sender, a) = (device(1), device(2));
        for aead in [Aead::Aes256Gcm, Aead::ChaCha20Poly1305] {
            let key = ConversationKey::generate_for(aead).unwrap();
            let r = record(&key, &sender, &[a.public_key()]);
            assert_eq!(r.aead, aead);
            let opened = open(&r, &a).unwrap();
            assert!(same(&opened, &key));
            let sealed = encrypt(&key, GROUP, CONVERSATION, MESSAGE, 1, b"hi").unwrap();
            assert_eq!(
                decrypt(&opened, GROUP, CONVERSATION, MESSAGE, 1, &sealed).unwrap(),
                b"hi"
            );
            // The same key bytes under the other suite do not decrypt.
            let other = ConversationKey {
                aead: match aead {
                    Aead::Aes256Gcm => Aead::ChaCha20Poly1305,
                    Aead::ChaCha20Poly1305 => Aead::Aes256Gcm,
                },
                key: key.key,
            };
            assert_eq!(
                decrypt(&other, GROUP, CONVERSATION, MESSAGE, 1, &sealed),
                Err(Error::Open)
            );
        }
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
