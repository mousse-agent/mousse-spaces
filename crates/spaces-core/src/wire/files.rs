//! Files in Group channel messages (`files-v1`, contract
//! `docs/groups-files-reactions.md`, "Files").
//!
//! A message with files carries, beside the message envelope and its
//! annotation, one more record signed by the message author: the list of its
//! files. The message itself keeps field 11 empty, so every older reader
//! still verifies it and shows its text, which is the fallback line when the
//! author sent files without text.
//!
//! Envelope: a `SignedEnvelope` made with a `SpaceSigner`, purpose
//! `Message`. The record is a canonical CBOR map:
//!
//! | key | value |
//! |---|---|
//! | 1 | text [`DOMAIN`] |
//! | 2 | uint 1 |
//! | 3 | bytes(16) Group |
//! | 4 | bytes(16) channel |
//! | 5 | bytes(16) message ID |
//! | 6 | bytes(32) SHA-256 of the message record |
//! | 7 | bytes(65) SEC1 public key of the author |
//! | 8 | array of one or more maps `{1 name, 2 type, 3 size, 4 SHA-256}` |
//! | 9 | uint 0 or 1: the message text is the fallback line |
//!
//! There is no cap on how many files or how many bytes (owner decision, no
//! usage caps). The only bound is the format's: the signed record, its
//! message and its upload IDs must fit one `send` frame ([`RECORD`]).
//!
//! Names and types are checked by [`valid_name`] and [`valid_type`]. A name
//! is only the file's own name: it never holds a folder, so no sender path
//! can travel in a record.
use super::{
    bytes, count, ensure, flag, key, pack, public, signer, text, Fields, Hash, Invalid, Message,
    Purpose, Result, SignedEnvelope, SpaceSigner, Value::*,
};
use crate::{Id, PublicKey};
use sha2::{Digest, Sha256};

pub const DOMAIN: &str = "mousse-spaces-message-files-v1";
/// Longest file name, in bytes.
pub const MAX_NAME: usize = 255;
/// Longest MIME type, in bytes.
pub const MAX_TYPE: usize = 127;
/// Bytes of one stored chunk, and the most raw bytes one `file.part` or
/// `file.read` carries (D3).
pub const CHUNK: usize = 128 * 1024;
/// Largest signed file record: the format bound, and the only case that
/// answers `limit`. Each entry takes at least 46 bytes and adds one 17-byte
/// upload ID to the `send`, so a record this size, its IDs, the largest
/// message and its annotation still fit one frame (see the tests).
pub const RECORD: usize = 160 * 1024;
/// Bytes a signed envelope adds to its record, at most.
const ENVELOPE: usize = 128;

/// The line an author signs as the message text when they send files with
/// no text. Newer apps hide it (field 9); older apps show it.
pub fn fallback_text(files: usize) -> String {
    if files == 1 {
        "Sent a file. Update Mousse to see it.".into()
    } else {
        format!("Sent {files} files. Update Mousse to see them.")
    }
}

/// A file name another member may see: 1..=255 bytes, with no `/`, `\`, NUL
/// or control character, and not `.` or `..`.
pub fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME).contains(&name.len())
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c == '/' || c == '\\' || c.is_control())
}

/// A MIME type: `type/subtype`, 3..=127 bytes of visible ASCII, one `/`
/// with text on both sides. Parameters (`;`) are not kept.
pub fn valid_type(t: &str) -> bool {
    t.len() <= MAX_TYPE
        && t.bytes().all(|b| b.is_ascii_graphic() && b != b';')
        && matches!(t.split_once('/'), Some((a, b)) if !a.is_empty() && !b.is_empty() && !b.contains('/'))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct File {
    pub name: String,
    pub r#type: String,
    pub size: u64,
    pub sha256: Hash,
}
impl File {
    fn valid(&self) -> bool {
        valid_name(&self.name) && valid_type(&self.r#type) && self.size <= super::MAX
    }
    fn encode(&self) -> super::Value {
        Map(vec![
            (1, text(&self.name)),
            (2, text(&self.r#type)),
            (3, Uint(self.size)),
            (4, bytes(&self.sha256)),
        ])
    }
    fn decode(v: super::Value) -> Result<Self> {
        let mut f = Fields::from_value(v)?;
        let file = Self {
            name: f.text(1)?,
            r#type: f.text(2)?,
            size: count(&mut f, 3)?,
            sha256: f.fixed(4)?,
        };
        f.finish()?;
        ensure(file.valid())?;
        Ok(file)
    }
}

/// The files of one message, signed by its author.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageFiles {
    pub group: Id,
    pub channel: Id,
    pub message: Id,
    /// SHA-256 of the message record these files belong to.
    pub digest: Hash,
    pub author: PublicKey,
    pub files: Vec<File>,
    /// The message text is [`fallback_text`] and newer apps hide it.
    pub fallback: bool,
}
impl MessageFiles {
    /// The file record for a signed message.
    pub fn for_message(signed: &[u8], files: Vec<File>, fallback: bool) -> Result<Self> {
        let (m, digest) = Message::verify(signed)?;
        Ok(Self {
            group: m.group,
            channel: m.channel,
            message: m.id,
            digest,
            author: m.author,
            files,
            fallback,
        })
    }
    fn record(&self) -> Vec<u8> {
        pack(vec![
            (1, text(DOMAIN)),
            (2, Uint(1)),
            (3, bytes(&self.group)),
            (4, bytes(&self.channel)),
            (5, bytes(&self.message)),
            (6, bytes(&self.digest)),
            (7, key(self.author)),
            (8, Array(self.files.iter().map(File::encode).collect())),
            (9, Uint(self.fallback as u64)),
        ])
    }
    /// Whether the signed record fits [`RECORD`]. A record that does not is
    /// `limit`; anything else wrong with it is invalid.
    pub fn fits(&self) -> bool {
        self.record().len() + ENVELOPE <= RECORD
    }
    pub fn signed_with(&self, k: &(impl SpaceSigner + ?Sized)) -> Result<Vec<u8>> {
        ensure(
            self.author == k.public_key()
                && !self.files.is_empty()
                && self.files.iter().all(File::valid)
                && self.fits(),
        )?;
        let signed = signer::envelope(k, self.author, self.group, Purpose::Message, self.record())?;
        ensure(signed.len() <= RECORD)?;
        Ok(signed)
    }
    /// Verify a file record against the message it claims to describe. A
    /// record whose `fallback` is set must come with the fallback line as
    /// the message text.
    pub fn verify(raw: &[u8], message: &Message, digest: Hash) -> Result<Self> {
        ensure(raw.len() <= RECORD)?;
        let env = SignedEnvelope::decode(raw).map_err(|_| Invalid)?;
        let mut f = Fields::decode(&env.record)?;
        ensure(f.text(1)? == DOMAIN && f.uint(2)? == 1)?;
        let group = f.fixed(3)?;
        let channel = f.fixed(4)?;
        let id = f.fixed(5)?;
        let record_digest = f.fixed(6)?;
        let author = public(&mut f, 7)?;
        let entries = f.array(8)?;
        ensure(!entries.is_empty())?;
        let files = entries
            .into_iter()
            .map(File::decode)
            .collect::<Result<Vec<_>>>()?;
        let fallback = flag(&mut f, 9)?;
        f.finish()?;
        ensure(
            group == message.group
                && channel == message.channel
                && id == message.id
                && record_digest == digest
                && author == message.author
                && (!fallback || message.text == fallback_text(files.len()))
                && env.verify(&author).is_ok(),
        )?;
        Ok(Self {
            group,
            channel,
            message: id,
            digest,
            author,
            files,
            fallback,
        })
    }
    /// The files of a record this server verified when it stored it, in
    /// order, for reading by index. Never for a record from elsewhere: it
    /// checks neither the signature nor the message.
    pub fn stored_files(raw: &[u8]) -> Result<Vec<File>> {
        let env = SignedEnvelope::decode(raw).map_err(|_| Invalid)?;
        let mut f = Fields::decode(&env.record)?;
        ensure(f.text(1)? == DOMAIN && f.uint(2)? == 1)?;
        let _: (Id, Id, Id, Hash) = (f.fixed(3)?, f.fixed(4)?, f.fixed(5)?, f.fixed(6)?);
        public(&mut f, 7)?;
        f.array(8)?.into_iter().map(File::decode).collect()
    }
    /// SHA-256 of a signed file record's content (name, type, size and
    /// hash of each file, in order, and everything else it binds), not of
    /// its signature. A retry re-signs the same record, and a platform
    /// signer gives another signature each time; the digest stays the same.
    pub fn digest(raw: &[u8]) -> Result<Hash> {
        let env = SignedEnvelope::decode(raw).map_err(|_| Invalid)?;
        Ok(Sha256::digest(env.record).into())
    }
}

/// D5 (PENDING #152): `slot(files)` of the message identity,
/// `0x00` with no file record and `0x01 || SHA-256(record)` with one, the
/// record's content as [`MessageFiles::digest`] takes it. This is
/// the single place it is defined; #152's identity appends it after
/// `slot(body)`. Until #152 lands, a retry compares the stored record digest
/// directly (`spaces-store`), so the record is verifiable on its own.
pub fn identity_slot(record: Option<&[u8]>) -> Result<Vec<u8>> {
    Ok(match record {
        None => vec![0],
        Some(raw) => {
            let mut slot = Vec::with_capacity(33);
            slot.push(1);
            slot.extend_from_slice(&MessageFiles::digest(raw)?);
            slot
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::MESSAGE;
    use mousse_net_core::identity::SoftwareKey;

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }
    fn message(k: &SoftwareKey, text: &str) -> (Vec<u8>, Message, Hash) {
        let signed = Message {
            group: [2; 16],
            channel: [3; 16],
            id: [4; 16],
            member: [5; 16],
            author: k.public_key(),
            created: 1,
            text: text.into(),
        }
        .signed(k)
        .unwrap();
        let (m, d) = Message::verify(&signed).unwrap();
        (signed, m, d)
    }
    fn file(name: &str) -> File {
        File {
            name: name.into(),
            r#type: "image/jpeg".into(),
            size: 1_048_576,
            sha256: [7; 32],
        }
    }

    #[test]
    fn a_signed_record_verifies_only_against_its_own_message() {
        let k = key(1);
        let (signed, m, d) = message(&k, "hi");
        let record = MessageFiles::for_message(&signed, vec![file("photo.jpg")], false)
            .unwrap()
            .signed_with(&k)
            .unwrap();
        let read = MessageFiles::verify(&record, &m, d).unwrap();
        assert_eq!(read.files, vec![file("photo.jpg")]);
        assert!(!read.fallback);
        // Another message, another digest, or another author: refused.
        let (_, other, other_digest) = message(&k, "other");
        assert!(MessageFiles::verify(&record, &other, other_digest).is_err());
        assert!(MessageFiles::verify(&record, &m, [0; 32]).is_err());
        let (_, by_other, by_other_digest) = message(&key(9), "hi");
        assert!(MessageFiles::verify(&record, &by_other, by_other_digest).is_err());
        // A flipped byte breaks the signature.
        let mut broken = record.clone();
        let at = broken.len() - 70;
        broken[at] ^= 1;
        assert!(MessageFiles::verify(&broken, &m, d).is_err());
    }

    #[test]
    fn only_the_author_signs_and_at_least_one_file() {
        let k = key(1);
        let (signed, _, _) = message(&k, "hi");
        let with = |files: Vec<File>| MessageFiles::for_message(&signed, files, false).unwrap();
        assert!(with(vec![file("a")]).signed_with(&key(2)).is_err());
        assert!(with(vec![]).signed_with(&k).is_err());
        // No count cap: far more than the old 32 sign while the record fits.
        assert!(with(vec![file("a"); 1000]).signed_with(&k).is_ok());
    }

    /// The most files of this kind whose record fits, signed, and the whole
    /// `send` frame (largest message, annotation, record, one ID per file).
    fn fullest(entry: File) -> (usize, usize) {
        let k = key(1);
        let (signed, _, _) = message(&k, &"x".repeat(MESSAGE));
        let with = |n| MessageFiles::for_message(&signed, vec![entry.clone(); n], false).unwrap();
        let mut n = 1;
        while with(n * 2).fits() {
            n *= 2;
        }
        let (mut lo, mut hi) = (n, n * 2);
        while hi - lo > 1 {
            let mid = (lo + hi) / 2;
            if with(mid).fits() {
                lo = mid
            } else {
                hi = mid
            }
        }
        assert!(with(hi).signed_with(&k).is_err());
        let record = with(lo).signed_with(&k).unwrap();
        assert!(record.len() <= RECORD);
        let body = pack(vec![
            (1, bytes(&signed)),
            (2, bytes(&[0; super::super::META])),
            (3, bytes(&record)),
            (4, Array(vec![bytes(&[7; 16]); lo])),
        ]);
        let frame = super::super::Frame {
            kind: "send".into(),
            id: [1; 16],
            group: Some([2; 16]),
            body,
        }
        .encode();
        // A files-v1 session reads it; every other session keeps `SEND`.
        let files = super::super::send_bound(true);
        assert!(super::super::Frame::decode_with(&frame, files).is_ok());
        assert!(super::super::Frame::decode_with(&frame, super::super::SEND).is_err());
        (lo, frame.len())
    }

    #[test]
    fn the_largest_record_with_its_upload_ids_fits_one_send_frame() {
        let small = File {
            name: "n".into(),
            r#type: "a/b".into(),
            size: 0,
            sha256: [9; 32],
        };
        let big = File {
            name: "n".repeat(MAX_NAME),
            r#type: format!("a/{}", "b".repeat(MAX_TYPE - 2)),
            size: super::super::MAX,
            sha256: [9; 32],
        };
        for entry in [small, big] {
            let (n, len) = fullest(entry);
            assert!(
                n > 32 && len <= super::super::FRAME,
                "{n} files, {len} bytes"
            );
        }
    }

    #[test]
    fn a_full_chunk_fits_one_file_part_frame_and_other_controls_stay_small() {
        use super::super::{Frame, CONTROL};
        let frame = |kind: &str, body: usize| {
            Frame {
                kind: kind.into(),
                id: [1; 16],
                group: Some([2; 16]),
                body: vec![0; body],
            }
            .encode()
        };
        // Only a files-v1 session reads a chunk or a send with its record.
        let files = super::super::send_bound(true);
        assert!(Frame::decode_with(&frame("file.part", CHUNK + 1024), files).is_ok());
        assert!(Frame::decode_with(&frame("send", super::super::FRAME - 64), files).is_ok());
        assert!(Frame::decode(&frame("file.part", CHUNK + 1024)).is_err());
        assert!(Frame::decode(&frame("send", super::super::FRAME - 64)).is_err());
        assert!(Frame::decode(&frame("file.read", CONTROL)).is_err());
        assert!(Frame::decode(&frame("event", MESSAGE + 4096)).is_err());
    }

    #[test]
    fn names_and_types_never_carry_a_path_or_control_character() {
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "C:\\Users\\me\\x.txt",
            "a\0b",
            "a\nb",
            "a\u{7f}",
        ] {
            assert!(!valid_name(bad), "{bad:?}");
        }
        assert!(!valid_name(&"n".repeat(MAX_NAME + 1)));
        for good in ["photo.jpg", "résumé (1).pdf", ".env", &"n".repeat(MAX_NAME)] {
            assert!(valid_name(good), "{good:?}");
        }
        for bad in [
            "",
            "image",
            "/jpeg",
            "image/",
            "a/b/c",
            "text/plain; charset=utf-8",
            "a /b",
        ] {
            assert!(!valid_type(bad), "{bad:?}");
        }
        assert!(valid_type("application/octet-stream"));
        assert!(!valid_type(&format!("a/{}", "b".repeat(MAX_TYPE - 1))));
    }

    #[test]
    fn a_record_with_a_bad_name_is_refused_on_read() {
        // Sign a record through the encoder with a bad name by building the
        // envelope directly, as a hostile client could.
        let k = key(1);
        let (signed, m, d) = message(&k, "hi");
        let mut record = MessageFiles::for_message(&signed, vec![file("ok")], false).unwrap();
        record.files[0].name = "../etc/passwd".into();
        let raw = signer::envelope(
            &k,
            k.public_key(),
            m.group,
            Purpose::Message,
            pack(vec![
                (1, text(DOMAIN)),
                (2, Uint(1)),
                (3, bytes(&m.group)),
                (4, bytes(&m.channel)),
                (5, bytes(&m.id)),
                (6, bytes(&d)),
                (7, super::super::key(k.public_key())),
                (8, Array(record.files.iter().map(File::encode).collect())),
                (9, Uint(0)),
            ]),
        )
        .unwrap();
        assert!(MessageFiles::verify(&raw, &m, d).is_err());
    }

    #[test]
    fn the_fallback_flag_needs_the_fallback_line_as_text() {
        let k = key(1);
        let (signed, m, d) = message(&k, &fallback_text(2));
        let record = MessageFiles::for_message(&signed, vec![file("a"), file("b")], true)
            .unwrap()
            .signed_with(&k)
            .unwrap();
        assert!(MessageFiles::verify(&record, &m, d).unwrap().fallback);
        // The same flag over ordinary text is refused.
        let (signed, m, d) = message(&k, "look at these");
        let record = MessageFiles::for_message(&signed, vec![file("a"), file("b")], true)
            .unwrap()
            .signed_with(&k)
            .unwrap();
        assert!(MessageFiles::verify(&record, &m, d).is_err());
        assert_eq!(fallback_text(1), "Sent a file. Update Mousse to see it.");
    }

    #[test]
    fn the_identity_slot_and_digest_cover_the_record_not_its_signature() {
        assert_eq!(identity_slot(None).unwrap(), vec![0]);
        let k = key(1);
        let (signed, _, _) = message(&k, "hi");
        let record = MessageFiles::for_message(&signed, vec![file("a")], false)
            .unwrap()
            .signed_with(&k)
            .unwrap();
        let slot = identity_slot(Some(&record)).unwrap();
        assert_eq!(slot[0], 1);
        assert_eq!(&slot[1..], &MessageFiles::digest(&record).unwrap());
        // The same record under another signature: the same digest.
        let env = SignedEnvelope::decode(&record).unwrap();
        let other = SignedEnvelope::decode(&signed).unwrap().signature;
        let resigned = SignedEnvelope {
            record: env.record.clone(),
            signature: other,
        }
        .encode();
        assert_ne!(resigned, record);
        assert_eq!(
            MessageFiles::digest(&resigned).unwrap(),
            MessageFiles::digest(&record).unwrap()
        );
        // Another file list: another digest.
        let changed = MessageFiles::for_message(&signed, vec![file("b")], false)
            .unwrap()
            .signed_with(&k)
            .unwrap();
        assert_ne!(
            MessageFiles::digest(&changed).unwrap(),
            MessageFiles::digest(&record).unwrap()
        );
        assert!(identity_slot(Some(b"not a record")).is_err());
    }
}
