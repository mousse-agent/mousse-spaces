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
//! | 8 | array of 1..=[`MAX_FILES`] maps `{1 name, 2 type, 3 size, 4 SHA-256}` |
//! | 9 | uint 0 or 1: the message text is the fallback line |
//!
//! Names and types are checked by [`valid_name`] and [`valid_type`]. A name
//! is only the file's own name: it never holds a folder, so no sender path
//! can travel in a record.
use super::{
    bytes, count, ensure, flag, key, pack, public, signer, text, Fields, Hash, Invalid, Message,
    Purpose, Result, SignedEnvelope, SpaceSigner, Value::*, MESSAGE,
};
use crate::{Id, PublicKey};
use sha2::{Digest, Sha256};

pub const DOMAIN: &str = "mousse-spaces-message-files-v1";
/// Most files one message carries (D6).
pub const MAX_FILES: usize = 32;
/// Longest file name, in bytes.
pub const MAX_NAME: usize = 255;
/// Longest MIME type, in bytes.
pub const MAX_TYPE: usize = 127;
/// Bytes of one stored chunk, and the most raw bytes one `file.part` or
/// `file.read` carries (D3).
pub const CHUNK: usize = 128 * 1024;
/// Largest signed file record: 32 entries with the longest name and type
/// fit with room to spare.
pub const RECORD: usize = 15 * 1024;
/// Largest `send` frame that carries files: the message envelope and
/// annotation (`MESSAGE + 2048`), the file record, and its upload IDs.
pub const SEND: usize = MESSAGE + 2048 + RECORD + 1024;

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
    pub fn signed_with(&self, k: &(impl SpaceSigner + ?Sized)) -> Result<Vec<u8>> {
        ensure(
            self.author == k.public_key()
                && (1..=MAX_FILES).contains(&self.files.len())
                && self.files.iter().all(File::valid),
        )?;
        let signed = signer::envelope(
            k,
            self.author,
            self.group,
            Purpose::Message,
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
            ]),
        )?;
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
        ensure((1..=MAX_FILES).contains(&entries.len()))?;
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
    /// SHA-256 of a signed file record, as stored beside its message.
    pub fn digest(raw: &[u8]) -> Hash {
        Sha256::digest(raw).into()
    }
}

/// D5 (PENDING #152): `slot(files)` of the message identity,
/// `0x00` with no file record and `0x01 || SHA-256(record)` with one. This is
/// the single place it is defined; #152's identity appends it after
/// `slot(body)`. Until #152 lands, a retry compares the stored record digest
/// directly (`spaces-store`), so the record is verifiable on its own.
pub fn identity_slot(record: Option<&[u8]>) -> Vec<u8> {
    match record {
        None => vec![0],
        Some(raw) => {
            let mut slot = Vec::with_capacity(33);
            slot.push(1);
            slot.extend_from_slice(&MessageFiles::digest(raw));
            slot
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn only_the_author_signs_and_only_between_one_and_thirty_two_files() {
        let k = key(1);
        let (signed, _, _) = message(&k, "hi");
        let with = |files: Vec<File>| MessageFiles::for_message(&signed, files, false).unwrap();
        assert!(with(vec![file("a")]).signed_with(&key(2)).is_err());
        assert!(with(vec![]).signed_with(&k).is_err());
        assert!(with(vec![file("a"); MAX_FILES]).signed_with(&k).is_ok());
        assert!(with(vec![file("a"); MAX_FILES + 1])
            .signed_with(&k)
            .is_err());
    }

    #[test]
    fn the_largest_record_fits_its_cap_and_one_send_frame() {
        let k = key(1);
        let (signed, _, _) = message(&k, &"x".repeat(MESSAGE));
        let big = File {
            name: "n".repeat(MAX_NAME),
            r#type: format!("a/{}", "b".repeat(MAX_TYPE - 2)),
            size: super::super::MAX,
            sha256: [9; 32],
        };
        let record = MessageFiles::for_message(&signed, vec![big; MAX_FILES], false)
            .unwrap()
            .signed_with(&k)
            .unwrap();
        assert!(record.len() <= RECORD);
        assert!(signed.len() + super::super::META + record.len() + MAX_FILES * 18 + 64 <= SEND);
        assert!(SEND <= super::super::FRAME);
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
        assert!(Frame::decode_with(&frame("send", SEND - 64), files).is_ok());
        assert!(Frame::decode(&frame("file.part", CHUNK + 1024)).is_err());
        assert!(Frame::decode(&frame("send", SEND - 64)).is_err());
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
    fn the_identity_slot_is_absent_or_the_record_digest() {
        assert_eq!(identity_slot(None), vec![0]);
        let slot = identity_slot(Some(b"record"));
        assert_eq!(slot[0], 1);
        assert_eq!(&slot[1..], &MessageFiles::digest(b"record"));
    }
}
