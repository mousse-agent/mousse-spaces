//! A message's identity from Stage W (`docs/groups-wire-caps.md`, section 5).
//!
//! Before Stage W a message was its signed record plus at most one v1
//! annotation. From W it may carry more signed records, and a retry must never
//! commit a different set of them silently. The identity hashes every record
//! slot in a fixed order, so adding, dropping or changing any record changes it:
//!
//! `SHA-256(DOMAIN || lead-in digest || slot(annotation) || slot(extension) ||
//! slot(body) || slot(files))`, where `slot(x)` is `0x00` when the record is
//! absent and `0x01 || SHA-256(content of x)` when present ([`identity_slot`]).
//!
//! As for the lead-in digest, the content is the record's signed fields, the
//! record inside its envelope, without the signature: the signature is not
//! part of the identity. Signatures are still verified on admission and read. A journal that keeps only a
//! message's outline signs its records again on a retry, and a platform signer
//! need not sign the same bytes twice the same way ([`record_digest`]).
//!
//! A `send` carries at most one record of each kind. Records from before W keep
//! today's retry rules; this identity applies only to messages that carry at
//! least one of the newer records ([`Records::extended`]).
use super::{Hash, Invalid, Result};
use mousse_net_core::relay_hosted::records::SignedEnvelope;
use sha2::{Digest, Sha256};

/// Domain separator of the identity hash.
pub const DOMAIN: &[u8] = b"mousse-spaces-message-identity-v1";

/// SHA-256 of the record a signed envelope carries, its content without the
/// signature: the digest a slot holds.
pub fn record_digest(signed: &[u8]) -> Result<Hash> {
    let env = SignedEnvelope::decode(signed).map_err(|_| Invalid)?;
    Ok(Sha256::digest(env.record).into())
}

/// One slot of the identity: `0x00` with no record, `0x01 || content digest`
/// with one. Every record kind's slot has this shape; the files record's own
/// `wire::files::identity_slot` gives the same bytes for it.
pub fn identity_slot(record: Option<&[u8]>) -> Result<Vec<u8>> {
    Ok(slot(record.map(record_digest).transpose()?))
}

fn slot(digest: Option<Hash>) -> Vec<u8> {
    match digest {
        None => vec![0],
        Some(d) => [&[1][..], &d].concat(),
    }
}

/// The digests ([`record_digest`]) of the records a message carries besides
/// its signed lead-in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Records {
    /// The v1 annotation (`mousse-spaces-message-meta-v1`).
    pub annotation: Option<Hash>,
    /// The mentions extension (`mousse-spaces-message-mentions-v1`).
    pub extension: Option<Hash>,
    /// The long body record of Stage L (`mousse-spaces-message-body-v1`).
    pub body: Option<Hash>,
    /// Reserved for `mousse-spaces-message-files-v1` (files and reactions,
    /// `docs/groups-files-reactions.md`). Until `files-v1` exists it is always
    /// absent, and a server refuses a `send` that carries it. Reserving the
    /// slot now means files need no second identity version.
    pub files: Option<Hash>,
}

impl Records {
    /// The digests of these signed records, each in its own slot.
    pub fn of(
        annotation: Option<&[u8]>,
        extension: Option<&[u8]>,
        body: Option<&[u8]>,
        files: Option<&[u8]>,
    ) -> Result<Self> {
        let digest = |raw: Option<&[u8]>| raw.map(record_digest).transpose();
        Ok(Self {
            annotation: digest(annotation)?,
            extension: digest(extension)?,
            body: digest(body)?,
            files: digest(files)?,
        })
    }

    /// Whether any record newer than the v1 annotation is present. Only such a
    /// message stores and compares the identity; others keep the legacy rules.
    pub fn extended(&self) -> bool {
        self.extension.is_some() || self.body.is_some() || self.files.is_some()
    }
}

/// The identity of a message whose signed lead-in record has `lead_in` as its
/// SHA-256 digest.
pub fn identity(lead_in: &Hash, records: &Records) -> Hash {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(lead_in);
    for digest in [
        records.annotation,
        records.extension,
        records.body,
        records.files,
    ] {
        h.update(slot(digest));
    }
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(raw: &[u8]) -> Hash {
        Sha256::digest(raw).into()
    }

    fn manual(lead: &Hash, slots: [Option<&[u8]>; 4]) -> Hash {
        let mut bytes = DOMAIN.to_vec();
        bytes.extend_from_slice(lead);
        for slot in slots {
            match slot {
                None => bytes.push(0),
                Some(raw) => {
                    bytes.push(1);
                    bytes.extend_from_slice(&Sha256::digest(raw));
                }
            }
        }
        Sha256::digest(bytes).into()
    }

    #[test]
    fn identity_hashes_each_slot_in_order() {
        let lead = [7; 32];
        let r = Records {
            annotation: Some(d(b"a")),
            extension: Some(d(b"e")),
            body: Some(d(b"b")),
            files: Some(d(b"f")),
        };
        assert_eq!(
            identity(&lead, &r),
            manual(&lead, [Some(b"a"), Some(b"e"), Some(b"b"), Some(b"f")])
        );
        // The same bytes in another slot are another identity.
        let swapped = Records {
            annotation: Some(d(b"e")),
            extension: Some(d(b"a")),
            ..r
        };
        assert_ne!(identity(&lead, &swapped), identity(&lead, &r));
    }

    #[test]
    fn fixed_vectors() {
        let lead = [0; 32];
        assert_eq!(
            hex::encode(identity(&lead, &Records::default())),
            hex::encode(manual(&lead, [None; 4]))
        );
        // Pinned so the encoding can never drift unnoticed.
        assert_eq!(
            hex::encode(identity(&lead, &Records::default())),
            VECTOR_EMPTY
        );
        let r = Records {
            annotation: Some(d(b"meta")),
            extension: Some(d(b"mentions")),
            ..Records::default()
        };
        assert_eq!(hex::encode(identity(&lead, &r)), VECTOR_EXTENDED);
    }

    #[test]
    fn an_empty_files_slot_equals_a_message_without_files() {
        let lead = [3; 32];
        let r = Records {
            annotation: Some(d(b"meta")),
            extension: Some(d(b"mentions")),
            ..Records::default()
        };
        // No files record: the fifth slot is the single byte 0x00.
        assert_eq!(
            identity(&lead, &r),
            manual(&lead, [Some(b"meta"), Some(b"mentions"), None, None])
        );
        assert_ne!(
            identity(&lead, &r),
            identity(
                &lead,
                &Records {
                    files: Some(d(b"")),
                    ..r
                }
            ),
            "an empty files record is still a record"
        );
    }

    #[test]
    fn only_newer_records_make_a_message_extended() {
        assert!(!Records::default().extended());
        assert!(!Records {
            annotation: Some(d(b"a")),
            ..Records::default()
        }
        .extended());
        for r in [
            Records {
                extension: Some(d(b"e")),
                ..Records::default()
            },
            Records {
                body: Some(d(b"b")),
                ..Records::default()
            },
            Records {
                files: Some(d(b"f")),
                ..Records::default()
            },
        ] {
            assert!(r.extended());
        }
    }

    // Computed independently (Python hashlib).
    #[test]
    fn a_slot_holds_the_record_digest_not_the_envelope() {
        use crate::wire::{Message, Meta};
        let key = mousse_net_core::identity::SoftwareKey::from_secret_bytes(&[4; 32]).unwrap();
        let raw = Message {
            group: [1; 16],
            channel: [2; 16],
            id: [3; 16],
            member: [5; 16],
            author: key.public_key(),
            created: 1,
            text: "Hello".into(),
        }
        .signed(&key)
        .unwrap();
        let meta = Meta::for_message(&raw, vec![[6; 16]], None)
            .unwrap()
            .signed_with(&key)
            .unwrap();
        let record = SignedEnvelope::decode(&meta).unwrap().record;
        let r = Records::of(Some(&meta), None, None, None).unwrap();
        assert_eq!(r.annotation, Some(d(&record)));
        assert_ne!(r.annotation, Some(d(&meta)));
        // The lead-in digest is computed the same way.
        assert_eq!(
            record_digest(&raw).unwrap(),
            Message::verify(&raw).unwrap().1
        );
        assert!(Records::of(Some(b"not signed"), None, None, None).is_err());
    }

    #[test]
    fn a_re_signed_record_keeps_its_identity_and_changed_content_does_not() {
        use crate::wire::{Message, Meta};
        use mousse_net_core::identity::SoftwareKey;
        let key = SoftwareKey::from_secret_bytes(&[4; 32]).unwrap();
        let raw = Message {
            group: [1; 16],
            channel: [2; 16],
            id: [3; 16],
            member: [5; 16],
            author: key.public_key(),
            created: 1,
            text: "Hello".into(),
        }
        .signed(&key)
        .unwrap();
        let lead = record_digest(&raw).unwrap();
        let meta = |bot: u8| {
            Meta::for_message(&raw, vec![[bot; 16]], None)
                .unwrap()
                .signed_with(&key)
                .unwrap()
        };
        let original = meta(6);
        // The same record under another signature, as a platform signer
        // gives on a retry.
        let mut env = SignedEnvelope::decode(&original).unwrap();
        let before = env.signature;
        env.signature = key.sign_raw(b"another signature");
        assert_ne!(env.signature, before);
        let re_signed = env.encode();
        assert_ne!(re_signed, original);
        let id = |m: &[u8]| identity(&lead, &Records::of(Some(m), Some(m), None, None).unwrap());
        assert_eq!(id(&re_signed), id(&original));
        assert_eq!(
            identity_slot(Some(&re_signed)).unwrap(),
            identity_slot(Some(&original)).unwrap()
        );
        assert_ne!(id(&meta(7)), id(&original));
        assert_eq!(identity_slot(None).unwrap(), [0]);
        assert_eq!(identity_slot(Some(&original)).unwrap()[0], 1);
    }

    const VECTOR_EMPTY: &str = "dccaf1992213fcd5346f2fedb7f7eb14b9123a617e32d91513f27d4e6c7ae86a";
    const VECTOR_EXTENDED: &str =
        "5978a97acdf0b81f50fc75a1cb3e7c5a1b28b24d767cbf2400e78434dd0c2d41";
}
