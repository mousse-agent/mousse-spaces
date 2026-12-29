//! The mentions extension of Stage W (`docs/groups-wire-caps.md`, section 4,
//! rule 4): `mousse-spaces-message-mentions-v1`.
//!
//! The v1 annotation keeps the bot ID and at most [`super::legacy::MENTIONS`]
//! mentions, so every older reader still verifies it and shows authorship.
//! Mentions beyond those go in this separate record, signed by the message's
//! author and bound to the message digest and to the annotation record's
//! digest. Its mentions are strictly increasing, not empty, and disjoint from
//! the annotation's. It travels only to connections that declared
//! [`super::FEATURE_UNBOUNDED`]; a bot is invoked once per message, however
//! many records name it.
use super::identity::record_digest;
use super::{ensure, key, pack, public, read_ids, signer, text, Hash, Message, Meta, Purpose};
use super::{Fields, Invalid, Result, SpaceSigner};
use crate::{Id, PublicKey};
use mousse_net_core::{cbor::Value::Uint, relay_hosted::records::SignedEnvelope};

const DOMAIN: &str = "mousse-spaces-message-mentions-v1";

#[derive(Clone, Debug, PartialEq)]
pub struct Mentions {
    pub group: Id,
    pub channel: Id,
    pub message: Id,
    /// SHA-256 of the message record.
    pub digest: Hash,
    /// SHA-256 of the record of the v1 annotation this extends, without its
    /// signature, as [`Meta::digest`] names the message's record.
    pub annotation: Hash,
    pub author: PublicKey,
    /// Bots mentioned beyond the annotation's, strictly increasing.
    pub mentions: Vec<Id>,
}

impl Mentions {
    /// Extend a signed message and its signed annotation with `mentions`.
    pub fn for_message(signed: &[u8], annotation: &[u8], mentions: Vec<Id>) -> Result<Self> {
        let (m, digest) = Message::verify(signed)?;
        Ok(Self {
            group: m.group,
            channel: m.channel,
            message: m.id,
            digest,
            annotation: record_digest(annotation)?,
            author: m.author,
            mentions,
        })
    }

    pub fn signed_with(&self, k: &(impl SpaceSigner + ?Sized)) -> Result<Vec<u8>> {
        ensure(
            self.author == k.public_key()
                && !self.mentions.is_empty()
                && self.mentions.windows(2).all(|w| w[0] < w[1]),
        )?;
        let fields = vec![
            (1, text(DOMAIN)),
            (2, Uint(1)),
            (3, super::bytes(&self.group)),
            (4, super::bytes(&self.channel)),
            (5, super::bytes(&self.message)),
            (6, super::bytes(&self.digest)),
            (7, super::bytes(&self.annotation)),
            (8, key(self.author)),
            (9, crate::ids(&self.mentions)),
        ];
        signer::envelope(k, self.author, self.group, Purpose::Message, pack(fields))
    }

    /// Verify an extension against its message and the annotation it extends
    /// (`annotation` is the signed annotation, `meta` its verified content).
    pub fn verify(
        raw: &[u8],
        message: &Message,
        digest: Hash,
        annotation: &[u8],
        meta: &Meta,
    ) -> Result<Self> {
        let env = SignedEnvelope::decode(raw).map_err(|_| Invalid)?;
        let mut f = Fields::decode(&env.record)?;
        ensure(f.text(1)? == DOMAIN && f.uint(2)? == 1)?;
        let ext = Self {
            group: f.fixed(3)?,
            channel: f.fixed(4)?,
            message: f.fixed(5)?,
            digest: f.fixed(6)?,
            annotation: f.fixed(7)?,
            author: public(&mut f, 8)?,
            mentions: read_ids(&mut f, 9, usize::MAX)?,
        };
        f.finish()?;
        let annotation = record_digest(annotation)?;
        ensure(
            ext.group == message.group
                && ext.channel == message.channel
                && ext.message == message.id
                && ext.digest == digest
                && ext.annotation == annotation
                && ext.author == message.author
                && !ext.mentions.is_empty()
                && ext
                    .mentions
                    .iter()
                    .all(|id| meta.mentions.binary_search(id).is_err())
                && env.verify(&ext.author).is_ok(),
        )?;
        Ok(ext)
    }
}

/// One message's mentions: the annotation's and the extension's together,
/// strictly increasing with no duplicates.
pub fn merged(meta: &Meta, extension: Option<&Mentions>) -> Vec<Id> {
    let mut all = meta.mentions.clone();
    if let Some(ext) = extension {
        all.extend_from_slice(&ext.mentions);
        all.sort_unstable();
        all.dedup();
    }
    all
}

/// Split sorted, distinct mentions between the annotation (the first
/// [`super::legacy::MENTIONS`]) and the extension (the rest, if any).
pub fn split(mut mentions: Vec<Id>) -> (Vec<Id>, Vec<Id>) {
    mentions.sort_unstable();
    mentions.dedup();
    let rest = mentions.split_off(mentions.len().min(super::legacy::MENTIONS));
    (mentions, rest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::identity::SoftwareKey;

    fn ids(n: u8) -> Vec<Id> {
        (1..=n).map(|i| [i; 16]).collect()
    }

    struct Signed {
        key: SoftwareKey,
        raw: Vec<u8>,
        message: Message,
        digest: Hash,
        annotation: Vec<u8>,
        meta: Meta,
    }

    fn signed(mentions: Vec<Id>) -> Signed {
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
        let (message, digest) = Message::verify(&raw).unwrap();
        let annotation = Meta::for_message(&raw, mentions, None)
            .unwrap()
            .signed_with(&key)
            .unwrap();
        let meta = Meta::verify(&annotation, &message, digest).unwrap();
        Signed {
            key,
            raw,
            message,
            digest,
            annotation,
            meta,
        }
    }

    impl Signed {
        fn extension(&self, mentions: Vec<Id>) -> Vec<u8> {
            Mentions::for_message(&self.raw, &self.annotation, mentions)
                .unwrap()
                .signed_with(&self.key)
                .unwrap()
        }
        fn verify(&self, ext: &[u8]) -> Result<Mentions> {
            Mentions::verify(
                ext,
                &self.message,
                self.digest,
                &self.annotation,
                &self.meta,
            )
        }
    }

    #[test]
    fn forty_mentions_split_into_an_annotation_and_an_extension_and_merge_back() {
        let (head, rest) = split(ids(40));
        assert_eq!((head.len(), rest.len()), (32, 8));
        let s = signed(head);
        let ext = s.verify(&s.extension(rest)).unwrap();
        assert_eq!(merged(&s.meta, Some(&ext)), ids(40));
        assert_eq!(merged(&s.meta, None), ids(32));
        assert_eq!(split(ids(5)), (ids(5), vec![]));
    }

    #[test]
    fn an_extension_must_match_its_message_and_annotation() {
        let s = signed(ids(32));
        let rest: Vec<Id> = (33..=40).map(|i| [i; 16]).collect();
        let ext = s.extension(rest.clone());
        assert!(s.verify(&ext).is_ok());
        // Another annotation, another message, another digest.
        let other = signed(ids(31));
        assert!(Mentions::verify(&ext, &s.message, s.digest, &other.annotation, &s.meta).is_err());
        assert!(Mentions::verify(&ext, &s.message, [0; 32], &s.annotation, &s.meta).is_err());
        let moved = Message {
            id: [9; 16],
            text: s.message.text.clone(),
            ..s.message
        };
        assert!(Mentions::verify(&ext, &moved, s.digest, &s.annotation, &s.meta).is_err());
        // Signed by someone else.
        let stranger = SoftwareKey::from_secret_bytes(&[8; 32]).unwrap();
        let forged = Mentions {
            author: stranger.public_key(),
            ..Mentions::for_message(&s.raw, &s.annotation, rest).unwrap()
        }
        .signed_with(&stranger)
        .unwrap();
        assert!(s.verify(&forged).is_err());
    }

    #[test]
    fn an_extension_is_not_empty_sorted_and_disjoint_from_the_annotation() {
        let s = signed(ids(32));
        let ext = |m: Vec<Id>| Mentions::for_message(&s.raw, &s.annotation, m).unwrap();
        assert!(ext(vec![]).signed_with(&s.key).is_err());
        assert!(ext(vec![[40; 16], [33; 16]]).signed_with(&s.key).is_err());
        assert!(ext(vec![[33; 16], [33; 16]]).signed_with(&s.key).is_err());
        // A mention in both records.
        let both = s.extension(vec![[32; 16], [33; 16]]);
        assert!(s.verify(&both).is_err());
    }
}
