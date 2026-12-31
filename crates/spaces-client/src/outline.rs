//! What a journal keeps of a prepared message: everything but its text.
//!
//! The server knows a message by its ID and the digest of its signed record. That record is rebuilt exactly from an
//! outline and the text a retry brings along, and signed again: the signature is not part of the digest. So the server
//! answers a retry with the first receipt, and refuses other text under the same ID once the message committed.
use crate::{decode_record, messages::Post, Draft, Error, Result};
use sha2::{Digest, Sha256};
use spaces_core::{
    wire::{
        bytes, context::Context, count, key, optional_bytes, optional_id, pack, public, text,
        Fields, Message, SpaceSigner, Value::*,
    },
    Id, PublicKey,
};

const KIND: &str = "mousse-spaces-draft-outline-v1";

/// A prepared message without its text.
pub struct Outline {
    server: PublicKey,
    group: Id,
    pub channel: Id,
    pub id: Id,
    member: Id,
    author: PublicKey,
    pub created: u64,
    pub mentions: Vec<Id>,
    bot: Option<Id>,
    /// What it replies to and the people it names, as signed.
    context: Option<Vec<u8>>,
}

/// Whose message it is: only its own author on its own server may rebuild it.
pub(crate) struct Author<'a, K: ?Sized> {
    pub server: PublicKey,
    pub group: Id,
    pub member: Id,
    pub bot: Option<Id>,
    pub key: &'a K,
}

impl Draft {
    /// This message without its text, for a journal. Store it before the first transmission.
    pub fn outline(&self) -> Outline {
        let m = &self.message;
        Outline {
            server: self.server,
            group: m.group,
            channel: m.channel,
            id: m.id,
            member: m.member,
            author: m.author,
            created: m.created,
            mentions: self.mentions(),
            bot: self.meta.as_ref().and_then(|(meta, _)| meta.bot),
            context: self.context.clone(),
        }
    }
}

impl Outline {
    /// The outline of a message an earlier version stored whole ([`Draft::record`]).
    pub fn of_record(record: &[u8]) -> Result<Self> {
        Ok(Draft::open(decode_record(record, crate::RECORD)?)?.outline())
    }

    /// What it replies to and the people it names, if anything.
    pub fn context(&self) -> Result<Option<Context>> {
        let raw = self.context.as_deref();
        Ok(raw.map(Context::read).transpose()?)
    }

    /// The fields and their checksum. A damaged ID would otherwise be sent as a message of its own.
    pub fn encode(&self) -> Vec<u8> {
        let fields = self.fields();
        let sum: [u8; 32] = Sha256::digest(&fields).into();
        pack(vec![(1, bytes(&fields)), (2, bytes(&sum))])
    }

    fn fields(&self) -> Vec<u8> {
        let mut fields = vec![
            (1, text(KIND)),
            (2, key(self.server)),
            (3, bytes(&self.group)),
            (4, bytes(&self.channel)),
            (5, bytes(&self.id)),
            (6, bytes(&self.member)),
            (7, key(self.author)),
            (8, Uint(self.created)),
            (9, Array(self.mentions.iter().map(|id| bytes(id)).collect())),
        ];
        if let Some(bot) = self.bot {
            fields.push((10, bytes(&bot)));
        }
        fields.extend(self.context.as_ref().map(|raw| (11, bytes(raw))));
        pack(fields)
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut sealed = Fields::decode(raw)?;
        let fields = sealed.bytes(1)?;
        let sum: [u8; 32] = sealed.fixed(2)?;
        sealed.finish()?;
        if sum != <[u8; 32]>::from(Sha256::digest(&fields)) {
            return Err(Error::Invalid);
        }
        let mut f = Fields::decode(&fields)?;
        if f.text(1)? != KIND {
            return Err(Error::Invalid);
        }
        let outline = Self {
            server: public(&mut f, 2)?,
            group: f.fixed(3)?,
            channel: f.fixed(4)?,
            id: f.fixed(5)?,
            member: f.fixed(6)?,
            author: public(&mut f, 7)?,
            created: count(&mut f, 8)?,
            mentions: f
                .array(9)?
                .into_iter()
                .map(|id| match id {
                    Bytes(raw) => raw.try_into().map_err(|_| Error::Invalid),
                    _ => Err(Error::Invalid),
                })
                .collect::<Result<_>>()?,
            bot: optional_id(&mut f, 10)?,
            context: optional_bytes(&mut f, 11)?,
        };
        f.finish()?;
        Ok(outline)
    }

    fn is_by<K: SpaceSigner + ?Sized>(&self, by: &Author<'_, K>) -> bool {
        self.server == by.server
            && self.group == by.group
            && self.member == by.member
            && self.author == by.key.public_key()
            && self.bot == by.bot
    }

    /// Whether this verified message is the one prepared here. Its words may
    /// have changed since.
    pub(crate) fn is<K: SpaceSigner + ?Sized>(&self, by: &Author<'_, K>, post: &Post) -> bool {
        let wrote = &post.wrote;
        self.is_by(by)
            && self.id == wrote.message
            && self.channel == post.channel
            && self.member == wrote.member
            && self.author == wrote.author
            && self.created == wrote.created
            && self.bot == wrote.bot
    }

    /// The same message again, from the text the caller still has.
    pub(crate) fn rebuild<K: SpaceSigner + ?Sized>(
        self,
        by: Author<'_, K>,
        text: &str,
    ) -> Result<Draft> {
        if !self.is_by(&by) {
            return Err(Error::Denied);
        }
        let message = Message {
            group: self.group,
            channel: self.channel,
            id: self.id,
            member: self.member,
            author: self.author,
            created: self.created,
            text: text.into(),
        };
        let signed = message.signed_with(by.key)?;
        if let Some(raw) = &self.context {
            // It names the digest of the message, so also its text.
            let digest = Message::verify(&signed)?.1;
            Context::verify(raw, &message, digest).map_err(|_| Error::Conflict)?;
        }
        let draft = Draft::sign(
            self.server,
            message,
            signed,
            self.mentions,
            self.bot,
            by.key,
        )?;
        Ok(Draft {
            context: self.context,
            ..draft
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SoftwareKey;
    use spaces_core::wire::change::Target;

    /// A server takes no such message. If one sent it, it would be a bot's, whoever signed it.
    #[test]
    fn a_message_in_a_bots_name_is_never_a_persons() {
        let device = SoftwareKey::from_secret_bytes(&[3; 32]).unwrap();
        let author = Author {
            server: device.public_key(),
            group: [1; 16],
            member: [2; 16],
            bot: None,
            key: &device,
        };
        let outline = Outline {
            server: author.server,
            group: author.group,
            channel: [4; 16],
            id: [5; 16],
            member: author.member,
            author: device.public_key(),
            created: 6,
            mentions: vec![],
            bot: None,
            context: None,
        };
        let post = |bot| Post {
            channel: outline.channel,
            wrote: Target {
                message: outline.id,
                digest: [0; 32],
                member: outline.member,
                author: outline.author,
                bot,
                created: outline.created,
            },
            seq: 1,
            committed: 6,
            clock: 1,
            parent: None,
            also: false,
            said: Err((outline.member, 7)),
            reactions: vec![],
            replies: None,
            answer: None,
            question: None,
            partial: Default::default(),
        };
        assert!(outline.is(&author, &post(None)));
        assert!(!outline.is(&author, &post(Some([7; 16]))));
    }

    /// A reply sent again after a lost receipt stands where it was written, and
    /// only its own text goes with it.
    #[test]
    fn a_reply_prepared_again_is_the_same_reply() {
        let device = SoftwareKey::from_secret_bytes(&[3; 32]).unwrap();
        let message = Message {
            group: [1; 16],
            channel: [4; 16],
            id: [5; 16],
            member: [2; 16],
            author: device.public_key(),
            created: 6,
            text: "here".into(),
        };
        let signed = message.signed(&device).unwrap();
        let draft = Draft::sign(
            device.public_key(),
            message,
            signed,
            vec![],
            Some([7; 16]),
            &device,
        );
        let draft = draft.unwrap();
        let draft = draft.within(Some([8; 16]), false, vec![], None, &device);
        let draft = draft.unwrap();
        let again = |raw: &[u8], text| {
            let author = Author {
                server: device.public_key(),
                group: [1; 16],
                member: [2; 16],
                bot: Some([7; 16]),
                key: &device,
            };
            Outline::decode(raw).unwrap().rebuild(author, text)
        };
        let kept = draft.outline().encode();
        assert_eq!(again(&kept, "here").unwrap().send_body(), draft.send_body());
        assert!(matches!(again(&kept, "there"), Err(Error::Conflict)));
        let saved = Outline::of_record(&draft.record()).unwrap();
        assert_eq!(saved.encode(), kept);
    }
}
