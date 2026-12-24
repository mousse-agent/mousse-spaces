//! What a journal keeps of a prepared message: everything but its text.
//!
//! The server knows a message by its ID and the digest of its signed record. That record is rebuilt exactly from an
//! outline and the text a retry brings along, and signed again: the signature is not part of the digest. So the server
//! answers a retry with the first receipt, and refuses other text under the same ID once the message committed.
use crate::{decode_record, Draft, Error, Result};
use sha2::{Digest, Sha256};
use spaces_core::{
    wire::{
        bytes, count, key, optional_id, pack, public, text, Fields, Message, Meta, SpaceSigner,
        Value::*,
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
    created: u64,
    pub mentions: Vec<Id>,
    bot: Option<Id>,
}

/// Who rebuilds a message: only its own author on its own server may.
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
            mentions: self.mentions().to_vec(),
            bot: self.meta.as_ref().and_then(|(meta, _)| meta.bot),
        }
    }
}

impl Outline {
    /// The outline of a message an earlier version stored whole ([`Draft::record`]).
    pub fn of_record(record: &[u8]) -> Result<Self> {
        let (server, signed, meta) = decode_record(record, crate::RECORD)?;
        Ok(Draft::open(server, signed, meta)?.outline())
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
        };
        f.finish()?;
        Ok(outline)
    }

    /// The same message again, from the text the caller still has.
    pub(crate) fn rebuild<K: SpaceSigner + ?Sized>(
        self,
        by: Author<'_, K>,
        text: &str,
    ) -> Result<Draft> {
        if self.server != by.server
            || self.group != by.group
            || self.member != by.member
            || self.author != by.key.public_key()
            || self.bot != by.bot
        {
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
        let meta = if self.mentions.is_empty() && self.bot.is_none() {
            None
        } else {
            let meta = Meta::for_message(&signed, self.mentions, self.bot)?;
            let raw = meta.signed_with(by.key)?;
            Some((meta, raw))
        };
        Ok(Draft {
            server: self.server,
            message,
            signed,
            meta,
        })
    }
}
