//! A change of a message, `mousse-spaces-change-v1`: the newest signed state
//! of one thing about it. Its words, that it is removed, or the answer chosen
//! under it. Later things (a pin, work, a vote) are further classes.
//!
//! The header is signed. What it says in words, its body, travels beside it
//! and is bound by length and SHA-256. The target is named with everything
//! that identifies it, so a changed message needs none of its first words:
//! its files, annotation and context are checked against the target's author,
//! ID and digest ([`Change::message`]).
//!
//! A version of the words, or of a choice, is the ID of the change that made
//! it, `None` for the words a message was sent with.
use super::context::{optional_ids, Everyone};
use super::{bytes, count, ensure, key, optional_id, pack, public, signer, text, Fields, Hash};
use super::{Invalid, Message, Purpose, Result, SpaceSigner, MAX};
use crate::{Id, PublicKey};
use mousse_net_core::{cbor::Value::Uint, relay_hosted::records::SignedEnvelope};
use sha2::{Digest, Sha256};

const DOMAIN: &str = "mousse-spaces-change-v1";

/// The message a change is about.
#[derive(Clone, Debug, PartialEq)]
pub struct Target {
    pub message: Id,
    /// SHA-256 of its first signed record.
    pub digest: Hash,
    pub member: Id,
    /// The key that signed it, and the records beside it.
    pub author: PublicKey,
    /// The bot that wrote it; `member` is then its owner.
    pub bot: Option<Id>,
    pub created: u64,
}

impl Target {
    pub fn of(message: &Message, digest: Hash, bot: Option<Id>) -> Self {
        Self {
            message: message.id,
            digest,
            member: message.member,
            author: message.author,
            bot,
            created: message.created,
        }
    }
}

/// Another message with the version of its words the author had on screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reference {
    pub message: Id,
    pub version: Option<Id>,
}

/// What a message says now, without the text itself.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Words {
    /// The version these words replace.
    pub seen: Option<Id>,
    /// Bots the words still name, strictly increasing. Never starts one.
    pub bots: Vec<Id>,
    /// Members the words name, strictly increasing.
    pub people: Vec<Id>,
    pub everyone: Option<Everyone>,
    pub length: u64,
    pub sha256: Hash,
}

impl Words {
    /// Bind the text.
    pub fn of(mut self, text: &str) -> Self {
        self.length = text.len() as u64;
        self.sha256 = Sha256::digest(text).into();
        self
    }
    /// The text a reader got, if it is the one that was signed.
    pub fn check(&self, body: &[u8]) -> Result<String> {
        ensure(
            body.len() as u64 == self.length && Hash::from(Sha256::digest(body)) == self.sha256,
        )?;
        Ok(std::str::from_utf8(body).map_err(|_| Invalid)?.to_owned())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum State {
    Words(Words),
    /// Final.
    Removed,
    Answer {
        /// The choice this one replaces.
        seen: Option<Id>,
        /// The chosen reply, or `None` when the choice is taken back.
        reply: Option<Reference>,
    },
}

impl State {
    /// Its class on the wire and in the store.
    pub fn class(&self) -> u64 {
        match self {
            Self::Words(_) => 1,
            Self::Removed => 2,
            Self::Answer { .. } => 3,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Change {
    pub group: Id,
    pub channel: Id,
    pub id: Id,
    /// Who changes it, and the device that signs.
    pub member: Id,
    pub device: PublicKey,
    pub created: u64,
    pub target: Target,
    pub state: State,
}

impl Change {
    fn check(&self) -> Result<()> {
        let sorted = |ids: &[Id]| ids.windows(2).all(|w| w[0] < w[1]);
        ensure(
            self.created <= MAX
                && self.target.created <= MAX
                && match &self.state {
                    State::Words(w) => w.length <= MAX && sorted(&w.bots) && sorted(&w.people),
                    State::Removed => true,
                    State::Answer { reply, .. } => {
                        reply.is_none_or(|r| r.message != self.target.message)
                    }
                },
        )
    }

    pub fn signed_with(&self, k: &(impl SpaceSigner + ?Sized)) -> Result<Vec<u8>> {
        self.check()?;
        ensure(self.device == k.public_key())?;
        let id = |n: u64, id: Option<Id>| id.map(|id| (n, bytes(&id)));
        let mut fields = vec![
            (1, text(DOMAIN)),
            (2, Uint(1)),
            (3, bytes(&self.group)),
            (4, bytes(&self.channel)),
            (5, bytes(&self.id)),
            (6, Uint(self.state.class())),
            (7, bytes(&self.member)),
            (8, key(self.device)),
            (9, Uint(self.created)),
            (10, bytes(&self.target.message)),
            (11, bytes(&self.target.digest)),
            (12, bytes(&self.target.member)),
            (13, key(self.target.author)),
            (15, Uint(self.target.created)),
        ];
        fields.extend(id(14, self.target.bot));
        match &self.state {
            State::Words(w) => {
                fields.extend(id(16, w.seen));
                for (n, ids) in [(19, &w.bots), (20, &w.people)] {
                    if !ids.is_empty() {
                        fields.push((n, crate::ids(ids)));
                    }
                }
                fields.extend(w.everyone.map(|e| e.field(21)));
                fields.push((22, Uint(w.length)));
                fields.push((23, bytes(&w.sha256)));
            }
            State::Removed => {}
            State::Answer { seen, reply } => {
                fields.extend(id(16, *seen));
                fields.extend(id(17, reply.map(|r| r.message)));
                fields.extend(id(18, reply.and_then(|r| r.version)));
            }
        }
        signer::envelope(k, self.device, self.group, Purpose::Message, pack(fields))
    }

    /// Verify a change by the key it names, with the digest of its record.
    /// Whether that key is a device of `member`, and may do this, is the
    /// server's to decide, once.
    pub fn verify(raw: &[u8]) -> Result<(Self, Hash)> {
        let env = SignedEnvelope::decode(raw).map_err(|_| Invalid)?;
        let mut f = Fields::decode(&env.record)?;
        ensure(f.text(1)? == DOMAIN && f.uint(2)? == 1)?;
        let state = match f.uint(6)? {
            1 => State::Words(Words {
                seen: optional_id(&mut f, 16)?,
                bots: optional_ids(&mut f, 19)?,
                people: optional_ids(&mut f, 20)?,
                everyone: Everyone::read(&mut f, 21)?,
                length: count(&mut f, 22)?,
                sha256: f.fixed(23)?,
            }),
            2 => State::Removed,
            3 => {
                let seen = optional_id(&mut f, 16)?;
                let message = optional_id(&mut f, 17)?;
                let version = optional_id(&mut f, 18)?;
                ensure(message.is_some() || version.is_none())?;
                let reply = message.map(|message| Reference { message, version });
                State::Answer { seen, reply }
            }
            _ => return Err(Invalid),
        };
        let change = Self {
            group: f.fixed(3)?,
            channel: f.fixed(4)?,
            id: f.fixed(5)?,
            member: f.fixed(7)?,
            device: public(&mut f, 8)?,
            created: count(&mut f, 9)?,
            target: Target {
                message: f.fixed(10)?,
                digest: f.fixed(11)?,
                member: f.fixed(12)?,
                author: public(&mut f, 13)?,
                bot: optional_id(&mut f, 14)?,
                created: count(&mut f, 15)?,
            },
            state,
        };
        f.finish()?;
        change.check()?;
        ensure(env.verify(&change.device).is_ok())?;
        Ok((change, Sha256::digest(&env.record).into()))
    }

    /// The target as a message with `text` as its words: what the records
    /// beside it are verified against, with [`Target::digest`].
    pub fn message(&self, text: String) -> Message {
        Message {
            group: self.group,
            channel: self.channel,
            id: self.target.message,
            member: self.target.member,
            author: self.target.author,
            created: self.target.created,
            text,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{context::Context, Meta};
    use mousse_net_core::identity::SoftwareKey;

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    /// A message by device 4, and a change of it by device 9.
    fn change(state: State) -> (Vec<u8>, Change) {
        let raw = Message {
            group: [1; 16],
            channel: [2; 16],
            id: [3; 16],
            member: [5; 16],
            author: key(4).public_key(),
            created: 7,
            text: "Which poster?".into(),
        }
        .signed(&key(4))
        .unwrap();
        let (m, digest) = Message::verify(&raw).unwrap();
        let change = Change {
            group: m.group,
            channel: m.channel,
            id: [30; 16],
            member: m.member,
            device: key(9).public_key(),
            created: 8,
            target: Target::of(&m, digest, None),
            state,
        };
        (raw, change)
    }

    fn words(text: &str) -> State {
        State::Words(
            Words {
                seen: Some([29; 16]),
                bots: vec![[6; 16]],
                people: vec![[7; 16], [8; 16]],
                everyone: Some(Everyone::Channel),
                ..Words::default()
            }
            .of(text),
        )
    }

    #[test]
    fn every_class_reads_back_and_a_changed_byte_does_not() {
        let answer = |reply| State::Answer { seen: None, reply };
        let reply = Reference {
            message: [10; 16],
            version: Some([11; 16]),
        };
        for state in [
            words("Which poster on Friday?"),
            State::Removed,
            answer(Some(reply)),
            answer(Some(Reference {
                version: None,
                ..reply
            })),
            answer(None),
        ] {
            let (_, change) = change(state);
            let mut signed = change.signed_with(&key(9)).unwrap();
            assert_eq!(Change::verify(&signed).unwrap().0, change);
            assert!(change.signed_with(&key(4)).is_err());
            let at = signed.len() / 2;
            signed[at] ^= 1;
            assert!(Change::verify(&signed).is_err());
        }
        // A question can't be its own answer.
        let own = Reference {
            message: [3; 16],
            version: None,
        };
        assert!(change(answer(Some(own))).1.signed_with(&key(9)).is_err());
    }

    /// The words that arrive must be the ones that were signed, and what
    /// stands beside the message is verified without its first words.
    #[test]
    fn an_edited_message_is_verified_without_its_first_words() {
        let (raw, change) = change(words("Which poster on Friday?"));
        let State::Words(w) = &change.state else {
            unreachable!()
        };
        assert!(w.check(b"Which poster?").is_err());
        let now = change.message(w.check(b"Which poster on Friday?").unwrap());
        let meta = Meta::for_message(&raw, vec![[6; 16]], None)
            .unwrap()
            .signed_with(&key(4))
            .unwrap();
        Meta::verify(&meta, &now, change.target.digest).unwrap();
        let mut context = Context::for_message(&raw).unwrap();
        context.parent = Some([8; 16]);
        let context = context.signed_with(&key(4)).unwrap();
        Context::verify(&context, &now, change.target.digest).unwrap();
    }
}
