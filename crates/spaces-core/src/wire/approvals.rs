//! Receipt-backed publication of an approval card (permissions plan §3
//! "The approval card", §7).
//!
//! When the bot's owner allows a card (once, or for today), the owner's
//! device writes an owner-stream entry with an approval effect whose intent is
//! [`Publication::intent`], confirmed by the keeper. The bot then publishes
//! the exact signed reply under one ID with `approval.publish`. The server
//! sends it only if that confirmed entry exists, the conversation is still at
//! the epoch and readers the owner saw, and it has not expired; the keeper
//! commits it as a send first. A lost answer is looked up by the same ID with
//! `approval.lookup`; the same ID is never sent twice.
//!
//! The reply's text is ciphertext under the conversation's epoch key, as for
//! any private reply: the server never sees the words. Files are bound by
//! their digest; carrying file bytes is not supported yet, so only
//! [`NO_FILES`] is accepted.
//!
//! Frames, only when the server echoes [`FEATURE_APPROVALS`] (which needs
//! `owner-stream-v0` and the private gate): `approval.publish`
//! ([`Publication`] → [`Published`]) and `approval.lookup`
//! ([`LookupPublication`] → [`Option<Sent>`](Sent)).
use super::{bytes, count, ensure, pack, Fields, Hash, Invalid, Result, Value};
use crate::Id;
use sha2::{Digest, Sha256};
use Value::*;

pub const FEATURE_APPROVALS: &str = "approvals-v0";
/// A card lives one day from its question; an allowance never outlasts it.
pub const DAY_MS: u64 = 86_400_000;
/// The files digest of a reply without files.
pub const NO_FILES: Hash = [0; 32];
/// Readers of one publication.
pub const MAX_READERS: usize = 4096;

fn digest(domain: &[u8], parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    h.update((domain.len() as u64).to_be_bytes());
    h.update(domain);
    for part in parts {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

/// The repeat field of a Today repeat: a digest of the new request's ID.
pub fn repeat_of(request: &str) -> Hash {
    digest(b"mousse approval repeat v1", &[request.as_bytes()])
}

/// The digest of files as published: each name and its exact bytes, in order.
pub fn files_digest(files: &[(&str, &[u8])]) -> Hash {
    if files.is_empty() {
        return NO_FILES;
    }
    let mut parts: Vec<&[u8]> = Vec::with_capacity(files.len() * 2);
    for (name, data) in files {
        parts.push(name.as_bytes());
        parts.push(data);
    }
    digest(b"mousse approval files v1", &parts)
}

/// `approval.publish`: one allowed reply, exactly as it goes out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Publication {
    /// The message ID, and the only ID it is ever sent under.
    pub id: Id,
    /// The bot's owner, who allowed it.
    pub owner: Id,
    pub bot: Id,
    pub conversation: Id,
    /// The conversation's epoch the reply is sealed under.
    pub epoch: u64,
    /// Member IDs that read it at that epoch, sorted, without repeats.
    pub readers: Vec<Id>,
    /// The signed `Message`: id, conversation, author the bot, member the owner.
    pub signed: Vec<u8>,
    pub files: Hash,
    /// The owner's consent digest recorded at the press.
    pub consent: Hash,
    /// Unix milliseconds: allowed at, and no longer sent from.
    pub issued: u64,
    pub expires: u64,
    /// A Today repeat: [`repeat_of`] the new request.
    pub repeat: Option<Hash>,
}

impl Publication {
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = vec![
            (1, bytes(&self.id)),
            (2, bytes(&self.owner)),
            (3, bytes(&self.bot)),
            (4, bytes(&self.conversation)),
            (5, Uint(self.epoch)),
            (6, Array(self.readers.iter().map(|r| bytes(r)).collect())),
            (7, bytes(&self.signed)),
            (8, bytes(&self.files)),
            (9, bytes(&self.consent)),
            (10, Uint(self.issued)),
            (11, Uint(self.expires)),
        ];
        if let Some(r) = &self.repeat {
            fields.push((12, bytes(r)));
        }
        pack(fields)
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        ensure(raw.len() <= super::FRAME)?;
        let mut f = Fields::decode(raw)?;
        let id = f.fixed(1)?;
        let owner = f.fixed(2)?;
        let bot = f.fixed(3)?;
        let conversation = f.fixed(4)?;
        let epoch = count(&mut f, 5)?;
        let items = f.array(6)?;
        ensure(!items.is_empty() && items.len() <= MAX_READERS)?;
        let mut readers: Vec<Id> = Vec::with_capacity(items.len());
        for item in items {
            let Bytes(raw) = item else {
                return Err(Invalid);
            };
            let id: Id = raw.try_into().map_err(|_| Invalid)?;
            ensure(readers.last().is_none_or(|last| *last < id))?;
            readers.push(id);
        }
        let signed = f.bytes(7)?;
        ensure(!signed.is_empty() && signed.len() <= super::MESSAGE * 2)?;
        let p = Self {
            id,
            owner,
            bot,
            conversation,
            epoch,
            readers,
            signed,
            files: f.fixed(8)?,
            consent: f.fixed(9)?,
            issued: count(&mut f, 10)?,
            expires: count(&mut f, 11)?,
            repeat: match f.optional(12) {
                None => None,
                Some(Bytes(b)) => Some(b.try_into().map_err(|_| Invalid)?),
                Some(_) => return Err(Invalid),
            },
        };
        f.finish()?;
        ensure(p.epoch > 0 && p.issued < p.expires && p.expires - p.issued <= DAY_MS)?;
        ensure(p.readers.binary_search(&p.owner).is_ok())?;
        Ok(p)
    }

    /// The owner-stream intent of the entry that allows exactly this, and the
    /// content the keeper commits for it.
    pub fn intent(&self) -> Hash {
        digest(b"mousse approval publication v1", &[&self.encode()])
    }
}

/// Where a publication went: its place in the conversation and the
/// keeper's receipt for it (`wire::owner::KeeperReceipt::encode`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sent {
    pub seq: u64,
    pub receipt: Vec<u8>,
}

/// What `approval.publish` did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Published {
    /// Sent now, or before under this ID with the same bytes.
    Sent(Sent),
    /// The readers or epoch moved on: nothing sent, and this ID never will
    /// be. The card is void.
    Stale,
    /// The keeper did not confirm it: nothing sent. Retry with the same bytes.
    Unconfirmed,
    /// Past its expiry: nothing sent.
    Expired,
}

impl Published {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Sent(s) => pack(vec![(1, Uint(0)), (2, Uint(s.seq)), (3, bytes(&s.receipt))]),
            Self::Stale => pack(vec![(1, Uint(1))]),
            Self::Unconfirmed => pack(vec![(1, Uint(2))]),
            Self::Expired => pack(vec![(1, Uint(3))]),
        }
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let out = match f.uint(1)? {
            0 => Self::Sent(Sent {
                seq: count(&mut f, 2)?,
                receipt: f.bytes(3)?,
            }),
            1 => Self::Stale,
            2 => Self::Unconfirmed,
            3 => Self::Expired,
            _ => return Err(Invalid),
        };
        f.finish()?;
        Ok(out)
    }
}

/// `approval.lookup`: whether `id` went out, asked by the owner's devices
/// or the owner's bot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LookupPublication {
    pub id: Id,
    pub owner: Id,
}

impl LookupPublication {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, bytes(&self.id)), (2, bytes(&self.owner))])
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let l = Self {
            id: f.fixed(1)?,
            owner: f.fixed(2)?,
        };
        f.finish()?;
        Ok(l)
    }
}

impl Sent {
    /// The `approval.lookup` reply: absent unless it was sent.
    pub fn encode_lookup(sent: &Option<Self>) -> Vec<u8> {
        match sent {
            None => pack(vec![(1, Uint(0))]),
            Some(s) => pack(vec![(1, Uint(1)), (2, Uint(s.seq)), (3, bytes(&s.receipt))]),
        }
    }
    pub fn decode_lookup(raw: &[u8]) -> Result<Option<Self>> {
        let mut f = Fields::decode(raw)?;
        let out = match f.uint(1)? {
            0 => None,
            1 => Some(Self {
                seq: count(&mut f, 2)?,
                receipt: f.bytes(3)?,
            }),
            _ => return Err(Invalid),
        };
        f.finish()?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn publication() -> Publication {
        Publication {
            id: [1; 16],
            owner: [2; 16],
            bot: [3; 16],
            conversation: [4; 16],
            epoch: 2,
            readers: vec![[2; 16], [5; 16]],
            signed: vec![9; 40],
            files: NO_FILES,
            consent: [6; 32],
            issued: 1_000,
            expires: 1_000 + DAY_MS,
            repeat: None,
        }
    }

    #[test]
    fn frames_read_back_and_the_intent_binds_every_field() {
        let p = publication();
        assert_eq!(Publication::decode(&p.encode()).unwrap(), p);
        let mut repeat = p.clone();
        repeat.repeat = Some(repeat_of("request-2"));
        assert_eq!(Publication::decode(&repeat.encode()).unwrap(), repeat);
        // Any change of words, readers, epoch or expiry is another intent.
        let changes: [fn(&mut Publication); 5] = [
            |p: &mut Publication| p.signed[0] = 8,
            |p: &mut Publication| p.readers.push([7; 16]),
            |p: &mut Publication| p.epoch = 3,
            |p: &mut Publication| p.expires -= 1,
            |p: &mut Publication| p.repeat = Some([1; 32]),
        ];
        for change in changes {
            let mut other = p.clone();
            change(&mut other);
            assert_ne!(other.intent(), p.intent());
        }
        // Unsorted readers, an owner who does not read it, or over a day.
        let mut bad = p.clone();
        bad.readers = vec![[5; 16], [2; 16]];
        assert!(Publication::decode(&bad.encode()).is_err());
        let mut bad = p.clone();
        bad.readers = vec![[5; 16]];
        assert!(Publication::decode(&bad.encode()).is_err());
        let mut bad = p;
        bad.expires = bad.issued + DAY_MS + 1;
        assert!(Publication::decode(&bad.encode()).is_err());
        for out in [
            Published::Sent(Sent {
                seq: 4,
                receipt: vec![1, 2],
            }),
            Published::Stale,
            Published::Unconfirmed,
            Published::Expired,
        ] {
            assert_eq!(Published::decode(&out.encode()).unwrap(), out);
        }
        assert_eq!(
            Sent::decode_lookup(&Sent::encode_lookup(&None)).unwrap(),
            None
        );
        assert_ne!(
            files_digest(&[("a.txt", b"1")]),
            files_digest(&[("a.txt", b"2")])
        );
        assert_eq!(files_digest(&[]), NO_FILES);
    }
}
