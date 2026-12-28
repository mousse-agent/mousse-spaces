//! Private conversations under a channel message (stage 4 draft), for
//! servers that echo [`super::FEATURE_PRIVATE`].
//!
//! The server never sees plaintext: `first` and `signed` are signed messages
//! whose text is ciphertext, and `record` is an encoded key record. Both are
//! opaque here; the store and the seal check them.
//!
//! Every request and reply refuses unknown fields.
use super::{count, ensure, pack, read_ids, sorted_ids, Fields, Invalid, Result, Value};
use crate::rights::MAX_NAMED;
use crate::Id;
use Value::*;

/// People or bots named in one conversation.
pub const MAX_PEOPLE: usize = MAX_NAMED;

fn id(i: &Id) -> Value {
    Bytes(i.to_vec())
}

fn blob(f: &mut Fields, n: u64) -> Result<Vec<u8>> {
    let b = f.bytes(n)?;
    ensure(!b.is_empty())?;
    Ok(b)
}

fn items(f: &mut Fields, n: u64) -> Result<Vec<Fields>> {
    f.array(n)?
        .into_iter()
        .map(|v| Fields::from_value(v).map_err(|_| Invalid))
        .collect()
}

/// `private.list` field 1: the channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List {
    pub channel: Id,
}

impl List {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, id(&self.channel))])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let channel = f.fixed(1)?;
        f.finish()?;
        Ok(Self { channel })
    }
}

/// `private.start`: 1 id, 2 channel, 3 under, 4 with (sorted), 5 bots
/// (sorted), 6 first (signed message), 7 record (key record, epoch 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Start {
    pub id: Id,
    pub channel: Id,
    pub under: Id,
    pub with: Vec<Id>,
    pub bots: Vec<Id>,
    pub first: Vec<u8>,
    pub record: Vec<u8>,
}

impl Start {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            (1, id(&self.id)),
            (2, id(&self.channel)),
            (3, id(&self.under)),
            (4, sorted_ids(&self.with)),
            (5, sorted_ids(&self.bots)),
            (6, Bytes(self.first.clone())),
            (7, Bytes(self.record.clone())),
        ])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let s = Self {
            id: f.fixed(1)?,
            channel: f.fixed(2)?,
            under: f.fixed(3)?,
            with: read_ids(&mut f, 4, MAX_PEOPLE)?,
            bots: read_ids(&mut f, 5, MAX_PEOPLE)?,
            first: blob(&mut f, 6)?,
            record: blob(&mut f, 7)?,
        };
        f.finish()?;
        Ok(s)
    }
}

/// `private.send`: 1 id, 2 epoch, 3 signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Send {
    pub id: Id,
    pub epoch: u64,
    pub signed: Vec<u8>,
}

impl Send {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            (1, id(&self.id)),
            (2, Uint(self.epoch)),
            (3, Bytes(self.signed.clone())),
        ])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let s = Self {
            id: f.fixed(1)?,
            epoch: epoch(&mut f, 2)?,
            signed: blob(&mut f, 3)?,
        };
        f.finish()?;
        Ok(s)
    }
}

fn epoch(f: &mut Fields, n: u64) -> Result<u64> {
    let e = count(f, n)?;
    ensure(e >= 1)?;
    Ok(e)
}

/// `private.open`: 1 id, 2 after (0 for the start).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Open {
    pub id: Id,
    pub after: u64,
}

impl Open {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, id(&self.id)), (2, Uint(self.after))])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let s = Self {
            id: f.fixed(1)?,
            after: count(&mut f, 2)?,
        };
        f.finish()?;
        Ok(s)
    }
}

/// `private.add` and `private.remove`: 1 id, 2 member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub id: Id,
    pub member: Id,
}

impl Change {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, id(&self.id)), (2, id(&self.member))])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let s = Self {
            id: f.fixed(1)?,
            member: f.fixed(2)?,
        };
        f.finish()?;
        Ok(s)
    }
}

/// `private.rekey`: 1 id, 2 epoch, 3 record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rekey {
    pub id: Id,
    pub epoch: u64,
    pub record: Vec<u8>,
}

impl Rekey {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            (1, id(&self.id)),
            (2, Uint(self.epoch)),
            (3, Bytes(self.record.clone())),
        ])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let s = Self {
            id: f.fixed(1)?,
            epoch: epoch(&mut f, 2)?,
            record: blob(&mut f, 3)?,
        };
        f.finish()?;
        Ok(s)
    }
}

/// Who wrote a reply: 1 member, 2 bot (absent for a person).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Replier {
    pub member: Id,
    pub bot: Option<Id>,
}

/// One conversation as one reader sees it: 1 id, 2 channel, 3 under,
/// 4 count, 5 repliers, 6 reads from, 7 readers (sorted), 8 bots (sorted),
/// 9 epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conversation {
    pub id: Id,
    pub channel: Id,
    pub under: Id,
    /// Replies this reader can read.
    pub count: u64,
    /// Authors of those replies, in the order of their first one, without repeats.
    pub repliers: Vec<Replier>,
    pub reads_from: u64,
    pub readers: Vec<Id>,
    pub bots: Vec<Id>,
    /// The current key epoch; a send names it.
    pub epoch: u64,
}

impl Conversation {
    fn value(&self) -> Value {
        let repliers = self
            .repliers
            .iter()
            .map(|r| {
                let mut m = vec![(1, id(&r.member))];
                if let Some(bot) = &r.bot {
                    m.push((2, id(bot)));
                }
                Map(m)
            })
            .collect();
        Map(vec![
            (1, id(&self.id)),
            (2, id(&self.channel)),
            (3, id(&self.under)),
            (4, Uint(self.count)),
            (5, Array(repliers)),
            (6, Uint(self.reads_from)),
            (7, sorted_ids(&self.readers)),
            (8, sorted_ids(&self.bots)),
            (9, Uint(self.epoch)),
        ])
    }

    fn read(mut f: Fields) -> Result<Self> {
        let id = f.fixed(1)?;
        let channel = f.fixed(2)?;
        let under = f.fixed(3)?;
        let count = count(&mut f, 4)?;
        let listed = items(&mut f, 5)?;
        ensure(listed.len() <= 2 * MAX_PEOPLE)?;
        let mut repliers: Vec<Replier> = Vec::with_capacity(listed.len());
        for mut r in listed {
            let replier = Replier {
                member: r.fixed(1)?,
                bot: super::optional_id(&mut r, 2)?,
            };
            r.finish()?;
            ensure(!repliers.contains(&replier))?;
            repliers.push(replier);
        }
        let c = Self {
            id,
            channel,
            under,
            count,
            repliers,
            reads_from: count_from(&mut f, 6)?,
            readers: read_ids(&mut f, 7, MAX_PEOPLE)?,
            bots: read_ids(&mut f, 8, MAX_PEOPLE)?,
            epoch: epoch(&mut f, 9)?,
        };
        f.finish()?;
        Ok(c)
    }
}

fn count_from(f: &mut Fields, n: u64) -> Result<u64> {
    let v = count(f, n)?;
    ensure(v >= 1)?;
    Ok(v)
}

/// The `private.list` reply: 1 conversations, ordered by ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub conversations: Vec<Conversation>,
}

impl Listed {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(
            1,
            Array(self.conversations.iter().map(Conversation::value).collect()),
        )])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let mut conversations: Vec<Conversation> = Vec::new();
        for c in items(&mut f, 1)? {
            let c = Conversation::read(c)?;
            ensure(conversations.last().is_none_or(|last| last.id < c.id))?;
            conversations.push(c);
        }
        f.finish()?;
        Ok(Self { conversations })
    }
}

/// The `private.start` and `private.send` reply: 1 seq of the stored reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sent {
    pub seq: u64,
}

impl Sent {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, Uint(self.seq))])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let seq = count_from(&mut f, 1)?;
        f.finish()?;
        Ok(Self { seq })
    }
}

/// The `private.add` and `private.remove` reply: 1 the new epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Changed {
    pub epoch: u64,
}

impl Changed {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, Uint(self.epoch))])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let epoch = epoch(&mut f, 1)?;
        f.finish()?;
        Ok(Self { epoch })
    }
}

/// The `private.rekey` reply carries no fields.
pub fn rekeyed() -> Vec<u8> {
    pack(vec![])
}

/// Check a `private.rekey` reply.
pub fn read_rekeyed(body: &[u8]) -> Result<()> {
    Fields::decode(body)?.finish()?;
    Ok(())
}

/// A stored reply: 1 seq, 2 signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub seq: u64,
    pub signed: Vec<u8>,
}

/// A key record a reader may use: 1 epoch, 2 record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    pub epoch: u64,
    pub record: Vec<u8>,
}

/// The `private.open` reply: 1 entries (ascending seq), 2 keys (ascending
/// epoch), 3 more (1 when entries were cut to fit one frame; ask again
/// after the last seq).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    pub entries: Vec<Entry>,
    pub keys: Vec<Key>,
    pub more: bool,
}

impl Opened {
    pub fn encode(&self) -> Vec<u8> {
        let entries = self
            .entries
            .iter()
            .map(|e| Map(vec![(1, Uint(e.seq)), (2, Bytes(e.signed.clone()))]))
            .collect();
        let keys = self
            .keys
            .iter()
            .map(|k| Map(vec![(1, Uint(k.epoch)), (2, Bytes(k.record.clone()))]))
            .collect();
        let mut fields = vec![(1, Array(entries)), (2, Array(keys))];
        if self.more {
            fields.push((3, Uint(1)));
        }
        pack(fields)
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let mut entries: Vec<Entry> = Vec::new();
        for mut e in items(&mut f, 1)? {
            let entry = Entry {
                seq: count_from(&mut e, 1)?,
                signed: blob(&mut e, 2)?,
            };
            e.finish()?;
            ensure(entries.last().is_none_or(|last| last.seq < entry.seq))?;
            entries.push(entry);
        }
        let mut keys: Vec<Key> = Vec::new();
        for mut k in items(&mut f, 2)? {
            let key = Key {
                epoch: epoch(&mut k, 1)?,
                record: blob(&mut k, 2)?,
            };
            k.finish()?;
            ensure(keys.last().is_none_or(|last| last.epoch < key.epoch))?;
            keys.push(key);
        }
        let more = match f.optional(3) {
            None => false,
            Some(Uint(1)) => true,
            Some(_) => return Err(Invalid),
        };
        ensure(!more || !entries.is_empty())?;
        f.finish()?;
        Ok(Self {
            entries,
            keys,
            more,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conversation(id: u8) -> Conversation {
        Conversation {
            id: [id; 16],
            channel: [2; 16],
            under: [3; 16],
            count: 2,
            repliers: vec![
                Replier {
                    member: [4; 16],
                    bot: None,
                },
                Replier {
                    member: [4; 16],
                    bot: Some([5; 16]),
                },
            ],
            reads_from: 1,
            readers: vec![[4; 16], [6; 16]],
            bots: vec![[5; 16]],
            epoch: 3,
        }
    }

    #[test]
    fn requests_read_back() {
        let list = List { channel: [1; 16] };
        assert_eq!(List::decode(&list.encode()).unwrap(), list);
        let start = Start {
            id: [1; 16],
            channel: [2; 16],
            under: [3; 16],
            with: vec![[6; 16], [4; 16]],
            bots: vec![[5; 16]],
            first: vec![1, 2],
            record: vec![3],
        };
        let back = Start::decode(&start.encode()).unwrap();
        // People are sent sorted.
        assert_eq!(back.with, vec![[4; 16], [6; 16]]);
        assert_eq!(back.record, start.record);
        let send = Send {
            id: [1; 16],
            epoch: 2,
            signed: vec![9],
        };
        assert_eq!(Send::decode(&send.encode()).unwrap(), send);
        let open = Open {
            id: [1; 16],
            after: 0,
        };
        assert_eq!(Open::decode(&open.encode()).unwrap(), open);
        let change = Change {
            id: [1; 16],
            member: [4; 16],
        };
        assert_eq!(Change::decode(&change.encode()).unwrap(), change);
        let rekey = Rekey {
            id: [1; 16],
            epoch: 4,
            record: vec![7],
        };
        assert_eq!(Rekey::decode(&rekey.encode()).unwrap(), rekey);
    }

    #[test]
    fn replies_read_back() {
        let listed = Listed {
            conversations: vec![conversation(1), conversation(2)],
        };
        assert_eq!(Listed::decode(&listed.encode()).unwrap(), listed);
        let sent = Sent { seq: 5 };
        assert_eq!(Sent::decode(&sent.encode()).unwrap(), sent);
        let changed = Changed { epoch: 2 };
        assert_eq!(Changed::decode(&changed.encode()).unwrap(), changed);
        read_rekeyed(&rekeyed()).unwrap();
        let opened = Opened {
            entries: vec![
                Entry {
                    seq: 2,
                    signed: vec![1],
                },
                Entry {
                    seq: 3,
                    signed: vec![2],
                },
            ],
            keys: vec![Key {
                epoch: 1,
                record: vec![3],
            }],
            more: true,
        };
        assert_eq!(Opened::decode(&opened.encode()).unwrap(), opened);
    }

    #[test]
    fn unknown_fields_are_refused() {
        let extra = |fields: Vec<(u64, Value)>| {
            let mut all = fields;
            all.push((99, Uint(0)));
            pack(all)
        };
        assert!(List::decode(&extra(vec![(1, id(&[1; 16]))])).is_err());
        assert!(Open::decode(&extra(vec![(1, id(&[1; 16])), (2, Uint(0))])).is_err());
        assert!(Change::decode(&extra(vec![(1, id(&[1; 16])), (2, id(&[2; 16]))])).is_err());
        assert!(Send::decode(&extra(vec![
            (1, id(&[1; 16])),
            (2, Uint(1)),
            (3, Bytes(vec![1]))
        ]))
        .is_err());
        assert!(Rekey::decode(&extra(vec![
            (1, id(&[1; 16])),
            (2, Uint(1)),
            (3, Bytes(vec![1]))
        ]))
        .is_err());
        assert!(Sent::decode(&extra(vec![(1, Uint(1))])).is_err());
        assert!(Changed::decode(&extra(vec![(1, Uint(1))])).is_err());
        assert!(read_rekeyed(&extra(vec![])).is_err());
        // Inside a listed conversation too.
        let Map(mut c) = conversation(1).value() else {
            unreachable!()
        };
        c.push((10, Uint(0)));
        assert!(Listed::decode(&pack(vec![(1, Array(vec![Map(c)]))])).is_err());
    }

    #[test]
    fn malformed_values_are_refused() {
        // Epoch 0, empty ciphertext, unsorted people, short IDs.
        let send = |epoch: u64, signed: Vec<u8>| {
            pack(vec![
                (1, id(&[1; 16])),
                (2, Uint(epoch)),
                (3, Bytes(signed)),
            ])
        };
        assert!(Send::decode(&send(0, vec![1])).is_err());
        assert!(Send::decode(&send(1, vec![])).is_err());
        let mut start = Start {
            id: [1; 16],
            channel: [2; 16],
            under: [3; 16],
            with: vec![],
            bots: vec![],
            first: vec![1],
            record: vec![1],
        }
        .encode();
        assert!(Start::decode(&start).is_ok());
        start = pack(vec![
            (1, id(&[1; 16])),
            (2, id(&[2; 16])),
            (3, id(&[3; 16])),
            (4, Array(vec![id(&[6; 16]), id(&[4; 16])])),
            (5, Array(vec![])),
            (6, Bytes(vec![1])),
            (7, Bytes(vec![1])),
        ]);
        assert!(Start::decode(&start).is_err());
        assert!(List::decode(&pack(vec![(1, Bytes(vec![1; 15]))])).is_err());
        // Conversations out of order, a repeated replier, keys out of order.
        let listed = Listed {
            conversations: vec![conversation(2), conversation(1)],
        };
        assert!(Listed::decode(&listed.encode()).is_err());
        let mut twice = conversation(1);
        twice.repliers.push(twice.repliers[0]);
        let listed = Listed {
            conversations: vec![twice],
        };
        assert!(Listed::decode(&listed.encode()).is_err());
        let opened = Opened {
            entries: vec![],
            keys: vec![
                Key {
                    epoch: 2,
                    record: vec![1],
                },
                Key {
                    epoch: 1,
                    record: vec![1],
                },
            ],
            more: false,
        };
        assert!(Opened::decode(&opened.encode()).is_err());
        // `more` with nothing to continue after.
        let empty_more = pack(vec![(1, Array(vec![])), (2, Array(vec![])), (3, Uint(1))]);
        assert!(Opened::decode(&empty_more).is_err());
    }
}
