//! Whole messages on the wire: a page of a list, messages by their IDs, a
//! change with what became of it, and the live stream.
//!
//! A message always travels as it stands now, with everything a reader shows
//! of it. [`Current::clock`] says which of two states is the newer, so a
//! reader replaces and never merges. What doesn't fit one reply is named in
//! [`Partial`], and the reader asks for it by its ID.
//!
//! Requests: [`LIST`], [`GET`], [`REACTIONS`], [`CHANGE`] and [`WATCH`]. The
//! socket that watches gets `event` frames of kind [`EVENT`].
use super::{
    bytes, count, ensure, optional_bytes, optional_count, optional_id, pack, text, Fields, Invalid,
    Result, Value, FRAME,
};
use crate::Id;
use Value::*;

pub const LIST: &str = "message.list";
pub const GET: &str = "message.get";
pub const REACTIONS: &str = "message.reactions";
pub const CHANGE: &str = "message.change";
pub const WATCH: &str = "message.watch";
/// Live event kind (field 1) of new and changed messages.
pub const EVENT: &str = "messages";
/// Most message IDs in one [`Get`].
pub const MAX_IDS: usize = 64;
/// Most channels in one [`WATCH`], so that its reply fits a frame too. A
/// longer watch comes in parts.
pub const WATCH_PART: usize = 1000;

/// A signed change (`wire::change`) with what the server adds to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stated {
    pub signed: Vec<u8>,
    pub committed: u64,
}

/// What a message says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Content {
    /// As it was sent, with the signed record of a long body.
    Sent {
        signed: Vec<u8>,
        body: Option<Vec<u8>>,
    },
    /// Other words. `None`: they are long, read them as the message's body.
    Edited {
        change: Stated,
        words: Option<Vec<u8>>,
    },
    Removed(Stated),
}

/// The replies to a message that are not removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replies {
    pub count: u64,
    pub last_seq: u64,
    pub last_committed: u64,
    /// The last people, or bots with their owner, newest first.
    pub writers: Vec<(Id, Option<Id>)>,
    /// For a reader they count for: how many are unread. The others get none.
    pub unread: Option<u64>,
}

/// The last choice of an answer, also one that was taken back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub change: Stated,
    /// The chosen reply as it stands now, without its own replies and answer.
    pub reply: Option<Box<Current>>,
}

/// What a bot's message answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Question {
    pub message: Id,
    /// The question's words were others when the bot read them.
    pub changed: bool,
}

/// Who reacted: the emojis by their first reaction, the people under one in the
/// order they came.
pub type Reactions = Vec<(String, Vec<Id>)>;

/// The bytes one emoji takes, and the bytes of each person under it.
const EMOJI: usize = 12;
const REACTOR: usize = 17;

fn groups(reactions: &Reactions) -> Value {
    let groups = reactions.iter().map(|(emoji, who)| {
        Array(vec![
            text(emoji),
            Array(who.iter().map(|m| bytes(m)).collect()),
        ])
    });
    Array(groups.collect())
}

fn from_groups(value: Option<Value>) -> Result<Reactions> {
    let groups = value.map(list).transpose()?.unwrap_or_default();
    let group = |group| {
        let [Text(emoji), who] = <[_; 2]>::try_from(list(group)?).map_err(|_| Invalid)? else {
            return Err(Invalid);
        };
        let who = list(who)?.into_iter().map(id).collect::<Result<_>>()?;
        Ok((emoji, who))
    };
    groups.into_iter().map(group).collect()
}

/// What a reply had no room for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Partial {
    pub reactions: bool,
    /// The words of the chosen reply.
    pub answer: bool,
}

/// One message as it stands now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Current {
    pub id: Id,
    pub seq: u64,
    pub committed: u64,
    /// The channel's clock when anything about it last changed.
    pub clock: u64,
    /// The message it replies to, and whether it stands in the main list too.
    pub parent: Option<Id>,
    pub also: bool,
    pub content: Content,
    pub meta: Option<Vec<u8>>,
    pub extension: Option<Vec<u8>>,
    pub context: Option<Vec<u8>>,
    pub files: Option<Vec<u8>>,
    pub reactions: Reactions,
    pub replies: Option<Replies>,
    pub answer: Option<Answer>,
    pub question: Option<Question>,
    pub partial: Partial,
}

/// A flag that is 1 or left out.
fn set(f: &mut Fields, n: u64) -> Result<bool> {
    match f.optional(n) {
        None => Ok(false),
        Some(Uint(1)) => Ok(true),
        Some(_) => Err(Invalid),
    }
}
fn id(v: Value) -> Result<Id> {
    match v {
        Bytes(raw) => raw.try_into().map_err(|_| Invalid),
        _ => Err(Invalid),
    }
}
fn list(v: Value) -> Result<Vec<Value>> {
    match v {
        Array(items) => Ok(items),
        _ => Err(Invalid),
    }
}
fn put(fields: &mut Vec<(u64, Value)>, n: u64, on: bool) {
    fields.extend(on.then_some((n, Uint(1))));
}

impl Current {
    /// At least its encoded bytes.
    pub fn size(&self) -> usize {
        let blob = |raw: &Option<Vec<u8>>| raw.as_ref().map_or(0, |raw| raw.len() + 6);
        let content = match &self.content {
            Content::Sent { signed, body } => signed.len() + blob(body),
            Content::Edited { change, words } => change.signed.len() + blob(words),
            Content::Removed(change) => change.signed.len(),
        };
        let reactions = self.reactions.iter();
        let reactions = reactions.map(|(emoji, who)| emoji.len() + EMOJI + REACTOR * who.len());
        let answer = self.answer.as_ref().map_or(0, |a| {
            32 + a.change.signed.len() + a.reply.as_ref().map_or(0, |r| r.size())
        });
        content
            + blob(&self.meta)
            + blob(&self.extension)
            + blob(&self.context)
            + blob(&self.files)
            + reactions.sum::<usize>()
            + self
                .replies
                .as_ref()
                .map_or(0, |r| 64 + 40 * r.writers.len())
            + answer
            + 160
    }

    /// Leave out what makes it larger than `room`: first who reacted, then
    /// the chosen reply. Everything else fits [`ROOM`] by itself.
    pub fn trim(&mut self, room: usize) {
        if self.size() > room && !self.reactions.is_empty() {
            self.reactions.clear();
            self.partial.reactions = true;
        }
        if self.size() > room {
            if let Some(answer) = self.answer.as_mut() {
                self.partial.answer = answer.reply.take().is_some();
            }
        }
    }

    pub fn value(&self) -> Value {
        let mut fields = vec![
            (1, bytes(&self.id)),
            (2, Uint(self.seq)),
            (3, Uint(self.committed)),
            (4, Uint(self.clock)),
        ];
        fields.extend(self.parent.map(|parent| (5, bytes(&parent))));
        put(&mut fields, 6, self.also);
        let mut blob = |n, raw: &Option<Vec<u8>>| {
            fields.extend(raw.as_ref().map(|raw| (n, bytes(raw))));
        };
        match &self.content {
            Content::Sent { signed, body } => {
                blob(7, &Some(signed.clone()));
                blob(8, body);
            }
            Content::Edited { words, .. } => blob(11, words),
            Content::Removed(_) => {}
        }
        blob(13, &self.meta);
        blob(14, &self.extension);
        blob(15, &self.context);
        blob(16, &self.files);
        if let Content::Edited { change, .. } | Content::Removed(change) = &self.content {
            fields.push((9, bytes(&change.signed)));
            fields.push((10, Uint(change.committed)));
        }
        put(&mut fields, 12, matches!(self.content, Content::Removed(_)));
        if !self.reactions.is_empty() {
            fields.push((17, groups(&self.reactions)));
        }
        if let Some(r) = &self.replies {
            let writers = r.writers.iter().map(|(member, bot)| {
                Array(
                    [Some(member), bot.as_ref()]
                        .into_iter()
                        .flatten()
                        .map(|id| bytes(id))
                        .collect(),
                )
            });
            let mut replies = vec![
                (1, Uint(r.count)),
                (2, Uint(r.last_seq)),
                (3, Uint(r.last_committed)),
                (4, Array(writers.collect())),
            ];
            replies.extend(r.unread.map(|n| (5, Uint(n))));
            fields.push((18, Map(replies)));
        }
        if let Some(a) = &self.answer {
            let mut answer = vec![(1, bytes(&a.change.signed)), (2, Uint(a.change.committed))];
            answer.extend(a.reply.as_ref().map(|reply| (3, reply.value())));
            fields.push((19, Map(answer)));
        }
        put(&mut fields, 20, self.partial.reactions);
        put(&mut fields, 21, self.partial.answer);
        if let Some(q) = &self.question {
            fields.push((22, bytes(&q.message)));
            put(&mut fields, 23, q.changed);
        }
        Map(fields)
    }

    pub fn from_value(value: Value) -> Result<Self> {
        let mut f = Fields::from_value(value)?;
        let stated = match (optional_bytes(&mut f, 9)?, optional_count(&mut f, 10)?) {
            (Some(signed), Some(committed)) => Some(Stated { signed, committed }),
            (None, None) => None,
            _ => return Err(Invalid),
        };
        let sent = optional_bytes(&mut f, 7)?;
        let content = match (sent, stated, set(&mut f, 12)?) {
            (Some(signed), None, false) => Content::Sent {
                signed,
                body: optional_bytes(&mut f, 8)?,
            },
            (None, Some(change), false) => Content::Edited {
                change,
                words: optional_bytes(&mut f, 11)?,
            },
            (None, Some(change), true) => Content::Removed(change),
            _ => return Err(Invalid),
        };
        let reactions = from_groups(f.optional(17))?;
        let replies = match f.optional(18) {
            None => None,
            Some(value) => {
                let mut r = Fields::from_value(value)?;
                let replies = Replies {
                    count: count(&mut r, 1)?,
                    last_seq: count(&mut r, 2)?,
                    last_committed: count(&mut r, 3)?,
                    writers: r
                        .array(4)?
                        .into_iter()
                        .map(|writer| {
                            let mut ids = list(writer)?.into_iter().map(id);
                            let member = ids.next().ok_or(Invalid)??;
                            let bot = ids.next().transpose()?;
                            ensure(ids.next().is_none())?;
                            Ok((member, bot))
                        })
                        .collect::<Result<_>>()?,
                    unread: optional_count(&mut r, 5)?,
                };
                r.finish()?;
                Some(replies)
            }
        };
        let answer = match f.optional(19) {
            None => None,
            Some(value) => {
                let mut a = Fields::from_value(value)?;
                let change = Stated {
                    signed: a.bytes(1)?,
                    committed: count(&mut a, 2)?,
                };
                let reply = a.optional(3).map(Self::from_value).transpose()?;
                a.finish()?;
                // A reply stands there alone, so this never goes deeper.
                ensure(reply.as_ref().is_none_or(|r| r.answer.is_none()))?;
                Some(Answer {
                    change,
                    reply: reply.map(Box::new),
                })
            }
        };
        let current = Self {
            id: f.fixed(1)?,
            seq: count(&mut f, 2)?,
            committed: count(&mut f, 3)?,
            clock: count(&mut f, 4)?,
            parent: optional_id(&mut f, 5)?,
            also: set(&mut f, 6)?,
            content,
            meta: optional_bytes(&mut f, 13)?,
            extension: optional_bytes(&mut f, 14)?,
            context: optional_bytes(&mut f, 15)?,
            files: optional_bytes(&mut f, 16)?,
            reactions,
            replies,
            answer,
            question: match (optional_id(&mut f, 22)?, set(&mut f, 23)?) {
                (Some(message), changed) => Some(Question { message, changed }),
                (None, false) => None,
                (None, true) => return Err(Invalid),
            },
            partial: Partial {
                reactions: set(&mut f, 20)?,
                answer: set(&mut f, 21)?,
            },
        };
        f.finish()?;
        Ok(current)
    }
}

fn rows(messages: &[Current]) -> Value {
    Array(messages.iter().map(Current::value).collect())
}
fn from_rows(value: Vec<Value>) -> Result<Vec<Current>> {
    value.into_iter().map(Current::from_value).collect()
}

/// Where a page lies in its list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    Newest,
    /// Before or after a number.
    Before(u64),
    After(u64),
    /// Around a message, in the list it stands in: a reply under its parent.
    Around(Id),
}

/// [`LIST`]: 1 channel, 2 parent (absent for the main list), one of 3 before,
/// 4 after and 5 around, 6 most messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct List {
    pub channel: Id,
    pub parent: Option<Id>,
    pub at: At,
    pub limit: u64,
}

impl List {
    /// The newest page of a channel's main list.
    pub fn newest(channel: Id, limit: u64) -> Self {
        Self {
            channel,
            parent: None,
            at: At::Newest,
            limit,
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = vec![(1, bytes(&self.channel)), (6, Uint(self.limit))];
        fields.extend(self.parent.map(|parent| (2, bytes(&parent))));
        fields.extend(match self.at {
            At::Newest => None,
            At::Before(seq) => Some((3, Uint(seq))),
            At::After(seq) => Some((4, Uint(seq))),
            At::Around(message) => Some((5, bytes(&message))),
        });
        pack(fields)
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let at = match (
            optional_count(&mut f, 3)?,
            optional_count(&mut f, 4)?,
            optional_id(&mut f, 5)?,
        ) {
            (None, None, None) => At::Newest,
            (Some(seq), None, None) => At::Before(seq),
            (None, Some(seq), None) => At::After(seq),
            (None, None, Some(message)) => At::Around(message),
            _ => return Err(Invalid),
        };
        let list = Self {
            channel: f.fixed(1)?,
            parent: optional_id(&mut f, 2)?,
            at,
            limit: count(&mut f, 6)?,
        };
        f.finish()?;
        ensure(list.limit > 0)?;
        Ok(list)
    }
}

/// A page of a channel's main list, or of the replies to one message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listing {
    /// The message whose replies these are.
    pub parent: Option<Id>,
    /// Where the channel is with everything here in it. Its `reads` are 0.
    pub place: Place,
    pub head: u64,
    pub floor: u64,
    /// Every message of this list with a number in `from..=to` is here. The
    /// numbers between them belong to the other lists.
    pub from: u64,
    pub to: u64,
    /// More of this list lies before `from`, or after `to`.
    pub older: bool,
    pub newer: bool,
    /// The reader's place in this list.
    pub read: Option<u64>,
    pub messages: Vec<Current>,
    /// [`Self::parent`], and in the main list what its replies answer: as
    /// they stand now, `None` once no longer kept. One already among the
    /// messages, or one there was no room for, is not here.
    pub parents: Vec<(Id, Option<Current>)>,
    /// With the newest page of the main list: the messages of the channel
    /// under which replies are unread for the reader, newest reply first, up
    /// to [`MAX_UNREAD`]. They can be older than everything here.
    pub unread: Vec<Id>,
}

/// Most messages named in [`Listing::unread`].
pub const MAX_UNREAD: usize = 8;

impl Listing {
    pub fn encode(&self) -> Vec<u8> {
        let parents = self.parents.iter().map(|(id, parent)| {
            let mut entry = vec![(1, bytes(id))];
            entry.extend(parent.as_ref().map(|parent| (2, parent.value())));
            Map(entry)
        });
        let mut fields = vec![
            (1, rows(&self.messages)),
            (2, Bytes(self.place.encode())),
            (3, Uint(self.head)),
            (4, Uint(self.floor)),
            (5, Uint(self.from)),
            (6, Uint(self.to)),
            (11, Array(parents.collect())),
        ];
        put(&mut fields, 7, self.older);
        put(&mut fields, 8, self.newer);
        fields.extend(self.read.map(|seq| (9, Uint(seq))));
        fields.extend(self.parent.map(|parent| (10, bytes(&parent))));
        if !self.unread.is_empty() {
            fields.push((12, Array(self.unread.iter().map(|id| bytes(id)).collect())));
        }
        pack(fields)
    }

    pub fn decode(mut f: Fields) -> Result<Self> {
        let parents = f.array(11)?.into_iter().map(|entry| {
            let mut e = Fields::from_value(entry)?;
            let entry = (
                e.fixed(1)?,
                e.optional(2).map(Current::from_value).transpose()?,
            );
            e.finish()?;
            Ok(entry)
        });
        let mut unread = Vec::new();
        if let Some(value) = f.optional(12) {
            let Array(ids) = value else {
                return Err(Invalid);
            };
            unread = ids.into_iter().map(id).collect::<Result<_>>()?;
            ensure((1..=MAX_UNREAD).contains(&unread.len()))?;
        }
        let listing = Self {
            parents: parents.collect::<Result<_>>()?,
            unread,
            messages: from_rows(f.array(1)?)?,
            place: Place::decode(&f.bytes(2)?)?,
            head: count(&mut f, 3)?,
            floor: count(&mut f, 4)?,
            from: count(&mut f, 5)?,
            to: count(&mut f, 6)?,
            older: set(&mut f, 7)?,
            newer: set(&mut f, 8)?,
            read: optional_count(&mut f, 9)?,
            parent: optional_id(&mut f, 10)?,
        };
        f.finish()?;
        ensure(
            listing.messages.windows(2).all(|w| w[0].seq < w[1].seq)
                && listing
                    .messages
                    .first()
                    .is_none_or(|m| m.seq >= listing.from)
                && listing.messages.last().is_none_or(|m| m.seq <= listing.to),
        )?;
        Ok(listing)
    }
}

/// [`GET`]: 1 channel, 2 message IDs, up to [`MAX_IDS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Get {
    pub channel: Id,
    pub messages: Vec<Id>,
}

impl Get {
    pub fn encode(&self) -> Vec<u8> {
        let ids = self.messages.iter().map(|id| bytes(id)).collect();
        pack(vec![(1, bytes(&self.channel)), (2, Array(ids))])
    }
    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let get = Self {
            channel: f.fixed(1)?,
            messages: f.array(2)?.into_iter().map(id).collect::<Result<_>>()?,
        };
        f.finish()?;
        ensure((1..=MAX_IDS).contains(&get.messages.len()))?;
        Ok(get)
    }
}

/// The messages of a [`Get`], in the order asked. Those no longer kept, or of
/// another channel, are left out. With `more` the reply is full: ask again
/// for those after the last one here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Got {
    pub place: Place,
    pub messages: Vec<Current>,
    pub more: bool,
}

impl Got {
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = vec![(1, rows(&self.messages)), (2, Bytes(self.place.encode()))];
        put(&mut fields, 3, self.more);
        pack(fields)
    }
    pub fn decode(mut f: Fields) -> Result<Self> {
        let got = Self {
            messages: from_rows(f.array(1)?)?,
            place: Place::decode(&f.bytes(2)?)?,
            more: set(&mut f, 3)?,
        };
        f.finish()?;
        ensure(!got.more || !got.messages.is_empty())?;
        Ok(got)
    }
}

/// [`REACTIONS`]: 1 channel, 2 message, 3 how many of its reactions came
/// already. For a message that says they are missing ([`Partial`]).
pub fn reactions(channel: Id, message: Id, after: u64) -> Vec<u8> {
    pack(vec![
        (1, bytes(&channel)),
        (2, bytes(&message)),
        (3, Uint(after)),
    ])
}
pub fn decode_reactions(body: &[u8]) -> Result<(Id, Id, u64)> {
    let mut f = Fields::decode(body)?;
    let asked = (f.fixed(1)?, f.fixed(2)?, count(&mut f, 3)?);
    f.finish()?;
    Ok(asked)
}

/// A part of who reacted to a message, and the message's clock: with another
/// clock the parts before it no longer count. A message that is removed or no
/// longer kept has none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reacted {
    pub clock: u64,
    pub reactions: Reactions,
    pub more: bool,
}

impl Reacted {
    /// Those of `m` that follow the first `after`, as many as `room` holds.
    pub fn of(m: Current, after: u64, mut room: usize) -> Self {
        let mut skip = usize::try_from(after).unwrap_or(usize::MAX);
        let mut part = Self {
            clock: m.clock,
            ..Self::default()
        };
        for (emoji, mut who) in m.reactions {
            let before = skip.min(who.len());
            who.drain(..before);
            skip -= before;
            let fits = room.saturating_sub(emoji.len() + EMOJI) / REACTOR;
            part.more = who.len() > fits;
            who.truncate(fits);
            room = room.saturating_sub(emoji.len() + EMOJI + REACTOR * who.len());
            if !who.is_empty() {
                part.reactions.push((emoji, who));
            }
            if part.more {
                break;
            }
        }
        part
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = vec![(1, Uint(self.clock)), (2, groups(&self.reactions))];
        put(&mut fields, 3, self.more);
        pack(fields)
    }
    pub fn decode(mut f: Fields) -> Result<Self> {
        let part = Self {
            clock: count(&mut f, 1)?,
            reactions: from_groups(f.optional(2))?,
            more: set(&mut f, 3)?,
        };
        f.finish()?;
        ensure(!part.more || !part.reactions.is_empty())?;
        Ok(part)
    }
}

/// [`CHANGE`]: 1 the signed change, and for other words 2 the text or 3 the
/// upload that holds a long one.
pub fn change(signed: &[u8], words: Option<&[u8]>, upload: Option<Id>) -> Vec<u8> {
    let mut fields = vec![(1, bytes(signed))];
    fields.extend(words.map(|words| (2, bytes(words))));
    fields.extend(upload.map(|upload| (3, bytes(&upload))));
    pack(fields)
}
/// The parts of a [`CHANGE`].
pub type Asked = (Vec<u8>, Option<Vec<u8>>, Option<Id>);
pub fn decode_change(body: &[u8]) -> Result<Asked> {
    let mut f = Fields::decode(body)?;
    let change = (
        f.bytes(1)?,
        optional_bytes(&mut f, 2)?,
        optional_id(&mut f, 3)?,
    );
    f.finish()?;
    ensure(change.1.is_none() || change.2.is_none())?;
    Ok(change)
}

/// What became of a change. Each says how things stand, so nobody's words are
/// lost and nobody writes over what they haven't seen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It is in, now or since an earlier try. The message as it stands now.
    Saved(Box<Current>),
    /// Somebody was faster. Nothing was written; this is the newest state.
    Changed(Box<Current>),
    /// This message, the target or the chosen reply, is removed or no longer
    /// kept. Nothing was written.
    Gone { message: Id, removed: bool },
}

impl Outcome {
    /// With where the channel is since.
    pub fn encode(&self, place: Place) -> Vec<u8> {
        let mut fields = match self {
            Self::Saved(m) => vec![(1, Uint(1)), (2, m.value())],
            Self::Changed(m) => vec![(1, Uint(2)), (2, m.value())],
            Self::Gone { message, removed } => {
                let mut fields = vec![(1, Uint(3)), (3, bytes(message))];
                put(&mut fields, 4, *removed);
                fields
            }
        };
        fields.push((5, Bytes(place.encode())));
        pack(fields)
    }
    pub fn decode(mut f: Fields) -> Result<(Self, Place)> {
        let kind = f.uint(1)?;
        let place = Place::decode(&f.bytes(5)?)?;
        let current = f.optional(2).map(Current::from_value).transpose()?;
        let outcome = match (kind, current) {
            (1, Some(m)) => Self::Saved(Box::new(m)),
            (2, Some(m)) => Self::Changed(Box::new(m)),
            (3, None) => Self::Gone {
                message: f.fixed(3)?,
                removed: set(&mut f, 4)?,
            },
            _ => return Err(Invalid),
        };
        f.finish()?;
        Ok((outcome, place))
    }
}

/// How far a device has heard of a channel. It keeps this as it got it and
/// gives it back to go on from there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Place {
    /// The random name of the server's run that made the last change it
    /// heard of. One the server doesn't know, or that never got as far, says
    /// that the server was restored from a copy. `None` before any change.
    pub run: Option<Id>,
    /// The channel's clock then.
    pub clock: u64,
    /// The newest move of the reader's own read places.
    pub reads: u64,
}

impl Place {
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = vec![(2, Uint(self.clock)), (3, Uint(self.reads))];
        fields.extend(self.run.map(|run| (1, bytes(&run))));
        pack(fields)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let place = Self {
            run: optional_id(&mut f, 1)?,
            clock: count(&mut f, 2)?,
            reads: count(&mut f, 3)?,
        };
        f.finish()?;
        ensure(place.run.is_some() || place.clock == 0)?;
        Ok(place)
    }
}

/// One channel of a [`WATCH`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Since {
    pub channel: Id,
    /// Where to go on. Without one the channel starts now.
    pub place: Option<Place>,
    /// Where the channel was whenever this device kept something of it since
    /// its last watch, without its `reads`. A server that doesn't know one of
    /// them was restored from a copy that is older. With more than [`HAD`]
    /// there may be others that are not named here, so it is taken as restored.
    pub had: Vec<Place>,
}

/// Most places in [`Since::had`] that are all there are. One more is the most
/// that is sent: a [`WATCH`] of [`WATCH_PART`] channels fits a frame.
pub const HAD: usize = 4;

impl From<(Id, Option<Place>)> for Since {
    fn from((channel, place): (Id, Option<Place>)) -> Self {
        let had = Vec::new();
        Self {
            channel,
            place,
            had,
        }
    }
}

/// [`WATCH`]: 1 [{1 channel, 2 place, 3 places had}], 2 the Group revision to
/// go on from, 3 more channels follow in another [`WATCH`]. The watch begins
/// with the last part.
pub fn watch(channels: &[Since], revision: Option<u64>, more: bool) -> Vec<u8> {
    let raw = |place: &Place| Bytes(place.encode());
    let channels = channels.iter().map(|since| {
        let mut entry = vec![(1, bytes(&since.channel))];
        entry.extend(since.place.as_ref().map(|place| (2, raw(place))));
        entry.push((3, Array(since.had.iter().map(raw).collect())));
        Map(entry)
    });
    let mut fields = vec![(1, Array(channels.collect()))];
    fields.extend(revision.map(|revision| (2, Uint(revision))));
    put(&mut fields, 3, more);
    pack(fields)
}
/// What a [`WATCH`] says.
pub type Watch = (Vec<Since>, Option<u64>, bool);
pub fn decode_watch(body: &[u8]) -> Result<Watch> {
    let mut f = Fields::decode(body)?;
    let channels = f.array(1)?.into_iter().map(|entry| {
        let mut e = Fields::from_value(entry)?;
        let place = optional_bytes(&mut e, 2)?.map(|raw| Place::decode(&raw));
        let had = e.array(3)?.into_iter().map(|raw| match raw {
            Bytes(raw) => Place::decode(&raw),
            _ => Err(Invalid),
        });
        let since = Since {
            channel: e.fixed(1)?,
            place: place.transpose()?,
            had: had.collect::<Result<_>>()?,
        };
        e.finish()?;
        ensure(since.had.len() <= HAD + 1)?;
        Ok(since)
    });
    let watch = (
        channels.collect::<Result<Vec<_>>>()?,
        optional_count(&mut f, 2)?,
        set(&mut f, 3)?,
    );
    f.finish()?;
    ensure((1..=WATCH_PART).contains(&watch.0.len()))?;
    Ok(watch)
}

/// A channel in the reply to a [`WATCH`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Watched {
    pub channel: Id,
    /// Where the events go on.
    pub place: Place,
    /// Where the channel is.
    pub now: Place,
    pub head: u64,
    pub floor: u64,
    /// The reader's place in the main list.
    pub read: Option<u64>,
    /// The server is not where this device left it. Throw away what is kept
    /// of the channel.
    pub reset: bool,
}

/// The reply to a [`WATCH`]: 1 the Group revision, 2 the channels as asked.
pub fn watching(revision: u64, channels: &[Watched]) -> Vec<u8> {
    let channels = channels.iter().map(|c| {
        let mut entry = vec![
            (1, bytes(&c.channel)),
            (2, Bytes(c.place.encode())),
            (3, Uint(c.head)),
            (4, Uint(c.floor)),
            (7, Bytes(c.now.encode())),
        ];
        entry.extend(c.read.map(|seq| (5, Uint(seq))));
        put(&mut entry, 6, c.reset);
        Map(entry)
    });
    pack(vec![(1, Uint(revision)), (2, Array(channels.collect()))])
}
pub fn decode_watching(mut f: Fields) -> Result<(u64, Vec<Watched>)> {
    let channels = f.array(2)?.into_iter().map(|entry| {
        let mut e = Fields::from_value(entry)?;
        let watched = Watched {
            channel: e.fixed(1)?,
            place: Place::decode(&e.bytes(2)?)?,
            now: Place::decode(&e.bytes(7)?)?,
            head: count(&mut e, 3)?,
            floor: count(&mut e, 4)?,
            read: optional_count(&mut e, 5)?,
            reset: set(&mut e, 6)?,
        };
        e.finish()?;
        Ok(watched)
    });
    let reply = (count(&mut f, 1)?, channels.collect::<Result<_>>()?);
    f.finish()?;
    Ok(reply)
}

/// New and changed messages of a channel, each once, in its newest state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Changes {
    pub place: Place,
    pub messages: Vec<Current>,
    /// Others are on their way: until an event without it, a list can miss
    /// a message in between.
    pub more: bool,
}

/// The reader's place in a list moved, on any of their devices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Read {
    pub channel: Id,
    pub parent: Option<Id>,
    pub seq: u64,
    /// Of the replies to `parent`, if they count for the reader.
    pub unread: Option<u64>,
    pub place: Place,
}

/// Most bytes of messages in one reply or event: a frame, less room for what
/// is around them.
pub const ROOM: usize = FRAME - 8 * 1024;

impl Changes {
    /// 1 [`EVENT`], 2 channel, 3 place, 4 messages, 5 more.
    pub fn encode(&self, channel: Id) -> Vec<u8> {
        let mut fields = vec![
            (1, text(EVENT)),
            (2, bytes(&channel)),
            (3, Bytes(self.place.encode())),
            (4, rows(&self.messages)),
        ];
        put(&mut fields, 5, self.more);
        pack(fields)
    }
    /// The channel and its changes, after the event's kind was read.
    pub fn decode(mut f: Fields) -> Result<(Id, Self)> {
        let channel = f.fixed(2)?;
        let changes = Self {
            place: Place::decode(&f.bytes(3)?)?,
            messages: from_rows(f.array(4)?)?,
            more: set(&mut f, 5)?,
        };
        f.finish()?;
        Ok((channel, changes))
    }
}

impl Read {
    /// 1 "read", 2 channel, 3 number, 4 parent, 5 unread, 6 place.
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = vec![
            (1, text("read")),
            (2, bytes(&self.channel)),
            (3, Uint(self.seq)),
            (6, Bytes(self.place.encode())),
        ];
        fields.extend(self.parent.map(|parent| (4, bytes(&parent))));
        fields.extend(self.unread.map(|n| (5, Uint(n))));
        pack(fields)
    }
    /// After the event's kind was read.
    pub fn decode(mut f: Fields) -> Result<Self> {
        let read = Self {
            channel: f.fixed(2)?,
            seq: count(&mut f, 3)?,
            parent: optional_id(&mut f, 4)?,
            unread: optional_count(&mut f, 5)?,
            place: Place::decode(&f.bytes(6)?)?,
        };
        f.finish()?;
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use super::{super::Frame, *};

    fn message(content: Content) -> Current {
        Current {
            id: [1; 16],
            seq: 8,
            committed: 1000,
            clock: 31,
            parent: Some([2; 16]),
            also: true,
            content,
            meta: Some(vec![1; 300]),
            extension: Some(vec![2; 9]),
            context: Some(vec![3; 200]),
            files: Some(vec![4; 5000]),
            reactions: vec![
                ("👀".into(), (0..40).map(|n| [n; 16]).collect()),
                ("✅".into(), vec![[7; 16]]),
            ],
            replies: None,
            answer: None,
            question: Some(Question {
                message: [6; 16],
                changed: true,
            }),
            partial: Partial::default(),
        }
    }
    fn sent(words: usize) -> Content {
        Content::Sent {
            signed: vec![9; words],
            body: Some(vec![8; 300]),
        }
    }
    fn stated() -> Stated {
        Stated {
            signed: vec![5; 400],
            committed: 2000,
        }
    }
    /// A question with everything a message can have.
    fn question() -> Current {
        Current {
            replies: Some(Replies {
                count: 2,
                last_seq: 11,
                last_committed: 3000,
                writers: vec![([3; 16], None), ([4; 16], Some([5; 16]))],
                unread: Some(1),
            }),
            answer: Some(Answer {
                change: stated(),
                reply: Some(Box::new(message(Content::Edited {
                    change: stated(),
                    words: Some(b"The blue one.".to_vec()),
                }))),
            }),
            ..message(sent(900))
        }
    }

    #[test]
    fn a_whole_message_comes_back_as_it_was_sent() {
        let states = [
            question(),
            message(Content::Edited {
                change: stated(),
                words: None,
            }),
            message(Content::Removed(stated())),
        ];
        for m in states {
            let raw = mousse_net_core::cbor::encode(&m.value());
            assert!(m.size() >= raw.len(), "{} < {}", m.size(), raw.len());
            assert_eq!(Current::from_value(m.value()).unwrap(), m);
        }
    }

    /// What is left out is named, and everything else stays.
    #[test]
    fn a_message_that_does_not_fit_says_what_is_missing() {
        let whole = question();
        let mut fits = whole.clone();
        fits.trim(whole.size());
        assert_eq!(fits, whole);
        let mut one = whole.clone();
        one.trim(whole.size() - 1);
        assert!(one.partial.reactions && !one.partial.answer && one.reactions.is_empty());
        assert_eq!(one.answer, whole.answer);
        let mut both = whole.clone();
        both.trim(0);
        assert!(both.partial.reactions && both.partial.answer);
        let answer = both.answer.as_ref().unwrap();
        assert!(answer.reply.is_none() && answer.change == stated());
        assert_eq!(both.content, whole.content);
        assert_eq!(Current::from_value(both.value()).unwrap(), both);
    }

    /// The most channels of one request, each with every place as long as it
    /// can be, and the answer to it.
    #[test]
    fn the_longest_part_of_a_watch_fits_a_frame() {
        let most = i64::MAX as u64;
        let place = Place {
            run: Some([1; 16]),
            clock: most,
            reads: most,
        };
        let since = Since {
            channel: [2; 16],
            place: Some(place),
            had: vec![Place { reads: 0, ..place }; HAD + 1],
        };
        let watched = Watched {
            channel: [2; 16],
            place,
            now: place,
            head: most,
            floor: most,
            read: Some(most),
            reset: true,
        };
        let asked = watch(&vec![since; WATCH_PART], Some(most), true);
        let answer = watching(most, &[watched; WATCH_PART]);
        for (kind, body) in [(WATCH, asked), ("ok", answer)] {
            let frame = Frame {
                kind: kind.into(),
                id: [3; 16],
                group: Some([4; 16]),
                body,
            };
            assert!(Frame::decode_with(&frame.encode(), FRAME).is_ok(), "{kind}");
        }
    }
}
