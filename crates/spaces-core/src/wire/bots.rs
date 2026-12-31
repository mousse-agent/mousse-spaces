//! What a bot's own connection asks: who asks it ([`FEED`]), its reply, and
//! the check right before it acts outside ([`CHECK`]).
//!
//! A reply and a check name the question and the version of the words the bot
//! read, so the server refuses both once the words are others. In a chain of
//! bots these are the words of the person's message it began with, its root:
//! what a bot wrote never changes.
use super::messages::Current;
use super::{bytes, count, ensure, flag, optional_bytes, optional_id, pack, Fields, Result, Value};
use crate::Id;
use Value::*;

pub const FEED: &str = "mentions";
pub const CHECK: &str = "question.check";
/// Most questions in one reply to a [`FEED`].
pub const MOST: u64 = 12;

/// [`FEED`]: 1 the cursor to go on after, 2 most rows, 3 other bots' questions
/// too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ask {
    pub after: u64,
    pub limit: u64,
    pub bots: bool,
}

impl Ask {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            (1, Uint(self.after)),
            (2, Uint(self.limit)),
            (3, Uint(self.bots.into())),
        ])
    }
    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let ask = Self {
            after: count(&mut f, 1)?,
            limit: count(&mut f, 2)?,
            bots: flag(&mut f, 3)?,
        };
        f.finish()?;
        ensure((1..=MOST).contains(&ask.limit))?;
        Ok(ask)
    }
}

/// A question to this bot: a person's message that names it, or another bot's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    pub cursor: u64,
    pub channel: Id,
    /// The question as it stands now, without its replies and answer.
    pub question: Current,
    /// For another bot's question, the person's message the chain began with.
    pub root: Option<Id>,
    /// Whether everybody who asks may ask this bot now.
    pub allowed: bool,
    /// The bot replied to it already. That was the answer.
    pub answered: bool,
}

/// The questions after a cursor, oldest first, and the newest cursor of the
/// Group. A bot that starts for the first time begins there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Feed {
    pub head: u64,
    pub rows: Vec<Asked>,
}

impl Feed {
    pub fn encode(&self) -> Vec<u8> {
        let rows = self.rows.iter().map(|row| {
            let mut fields = vec![
                (1, Uint(row.cursor)),
                (2, bytes(&row.channel)),
                (3, row.question.value()),
                (5, Uint(row.allowed.into())),
                (6, Uint(row.answered.into())),
            ];
            fields.extend(row.root.map(|root| (4, bytes(&root))));
            Map(fields)
        });
        pack(vec![(1, Array(rows.collect())), (2, Uint(self.head))])
    }

    /// The reply to `ask`.
    pub fn decode(mut f: Fields, ask: &Ask) -> Result<Self> {
        let rows = f.array(1)?.into_iter().map(|row| {
            let mut r = Fields::from_value(row)?;
            let row = Asked {
                cursor: count(&mut r, 1)?,
                channel: r.fixed(2)?,
                question: Current::from_value(r.optional(3).ok_or(super::Invalid)?)?,
                root: optional_id(&mut r, 4)?,
                allowed: flag(&mut r, 5)?,
                answered: flag(&mut r, 6)?,
            };
            r.finish()?;
            Ok(row)
        });
        let feed = Self {
            rows: rows.collect::<Result<_>>()?,
            head: count(&mut f, 2)?,
        };
        f.finish()?;
        let mut last = ask.after;
        ensure(
            feed.rows.len() as u64 <= ask.limit
                && feed.rows.iter().all(|row| {
                    let newer = row.cursor > last;
                    last = row.cursor;
                    newer && (ask.bots || row.root.is_none())
                })
                && last <= feed.head.max(ask.after),
        )?;
        Ok(feed)
    }
}

/// What a bot's reply answers, or what it is about to act on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reply {
    pub question: Id,
    /// The version of the words it read, `None` for the first ones.
    pub version: Option<Id>,
    /// In an answer of several messages: the first of them. The later ones
    /// are taken also when the words changed since.
    pub first: Option<Id>,
    /// The owner's word that a personal bot may answer this (`wire::answer`).
    pub authorization: Option<Vec<u8>>,
}

impl Reply {
    /// Fields 3 the question, 4 the authorization, 6 the version and 7 the
    /// first message, in a `send` beside the message as well as in a [`CHECK`].
    pub fn fields(&self) -> Vec<(u64, Value)> {
        let mut fields = vec![(3, bytes(&self.question))];
        fields.extend(self.authorization.as_ref().map(|raw| (4, bytes(raw))));
        fields.extend(self.version.map(|id| (6, bytes(&id))));
        fields.extend(self.first.map(|id| (7, bytes(&id))));
        fields
    }
    pub fn read(f: &mut Fields) -> Result<Self> {
        let reply = Self {
            question: f.fixed(3)?,
            version: optional_id(f, 6)?,
            first: optional_id(f, 7)?,
            authorization: optional_bytes(f, 4)?,
        };
        let authorization = reply.authorization.as_ref();
        ensure(authorization.is_none_or(|raw| raw.len() <= super::answer::MAX))?;
        Ok(reply)
    }
}

/// [`CHECK`]: 1 the channel, and what the bot is about to act on.
pub fn check(channel: Id, on: &Reply) -> Vec<u8> {
    let mut fields = on.fields();
    fields.push((1, bytes(&channel)));
    pack(fields)
}
pub fn decode_check(body: &[u8]) -> Result<(Id, Reply)> {
    let mut f = Fields::decode(body)?;
    let check = (f.fixed(1)?, Reply::read(&mut f)?);
    f.finish()?;
    ensure(check.1.first.is_none())?;
    Ok(check)
}
