//! What a bot's own connection asks: who asks it ([`FEED`]), its reply, and
//! the check right before it acts outside ([`CHECK`]).
//!
//! A reply and a check name the question and the version of the words the bot
//! read, so the server refuses both once the words are others. In a chain of
//! bots these are the words of the person's message it began with, its root:
//! what a bot wrote never changes.
use super::messages::Current;
use super::{
    bytes, count, ensure, flag, optional_bytes, optional_count, optional_id, pack, Fields, Result,
    Value,
};
use crate::Id;
use Value::*;

pub const FEED: &str = "mentions";
pub const CHECK: &str = "question.check";
/// Most questions in one reply to a [`FEED`].
pub const MOST: u64 = 12;

/// How far a bot has read its questions. It gives this back to go on there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Place {
    /// The number of the last question.
    pub cursor: u64,
    /// The random names of the server's runs that gave out the numbers, each
    /// with its last number, and far back only some. A server restored from a
    /// copy finds how far it went the same way. Empty in a place from before
    /// the update.
    pub runs: Vec<(Id, u64)>,
}

/// Most names in a [`Place`].
pub const RUNS: usize = 80;

impl From<u64> for Place {
    fn from(cursor: u64) -> Self {
        let runs = Vec::new();
        Self { cursor, runs }
    }
}

impl Place {
    pub fn encode(&self) -> Vec<u8> {
        let mut runs = Vec::with_capacity(self.runs.len() * 24);
        for (run, last) in &self.runs {
            runs.extend_from_slice(run);
            runs.extend_from_slice(&last.to_be_bytes());
        }
        pack(vec![(1, Uint(self.cursor)), (2, Bytes(runs))])
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let cursor = count(&mut f, 1)?;
        let runs = f.bytes(2)?;
        f.finish()?;
        let (runs, rest) = runs.as_chunks::<24>();
        ensure(rest.is_empty() && runs.len() <= RUNS)?;
        let runs = runs.iter().map(|raw| {
            let run = raw[..16].try_into().map_err(|_| super::Invalid)?;
            let last = raw[16..].try_into().map_err(|_| super::Invalid)?;
            Ok((run, u64::from_be_bytes(last)))
        });
        let runs = runs.collect::<Result<_>>()?;
        Ok(Self { cursor, runs })
    }
}

/// [`FEED`]: 1 the place to go on from, 2 most rows, 3 other bots' questions
/// too, 4 where the bot began. With no rows the answer is only where the list
/// is now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    pub after: Place,
    pub limit: u64,
    pub bots: bool,
    /// Nothing before it is a question to this bot, whatever `after` says.
    pub start: Option<Place>,
}

impl Ask {
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = vec![
            (1, bytes(&self.after.encode())),
            (2, Uint(self.limit)),
            (3, Uint(self.bots.into())),
        ];
        fields.extend(self.start.as_ref().map(|start| (4, bytes(&start.encode()))));
        pack(fields)
    }
    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let ask = Self {
            after: Place::decode(&f.bytes(1)?)?,
            limit: count(&mut f, 2)?,
            bots: flag(&mut f, 3)?,
            start: optional_bytes(&mut f, 4)?
                .map(|raw| Place::decode(&raw))
                .transpose()?,
        };
        f.finish()?;
        ensure(ask.limit <= MOST)?;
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

/// The questions after a place, oldest first, and where the Group's list is
/// now. A bot that starts for the first time begins there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Feed {
    pub head: Place,
    pub rows: Vec<Asked>,
    /// The server was restored from a copy that is older than the place. The
    /// questions go on where that copy ends, with numbers the bot has seen.
    pub reset: bool,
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
        pack(vec![
            (1, Array(rows.collect())),
            (2, bytes(&self.head.encode())),
            (3, Uint(self.reset.into())),
        ])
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
            head: Place::decode(&f.bytes(2)?)?,
            reset: flag(&mut f, 3)?,
        };
        f.finish()?;
        let mut last = if feed.reset { 0 } else { ask.after.cursor };
        ensure(
            feed.rows.len() as u64 <= ask.limit
                && feed.rows.iter().all(|row| {
                    let newer = row.cursor > last;
                    last = row.cursor;
                    newer && (ask.bots || row.root.is_none())
                })
                && (feed.rows.is_empty() || last <= feed.head.cursor),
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
    /// The Group revision its readers were checked at: it is taken only there
    /// ([`super::FEATURE_GUARDED_SEND`]). Never in a [`CHECK`].
    pub expected: Option<u64>,
}

impl Reply {
    /// Fields 3 the question, 4 the authorization, 6 the version, 7 the first
    /// message and 9 the revision, in a `send` beside the message as well as
    /// in a [`CHECK`].
    pub fn fields(&self) -> Vec<(u64, Value)> {
        let mut fields = vec![(3, bytes(&self.question))];
        fields.extend(self.authorization.as_ref().map(|raw| (4, bytes(raw))));
        fields.extend(self.version.map(|id| (6, bytes(&id))));
        fields.extend(self.first.map(|id| (7, bytes(&id))));
        fields.extend(self.expected.map(|revision| (9, Uint(revision))));
        fields
    }
    pub fn read(f: &mut Fields) -> Result<Self> {
        let reply = Self {
            question: f.fixed(3)?,
            version: optional_id(f, 6)?,
            first: optional_id(f, 7)?,
            authorization: optional_bytes(f, 4)?,
            expected: optional_count(f, 9)?,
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
    ensure(check.1.expected.is_none())?;
    Ok(check)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_reply_names_the_revision_it_is_taken_at() {
        let on = Reply {
            question: [1; 16],
            expected: Some(7),
            ..Reply::default()
        };
        let mut f = Fields::decode(&pack(on.fields())).unwrap();
        assert_eq!(Reply::read(&mut f).unwrap(), on);
        assert!(decode_check(&check([2; 16], &on)).is_err());
        let acts = Reply {
            expected: None,
            ..on
        };
        assert_eq!(
            decode_check(&check([2; 16], &acts)).unwrap(),
            ([2; 16], acts)
        );
    }
}
