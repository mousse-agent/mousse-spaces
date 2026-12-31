//! Messages as they stand now. Each comes whole: its words, what stands
//! beside it, its reactions, who replied and the answer chosen under it, all
//! read in one transaction. So a reader never puts a message together from
//! parts, and [`Current::clock`] says which of two states is the newer.
use crate::{retention, Connection, Error, Id, Principal, Result, Session};
use rusqlite::{params, OptionalExtension, TransactionBehavior::Deferred};
use spaces_core::Error::Limit;

/// The last people and bots named beside a message's number of replies.
const WRITERS: i64 = 5;

/// A signed change with what the server adds to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stated {
    /// The signed header (`wire::change`).
    pub signed: Vec<u8>,
    pub committed: u64,
}

/// What a message says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Content {
    /// The message as it was sent, with the signed record of a long body.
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

/// The replies that are not removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replies {
    pub count: u64,
    pub last_seq: u64,
    pub last_committed: u64,
    /// The last people, or bots with their owner, newest first.
    pub writers: Vec<(Id, Option<Id>)>,
}

/// The last choice of an answer, also one that was taken back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub change: Stated,
    /// The chosen reply as it stands now, without its own replies and answer.
    pub reply: Option<Box<Current>>,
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
    pub reactions: Vec<(String, Vec<Id>)>,
    pub replies: Option<Replies>,
    pub answer: Option<Answer>,
}

/// Where a page lies in its list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Newest,
    /// Before or after a number.
    Before(u64),
    After(u64),
    /// Around a message, in the list it stands in: a reply under its parent.
    Around(Id),
}

/// A page of a channel's main list, or of the replies to one message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listing {
    /// The message whose replies these are, and how it stands now: `None`
    /// once it is no longer kept.
    pub parent: Option<(Id, Option<Box<Current>>)>,
    pub clock: u64,
    pub head: u64,
    pub floor: u64,
    /// Every message of this list with a number in `from..=to` is here. The
    /// numbers between them belong to the other lists.
    pub from: u64,
    pub to: u64,
    /// More of this list lies before `from`, or after `to`.
    pub older: bool,
    pub newer: bool,
    pub messages: Vec<Current>,
}

fn integer(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| Limit.into())
}
fn counter(n: i64) -> Result<u64> {
    u64::try_from(n).map_err(|_| Error::Invalid)
}

/// Note that something about `message` changed, with the next clock of its
/// channel. Nothing happens for a message that is no longer kept.
pub(crate) fn stamp(db: &Connection, message: Id) -> Result<()> {
    db.execute(
        "INSERT INTO channel_clock SELECT channel,1 FROM messages WHERE id=?
         ON CONFLICT(channel) DO UPDATE SET clock=clock+1",
        [message],
    )?;
    db.execute(
        "UPDATE messages SET clock=(SELECT c.clock FROM channel_clock c
            WHERE c.channel=messages.channel) WHERE id=?",
        [message],
    )?;
    Ok(())
}

fn clock(db: &Connection, channel: Id) -> Result<u64> {
    let clock: Option<i64> = db
        .query_row(
            "SELECT clock FROM channel_clock WHERE channel=?",
            [channel],
            |r| r.get(0),
        )
        .optional()?;
    counter(clock.unwrap_or(0))
}

/// Refuse a reply to anything but a message of the main list of `channel`.
/// One that is no longer kept still takes the replies that waited for it.
pub(crate) fn check_parent(db: &Connection, channel: Id, parent: Id) -> Result<()> {
    let ok: Option<bool> = db
        .query_row(
            "SELECT channel=?2 AND parent IS NULL FROM messages WHERE id=?1
             UNION ALL SELECT channel=?2 FROM purged_messages WHERE id=?1",
            params![parent, channel],
            |r| r.get(0),
        )
        .optional()?;
    if ok == Some(true) {
        Ok(())
    } else {
        Err(Error::Request)
    }
}

/// `message` as it stands now, for `actor`. `None` once it is no longer kept,
/// and for one of another channel. `alone` leaves out its replies and answer.
pub(crate) fn read(
    db: &Connection,
    actor: &Principal,
    channel: Id,
    floor: u64,
    message: Id,
    alone: bool,
) -> Result<Option<Current>> {
    let files = crate::message_files::readable("m", actor);
    let mut q = db.prepare_cached(&format!(
        "SELECT m.seq,m.committed,m.clock,m.parent,m.also,m.signed,
                a.signed,e.signed,c.signed,CASE WHEN {files} THEN f.signed END,b.signed,
                s.class,s.signed,s.committed,s.words
         FROM messages m LEFT JOIN message_meta a ON a.message=m.id
         LEFT JOIN message_mentions e ON e.message=m.id
         LEFT JOIN message_contexts c ON c.message=m.id
         LEFT JOIN message_files f ON f.message=m.id
         LEFT JOIN message_bodies b ON b.message=m.id
         LEFT JOIN message_changes s ON s.message=m.id AND s.signed IS NOT NULL
            AND s.class IN (1,2)
         WHERE m.id=? AND m.channel=? AND m.seq>?"
    ))?;
    let mut rows = q.query(params![message, channel, integer(floor)?])?;
    let Some(r) = rows.next()? else {
        return Ok(None);
    };
    let content = match r.get::<_, Option<i64>>(11)? {
        None => Content::Sent {
            signed: r.get(5)?,
            body: r.get(10)?,
        },
        Some(class) => {
            let change = Stated {
                signed: r.get(12)?,
                committed: counter(r.get(13)?)?,
            };
            if class == 1 {
                let words = r.get(14)?;
                Content::Edited { change, words }
            } else {
                Content::Removed(change)
            }
        }
    };
    Ok(Some(Current {
        id: message,
        seq: counter(r.get(0)?)?,
        committed: counter(r.get(1)?)?,
        clock: counter(r.get(2)?)?,
        parent: r.get(3)?,
        also: r.get(4)?,
        content,
        meta: r.get(6)?,
        extension: r.get(7)?,
        context: r.get(8)?,
        files: r.get(9)?,
        reactions: crate::reactions::of(db, message)?,
        replies: if alone { None } else { replies(db, message)? },
        answer: if alone {
            None
        } else {
            answer(db, actor, channel, floor, message)?
        },
    }))
}

fn replies(db: &Connection, message: Id) -> Result<Option<Replies>> {
    let (count, last): (i64, Option<(i64, i64)>) = db
        .prepare_cached(
            "SELECT count(*),max(seq),committed FROM messages WHERE parent=? AND NOT removed",
        )?
        .query_row([message], |r| {
            let last: Option<i64> = r.get(1)?;
            Ok((
                r.get(0)?,
                last.map(|seq| Ok::<_, rusqlite::Error>((seq, r.get(2)?)))
                    .transpose()?,
            ))
        })?;
    let Some((seq, committed)) = last else {
        return Ok(None);
    };
    let writers = db
        .prepare_cached(
            "SELECT m.member,a.bot FROM messages m LEFT JOIN message_meta a ON a.message=m.id
             WHERE m.parent=? AND NOT m.removed
             GROUP BY 1,2 ORDER BY max(m.seq) DESC LIMIT ?",
        )?
        .query_map(params![message, WRITERS], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Some(Replies {
        count: counter(count)?,
        last_seq: counter(seq)?,
        last_committed: counter(committed)?,
        writers,
    }))
}

fn answer(
    db: &Connection,
    actor: &Principal,
    channel: Id,
    floor: u64,
    message: Id,
) -> Result<Option<Answer>> {
    let row: Option<(Vec<u8>, i64, Option<Id>)> = db
        .prepare_cached(
            "SELECT signed,committed,reply FROM message_changes
             WHERE message=? AND class=3 AND signed IS NOT NULL",
        )?
        .query_row([message], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    let Some((signed, committed, reply)) = row else {
        return Ok(None);
    };
    let reply = match reply {
        None => None,
        Some(reply) => read(db, actor, channel, floor, reply, true)?.map(Box::new),
    };
    Ok(Some(Answer {
        change: Stated {
            signed,
            committed: counter(committed)?,
        },
        reply,
    }))
}

/// The IDs and numbers of a list next to `at`, up to `limit`, and whether it
/// goes on there.
fn side(
    db: &Connection,
    channel: Id,
    parent: Option<Id>,
    at: std::ops::Range<u64>,
    newest_first: bool,
    limit: usize,
) -> Result<(Vec<(Id, u64)>, bool)> {
    let order = if newest_first { "DESC" } else { "ASC" };
    let list = match parent {
        // By the index of the replies, not over the whole channel.
        Some(_) => "parent=?4 AND +channel=?1",
        None => "?4 IS NULL AND (parent IS NULL OR also) AND channel=?1",
    };
    let mut q = db.prepare_cached(&format!(
        "SELECT id,seq FROM messages WHERE {list} AND seq>=?2 AND seq<?3
         ORDER BY seq {order} LIMIT ?5"
    ))?;
    let mut rows = q
        .query_map(
            params![
                channel,
                integer(at.start)?,
                integer(at.end)?,
                parent,
                integer(limit as u64 + 1)?
            ],
            |r| Ok((r.get(0)?, r.get::<_, i64>(1)?)),
        )?
        .map(|row| {
            let (id, seq) = row?;
            Ok((id, counter(seq)?))
        })
        .collect::<Result<Vec<_>>>()?;
    let more = rows.len() > limit;
    rows.truncate(limit);
    Ok((rows, more))
}

impl Session<'_> {
    /// A page of the main list of `channel`, or of the replies to `parent`,
    /// with at most `limit` messages in the order of their numbers.
    pub fn listing(
        &self,
        channel: Id,
        parent: Option<Id>,
        place: Place,
        limit: usize,
        now: u64,
    ) -> Result<Listing> {
        if limit == 0 {
            return Err(Limit.into());
        }
        self.transaction(Deferred, |db, actor| {
            actor.channel(db, channel)?;
            let head = counter(retention::head(db, channel)?)?;
            let floor = retention::floor(db, channel, now)?;
            let around = match place {
                Place::Around(message) => {
                    Some(read(db, &actor, channel, floor, message, true)?.ok_or(Error::Gone)?)
                }
                _ => None,
            };
            let parent = match &around {
                Some(message) => message.parent,
                None => parent,
            };
            let parent = match parent {
                None => None,
                Some(id) => {
                    check_parent(db, channel, id)?;
                    let current = read(db, &actor, channel, floor, id, false)?;
                    Some((id, current.map(Box::new)))
                }
            };
            // The page grows from here: so many up to this number, the rest
            // after it.
            let (at, before) = match (place, &around) {
                (Place::Before(seq), _) => (seq.saturating_sub(1), limit),
                (Place::After(seq), _) => (seq, 0),
                (_, Some(message)) => (message.seq, limit.div_ceil(2)),
                _ => (head, limit),
            };
            let at = at.clamp(floor, head);
            let list = parent.as_ref().map(|(id, _)| *id);
            let (mut ids, older) = side(db, channel, list, floor + 1..at + 1, true, before)?;
            let from = match ids.last() {
                _ if !older => floor + 1,
                Some((_, seq)) => *seq,
                None => at + 1,
            };
            ids.reverse();
            let (after, newer) = side(db, channel, list, at + 1..head + 1, false, limit - before)?;
            let to = match after.last() {
                _ if !newer => head,
                Some((_, seq)) => *seq,
                None => at,
            };
            ids.extend(after);
            let messages = ids
                .into_iter()
                .map(|(id, _)| read(db, &actor, channel, floor, id, false)?.ok_or(Error::Invalid))
                .collect::<Result<_>>()?;
            Ok(Listing {
                parent,
                clock: clock(db, channel)?,
                head,
                floor,
                from,
                to,
                older,
                newer,
                messages,
            })
        })
    }

    /// Messages of `channel` by their IDs, in the order asked, and its clock.
    /// Those no longer kept, and any of another channel, are left out.
    pub fn messages(&self, channel: Id, messages: &[Id], now: u64) -> Result<(u64, Vec<Current>)> {
        self.transaction(Deferred, |db, actor| {
            actor.channel(db, channel)?;
            let floor = retention::floor(db, channel, now)?;
            let mut out = Vec::with_capacity(messages.len());
            for &message in messages {
                out.extend(read(db, &actor, channel, floor, message, false)?);
            }
            Ok((clock(db, channel)?, out))
        })
    }
}
