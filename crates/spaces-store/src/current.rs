//! Messages as they stand now. Each comes whole: its words, what stands
//! beside it, its reactions, who replied and the answer chosen under it, all
//! read in one transaction. So a reader never puts a message together from
//! parts, and [`Current::clock`] says which of two states is the newer.
use crate::{
    read_state, retention, stream, unread, Connection, Error, Id, Principal, Result, Session,
};
use rusqlite::{params, OptionalExtension, TransactionBehavior::Deferred};
use spaces_core::{
    wire::messages::{
        Answer, At, Content, Current, Got, List, Listing, Partial, Question, Reacted, Replies,
        Stated, MAX_UNREAD, ROOM,
    },
    Error::Limit,
};

/// The last people and bots named beside a message's number of replies.
const WRITERS: i64 = 5;
/// Most messages in one page or event.
pub(crate) const MOST: usize = 100;

pub(crate) fn integer(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| Limit.into())
}
pub(crate) fn counter(n: i64) -> Result<u64> {
    u64::try_from(n).map_err(|_| Error::Invalid)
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
                s.class,s.signed,s.committed,s.words,q.question,q.changed
         FROM messages m LEFT JOIN message_meta a ON a.message=m.id
         LEFT JOIN message_mentions e ON e.message=m.id
         LEFT JOIN message_contexts c ON c.message=m.id
         LEFT JOIN message_files f ON f.message=m.id
         LEFT JOIN message_bodies b ON b.message=m.id
         LEFT JOIN message_questions q ON q.message=m.id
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
        replies: if alone {
            None
        } else {
            replies(db, actor, channel, floor, message)?
        },
        answer: if alone {
            None
        } else {
            answer(db, actor, channel, floor, message)?
        },
        question: match r.get(15)? {
            None => None,
            Some(message) => Some(Question {
                message,
                changed: r.get(16)?,
            }),
        },
        partial: Partial::default(),
    }))
}

/// Refuse a message that no reply of the server could hold, before it is in.
/// Its reactions and the answer under it can be asked for by themselves.
pub(crate) fn check_size(
    db: &Connection,
    actor: &Principal,
    channel: Id,
    message: Id,
) -> Result<()> {
    let mut current = read(db, actor, channel, 0, message, true)?.ok_or(Error::Invalid)?;
    current.trim(0);
    // Room for its number of replies and the choice of an answer.
    if current.size() > ROOM - 1024 {
        return Err(Limit.into());
    }
    Ok(())
}

fn replies(
    db: &Connection,
    actor: &Principal,
    channel: Id,
    floor: u64,
    message: Id,
) -> Result<Option<Replies>> {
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
        unread: match actor {
            Principal::Person { id, .. } => unread::replies(db, *id, channel, message, floor)?,
            Principal::Bot(_) => None,
        },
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

/// Whole messages for one reply, and the bytes left in it.
pub(crate) struct Fill {
    pub messages: Vec<Current>,
    pub left: usize,
}

impl Fill {
    pub fn new(left: usize) -> Self {
        let messages = Vec::new();
        Self { messages, left }
    }

    /// Add a message unless fewer than `keep` bytes would be left. The first
    /// always goes in, and names what it had to leave out.
    pub fn add(&mut self, mut message: Current, keep: usize) -> bool {
        let first = self.messages.is_empty();
        if first {
            message.trim(self.left);
        }
        let size = message.size();
        if !first && size.saturating_add(keep) > self.left {
            return false;
        }
        self.left = self.left.saturating_sub(size);
        self.messages.push(message);
        true
    }
}

impl Session<'_> {
    /// A page of a list, with its messages in the order of their numbers and
    /// at most `room` bytes of them. Each reply brings what it answers, in
    /// the main list too.
    pub fn listing(&self, ask: &List, room: usize, now: u64) -> Result<Listing> {
        let limit = usize::try_from(ask.limit).unwrap_or(MOST).min(MOST);
        let channel = ask.channel;
        if limit == 0 {
            return Err(Limit.into());
        }
        self.transaction(Deferred, |db, actor| {
            actor.channel(db, channel)?;
            let head = counter(retention::head(db, channel)?)?;
            let floor = retention::floor(db, channel, now)?;
            // The page grows from here: so many up to this number, the rest
            // after it.
            let (parent, at, before, keep) = match ask.at {
                At::Newest => (ask.parent, head, limit, 0),
                At::Before(seq) => (ask.parent, seq.saturating_sub(1), limit, 0),
                At::After(seq) => (ask.parent, seq, 0, 0),
                At::Around(message) => {
                    let m = read(db, &actor, channel, floor, message, true)?.ok_or(Error::Gone)?;
                    (m.parent, m.seq, limit.div_ceil(2), room / 2)
                }
            };
            let at = at.clamp(floor, head);
            let mut page = Fill::new(room);
            let mut parents: Vec<(Id, Option<Current>)> = Vec::new();
            let mut add = |page: &mut Fill, message, keep| {
                let message = read(db, &actor, channel, floor, message, false)?;
                let message = message.ok_or(Error::Invalid)?;
                let parent = message.parent;
                if !page.add(message, keep) {
                    return Ok(false);
                }
                answered(db, &actor, channel, floor, parent, page, &mut parents)?;
                Ok::<_, Error>(true)
            };
            let (ids, mut older) = side(db, channel, parent, floor + 1..at + 1, true, before)?;
            let mut from = at + 1;
            for (message, seq) in ids {
                if !add(&mut page, message, keep)? {
                    older = true;
                    break;
                }
                from = seq;
            }
            page.messages.reverse();
            let (ids, mut newer) =
                side(db, channel, parent, at + 1..head + 1, false, limit - before)?;
            let mut to = at;
            for (message, seq) in ids {
                if !add(&mut page, message, 0)? {
                    newer = true;
                    break;
                }
                to = seq;
            }
            if let Some(parent) = parent {
                check_parent(db, channel, parent)?;
                // Under a message without replies nothing brought it yet.
                answered(
                    db,
                    &actor,
                    channel,
                    floor,
                    Some(parent),
                    &mut page,
                    &mut parents,
                )?;
            }
            parents.retain(|(id, _)| page.messages.iter().all(|m| m.id != *id));
            let (mut read, mut waiting) = (None, Vec::new());
            if let Principal::Person { id, .. } = &actor {
                read = read_state::place(db, *id, channel, parent)?;
                if parent.is_none() && ask.at == At::Newest {
                    waiting = unread::with_unread_replies(db, *id, channel, floor, MAX_UNREAD)?;
                }
            }
            Ok(Listing {
                parent,
                clock: stream::clock(db, channel)?,
                head,
                floor,
                from: if older { from } else { floor + 1 },
                to: if newer { to } else { head },
                older,
                newer,
                read: read.map(|(seq, _)| seq),
                messages: page.messages,
                parents,
                unread: waiting,
            })
        })
    }

    /// Messages of `channel` by their IDs, in the order asked, as many as fit
    /// `room`. Those no longer kept, and any of another channel, are left out.
    pub fn messages(&self, channel: Id, messages: &[Id], room: usize, now: u64) -> Result<Got> {
        self.transaction(Deferred, |db, actor| {
            actor.channel(db, channel)?;
            let floor = retention::floor(db, channel, now)?;
            let mut page = Fill::new(room);
            let mut more = false;
            for &message in messages {
                if let Some(m) = read(db, &actor, channel, floor, message, false)? {
                    more = !page.add(m, 0);
                    if more {
                        break;
                    }
                }
            }
            Ok(Got {
                clock: stream::clock(db, channel)?,
                messages: page.messages,
                more,
            })
        })
    }

    /// Who reacted to `message`, after the first `skip` of them.
    pub fn reactions(
        &self,
        channel: Id,
        message: Id,
        skip: u64,
        room: usize,
        now: u64,
    ) -> Result<Reacted> {
        self.transaction(Deferred, |db, actor| {
            actor.channel(db, channel)?;
            let floor = retention::floor(db, channel, now)?;
            let m = read(db, &actor, channel, floor, message, false)?;
            Ok(m.map_or_else(Default::default, |m| Reacted::of(m, skip, room)))
        })
    }
}

/// Put the message a reply answers beside a page, once, if there is room.
fn answered(
    db: &Connection,
    actor: &Principal,
    channel: Id,
    floor: u64,
    parent: Option<Id>,
    page: &mut Fill,
    parents: &mut Vec<(Id, Option<Current>)>,
) -> Result<()> {
    let Some(id) = parent.filter(|id| parents.iter().all(|(known, _)| known != id)) else {
        return Ok(());
    };
    let mut parent = read(db, actor, channel, floor, id, false)?;
    if let Some(parent) = &mut parent {
        parent.trim(page.left);
    }
    let size = 32 + parent.as_ref().map_or(0, Current::size);
    if size <= page.left {
        page.left -= size;
        parents.push((id, parent));
    }
    Ok(())
}
