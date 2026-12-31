//! The changes of a channel as one stream. [`stamp`] gives every message that
//! is new or changed the next clock of its channel. So what a device has not
//! heard of is what has a higher clock than its own: each message once, as it
//! stands now.
//!
//! A server restored from a copy gives out the same clocks once more, for
//! other changes. So whoever opens a Group's file and changes a channel leaves
//! a random name there, with the first clock it gave out. A device names the
//! run its own clock is from, and hears when the server knows none like it.
use crate::{
    current::{counter, integer, read, Fill, MOST},
    read_state, retention, unread, Connection, Error, Id, Principal, Result, Session,
};
use rusqlite::{params, OptionalExtension, TransactionBehavior::Deferred};
use spaces_core::wire::messages::{Changes, Place, Read, Watched};

/// Name this opening of a Group's file, for as long as it is open.
pub(crate) fn name_run(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TEMP TABLE run (name BLOB NOT NULL) STRICT;")?;
    db.execute("INSERT INTO temp.run VALUES(?)", [crate::random_id()?])?;
    Ok(())
}

/// Start the clock of every channel of an older file, so a device can tell it
/// from a copy that is upgraded again.
pub(crate) fn start(db: &Connection) -> Result<()> {
    db.execute_batch(
        "INSERT INTO channel_clock SELECT id,1 FROM channels;
         INSERT INTO channel_runs SELECT c.id,r.name,1 FROM channels c,temp.run r;",
    )?;
    Ok(())
}

/// Note that something about `message` changed: it gets the next clock of its
/// channel, and after it each question that shows it as its answer. Nothing
/// happens for a message that is no longer kept.
pub(crate) fn stamp(db: &Connection, message: Id) -> Result<()> {
    let mut q = db.prepare_cached("SELECT message FROM message_changes WHERE reply=?")?;
    let questions = q.query_map([message], |r| r.get(0))?;
    let questions = questions.collect::<rusqlite::Result<Vec<Id>>>()?;
    for message in std::iter::once(message).chain(questions) {
        tick(db, message)?;
    }
    Ok(())
}

fn tick(db: &Connection, message: Id) -> Result<()> {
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
    db.execute(
        "INSERT INTO channel_runs SELECT m.channel,r.name,m.clock FROM messages m,temp.run r
         WHERE m.id=? ON CONFLICT(channel,run) DO NOTHING",
        [message],
    )?;
    Ok(())
}

pub(crate) fn clock(db: &Connection, channel: Id) -> Result<u64> {
    let clock: Option<i64> = db
        .query_row(
            "SELECT clock FROM channel_clock WHERE channel=?",
            [channel],
            |r| r.get(0),
        )
        .optional()?;
    counter(clock.unwrap_or(0))
}

/// The run that gave out `clock`. `None`: the channel never changed.
fn run(db: &Connection, channel: Id, clock: u64) -> Result<Option<Id>> {
    Ok(db
        .prepare_cached(
            "SELECT run FROM channel_runs WHERE channel=? AND clock<=?
             ORDER BY clock DESC LIMIT 1",
        )?
        .query_row(params![channel, integer(clock)?], |r| r.get(0))
        .optional()?)
}

/// Whether the run that `place` names ever got as far as its clock here.
fn known(db: &Connection, channel: Id, place: Place) -> Result<bool> {
    let Some(run) = place.run else {
        return Ok(true);
    };
    let last: Option<i64> = db
        .prepare_cached(
            "SELECT coalesce((SELECT min(n.clock)-1 FROM channel_runs n
                    WHERE n.channel=r.channel AND n.clock>r.clock),c.clock)
             FROM channel_runs r JOIN channel_clock c ON c.channel=r.channel
             WHERE r.channel=? AND r.run=?",
        )?
        .query_row(params![channel, run], |r| r.get(0))
        .optional()?;
    Ok(last.is_some_and(|last| integer(place.clock).is_ok_and(|clock| clock <= last)))
}

/// The newest move of the reader's places in `channel`.
fn moved(db: &Connection, actor: &Principal, channel: Id) -> Result<u64> {
    let Principal::Person { id, .. } = actor else {
        return Ok(0);
    };
    let moved: Option<i64> = db
        .prepare_cached("SELECT max(moved) FROM read_places WHERE member=? AND channel=?")?
        .query_row(params![id, channel], |r| r.get(0))?;
    counter(moved.unwrap_or(0))
}

/// What a device has not heard of in a channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct News {
    pub floor: u64,
    pub changes: Option<Changes>,
    pub reads: Vec<Read>,
    /// This is not all of it: ask again after the last place here.
    pub more: bool,
}

impl Session<'_> {
    /// Where a device goes on in `channel`: at its own `place`, or now if it
    /// has none, or one this server never got to.
    pub fn watch(&self, channel: Id, place: Option<Place>, now: u64) -> Result<Watched> {
        self.transaction(Deferred, |db, actor| {
    /// When the next message expires (Unix ms), if one ever does.
    pub expires: Option<u64>,
            actor.channel(db, channel)?;
            let reset = match place {
                Some(place) => !known(db, channel, place)?,
                None => false,
            };
            let moved = moved(db, &actor, channel)?;
            let place = match place.filter(|_| !reset) {
                // Places a restored server doesn't have are told anew.
                Some(place) if place.reads > moved => Place { reads: 0, ..place },
                Some(place) => place,
                None => {
                    let clock = clock(db, channel)?;
                    Place {
                        run: run(db, channel, clock)?,
                        clock,
                        reads: moved,
                    }
                }
            };
            let read = match &actor {
                Principal::Person { id, .. } => read_state::place(db, *id, channel, None)?,
                Principal::Bot(_) => None,
            };
            Ok(Watched {
                channel,
                place,
                head: counter(retention::head(db, channel)?)?,
                floor: retention::floor(db, channel, now)?,
                read: read.map(|(seq, _)| seq),
                reset,
            })
        })
    }

    /// What is new in `channel` since `from`, with at most `room` bytes of
    /// messages. `None`: this server never got there.
    pub fn news(&self, channel: Id, from: Place, room: usize, now: u64) -> Result<Option<News>> {
        self.transaction(Deferred, |db, actor| {
            actor.channel(db, channel)?;
            if !known(db, channel, from)? {
                return Ok(None);
            }
            let floor = retention::floor(db, channel, now)?;
            let changed: Vec<Id> = db
                .prepare_cached(
                    "SELECT id FROM messages WHERE channel=? AND clock>? AND seq>?
                     ORDER BY clock LIMIT ?",
                )?
                .query_map(
                    params![
                        channel,
                        integer(from.clock)?,
                        integer(floor)?,
                        MOST as i64 + 1
                    ],
                    |r| r.get(0),
                )?
                .collect::<rusqlite::Result<_>>()?;
            let mut page = Fill::new(room);
            let mut more = changed.len() > MOST;
            for id in changed.into_iter().take(MOST) {
                let message = read(db, &actor, channel, floor, id, false)?;
                if !page.add(message.ok_or(Error::Invalid)?, 0) {
                    more = true;
                    break;
                }
            }
            let place = match page.messages.last() {
                None => from,
                Some(last) => Place {
                    run: run(db, channel, last.clock)?,
                    clock: last.clock,
                    reads: from.reads,
                },
            };
            let (reads, more_reads) = reads(db, &actor, channel, floor, place)?;
            Ok(Some(News {
                floor,
                changes: (!page.messages.is_empty()).then_some(Changes {
                    place,
                    messages: page.messages,
                    more,
                }),
                reads,
                more: more || more_reads,
            }))
        })
    }
}
                expires: retention::next(db, channel, floor)?,

/// The reader's places that moved after `place`, each where it is now, and
/// whether there are more of them.
fn reads(
    db: &Connection,
    actor: &Principal,
    channel: Id,
    floor: u64,
    place: Place,
) -> Result<(Vec<Read>, bool)> {
    let Principal::Person { id: member, .. } = actor else {
        return Ok((Vec::new(), false));
    };
    let mut q = db.prepare_cached(
        "SELECT moved,parent,seq FROM read_places
         WHERE member=? AND channel=? AND moved>? ORDER BY moved LIMIT ?",
    )?;
    let mut rows = q.query(params![
        member,
        channel,
        integer(place.reads)?,
        MOST as i64 + 1
    ])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        if out.len() == MOST {
            return Ok((out, true));
        }
        let parent: Vec<u8> = r.get(1)?;
        let parent = Id::try_from(parent.as_slice()).ok();
        out.push(Read {
            channel,
            parent,
            seq: counter(r.get(2)?)?,
            unread: match parent {
                Some(parent) => unread::replies(db, *member, channel, parent, floor)?,
                None => None,
            },
            place: Place {
                reads: counter(r.get(0)?)?,
                ..place
            },
        });
    }
    Ok((out, false))
}
