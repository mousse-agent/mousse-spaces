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
use rusqlite::{params, OptionalExtension, ToSql, TransactionBehavior::Deferred};
use spaces_core::wire::{
    bots,
    messages::{Changes, Place, Read, Since, Watched, HAD},
};

/// Name this opening of a Group's file, for as long as it is open.
pub(crate) fn name_run(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TEMP TABLE run (name BLOB NOT NULL) STRICT;")?;
    db.execute("INSERT INTO temp.run VALUES(?)", [crate::random_id()?])?;
    Ok(())
}

/// Start the clock of every channel of an older file, and a run for the bots'
/// questions, so a device can tell it from a copy that is upgraded again.
pub(crate) fn start(db: &Connection) -> Result<()> {
    db.execute_batch(
        "INSERT INTO channel_clock SELECT id,1 FROM channels;
         INSERT INTO channel_runs SELECT c.id,r.name,1 FROM channels c,temp.run r;",
    )?;
    db.execute(
        "INSERT INTO mention_runs(run,seq) SELECT name,?+1 FROM temp.run",
        [integer(asked_head(db)?)?],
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
    let channel = "SELECT channel FROM messages WHERE id=?";
    let channel = db.query_row(channel, [message], |r| r.get(0)).optional()?;
    if let Some(channel) = channel {
        db.execute(
            "UPDATE messages SET clock=? WHERE id=?",
            params![next(db, channel)?, message],
        )?;
    }
    Ok(())
}

/// The next clock of `channel`, given out by this run.
fn next(db: &Connection, channel: Id) -> Result<i64> {
    let clock: i64 = db.query_row(
        "INSERT INTO channel_clock VALUES(?,1)
         ON CONFLICT(channel) DO UPDATE SET clock=clock+1 RETURNING clock",
        [channel],
        |r| r.get(0),
    )?;
    db.execute(
        "INSERT INTO channel_runs SELECT ?,name,? FROM temp.run
         WHERE true ON CONFLICT(channel,run) DO NOTHING",
        params![channel, clock],
    )?;
    Ok(clock)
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

/// Note who gave out the number of the question to a bot that was just stored.
pub(crate) fn asked(db: &Connection) -> Result<()> {
    db.execute(
        "INSERT INTO mention_runs(run,seq) SELECT name,last_insert_rowid() FROM temp.run
         WHERE true ON CONFLICT(run) DO NOTHING",
        [],
    )?;
    Ok(())
}

/// Where the list of questions to bots is now. It names the last runs, of
/// those before them fewer the further back they are, and the first.
pub(crate) fn questions(db: &Connection) -> Result<bots::Place> {
    let newest: i64 = db.query_row("SELECT max(n) FROM mention_runs", [], |r| r.get(0))?;
    let mut place = bots::Place::from(asked_head(db)?);
    let mut back = 0;
    loop {
        let n = (newest - back).max(1);
        place.runs.extend(asked_by(db, "n", n)?);
        if n == 1 {
            return Ok(place);
        }
        back = if back < 16 { back + 1 } else { back * 2 };
    }
}

/// The last number that was given to a question.
const ASKED: &str = "SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='mentions'),0)";

fn asked_head(db: &Connection) -> Result<u64> {
    counter(db.query_row(ASKED, [], |r| r.get(0))?)
}

/// The run whose column `by` is `key`, and the last number it gave out.
fn asked_by(db: &Connection, by: &str, key: impl ToSql) -> Result<Option<(Id, u64)>> {
    let run = format!(
        "SELECT r.run,coalesce((SELECT n.seq-1 FROM mention_runs n WHERE n.n=r.n+1),({ASKED}))
         FROM mention_runs r WHERE r.{by}=?"
    );
    let run = db
        .prepare_cached(&run)?
        .query_row([key], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    run.map(|(run, last)| Ok((run, counter(last)?))).transpose()
}

/// The last question of `place` that this server has too: as far as a run went
/// both here and there. A place without names is from before the update, and
/// so are only the questions of the first run.
pub(crate) fn shared(db: &Connection, place: &bots::Place) -> Result<u64> {
    let mut both = match place.runs.is_empty() {
        true => asked_by(db, "n", 1)?.map_or(0, |(_, last)| last),
        false => 0,
    };
    for (run, there) in &place.runs {
        let here = asked_by(db, "run", run)?.map_or(0, |(_, last)| last);
        both = both.max(here.min(*there));
    }
    Ok(place.cursor.min(both))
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

/// Where `channel` is, for a reader whose places moved up to `reads`.
pub(crate) fn here(db: &Connection, channel: Id, reads: u64) -> Result<Place> {
    let clock = clock(db, channel)?;
    let run = run(db, channel, clock)?;
    Ok(Place { run, clock, reads })
}

/// What a device has not heard of in a channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct News {
    pub floor: u64,
    /// When the next message expires (Unix ms), if one ever does.
    pub expires: Option<u64>,
    pub changes: Option<Changes>,
    pub reads: Vec<Read>,
    /// This is not all of it: ask again after the last place here.
    pub more: bool,
}

impl Session<'_> {
    /// Where `channel` is, to keep beside something kept of it.
    pub fn place(&self, channel: Id) -> Result<Place> {
        self.transaction(Deferred, |db, actor| {
            actor.channel(db, channel)?;
            here(db, channel, 0)
        })
    }

    /// Where a device goes on in a channel: at its own place, or now if it has
    /// none, or if it ever had one that this server didn't get to.
    pub fn watch(&self, since: &Since, now: u64) -> Result<Watched> {
        let channel = since.channel;
        self.transaction(Deferred, |db, actor| {
            actor.channel(db, channel)?;
            let mut reset = since.had.len() > HAD;
            for place in since.place.iter().chain(&since.had) {
                reset |= !known(db, channel, *place)?;
            }
            // From here on this run has a name of its own in the channel, or a
            // later copy would take this place for one of its own.
            if reset {
                next(db, channel)?;
            }
            let moved = moved(db, &actor, channel)?;
            let here = here(db, channel, moved)?;
            let place = match since.place.filter(|_| !reset) {
                // Places a restored server doesn't have are told anew.
                Some(place) if place.reads > moved => Place { reads: 0, ..place },
                Some(place) => place,
                None => here,
            };
            let read = match &actor {
                Principal::Person { id, .. } => read_state::place(db, *id, channel, None)?,
                Principal::Bot(_) => None,
            };
            Ok(Watched {
                channel,
                place,
                now: here,
                head: counter(retention::head(db, channel)?)?,
                floor: retention::floor(db, channel, now)?,
                read,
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
                expires: retention::next(db, channel, floor)?,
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
