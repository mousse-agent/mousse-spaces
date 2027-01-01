//! What to do when a server was restored from a copy that is older than what
//! this device knows.
//!
//! How far this device read a channel, what it removed there and how far it
//! searched it are each saved together with where the channel was then
//! ([`heard`]). A watch names those places. A server that knows them all lost
//! nothing, and nothing is looked at. If there is one it doesn't know, only
//! its word on reading counts, a search starts over, and what this device
//! removed may be back.
use super::{connect, Profile};
use crate::{Result, INVALID, STORAGE};
use rusqlite::{params, Connection};
use spaces_client::{messages::Outcome, Error};
use spaces_core::{
    wire::messages::{Place, Watched, HAD, MAX_IDS},
    Id,
};

fn int(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| INVALID)
}

/// `channel` was at `place` when the server said what is saved in this same
/// transaction.
pub(super) fn heard(db: &Connection, group: &str, channel: Id, place: Place) -> Result<()> {
    // A channel in which nothing ever changed has no run.
    if let Some(run) = place.run {
        db.prepare_cached(
            "INSERT INTO heard VALUES(?,?,?,?)
             ON CONFLICT(scope,channel,run) DO UPDATE SET clock=max(clock,excluded.clock)",
        )?
        .execute(params![group, channel, run, int(place.clock)?])?;
    }
    Ok(())
}

/// Where `channel` was, by what is saved since its last watch: all of it, or
/// one more than [`HAD`].
pub(super) fn had(db: &Connection, group: &str, channel: Id) -> Result<Vec<Place>> {
    let mut had = db.prepare_cached(
        "SELECT run,clock FROM heard WHERE scope=? AND channel=? ORDER BY rowid DESC LIMIT ?",
    )?;
    let had = had.query_map(params![group, channel, HAD as i64 + 1], |r| {
        Ok((r.get(0)?, r.get::<_, i64>(1)?))
    })?;
    had.map(|row| {
        let (run, clock) = row?;
        Ok(Place {
            run: Some(run),
            clock: u64::try_from(clock).map_err(|_| STORAGE)?,
            reads: 0,
        })
    })
    .collect()
}

/// A watch began: the server knows where each channel was, or has said that
/// it doesn't, and says where they are.
pub(super) fn watched(db: &mut Connection, group: &str, channels: &[Watched]) -> Result<()> {
    let tx = db.transaction()?;
    for on in channels {
        tx.prepare_cached("DELETE FROM heard WHERE scope=? AND channel=?")?
            .execute(params![group, on.channel])?;
        heard(&tx, group, on.channel, on.now)?;
        if on.reset {
            tx.execute(
                "UPDATE positions SET head=? WHERE scope=? AND channel=?",
                params![int(on.read.unwrap_or(0))?, group, on.channel],
            )?;
            tx.execute(
                "UPDATE removals SET again=1 WHERE scope=? AND channel=?",
                params![group, on.channel],
            )?;
            super::transfer_scan::drop_channel(&tx, group, &on.channel)?;
        }
    }
    Ok(tx.commit()?)
}

/// This device removed `message` with the change `record`.
pub(super) fn removed(
    db: &mut Connection,
    group: &str,
    channel: Id,
    message: Id,
    record: &[u8],
    place: Place,
) -> Result<()> {
    let tx = db.transaction()?;
    tx.execute(
        "INSERT OR REPLACE INTO removals VALUES(?,?,?,?,0)",
        params![group, channel, message, record],
    )?;
    heard(&tx, group, channel, place)?;
    Ok(tx.commit()?)
}

/// Whether something this device removed may be back.
pub(super) fn may_be_back(profile: &Profile, group: &str) -> Result<bool> {
    let marked = "SELECT EXISTS(SELECT 1 FROM removals WHERE scope=? AND again)";
    Ok(profile.db.query_row(marked, [group], |r| r.get(0))?)
}

/// Look at what may be back, and remove what is. What can't be done now waits
/// for the next watch. One that isn't there stays kept: the server may be
/// restored once more, from a copy that has it.
pub(super) async fn remove_again(profile: &mut Profile, group: &str) -> Result<()> {
    let marked: Vec<(Id, Id, Vec<u8>)> = profile
        .db
        .prepare(
            "SELECT channel,message,record FROM removals WHERE scope=? AND again ORDER BY channel",
        )?
        .query_map([group], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut client = connect(&profile.groups, group).await?;
    let channels = marked.chunk_by(|a, b| a.0 == b.0);
    for part in channels.flat_map(|of_one| of_one.chunks(MAX_IDS)) {
        let channel = part[0].0;
        let ids: Vec<Id> = part.iter().map(|(_, id, _)| *id).collect();
        let (mut place, posts) = match client.posts(channel, &ids).await {
            Ok(found) => found,
            // The channel is gone, or no longer this person's.
            Err(Error::Denied) => (Place::default(), Vec::new()),
            Err(e) => return Err(e.into()),
        };
        for post in posts.iter().filter(|post| post.said.is_ok()) {
            let record = part.iter().find(|(_, id, _)| *id == post.id());
            let (_, _, record) = record.ok_or(STORAGE)?;
            match client.change(record, "").await {
                Ok((Outcome::Saved(_) | Outcome::Changed(_), now)) => place = now,
                // No longer this person's to remove.
                Ok((Outcome::Gone { .. }, _))
                | Err(Error::Denied | Error::Conflict | Error::Request) => {}
                Err(e) => return Err(e.into()),
            }
        }
        let tx = profile.db.transaction()?;
        for id in &ids {
            tx.execute(
                "UPDATE removals SET again=0 WHERE scope=? AND message=?",
                params![group, id],
            )?;
        }
        heard(&tx, group, channel, place)?;
        tx.commit()?;
    }
    Ok(())
}
