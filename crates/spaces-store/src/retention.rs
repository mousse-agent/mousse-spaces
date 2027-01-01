//! Group message retention.
use crate::{
    current::{counter, integer},
    Connection, Id, Result,
};
use rusqlite::{params, OptionalExtension};
use spaces_core::Error::Limit;

/// Upper bound for a retention period, about one hundred years.
pub const MAX_DAYS: u64 = 36_500;
const DAY_MS: u64 = 86_400_000;

/// Days a message is kept. Zero keeps messages indefinitely.
pub(crate) fn days(db: &Connection) -> Result<u64> {
    let days: i64 = db.query_row("SELECT retention_days FROM space", [], |r| r.get(0))?;
    u64::try_from(days).map_err(|_| crate::Error::Invalid)
}

/// Messages committed before this time are expired (zero when none are).
pub(crate) fn cutoff(db: &Connection, now: u64) -> Result<i64> {
    let days = days(db)?;
    if days == 0 {
        return Ok(0);
    }
    let cut = now.saturating_sub(days.saturating_mul(DAY_MS));
    i64::try_from(cut).map_err(|_| Limit.into())
}

pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Call inside a write transaction after authorization.
pub(crate) fn set(db: &Connection, days: u64, now: u64) -> Result<()> {
    if days > MAX_DAYS {
        return Err(Limit.into());
    }
    // Anything already hidden under the old period is gone for good.
    purge(db, now)?;
    db.execute(
        "UPDATE space SET retention_days=?",
        [i64::try_from(days).map_err(|_| Limit)?],
    )?;
    purge(db, now)
}

/// Delete each channel's expired prefix. Keep its last sequence so purged
/// numbers are never reused.
pub(crate) fn purge(db: &Connection, now: u64) -> Result<()> {
    let cut = cutoff(db, now)?;
    if cut == 0 {
        return Ok(());
    }
    // Private replies expire under the same retention.
    crate::private::purge(db, now)?;
    let channels = {
        // Not those of the messages: that would read all of them.
        let mut q = db.prepare("SELECT id FROM channels")?;
        let rows = q.query_map([], |r| r.get::<_, Id>(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for channel in channels {
        let upto = prefix(db, channel, cut)?;
        if upto == 0 {
            continue;
        }
        db.execute(
            "INSERT INTO channel_floor VALUES(?1,?2)
             ON CONFLICT(channel) DO UPDATE SET seq=max(seq,excluded.seq)",
            params![channel, upto],
        )?;
        // Keep the ID and digest without text, so a retried draft resolves
        // to its original receipt instead of committing again.
        db.execute(
            "INSERT OR IGNORE INTO purged_messages
             SELECT id,channel,seq,author,digest,committed FROM messages
             WHERE channel=? AND seq<=?",
            params![channel, upto],
        )?;
        crate::read_state::expire(db, channel, upto)?;
        db.execute(
            "DELETE FROM messages WHERE channel=? AND seq<=?",
            params![channel, upto],
        )?;
    }
    Ok(())
}

/// The highest sequence N such that every stored message up to N is past
/// the cutoff. A later message never expires before an earlier one, even
/// if the clock stepped back between their commits.
fn prefix(db: &Connection, channel: Id, cut: i64) -> Result<i64> {
    if cut == 0 {
        return Ok(0);
    }
    Ok(db.query_row(
        "SELECT coalesce(
            (SELECT min(seq)-1 FROM messages WHERE channel=?1 AND committed>=?2),
            (SELECT max(seq) FROM messages WHERE channel=?1),
            0)",
        params![channel, cut],
        |r| r.get(0),
    )?)
}

/// The channel's latest sequence, including purged messages.
pub(crate) fn head(db: &Connection, channel: Id) -> Result<i64> {
    let stored: i64 = db.query_row(
        "SELECT coalesce(max(seq),0) FROM messages WHERE channel=?",
        [channel],
        |r| r.get(0),
    )?;
    let floor: Option<i64> = db
        .query_row(
            "SELECT seq FROM channel_floor WHERE channel=?",
            params![channel],
            |r| r.get(0),
        )
        .optional()?;
    Ok(stored.max(floor.unwrap_or(0)))
}

/// The highest sequence in the channel that is purged or hidden by
/// retention, always a contiguous prefix. History and live delivery both
/// start after it.
pub(crate) fn floor(db: &Connection, channel: Id, now: u64) -> Result<u64> {
    let hidden = prefix(db, channel, cutoff(db, now)?)?;
    let purged = db
        .query_row(
            "SELECT seq FROM channel_floor WHERE channel=?",
            [channel],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
        .unwrap_or(0);
    u64::try_from(hidden.max(purged)).map_err(|_| crate::Error::Invalid)
}

/// When the oldest message of `channel` above `floor` expires. `None`: it is
/// empty, or the Group keeps its messages.
pub(crate) fn next(db: &Connection, channel: Id, floor: u64) -> Result<Option<u64>> {
    let days = days(db)?;
    if days == 0 {
        return Ok(None);
    }
    let committed: Option<i64> = db
        .prepare_cached(
            "SELECT committed FROM messages WHERE channel=? AND seq>? ORDER BY seq LIMIT 1",
        )?
        .query_row(params![channel, integer(floor)?], |r| r.get(0))
        .optional()?;
    // It is kept through its last millisecond (`cutoff`).
    let kept = days.saturating_mul(DAY_MS).saturating_add(1);
    committed
        .map(|at| Ok(counter(at)?.saturating_add(kept)))
        .transpose()
}

/// A purged message's channel, sequence, author, digest and commit time.
pub(crate) type Tombstone = (Id, i64, Vec<u8>, [u8; 32], i64);

pub(crate) fn purged(db: &Connection, id: Id) -> Result<Option<Tombstone>> {
    Ok(db
        .query_row(
            "SELECT channel,seq,author,digest,committed FROM purged_messages WHERE id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?)
}
