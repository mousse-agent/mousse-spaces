//! Group message retention. Older files gain the column and the sequence
//! floor lazily, inside the first authorized policy change.
use crate::{Connection, Id, Result};
use rusqlite::{params, OptionalExtension};
use spaces_core::Error::Limit;

/// Upper bound for a retention period, about one hundred years.
pub const MAX_DAYS: u64 = 36_500;
const DAY_MS: u64 = 86_400_000;

fn has_column(db: &Connection) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('space') WHERE name='retention_days')",
        [],
        |r| r.get(0),
    )?)
}

fn has_floor(db: &Connection) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='channel_floor')",
        [],
        |r| r.get(0),
    )?)
}

/// Days a message is kept. Zero keeps messages indefinitely.
pub(crate) fn days(db: &Connection) -> Result<u64> {
    if !has_column(db)? {
        return Ok(0);
    }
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
    if !has_column(db)? {
        db.execute_batch(
            "ALTER TABLE space ADD COLUMN retention_days INTEGER NOT NULL DEFAULT 0
                CHECK(retention_days BETWEEN 0 AND 36500);",
        )?;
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
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS channel_floor (
            channel BLOB PRIMARY KEY REFERENCES channels(id),
            seq INTEGER NOT NULL CHECK(seq>0)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS purged_messages (
            id BLOB PRIMARY KEY CHECK(length(id)=16),
            channel BLOB NOT NULL REFERENCES channels(id),
            seq INTEGER NOT NULL CHECK(seq>0),
            author BLOB NOT NULL,
            digest BLOB NOT NULL CHECK(length(digest)=32),
            committed INTEGER NOT NULL
         ) STRICT;",
    )?;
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
        // File records keep their digest the same way (`files-v1`).
        crate::message_files::keep_purged(db, channel, upto)?;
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
    if !has_floor(db)? {
        return Ok(stored);
    }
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
    let purged = if has_floor(db)? {
        db.query_row(
            "SELECT seq FROM channel_floor WHERE channel=?",
            [channel],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
        .unwrap_or(0)
    } else {
        0
    };
    u64::try_from(hidden.max(purged)).map_err(|_| crate::Error::Invalid)
}

/// A purged message's channel, sequence, author, digest and commit time.
pub(crate) type Tombstone = (Id, i64, Vec<u8>, [u8; 32], i64);

pub(crate) fn purged(db: &Connection, id: Id) -> Result<Option<Tombstone>> {
    let tracked: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='purged_messages')",
        [],
        |r| r.get(0),
    )?;
    if !tracked {
        return Ok(None);
    }
    Ok(db
        .query_row(
            "SELECT channel,seq,author,digest,committed FROM purged_messages WHERE id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?)
}
