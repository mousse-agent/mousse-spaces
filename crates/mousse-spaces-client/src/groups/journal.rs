//! What the journals in `client.sqlite` keep. Rows are never counted against a
//! limit: an answered one only serves a late repeat, so the oldest of those go,
//! and one without a known outcome stays for its retry.
use crate::Result;
use rusqlite::{params, Connection};

/// Answered rows kept in each journal.
const ANSWERED: i64 = 1000;
/// How long after its expiry a transfer offer or acceptance may still matter:
/// an offer lasts five minutes, and an acceptance of it one more.
const OVER_MS: u64 = 600_000;

/// Forget all but the newest answered rows. Rows are in rowid order, which is
/// the order they were answered in: see `newest!`.
fn trim(db: &Connection, table: &str, answered: &str) -> Result<()> {
    db.execute(
        &format!(
            "DELETE FROM {table} WHERE ({answered}) AND rowid<=
             (SELECT rowid FROM {table} WHERE {answered} ORDER BY rowid DESC LIMIT 1 OFFSET ?)"
        ),
        [ANSWERED],
    )?;
    Ok(())
}

/// Makes a row the newest of its table. Set with every answer: a row that
/// waited long for one would otherwise be forgotten right after it, while the
/// caller may not have seen the answer yet.
macro_rules! newest {
    ($table:literal) => {
        concat!("rowid=(SELECT max(rowid)+1 FROM ", $table, ")")
    };
}
pub(super) use newest;

pub(super) fn trim_drafts(db: &Connection) -> Result<()> {
    trim(db, "drafts", "seq IS NOT NULL")
}

pub(super) fn trim_commands(db: &Connection) -> Result<()> {
    trim(db, "commands", "confirmed=1")?;
    db.execute(
        "DELETE FROM large_commands WHERE NOT EXISTS (SELECT 1 FROM commands c
         WHERE c.scope=large_commands.scope AND c.op_id=large_commands.op_id)",
        [],
    )?;
    Ok(())
}

/// A sent offer that expired before anything was submitted is over too.
pub(super) fn trim_transfers(db: &Connection, now: u64) -> Result<()> {
    let over = now.saturating_sub(OVER_MS);
    trim(
        db,
        "transfers",
        &format!(
            "confirmed=1 OR (submit_record IS NULL AND offer_seq IS NOT NULL AND expires<{over})"
        ),
    )
}

pub(super) fn trim_accepts(db: &Connection, now: u64) -> Result<()> {
    let over = now.saturating_sub(OVER_MS);
    trim(
        db,
        "transfer_accepts",
        &format!("reply_seq IS NOT NULL AND expires<{over}"),
    )
}

/// The server confirmed this command, and nothing is left to do for it here.
pub(super) fn confirm(db: &Connection, scope: &str, op: &str) -> Result<()> {
    for sql in [
        concat!(
            "UPDATE commands SET confirmed=1,",
            newest!("commands"),
            " WHERE scope=? AND op_id=?"
        ),
        concat!(
            "UPDATE transfers SET confirmed=1,",
            newest!("transfers"),
            " WHERE scope=? AND op_id=?"
        ),
    ] {
        db.execute(sql, params![scope, op])?;
    }
    Ok(())
}
