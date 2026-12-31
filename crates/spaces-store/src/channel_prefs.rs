//! Per-channel posting policy and personal mutes. Both tables are created
//! lazily, so older Group files stay valid until the first change.
use crate::{view::revision, Connection, Id, Principal, Receipt, Result, Session};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use spaces_core::{Command, Error::*};

fn table(db: &Connection, name: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)",
        [name],
        |r| r.get(0),
    )?)
}

/// Whether only owners and admins may post in the channel.
pub(crate) fn admins_only(db: &Connection, channel: Id) -> Result<bool> {
    if !table(db, "admins_only")? {
        return Ok(false);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM admins_only WHERE channel_id=?)",
        [channel],
        |r| r.get(0),
    )?)
}

/// Call inside the authorized, revision-checked write.
pub(crate) fn set_admins_only(db: &Connection, channel: Id, value: bool) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS admins_only (
            channel_id BLOB PRIMARY KEY REFERENCES channels(id)
         ) STRICT;",
    )?;
    if value {
        db.execute("INSERT OR IGNORE INTO admins_only VALUES(?)", [channel])?;
    } else {
        db.execute("DELETE FROM admins_only WHERE channel_id=?", [channel])?;
    }
    Ok(())
}

/// Refuse a post that the channel's posting policy does not allow.
/// Bots never post in an admins-only channel.
pub(crate) fn check_post(db: &Connection, actor: &Principal, channel: Id) -> Result<()> {
    let moderator =
        matches!(actor, Principal::Person { role, .. } if role == "owner" || role == "admin");
    if !moderator && admins_only(db, channel)? {
        return Err(Denied.into());
    }
    Ok(())
}

pub(crate) fn muted(db: &Connection, actor: &Principal, channel: Id) -> Result<bool> {
    let Principal::Person { id, .. } = actor else {
        return Ok(false);
    };
    if !table(db, "channel_mutes")? {
        return Ok(false);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM channel_mutes WHERE channel_id=? AND member_id=?)",
        params![channel, id],
        |r| r.get(0),
    )?)
}

/// Mute receipts kept per device beyond the replay window.
const KEPT: i64 = 64;
/// A command signature is valid for at most five minutes; keep every
/// receipt at least twice that long so an operation can never commit twice.
const REPLAY_MS: u64 = 600_000;

/// Whether this device already used `op` for a mute or a bot limits set
/// (`bot_limits`), both outside the Group receipts.
pub(crate) fn mute_op_taken(db: &Connection, key: spaces_core::PublicKey, op: Id) -> Result<bool> {
    let key = key.as_bytes().as_slice();
    if crate::bot_limits::op_taken(db, key, op)? {
        return Ok(true);
    }
    if table(db, "mute_receipts")?
        && db.query_row(
            "SELECT EXISTS(SELECT 1 FROM mute_receipts WHERE actor=? AND op=?)",
            params![key, op],
            |r| r.get(0),
        )?
    {
        return Ok(true);
    }
    retired(db, key, op)
}

/// Operation IDs of pruned mute receipts. Never evicted, so an ID can
/// never be used again by any command kind on that device.
fn retired(db: &Connection, key: &[u8], op: Id) -> Result<bool> {
    if !table(db, "retired_ops")? {
        return Ok(false);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM retired_ops WHERE actor=? AND op=?)",
        params![key, op],
        |r| r.get(0),
    )?)
}

impl Session<'_> {
    /// A personal preference: it never changes the Group revision.
    pub(crate) fn mute(
        &self,
        op: Id,
        channel: Id,
        muted: bool,
        execute_at: Option<u64>,
    ) -> Result<Receipt> {
        let receipt_only = execute_at.is_none();
        let now = execute_at.unwrap_or_default();
        let mode = if receipt_only {
            TransactionBehavior::Deferred
        } else {
            TransactionBehavior::Immediate
        };
        self.transaction(mode, |db, actor| {
            let Principal::Person { id, .. } = actor else {
                return Err(Denied.into());
            };
            actor.channel(db, channel)?;
            let intent = Command::Mute { channel, muted }.intent(0)?;
            let key = self.key.as_bytes().as_slice();
            let receipt = |db: &Connection| -> Result<Receipt> {
                Ok(Receipt {
                    group: self.group,
                    id: channel,
                    revision: revision(db)?,
                })
            };
            if table(db, "mute_receipts")? {
                let saved: Option<[u8; 32]> = db
                    .query_row(
                        "SELECT intent FROM mute_receipts WHERE actor=? AND op=?",
                        params![key, op],
                        |r| r.get(0),
                    )
                    .optional()?;
                match saved {
                    Some(hash) if hash == intent => return receipt(db),
                    Some(_) => return Err(Conflict.into()),
                    None => {}
                }
            }
            // Its receipt is gone, but the ID stays used. A bot limits set
            // keeps its own receipts.
            if retired(db, key, op)? || crate::bot_limits::op_taken(db, key, op)? {
                return Err(Conflict.into());
            }
            // One operation ID per device, whatever the command kind.
            let group_op: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM receipts WHERE actor=? AND op=?)",
                params![key, op],
                |r| r.get(0),
            )?;
            if group_op {
                return Err(Conflict.into());
            }
            if receipt_only {
                return Err(Denied.into());
            }
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS channel_mutes (
                    channel_id BLOB NOT NULL REFERENCES channels(id),
                    member_id BLOB NOT NULL REFERENCES members(id),
                    PRIMARY KEY(channel_id,member_id)
                 ) STRICT;
                 CREATE TABLE IF NOT EXISTS mute_receipts (
                    actor BLOB NOT NULL REFERENCES devices(pub),
                    op BLOB NOT NULL CHECK(length(op)=16),
                    intent BLOB NOT NULL CHECK(length(intent)=32),
                    at INTEGER NOT NULL,
                    PRIMARY KEY(actor,op)
                 ) STRICT;
                 CREATE INDEX IF NOT EXISTS mute_receipts_by_age ON mute_receipts(actor,at);",
            )?;
            if muted {
                db.execute(
                    "INSERT OR IGNORE INTO channel_mutes VALUES(?,?)",
                    params![channel, id],
                )?;
            } else {
                db.execute(
                    "DELETE FROM channel_mutes WHERE channel_id=? AND member_id=?",
                    params![channel, id],
                )?;
            }
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS retired_ops (
                    actor BLOB NOT NULL,
                    op BLOB NOT NULL CHECK(length(op)=16),
                    kind TEXT NOT NULL CHECK(kind='channel.mute'),
                    PRIMARY KEY(actor,op)
                 ) STRICT;",
            )?;
            db.execute(
                "INSERT INTO mute_receipts VALUES(?,?,?,?)",
                params![key, op, intent, i64::try_from(now).map_err(|_| Limit)?],
            )?;
            // Only receipts whose signatures have long expired may go, never
            // the device's newest, and each leaves a tombstone of its
            // operation ID. Both lookups go by the age index, so a mute costs
            // what it removes, however many came just before it.
            let newest: Option<i64> = db
                .query_row(
                    "SELECT at FROM mute_receipts WHERE actor=? ORDER BY at DESC LIMIT 1 OFFSET ?",
                    params![key, KEPT - 1],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(newest) = newest {
                let expired = i64::try_from(now.saturating_sub(REPLAY_MS)).map_err(|_| Limit)?;
                let bounds = params![key, newest.min(expired)];
                db.execute(
                    "INSERT OR IGNORE INTO retired_ops
                     SELECT actor,op,'channel.mute' FROM mute_receipts WHERE actor=?1 AND at<?2",
                    bounds,
                )?;
                db.execute("DELETE FROM mute_receipts WHERE actor=?1 AND at<?2", bounds)?;
            }
            receipt(db)
        })
    }
}

/// A device's mute and bot limits receipts and tombstones, once it can sign no more: its
/// key is revoked for good, so no command can reuse one of its operation
/// IDs. `devices` selects the `devices` rows by `arg`.
pub(crate) fn forget_signer(db: &Connection, devices: &str, arg: Id) -> Result<()> {
    let tables = ["mute_receipts", "retired_ops"];
    for table in tables.into_iter().chain(crate::bot_limits::SIGNER_TABLES) {
        if self::table(db, table)? {
            db.execute(
                &format!(
                    "DELETE FROM {table} WHERE actor IN (SELECT pub FROM devices WHERE {devices})"
                ),
                [arg],
            )?;
        }
    }
    Ok(())
}
