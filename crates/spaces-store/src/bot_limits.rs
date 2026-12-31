//! Which bots a bot's reply may start (`bot.limits.set`). One limit per
//! calling bot, set only from a device of that bot's owner. A limit only
//! takes away: a bot without one starts bots exactly as before, and one
//! with `may_ask` empty starts none. People's mentions are never limited.
//!
//! Limits are personal to their owner: they never change the Group
//! revision (which would cancel answers in flight), and no other member
//! reads them or learns they exist. Each owner has one limits version,
//! raised by every set that changes something. Like personal mutes
//! (`channel_prefs`), sets share one operation ID space per device with
//! every other command, and every table is created lazily, so older Group
//! files stay valid until the first set.
use crate::{bots::has_table, Connection, Id, Principal, Receipt, Result, Session};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use spaces_core::{rights::BotLimit, Command, Error::*};

/// Receipts kept per device beyond the replay window.
const KEPT: i64 = 64;
/// A command signature is valid for at most five minutes; keep every
/// receipt at least twice that long so an operation can never commit twice.
const REPLAY_MS: u64 = 600_000;

fn counter(n: i64) -> Result<u64> {
    u64::try_from(n).map_err(|_| crate::Error::Invalid)
}

fn split(raw: &[u8]) -> Result<Vec<Id>> {
    if !raw.len().is_multiple_of(16) {
        return Err(crate::Error::Invalid);
    }
    raw.chunks_exact(16)
        .map(|c| Id::try_from(c).map_err(|_| crate::Error::Invalid))
        .collect()
}

/// `bot`'s own limit, if its owner saved one.
fn stored(db: &Connection, bot: Id) -> Result<Option<Vec<Id>>> {
    if !has_table(db, "bot_limits")? {
        return Ok(None);
    }
    let raw: Option<Vec<u8>> = db
        .query_row("SELECT may_ask FROM bot_limits WHERE bot=?", [bot], |r| {
            r.get(0)
        })
        .optional()?;
    raw.map(|raw| split(&raw)).transpose()
}

/// Whether a reply by `caller` may start `bot`: `caller` has no limit, or
/// its limit lists `bot`. Asked when the reply commits, when the asked bot
/// reads its feed and when it replies, so a limit set after the mention was
/// recorded still holds.
pub(crate) fn allows(db: &Connection, caller: Id, bot: Id) -> Result<bool> {
    Ok(stored(db, caller)?.is_none_or(|may_ask| may_ask.contains(&bot)))
}

/// The limits version of `owner`'s bots, zero before the first change.
fn version(db: &Connection, owner: Id) -> Result<u64> {
    if !has_table(db, "bot_limit_versions")? {
        return Ok(0);
    }
    let version: Option<i64> = db
        .query_row(
            "SELECT version FROM bot_limit_versions WHERE owner=?",
            [owner],
            |r| r.get(0),
        )
        .optional()?;
    counter(version.unwrap_or(0))
}

/// Whether this device already used `op` for a limits set, kept or pruned.
pub(crate) fn op_taken(db: &Connection, key: &[u8], op: Id) -> Result<bool> {
    if has_table(db, "bot_limit_receipts")?
        && db.query_row(
            "SELECT EXISTS(SELECT 1 FROM bot_limit_receipts WHERE actor=? AND op=?)",
            params![key, op],
            |r| r.get(0),
        )?
    {
        return Ok(true);
    }
    retired(db, key, op)
}

/// Operation IDs of pruned receipts. Never evicted while the device can
/// sign, so an ID is never used again by any command kind on that device.
fn retired(db: &Connection, key: &[u8], op: Id) -> Result<bool> {
    if !has_table(db, "bot_limit_retired")? {
        return Ok(false);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM bot_limit_retired WHERE actor=? AND op=?)",
        params![key, op],
        |r| r.get(0),
    )?)
}

/// `bot` is `owner`'s and still registered: active, or waiting for approval.
fn owned(db: &Connection, bot: Id, owner: Id) -> Result<bool> {
    let pending = if has_table(db, "pending_bots")? {
        " OR EXISTS(SELECT 1 FROM pending_bots WHERE bot=?1)"
    } else {
        ""
    };
    Ok(db.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM bots WHERE id=?1 AND owner=?2)
             AND (EXISTS(SELECT 1 FROM active_bots WHERE id=?1){pending})"
        ),
        params![bot, owner],
        |r| r.get(0),
    )?)
}

/// `bot` was ever a bot of this Group, active or not. A limit may name one
/// that is inactive now: a paused bot starts again once it is active, and
/// a removed bot's ID stays valid in a limit but never starts (mentions are
/// recorded and delivered only for active bots).
fn known(db: &Connection, bot: Id) -> Result<bool> {
    Ok(
        db.query_row("SELECT EXISTS(SELECT 1 FROM bots WHERE id=?)", [bot], |r| {
            r.get(0)
        })?,
    )
}

/// Raise `owner`'s limits version by one, inside the change that calls for
/// it, and return the new version. The tables exist: only a write made
/// them, and a version is raised only after one.
fn raise(db: &Connection, owner: Id) -> Result<u64> {
    let next = version(db, owner)?.checked_add(1).ok_or(Limit)?;
    db.execute(
        "INSERT INTO bot_limit_versions VALUES(?,?)
         ON CONFLICT(owner) DO UPDATE SET version=excluded.version",
        params![owner, i64::try_from(next).map_err(|_| Limit)?],
    )?;
    Ok(next)
}

/// A bot was removed: its limit goes with it, and its owner's version goes
/// up, so a reader holding the old one sees the change. Other bots' limits
/// that list it keep the ID, which then starts nothing.
pub(crate) fn forget_bot(db: &Connection, bot: Id) -> Result<()> {
    if !has_table(db, "bot_limits")? {
        return Ok(());
    }
    let owner: Option<Id> = db
        .query_row("SELECT owner FROM bots WHERE id=?", [bot], |r| r.get(0))
        .optional()?;
    if db.execute("DELETE FROM bot_limits WHERE bot=?", [bot])? > 0 {
        if let Some(owner) = owner {
            raise(db, owner)?;
        }
    }
    Ok(())
}

/// A member left: the limits of all their bots go, and their version goes
/// up (it is kept, so it never goes back to a number already used).
pub(crate) fn forget_owner(db: &Connection, member: Id) -> Result<()> {
    if !has_table(db, "bot_limits")? {
        return Ok(());
    }
    let gone = db.execute(
        "DELETE FROM bot_limits WHERE bot IN (SELECT id FROM bots WHERE owner=?)",
        [member],
    )?;
    if gone > 0 {
        raise(db, member)?;
    }
    Ok(())
}

/// The receipt and tombstone tables, for [`crate::channel_prefs::forget_signer`].
pub(crate) const SIGNER_TABLES: [&str; 2] = ["bot_limit_receipts", "bot_limit_retired"];

impl Session<'_> {
    /// The limits of the caller's own bots, by bot, and their limits
    /// version. Only a device of theirs reads them; a bot key is denied.
    /// Only bots the owner can still set a limit on are listed: a bot
    /// disabled with its runner device keeps its row, which still applies
    /// should it run again, but is not shown.
    pub fn bot_limits(&self) -> Result<(u64, Vec<BotLimit>)> {
        self.transaction(TransactionBehavior::Deferred, |db, actor| {
            let Principal::Person { id, .. } = actor else {
                return Err(Denied.into());
            };
            let mut limits = Vec::new();
            if has_table(db, "bot_limits")? {
                let mut q = db.prepare(
                    "SELECT l.bot,l.may_ask FROM bot_limits l JOIN bots b ON b.id=l.bot
                     WHERE b.owner=? ORDER BY l.bot",
                )?;
                let mut rows = q.query([id])?;
                while let Some(r) = rows.next()? {
                    let bot: Id = r.get(0)?;
                    if !owned(db, bot, id)? {
                        continue;
                    }
                    let raw: Vec<u8> = r.get(1)?;
                    limits.push(BotLimit {
                        bot,
                        may_ask: split(&raw)?,
                    });
                }
            }
            Ok((version(db, id)?, limits))
        })
    }

    /// Replace the limits of the caller's own bots that `limits` names, at
    /// their limits version `expected`; the owner's other limits stay. A
    /// limit may list any bot the Group knows, and only those. The
    /// receipt's revision is the limits version after it: one more when
    /// anything changed, the same otherwise. Never changes the Group
    /// revision. With no `execute_at` it only reads this device's receipt
    /// for `op`.
    pub(crate) fn set_bot_limits(
        &self,
        op: Id,
        expected: u64,
        limits: Vec<BotLimit>,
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
            let mut limits = limits;
            spaces_core::rights::normalize_limits(&mut limits)?;
            let intent = Command::SetBotLimits {
                expected,
                limits: limits.clone(),
            }
            .intent(0)?;
            let key = self.key.as_bytes().as_slice();
            let answer = |version: u64| Receipt {
                group: self.group,
                id: self.group,
                revision: version,
            };
            // The first answer, before anything that may have changed since.
            if has_table(db, "bot_limit_receipts")? {
                let saved: Option<([u8; 32], i64)> = db
                    .query_row(
                        "SELECT intent,version FROM bot_limit_receipts WHERE actor=? AND op=?",
                        params![key, op],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                match saved {
                    Some((hash, version)) if hash == intent => {
                        return Ok(answer(counter(version)?))
                    }
                    Some(_) => return Err(Conflict.into()),
                    None => {}
                }
            }
            // Its receipt is gone, but the ID stays used.
            if retired(db, key, op)? || crate::channel_prefs::mute_op_taken(db, self.key, op)? {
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
            // Only the owner's own bots; another's, an admin's or the Group
            // owner's alike are denied without saying whether one exists.
            for limit in &limits {
                if !owned(db, limit.bot, id)? {
                    return Err(Denied.into());
                }
            }
            for limit in &limits {
                for bot in &limit.may_ask {
                    if !known(db, *bot)? {
                        return Err(crate::Error::Request);
                    }
                }
            }
            let current = version(db, id)?;
            if current != expected {
                return Err(Stale.into());
            }
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS bot_limits (
                    bot BLOB PRIMARY KEY CHECK(length(bot)=16),
                    may_ask BLOB NOT NULL CHECK(length(may_ask)%16=0)
                 ) STRICT;
                 CREATE TABLE IF NOT EXISTS bot_limit_versions (
                    owner BLOB PRIMARY KEY CHECK(length(owner)=16),
                    version INTEGER NOT NULL CHECK(version>0)
                 ) STRICT;
                 CREATE TABLE IF NOT EXISTS bot_limit_receipts (
                    actor BLOB NOT NULL REFERENCES devices(pub),
                    op BLOB NOT NULL CHECK(length(op)=16),
                    intent BLOB NOT NULL CHECK(length(intent)=32),
                    version INTEGER NOT NULL CHECK(version>=0),
                    at INTEGER NOT NULL,
                    PRIMARY KEY(actor,op)
                 ) STRICT;
                 CREATE INDEX IF NOT EXISTS bot_limit_receipts_by_age
                    ON bot_limit_receipts(actor,at);
                 CREATE TABLE IF NOT EXISTS bot_limit_retired (
                    actor BLOB NOT NULL,
                    op BLOB NOT NULL CHECK(length(op)=16),
                    PRIMARY KEY(actor,op)
                 ) STRICT;",
            )?;
            let mut changed = false;
            for limit in &limits {
                if stored(db, limit.bot)?.as_ref() == Some(&limit.may_ask) {
                    continue;
                }
                db.execute(
                    "INSERT INTO bot_limits VALUES(?,?)
                     ON CONFLICT(bot) DO UPDATE SET may_ask=excluded.may_ask",
                    params![limit.bot, limit.may_ask.concat()],
                )?;
                changed = true;
            }
            let version = if changed { raise(db, id)? } else { current };
            db.execute(
                "INSERT INTO bot_limit_receipts VALUES(?,?,?,?,?)",
                params![
                    key,
                    op,
                    intent,
                    i64::try_from(version).map_err(|_| Limit)?,
                    i64::try_from(now).map_err(|_| Limit)?
                ],
            )?;
            // As for mutes: only receipts whose signatures have long expired
            // may go, never the device's newest, and each leaves a tombstone.
            let newest: Option<i64> = db
                .query_row(
                    "SELECT at FROM bot_limit_receipts WHERE actor=?
                     ORDER BY at DESC LIMIT 1 OFFSET ?",
                    params![key, KEPT - 1],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(newest) = newest {
                let expired = i64::try_from(now.saturating_sub(REPLAY_MS)).map_err(|_| Limit)?;
                let bounds = params![key, newest.min(expired)];
                db.execute(
                    "INSERT OR IGNORE INTO bot_limit_retired
                     SELECT actor,op FROM bot_limit_receipts WHERE actor=?1 AND at<?2",
                    bounds,
                )?;
                db.execute(
                    "DELETE FROM bot_limit_receipts WHERE actor=?1 AND at<?2",
                    bounds,
                )?;
            }
            Ok(answer(version))
        })
    }
}
