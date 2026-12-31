//! Emoji reactions on channel messages, kept by the server like read marks
//! (owner decision D1 in `docs/groups-files-reactions.md`): no signature,
//! the server decides who may read and so who may react.
//!
//! A trigger drops a message's reactions with the message, and
//! [`forget_member`] and [`forget_left_channel`] drop those of people who can
//! no longer read the channel, where access changes. They are counted in
//! usage, for reporting only: no reaction is ever refused for `max_bytes` or
//! `read_only`.
use crate::{current, retention, stream, Connection, Id, Principal, Result, Session};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use spaces_core::{wire::messages::Outcome, Error::Denied};

/// Owner decision D2: whether members may react in a channel where only
/// admins post. Reacting is not posting.
const MEMBERS_REACT_IN_ADMINS_ONLY: bool = true;

/// Who may react in `channel`: people who can read it (D2), never bots.
fn may_react(db: &Connection, actor: &Principal, channel: Id) -> Result<Id> {
    let Principal::Person { id, .. } = actor else {
        return Err(Denied.into());
    };
    actor.channel(db, channel)?;
    if !MEMBERS_REACT_IN_ADMINS_ONLY {
        crate::channel_prefs::check_post(db, actor, channel)?;
    }
    Ok(*id)
}

/// Whether somebody removed `message`. `None` when it is not in `channel` or
/// no longer kept.
fn removed(db: &Connection, channel: Id, message: Id, floor: u64) -> Result<Option<bool>> {
    Ok(db
        .query_row(
            "SELECT removed FROM messages WHERE id=? AND channel=? AND seq>?",
            params![message, channel, current::integer(floor)?],
            |r| r.get(0),
        )
        .optional()?)
}

/// One message's reaction rows in order: emojis by their first live row,
/// people by their row. Row IDs only grow among live rows, so they order
/// reactions even if the clock stepped back, and each emoji's rows stay
/// together. Each emoji's first row is found once, not once per row, so a
/// message with many reactors reads in one pass: a search by the primary
/// key, one grouping, one sort.
pub(crate) const ROWS_IN_ORDER: &str = "WITH firsts(emoji,first) AS (
        SELECT emoji,min(rowid) FROM reactions WHERE message_id=?1 GROUP BY emoji
     )
     SELECT r.emoji,r.member_id FROM reactions r JOIN firsts f ON f.emoji=r.emoji
     WHERE r.message_id=?1
     ORDER BY f.first,r.rowid";

/// The reactions of `message`, whole.
pub(crate) fn of(db: &Connection, message: Id) -> Result<Vec<(String, Vec<Id>)>> {
    let mut q = db.prepare_cached(ROWS_IN_ORDER)?;
    let mut rows = q.query([message])?;
    let mut out: Vec<(String, Vec<Id>)> = Vec::new();
    while let Some(row) = rows.next()? {
        let (emoji, member) = (row.get(0)?, row.get(1)?);
        match out.last_mut() {
            Some((last, members)) if *last == emoji => members.push(member),
            _ => out.push((emoji, vec![member])),
        }
    }
    Ok(out)
}

/// One member's reactions, by the member index.
pub(crate) const MEMBER_ROWS: &str = "SELECT DISTINCT message_id FROM reactions WHERE member_id=?1";
/// One member's reactions on messages of one channel, by the member index.
pub(crate) const MEMBER_CHANNEL_ROWS: &str = "SELECT DISTINCT r.message_id FROM reactions r
     JOIN messages m ON m.id=r.message_id WHERE r.member_id=?1 AND m.channel=?2";

#[cfg(test)]
thread_local! {
    /// Cleanups run on this thread, so tests can see a command left the
    /// reaction tables alone.
    pub(crate) static CLEANUPS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Drop `member`'s reactions on the messages `sql` finds for them, which
/// changes those messages. Indexed by member: never a whole-table scan.
fn forget(db: &Connection, sql: &str, args: &[&dyn rusqlite::ToSql]) -> Result<()> {
    #[cfg(test)]
    CLEANUPS.with(|c| c.set(c.get() + 1));
    let messages: Vec<Id> = {
        let mut q = db.prepare(sql)?;
        let rows = q.query_map(args, |r| r.get(0))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    let member = args[0];
    for message in messages {
        db.execute(
            "DELETE FROM reactions WHERE message_id=?1 AND member_id=?2",
            rusqlite::params![message, member],
        )?;
        stream::stamp(db, message)?;
    }
    Ok(())
}

/// A member removed or gone: none of their reactions stay. Call in the
/// removal's transaction.
pub(crate) fn forget_member(db: &Connection, member: Id) -> Result<()> {
    forget(db, MEMBER_ROWS, &[&member])
}

/// Who can read `channel` by membership now, before a save may change it.
pub(crate) fn channel_readers(db: &Connection, channel: Id) -> Result<Vec<Id>> {
    let mut q = db.prepare("SELECT member_id FROM channel_members WHERE channel_id=?")?;
    let rows = q.query_map([channel], |r| r.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// After a channel save: drop the reactions in `channel` of each of
/// `before` who is no longer a member. Call in the save's transaction. The
/// general channel is read by every active member and never saved.
pub(crate) fn forget_left_channel(db: &Connection, channel: Id, before: &[Id]) -> Result<()> {
    if before.is_empty() {
        return Ok(());
    }
    let now = channel_readers(db, channel)?;
    let now: std::collections::HashSet<Id> = now.into_iter().collect();
    for member in before.iter().filter(|m| !now.contains(*m)) {
        forget(db, MEMBER_CHANNEL_ROWS, &[member, &channel])?;
    }
    Ok(())
}

impl Session<'_> {
    /// Put the caller's `emoji` on `message`, or take it off. Their other
    /// emojis stay. A write that changes nothing leaves the message's clock
    /// alone. The emoji is checked by the caller.
    pub fn react(
        &self,
        channel: Id,
        message: Id,
        emoji: &str,
        on: bool,
        now: u64,
    ) -> Result<Outcome> {
        self.transaction(TransactionBehavior::Immediate, |db, actor| {
            let member = may_react(db, &actor, channel)?;
            let floor = retention::floor(db, channel, now)?;
            let removed = removed(db, channel, message, floor)?;
            if removed != Some(false) {
                let removed = removed.is_some();
                return Ok(Outcome::Gone { message, removed });
            }
            let changed = if on {
                db.execute(
                    "INSERT INTO reactions VALUES(?,?,?,?) ON CONFLICT DO NOTHING",
                    params![message, member, emoji, current::integer(now)?],
                )?
            } else {
                db.execute(
                    "DELETE FROM reactions WHERE message_id=? AND member_id=? AND emoji=?",
                    params![message, member, emoji],
                )?
            };
            if changed > 0 {
                stream::stamp(db, message)?;
            }
            let current = current::read(db, &actor, channel, floor, message, false)?;
            let current = current.ok_or(crate::Error::Invalid)?;
            Ok(Outcome::Saved(Box::new(current)))
        })
    }
}

#[cfg(test)]
mod tests;
