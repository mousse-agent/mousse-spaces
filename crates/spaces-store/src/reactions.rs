//! Emoji reactions on channel messages, kept by the server like read marks
//! (owner decision D1 in `docs/groups-files-reactions.md`): no signature,
//! the server decides who may read and so who may react.
//!
//! A trigger drops a message's reactions and version with the message, and
//! [`forget_member`] and [`forget_left_channel`] drop those of people who can
//! no longer read the channel, where access changes. Both tables are counted
//! in usage, for reporting only: no reaction is ever refused for `max_bytes`
//! or `read_only`.
//!
//! A message's version row stays while the message exists, also after its
//! last reaction goes: it reads back as that version with no reactions.
//! Version 0 only means nobody ever reacted. It goes with the message.
use crate::{retention, Connection, Id, Principal, Result, Session};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use spaces_core::Error::Denied;

/// Owner decision D2: whether members may react in a channel where only
/// admins post. Reacting is not posting.
const MEMBERS_REACT_IN_ADMINS_ONLY: bool = true;

/// One message's reactions: emojis in order of first reaction, each with
/// its people in order of reaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reactions {
    pub message: Id,
    /// Only grows; zero when the message never had a reaction.
    pub version: u64,
    pub reactions: Vec<(String, Vec<Id>)>,
}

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

/// Whether `message` is in `channel` and neither removed, purged nor hidden
/// by retention.
fn readable(db: &Connection, channel: Id, message: Id, now: u64) -> Result<bool> {
    let seq: Option<i64> = db
        .query_row(
            "SELECT seq FROM messages WHERE id=? AND channel=? AND NOT removed",
            params![message, channel],
            |r| r.get(0),
        )
        .optional()?;
    let Some(seq) = seq.and_then(|s| u64::try_from(s).ok()) else {
        return Ok(false);
    };
    Ok(seq > retention::floor(db, channel, now)?)
}

/// One message's reaction rows in order: emojis by their first live row,
/// people by their row. Row IDs only grow among live rows, so they order
/// reactions even if the clock stepped back, and each emoji's rows stay
/// together. Each emoji's first row is found once, not once per row, so a
/// message with many reactors reads in one pass: a search by the primary
/// key, one grouping, one sort. Parameters: message, skip, take.
pub(crate) const ROWS_IN_ORDER: &str = "WITH firsts(emoji,first) AS (
        SELECT emoji,min(rowid) FROM reactions WHERE message_id=?1 GROUP BY emoji
     )
     SELECT r.emoji,r.member_id FROM reactions r JOIN firsts f ON f.emoji=r.emoji
     WHERE r.message_id=?1
     ORDER BY f.first,r.rowid
     LIMIT ?3 OFFSET ?2";

/// The version of `message` and its reaction rows in order, from row
/// `skip` on, at most `take` of them (all when `None`).
fn read_rows(
    db: &Connection,
    message: Id,
    skip: u64,
    take: Option<u64>,
) -> Result<(u64, Vec<(String, Id)>)> {
    let version: Option<i64> = db
        .query_row(
            "SELECT version FROM reaction_versions WHERE message_id=?",
            [message],
            |r| r.get(0),
        )
        .optional()?;
    let version = version
        .map_or(Ok(0), u64::try_from)
        .map_err(|_| crate::Error::Invalid)?;
    let bound = |n: u64| i64::try_from(n).map_err(|_| crate::Error::Invalid);
    let (skip, take) = (bound(skip)?, take.map(bound).transpose()?.unwrap_or(-1));
    let mut q = db.prepare(ROWS_IN_ORDER)?;
    let rows = q.query_map(rusqlite::params![message, skip, take], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, Id>(1)?))
    })?;
    Ok((version, rows.collect::<rusqlite::Result<_>>()?))
}

/// Rows of one message grouped by emoji, in order.
pub fn group_rows(rows: Vec<(String, Id)>) -> Vec<(String, Vec<Id>)> {
    let mut out: Vec<(String, Vec<Id>)> = Vec::new();
    for (emoji, member) in rows {
        match out.last_mut() {
            Some((last, members)) if *last == emoji => members.push(member),
            _ => out.push((emoji, vec![member])),
        }
    }
    out
}

/// The reactions of `message`, whole.
pub(crate) fn of(db: &Connection, message: Id) -> Result<Vec<(String, Vec<Id>)>> {
    Ok(group_rows(read_rows(db, message, 0, None)?.1))
}

fn read_one(db: &Connection, message: Id) -> Result<Reactions> {
    let (version, rows) = read_rows(db, message, 0, None)?;
    Ok(Reactions {
        message,
        version,
        reactions: group_rows(rows),
    })
}

/// Part of one message's reactions, for a reply that pages: its version and
/// rows `skip..skip+take` in order, with whether more follow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowPage {
    pub version: u64,
    pub rows: Vec<(String, Id)>,
    pub more: bool,
}

/// Raise the version of `message`, creating it at 1, and stamp it with the
/// next change sequence for live delivery.
fn bump(db: &Connection, message: Id) -> Result<()> {
    db.execute("UPDATE reaction_clock SET seq=seq+1", [])?;
    db.execute(
        "INSERT INTO reaction_versions
         SELECT ?,1,seq FROM reaction_clock WHERE true
         ON CONFLICT(message_id) DO UPDATE SET version=version+1,changed=excluded.changed",
        [message],
    )?;
    Ok(())
}

/// One member's reactions, by the member index.
pub(crate) const MEMBER_ROWS: &str = "SELECT message_id FROM reactions WHERE member_id=?1";
/// One member's reactions on messages of one channel, by the member index.
pub(crate) const MEMBER_CHANNEL_ROWS: &str = "SELECT r.message_id FROM reactions r
     JOIN messages m ON m.id=r.message_id WHERE r.member_id=?1 AND m.channel=?2";

#[cfg(test)]
thread_local! {
    /// Cleanups run on this thread, so tests can see a command left the
    /// reaction tables alone.
    pub(crate) static CLEANUPS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Drop `member`'s reactions on the messages `sql` finds for them and raise
/// those messages' versions. Indexed by member: never a whole-table scan.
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
        bump(db, message)?;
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

/// A changed message's channel, message, version and change sequence.
pub type Change = (Id, Id, u64, u64);

impl Session<'_> {
    /// The Group's last reaction change sequence: a live cursor starts here.
    pub fn reaction_head(&self) -> Result<u64> {
        self.transaction(TransactionBehavior::Deferred, |db, _| {
            let seq: i64 = db.query_row("SELECT seq FROM reaction_clock", [], |r| r.get(0))?;
            u64::try_from(seq).map_err(|_| crate::Error::Invalid)
        })
    }

    /// Up to `limit` messages in `channels` whose reactions changed after
    /// change sequence `after`, oldest change first. Access to every
    /// channel is checked.
    pub fn reaction_changes(&self, channels: &[Id], after: u64, limit: u64) -> Result<Vec<Change>> {
        self.transaction(TransactionBehavior::Deferred, |db, actor| {
            for &channel in channels {
                actor.channel(db, channel)?;
            }
            if channels.is_empty() {
                return Ok(Vec::new());
            }
            let marks = vec!["?"; channels.len()].join(",");
            let mut q = db.prepare(&format!(
                "SELECT m.channel,v.message_id,v.version,v.changed
                 FROM reaction_versions v JOIN messages m ON m.id=v.message_id
                 WHERE v.changed>? AND m.channel IN ({marks})
                 ORDER BY v.changed LIMIT ?"
            ))?;
            let mut args: Vec<rusqlite::types::Value> = vec![i64::try_from(after)
                .map_err(|_| crate::Error::Invalid)?
                .into()];
            args.extend(channels.iter().map(|c| c.to_vec().into()));
            args.push(
                i64::try_from(limit)
                    .map_err(|_| crate::Error::Invalid)?
                    .into(),
            );
            let rows = q.query_map(rusqlite::params_from_iter(args), |r| {
                Ok((
                    r.get::<_, Id>(0)?,
                    r.get::<_, Id>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (channel, message, version, changed) = row?;
                let n = |v: i64| u64::try_from(v).map_err(|_| crate::Error::Invalid);
                out.push((channel, message, n(version)?, n(changed)?));
            }
            Ok(out)
        })
    }

    /// The reactions of each message in `messages` that is still readable in
    /// `channel`, in the order asked. Gone or unreadable ones are left out.
    pub fn reactions(&self, channel: Id, messages: &[Id], now: u64) -> Result<Vec<Reactions>> {
        self.transaction(TransactionBehavior::Deferred, |db, actor| {
            actor.channel(db, channel)?;
            let mut out = Vec::with_capacity(messages.len());
            for &message in messages {
                if readable(db, channel, message, now)? {
                    out.push(read_one(db, message)?);
                }
            }
            Ok(out)
        })
    }

    /// Rows `skip..skip+take` of `message`'s reactions in `channel`, in the
    /// order [`Session::reactions`] groups them. `None` when the message is
    /// gone or hidden by retention.
    pub fn reaction_rows(
        &self,
        channel: Id,
        message: Id,
        skip: u64,
        take: u64,
        now: u64,
    ) -> Result<Option<RowPage>> {
        self.transaction(TransactionBehavior::Deferred, |db, actor| {
            actor.channel(db, channel)?;
            if !readable(db, channel, message, now)? {
                return Ok(None);
            }
            let (version, mut rows) = read_rows(db, message, skip, Some(take.saturating_add(1)))?;
            let more = rows.len() as u64 > take;
            rows.truncate(usize::try_from(take).unwrap_or(usize::MAX));
            Ok(Some(RowPage {
                version,
                rows,
                more,
            }))
        })
    }

    /// Set the caller's reaction on `message` to `emoji`, or remove it with
    /// `None`. A write that changes nothing keeps the version. `None` when
    /// the message is gone or hidden by retention. The emoji is checked by
    /// the caller.
    pub fn react(
        &self,
        channel: Id,
        message: Id,
        emoji: Option<&str>,
        now: u64,
    ) -> Result<Option<Reactions>> {
        self.transaction(TransactionBehavior::Immediate, |db, actor| {
            let member = may_react(db, &actor, channel)?;
            if !readable(db, channel, message, now)? {
                return Ok(None);
            }
            let current: Option<String> = db
                .query_row(
                    "SELECT emoji FROM reactions WHERE message_id=? AND member_id=?",
                    params![message, member],
                    |r| r.get(0),
                )
                .optional()?;
            if current.as_deref() == emoji {
                return read_one(db, message).map(Some);
            }
            // A new row, so a changed reaction counts from now.
            db.execute(
                "DELETE FROM reactions WHERE message_id=? AND member_id=?",
                params![message, member],
            )?;
            if let Some(emoji) = emoji {
                let at = i64::try_from(now).map_err(|_| crate::Error::Invalid)?;
                db.execute(
                    "INSERT INTO reactions VALUES(?,?,?,?)",
                    params![message, member, emoji, at],
                )?;
            }
            bump(db, message)?;
            read_one(db, message).map(Some)
        })
    }
}

#[cfg(test)]
mod tests;
