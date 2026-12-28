//! Private conversations under a channel message (permissions plan, stage 4):
//! routing, readers, reader-scoped history, counts and repliers.
//!
//! This layer decides who may read and post, and keeps each reader's view
//! exact. It does not seal content: until per-conversation keys exist the
//! server holds the words, as it does for channels. Nothing exposes it yet.
//!
//! Readers are the people the starter chose, the starter, the Group owner and
//! the owner of each bot in the conversation (permissions plan, section 3).
//! Someone added later reads from the moment they were added.
use crate::{Connection, Id, Principal, Result, Session};
use rusqlite::{params, OptionalExtension, TransactionBehavior::*};
use spaces_core::{wire::Message, Error::*};

/// Who wrote a reply: a person, or a bot (with the owner it posts under).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replier {
    Member(Id),
    Bot { bot: Id, member: Id },
}

/// One private conversation as one reader sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateRow {
    pub id: Id,
    pub channel: Id,
    /// The channel message it is under.
    pub under: Id,
    /// Replies this reader can read: exactly those from `reads_from` on.
    pub count: u64,
    /// Distinct authors of those replies, in the order of their first one.
    pub repliers: Vec<Replier>,
    /// The first sequence this reader may read (1 unless added later).
    pub reads_from: u64,
    pub readers: Vec<Id>,
    pub bots: Vec<Id>,
}

/// A reply as stored: its sequence and signed bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateEntry {
    pub seq: u64,
    pub signed: Vec<u8>,
}

fn tables(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS private_conversations (
            id BLOB PRIMARY KEY CHECK(length(id)=16),
            channel BLOB NOT NULL CHECK(length(channel)=16),
            under BLOB NOT NULL CHECK(length(under)=16),
            starter BLOB NOT NULL CHECK(length(starter)=16)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS private_readers (
            conversation BLOB NOT NULL CHECK(length(conversation)=16),
            member BLOB NOT NULL CHECK(length(member)=16),
            reads_from INTEGER NOT NULL CHECK(reads_from>0),
            PRIMARY KEY(conversation,member)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS private_bots (
            conversation BLOB NOT NULL CHECK(length(conversation)=16),
            bot BLOB NOT NULL CHECK(length(bot)=16),
            PRIMARY KEY(conversation,bot)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS private_messages (
            conversation BLOB NOT NULL CHECK(length(conversation)=16),
            seq INTEGER NOT NULL CHECK(seq>0),
            id BLOB NOT NULL UNIQUE CHECK(length(id)=16),
            member BLOB NOT NULL CHECK(length(member)=16),
            bot BLOB CHECK(bot IS NULL OR length(bot)=16),
            signed BLOB NOT NULL,
            PRIMARY KEY(conversation,seq)
         ) STRICT;",
    )?;
    Ok(())
}

fn exists(db: &Connection) -> Result<bool> {
    crate::bots::has_table(db, "private_conversations")
}

fn counter(n: i64) -> Result<u64> {
    u64::try_from(n).map_err(|_| crate::Error::Invalid)
}

fn integer(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| Limit.into())
}

/// The member a principal reads as: a person, or a bot's owner.
fn reader(db: &Connection, actor: &Principal) -> Result<(Id, Option<Id>)> {
    match actor {
        Principal::Person { id, .. } => Ok((*id, None)),
        Principal::Bot(bot) => {
            let owner: Id =
                db.query_row("SELECT owner FROM active_bots WHERE id=?", [bot], |r| {
                    r.get(0)
                })?;
            Ok((owner, Some(*bot)))
        }
    }
}

fn group_owner(db: &Connection) -> Result<Id> {
    Ok(db.query_row(
        "SELECT id FROM members WHERE role='owner' AND active",
        [],
        |r| r.get(0),
    )?)
}

/// Whether `actor` reads conversation `id`, and from which sequence. A bot
/// reads only conversations it is in; a person only those they are a reader of.
fn reads_from(db: &Connection, actor: &Principal, id: Id) -> Result<Option<u64>> {
    if !exists(db)? {
        return Ok(None);
    }
    match actor {
        Principal::Person { id: me, .. } => db
            .query_row(
                "SELECT reads_from FROM private_readers WHERE conversation=? AND member=?",
                params![id, me],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .map(counter)
            .transpose(),
        Principal::Bot(bot) => {
            let inside: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM private_bots WHERE conversation=? AND bot=?)",
                params![id, bot],
                |r| r.get(0),
            )?;
            Ok(inside.then_some(1))
        }
    }
}

fn head(db: &Connection, id: Id) -> Result<u64> {
    counter(db.query_row(
        "SELECT coalesce(max(seq),0) FROM private_messages WHERE conversation=?",
        [id],
        |r| r.get(0),
    )?)
}

/// Store a reply after checking it is the caller's own, for this conversation.
fn append(
    db: &Connection,
    actor: &Principal,
    key: &spaces_core::PublicKey,
    group: Id,
    id: Id,
    signed: &[u8],
) -> Result<u64> {
    let (m, _) = Message::verify(signed).map_err(|_| Denied)?;
    let (member, bot) = reader(db, actor)?;
    if m.group != group || m.channel != id || m.author != *key || m.member != member {
        return Err(Denied.into());
    }
    if reads_from(db, actor, id)?.is_none() {
        return Err(Denied.into());
    }
    // The same message again is the same reply.
    if let Some(seq) = db
        .query_row(
            "SELECT seq,signed FROM private_messages WHERE id=?",
            [m.id],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?
    {
        return if seq.1 == signed {
            counter(seq.0)
        } else {
            Err(Conflict.into())
        };
    }
    let seq = head(db, id)?.checked_add(1).ok_or(Limit)?;
    db.execute(
        "INSERT INTO private_messages VALUES(?,?,?,?,?,?)",
        params![id, integer(seq)?, m.id, member, bot, signed],
    )?;
    Ok(seq)
}

impl Session<'_> {
    /// Start a private conversation under `under` in `channel`, with the
    /// people and bots chosen, and its first reply. Everyone chosen must be
    /// able to read the channel. The Group owner and the owners of the bots
    /// read it too.
    pub fn private_start(
        &self,
        id: Id,
        channel: Id,
        under: Id,
        with: &[Id],
        bots: &[Id],
        first: &[u8],
    ) -> Result<u64> {
        self.transaction(Immediate, |db, actor| {
            let Principal::Person { id: me, .. } = &actor else {
                return Err(Denied.into());
            };
            let me = *me;
            let place = actor.channel(db, channel)?;
            let parent: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM messages WHERE id=? AND channel=?)",
                params![under, channel],
                |r| r.get(0),
            )?;
            if !parent {
                return Err(Denied.into());
            }
            let (members, channel_bots) = crate::view::selection(db, &actor, &place)?;
            if with.iter().any(|m| members.binary_search(m).is_err())
                || bots.iter().any(|b| channel_bots.binary_search(b).is_err())
            {
                return Err(Denied.into());
            }
            tables(db)?;
            if let Some(existing) = db
                .query_row(
                    "SELECT channel,under,starter FROM private_conversations WHERE id=?",
                    [id],
                    |r| Ok((r.get::<_, Id>(0)?, r.get::<_, Id>(1)?, r.get::<_, Id>(2)?)),
                )
                .optional()?
            {
                // A retry of the same start answers with its first reply.
                if existing != (channel, under, me) {
                    return Err(Conflict.into());
                }
                return append(db, &actor, &self.key, self.group, id, first);
            }
            db.execute(
                "INSERT INTO private_conversations VALUES(?,?,?,?)",
                params![id, channel, under, me],
            )?;
            let mut readers: Vec<Id> = with.to_vec();
            readers.push(me);
            readers.push(group_owner(db)?);
            for bot in bots {
                db.execute("INSERT INTO private_bots VALUES(?,?)", params![id, bot])?;
                readers.push(db.query_row(
                    "SELECT owner FROM active_bots WHERE id=?",
                    [bot],
                    |r| r.get(0),
                )?);
            }
            readers.sort_unstable();
            readers.dedup();
            for m in &readers {
                db.execute("INSERT INTO private_readers VALUES(?,?,1)", params![id, m])?;
            }
            append(db, &actor, &self.key, self.group, id, first)
        })
    }

    /// A reply in a conversation the caller reads.
    pub fn private_send(&self, id: Id, signed: &[u8]) -> Result<u64> {
        self.transaction(Immediate, |db, actor| {
            append(db, &actor, &self.key, self.group, id, signed)
        })
    }

    /// Add a person who can read the channel. They read from now on.
    pub fn private_add(&self, id: Id, member: Id) -> Result<()> {
        self.transaction(Immediate, |db, actor| {
            if reads_from(db, &actor, id)?.is_none() || matches!(actor, Principal::Bot(_)) {
                return Err(Denied.into());
            }
            let channel: Id = db.query_row(
                "SELECT channel FROM private_conversations WHERE id=?",
                [id],
                |r| r.get(0),
            )?;
            let place = actor.channel(db, channel)?;
            let (members, _) = crate::view::selection(db, &actor, &place)?;
            if members.binary_search(&member).is_err() {
                return Err(Denied.into());
            }
            let from = head(db, id)? + 1;
            db.execute(
                "INSERT OR IGNORE INTO private_readers VALUES(?,?,?)",
                params![id, member, integer(from)?],
            )?;
            Ok(())
        })
    }

    /// Replies from `after` on that the caller may read, oldest first.
    pub fn private_open(&self, id: Id, after: u64) -> Result<Vec<PrivateEntry>> {
        self.transaction(Deferred, |db, actor| {
            let from = reads_from(db, &actor, id)?.ok_or(Denied)?;
            let start = integer(from.max(after.saturating_add(1)))?;
            let mut q = db.prepare(
                "SELECT seq,signed FROM private_messages WHERE conversation=? AND seq>=? ORDER BY seq",
            )?;
            let rows = q.query_map(params![id, start], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
            rows.map(|r| {
                let (seq, signed) = r?;
                Ok(PrivateEntry { seq: counter(seq)?, signed })
            })
            .collect()
        })
    }

    /// The private conversations in `channel` the caller reads, each with
    /// its exact count and repliers as this caller sees them.
    pub fn private_list(&self, channel: Id) -> Result<Vec<PrivateRow>> {
        self.transaction(Deferred, |db, actor| {
            actor.channel(db, channel)?;
            if !exists(db)? {
                return Ok(Vec::new());
            }
            let ids: Vec<Id> = {
                let mut q = db.prepare("SELECT id FROM private_conversations WHERE channel=? ORDER BY id")?;
                let rows = q.query_map([channel], |r| r.get::<_, Id>(0))?;
                rows.collect::<std::result::Result<_, _>>()?
            };
            let mut out = Vec::new();
            for id in ids {
                let Some(from) = reads_from(db, &actor, id)? else {
                    continue;
                };
                let under: Id = db.query_row(
                    "SELECT under FROM private_conversations WHERE id=?",
                    [id],
                    |r| r.get(0),
                )?;
                let mut q = db.prepare(
                    "SELECT member,bot FROM private_messages WHERE conversation=? AND seq>=? ORDER BY seq",
                )?;
                let authors = q
                    .query_map(params![id, integer(from)?], |r| {
                        Ok((r.get::<_, Id>(0)?, r.get::<_, Option<Id>>(1)?))
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                let mut repliers: Vec<Replier> = Vec::new();
                for (member, bot) in &authors {
                    let who = match bot {
                        Some(bot) => Replier::Bot { bot: *bot, member: *member },
                        None => Replier::Member(*member),
                    };
                    if !repliers.contains(&who) {
                        repliers.push(who);
                    }
                }
                let list = |sql: &str| -> Result<Vec<Id>> {
                    let mut q = db.prepare(sql)?;
                    let rows = q.query_map([id], |r| r.get::<_, Id>(0))?;
                    Ok(rows.collect::<std::result::Result<_, _>>()?)
                };
                out.push(PrivateRow {
                    id,
                    channel,
                    under,
                    count: authors.len() as u64,
                    repliers,
                    reads_from: from,
                    readers: list("SELECT member FROM private_readers WHERE conversation=? ORDER BY member")?,
                    bots: list("SELECT bot FROM private_bots WHERE conversation=? ORDER BY bot")?,
                });
            }
            Ok(out)
        })
    }
}

/// A member left the Group: they read no private conversation any more.
pub(crate) fn forget_member(db: &Connection, member: Id) -> Result<()> {
    if exists(db)? {
        db.execute("DELETE FROM private_readers WHERE member=?", [member])?;
    }
    Ok(())
}

/// A bot was removed: it is in no private conversation any more.
pub(crate) fn forget_bot(db: &Connection, bot: Id) -> Result<()> {
    if exists(db)? {
        db.execute("DELETE FROM private_bots WHERE bot=?", [bot])?;
    }
    Ok(())
}
