//! Private conversations under a channel message (permissions plan, stage 4):
//! routing, readers, reader-scoped history, counts and repliers.
//!
//! This layer decides who may read and post, and keeps each reader's view
//! exact. Content is sealed on the devices: a reply's text is ciphertext and
//! each epoch's key record is opaque bytes here. The store keeps only whom a
//! record was sealed for, so it can refuse a send or a record that does not
//! match the current readers. Nothing exposes it yet.
//!
//! The epoch advances on every change of readers or bots. A send names its
//! epoch; one under an old epoch, or before the current epoch has a key
//! record, is refused with [`crate::Error::ReadersChanged`] and not stored.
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

/// A reply as stored: its sequence, the epoch it was sealed under and its
/// signed bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateEntry {
    pub seq: u64,
    pub epoch: u64,
    pub signed: Vec<u8>,
}

/// A key record offered for the current epoch. The store does not read
/// `record`; it keeps whom it was sealed for and checks they are exactly the
/// conversation's readers and bots now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochKey {
    pub readers: Vec<Id>,
    pub bots: Vec<Id>,
    pub record: Vec<u8>,
}

/// The key record of one epoch, as a reader fetches it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateKey {
    pub epoch: u64,
    pub record: Vec<u8>,
}

/// What a reader opens: the epoch to send under, the replies it may read
/// and the key records it may use for them and for the current epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateOpen {
    pub epoch: u64,
    pub entries: Vec<PrivateEntry>,
    pub keys: Vec<PrivateKey>,
}

fn tables(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS private_conversations (
            id BLOB PRIMARY KEY CHECK(length(id)=16),
            channel BLOB NOT NULL CHECK(length(channel)=16),
            under BLOB NOT NULL CHECK(length(under)=16),
            starter BLOB NOT NULL CHECK(length(starter)=16),
            epoch INTEGER NOT NULL CHECK(epoch>0)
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
            epoch INTEGER NOT NULL CHECK(epoch>0),
            id BLOB NOT NULL UNIQUE CHECK(length(id)=16),
            member BLOB NOT NULL CHECK(length(member)=16),
            bot BLOB CHECK(bot IS NULL OR length(bot)=16),
            signed BLOB NOT NULL,
            PRIMARY KEY(conversation,seq)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS private_keys (
            conversation BLOB NOT NULL CHECK(length(conversation)=16),
            epoch INTEGER NOT NULL CHECK(epoch>0),
            readers BLOB NOT NULL CHECK(length(readers)%16=0),
            bots BLOB NOT NULL CHECK(length(bots)%16=0),
            record BLOB NOT NULL,
            PRIMARY KEY(conversation,epoch)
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

fn current_epoch(db: &Connection, id: Id) -> Result<u64> {
    counter(db.query_row(
        "SELECT epoch FROM private_conversations WHERE id=?",
        [id],
        |r| r.get(0),
    )?)
}

/// Readers or bots changed: what was sealed before no longer covers them.
fn advance(db: &Connection, id: Id) -> Result<()> {
    db.execute(
        "UPDATE private_conversations SET epoch=epoch+1 WHERE id=?",
        [id],
    )?;
    Ok(())
}

fn sorted(ids: &[Id]) -> Vec<Id> {
    let mut ids = ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    ids
}

fn ids(blob: &[u8]) -> Result<Vec<Id>> {
    if blob.len() % 16 != 0 {
        return Err(crate::Error::Invalid);
    }
    blob.chunks_exact(16)
        .map(|c| Id::try_from(c).map_err(|_| crate::Error::Invalid))
        .collect()
}

/// The current readers and bots, each sorted.
fn members(db: &Connection, id: Id) -> Result<(Vec<Id>, Vec<Id>)> {
    let list = |sql: &str| -> Result<Vec<Id>> {
        let mut q = db.prepare(sql)?;
        let rows = q.query_map([id], |r| r.get::<_, Id>(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    };
    Ok((
        list("SELECT member FROM private_readers WHERE conversation=? ORDER BY member")?,
        list("SELECT bot FROM private_bots WHERE conversation=? ORDER BY bot")?,
    ))
}

/// Keep `key` as the record of `epoch`, once. It must be sealed for exactly
/// the current readers and bots; the same record again is the same store.
fn store_key(db: &Connection, id: Id, epoch: u64, key: &EpochKey) -> Result<()> {
    let (readers, bots) = members(db, id)?;
    if key.record.is_empty() || sorted(&key.readers) != readers || sorted(&key.bots) != bots {
        return Err(Denied.into());
    }
    if let Some(record) = db
        .query_row(
            "SELECT record FROM private_keys WHERE conversation=? AND epoch=?",
            params![id, integer(epoch)?],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()?
    {
        return if record == key.record {
            Ok(())
        } else {
            Err(Conflict.into())
        };
    }
    db.execute(
        "INSERT INTO private_keys VALUES(?,?,?,?,?)",
        params![
            id,
            integer(epoch)?,
            readers.concat(),
            bots.concat(),
            key.record
        ],
    )?;
    Ok(())
}

/// Store a reply after checking it is the caller's own, for this
/// conversation, sealed under the current epoch's key.
fn append(
    db: &Connection,
    actor: &Principal,
    key: &spaces_core::PublicKey,
    group: Id,
    id: Id,
    epoch: u64,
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
    if let Some((seq, stored, at)) = db
        .query_row(
            "SELECT seq,signed,epoch FROM private_messages WHERE id=?",
            [m.id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?
    {
        return if stored == signed && counter(at)? == epoch {
            counter(seq)
        } else {
            Err(Conflict.into())
        };
    }
    let current = current_epoch(db, id)?;
    let keyed: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM private_keys WHERE conversation=? AND epoch=?)",
        params![id, integer(current)?],
        |r| r.get(0),
    )?;
    if epoch != current || !keyed {
        return Err(crate::Error::ReadersChanged);
    }
    let seq = head(db, id)?.checked_add(1).ok_or(Limit)?;
    db.execute(
        "INSERT INTO private_messages(conversation,seq,epoch,id,member,bot,signed)
         VALUES(?,?,?,?,?,?,?)",
        params![
            id,
            integer(seq)?,
            integer(epoch)?,
            m.id,
            member,
            bot,
            signed
        ],
    )?;
    Ok(seq)
}

impl Session<'_> {
    /// Start a private conversation under `under` in `channel`, with the
    /// people chosen and the bots `key` was sealed for, its epoch 1 key record
    /// and its first reply. Everyone chosen must be able to read the channel.
    /// The Group owner and the owners of the bots read it too, so `key` must
    /// name them among its readers.
    pub fn private_start(
        &self,
        id: Id,
        channel: Id,
        under: Id,
        with: &[Id],
        first: &[u8],
        key: &EpochKey,
    ) -> Result<u64> {
        self.transaction(Immediate, |db, actor| {
            let Principal::Person { id: me, .. } = &actor else {
                return Err(Denied.into());
            };
            let me = *me;
            let bots = sorted(&key.bots);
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
                let record: Option<Vec<u8>> = db
                    .query_row(
                        "SELECT record FROM private_keys WHERE conversation=? AND epoch=1",
                        [id],
                        |r| r.get(0),
                    )
                    .optional()?;
                if existing != (channel, under, me) || record.as_ref() != Some(&key.record) {
                    return Err(Conflict.into());
                }
                return append(db, &actor, &self.key, self.group, id, 1, first);
            }
            db.execute(
                "INSERT INTO private_conversations VALUES(?,?,?,?,1)",
                params![id, channel, under, me],
            )?;
            let mut readers: Vec<Id> = with.to_vec();
            readers.push(me);
            readers.push(group_owner(db)?);
            for bot in &bots {
                db.execute("INSERT INTO private_bots VALUES(?,?)", params![id, bot])?;
                readers.push(db.query_row(
                    "SELECT owner FROM active_bots WHERE id=?",
                    [bot],
                    |r| r.get(0),
                )?);
            }
            for m in sorted(&readers) {
                db.execute("INSERT INTO private_readers VALUES(?,?,1)", params![id, m])?;
            }
            store_key(db, id, 1, key)?;
            append(db, &actor, &self.key, self.group, id, 1, first)
        })
    }

    /// A reply in a conversation the caller reads, sealed under `epoch`.
    /// Refused with [`crate::Error::ReadersChanged`] unless `epoch` is the
    /// current one and has a key record; nothing is stored then.
    pub fn private_send(&self, id: Id, epoch: u64, signed: &[u8]) -> Result<u64> {
        self.transaction(Immediate, |db, actor| {
            append(db, &actor, &self.key, self.group, id, epoch, signed)
        })
    }

    /// Add a person who can read the channel. They read from now on, and
    /// the conversation moves to a new epoch that needs a new key record.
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
            if db.execute(
                "INSERT OR IGNORE INTO private_readers VALUES(?,?,?)",
                params![id, member, integer(from)?],
            )? == 1
            {
                advance(db, id)?;
            }
            Ok(())
        })
    }

    /// Remove a reader. Only the starter or the Group owner may, and neither
    /// the Group owner nor the owner of a bot in the conversation can be
    /// removed. The removed reader gets nothing further, also of older
    /// replies, and the conversation moves to a new epoch. Removing someone
    /// who is not a reader changes nothing.
    pub fn private_remove(&self, id: Id, member: Id) -> Result<()> {
        self.transaction(Immediate, |db, actor| {
            let Principal::Person { id: me, .. } = &actor else {
                return Err(Denied.into());
            };
            if reads_from(db, &actor, id)?.is_none() {
                return Err(Denied.into());
            }
            let starter: Id = db.query_row(
                "SELECT starter FROM private_conversations WHERE id=?",
                [id],
                |r| r.get(0),
            )?;
            let owner = group_owner(db)?;
            let owns_bot: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM private_bots p JOIN bots b ON b.id=p.bot
                 WHERE p.conversation=? AND b.owner=?)",
                params![id, member],
                |r| r.get(0),
            )?;
            if (*me != starter && *me != owner) || member == owner || owns_bot {
                return Err(Denied.into());
            }
            if db.execute(
                "DELETE FROM private_readers WHERE conversation=? AND member=?",
                params![id, member],
            )? == 1
            {
                advance(db, id)?;
            }
            Ok(())
        })
    }

    /// Store the key record of the current epoch, once. Only someone who
    /// reads the conversation may, and only for exactly its current readers
    /// and bots. An old `epoch` is refused with
    /// [`crate::Error::ReadersChanged`]; a different record for an epoch
    /// that already has one conflicts.
    pub fn private_rekey(&self, id: Id, epoch: u64, key: &EpochKey) -> Result<()> {
        self.transaction(Immediate, |db, actor| {
            if reads_from(db, &actor, id)?.is_none() {
                return Err(Denied.into());
            }
            if epoch != current_epoch(db, id)? {
                return Err(crate::Error::ReadersChanged);
            }
            store_key(db, id, epoch, key)
        })
    }

    /// Replies from `after` on that the caller may read, oldest first, with
    /// the current epoch and the key records the caller may use: those of
    /// the epochs of the replies it reads and of the current epoch, each
    /// only if it was sealed for the caller.
    pub fn private_open(&self, id: Id, after: u64) -> Result<PrivateOpen> {
        self.transaction(Deferred, |db, actor| {
            let from = reads_from(db, &actor, id)?.ok_or(Denied)?;
            let start = integer(from.max(after.saturating_add(1)))?;
            let mut q = db.prepare(
                "SELECT seq,epoch,signed FROM private_messages
                 WHERE conversation=? AND seq>=? ORDER BY seq",
            )?;
            let rows = q.query_map(params![id, start], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            })?;
            let entries = rows
                .map(|r| {
                    let (seq, epoch, signed) = r?;
                    Ok(PrivateEntry {
                        seq: counter(seq)?,
                        epoch: counter(epoch)?,
                        signed,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            let epoch = current_epoch(db, id)?;
            let mut q = db.prepare(
                "SELECT epoch,readers,bots,record FROM private_keys WHERE conversation=?1
                 AND (epoch=?2 OR epoch IN
                      (SELECT epoch FROM private_messages WHERE conversation=?1 AND seq>=?3))
                 ORDER BY epoch",
            )?;
            let rows = q.query_map(params![id, integer(epoch)?, integer(from)?], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            })?;
            let mut keys = Vec::new();
            for row in rows {
                let (at, readers, bots, record) = row?;
                let mine = match &actor {
                    Principal::Person { id: me, .. } => ids(&readers)?.contains(me),
                    Principal::Bot(bot) => ids(&bots)?.contains(bot),
                };
                if mine {
                    keys.push(PrivateKey {
                        epoch: counter(at)?,
                        record,
                    });
                }
            }
            Ok(PrivateOpen {
                epoch,
                entries,
                keys,
            })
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
                let (readers, bots) = members(db, id)?;
                out.push(PrivateRow {
                    id,
                    channel,
                    under,
                    count: authors.len() as u64,
                    repliers,
                    reads_from: from,
                    readers,
                    bots,
                });
            }
            Ok(out)
        })
    }
}

/// A member left the Group: they read no private conversation any more, nor
/// do their bots. Each conversation they or their bots were in moves to a
/// new epoch.
pub(crate) fn forget_member(db: &Connection, member: Id) -> Result<()> {
    if exists(db)? {
        db.execute(
            "UPDATE private_conversations SET epoch=epoch+1 WHERE id IN (
                SELECT conversation FROM private_readers WHERE member=?1
                UNION SELECT p.conversation FROM private_bots p JOIN bots b ON b.id=p.bot
                      WHERE b.owner=?1)",
            [member],
        )?;
        db.execute(
            "DELETE FROM private_bots WHERE bot IN (SELECT id FROM bots WHERE owner=?)",
            [member],
        )?;
        db.execute("DELETE FROM private_readers WHERE member=?", [member])?;
    }
    Ok(())
}

/// A bot was removed: it is in no private conversation any more, and each
/// it was in moves to a new epoch.
pub(crate) fn forget_bot(db: &Connection, bot: Id) -> Result<()> {
    if exists(db)? {
        db.execute(
            "UPDATE private_conversations SET epoch=epoch+1
             WHERE id IN (SELECT conversation FROM private_bots WHERE bot=?)",
            [bot],
        )?;
        db.execute("DELETE FROM private_bots WHERE bot=?", [bot])?;
    }
    Ok(())
}
