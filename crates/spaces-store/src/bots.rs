//! Bot sessions and mentions. A bot reads and posts only in channels it was
//! given, and only a person's message records a mention that invokes a bot.
use crate::{
    exchange::Page, view::revision, Connection, Error, Id, Principal, Result, Service, Session,
};
use rusqlite::{params, OptionalExtension, TransactionBehavior::Deferred};
use spaces_core::{
    wire::{directory, Login, Meta, Proof},
    Error::*,
    PublicKey,
};

/// One mention of this bot by a person, in a channel the bot can still read.
pub struct Mention {
    /// Pass the last cursor back to read later mentions.
    pub cursor: u64,
    pub channel: Id,
    pub seq: u64,
    pub committed: u64,
    pub signed: Vec<u8>,
    pub meta: Vec<u8>,
}

/// What a bot learns when it opens a session.
pub struct BotIdentity {
    pub bot: Id,
    pub owner: Id,
    pub revision: u64,
}

/// Only the reads and writes exposed to an authenticated bot socket.
/// Every call re-derives the bot from its key, so removal ends access at once.
pub struct BotSession<'a>(Session<'a>);

impl Service {
    pub fn bot(&self, proof: &Proof) -> Result<BotSession<'_>> {
        if !matches!(proof.login(), Login::Bot) {
            return Err(Denied.into());
        }
        let group = proof.group().ok_or(Denied)?;
        let db = self.remote_database(group)?;
        let session = Session {
            source: crate::Source::Local(self),
            group,
            key: proof.actor(),
        };
        if !matches!(session.principal(&db)?, Principal::Bot(_)) {
            return Err(Denied.into());
        }
        Ok(BotSession(session))
    }
}

impl BotSession<'_> {
    pub fn identity(&self) -> Result<BotIdentity> {
        self.0.transaction(Deferred, |db, actor| {
            let Principal::Bot(bot) = actor else {
                return Err(Denied.into());
            };
            let (owner, _) = binding(db, bot)?;
            Ok(BotIdentity {
                bot,
                owner,
                revision: revision(db)?,
            })
        })
    }

    pub fn channel_list(
        &self,
        after: Option<Id>,
        limit: u64,
    ) -> Result<directory::Page<directory::ChannelSummary>> {
        self.0.channel_list(after, limit)
    }

    pub fn history(&self, channel: Id, before: Option<u64>, limit: u64) -> Result<Page> {
        self.0.history(channel, before, limit)
    }

    /// A bot's reply must carry an annotation naming the bot.
    pub fn send(&self, signed: &[u8], meta: &[u8], now: u64) -> Result<crate::Ack> {
        self.0.send_with(signed, Some(meta), now)
    }

    /// Look up a reply this bot already sent, by ID. Never sends.
    pub fn sent(&self, id: Id) -> Result<Option<crate::Ack>> {
        self.0.sent(id)
    }

    /// Mentions of this bot by people after `after`, oldest first, only in
    /// channels the bot can read now.
    pub fn mentions(&self, after: u64, limit: u64) -> Result<Vec<Mention>> {
        if !(1..=12).contains(&limit) {
            return Err(Limit.into());
        }
        let after = i64::try_from(after).map_err(|_| Limit)?;
        self.0.transaction(Deferred, |db, actor| {
            let Principal::Bot(bot) = actor else {
                return Err(Denied.into());
            };
            if !has_table(db, "mentions")? {
                return Ok(Vec::new());
            }
            let visible: Vec<Id> = actor.channels(db)?.into_iter().map(|c| c.id).collect();
            let mut q = db.prepare(
                "SELECT x.seq,m.channel,m.seq,m.committed,m.signed,a.signed FROM mentions x
                 JOIN messages m ON m.id=x.message JOIN message_meta a ON a.message=m.id WHERE x.bot=? AND x.seq>? ORDER BY x.seq",
            )?;
            let mut rows = q.query(params![bot, after])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                let channel: Id = r.get(1)?;
                if !visible.contains(&channel) {
                    continue;
                }
                out.push(Mention {
                    cursor: counter(r.get(0)?)?,
                    channel,
                    seq: counter(r.get(2)?)?,
                    committed: counter(r.get(3)?)?,
                    signed: r.get(4)?,
                    meta: r.get(5)?,
                });
                if out.len() as u64 == limit {
                    break;
                }
            }
            Ok(out)
        })
    }
}

fn counter(n: i64) -> Result<u64> {
    u64::try_from(n).map_err(|_| Error::Invalid)
}

fn has_table(db: &Connection, name: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)",
        [name],
        |r| r.get(0),
    )?)
}

/// The owner and runner device key of an active bot.
pub(crate) fn binding(db: &Connection, bot: Id) -> Result<(Id, Vec<u8>)> {
    Ok(db
        .query_row(
            "SELECT b.owner,d.pub FROM active_bots b JOIN devices d ON d.id=b.runner WHERE b.id=?",
            [bot],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or(Denied)?)
}

/// The device key a message is stored under. A bot's reply is stored under
/// its owner and runner device, and must name the bot in its annotation.
pub(crate) fn stored_author(
    db: &Connection,
    actor: &Principal,
    key: PublicKey,
    member: Id,
    bot: Option<Id>,
) -> Result<Vec<u8>> {
    match actor {
        Principal::Person { id, .. } if *id == member && bot.is_none() => {
            Ok(key.as_bytes().to_vec())
        }
        Principal::Bot(me) if bot == Some(*me) => {
            let (owner, runner) = binding(db, *me)?;
            if owner != member {
                return Err(Denied.into());
            }
            Ok(runner)
        }
        _ => Err(Denied.into()),
    }
}

/// Whether this principal wrote the stored message.
pub(crate) fn wrote(
    db: &Connection,
    actor: &Principal,
    key: PublicKey,
    message: Id,
    member: Id,
    author: &[u8],
) -> Result<bool> {
    let marked: Option<Id> = if has_table(db, "message_meta")? {
        db.query_row(
            "SELECT bot FROM message_meta WHERE message=?",
            [message],
            |r| r.get(0),
        )
        .optional()?
        .flatten()
    } else {
        None
    };
    Ok(match actor {
        Principal::Person { id, .. } => {
            *id == member && marked.is_none() && author == key.as_bytes().as_slice()
        }
        Principal::Bot(me) => marked == Some(*me),
    })
}

/// Every mention must name an active bot with access to the channel.
pub(crate) fn check_mentions(db: &Connection, channel: Id, mentions: &[Id]) -> Result<()> {
    for bot in mentions {
        let allowed: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM active_bots WHERE id=?1 AND (
                (SELECT is_general FROM channels WHERE id=?2)
                OR EXISTS(SELECT 1 FROM channel_bots WHERE channel_id=?2 AND bot_id=?1)))",
            params![bot, channel],
            |r| r.get(0),
        )?;
        if !allowed {
            return Err(Denied.into());
        }
    }
    Ok(())
}

/// The history column that returns a message's annotation, if any are stored.
pub(crate) fn meta_column(db: &Connection) -> Result<&'static str> {
    Ok(if has_table(db, "message_meta")? {
        "(SELECT signed FROM message_meta WHERE message=messages.id)"
    } else {
        "NULL"
    })
}

/// Keep a message's annotation and record a person's mentions. A bot's own
/// mentions stay in its signed annotation but never invoke another bot.
pub(crate) fn record(db: &Connection, meta: &Meta, raw: &[u8], actor: &Principal) -> Result<()> {
    // Added lazily so existing Groups work unchanged until a bot takes part.
    // The trigger keeps retention purges working with or without enforced keys.
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS message_meta (
            message BLOB PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
            bot BLOB REFERENCES bots(id),
            signed BLOB NOT NULL CHECK(length(signed) BETWEEN 1 AND 1024)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS mentions (
            seq INTEGER PRIMARY KEY,
            message BLOB NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
            bot BLOB NOT NULL REFERENCES bots(id),
            UNIQUE(bot,message)
         ) STRICT;
         CREATE TRIGGER IF NOT EXISTS forget_message_meta AFTER DELETE ON messages
         BEGIN
            DELETE FROM mentions WHERE message=OLD.id;
            DELETE FROM message_meta WHERE message=OLD.id;
         END;",
    )?;
    db.execute(
        "INSERT INTO message_meta VALUES(?,?,?)",
        params![meta.message, meta.bot, raw],
    )?;
    if matches!(actor, Principal::Bot(_)) {
        return Ok(());
    }
    for target in &meta.mentions {
        db.execute(
            "INSERT INTO mentions(message,bot) VALUES(?,?)",
            params![meta.message, target],
        )?;
    }
    Ok(())
}
