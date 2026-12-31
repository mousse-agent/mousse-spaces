//! Bot sessions and mentions. A bot reads and posts only in channels it was
//! given, and only a person's message records a mention that invokes a bot.
use crate::{
    exchange::Page, view::revision, Connection, Error, Id, Principal, Result, Service, Session,
};
use rusqlite::{params, OptionalExtension, TransactionBehavior::Deferred};
use spaces_core::{
    wire::{directory, Hash, Login, Message, Meta, Proof},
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
    /// The signed mentions extension, when the message has one.
    pub extension: Option<Vec<u8>>,
    /// Whether the v1 annotation names this bot. When only the extension
    /// does, a reader from before Stage W can't see why it was mentioned.
    pub in_annotation: bool,
    /// The signed file record (`files-v1`), if the message has files. The
    /// bot reads them with [`BotSession::file_read`].
    pub files: Option<Vec<u8>>,
    /// The signed body record (`parts-v1`) when the message is a long one;
    /// its text is then the lead-in.
    pub body: Option<Vec<u8>>,
    /// Whether its author may ask this bot now. A reply to it is refused
    /// otherwise; with no right saved, always true. For a bot's mention: its
    /// root's author and the calling bot's owner both may.
    pub allowed: bool,
    /// Set for a mention in another bot's reply ([`BotSession::mentions_with`]).
    pub ask: Option<Ask>,
}

/// Where a bot's mention of this bot comes from.
pub struct Ask {
    /// The bot whose reply mentions this one.
    pub caller: Id,
    /// The person's message the chain started from, still served: its
    /// author, signed bytes and annotation.
    pub asker: Id,
    pub root: Vec<u8>,
    pub root_meta: Vec<u8>,
}

/// A reply this bot committed, and whether retention has since removed it.
#[derive(Clone, Debug, PartialEq)]
pub struct Sent {
    pub ack: crate::Ack,
    pub purged: bool,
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
        let session = Session {
            source: crate::Source::Local(self),
            group,
            key: proof.actor(),
        };
        self.with_remote(group, |db| checked_bot(session, db))
    }
}

/// A bot session, only for a key registered as an active bot.
pub(crate) fn checked_bot<'a>(session: Session<'a>, db: &Connection) -> Result<BotSession<'a>> {
    if !matches!(session.principal(db)?, Principal::Bot(_)) {
        return Err(Denied.into());
    }
    Ok(BotSession(session))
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

    /// Files of a message that mentions this bot, and no others.
    pub fn file_read(
        &self,
        channel: Id,
        message: Id,
        index: u64,
        offset: u64,
        now: u64,
    ) -> Result<crate::FileBytes> {
        self.0.file_read(channel, message, index, offset, now)
    }

    /// A long body of a message in a channel this bot reads (`parts-v1`).
    pub fn body_read(
        &self,
        channel: Id,
        message: Id,
        offset: u64,
        now: u64,
    ) -> Result<crate::BodyBytes> {
        self.0.body_read(channel, message, offset, now)
    }

    /// A bot's reply must carry an annotation naming the bot, and names the
    /// mention it answers when the bot has an `answer` right saved.
    pub fn send(
        &self,
        signed: &[u8],
        meta: &[u8],
        reply_to: Option<Id>,
        now: u64,
    ) -> Result<crate::Ack> {
        self.0.send_reply(signed, Some(meta), reply_to, now)
    }

    /// [`Self::send`], with the server's confirmed rights asked at commit.
    pub fn send_answered(
        &self,
        signed: &[u8],
        meta: &[u8],
        reply_to: Option<Id>,
        answers: Option<&mut dyn crate::Answers>,
        now: u64,
    ) -> Result<crate::Ack> {
        self.0
            .send_reply_answered(signed, Some(meta), reply_to, answers, now)
    }

    /// [`Self::send`] with the bot owner's answer authorization, which a
    /// personal bot's reply needs (`wire::answer`, PENDING REVIEW).
    pub fn send_authorized(
        &self,
        signed: &[u8],
        meta: &[u8],
        reply_to: Option<Id>,
        authorization: Option<&[u8]>,
        now: u64,
    ) -> Result<crate::Ack> {
        self.0
            .send_authorized(signed, Some(meta), reply_to, authorization, now)
    }

    /// [`Self::send_full`] with the mentions extension (`wire::mentions`).
    #[allow(clippy::too_many_arguments)]
    pub fn send_extended(
        &self,
        signed: &[u8],
        meta: &[u8],
        extension: Option<&[u8]>,
        reply_to: Option<Id>,
        answers: Option<&mut dyn crate::Answers>,
        authorization: Option<&[u8]>,
        now: u64,
    ) -> Result<crate::Ack> {
        self.send_guarded(
            signed,
            meta,
            extension,
            reply_to,
            answers,
            authorization,
            None,
            now,
        )
    }

    /// [`Self::send_extended`] that commits only while the Group is at the
    /// `expected` revision (`guarded-send-v1`), else `stale_revision`.
    #[allow(clippy::too_many_arguments)]
    pub fn send_guarded(
        &self,
        signed: &[u8],
        meta: &[u8],
        extension: Option<&[u8]>,
        reply_to: Option<Id>,
        answers: Option<&mut dyn crate::Answers>,
        authorization: Option<&[u8]>,
        expected: Option<u64>,
        now: u64,
    ) -> Result<crate::Ack> {
        let extra = crate::exchange::Extra {
            extension,
            files: None,
            body: None,
            expected,
        };
        self.0.send_records(
            signed,
            Some(meta),
            extra,
            reply_to,
            answers,
            authorization,
            now,
        )
    }

    /// [`Self::send`] with both: the server's confirmed rights for a Group
    /// bot and its owner's authorization for a personal bot. The bot socket
    /// uses this one.
    pub fn send_full(
        &self,
        signed: &[u8],
        meta: &[u8],
        reply_to: Option<Id>,
        answers: Option<&mut dyn crate::Answers>,
        authorization: Option<&[u8]>,
        now: u64,
    ) -> Result<crate::Ack> {
        self.0
            .send_reply_full(signed, Some(meta), reply_to, answers, authorization, now)
    }

    /// The Group's stored genesis, for the server's gate.
    pub fn genesis(&self) -> Result<Option<crate::StoredGenesis>> {
        self.0.genesis()
    }

    /// The Group this bot session is for.
    pub fn group(&self) -> Id {
        self.0.group
    }

    /// The Group's authority now, with its store revision: what decides who
    /// releases this bot's approval publications.
    pub fn authority(&self) -> Result<(crate::GroupAuthority, u64)> {
        self.0.authority()
    }

    /// Publish the owner's allowed reply as this bot (see
    /// [`Session::approval_publish`]): only the bot the publication names,
    /// under its owner, released to every reader.
    pub fn approval_publish(
        &self,
        p: &spaces_core::wire::approvals::Publication,
        releaser: Option<&mut dyn crate::Releaser>,
        now: u64,
    ) -> Result<spaces_core::wire::approvals::Published> {
        self.0.approval_publish(p, releaser, now)
    }

    /// Whether the owner's publication `id` went out (see
    /// [`Session::approval_lookup`]): asked by one of the owner's bots.
    pub fn approval_lookup(
        &self,
        id: Id,
        owner: Id,
    ) -> Result<Option<spaces_core::wire::approvals::Sent>> {
        self.0.approval_lookup(id, owner)
    }

    /// A reply in a private conversation this bot is in, sealed under
    /// `epoch`, admitted only on the keeper's release (`releaser`).
    pub fn private_send(
        &self,
        conversation: Id,
        epoch: u64,
        signed: &[u8],
        releaser: Option<&mut dyn crate::Releaser>,
    ) -> Result<u64> {
        self.0.private_send(conversation, epoch, signed, releaser)
    }

    /// Replies in a private conversation this bot is in, with the key
    /// records it may use.
    pub fn private_open(
        &self,
        conversation: Id,
        after: u64,
        authority: Option<&mut dyn crate::Authority>,
    ) -> Result<crate::PrivateOpen> {
        self.0.private_open(conversation, after, authority)
    }

    /// Look up a reply this bot already sent, by ID. Never sends. A reply
    /// removed by retention is still reported, marked `purged`.
    pub fn sent(&self, id: Id) -> Result<Option<Sent>> {
        if let Some(ack) = self.0.sent(id)? {
            return Ok(Some(Sent { ack, purged: false }));
        }
        self.0.transaction(Deferred, |db, actor| {
            let Principal::Bot(bot) = actor else {
                return Err(Denied.into());
            };
            Ok(receipt(db, bot, id)?.map(|(_, ack)| Sent { ack, purged: true }))
        })
    }

    /// The newest mention cursor in this Group. A runner that starts fresh
    /// reads it first and invokes only on mentions after it; earlier ones are
    /// catch-up context.
    pub fn mention_head(&self) -> Result<u64> {
        self.0.transaction(Deferred, |db, actor| {
            if !matches!(actor, Principal::Bot(_)) {
                return Err(Denied.into());
            }
            if !has_table(db, "sqlite_sequence")? {
                return Ok(0);
            }
            let head: i64 = db.query_row(
                "SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='mentions'),0)",
                [],
                |r| r.get(0),
            )?;
            counter(head)
        })
    }

    /// Mentions of this bot by people after `after`, oldest first, only in
    /// channels the bot can read now.
    pub fn mentions(&self, after: u64, limit: u64) -> Result<Vec<Mention>> {
        self.mentions_with(after, limit, false)
    }

    /// [`Self::mentions`], and with `bots` also mentions in other bots'
    /// replies ([`Ask`]) whose root is still served. Without `bots` those
    /// rows are left out, so a reader from before them pages past them.
    pub fn mentions_with(&self, after: u64, limit: u64, bots: bool) -> Result<Vec<Mention>> {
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
            // Each visible channel with its retention floor: a mention of a
            // purged or hidden message is never delivered, as in history.
            let now = crate::retention::now();
            let visible = actor
                .channels(db)?
                .into_iter()
                .map(|c| Ok((c.id, crate::retention::floor(db, c.id, now)?)))
                .collect::<Result<Vec<(Id, u64)>>>()?;
            // People's mentions are in `mentions`; other bots' are only in
            // `bot_asks`, read only when asked. Both share one cursor sequence.
            // Each select carries the message's mentions extension and its
            // file record (`files-v1`), the latter for a bot-asks row only as
            // a bot's history does: for a message that mentions it.
            let extension = extension_column(db)?.replace("messages.id", "m.id");
            let record = crate::message_files::record_column(db, "m")?;
            let asked = crate::message_files::record_column_for(db, "m", &actor)?;
            // A long message's body record (`parts-v1`), last in both selects.
            let body = crate::message_body::record_column(db, "m")?;
            let asks = if bots && has_table(db, "bot_asks")? {
                format!(
                    " UNION ALL
                 SELECT k.seq,m.channel,m.seq,m.committed,m.signed,a.signed,m.member,{extension},
                 {asked},k.root,k.caller,{body}
                 FROM bot_asks k JOIN messages m ON m.id=k.message
                 JOIN message_meta a ON a.message=m.id WHERE k.bot=?1 AND k.seq>?2"
                )
            } else {
                String::new()
            };
            let mut q = db.prepare(&format!(
                "SELECT x.seq,m.channel,m.seq,m.committed,m.signed,a.signed,m.member,{extension},
                 {record},NULL,NULL,{body}
                 FROM mentions x JOIN messages m ON m.id=x.message
                 JOIN message_meta a ON a.message=m.id WHERE x.bot=?1 AND x.seq>?2{asks}
                 ORDER BY 1",
            ))?;
            let mut rows = q.query(params![bot, after])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                let channel: Id = r.get(1)?;
                let seq = counter(r.get(2)?)?;
                let Some(&(_, floor)) = visible
                    .iter()
                    .find(|(id, floor)| *id == channel && seq > *floor)
                else {
                    continue;
                };
                let signed: Vec<u8> = r.get(4)?;
                let meta: Vec<u8> = r.get(5)?;
                let extension: Option<Vec<u8>> = r.get(7)?;
                let in_annotation = extension.is_none() || annotation_names(&signed, &meta, bot)?;
                let member: Id = r.get(6)?;
                let origin = match (r.get::<_, Option<Id>>(9)?, r.get::<_, Option<Id>>(10)?) {
                    (Some(root), Some(caller)) => Some((root, caller)),
                    _ => None,
                };
                let (allowed, ask) = match origin {
                    None => (crate::rights::may_ask(db, bot, member)?, None),
                    Some((root, caller)) => {
                        // Nor one the caller's limit excludes now, as after
                        // its owner narrowed it since the row was written.
                        if !crate::bot_limits::allows(db, caller, bot)? {
                            continue;
                        }
                        // A root no longer served is never delivered.
                        let Some((asker, root, root_meta)) = live_root(db, root, channel, floor)?
                        else {
                            continue;
                        };
                        let allowed =
                            crate::rights::may_ask_from(db, bot, channel, caller, asker, member)?;
                        let ask = Ask {
                            caller,
                            asker,
                            root,
                            root_meta,
                        };
                        (allowed, Some(ask))
                    }
                };
                out.push(Mention {
                    cursor: counter(r.get(0)?)?,
                    channel,
                    seq,
                    committed: counter(r.get(3)?)?,
                    signed,
                    meta,
                    extension,
                    in_annotation,
                    files: r.get(8)?,
                    body: r.get(11)?,
                    allowed,
                    ask,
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

pub(crate) fn has_column(db: &Connection, table: &str, column: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name=?2)",
        rusqlite::params![table, column],
        |r| r.get(0),
    )?)
}

pub(crate) fn has_table(db: &Connection, name: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)",
        [name],
        |r| r.get(0),
    )?)
}

/// Drop every bot reply receipt, for a deleted Group whose messages are gone.
pub(crate) fn forget_receipts(db: &Connection) -> Result<()> {
    if has_table(db, "bot_receipts")? {
        db.execute("DELETE FROM bot_receipts", [])?;
    }
    Ok(())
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
        if !reads(db, *bot, channel)? {
            return Err(Denied.into());
        }
    }
    Ok(())
}

/// The annotation stored with a message, if any.
pub(crate) fn stored_meta(db: &Connection, m: &Message, digest: Hash) -> Result<Option<Meta>> {
    if !has_table(db, "message_meta")? {
        return Ok(None);
    }
    let raw: Option<Vec<u8>> = db
        .query_row(
            "SELECT signed FROM message_meta WHERE message=?",
            [m.id],
            |r| r.get(0),
        )
        .optional()?;
    raw.map(|raw| Meta::verify(&raw, m, digest).map_err(|_| Error::Invalid))
        .transpose()
}

/// Whether a stored message's annotation names `bot`.
fn annotation_names(signed: &[u8], meta: &[u8], bot: Id) -> Result<bool> {
    let (m, digest) = Message::verify(signed).map_err(|_| Error::Invalid)?;
    let meta = Meta::verify(meta, &m, digest).map_err(|_| Error::Invalid)?;
    Ok(meta.mentions.binary_search(&bot).is_ok())
}

/// The history column that returns a message's mentions extension, if any
/// are stored.
pub(crate) fn extension_column(db: &Connection) -> Result<&'static str> {
    Ok(if has_table(db, "message_mentions")? {
        "(SELECT signed FROM message_mentions WHERE message=messages.id)"
    } else {
        "NULL"
    })
}

/// Keep a message's mentions extension (`wire::mentions`) and record its
/// mentions as [`record`] does the annotation's: a person's all invoke, and
/// a bot's reply invokes under `root` through the same path. The extension
/// is disjoint from the annotation, so each bot is recorded, and invoked,
/// once per message.
pub(crate) fn record_extension(
    db: &Connection,
    extension: &spaces_core::wire::mentions::Mentions,
    raw: &[u8],
    actor: &Principal,
    root: Option<Id>,
) -> Result<()> {
    // Added with the first extension; `record` made `mentions` already.
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS message_mentions (
            message BLOB PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
            signed BLOB NOT NULL
         ) STRICT;
         CREATE TRIGGER IF NOT EXISTS forget_message_mentions AFTER DELETE ON messages
         BEGIN
            DELETE FROM message_mentions WHERE message=OLD.id;
         END;",
    )?;
    db.execute(
        "INSERT INTO message_mentions VALUES(?,?)",
        params![extension.message, raw],
    )?;
    if let Principal::Bot(bot) = actor {
        if let Some(root) = root {
            invoke(db, extension.message, &extension.mentions, *bot, root)?;
        }
        return Ok(());
    }
    for target in &extension.mentions {
        db.execute(
            "INSERT INTO mentions(message,bot) VALUES(?,?)",
            params![extension.message, target],
        )?;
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

/// Keep a message's annotation and record its mentions. A person's mentions
/// all invoke. A bot's reply invokes the bots it names under `root`, the
/// person's message its answered mention descends from
/// ([`crate::rights::check_reply`]): each bot at most once per root, never a
/// bot the root itself named, and never the replying bot. A skipped mention
/// stays in the signed annotation.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record(
    db: &Connection,
    meta: &Meta,
    raw: &[u8],
    actor: &Principal,
    digest: Hash,
    seq: i64,
    committed: i64,
    root: Option<Id>,
) -> Result<()> {
    // Added lazily so existing Groups work unchanged until a bot takes part.
    // The trigger keeps retention purges working with or without enforced keys.
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS message_meta (
            message BLOB PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
            bot BLOB REFERENCES bots(id),
            signed BLOB NOT NULL CHECK(length(signed) BETWEEN 1 AND 1024)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS mentions (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            message BLOB NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
            bot BLOB NOT NULL REFERENCES bots(id),
            UNIQUE(bot,message)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS bot_receipts (
            message BLOB PRIMARY KEY CHECK(length(message)=16),
            bot BLOB NOT NULL REFERENCES bots(id),
            digest BLOB NOT NULL CHECK(length(digest)=32),
            seq INTEGER NOT NULL CHECK(seq>0),
            committed INTEGER NOT NULL CHECK(committed>=0)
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
    if let Principal::Bot(bot) = actor {
        // Kept past retention so reply_status never reports a purged reply as unsent.
        db.execute(
            "INSERT INTO bot_receipts VALUES(?,?,?,?,?)",
            params![meta.message, bot, digest, seq, committed],
        )?;
        if let Some(root) = root {
            invoke(db, meta.message, &meta.mentions, *bot, root)?;
        }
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

/// Record a bot's reply `message` naming `targets` (from its annotation or
/// its mentions extension) as invocations under `root`: each bot at most
/// once per root, never a bot the root itself named (in either record),
/// never the replying bot `caller`, and never a bot outside `caller`'s limit
/// ([`crate::bot_limits`]). A skipped one stays in the signed record.
fn invoke(db: &Connection, message: Id, targets: &[Id], caller: Id, root: Id) -> Result<()> {
    for target in targets {
        if !starts(db, root, caller, *target)? {
            continue;
        }
        asks_table(db)?;
        // Take the next mention cursor and keep the row only in `bot_asks`:
        // AUTOINCREMENT never hands that number out again, and a build that
        // reads only `mentions` never sees it.
        db.execute(
            "INSERT INTO mentions(message,bot) VALUES(?,?)",
            params![message, target],
        )?;
        let seq = db.last_insert_rowid();
        db.execute("DELETE FROM mentions WHERE seq=?", [seq])?;
        db.execute(
            "INSERT INTO bot_asks(seq,message,bot,root,caller) VALUES(?,?,?,?,?)",
            params![seq, message, target, root, caller],
        )?;
    }
    Ok(())
}

/// Refuse (`limit`) a bot's reply that would start at least one of
/// `targets` under `root` when the feed row that bot reads would not fit one
/// reply page: the reply's records (`bytes`: message, annotation and
/// extension) plus the root's message and annotation it carries
/// ([`spaces_core::wire::row_fits`], the rule the server's page cut uses).
/// Such a row would block that bot's feed. A reply that starts nobody is not
/// checked.
pub(crate) fn check_row<'a>(
    db: &Connection,
    root: Id,
    caller: Id,
    targets: impl IntoIterator<Item = &'a Id>,
    bytes: usize,
) -> Result<()> {
    let mut any = false;
    for target in targets {
        if starts(db, root, caller, *target)? {
            any = true;
            break;
        }
    }
    if !any {
        return Ok(());
    }
    let root_bytes: i64 = db.query_row(
        "SELECT length(m.signed)+length(a.signed) FROM messages m
         JOIN message_meta a ON a.message=m.id WHERE m.id=?",
        [root],
        |r| r.get(0),
    )?;
    let root_bytes = usize::try_from(root_bytes).map_err(|_| Error::Invalid)?;
    if !row_fits(bytes.saturating_add(root_bytes)) {
        return Err(Limit.into());
    }
    Ok(())
}

/// [`spaces_core::wire::row_fits`]; unit tests may lower the page budget.
fn row_fits(bytes: usize) -> bool {
    #[cfg(test)]
    if let Some(rows) = ROWS_FOR_TESTS.with(std::cell::Cell::get) {
        return bytes.saturating_add(spaces_core::wire::ROW_OVERHEAD) <= rows;
    }
    spaces_core::wire::row_fits(bytes)
}

#[cfg(test)]
thread_local! {
    /// A page budget in place of [`spaces_core::wire::ROWS`], on this thread.
    pub(crate) static ROWS_FOR_TESTS: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

/// Bot-origin invocations: the mention of `bot` in a bot's reply `message`,
/// its cursor `seq` (from the `mentions` sequence, so cursors stay unique
/// and increasing), the person's message it descends from (`root`) and the
/// bot that called. Added lazily with the first one. These rows are never in
/// `mentions`, so a build from before them, which reads only `mentions`,
/// neither delivers one nor accepts a reply to one. A row goes with its
/// reply. Messages leave only as a channel prefix or all at once, and a root
/// precedes its replies in their channel, so the root is gone by then and no
/// later hop can name the bot again under it.
pub(crate) fn asks_table(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS bot_asks (
            seq INTEGER PRIMARY KEY CHECK(seq>0),
            message BLOB NOT NULL CHECK(length(message)=16),
            bot BLOB NOT NULL CHECK(length(bot)=16),
            root BLOB NOT NULL CHECK(length(root)=16),
            caller BLOB NOT NULL CHECK(length(caller)=16),
            UNIQUE(root,bot),
            UNIQUE(message,bot)
         ) STRICT;
         CREATE TRIGGER IF NOT EXISTS forget_bot_asks AFTER DELETE ON messages
         BEGIN
            DELETE FROM bot_asks WHERE message=OLD.id;
         END;",
    )?;
    Ok(())
}

/// Whether a reply by `caller` under `root` starts `target` ([`invoke`]):
/// not the caller itself, not already invoked under `root`, and allowed by
/// the caller's limit.
fn starts(db: &Connection, root: Id, caller: Id, target: Id) -> Result<bool> {
    Ok(target != caller
        && !invoked(db, root, target)?
        && crate::bot_limits::allows(db, caller, target)?)
}

/// Whether `bot` was already invoked under `root`: named by the root itself
/// (in its annotation or its extension, both kept in `mentions`) or by a
/// reply that descends from it.
fn invoked(db: &Connection, root: Id, bot: Id) -> Result<bool> {
    let named: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM mentions WHERE message=? AND bot=?)",
        params![root, bot],
        |r| r.get(0),
    )?;
    Ok(named
        || (has_table(db, "bot_asks")?
            && db.query_row(
                "SELECT EXISTS(SELECT 1 FROM bot_asks WHERE root=? AND bot=?)",
                params![root, bot],
                |r| r.get(0),
            )?))
}

/// A mention of `bot` in another bot's reply `message` in `channel`: the
/// reply's member (the calling bot's owner), its root and the calling bot.
pub(crate) fn ask_of(
    db: &Connection,
    message: Id,
    bot: Id,
    channel: Id,
) -> Result<Option<(Id, Id, Id)>> {
    if !has_table(db, "bot_asks")? {
        return Ok(None);
    }
    Ok(db
        .query_row(
            "SELECT m.member,k.root,k.caller FROM bot_asks k JOIN messages m ON m.id=k.message
             WHERE k.message=? AND k.bot=? AND m.channel=?",
            params![message, bot, channel],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?)
}

/// A root's author, signed bytes and annotation.
pub(crate) type Root = (Id, Vec<u8>, Vec<u8>);

/// A root still served in `channel`: its author, signed bytes and
/// annotation. `None` once it is gone or under the retention floor `floor`.
pub(crate) fn live_root(
    db: &Connection,
    root: Id,
    channel: Id,
    floor: u64,
) -> Result<Option<Root>> {
    let row = db
        .query_row(
            "SELECT m.member,m.seq,m.signed,a.signed FROM messages m
             JOIN message_meta a ON a.message=m.id WHERE m.id=? AND m.channel=? AND a.bot IS NULL",
            params![root, channel],
            |r| {
                Ok((
                    r.get::<_, Id>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            },
        )
        .optional()?;
    Ok(match row {
        Some((member, seq, signed, meta)) if counter(seq)? > floor => Some((member, signed, meta)),
        _ => None,
    })
}

/// Whether `bot` is active and reads `channel`: the general channel, or
/// one it was given.
pub(crate) fn reads(db: &Connection, bot: Id, channel: Id) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM active_bots WHERE id=?1 AND (
            (SELECT is_general FROM channels WHERE id=?2)
            OR EXISTS(SELECT 1 FROM channel_bots WHERE channel_id=?2 AND bot_id=?1)))",
        params![bot, channel],
        |r| r.get(0),
    )?)
}

/// A bot's own receipt for a reply, even after the message was purged.
pub(crate) fn receipt(db: &Connection, bot: Id, message: Id) -> Result<Option<(Hash, crate::Ack)>> {
    if !has_table(db, "bot_receipts")? {
        return Ok(None);
    }
    let row = db
        .query_row(
            "SELECT digest,seq,committed FROM bot_receipts WHERE message=? AND bot=?",
            params![message, bot],
            |r| {
                Ok((
                    r.get::<_, Hash>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?;
    row.map(|(hash, seq, committed)| {
        Ok((
            hash,
            crate::Ack {
                id: message,
                seq: counter(seq)?,
                committed: counter(committed)?,
            },
        ))
    })
    .transpose()
}

/// Logical bytes of the bot tables a send writes: each annotation stores its
/// message and bot IDs plus its signed bytes, each mention row 40 bytes, each
/// reply receipt 80 bytes and each bot-origin invocation 72 bytes. Counted in
/// storage admission and usage.
pub(crate) fn usage_bytes(db: &Connection) -> Result<i64> {
    let mut total = 0;
    if has_table(db, "message_meta")? {
        total += db.query_row(
            "SELECT coalesce(sum(32 + length(signed)),0) FROM message_meta",
            [],
            |r| r.get::<_, i64>(0),
        )?;
    }
    for (table, size) in [("mentions", 40), ("bot_receipts", 80), ("bot_asks", 72)] {
        if has_table(db, table)? {
            total += size
                * db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| {
                    r.get::<_, i64>(0)
                })?;
        }
    }
    Ok(total)
}

#[cfg(test)]
mod row_tests {
    use super::{has_table, ROWS_FOR_TESTS};
    use crate::{Error::Policy, Id, Service, SoftwareKey};
    use spaces_core::{
        rights::AnswerRight,
        wire::{Message, Meta},
        Command::{RegisterBot, SetAnswerRight},
        Error::Limit,
    };

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    /// Mina's message `id` (device 1, member `member`) in `channel`, signed
    /// by `n`, naming `mentions`, as bot `bot`'s if given.
    #[allow(clippy::too_many_arguments)]
    fn signed(
        group: Id,
        channel: Id,
        member: Id,
        n: u8,
        id: u8,
        mut mentions: Vec<Id>,
        bot: Option<Id>,
    ) -> (Vec<u8>, Vec<u8>) {
        mentions.sort();
        let raw = Message {
            group,
            channel,
            id: [id; 16],
            member,
            author: key(n).public_key(),
            created: 1,
            text: format!("Message {id}"),
        }
        .signed(&key(n))
        .unwrap();
        let meta = Meta::for_message(&raw, mentions, bot)
            .unwrap()
            .signed_with(&key(n))
            .unwrap();
        (raw, meta)
    }

    /// With the page budget lowered so the row can't fit, a bot's reply that
    /// would start another bot is refused and leaves nothing: no message, no
    /// invocation, no cursor, no receipt. One that starts nobody commits, and
    /// an exact resend of one that committed is answered from its receipt.
    #[test]
    fn a_reply_whose_row_could_not_fit_is_refused_and_leaves_nothing() {
        let root = tempfile::tempdir().unwrap();
        let mut store = Service::open(root.path()).unwrap();
        let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
        let mina = store.session(g.group, &key(1)).unwrap();
        let rev = |s: &crate::Session<'_>| s.view().unwrap().revision;
        let register = |op: u8, n: u8| {
            mina.apply(
                [op; 16],
                rev(&mina),
                RegisterBot {
                    name: format!("Bot {n}"),
                    key: key(n).public_key(),
                },
            )
            .unwrap()
            .id
        };
        let (a, b) = (register(2, 10), register(3, 11));
        for (op, bot) in [(4, a), (5, b)] {
            let right = AnswerRight {
                everyone: true,
                ..Default::default()
            };
            mina.apply([op; 16], rev(&mina), SetAnswerRight { bot, right })
                .unwrap();
        }
        let (raw, meta) = signed(g.group, g.general, g.owner, 1, 1, vec![a], None);
        mina.send_with(&raw, Some(&meta), 1).unwrap();
        let bot_a = store.session(g.group, &key(10)).unwrap();
        let state = || {
            store
                .with(g.group, |db| {
                    let head: i64 = db.query_row(
                        "SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='mentions'),0)",
                        [],
                        |r| r.get(0),
                    )?;
                    let messages: i64 =
                        db.query_row("SELECT count(*) FROM messages", [], |r| r.get(0))?;
                    let asks: i64 = if has_table(db, "bot_asks")? {
                        db.query_row("SELECT count(*) FROM bot_asks", [], |r| r.get(0))?
                    } else {
                        0
                    };
                    Ok((head, messages, asks))
                })
                .unwrap()
        };
        let before = state();
        let reply = |id: u8, mentions: Vec<Id>| {
            let (raw, meta) = signed(g.group, g.general, g.owner, 10, id, mentions, Some(a));
            bot_a.send_reply_full(&raw, Some(&meta), Some([1; 16]), None, None, 1)
        };
        ROWS_FOR_TESTS.set(Some(spaces_core::wire::ROW_OVERHEAD + 100));
        assert!(matches!(reply(2, vec![b]), Err(Policy(Limit))));
        assert_eq!(state(), before);
        assert_eq!(bot_a.sent([2; 16]).unwrap(), None);
        // A reply that starts nobody, at the same budget, commits.
        reply(3, vec![]).unwrap();
        // At the real budget the reply starting B commits; its exact resend
        // is answered from its receipt even at the lowered one.
        ROWS_FOR_TESTS.set(None);
        let ack = reply(4, vec![b]).unwrap();
        ROWS_FOR_TESTS.set(Some(spaces_core::wire::ROW_OVERHEAD + 100));
        assert_eq!(reply(4, vec![b]).unwrap(), ack);
        ROWS_FOR_TESTS.set(None);
        let after = state();
        assert_eq!((after.1, after.2), (before.1 + 2, 1));
    }
}
