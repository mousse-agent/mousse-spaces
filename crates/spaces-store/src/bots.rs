//! Bot sessions, and whom a message asks. A bot reads and posts only in the
//! channels it was given, and only a message starts one: a person's, or
//! another bot's reply to a person's message, its root.
//!
//! A bot answers a question once, and only as the question stands. Its reply,
//! and its check before an act outside, name the version of the root's words
//! that it read. Both are decided in one transaction with everything else
//! about the message, so an edit is either before them or after.
use crate::{
    changes,
    current::{self, counter},
    exchange::Extra,
    retention, rights, stream,
    view::revision,
    Connection, Error, Id, Principal, Result, Service, Session,
};
use rusqlite::{
    params, OptionalExtension,
    TransactionBehavior::{Deferred, Immediate},
};
use spaces_core::{
    wire::{
        bots::{Ask, Asked, Feed, Reply},
        directory,
        messages::{Got, List, Listing},
        Hash, Login, Proof,
    },
    Error::*,
    PublicKey,
};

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

    /// See [`Session::listing`].
    pub fn listing(&self, ask: &List, room: usize, now: u64) -> Result<Listing> {
        self.0.listing(ask, room, now)
    }

    /// See [`Session::messages`].
    pub fn messages(&self, channel: Id, messages: &[Id], room: usize, now: u64) -> Result<Got> {
        self.0.messages(channel, messages, room, now)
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

    /// Take this bot's reply. Its annotation names the bot, and `reply` the
    /// question with the words it read. In a Group with a keeper the right to
    /// ask it is also asked of `rights`, the server's gate, at commit.
    pub fn send(
        &self,
        signed: &[u8],
        meta: &[u8],
        extra: Extra<'_>,
        reply: &Reply,
        rights: Option<&mut dyn crate::Answers>,
        now: u64,
    ) -> Result<crate::Ack> {
        self.0.send_reply(signed, meta, extra, reply, rights, now)
    }

    /// Whether this bot may act now on the words it read. What passed is
    /// noted, so the reply to these words is taken even if they change now.
    pub fn check(
        &self,
        channel: Id,
        reply: &Reply,
        rights: Option<&mut dyn crate::Answers>,
        now: u64,
    ) -> Result<()> {
        self.0.transaction(Immediate, |db, actor| {
            actor.channel(db, channel)?;
            let on = (self.0.group, channel, Step::Act);
            let question = Question::open(db, &actor, on, reply, rights, now)?;
            db.execute(
                "UPDATE mentions SET passed=? WHERE seq=?",
                params![passed(&reply.version), question.row],
            )?;
            Ok(())
        })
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

    /// Questions to this bot after `ask.after` and `ask.start`, oldest first,
    /// in channels it reads now, each as it stands now and at most `room`
    /// bytes of them. One that was removed or no longer names it is left out.
    /// A server restored from a copy goes on after the last question that
    /// both have.
    pub fn feed(&self, ask: &Ask, room: usize, now: u64) -> Result<Feed> {
        self.0.transaction(Deferred, |db, actor| {
            let Principal::Bot(bot) = actor else {
                return Err(Denied.into());
            };
            let after = stream::shared(db, &ask.after)?;
            let start = ask.start.as_ref().map(|start| stream::shared(db, start));
            let from = after.max(start.transpose()?.unwrap_or(0));
            let channels = actor
                .channels(db)?
                .into_iter()
                .map(|c| Ok((c.id, retention::floor(db, c.id, now)?)))
                .collect::<Result<std::collections::HashMap<Id, u64>>>()?;
            let mut q = db.prepare(
                "SELECT x.seq,x.message,x.root,x.caller,x.answer IS NOT NULL,m.channel,
                        m.member,r.member,min(m.seq,r.seq)
                 FROM mentions x JOIN messages m ON m.id=x.message
                 JOIN messages r ON r.id=x.root
                 WHERE x.bot=?1 AND x.seq>?2 AND NOT x.dropped AND (?3 OR x.caller IS NULL)
                    AND NOT m.removed AND NOT r.removed ORDER BY x.seq",
            )?;
            let mut rows = q.query(params![bot, current::integer(from)?, ask.bots])?;
            let mut out: Vec<Asked> = Vec::new();
            let mut left = room;
            while (out.len() as u64) < ask.limit {
                let Some(r) = rows.next()? else {
                    break;
                };
                let channel: Id = r.get(5)?;
                let first = counter(r.get(8)?)?;
                let Some(&floor) = channels.get(&channel).filter(|floor| first > **floor) else {
                    continue;
                };
                let question = current::read(db, &actor, channel, floor, r.get(1)?, true)?;
                let mut question = question.ok_or(Error::Invalid)?;
                question.trim(left);
                if !out.is_empty() && question.size() > left {
                    break;
                }
                left = left.saturating_sub(question.size());
                let root: Id = r.get(2)?;
                let caller: Option<Id> = r.get(3)?;
                let (member, asker) = (r.get(6)?, r.get(7)?);
                out.push(Asked {
                    cursor: counter(r.get(0)?)?,
                    channel,
                    question,
                    root: caller.map(|_| root),
                    allowed: rights::may_ask_from(db, bot, channel, caller, asker, member)?,
                    answered: r.get(4)?,
                });
            }
            Ok(Feed {
                head: stream::questions(db)?,
                rows: out,
                reset: after < ask.after.cursor,
            })
        })
    }
}

/// The version of the root's words that passed a check, as `mentions` has it.
fn passed(version: &Option<Id>) -> &[u8] {
    version.as_ref().map_or(&[], |id| id.as_slice())
}

/// What a bot is about to do with a question.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// Something outside the Group.
    Act,
    /// Its reply, or one more message of it.
    Reply,
}

/// A question to a bot, as it stands when the bot replies or acts.
pub(crate) struct Question {
    /// Its row in `mentions`.
    row: i64,
    pub(crate) message: Id,
    pub(crate) bot: Id,
    pub(crate) channel: Id,
    pub(crate) root: Id,
    /// The bot whose reply asks, if it isn't a person's message.
    pub(crate) caller: Option<Id>,
    /// Who wrote the root, and the question. For a bot's, its owner.
    pub(crate) asker: Id,
    pub(crate) member: Id,
    /// The message whose replies the question stands in.
    pub(crate) parent: Option<Id>,
    /// The version of the root's words now.
    version: Option<Id>,
    dropped: bool,
    passed: Option<Vec<u8>>,
    answer: Option<Id>,
}

impl Question {
    /// The question `message` to `bot` in `channel`, unless it or its root is
    /// removed or no longer kept.
    fn find(db: &Connection, bot: Id, channel: Id, message: Id, now: u64) -> Result<Self> {
        let floor = current::integer(retention::floor(db, channel, now)?)?;
        let found = db
            .query_row(
                "SELECT x.seq,x.root,x.caller,coalesce(r.member,m.member),m.member,m.parent,
                        x.dropped,x.passed,x.answer,
                        m.removed OR r.id IS NULL OR r.removed OR min(m.seq,r.seq)<=?4
                 FROM mentions x JOIN messages m ON m.id=x.message
                 LEFT JOIN messages r ON r.id=x.root
                 WHERE x.message=?1 AND x.bot=?2 AND m.channel=?3",
                params![message, bot, channel, floor],
                |r| {
                    let question = Self {
                        row: r.get(0)?,
                        message,
                        bot,
                        channel,
                        root: r.get(1)?,
                        caller: r.get(2)?,
                        asker: r.get(3)?,
                        member: r.get(4)?,
                        parent: r.get(5)?,
                        version: None,
                        dropped: r.get(6)?,
                        passed: r.get(7)?,
                        answer: r.get(8)?,
                    };
                    Ok((question, r.get::<_, bool>(9)?))
                },
            )
            .optional()?;
        match found {
            Some((question, false)) => Ok(Self {
                version: changes::version(db, question.root, 1)?,
                ..question
            }),
            Some((_, true)) => Err(Error::QuestionRemoved),
            // Retention took it, and with it whom it asked.
            None => match retention::purged(db, message)? {
                Some((at, ..)) if at == channel => Err(Error::QuestionRemoved),
                _ => Err(Denied.into()),
            },
        }
    }

    /// The question `reply` names, if the bot may take this step now. An act
    /// and the reply after it are asked the same here, so no act goes before a
    /// reply that would be refused for something known by then. They differ
    /// only in the words: an act needs the newest, a reply also takes those of
    /// the last check, and the later messages of an answer any.
    pub(crate) fn open(
        db: &Connection,
        actor: &Principal,
        (group, channel, step): (Id, Id, Step),
        reply: &Reply,
        rights: Option<&mut dyn crate::Answers>,
        now: u64,
    ) -> Result<Self> {
        let Principal::Bot(bot) = actor else {
            return Err(Denied.into());
        };
        crate::channel_prefs::check_post(db, actor, channel)?;
        let mut question = Self::find(db, *bot, channel, reply.question, now)?;
        if let (None, Some(first)) = (question.answer, reply.first) {
            if question.answered_before(db, first)? {
                question.answer = Some(first);
            }
        }
        if reply.first != question.answer {
            return Err(match reply.first {
                None => Error::QuestionAnswered,
                Some(_) => Error::Request,
            });
        }
        let newest = !question.dropped && reply.version == question.version;
        let checked = question.passed.as_deref() == Some(passed(&reply.version));
        if !newest && (step == Step::Act || !(checked || reply.first.is_some())) {
            return Err(Error::QuestionChanged);
        }
        rights::check_reply(db, group, &question, reply, rights, now)?;
        Ok(question)
    }

    /// Whether an answer to it may have begun with `first` before the update.
    /// No older build kept which question a reply was to, so the bot's word
    /// counts for a reply of its own that came after the question.
    fn answered_before(&self, db: &Connection, first: Id) -> Result<bool> {
        Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM messages m JOIN message_meta a ON a.message=m.id
                WHERE m.id=? AND m.channel=? AND a.bot=?
                AND m.seq>(SELECT seq FROM messages WHERE id=?)
                AND NOT EXISTS(SELECT 1 FROM message_questions WHERE message=m.id))",
            params![first, self.channel, self.bot, self.message],
            |r| r.get(0),
        )?)
    }

    /// Note that `message` answers it, with the words of this version.
    pub(crate) fn answered(&self, db: &Connection, message: Id, version: Option<Id>) -> Result<()> {
        db.execute(
            "UPDATE mentions SET answer=? WHERE seq=? AND answer IS NULL",
            params![self.answer.unwrap_or(message), self.row],
        )?;
        db.execute(
            "INSERT INTO message_questions VALUES(?,?,?,?)",
            params![message, self.message, self.root, version != self.version],
        )?;
        Ok(())
    }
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
    let marked: Option<Id> = db
        .query_row(
            "SELECT bot FROM message_meta WHERE message=?",
            [message],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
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

/// Start the bots that `message` names: a person's message as its own `root`,
/// a bot's reply under the root of the question it answers. Each bot at most
/// once under one root; one that is left out stays named in the message.
pub(crate) fn ask(
    db: &Connection,
    message: Id,
    bots: &[Id],
    root: Id,
    caller: Option<Id>,
) -> Result<()> {
    for bot in bots {
        let new = db.execute(
            "INSERT INTO mentions(message,bot,root,caller) VALUES(?,?,?,?)
             ON CONFLICT DO NOTHING",
            params![message, bot, root, caller],
        )?;
        if new == 1 {
            stream::asked(db)?;
        }
    }
    Ok(())
}

/// Keep a bot's receipt for its reply. It outlives the reply, so a purged one
/// is never taken for unsent.
pub(crate) fn keep_receipt(db: &Connection, bot: Id, digest: Hash, ack: &crate::Ack) -> Result<()> {
    db.execute(
        "INSERT INTO bot_receipts VALUES(?,?,?,?,?)",
        params![
            ack.id,
            bot,
            digest,
            current::integer(ack.seq)?,
            current::integer(ack.committed)?
        ],
    )?;
    Ok(())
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
