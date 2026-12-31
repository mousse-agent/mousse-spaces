//! Changes of a message: other words, removed, the answer chosen under it
//! (`wire::change`). The server decides once, in the transaction that takes
//! the change: who may, whether the message is still there, and whether the
//! author had seen the newest state. No device decides again.
//!
//! Only the newest change of each class is kept with what it says. Of the
//! others the receipt stays, as long as the message does, so the same change
//! sent twice is answered and never applied over a later one.
use crate::{
    current::{check_size, read},
    stream::stamp,
    Connection, Error, Id, Principal, Result, Session,
};
use rusqlite::{params, OptionalExtension, TransactionBehavior::Immediate};
use spaces_core::{
    wire::{
        change::{Change, State, Target},
        messages::{Content, Current, Outcome},
        Hash, Message, Meta, MESSAGE,
    },
    Error::*,
};

/// The new words of an edit: the text, or the upload that holds one longer
/// than [`MESSAGE`].
#[derive(Clone, Copy, Debug)]
pub enum NewWords<'a> {
    Text(&'a [u8]),
    Upload(Id),
}

/// The change that made the newest state of one class, its version.
pub(crate) fn version(db: &Connection, message: Id, class: u64) -> Result<Option<Id>> {
    Ok(db
        .query_row(
            "SELECT id FROM message_changes WHERE message=? AND class=? AND signed IS NOT NULL",
            params![message, class as i64],
            |r| r.get(0),
        )
        .optional()?)
}

/// The questions `reply` is the chosen answer of.
fn questions(db: &Connection, reply: Id) -> Result<Vec<Id>> {
    let mut q = db.prepare("SELECT message FROM message_changes WHERE reply=?")?;
    let ids = q.query_map([reply], |r| r.get(0))?;
    Ok(ids.collect::<rusqlite::Result<_>>()?)
}

/// What a change must name as its target, or `None` for a removed message.
fn target(current: &Current) -> Result<Option<Target>> {
    let invalid = |_| Error::Invalid;
    Ok(match &current.content {
        Content::Removed(_) => None,
        Content::Edited { change, .. } => {
            Some(Change::verify(&change.signed).map_err(invalid)?.0.target)
        }
        Content::Sent { signed, .. } => {
            let (m, digest) = Message::verify(signed).map_err(invalid)?;
            let meta = current.meta.as_ref();
            let meta = meta.map(|raw| Meta::verify(raw, &m, digest)).transpose();
            let bot = meta.map_err(invalid)?.and_then(|meta| meta.bot);
            Some(Target::of(&m, digest, bot))
        }
    })
}

impl Session<'_> {
    /// Take a signed change of a message, with its new words if it is an edit.
    pub fn change(&self, signed: &[u8], words: Option<NewWords<'_>>, now: u64) -> Result<Outcome> {
        let (c, digest) = Change::verify(signed).map_err(|_| Denied)?;
        if c.group != self.group || c.device != self.key {
            return Err(Denied.into());
        }
        self.transaction(Immediate, |db, actor| {
            let Principal::Person { id: me, role, .. } = &actor else {
                return Err(Denied.into());
            };
            if *me != c.member {
                return Err(Denied.into());
            }
            actor.channel(db, c.channel)?;
            let floor = crate::retention::floor(db, c.channel, now)?;
            let message = c.target.message;
            let gone = |message, removed| Ok(Outcome::Gone { message, removed });
            let Some(current) = read(db, &actor, c.channel, floor, message, false)? else {
                return gone(message, false);
            };
            let known: Option<Hash> = db
                .query_row(
                    "SELECT digest FROM message_changes WHERE id=?",
                    [c.id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(known) = known {
                if known != digest {
                    return Err(Conflict.into());
                }
                return Ok(Outcome::Saved(Box::new(current)));
            }
            let Some(target) = target(&current)? else {
                return match c.state {
                    State::Removed => Ok(Outcome::Saved(Box::new(current))),
                    _ => gone(message, true),
                };
            };
            if target != c.target {
                return Err(Error::Request);
            }
            let wrote = target.member == *me;
            let may = match &c.state {
                // A bot's message is its owner's to remove.
                State::Removed => wrote || role == "owner" || role == "admin",
                State::Words(_) | State::Answer { .. } => wrote && target.bot.is_none(),
            };
            if !may || c.created > now.saturating_add(120_000) {
                return Err(Denied.into());
            }

            let mut text = None;
            let mut chosen = None;
            let mut touched = Vec::new();
            match &c.state {
                State::Words(w) => {
                    if w.seen != version(db, message, 1)? {
                        return Ok(Outcome::Changed(Box::new(current)));
                    }
                    let body = match words {
                        Some(NewWords::Text(body)) if body.len() <= MESSAGE => {
                            crate::message_body::forget(db, message)?;
                            text = Some(body);
                            body.to_vec()
                        }
                        Some(NewWords::Upload(upload)) if w.length > MESSAGE as u64 => {
                            crate::message_body::claim(
                                db, &actor, c.channel, message, upload, w.length, w.sha256,
                            )?
                        }
                        _ => return Err(Error::Request),
                    };
                    let body = w.check(&body).map_err(|_| Error::Request)?;
                    if body.trim().is_empty() && current.files.is_none() {
                        return Err(Error::Request);
                    }
                    // The first words go too: no reader gets them any more.
                    db.execute("UPDATE messages SET signed=x'00' WHERE id=?", [message])?;
                    // A bot the words no longer name is not asked any more. One
                    // they name anew is not started: only a message does that.
                    let mut asked = db.prepare("SELECT seq,bot FROM mentions WHERE message=?")?;
                    let asked = asked.query_map([message], |r| Ok((r.get(0)?, r.get(1)?)))?;
                    for asked in asked.collect::<rusqlite::Result<Vec<(i64, Id)>>>()? {
                        if w.bots.binary_search(&asked.1).is_err() {
                            db.execute("UPDATE mentions SET dropped=1 WHERE seq=?", [asked.0])?;
                        }
                    }
                    // What bots answered before this says so from now on.
                    let mut answers = db.prepare(
                        "UPDATE message_questions SET changed=1 WHERE root=? AND NOT changed
                         RETURNING message",
                    )?;
                    let answers = answers.query_map([message], |r| r.get(0))?;
                    let answers = answers.collect::<rusqlite::Result<Vec<Id>>>()?;
                    for message in std::iter::once(message).chain(answers.iter().copied()) {
                        touched.extend(questions(db, message)?);
                    }
                    touched.extend(answers);
                }
                State::Removed => {
                    touched = questions(db, message)?;
                    touched.extend(current.parent);
                    // The words, and by its trigger everything beside them.
                    db.execute(
                        "UPDATE messages SET signed=x'00',removed=1 WHERE id=?",
                        [message],
                    )?;
                    db.execute(
                        "UPDATE message_changes SET signed=NULL,words=NULL,reply=NULL
                         WHERE message=?",
                        [message],
                    )?;
                }
                State::Answer { seen, reply } => {
                    if *seen != version(db, message, 3)? {
                        return Ok(Outcome::Changed(Box::new(current)));
                    }
                    if let Some(r) = reply {
                        let Some(reply) = read(db, &actor, c.channel, floor, r.message, true)?
                        else {
                            return gone(r.message, false);
                        };
                        if matches!(reply.content, Content::Removed(_)) {
                            return gone(r.message, true);
                        }
                        // One of its replies, or a bot's answer in the main list.
                        let to = reply.parent.or(reply.question.map(|q| q.message));
                        if to != Some(message) {
                            return Err(Error::Request);
                        }
                        if r.version != version(db, r.message, 1)? {
                            return Ok(Outcome::Changed(Box::new(current)));
                        }
                        chosen = Some(r.message);
                    }
                }
            }
            let class = c.state.class() as i64;
            db.execute(
                "UPDATE message_changes SET signed=NULL,words=NULL,reply=NULL
                 WHERE message=? AND class=? AND signed IS NOT NULL",
                params![message, class],
            )?;
            db.execute(
                "INSERT INTO message_changes VALUES(?,?,?,?,?,?,?,?)",
                params![
                    c.id,
                    message,
                    class,
                    digest,
                    i64::try_from(now).map_err(|_| Limit)?,
                    signed,
                    text,
                    chosen
                ],
            )?;
            check_size(db, &actor, c.channel, message)?;
            touched.push(message);
            touched.sort_unstable();
            touched.dedup();
            for message in touched {
                stamp(db, message)?;
            }
            let current = read(db, &actor, c.channel, floor, message, false)?;
            Ok(Outcome::Saved(Box::new(current.ok_or(Error::Invalid)?)))
        })
    }
}
