//! Roles and bots' `answer` rights (permissions plan, stage 3).
//!
//! The tables are created with the first role or right. The same write adds
//! [`RIGHTS`] to the file's `user_version` (2 becomes 4, 3 becomes 5), which
//! older builds refuse to open: once a right exists, a server that doesn't
//! know rights can't serve that Group and answer people the right excludes.
use crate::{Connection, Id, Result};
use rusqlite::{params, OptionalExtension};
use spaces_core::rights::{AnswerRight, Role, MAX_ROLES};
use spaces_core::Error::*;

/// Added to a Group file's `user_version` once it holds roles or rights.
pub(crate) const RIGHTS: i64 = 2;

/// The file's format without the rights mark: 1, 2 or 3.
pub(crate) fn base_version(db: &Connection) -> Result<i64> {
    let v = db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?;
    Ok(if matches!(v, 4 | 5) { v - RIGHTS } else { v })
}

pub(crate) fn marked(db: &Connection) -> Result<bool> {
    let v = db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?;
    Ok(matches!(v, 4 | 5))
}

/// Create the tables and mark the file, inside the caller's transaction.
fn ensure(db: &Connection) -> Result<()> {
    if marked(db)? {
        return Ok(());
    }
    let base = base_version(db)?;
    // A file from before enrollment can't hold rights.
    if !matches!(base, 2 | 3) {
        return Err(Denied.into());
    }
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS roles (
            id BLOB PRIMARY KEY CHECK(length(id)=16),
            name TEXT NOT NULL UNIQUE
         ) STRICT;
         CREATE TABLE IF NOT EXISTS role_members (
            role BLOB NOT NULL CHECK(length(role)=16),
            member BLOB NOT NULL CHECK(length(member)=16),
            PRIMARY KEY(role,member)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS bot_rights (
            bot BLOB PRIMARY KEY CHECK(length(bot)=16),
            everyone INTEGER NOT NULL CHECK(everyone IN (0,1))
         ) STRICT;
         CREATE TABLE IF NOT EXISTS bot_right_roles (
            bot BLOB NOT NULL CHECK(length(bot)=16),
            role BLOB NOT NULL CHECK(length(role)=16),
            PRIMARY KEY(bot,role)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS bot_right_people (
            bot BLOB NOT NULL CHECK(length(bot)=16),
            member BLOB NOT NULL CHECK(length(member)=16),
            PRIMARY KEY(bot,member)
         ) STRICT;",
    )?;
    db.execute_batch(&format!("PRAGMA user_version={};", base + RIGHTS))?;
    Ok(())
}

fn active_member(db: &Connection, member: &Id) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM members WHERE id=? AND active)",
        [member],
        |r| r.get(0),
    )?)
}

fn role_exists(db: &Connection, role: &Id) -> Result<bool> {
    if !marked(db)? {
        return Ok(false);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM roles WHERE id=?)",
        [role],
        |r| r.get(0),
    )?)
}

/// Create or replace a role. Names are unique, ignoring case.
pub(crate) fn save_role(db: &Connection, role: Id, name: &str, members: &[Id]) -> Result<()> {
    for m in members {
        if !active_member(db, m)? {
            return Err(Denied.into());
        }
    }
    ensure(db)?;
    let taken: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM roles WHERE id!=? AND lower(name)=lower(?))",
        params![role, name],
        |r| r.get(0),
    )?;
    if taken {
        return Err(NameUnavailable.into());
    }
    let count: i64 = db.query_row("SELECT count(*) FROM roles WHERE id!=?", [role], |r| {
        r.get(0)
    })?;
    if count as usize >= MAX_ROLES {
        return Err(Limit.into());
    }
    db.execute(
        "INSERT INTO roles(id,name) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name",
        params![role, name],
    )?;
    db.execute("DELETE FROM role_members WHERE role=?", [role])?;
    for m in members {
        db.execute("INSERT INTO role_members VALUES(?,?)", params![role, m])?;
    }
    Ok(())
}

/// Remove a role, and from every right that named it.
pub(crate) fn remove_role(db: &Connection, role: Id) -> Result<()> {
    if !role_exists(db, &role)? {
        return Err(Denied.into());
    }
    db.execute("DELETE FROM role_members WHERE role=?", [role])?;
    db.execute("DELETE FROM bot_right_roles WHERE role=?", [role])?;
    db.execute("DELETE FROM roles WHERE id=?", [role])?;
    Ok(())
}

/// Save who may ask an active bot for an answer. Every role and person in
/// it must exist now.
pub(crate) fn set_answer_right(db: &Connection, bot: Id, right: &AnswerRight) -> Result<()> {
    let active: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM active_bots WHERE id=?)",
        [bot],
        |r| r.get(0),
    )?;
    if !active {
        return Err(Denied.into());
    }
    for m in &right.people {
        if !active_member(db, m)? {
            return Err(Denied.into());
        }
    }
    for role in &right.roles {
        if !role_exists(db, role)? {
            return Err(Denied.into());
        }
    }
    ensure(db)?;
    db.execute(
        "INSERT INTO bot_rights VALUES(?,?) ON CONFLICT(bot) DO UPDATE SET everyone=excluded.everyone",
        params![bot, right.everyone],
    )?;
    db.execute("DELETE FROM bot_right_roles WHERE bot=?", [bot])?;
    db.execute("DELETE FROM bot_right_people WHERE bot=?", [bot])?;
    for role in &right.roles {
        db.execute(
            "INSERT INTO bot_right_roles VALUES(?,?)",
            params![bot, role],
        )?;
    }
    for m in &right.people {
        db.execute("INSERT INTO bot_right_people VALUES(?,?)", params![bot, m])?;
    }
    Ok(())
}

/// A member left: out of every role and every right by name.
pub(crate) fn forget_member(db: &Connection, member: Id) -> Result<()> {
    if marked(db)? {
        db.execute("DELETE FROM role_members WHERE member=?", [member])?;
        db.execute("DELETE FROM bot_right_people WHERE member=?", [member])?;
    }
    Ok(())
}

/// A bot was removed: its right goes with it.
pub(crate) fn forget_bot(db: &Connection, bot: Id) -> Result<()> {
    if marked(db)? {
        db.execute("DELETE FROM bot_right_roles WHERE bot=?", [bot])?;
        db.execute("DELETE FROM bot_right_people WHERE bot=?", [bot])?;
        db.execute("DELETE FROM bot_rights WHERE bot=?", [bot])?;
    }
    Ok(())
}

fn ids(db: &Connection, sql: &str, key: &Id) -> Result<Vec<Id>> {
    let mut q = db.prepare(sql)?;
    let rows = q.query_map([key], |r| r.get::<_, Id>(0))?;
    Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
}

/// Every role, ordered by ID, with its members ordered by ID.
pub(crate) fn roles(db: &Connection) -> Result<Vec<Role>> {
    if !marked(db)? {
        return Ok(Vec::new());
    }
    let mut q = db.prepare("SELECT id,name FROM roles ORDER BY id")?;
    let heads = q
        .query_map([], |r| Ok((r.get::<_, Id>(0)?, r.get::<_, String>(1)?)))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    heads
        .into_iter()
        .map(|(id, name)| {
            let members = ids(
                db,
                "SELECT member FROM role_members WHERE role=? ORDER BY member",
                &id,
            )?;
            Ok(Role { id, name, members })
        })
        .collect()
}

/// The saved `answer` right of a bot, or `None` when none was saved.
pub(crate) fn answer_right(db: &Connection, bot: Id) -> Result<Option<AnswerRight>> {
    if !marked(db)? {
        return Ok(None);
    }
    let everyone: Option<bool> = db
        .query_row("SELECT everyone FROM bot_rights WHERE bot=?", [bot], |r| {
            r.get(0)
        })
        .optional()?;
    let Some(everyone) = everyone else {
        return Ok(None);
    };
    Ok(Some(AnswerRight {
        everyone,
        roles: ids(
            db,
            "SELECT role FROM bot_right_roles WHERE bot=? ORDER BY role",
            &bot,
        )?,
        people: ids(
            db,
            "SELECT member FROM bot_right_people WHERE bot=? ORDER BY member",
            &bot,
        )?,
    }))
}

/// Whether `member` may ask `bot` for an answer now: through Everyone, by
/// name, or through a role as it is now. With no right saved, nobody may:
/// a missing permission denies until an editor grants it.
pub(crate) fn may_ask(db: &Connection, bot: Id, member: Id) -> Result<bool> {
    let Some(right) = answer_right(db, bot)? else {
        return Ok(false);
    };
    if !active_member(db, &member)? {
        return Ok(false);
    }
    if right.everyone || right.people.contains(&member) {
        return Ok(true);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM bot_right_roles r JOIN role_members m ON m.role=r.role
         WHERE r.bot=? AND m.member=?)",
        params![bot, member],
        |r| r.get(0),
    )?)
}

/// The server's rights confirmed at its verified head (its gate), asked
/// inside the transaction that commits a bot's reply.
pub trait Answers {
    /// `member` may ask `bot` for an answer by a right confirmed now.
    fn may_ask(&mut self, bot: Id, member: Id) -> std::result::Result<(), crate::Refused>;
}

/// Whether this Group's stored genesis names a keeper: then its rights have
/// a confirmed source and the serving disk alone decides nothing (D5). A
/// stored record that does not verify counts as naming one (fails closed).
fn keeper_named(db: &Connection) -> Result<bool> {
    let Some(stored) = crate::genesis::stored(db)? else {
        return Ok(false);
    };
    Ok(
        spaces_core::wire::genesis::GenesisRecord::verify_stored(&stored.signed)
            .map_or(true, |r| r.keepers.is_some()),
    )
}

/// Every bot reply must name a mention of itself in `channel` whose author
/// may ask it now. With no right saved, nobody may, so nothing commits. The
/// right must also be confirmed at the server's verified head (`answers`,
/// its gate): a right found only on this disk, as after a restore, is
/// cannot_check, and so is a reply with no `answers`. A Group whose genesis
/// names no keeper has no confirmed source at all, so no answer grant is
/// confirmed there: every bot answer is cannot_check (owner decision, D5).
pub(crate) fn check_reply(
    db: &Connection,
    bot: Id,
    channel: Id,
    reply_to: Option<Id>,
    answers: Option<&mut dyn Answers>,
) -> Result<()> {
    let Some(message) = reply_to else {
        return Err(Denied.into());
    };
    let author: Option<Id> = if crate::bots::has_table(db, "mentions")? {
        db.query_row(
            "SELECT m.member FROM mentions x JOIN messages m ON m.id=x.message
             WHERE x.bot=? AND x.message=? AND m.channel=?",
            params![bot, message, channel],
            |r| r.get(0),
        )
        .optional()?
    } else {
        None
    };
    let member = match author {
        Some(member) if may_ask(db, bot, member)? => member,
        _ => return Err(Denied.into()),
    };
    if !keeper_named(db)? {
        // No confirmed source for this Group's rights: nothing confirms a grant.
        return Err(crate::Error::Unconfirmed);
    }
    match answers.map(|a| a.may_ask(bot, member)) {
        Some(Ok(())) => Ok(()),
        Some(Err(crate::Refused::Denied)) => Err(Denied.into()),
        Some(Err(crate::Refused::Unconfirmed)) | None => Err(crate::Error::Unconfirmed),
    }
}

impl crate::Session<'_> {
    /// Every role at the current revision. Members only.
    pub fn roles(&self) -> Result<spaces_core::wire::roles::RoleList> {
        self.transaction(rusqlite::TransactionBehavior::Deferred, |db, actor| {
            if !matches!(actor, crate::Principal::Person { .. }) {
                return Err(Denied.into());
            }
            Ok(spaces_core::wire::roles::RoleList {
                revision: crate::view::revision(db)?,
                roles: roles(db)?,
            })
        })
    }

    /// A bot's `answer` right at the current revision. Members only. Who
    /// holds it is shown to the owner and admins; anyone else learns only
    /// whether they may ask.
    pub fn answer_right(&self, bot: Id) -> Result<spaces_core::wire::roles::RightRead> {
        self.transaction(rusqlite::TransactionBehavior::Deferred, |db, actor| {
            let crate::Principal::Person { id: me, role, .. } = &actor else {
                return Err(Denied.into());
            };
            let editor = role == "owner" || role == "admin";
            let me = *me;
            let known: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM active_bots WHERE id=?)",
                [bot],
                |r| r.get(0),
            )?;
            if !known {
                return Err(Denied.into());
            }
            let owner: Id = db.query_row(
                "SELECT id FROM members WHERE role='owner' AND active",
                [],
                |r| r.get(0),
            )?;
            let saved = answer_right(db, bot)?;
            // Holders leave the store only for the owner and admins.
            let (right, allowed) = if editor {
                (saved, None)
            } else {
                let allowed = may_ask(db, bot, me)?;
                (saved.map(|_| AnswerRight::default()), Some(allowed))
            };
            Ok(spaces_core::wire::roles::RightRead {
                revision: crate::view::revision(db)?,
                right,
                owner,
                allowed,
            })
        })
    }
}
