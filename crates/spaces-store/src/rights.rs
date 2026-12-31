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
    let (v, _) = crate::version::read(db)?;
    Ok(if matches!(v, 4 | 5) { v - RIGHTS } else { v })
}

pub(crate) fn marked(db: &Connection) -> Result<bool> {
    let (v, _) = crate::version::read(db)?;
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
    crate::version::set_base(db, base + RIGHTS)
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

/// PENDING architecture review (D7). The Group revision at which each role
/// member was last added: kept across saves that keep them, dropped when
/// they leave the role, set anew when they come back. Added lazily; members
/// already in a role then are recorded at the revision it was added.
fn ensure_joins(db: &Connection) -> Result<()> {
    if crate::bots::has_table(db, "role_joins")? {
        return Ok(());
    }
    db.execute_batch(
        "CREATE TABLE role_joins (
            role BLOB NOT NULL CHECK(length(role)=16),
            member BLOB NOT NULL CHECK(length(member)=16),
            joined INTEGER NOT NULL CHECK(joined>=0),
            PRIMARY KEY(role,member)
         ) STRICT;
         INSERT INTO role_joins SELECT role,member,(SELECT revision FROM space) FROM role_members;",
    )?;
    Ok(())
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
    ensure_joins(db)?;
    db.execute("DELETE FROM role_members WHERE role=?", [role])?;
    for m in members {
        db.execute("INSERT INTO role_members VALUES(?,?)", params![role, m])?;
    }
    // This save commits at the next revision: a new member joins at it.
    db.execute(
        "DELETE FROM role_joins WHERE role=?1 AND member NOT IN
         (SELECT member FROM role_members WHERE role=?1)",
        [role],
    )?;
    db.execute(
        "INSERT OR IGNORE INTO role_joins SELECT role,member,(SELECT revision FROM space)+1
         FROM role_members WHERE role=?",
        [role],
    )?;
    Ok(())
}

/// Remove a role, and from every right that named it.
pub(crate) fn remove_role(db: &Connection, role: Id) -> Result<()> {
    if !role_exists(db, &role)? {
        return Err(Denied.into());
    }
    db.execute("DELETE FROM role_members WHERE role=?", [role])?;
    if crate::bots::has_table(db, "role_joins")? {
        db.execute("DELETE FROM role_joins WHERE role=?", [role])?;
    }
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
    // D2/D3: the server keeps no holder list for a personal bot. Who may
    // ask it is its owner's private grant, carried per answer instead
    // (`wire::answer`).
    let holders = right.everyone || !right.roles.is_empty() || !right.people.is_empty();
    if holders && personal(db, bot)? {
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

/// A member left: out of every role and every right by name, and their
/// bots' limits go.
pub(crate) fn forget_member(db: &Connection, member: Id) -> Result<()> {
    crate::bot_limits::forget_owner(db, member)?;
    if marked(db)? {
        db.execute("DELETE FROM role_members WHERE member=?", [member])?;
        if crate::bots::has_table(db, "role_joins")? {
            db.execute("DELETE FROM role_joins WHERE member=?", [member])?;
        }
        db.execute("DELETE FROM bot_right_people WHERE member=?", [member])?;
    }
    Ok(())
}

/// A bot was removed: its right and its limit go with it.
pub(crate) fn forget_bot(db: &Connection, bot: Id) -> Result<()> {
    crate::bot_limits::forget_bot(db, bot)?;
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
    roles_after(db, None, i64::MAX)
}

/// At most `take` roles past `after` by ID (keyset), ordered by ID, with
/// their members ordered by ID.
pub(crate) fn roles_after(db: &Connection, after: Option<Id>, take: i64) -> Result<Vec<Role>> {
    if !marked(db)? {
        return Ok(Vec::new());
    }
    let mut q =
        db.prepare("SELECT id,name FROM roles WHERE id>ifnull(?1,x'') ORDER BY id LIMIT ?2")?;
    let heads = q
        .query_map(params![after, take], |r| {
            Ok((r.get::<_, Id>(0)?, r.get::<_, String>(1)?))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    heads
        .into_iter()
        .map(|(id, name)| {
            let members = ids(
                db,
                "SELECT member FROM role_members WHERE role=? ORDER BY member",
                &id,
            )?;
            // Read-only: a file without joins yet reports none.
            let joined = if crate::bots::has_table(db, "role_joins")? {
                let mut q = db.prepare(
                    "SELECT j.joined FROM role_members m JOIN role_joins j
                     ON j.role=m.role AND j.member=m.member WHERE m.role=? ORDER BY m.member",
                )?;
                let revs = q
                    .query_map([id], |r| r.get::<_, i64>(0))?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                if revs.len() == members.len() {
                    revs.into_iter().map(|r| r as u64).collect()
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };
            Ok(Role {
                id,
                name,
                members,
                joined,
            })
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

/// PENDING architecture review (D7). Whether `bot` was registered as its
/// owner's personal bot. Rows from before the kind existed are Group bots.
pub(crate) fn personal(db: &Connection, bot: Id) -> Result<bool> {
    if !crate::bots::has_column(db, "bots", "personal")? {
        return Ok(false);
    }
    Ok(db
        .query_row("SELECT personal FROM bots WHERE id=?", [bot], |r| r.get(0))
        .optional()?
        .unwrap_or(false))
}

fn versions_table(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS personal_rights_versions (
            bot BLOB PRIMARY KEY CHECK(length(bot)=16),
            version INTEGER NOT NULL CHECK(version>0)
         ) STRICT;",
    )?;
    Ok(())
}

/// The personal bot's current rights version; 0 before its owner set one.
pub(crate) fn personal_version(db: &Connection, bot: Id) -> Result<u64> {
    if !crate::bots::has_table(db, "personal_rights_versions")? {
        return Ok(0);
    }
    let v: Option<i64> = db
        .query_row(
            "SELECT version FROM personal_rights_versions WHERE bot=?",
            [bot],
            |r| r.get(0),
        )
        .optional()?;
    u64::try_from(v.unwrap_or(0)).map_err(|_| crate::Error::Invalid)
}

/// The owner raises their personal bot's rights version. It only moves up:
/// the same or an older version is stale, so an authorization made under a
/// version the owner has moved past never counts again.
pub(crate) fn set_personal_version(db: &Connection, bot: Id, version: u64) -> Result<()> {
    let active: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM active_bots WHERE id=?)",
        [bot],
        |r| r.get(0),
    )?;
    if !active || !personal(db, bot)? {
        return Err(Denied.into());
    }
    if version <= personal_version(db, bot)? {
        return Err(spaces_core::Error::Stale.into());
    }
    let stored =
        i64::try_from(version).map_err(|_| crate::Error::from(spaces_core::Error::Limit))?;
    versions_table(db)?;
    db.execute(
        "INSERT INTO personal_rights_versions VALUES(?,?)
         ON CONFLICT(bot) DO UPDATE SET version=excluded.version",
        params![bot, stored],
    )?;
    Ok(())
}

/// Who may edit `bot`'s rights: its owner for a personal bot, else the
/// Group's owner and admins.
pub(crate) fn may_edit(db: &Connection, bot: Id, member: Id, moderator: bool) -> Result<bool> {
    if !personal(db, bot)? {
        return Ok(moderator);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM bots WHERE id=? AND owner=?)",
        params![bot, member],
        |r| r.get(0),
    )?)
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

/// Whether `member` is an active member who reads `channel`: the general
/// channel, or one they are in.
fn reads_channel(db: &Connection, member: Id, channel: Id) -> Result<bool> {
    Ok(active_member(db, &member)?
        && db.query_row(
            "SELECT EXISTS(SELECT 1 FROM channels c WHERE c.id=?1 AND (c.is_general
               OR EXISTS(SELECT 1 FROM channel_members m WHERE m.channel_id=?1 AND m.member_id=?2)))",
            params![channel, member],
            |r| r.get(0),
        )?)
}

/// A mention in `caller`'s reply can still be answered in `channel`: the
/// calling bot is active in it, and the root's author (`asker`) and the
/// calling bot's owner (`member`) are active members who read it.
fn chain_reads(db: &Connection, channel: Id, caller: Id, asker: Id, member: Id) -> Result<bool> {
    Ok(crate::bots::reads(db, caller, channel)?
        && reads_channel(db, asker, channel)?
        && reads_channel(db, member, channel)?)
}

/// The feed's `allowed` for a mention in `caller`'s reply: [`chain_reads`],
/// and both people may ask `bot` now.
pub(crate) fn may_ask_from(
    db: &Connection,
    bot: Id,
    channel: Id,
    caller: Id,
    asker: Id,
    member: Id,
) -> Result<bool> {
    Ok(chain_reads(db, channel, caller, asker, member)?
        && may_ask(db, bot, asker)?
        && may_ask(db, bot, member)?)
}

/// D2/D3: a personal bot's answer counts only on its owner's own
/// authorization for this asker and mention, checked here in the committing
/// transaction: signed by an active device of the bot's owner, at the bot's
/// current rights version, unexpired, for a mention in this channel by an
/// asker who reads it now. Anything else is denied.
#[allow(clippy::too_many_arguments)]
fn check_personal(
    db: &Connection,
    group: Id,
    bot: Id,
    channel: Id,
    mention: Id,
    asker: Id,
    authorization: Option<&[u8]>,
    now: u64,
) -> Result<()> {
    use spaces_core::wire::answer::AnswerAuthorization;
    let raw = authorization.ok_or(Denied)?;
    let a = AnswerAuthorization::verify(raw).map_err(|_| Denied)?;
    if a.group != group
        || a.bot != bot
        || a.channel != channel
        || a.mention != mention
        || a.asker != asker
        || now >= a.expires
    {
        return Err(Denied.into());
    }
    let current = personal_version(db, bot)?;
    if current == 0 || a.rights_version != current {
        return Err(Denied.into());
    }
    let owners_device: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM bots b JOIN devices d ON d.member_id=b.owner
           JOIN members m ON m.id=b.owner
         WHERE b.id=? AND d.pub=? AND NOT d.revoked AND m.active)",
        params![bot, a.device.as_bytes().as_slice()],
        |r| r.get(0),
    )?;
    if !owners_device || !reads_channel(db, asker, channel)? {
        return Err(Denied.into());
    }
    Ok(())
}

/// Every bot reply must name a mention of itself in `channel` whose author
/// may ask it now. With no right saved, nobody may, so nothing commits. A
/// personal bot's reply carries its owner's authorization instead
/// ([`check_personal`]). A Group bot's follows its saved right; in a Group
/// whose genesis names a keeper that right must also be confirmed at the
/// server's verified head (`answers`): a right found only on this disk, as
/// after a restore, is cannot_check, and so is a reply with no `answers`.
///
/// A mention in another bot's reply descends from a person's message, its
/// root, still served in `channel`. Then both the root's author and the
/// calling bot's owner (the mention's member) must be allowed, both must
/// read `channel`, the calling bot must still be active in it, and its
/// limit ([`crate::bot_limits`]) must still list this bot. A
/// personal bot's authorization names the root's author as its asker.
///
/// Returns the root the reply's own mentions invoke under.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_reply(
    db: &Connection,
    group: Id,
    bot: Id,
    channel: Id,
    reply_to: Option<Id>,
    answers: Option<&mut dyn Answers>,
    authorization: Option<&[u8]>,
    now: u64,
) -> Result<Id> {
    let Some(message) = reply_to else {
        return Err(Denied.into());
    };
    // A person's mention is in `mentions`; one in another bot's reply only
    // in `bot_asks`.
    let person: Option<Id> = if crate::bots::has_table(db, "mentions")? {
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
    let (root, askers) = match person {
        Some(member) => (message, vec![member]),
        None => {
            let Some((member, root, caller)) = crate::bots::ask_of(db, message, bot, channel)?
            else {
                return Err(Denied.into());
            };
            let floor = crate::retention::floor(db, channel, now)?;
            let Some((asker, ..)) = crate::bots::live_root(db, root, channel, floor)? else {
                return Err(Denied.into());
            };
            // The caller's limit as it is now: one narrowed after the
            // mention was written refuses an answer to it.
            if !chain_reads(db, channel, caller, asker, member)?
                || !crate::bot_limits::allows(db, caller, bot)?
            {
                return Err(Denied.into());
            }
            (root, vec![asker, member])
        }
    };
    if personal(db, bot)? {
        check_personal(
            db,
            group,
            bot,
            channel,
            message,
            askers[0],
            authorization,
            now,
        )?;
        return Ok(root);
    }
    for asker in &askers {
        if !may_ask(db, bot, *asker)? {
            return Err(Denied.into());
        }
    }
    if !keeper_named(db)? {
        // No confirmed source for this Group's rights: the store decides.
        return Ok(root);
    }
    let answers = answers.ok_or(crate::Error::Unconfirmed)?;
    for asker in askers {
        match answers.may_ask(bot, asker) {
            Ok(()) => {}
            Err(crate::Refused::Denied) => return Err(Denied.into()),
            Err(crate::Refused::Unconfirmed) => return Err(crate::Error::Unconfirmed),
        }
    }
    Ok(root)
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

    /// At most `take` roles past `after` by ID, and the revision they were
    /// read at. Members only, as [`Self::roles`].
    pub fn roles_after(
        &self,
        after: Option<Id>,
        take: usize,
    ) -> Result<(Vec<spaces_core::rights::Role>, u64)> {
        self.transaction(rusqlite::TransactionBehavior::Deferred, |db, actor| {
            if !matches!(actor, crate::Principal::Person { .. }) {
                return Err(Denied.into());
            }
            let take = i64::try_from(take).unwrap_or(i64::MAX);
            Ok((roles_after(db, after, take)?, crate::view::revision(db)?))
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
            let me = *me;
            let editor = may_edit(db, bot, me, role == "owner" || role == "admin")?;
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
            // Holders leave the store only for the owner and admins, or for
            // a personal bot only for its own owner.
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
                personal: personal(db, bot)?,
                personal_version: if personal(db, bot)? {
                    Some(personal_version(db, bot)?)
                } else {
                    None
                },
            })
        })
    }
}
