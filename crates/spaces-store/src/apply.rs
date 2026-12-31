use crate::{
    exchange::{can_invite, ensure_retirement, moderator, prune, record_approval, record_person},
    random_id,
    view::{read_revision, revision},
    Connection, Id, Principal, Result, Session,
};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use spaces_core::{
    Command::{self, *},
    Error::*,
    PublicKey, Selection,
};

/// The name rules a writer's commands get, by what names it reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameRule {
    /// The local operator, or a writer with `long-names-v1`: names are taken
    /// as sent, of any length a name may have ([`spaces_core::read_label`]).
    Whole,
    /// A writer the server sends names shortened (no `long-names-v1`):
    /// within the writer limits, and the shortened form of a longer Group,
    /// channel or role name sent back keeps the whole name.
    Shortened,
}

#[derive(Debug, PartialEq)]
pub struct Receipt {
    pub group: Id,
    pub id: Id,
    pub revision: u64,
}

impl Session<'_> {
    pub fn apply(&self, op: Id, expected: u64, command: Command) -> Result<Receipt> {
        self.apply_named(op, expected, command, NameRule::Whole)
    }

    /// [`Self::apply`] under the name rules of `names`.
    pub(crate) fn apply_named(
        &self,
        op: Id,
        expected: u64,
        command: Command,
        names: NameRule,
    ) -> Result<Receipt> {
        // A rejected or stale decision must not undo observed expiry. Only
        // what expired goes here, by index; the command below still
        // rechecks authority, cleans up after the key it binds and records
        // its own receipt.
        if let Issue { now, .. } | Decide { now, .. } = &command {
            self.transaction(TransactionBehavior::Immediate, |db, actor| {
                if matches!(command, Decide { .. }) {
                    moderator(actor)?;
                } else if !can_invite(db, &actor)? {
                    return Err(Denied.into());
                }
                crate::exchange::prune_expired(db, *now, None)
            })?;
        }
        self.resolve(op, expected, command, false, names)
    }

    pub(super) fn resolve(
        &self,
        op: Id,
        expected: u64,
        mut command: Command,
        receipt_only: bool,
        names: NameRule,
    ) -> Result<Receipt> {
        let mode = if receipt_only {
            TransactionBehavior::Deferred
        } else {
            TransactionBehavior::Immediate
        };
        self.transaction(mode, |db, actor| {
            let Principal::Person {
                id,
                device,
                ref role,
            } = actor
            else {
                return Err(Denied.into());
            };
            let owner = role == "owner";
            let moderator = owner || role == "admin";
            let authorized = match &command {
                Admit { .. } | SetAdmin { .. } => owner,
                RegisterBot { .. } => true,
                // A moderator may register for any member; a member only for themselves.
                RegisterBotFor { owner: target, .. } => moderator || *target == id,
                // A personal bot is always the signer's own: no consent path.
                RegisterPersonalBot { .. } => true,
                // Only the owner consents, from one of their own devices.
                ApproveBot(bot) | ApproveBotWithKey { bot, .. } => db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM bots WHERE id=? AND owner=?)",
                    params![bot, id],
                    |r| r.get::<_, bool>(0),
                )?,
                RemoveMember(target) => *target == id || moderator,
                RemoveBot(bot) => {
                    moderator
                        || db.query_row(
                            "SELECT EXISTS(SELECT 1 FROM bots WHERE id=? AND owner=?)",
                            params![bot, id],
                            |r| r.get::<_, bool>(0),
                        )?
                }
                // Only its owner, only while it waits: checked at the write.
                WithdrawPersonalBot(bot) => db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM bots WHERE id=? AND owner=?)",
                    params![bot, id],
                    |r| r.get::<_, bool>(0),
                )?,
                SetBotLook { bot, .. } => db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM bots WHERE id=? AND owner=?)",
                    params![bot, id],
                    |r| r.get::<_, bool>(0),
                )?,
                RevokeDevice(target) => owner || *target == device || own_device(db, id, *target)?,
                RevokeBound { member, device: target } => {
                    (owner || *member == id)
                        && db.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE id=? AND member_id=?)", params![target, member], |r| {
                            r.get::<_, bool>(0)
                        })?
                }
                // Only the member's own active device can add another.
                ApproveDevice { .. } => true,
                Issue { .. } | Withdraw(_) => can_invite(db, &actor)?,
                Decide { .. } | Rename(_) | AllowChannelCreation(_) | Permissions { .. }
                | SetRetention { .. } => moderator,
                Create(_) => {
                    moderator
                        || db.query_row("SELECT members_can_add_channels FROM space", [], |r| {
                            r.get::<_, bool>(0)
                        })?
                }
                Update(channel, _) => actor.channel(db, *channel)?.can_manage,
                // The former owner may still read the receipt of its own transfer.
                TransferOwner { .. } => owner || receipt_only,
                DeleteGroup => owner,
                // A moderator needs the channel itself, never a bypass.
                SetPosting { channel, .. } => moderator && actor.channel(db, *channel).is_ok(),
                // Mutes are personal and never use Group receipts.
                Mute { .. } => false,
                // Roles and Group bots' rights: the owner and admins.
                SaveRole { .. } | RemoveRole(_) => moderator,
                // A personal bot's rights: its owner alone.
                SetAnswerRight { bot, .. } => crate::rights::may_edit(db, *bot, id, moderator)?,
                // Only a personal bot's own owner raises its rights version.
                PersonalRightsVersion { bot, .. } => {
                    crate::rights::personal(db, *bot)?
                        && crate::rights::may_edit(db, *bot, id, false)?
                }
                // Always the signer's own.
                SetPicture(_) => true,
            };
            if !authorized {
                return Err(Denied.into());
            }

            if names == NameRule::Shortened {
                command.within_name_limits()?;
                keep_long_names(db, &mut command)?;
            }
            let intent = command.intent(expected)?;
            let member_intent = command.member_invite_intent(intent);
            let key = self.key.as_bytes().as_slice();
            let saved = db
                .query_row(
                    "SELECT intent,result,revision FROM receipts WHERE actor=? AND op=?",
                    params![key, op],
                    |r| {
                        Ok((
                            r.get::<_, [u8; 32]>(0)?,
                            Receipt {
                                group: self.group,
                                id: r.get(1)?,
                                revision: read_revision(r, 2)?,
                            },
                        ))
                    },
                )
                .optional()?;
            if let Some((hash, receipt)) = saved {
                // A promotion permits replay of an own-invite receipt. A
                // demotion never grants access to a moderator-only receipt.
                if !moderator && member_intent.is_some() && hash == intent {
                    return Err(Denied.into());
                }
                if hash != intent && Some(hash) != member_intent {
                    // v1/v2 receipts store the result ID without a kind. Channels
                    // persist, so check the saved scope even for a different verb.
                    let channel: bool = db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM channels WHERE id=?)",
                        [receipt.id],
                        |r| r.get(0),
                    )?;
                    if channel {
                        actor.channel(db, receipt.id)?;
                    }
                    return Err(Conflict.into());
                }
                if matches!(command, Create(_)) {
                    actor.channel(db, receipt.id)?;
                }
                return Ok(receipt);
            }
            // One operation ID per device, whatever the command kind.
            if crate::channel_prefs::mute_op_taken(db, self.key, op)? {
                return Err(Conflict.into());
            }
            if receipt_only {
                return Err(Denied.into());
            }
            if let Withdraw(invite) = &command {
                if !moderator && !db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM live_invites i JOIN devices d ON d.id=i.issuer
                     WHERE i.id=? AND i.member_issued AND d.member_id=?)",
                    params![invite, id], |r| r.get::<_, bool>(0),
                )? {
                    return Err(Denied.into());
                }
            }
            let intent = if moderator { intent } else { member_intent.unwrap_or(intent) };
            if revision(db)? != expected {
                return Err(Stale.into());
            }
            let next = expected.checked_add(1).ok_or(Limit)?;
            let stored_revision = i64::try_from(next).map_err(|_| Limit)?;

            // A command that binds a key cleans up only that key's requests;
            // one that ends invitations or access sweeps them all.
            let bound = match &command {
                Admit { key, .. }
                | RegisterBot { key, .. }
                | RegisterBotFor { key, .. }
                | RegisterPersonalBot { key, .. }
                | ApproveBotWithKey { key, .. } => Some(*key),
                ApproveDevice { applicant, .. } | Decide { applicant, approve: true, .. } => {
                    Some(*applicant)
                }
                _ => None,
            };
            let invalidates_enrollment = matches!(
                command,
                WithdrawPersonalBot(_) | ApproveBot(_) | RemoveMember(_) | RevokeDevice(_)
                    | RevokeBound { .. } | SetAdmin { admin: false, .. } | Withdraw(_)
                    | DeleteGroup
            );
            // Ownership moves: the owner's term starts at this revision, and
            // the authenticated transfer is recorded with it (`genesis`).
            let owner_moved = matches!(command, TransferOwner { .. });
            let mut transfer: Option<(Id, Id, Vec<u8>, Vec<u8>)> = None;
            let result = match command {
                Admit {
                    display,
                    key,
                    admin,
                } => {
                    new_key(db, key)?;
                    let member = random_id()?;
                    let role = if admin { "admin" } else { "member" };
                    db.execute(
                        "INSERT INTO members(id,display,role) VALUES(?,?,?)",
                        params![member, display, role],
                    )?;
                    db.execute(
                        "INSERT INTO devices(id,member_id,pub) VALUES(?,?,?)",
                        params![random_id()?, member, key.as_bytes().as_slice()],
                    )?;
                    member
                }
                RegisterBot { name, key } => {
                    new_key(db, key)?;
                    pending_table(db)?;
                    let bot = random_id()?;
                    db.execute(
                        "INSERT INTO bots(id,name,pub,owner,runner) VALUES(?,?,?,?,?)",
                        params![bot, name, key.as_bytes().as_slice(), id, device],
                    )?;
                    bot
                }
                RegisterBotFor { name, key, owner: target } => {
                    new_key(db, key)?;
                    pending_table(db)?;
                    // The owner's own registering device, else their first active device.
                    let runner: Id = if target == id {
                        device
                    } else {
                        db.query_row(
                            "SELECT d.id FROM devices d JOIN members m ON m.id=d.member_id
                             WHERE m.id=? AND m.active AND NOT d.revoked ORDER BY d.id LIMIT 1",
                            [target],
                            |r| r.get(0),
                        )
                        .optional()?
                        .ok_or(Denied)?
                    };
                    let bot = random_id()?;
                    // Someone else's bot stays disabled until its owner approves it.
                    let consented = target == id;
                    db.execute(
                        "INSERT INTO bots(id,name,pub,owner,runner,enabled) VALUES(?,?,?,?,?,?)",
                        params![bot, name, key.as_bytes().as_slice(), target, runner, consented],
                    )?;
                    if !consented {
                        db.execute("INSERT INTO pending_bots VALUES(?)", [bot])?;
                    }
                    bot
                }
                RegisterPersonalBot { name, key } => {
                    new_key(db, key)?;
                    pending_table(db)?;
                    personal_column(db)?;
                    let bot = random_id()?;
                    // Hidden and unable to sign in until its owner's own
                    // `bot.approve`, sent once the sealed owner record holds.
                    db.execute(
                        "INSERT INTO bots(id,name,pub,owner,runner,enabled,personal) VALUES(?,?,?,?,?,0,1)",
                        params![bot, name, key.as_bytes().as_slice(), id, device],
                    )?;
                    db.execute("INSERT INTO pending_bots VALUES(?)", [bot])?;
                    bot
                }
                ApproveBot(bot) => {
                    pending_table(db)?;
                    changed(db.execute("DELETE FROM pending_bots WHERE bot=?", [bot])?)?;
                    // The approving device becomes the runner.
                    changed(db.execute(
                        "UPDATE bots SET enabled=1,runner=? WHERE id=? AND owner=? AND NOT enabled",
                        params![device, bot, id],
                    )?)?;
                    bot
                }
                ApproveBotWithKey { bot, key } => {
                    pending_table(db)?;
                    changed(db.execute("DELETE FROM pending_bots WHERE bot=?", [bot])?)?;
                    changed(db.execute(
                        "UPDATE bots SET enabled=1,runner=? WHERE id=? AND owner=? AND NOT enabled AND pub=?",
                        params![device, bot, id, key.as_bytes().as_slice()],
                    )?)?;
                    bot
                }
                RemoveMember(target) => {
                    if target == id {
                        preserve_managers(db, target, false)?;
                        crate::departure::record(db, self.key, op)?;
                    }
                    changed(db.execute(
                        "UPDATE members SET active=0 WHERE id=? AND active AND role!='owner'
                        AND (role='member' OR ? OR id=?)",
                        params![target, owner, id],
                    )?)?;
                    db.execute("DELETE FROM channel_members WHERE member_id=?", [target])?;
                    db.execute("UPDATE channels SET creator=NULL WHERE creator=?", [target])?;
                    db.execute("UPDATE devices SET revoked=1 WHERE member_id=?", [target])?;
                    crate::channel_prefs::forget_signer(db, "member_id=?", target)?;
                    // Their pending bots are withdrawn and stop counting toward the limit.
                    pending_table(db)?;
                    db.execute(
                        "DELETE FROM pending_bots WHERE bot IN (SELECT id FROM bots WHERE owner=?)",
                        [target],
                    )?;
                    disable_orphans(db)?;
                    let tracked: bool = db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='person_refs')",
                        [],
                        |r| r.get(0),
                    )?;
                    if tracked {
                        db.execute("DELETE FROM person_refs WHERE member_id=?", [target])?;
                    }
                    crate::read_state::clear(db, Some(target))?;
                    crate::reactions::forget_member(db, target)?;
                    crate::rights::forget_member(db, target)?;
                    crate::private::forget_member(db, target)?;
                    crate::requests::forget_member(db, target)?;
                    crate::approvals::forget_member(db, target)?;
                    crate::owner::forget_member(db, target)?;
                    crate::account::forget_member(db, target)?;
                    crate::pictures::forget(db, target)?;
                    target
                }
                WithdrawPersonalBot(bot) => {
                    pending_table(db)?;
                    personal_column(db)?;
                    // Only a personal bot that was never turned on: once out
                    // of `pending_bots` and disabled, no approval finds it.
                    let waiting: bool = db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM bots b JOIN pending_bots p ON p.bot=b.id
                         WHERE b.id=? AND b.personal AND NOT b.enabled)",
                        [bot],
                        |r| r.get(0),
                    )?;
                    if !waiting {
                        return Err(Denied.into());
                    }
                    db.execute("DELETE FROM pending_bots WHERE bot=?", [bot])?;
                    crate::rights::forget_bot(db, bot)?;
                    bot
                }
                RemoveBot(bot) => {
                    pending_table(db)?;
                    // Withdrawing a pending registration leaves it disabled for good.
                    if db.execute("DELETE FROM pending_bots WHERE bot=?", [bot])? != 1 {
                        changed(db.execute(
                            "UPDATE bots SET enabled=0 WHERE id=? AND enabled",
                            [bot],
                        )?)?;
                        db.execute("DELETE FROM channel_bots WHERE bot_id=?", [bot])?;
                    }
                    crate::rights::forget_bot(db, bot)?;
                    crate::private::forget_bot(db, bot)?;
                    crate::requests::forget_bot(db, bot)?;
                    bot
                }
                SetBotLook { bot, look } => {
                    bot_looks_table(db)?;
                    let updated = db.execute(
                        "INSERT INTO bot_looks(bot,look)
                         SELECT id,? FROM active_bots WHERE id=? AND owner=?
                         ON CONFLICT(bot) DO UPDATE SET look=excluded.look",
                        params![look, bot, id],
                    )?;
                    changed(updated)?;
                    bot
                }
                Issue { expires, now } => {
                    if expires <= now || expires > now.saturating_add(86_400_000) {
                        return Err(Denied.into());
                    }
                    ensure_retirement(db)?;
                    let invite = random_id()?;
                    // The moderator form also works on unextended v2 files.
                    let insert = if moderator {
                        "INSERT INTO invites(id,issuer,expires) VALUES(?,?,?)"
                    } else {
                        "INSERT INTO invites(id,issuer,expires,member_issued) VALUES(?,?,?,1)"
                    };
                    db.execute(
                        insert,
                        params![invite, device, i64::try_from(expires).map_err(|_| Limit)?],
                    )?;
                    invite
                }
                Withdraw(invite) => {
                    changed(db.execute("UPDATE invites SET closed=1 WHERE id=? AND NOT closed", [invite])?)?;
                    invite
                }
                Decide {
                    id,
                    applicant,
                    approve,
                    expires,
                    now,
                } => {
                    let (invite, display): (Id, String) = db
                        .query_row(
                            "SELECT i.id,p.display FROM pending p JOIN live_invites i ON i.id=p.invite
                         WHERE p.id=? AND p.applicant=? AND NOT p.denied
                           AND i.expires=? AND i.expires>?",
                            params![
                                id,
                                applicant.as_bytes().as_slice(),
                                i64::try_from(expires).map_err(|_| Limit)?,
                                i64::try_from(now).map_err(|_| Limit)?
                            ],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .optional()?
                        .ok_or(Denied)?;
                    if approve {
                        new_key(db, applicant)?;
                        changed(db.execute("UPDATE invites SET closed=1 WHERE id=? AND NOT closed", [invite])?)?;
                        let member = random_id()?;
                        let dev_id = random_id()?;
                        db.execute("INSERT INTO members(id,display,role) VALUES(?,?,'member')", params![member, display])?;
                        db.execute(
                            "INSERT INTO devices(id,member_id,pub) VALUES(?,?,?)",
                            params![dev_id, member, applicant.as_bytes().as_slice()],
                        )?;
                        record_approval(db, id, applicant)?;
                        record_person(db, id, member)?;
                        crate::managed::record_invite_endpoint(db, id, member, dev_id, now)?;
                        crate::exchange::forget_invite(db, invite)?;
                        member
                    } else {
                        changed(db.execute("UPDATE pending SET denied=1,display='' WHERE id=?", [id])?)?;
                        id
                    }
                }
                ApproveDevice { id: request, applicant, now } => {
                    crate::devices::approve(db, id, request, applicant, now)?
                }
                RevokeDevice(target) | RevokeBound { device: target, .. } => {
                    // An owner keeps at least one active device. Only the owner
                    // can revoke one of its own devices.
                    changed(db.execute(
                        "UPDATE devices SET revoked=1 WHERE id=?1 AND NOT revoked
                        AND (member_id NOT IN (SELECT id FROM members WHERE role='owner')
                          OR (member_id=?2 AND EXISTS(SELECT 1 FROM devices o
                              WHERE o.member_id=?2 AND o.id!=?1 AND NOT o.revoked)))",
                        params![target, id],
                    )?)?;
                    disable_orphans(db)?;
                    // A revocation invalidates every outstanding approval for that member.
                    crate::devices::drop_requests_of(db, target)?;
                    crate::managed::record_device_revoked(db, target)?;
                    crate::private::forget_device(db, target)?;
                    crate::account::device_revoked(db, target)?;
                    crate::channel_prefs::forget_signer(db, "id=?", target)?;
                    target
                }
                SetAdmin { member, admin } => {
                    ensure_retirement(db)?;
                    if admin {
                        // Older v2 files may still contain a former admin's invites.
                        prune(db, 0)?;
                    } else {
                        preserve_managers(db, member, true)?;
                    }
                    changed(db.execute(
                        "UPDATE members SET role=? WHERE id=? AND active AND role!='owner'",
                        params![if admin { "admin" } else { "member" }, member],
                    )?)?;
                    member
                }
                Rename(name) => {
                    db.execute("UPDATE space SET name=?", [name])?;
                    self.group
                }
                AllowChannelCreation(value) => {
                    db.execute("UPDATE space SET members_can_add_channels=?", [value])?;
                    self.group
                }
                Permissions { members_can_add_channels, members_can_invite } => {
                    crate::exchange::set_permissions(db, members_can_add_channels, members_can_invite)?;
                    self.group
                }
                TransferOwner { successor, acceptance, now } => {
                    let accepting =
                        accept_owner(db, self.group, op, expected, successor, &acceptance, now)?;
                    transfer = Some((id, successor, acceptance.clone(), accepting));
                    db.execute("UPDATE members SET role='admin' WHERE id=? AND role='owner'", [id])?;
                    changed(db.execute(
                        "UPDATE members SET role='owner' WHERE id=? AND active",
                        [successor],
                    )?)?;
                    successor
                }
                DeleteGroup => {
                    if let crate::Source::Local(store) = &self.source {
                        let file = crate::files::space(&store.spaces, self.group);
                        crate::before::remove(&file)?;
                    }
                    crate::departure::record(db, self.key, op)?;
                    // Keep the structural owner row; with every device revoked
                    // no session can authenticate or continue.
                    db.execute_batch(
                        "DELETE FROM messages;
                         DELETE FROM channel_members;
                         DELETE FROM channel_bots;
                         DELETE FROM bot_receipts;
                         DELETE FROM member_pictures;
                         UPDATE invites SET closed=1;
                         UPDATE bots SET enabled=0;
                         UPDATE devices SET revoked=1;
                         UPDATE members SET active=0 WHERE role!='owner';",
                    )?;
                    pending_table(db)?;
                    db.execute("DELETE FROM pending_bots", [])?;
                    // Uploads not yet sent; attached files went with their messages.
                    crate::message_files::forget(db)?;
                    // A hosted roster lists no one, not even the structural
                    // owner row; its delete trigger bumps the roster sequence.
                    let tracked: bool = db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='person_refs')",
                        [],
                        |r| r.get(0),
                    )?;
                    if tracked {
                        db.execute("DELETE FROM person_refs", [])?;
                        db.execute("UPDATE stage SET state='deleted',purge_ms=(SELECT until FROM departures WHERE actor=?)", [self.key.as_bytes().as_slice()])?;
                    }
                    crate::read_state::clear(db, None)?;
                    crate::account::forget_all(db)?;
                    self.group
                }
                SetPicture(picture) => {
                    crate::pictures::set(db, id, picture)?;
                    id
                }
                SetRetention { days, now } => {
                    crate::retention::set(db, days, now)?;
                    self.group
                }
                SetPosting { channel, admins_only } => {
                    crate::channel_prefs::set_admins_only(db, channel, admins_only)?;
                    channel
                }
                Mute { .. } => return Err(Denied.into()),
                SaveRole {
                    role,
                    name,
                    members,
                } => {
                    crate::rights::save_role(db, role, &name, &members)?;
                    role
                }
                RemoveRole(role) => {
                    crate::rights::remove_role(db, role)?;
                    role
                }
                SetAnswerRight { bot, right } => {
                    crate::rights::set_answer_right(db, bot, &right)?;
                    bot
                }
                PersonalRightsVersion { bot, version } => {
                    crate::rights::set_personal_version(db, bot, version)?;
                    bot
                }
                Create(spec) => save_channel(db, id, None, spec)?,
                Update(channel, spec) => {
                    // Whoever is taken out loses their reactions there.
                    let before = crate::reactions::channel_readers(db, channel)?;
                    let saved = save_channel(db, id, Some(channel), spec)?;
                    crate::reactions::forget_left_channel(db, channel, &before)?;
                    saved
                }
            };
            if let Some(key) = bound {
                crate::exchange::forget_applicant(db, key.as_bytes().as_slice())?;
            }
            if invalidates_enrollment {
                prune(db, 0)?;
                crate::devices::prune(db, 0)?;
            }
            db.execute("UPDATE space SET revision=?", [stored_revision])?;
            crate::visibility::prune(db, next)?;
            if owner_moved {
                crate::genesis::set_owner_term(db, next)?;
                let (previous, successor, acceptance, accepting) = transfer.ok_or(Denied)?;
                crate::genesis::record_transfer(
                    db,
                    &crate::genesis::Transfer {
                        revision: next,
                        op,
                        previous,
                        owner_device: self.key.as_bytes().to_vec(),
                        successor,
                        acceptance,
                        accepting_device: accepting,
                    },
                )?;
            }
            db.execute(
                "INSERT INTO receipts VALUES(?,?,?,?,?)",
                params![key, op, intent, result, stored_revision],
            )?;
            Ok(Receipt {
                group: self.group,
                id: result,
                revision: next,
            })
        })
    }
}

// Forced revocation may freeze a channel. A voluntary departure or demotion
// must not strand a channel that the affected person currently manages.
fn preserve_managers(db: &Connection, target: Id, demoting: bool) -> Result<()> {
    let stranded: bool = db.query_row(
        "SELECT EXISTS(
          SELECT 1 FROM channels c JOIN channel_members cm ON c.id=cm.channel_id
          JOIN members m ON m.id=cm.member_id
          JOIN devices current_device ON current_device.member_id=m.id
          WHERE m.id=?1 AND m.active AND NOT current_device.revoked
            AND (m.role='admin' OR m.id=c.creator)
            AND NOT (?2 AND c.creator IS m.id)
            AND NOT EXISTS (
                SELECT 1 FROM channel_members others JOIN members p ON p.id=others.member_id
                JOIN devices d ON d.member_id=p.id
                WHERE others.channel_id=c.id AND p.id!=?1 AND p.active AND NOT d.revoked
                AND (p.role IN ('owner','admin') OR p.id=c.creator)))",
        params![target, demoting],
        |row| row.get(0),
    )?;
    if stranded {
        return Err(Denied.into());
    }
    Ok(())
}

fn own_device(db: &Connection, member: Id, device: Id) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM devices WHERE id=? AND member_id=?)",
        params![device, member],
        |r| r.get(0),
    )?)
}

/// Require a fresh acceptance signed by one of the successor's active
/// devices; return that device's key.
fn accept_owner(
    db: &Connection,
    group: Id,
    op: Id,
    expected: u64,
    successor: Id,
    raw: &[u8],
    now: u64,
) -> Result<Vec<u8>> {
    let mut q = db.prepare(
        "SELECT d.pub FROM devices d JOIN members m ON m.id=d.member_id
         WHERE m.id=? AND m.active AND NOT d.revoked",
    )?;
    let keys = q
        .query_map([successor], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let accepted = keys.iter().find(|k| {
        PublicKey::from_sec1(k)
            .ok()
            .and_then(|k| spaces_core::wire::Acceptance::verify(raw, k).ok())
            .is_some_and(|a| {
                a.group == group
                    && a.op == op
                    && a.successor == successor
                    && a.revision == expected
                    && now < a.expires
                    && a.expires <= now.saturating_add(300_000)
            })
    });
    accepted.cloned().ok_or_else(|| Denied.into())
}

fn changed(count: usize) -> Result<()> {
    if count != 1 {
        return Err(Denied.into());
    }
    Ok(())
}

pub(crate) fn disable_orphans(db: &Connection) -> Result<()> {
    db.execute(
        "UPDATE bots SET enabled=0 WHERE runner IN (SELECT id FROM devices WHERE revoked)",
        [],
    )?;
    db.execute(
        "DELETE FROM channel_bots WHERE bot_id IN (SELECT id FROM bots WHERE NOT enabled)",
        [],
    )?;
    Ok(())
}

pub(super) fn new_key(db: &Connection, key: PublicKey) -> Result<()> {
    let used: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM devices WHERE pub=?1
            UNION ALL SELECT 1 FROM bots WHERE pub=?1)",
        [key.as_bytes().as_slice()],
        |r| r.get(0),
    )?;
    if used {
        return Err(Denied.into());
    }
    Ok(())
}

fn save_channel(db: &Connection, actor: Id, current: Option<Id>, spec: Selection) -> Result<Id> {
    if !spec.members.contains(&actor) {
        return Err(Denied.into());
    }
    let taken: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM channels WHERE name=? AND id IS NOT ?)",
        params![spec.name, current],
        |r| r.get(0),
    )?;
    if taken {
        return Err(NameUnavailable.into());
    }

    let channel = if let Some(channel) = current {
        changed(db.execute(
            "UPDATE channels SET name=? WHERE id=? AND NOT is_general",
            params![spec.name, channel],
        )?)?;
        db.execute("DELETE FROM channel_members WHERE channel_id=?", [channel])?;
        db.execute("DELETE FROM channel_bots WHERE channel_id=?", [channel])?;
        channel
    } else {
        let channel = random_id()?;
        db.execute(
            "INSERT INTO channels(id,name,is_general,creator) VALUES(?,?,0,?)",
            params![channel, spec.name, actor],
        )?;
        channel
    };
    // Any single missing grant aborts the surrounding transaction, including the rename.
    for member in spec.members {
        changed(db.execute(
            "INSERT INTO channel_members SELECT ?,id FROM members WHERE id=? AND active",
            params![channel, member],
        )?)?;
    }
    // Readmission must not restore a former creator's management rights.
    if current.is_some() {
        db.execute(
            "UPDATE channels SET creator=NULL WHERE id=?1 AND creator IS NOT NULL
             AND NOT EXISTS (SELECT 1 FROM channel_members WHERE channel_id=?1 AND member_id=channels.creator)",
            [channel],
        )?;
    }
    for bot in spec.bots {
        changed(db.execute(
            "INSERT INTO channel_bots SELECT ?,id FROM active_bots WHERE id=?",
            params![channel, bot],
        )?)?;
    }
    Ok(channel)
}

/// Bots registered for a member who has not yet consented. Added lazily.
fn pending_table(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS pending_bots (
            bot BLOB PRIMARY KEY REFERENCES bots(id)
         ) STRICT;",
    )?;
    Ok(())
}

/// PENDING architecture review (D7). A bot's signed kind, added lazily: rows
/// from before it are verified legacy Group bots and read as 0. Set only by
/// `bot.register` and never changed afterwards.
pub(crate) fn personal_column(db: &Connection) -> Result<()> {
    if !crate::bots::has_column(db, "bots", "personal")? {
        db.execute_batch(
            "ALTER TABLE bots ADD COLUMN personal INTEGER NOT NULL DEFAULT 0
                 CHECK(personal IN (0,1));
             CREATE TRIGGER IF NOT EXISTS bots_personal_immutable
             BEFORE UPDATE OF personal ON bots WHEN OLD.personal IS NOT NEW.personal
             BEGIN SELECT RAISE(ABORT,'bot kind is immutable'); END;",
        )?;
    }
    Ok(())
}

/// Shared bot appearance tokens (`v1|...`). Added lazily so existing Groups need no migration.
fn bot_looks_table(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS bot_looks (
            bot BLOB PRIMARY KEY REFERENCES bots(id),
            look TEXT NOT NULL CHECK(length(look) BETWEEN 1 AND 64)
         ) STRICT;",
    )?;
    Ok(())
}

/// A bot registered for a member who has not yet approved it.
pub struct PendingBot {
    pub id: Id,
    pub name: String,
    pub owner: Id,
}

impl Session<'_> {
    /// Moderators list pending bots so they can withdraw them with `RemoveBot`.
    pub fn pending_bots(&self) -> Result<Vec<PendingBot>> {
        Ok(self.pending_bots_after(None, i64::MAX as usize)?.0)
    }

    /// Up to `take` pending bots after `after`, in ID order, and the Group
    /// revision they were read at.
    pub fn pending_bots_after(
        &self,
        after: Option<Id>,
        take: usize,
    ) -> Result<(Vec<PendingBot>, u64)> {
        self.transaction(TransactionBehavior::Deferred, |db, actor| {
            moderator(actor)?;
            let revision = crate::view::revision(db)?;
            let tracked: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='pending_bots')",
                [],
                |r| r.get(0),
            )?;
            if !tracked {
                return Ok((Vec::new(), revision));
            }
            // A personal bot waits for its own owner alone: never listed.
            let sql = if crate::bots::has_column(db, "bots", "personal")? {
                "SELECT b.id,b.name,b.owner FROM pending_bots p JOIN bots b ON b.id=p.bot
                 WHERE NOT b.personal AND b.id>ifnull(?1,x'') ORDER BY b.id LIMIT ?2"
            } else {
                "SELECT b.id,b.name,b.owner FROM pending_bots p JOIN bots b ON b.id=p.bot
                 WHERE b.id>ifnull(?1,x'') ORDER BY b.id LIMIT ?2"
            };
            let mut q = db.prepare(sql)?;
            let rows = q.query_map(params![after, take as i64], |r| {
                Ok(PendingBot {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    owner: r.get(2)?,
                })
            })?;
            Ok((rows.collect::<rusqlite::Result<_>>()?, revision))
        })
    }
}

/// A writer that reads names shortened (no `long-names-v1`) sends back the
/// shortened form of a longer name when it edits something else about a
/// Group, channel or role: keep the whole name. Any other name it sends is
/// taken as it is.
fn keep_long_names(db: &Connection, command: &mut Command) -> Result<()> {
    use spaces_core::{read_label, rights::MAX_ROLE_NAME, shortened, MAX_LABEL_CHARS};
    let (sent, current, limit) = match command {
        Rename(name) => {
            let current = db
                .query_row("SELECT name FROM space", [], |r| r.get::<_, String>(0))
                .optional()?;
            (name, current, MAX_LABEL_CHARS)
        }
        Update(channel, selection) => {
            let current = db
                .query_row("SELECT name FROM channels WHERE id=?", [&*channel], |r| {
                    r.get::<_, String>(0)
                })
                .optional()?;
            (&mut selection.name, current, MAX_LABEL_CHARS)
        }
        SaveRole { role, name, .. } if crate::rights::marked(db)? => {
            let current = db
                .query_row("SELECT name FROM roles WHERE id=?", [&*role], |r| {
                    r.get::<_, String>(0)
                })
                .optional()?;
            (name, current, MAX_ROLE_NAME)
        }
        _ => return Ok(()),
    };
    if let Some(current) = current {
        if current.chars().count() > limit
            && read_label(sent).is_ok_and(|s| s == shortened(&current, limit))
        {
            *sent = current;
        }
    }
    Ok(())
}
