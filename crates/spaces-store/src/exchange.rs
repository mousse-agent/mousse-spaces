//! The listener owns challenges and creator provisioning. No remote path
//! accepts an acting member id, a local key file, or an arbitrary store command.
use crate::{
    apply::new_key, files, random_id, Connection, Created, Error, Id, NameRule, Principal, Receipt,
    Result, Service, Session,
};
use rusqlite::{
    params, OptionalExtension,
    TransactionBehavior::{Deferred, Immediate},
};
use spaces_core::{
    wire::{
        directory, identity::Records, Action, Login, Message, Mutation, Pending, PendingState,
        Proof, MAX,
    },
    Command,
    Error::*,
    PublicKey, Selection,
};

/// Signed records a send carries besides its lead-in and v1 annotation.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Extra<'a> {
    /// `mousse-spaces-message-mentions-v1`.
    pub extension: Option<&'a [u8]>,
    /// Always refused: a `mousse-spaces-message-files-v1` record comes with its
    /// uploads through `Session::send_files`, which fills the identity's slot.
    pub files: Option<&'a [u8]>,
    /// A long body (`parts-v1`): its signed body record and the upload that
    /// holds its bytes.
    pub body: Option<(&'a [u8], Id)>,
    /// The Group revision the message commits at only (`guarded-send-v1`):
    /// any other is `stale_revision`, and nothing is kept. A retry of a
    /// message that already committed is answered whatever the revision is.
    pub expected: Option<u64>,
}

fn integer(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| Limit.into())
}
fn counter(n: i64) -> Result<u64> {
    u64::try_from(n).map_err(|_| Error::Invalid)
}
pub(super) fn moderator(actor: Principal) -> Result<()> {
    if matches!(actor,Principal::Person{role,..} if role=="owner" || role=="admin") {
        Ok(())
    } else {
        Err(Denied.into())
    }
}

pub(super) fn supports_enrollment(db: &Connection) -> Result<bool> {
    Ok(matches!(crate::rights::base_version(db)?, 2 | 3))
}

pub(super) fn can_invite(db: &Connection, actor: &Principal) -> Result<bool> {
    match actor {
        Principal::Person { role, .. } if role == "owner" || role == "admin" => {
            supports_enrollment(db)
        }
        Principal::Person { role, .. } if role == "member" => members_can_invite(db),
        _ => Ok(false),
    }
}

fn has_permissions(db: &Connection) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('space') WHERE name='members_can_invite')",
        [],
        |r| r.get(0),
    )?)
}

pub(super) fn members_can_invite(db: &Connection) -> Result<bool> {
    if !supports_enrollment(db)? || !has_permissions(db)? {
        return Ok(false);
    }
    Ok(db.query_row("SELECT members_can_invite=1 FROM space", [], |r| r.get(0))?)
}

// Older writers already prune closed invitations after changing a role.
// Persist the transition rule with the Group so those writers enforce it too.
pub(super) fn ensure_retirement(db: &Connection) -> Result<()> {
    if supports_enrollment(db)? && has_permissions(db)? {
        db.execute_batch(
            "CREATE TRIGGER IF NOT EXISTS retire_demoted_invites
             AFTER UPDATE OF role ON members
             WHEN OLD.role='admin' AND NEW.role='member'
             BEGIN
                 UPDATE invites SET closed=1
                 WHERE issuer IN (SELECT id FROM devices WHERE member_id=OLD.id);
             END;",
        )?;
    }
    Ok(())
}

pub(super) fn set_permissions(db: &Connection, channels: bool, invites: bool) -> Result<()> {
    if !supports_enrollment(db)? {
        return Err(Denied.into());
    }
    // Only extend older files inside the authorized, revision-checked write.
    if !has_permissions(db)? {
        db.execute_batch(include_str!("permissions.sql"))?;
    }
    ensure_retirement(db)?;
    db.execute(
        "UPDATE space SET members_can_add_channels=?,members_can_invite=?",
        params![channels, invites],
    )?;
    // Delete dependent requests and invitations before authority can return.
    prune(db, 0)
}

/// What a request or a page cleans up: requests and invitations that have
/// expired, by the expiry index, and the caller's own requests once its key
/// is bound. Each costs what it removes. The rest of [`prune`] runs at the
/// commands that end an invitation or bind a key, and reads skip what it
/// would remove until then.
pub(super) fn prune_expired(db: &Connection, now: u64, applicant: Option<&[u8]>) -> Result<()> {
    if !supports_enrollment(db)? {
        return Ok(());
    }
    db.execute_batch(
        "CREATE INDEX IF NOT EXISTS invites_by_expiry ON invites(expires);
         CREATE INDEX IF NOT EXISTS pending_by_applicant ON pending(applicant);",
    )?;
    let doomed = "SELECT p.id FROM pending p JOIN invites i ON i.id=p.invite WHERE i.expires<=?1
        UNION ALL SELECT id FROM pending WHERE applicant=?2
            AND (EXISTS(SELECT 1 FROM devices WHERE pub=?2) OR EXISTS(SELECT 1 FROM bots WHERE pub=?2))";
    let args = params![integer(now)?, applicant];
    for refs in ["pending_person_refs", "pending_endpoint_refs"] {
        if crate::bots::has_table(db, refs)? {
            db.execute(
                &format!("DELETE FROM {refs} WHERE pending IN ({doomed})"),
                args,
            )?;
        }
    }
    db.execute(&format!("DELETE FROM pending WHERE id IN ({doomed})"), args)?;
    db.execute("DELETE FROM invites WHERE expires<=?", [integer(now)?])?;
    Ok(())
}

/// A page of open join requests by ID. A next page is its own statement:
/// with a cursor that may be NULL, SQLite would read the pages before it
/// again.
pub(crate) fn pending_page_sql(continued: bool) -> String {
    let from = if continued { "AND p.id>?3" } else { "" };
    format!(
        "SELECT p.id,p.applicant,p.display,i.expires FROM pending p
        JOIN live_invites i ON p.invite=i.id WHERE NOT p.denied AND i.expires>?1
        AND NOT EXISTS(SELECT 1 FROM devices WHERE pub=p.applicant)
        AND NOT EXISTS(SELECT 1 FROM bots WHERE pub=p.applicant)
        {from} ORDER BY p.id LIMIT ?2"
    )
}

/// A key was just bound to a device or bot: its join and device requests go,
/// by the applicant indexes, instead of a sweep of every request.
pub(crate) fn forget_applicant(db: &Connection, key: &[u8]) -> Result<()> {
    if supports_enrollment(db)? {
        db.execute_batch("CREATE INDEX IF NOT EXISTS pending_by_applicant ON pending(applicant);")?;
        forget_pending(db, "applicant=?", key)?;
    }
    if crate::bots::has_table(db, "device_requests")? {
        db.execute("DELETE FROM device_requests WHERE applicant=?", [key])?;
    }
    Ok(())
}

/// An invitation was used up: it goes with its requests and denials.
pub(crate) fn forget_invite(db: &Connection, invite: Id) -> Result<()> {
    forget_pending(db, "invite=?", &invite)?;
    db.execute("DELETE FROM invites WHERE id=?", [invite])?;
    Ok(())
}

fn forget_pending(db: &Connection, which: &str, arg: &[u8]) -> Result<()> {
    for refs in ["pending_person_refs", "pending_endpoint_refs"] {
        if crate::bots::has_table(db, refs)? {
            db.execute(
                &format!(
                    "DELETE FROM {refs} WHERE pending IN (SELECT id FROM pending WHERE {which})"
                ),
                [arg],
            )?;
        }
    }
    db.execute(&format!("DELETE FROM pending WHERE {which}"), [arg])?;
    Ok(())
}

// Call inside a write transaction. Registered keys can never apply again,
// including after revocation. Keep all other denials until the invite dies.
pub(super) fn prune(db: &Connection, now: u64) -> Result<()> {
    if !supports_enrollment(db)? {
        return Ok(()); // Local membership changes also run on v1.
    }
    let cutoff = integer(now)?;
    db.execute(
        "DELETE FROM pending WHERE invite NOT IN (SELECT id FROM live_invites WHERE expires>?)
         OR applicant IN (SELECT pub FROM devices) OR applicant IN (SELECT pub FROM bots)",
        [cutoff],
    )?;
    db.execute(
        "DELETE FROM invites WHERE id NOT IN (SELECT id FROM live_invites WHERE expires>?)",
        [cutoff],
    )?;
    let persons: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='pending_person_refs')",
        [],
        |r| r.get(0),
    )?;
    if persons {
        db.execute(
            "DELETE FROM pending_person_refs WHERE pending NOT IN (SELECT id FROM pending)",
            [],
        )?;
    }
    crate::managed::prune_pending_endpoints(db)?;
    Ok(())
}

// Added lazily on approval so existing v2 Groups work without reconstructing
// historical bindings. Keep at most one proof of approval per active device.
pub(super) fn record_approval(db: &Connection, pending: Id, applicant: PublicKey) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS approved_joins (
            pending BLOB PRIMARY KEY CHECK(length(pending)=16),
            applicant BLOB NOT NULL UNIQUE REFERENCES devices(pub)
         ) STRICT;
         DELETE FROM approved_joins WHERE applicant NOT IN
            (SELECT pub FROM devices WHERE NOT revoked);
         CREATE TABLE IF NOT EXISTS approved_invites (
            pending BLOB PRIMARY KEY CHECK(length(pending)=16),
            invite BLOB NOT NULL CHECK(length(invite)=16)
         ) STRICT;
         DELETE FROM approved_invites WHERE pending NOT IN (SELECT pending FROM approved_joins);",
    )?;
    db.execute(
        "INSERT INTO approved_joins VALUES(?,?)",
        params![pending, applicant.as_bytes().as_slice()],
    )?;
    // Remember which invitation was used, so a lookup is scoped to it.
    db.execute(
        "INSERT INTO approved_invites SELECT id,invite FROM pending WHERE id=?",
        [pending],
    )?;
    Ok(())
}

fn approved_by(db: &Connection, applicant: &[u8], invite: &Id) -> Result<Option<Id>> {
    let tracked: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='approved_invites')",
        [],
        |r| r.get(0),
    )?;
    if !tracked {
        return Ok(None);
    }
    Ok(db
        .query_row(
            "SELECT a.pending FROM approved_joins a
             JOIN approved_invites v ON v.pending=a.pending
             JOIN devices d ON d.pub=a.applicant
             JOIN members m ON m.id=d.member_id
             WHERE a.applicant=? AND v.invite=? AND NOT d.revoked AND m.active",
            params![applicant, invite],
            |r| r.get(0),
        )
        .optional()?)
}

/// This key's own request for one invitation, if any.
/// What the server knows about one key's request for one invitation.
#[derive(Debug, PartialEq, Eq)]
pub enum Lookup {
    /// The request ID, its state and, while pending, its expiry.
    Request(Id, PendingState, Option<u64>),
    /// No request for this key and invitation, and none was approved.
    None,
    /// The key is a member, but its approval predates invitation tracking.
    /// Not final: the join may have used this invitation.
    Unknown,
}

fn lookup(db: &Connection, invite: &Id, key: &[u8]) -> Result<Lookup> {
    let open: Option<(Id, bool, Option<i64>)> = db
        .query_row(
            "SELECT p.id,p.denied,i.expires FROM pending p
             LEFT JOIN live_invites i ON i.id=p.invite
             WHERE p.invite=? AND p.applicant=?",
            params![invite, key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    Ok(match open {
        Some((id, false, Some(expires))) => {
            Lookup::Request(id, PendingState::Pending, Some(expires as u64))
        }
        Some((id, _, _)) => Lookup::Request(id, PendingState::Closed, None),
        // An approved request leaves the queue. A key joins only once.
        None => match approved_by(db, key, invite)? {
            Some(id) => Lookup::Request(id, PendingState::Approved, None),
            None if untracked_member(db, key)? => Lookup::Unknown,
            None => Lookup::None,
        },
    })
}

/// An active device approved before `approved_invites` recorded invitations.
fn untracked_member(db: &Connection, key: &[u8]) -> Result<bool> {
    let tracked: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='approved_invites')",
        [],
        |r| r.get(0),
    )?;
    let member: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM devices d JOIN members m ON m.id=d.member_id
         WHERE d.pub=? AND NOT d.revoked AND m.active)",
        [key],
        |r| r.get(0),
    )?;
    if !member {
        return Ok(false);
    }
    if !tracked {
        return Ok(true);
    }
    Ok(!db.query_row(
        "SELECT EXISTS(SELECT 1 FROM approved_invites v JOIN approved_joins a ON a.pending=v.pending
         WHERE a.applicant=?)",
        [key],
        |r| r.get(0),
    )?)
}

/// With `invite`, the approval must have been recorded for that invite;
/// approvals from before invitations were recorded never match one.
fn approved(db: &Connection, pending: Id, applicant: &[u8], invite: Option<Id>) -> Result<bool> {
    let table = |name: &str| -> Result<bool> {
        Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)",
            [name],
            |r| r.get(0),
        )?)
    };
    if !table("approved_joins")? {
        return Ok(false);
    }
    let member: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM approved_joins a JOIN devices d ON d.pub=a.applicant
         JOIN members m ON m.id=d.member_id
         WHERE a.pending=? AND a.applicant=? AND NOT d.revoked AND m.active)",
        params![pending, applicant],
        |r| r.get(0),
    )?;
    let Some(invite) = invite else {
        return Ok(member);
    };
    if !member || !table("approved_invites")? {
        return Ok(false);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM approved_invites WHERE pending=? AND invite=?)",
        params![pending, invite],
        |r| r.get(0),
    )?)
}

impl Service {
    pub(crate) fn with_remote<T>(
        &self,
        group: Id,
        f: impl FnOnce(&mut Connection) -> Result<T>,
    ) -> Result<T> {
        self.with(group, |db| {
            if !supports_enrollment(db)? {
                return Err(Denied.into());
            }
            f(db)
        })
    }

    pub fn create_signed(
        &self,
        proof: &Proof,
        creator: PublicKey,
        signed: &[u8],
        now: u64,
    ) -> Result<Created> {
        self.create_signed_as(proof, creator, signed, now, NameRule::Whole)
    }

    /// [`Self::create_signed`] under the name rules of `names`: a
    /// [`NameRule::Shortened`] creator stays within the writer limits.
    pub fn create_signed_as(
        &self,
        proof: &Proof,
        creator: PublicKey,
        signed: &[u8],
        now: u64,
        names: NameRule,
    ) -> Result<Created> {
        if !matches!(proof.login(), Login::Creator) || proof.actor() != creator {
            return Err(Denied.into());
        }
        let mutation = Mutation::verify(signed, creator, None, None, now).map_err(|_| Denied)?;
        let Action::Create(owner) = mutation.action else {
            return Err(Denied.into());
        };
        let over = |n: &str| n.chars().count() > spaces_core::MAX_LABEL_CHARS;
        if names == NameRule::Shortened && (over(&owner.name) || over(&owner.display)) {
            return Err(spaces_core::Error::InvalidName.into());
        }
        self.bootstrap(
            (creator, owner.device, Some(owner.intent(mutation.op))),
            mutation.op,
            &owner.name,
            &owner.display,
            None,
            files::sync_directory,
        )
    }

    /// The Group that `creator`'s create with this operation ID reserved.
    pub fn reserved(&self, creator: PublicKey, op: Id) -> Result<Option<Id>> {
        Ok(self
            .catalog()
            .query_row(
                "SELECT id FROM groups WHERE actor=? AND op=?",
                params![creator.as_bytes().as_slice(), op],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Look up the receipt of a signed create without running it. Returns
    /// `None` when this creator never started that operation or it is not
    /// published yet. A changed intent under the same operation conflicts.
    pub fn creation_status(
        &self,
        proof: &Proof,
        creator: PublicKey,
        signed: &[u8],
    ) -> Result<Option<Created>> {
        if !matches!(proof.login(), Login::Creator) || proof.actor() != creator {
            return Err(Denied.into());
        }
        let (mutation, _) =
            Mutation::verify_record(signed, creator, None, None).map_err(|_| Denied)?;
        let Action::Create(owner) = mutation.action else {
            return Err(Denied.into());
        };
        let intent = owner.intent(mutation.op);
        let row = self
            .catalog()
            .query_row(
                "SELECT id,intent,ready FROM groups WHERE actor=? AND op=?",
                params![creator.as_bytes().as_slice(), mutation.op],
                |r| {
                    Ok((
                        r.get::<_, Id>(0)?,
                        r.get::<_, [u8; 32]>(1)?,
                        r.get::<_, bool>(2)?,
                    ))
                },
            )
            .optional()?;
        let group = match row {
            None | Some((_, _, false)) => return Ok(None),
            Some((_, saved, _)) if saved != intent => return Err(Conflict.into()),
            Some((group, _, true)) => group,
        };
        self.with(group, |db| {
            Ok(Some(db.query_row(
                "SELECT d.member_id,r.result FROM receipts r JOIN devices d ON r.actor=d.pub
             JOIN channels c ON c.id=r.result
             WHERE r.actor=? AND r.op=? AND r.intent=? AND r.revision=1 AND c.is_general",
                params![owner.device.as_bytes().as_slice(), mutation.op, intent],
                |r| {
                    Ok(Created {
                        group,
                        owner: r.get(0)?,
                        general: r.get(1)?,
                    })
                },
            )?))
        })
    }

    /// A socket proof cannot authorize an unsigned local administration command.
    ///
    /// ```compile_fail,E0599
    /// use spaces_core::{wire::Proof, Command, PublicKey};
    /// use spaces_store::Service;
    /// fn admit(service: &Service, proof: &Proof, key: PublicKey) {
    ///     let remote = service.remote(proof).unwrap();
    ///     let command = Command::Admit { display: "Jo".into(), key, admin: true };
    ///     let _ = remote.apply([1; 16], 1, command);
    /// }
    /// ```
    pub fn remote(&self, proof: &Proof) -> Result<RemoteSession<'_>> {
        // A redeemed device ticket opens a session like `Login::Open`; every
        // request still looks its device up again.
        if !matches!(
            proof.login(),
            Login::Open | Login::DeviceTicket(_) | Login::AccountOpen(_)
        ) {
            return Err(Denied.into());
        }
        let group = proof.group().ok_or(Denied)?;
        let session = Session {
            source: crate::Source::Local(self),
            group,
            key: proof.actor(),
        };
        let actor = self.with_remote(group, |db| session.principal(db))?;
        if !matches!(actor, Principal::Person { .. }) {
            return Err(Denied.into());
        }
        Ok(RemoteSession(session))
    }

    pub fn pending_request(&self, proof: &Proof, now: u64) -> Result<PendingState> {
        let (id, cancel) = match proof.login() {
            Login::PendingStatus(id) => (*id, false),
            Login::PendingCancel(id) => (*id, true),
            _ => return Err(Denied.into()),
        };
        self.with_remote(proof.group().ok_or(Denied)?, |db| {
            pending_request(db, proof.actor(), id, cancel, None, now, &|| Ok(()))
        })
    }

    pub fn request_join(&self, proof: &Proof, now: u64) -> Result<Pending> {
        let Login::Join { invite, display } = proof.login() else {
            return Err(Denied.into());
        };
        self.with_remote(proof.group().ok_or(Denied)?, |db| {
            request_join(
                db,
                proof.actor(),
                *invite,
                display,
                now,
                None,
                None,
                &|| Ok(()),
            )
        })
    }

    /// The proving applicant key's own request for one invitation: its ID and
    /// state, with its expiry while it is pending. `None` means the server
    /// holds no request for this key and invitation.
    pub fn find_pending(&self, proof: &Proof, now: u64) -> Result<Lookup> {
        let Login::PendingFind(invite) = proof.login() else {
            return Err(Denied.into());
        };
        let found = self.with_remote(proof.group().ok_or(Denied)?, |db| {
            let key = proof.actor();
            let key = key.as_bytes().as_slice();
            // Read first: a key with no request never takes the write lock.
            let first = lookup(db, invite, key)?;
            if first != Lookup::None && !matches!(first, Lookup::Unknown) {
                let tx = db.transaction_with_behavior(Immediate)?;
                prune_expired(&tx, now, Some(key))?;
                let found = lookup(&tx, invite, key)?;
                tx.commit()?;
                return Ok(found);
            }
            Ok(first)
        });
        // A Group that does not exist, or does not take joins, answers as one
        // where this key has no request: a lookup never reveals existence.
        match found {
            Err(Error::Policy(Denied)) => Ok(Lookup::None),
            other => other,
        }
    }
}

/// Status or cancel of the applicant's own request. With `invite`, an open
/// request must be for that invite. `live` is checked right before commit.
pub(crate) fn pending_request(
    db: &mut Connection,
    applicant: PublicKey,
    id: Id,
    cancel: bool,
    invite: Option<Id>,
    now: u64,
    live: &dyn Fn() -> Result<()>,
) -> Result<PendingState> {
    {
        if !supports_enrollment(db)? {
            return Err(Denied.into());
        }
        let tx = db.transaction_with_behavior(Immediate)?;
        // Check the caller's authority before any write; on failure the
        // transaction rolls back with nothing changed.
        live()?;
        let key = applicant.as_bytes().as_slice();
        prune_expired(&tx, now, Some(key))?;
        let row: Option<(bool, Id)> = tx
            .query_row(
                "SELECT denied,invite FROM pending WHERE id=? AND applicant=?",
                params![id, key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let (Some((_, bound)), Some(invite)) = (row, invite) {
            if bound != invite {
                return Err(Denied.into());
            }
        }
        let closed = row.map(|(denied, _)| denied);
        let outcome = match closed {
            Some(false) if cancel => {
                // Share the denial marker so a delayed join cannot reopen it.
                tx.execute(
                    "UPDATE pending SET denied=1,display='' WHERE id=? AND applicant=?",
                    params![id, key],
                )?;
                Some(PendingState::Closed)
            }
            Some(false) => Some(PendingState::Pending),
            Some(true) => Some(PendingState::Closed),
            None if approved(&tx, id, key, invite)? => Some(PendingState::Approved),
            None => None,
        };
        live()?;
        // Expiry must survive even a rejected status request and clock rollback.
        tx.commit()?;
        outcome.ok_or(Denied.into())
    }
}

/// On approval in a managed Space, move the applicant's person reference
/// from its request onto the roster, in the approving transaction. A managed
/// request without one is refused rather than leaving the member unlisted.
pub(super) fn record_person(db: &Connection, pending: Id, member: Id) -> Result<()> {
    let table = |name: &str| -> Result<bool> {
        Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)",
            [name],
            |r| r.get(0),
        )?)
    };
    if !table("person_refs")? {
        return Ok(()); // Standalone: no Plus roster.
    }
    if !table("pending_person_refs")? {
        return Err(Denied.into());
    }
    let person: [u8; 32] = db
        .query_row(
            "SELECT person_ref FROM pending_person_refs WHERE pending=?",
            [pending],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(Denied)?;
    // Explicitly refuse duplicate active person_refs with Denied rather than
    // letting a SQLite UNIQUE violation surface as storage_unavailable.
    let active_exists: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM person_refs p JOIN members m ON m.id=p.member_id
         WHERE p.person_ref=? AND m.active)",
        [person],
        |r| r.get(0),
    )?;
    if active_exists {
        return Err(Denied.into());
    }
    // Drop any leftover inactive row from before RemoveMember cleanup.
    db.execute(
        "DELETE FROM person_refs WHERE person_ref=? AND member_id IN (SELECT id FROM members WHERE NOT active)",
        [person],
    )?;
    db.execute(
        "INSERT INTO person_refs VALUES(?,?)",
        params![member, person],
    )?;
    db.execute("DELETE FROM pending_person_refs WHERE pending=?", [pending])?;
    Ok(())
}

/// Record or return the applicant's pending request for a live invite. The
/// same rules apply to standalone and managed Spaces.
#[allow(clippy::too_many_arguments)]
pub(crate) fn request_join(
    db: &mut Connection,
    applicant: PublicKey,
    invite: Id,
    display: &str,
    now: u64,
    person: Option<[u8; 32]>,
    endpoint_ref: Option<[u8; 32]>,
    live: &dyn Fn() -> Result<()>,
) -> Result<Pending> {
    {
        if !supports_enrollment(db)? {
            return Err(Denied.into());
        }
        // Persist observed expiry even if the join fails and the clock rolls back.
        let cleanup = db.transaction_with_behavior(Immediate)?;
        // Not even the prune runs once the caller's authority has ended.
        live()?;
        prune_expired(&cleanup, now, Some(applicant.as_bytes().as_slice()))?;
        // The lease can end while pruning; then nothing is committed.
        live()?;
        cleanup.commit()?;
        let tx = db.transaction_with_behavior(Immediate)?;
        live()?;
        if let Some(ep) = endpoint_ref {
            if crate::managed::is_endpoint_revoked(&tx, &ep)? {
                return Err(Denied.into());
            }
        }
        new_key(&tx, applicant)?;
        let expires = tx
            .query_row(
                "SELECT expires FROM live_invites WHERE id=? AND expires>?",
                params![invite, integer(now)?],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .ok_or(Denied)?;
        let key = applicant.as_bytes().as_slice();
        let existing = tx
            .query_row(
                "SELECT id,display,denied FROM pending WHERE invite=? AND applicant=?",
                params![invite, key],
                |r| {
                    Ok((
                        r.get::<_, Id>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, bool>(2)?,
                    ))
                },
            )
            .optional()?;
        let id = match existing {
            Some((id, prior, false)) if prior == display => id,
            Some(_) => return Err(Denied.into()),
            None => {
                let id = random_id()?;
                tx.execute(
                    "INSERT INTO pending(id,invite,applicant,display) VALUES(?,?,?,?)",
                    params![id, invite, key, display],
                )?;
                id
            }
        };
        if let Some(person) = person {
            // A managed applicant's Plus person, kept until approval puts it
            // on the roster. Never sent to clients.
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS pending_person_refs(
                    pending BLOB PRIMARY KEY CHECK(length(pending)=16),
                    person_ref BLOB NOT NULL CHECK(length(person_ref)=32)
                 ) STRICT",
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO pending_person_refs VALUES(?,?)",
                params![id, person],
            )?;
        }
        if let Some(ep) = endpoint_ref {
            crate::managed::record_pending_endpoint(&tx, id, ep)?;
        }
        // The caller's authority (a managed lease) must still hold at commit.
        live()?;
        tx.commit()?;
        Ok(Pending {
            id,
            applicant,
            display: display.to_owned(),
            expires: counter(expires)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Ack {
    pub id: Id,
    pub seq: u64,
    pub committed: u64,
}
pub struct Entry {
    pub seq: u64,
    pub committed: u64,
    pub signed: Vec<u8>,
    /// The signed mentions and bot annotation, if the author sent one.
    pub meta: Option<Vec<u8>>,
    /// The signed mentions extension (`wire::mentions`), if the author sent one.
    pub extension: Option<Vec<u8>>,
    /// The signed file record (`files-v1`), if the message has files.
    pub files: Option<Vec<u8>>,
    /// The signed body record (`parts-v1`), if the message has a long body.
    pub body: Option<Vec<u8>>,
}
pub struct Page {
    /// Sequences up to this one are purged or hidden by retention.
    pub floor: u64,
    pub head: u64,
    pub rows: Vec<Entry>,
}

/// Only the operations exposed to an authenticated member socket. Keep the
/// local session private, including when adding new administration methods.
pub struct RemoteSession<'a>(pub(crate) Session<'a>);

impl RemoteSession<'_> {
    /// Files (`files-v1`): see [`Session::file_begin`].
    pub fn file_begin(
        &self,
        channel: Id,
        name: &str,
        r#type: &str,
        size: u64,
        sha256: spaces_core::wire::Hash,
        now: u64,
    ) -> Result<crate::Upload> {
        self.0.file_begin(channel, name, r#type, size, sha256, now)
    }
    pub fn file_part(
        &self,
        upload: Id,
        offset: u64,
        data: &[u8],
        now: u64,
    ) -> Result<crate::Upload> {
        self.0.file_part(upload, offset, data, now)
    }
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
    pub fn send_files(
        &self,
        signed: &[u8],
        meta: Option<&[u8]>,
        record: &[u8],
        uploads: &[Id],
        now: u64,
    ) -> Result<Ack> {
        self.0.send_files(signed, meta, record, uploads, now)
    }
    pub fn send_files_with(
        &self,
        signed: &[u8],
        meta: Option<&[u8]>,
        extension: Option<&[u8]>,
        record: &[u8],
        uploads: &[Id],
        now: u64,
    ) -> Result<Ack> {
        self.0
            .send_files_with(signed, meta, extension, record, uploads, now)
    }
    /// See [`Session::send_guarded`].
    #[allow(clippy::too_many_arguments)]
    pub fn send_guarded(
        &self,
        signed: &[u8],
        meta: Option<&[u8]>,
        extension: Option<&[u8]>,
        files: Option<(&[u8], &[Id])>,
        body: Option<(&[u8], Id)>,
        expected: Option<u64>,
        now: u64,
    ) -> Result<Ack> {
        self.0
            .send_guarded(signed, meta, extension, files, body, expected, now)
    }
    /// See [`Session::send_body`].
    #[allow(clippy::too_many_arguments)]
    pub fn send_body(
        &self,
        signed: &[u8],
        meta: Option<&[u8]>,
        extension: Option<&[u8]>,
        files: Option<(&[u8], &[Id])>,
        record: &[u8],
        upload: Id,
        now: u64,
    ) -> Result<Ack> {
        self.0
            .send_body(signed, meta, extension, files, record, upload, now)
    }
    /// See [`Session::body_read`].
    pub fn body_read(
        &self,
        channel: Id,
        message: Id,
        offset: u64,
        now: u64,
    ) -> Result<crate::BodyBytes> {
        self.0.body_read(channel, message, offset, now)
    }

    /// See [`Session::private_marks`].
    pub fn private_marks(&self) -> Result<Vec<crate::PrivateMark>> {
        self.0.private_marks()
    }

    pub fn channel_list(
        &self,
        after: Option<Id>,
        limit: u64,
    ) -> Result<directory::Page<directory::ChannelSummary>> {
        self.0.channel_list(after, limit)
    }

    /// Continue a page this connection issued at the given Group revision.
    pub fn resume_channel_list(
        &self,
        after: Id,
        limit: u64,
        revision: u64,
    ) -> Result<directory::Page<directory::ChannelSummary>> {
        self.0.channel_list_at(Some(after), limit, Some(revision))
    }

    pub fn channel_info(&self, id: Id, lists: bool) -> Result<directory::ChannelInfo> {
        self.0.channel_info_with(id, lists)
    }

    /// Every role at the current revision. Members only.
    pub fn roles(&self) -> Result<spaces_core::wire::roles::RoleList> {
        self.0.roles()
    }

    pub fn roles_after(
        &self,
        after: Option<Id>,
        take: usize,
    ) -> Result<(Vec<spaces_core::rights::Role>, u64)> {
        self.0.roles_after(after, take)
    }

    // Private conversations: the server's view of `Session`'s private_* calls.
    pub fn private_list(
        &self,
        channel: Id,
        authority: Option<&mut dyn crate::Authority>,
    ) -> Result<Vec<crate::PrivateRow>> {
        self.0.private_list(channel, authority)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn private_start(
        &self,
        id: Id,
        channel: Id,
        under: Option<Id>,
        with: &[Id],
        first: &[u8],
        key: &crate::EpochKey,
        releaser: Option<&mut dyn crate::Releaser>,
    ) -> Result<u64> {
        self.0
            .private_start(id, channel, under, with, first, key, releaser)
    }
    pub fn private_send(
        &self,
        id: Id,
        epoch: u64,
        signed: &[u8],
        releaser: Option<&mut dyn crate::Releaser>,
    ) -> Result<u64> {
        self.0.private_send(id, epoch, signed, releaser)
    }
    pub fn private_reader(&self) -> Result<(Id, Id)> {
        self.0.private_reader()
    }
    pub fn private_open(
        &self,
        id: Id,
        after: u64,
        authority: Option<&mut dyn crate::Authority>,
    ) -> Result<crate::PrivateOpen> {
        self.0.private_open(id, after, authority)
    }
    pub fn private_find(&self, message: Id) -> Result<Option<(Id, u64)>> {
        self.0.private_find(message)
    }
    pub fn private_add(&self, id: Id, member: Id) -> Result<u64> {
        self.0.private_add(id, member)
    }
    pub fn private_remove(&self, id: Id, member: Id) -> Result<u64> {
        self.0.private_remove(id, member)
    }
    pub fn private_rekey(&self, id: Id, epoch: u64, key: &crate::EpochKey) -> Result<()> {
        self.0.private_rekey(id, epoch, key)
    }
    pub fn private_mark_read(&self, id: Id, seq: u64) -> Result<u64> {
        self.0.private_mark_read(id, seq)
    }
    pub fn private_enroll(&self, seal_key: &[u8], proof: &[u8]) -> Result<()> {
        self.0.private_enroll(seal_key, proof)
    }
    pub fn private_declare(
        &self,
        seal_key: &[u8],
        member: Id,
        declaration: &[u8],
        counter: u64,
        abilities: &[String],
    ) -> Result<()> {
        self.0
            .private_declare(seal_key, member, declaration, counter, abilities)
    }
    pub fn private_advance(&self, id: Id, epoch: u64, required: &[String]) -> Result<u64> {
        self.0.private_advance(id, epoch, required)
    }
    pub fn private_withdraw(&self, declared: &[String]) -> Result<bool> {
        self.0.private_withdraw(declared)
    }
    pub fn private_devices(
        &self,
        place: crate::PrivatePlace,
        whose: &[Id],
    ) -> Result<Vec<crate::SealDevice>> {
        self.0.private_devices(place, whose)
    }
    pub fn private_keys_after(
        &self,
        id: Id,
        after: u64,
        take: usize,
        authority: Option<&mut dyn crate::Authority>,
    ) -> Result<(Vec<crate::PrivateKey>, Option<u64>)> {
        self.0.private_keys_after(id, after, take, authority)
    }
    pub fn bot_bind(&self, bot: Id, proof: &[u8]) -> Result<()> {
        self.0.bot_bind(bot, proof)
    }
    pub fn bot_keys(&self, channel: Id, bots: &[Id]) -> Result<Vec<crate::BoundBot>> {
        self.0.bot_keys(channel, bots)
    }

    /// A bot's `answer` right at the current revision. Members only.
    pub fn answer_right(&self, bot: Id) -> Result<spaces_core::wire::roles::RightRead> {
        self.0.answer_right(bot)
    }

    /// The caller's own bots' limits ([`Session::bot_limits`]).
    pub fn bot_limits(&self) -> Result<(u64, Vec<spaces_core::rights::BotLimit>)> {
        self.0.bot_limits()
    }

    /// Send, naming the mention a bot's reply answers (see `Session::send_reply`).
    pub fn send_reply(
        &self,
        signed: &[u8],
        meta: Option<&[u8]>,
        reply_to: Option<Id>,
        now: u64,
    ) -> Result<Ack> {
        self.0.send_reply(signed, meta, reply_to, now)
    }

    pub fn channel_roster(
        &self,
        id: Id,
        list: directory::List,
        after: Option<Id>,
        limit: u64,
    ) -> Result<directory::ChannelRoster> {
        self.0.channel_roster(id, list, after, limit)
    }

    pub fn members(
        &self,
        after: Option<Id>,
        limit: u64,
    ) -> Result<directory::Page<directory::Member>> {
        self.0.members(after, limit)
    }

    pub fn bots(&self, after: Option<Id>, limit: u64) -> Result<directory::Page<directory::Bot>> {
        self.0.bots(after, limit)
    }

    pub fn bots_with_inactive(
        &self,
        after: Option<Id>,
        limit: u64,
        include_inactive: bool,
    ) -> Result<directory::Page<directory::Bot>> {
        self.0.bots_with_inactive(after, limit, include_inactive)
    }

    pub fn view(&self) -> Result<crate::View> {
        self.0.view()
    }

    pub fn pending(&self, now: u64, after: Option<Id>, limit: u64) -> Result<Vec<Pending>> {
        self.0.pending(now, after, limit)
    }

    /// Moderators only: bots waiting for their owner's approval.
    pub fn pending_bots_after(
        &self,
        after: Option<Id>,
        take: usize,
    ) -> Result<(Vec<crate::PendingBot>, u64)> {
        self.0.pending_bots_after(after, take)
    }

    pub fn history(&self, channel: Id, before: Option<u64>, limit: u64) -> Result<Page> {
        self.0.history(channel, before, limit)
    }

    pub fn apply_signed(&self, signed: &[u8], now: u64) -> Result<(Receipt, Action)> {
        self.0.signed_command(signed, Some(now), NameRule::Whole)
    }

    /// [`Self::apply_signed`] under the name rules of `names`.
    pub fn apply_signed_as(
        &self,
        signed: &[u8],
        now: u64,
        names: NameRule,
    ) -> Result<(Receipt, Action)> {
        self.0.signed_command(signed, Some(now), names)
    }

    /// How many people and bots the Group has or had: no selection it ever
    /// took names more, so a saved one still fits after many have left.
    pub fn principals(&self) -> Result<u64> {
        self.0.transaction(Deferred, |db, actor| {
            if !matches!(actor, Principal::Person { .. }) {
                return Err(Denied.into());
            }
            counter(db.query_row(
                "SELECT (SELECT count(*) FROM members)+(SELECT count(*) FROM bots)",
                [],
                |r| r.get(0),
            )?)
        })
    }

    pub fn command_status(&self, signed: &[u8]) -> Result<(Receipt, Action)> {
        self.0.signed_command(signed, None, NameRule::Whole)
    }

    /// [`Self::command_status`] under the name rules of `names`.
    pub fn command_status_as(&self, signed: &[u8], names: NameRule) -> Result<(Receipt, Action)> {
        self.0.signed_command(signed, None, names)
    }

    pub fn send(&self, signed: &[u8], now: u64) -> Result<Ack> {
        self.0.send(signed, now)
    }

    /// See [`Session::reactions`].
    pub fn reactions(
        &self,
        channel: Id,
        messages: &[Id],
        now: u64,
    ) -> Result<Vec<crate::Reactions>> {
        self.0.reactions(channel, messages, now)
    }

    /// See [`Session::react`].
    pub fn react(
        &self,
        channel: Id,
        message: Id,
        emoji: Option<&str>,
        now: u64,
    ) -> Result<Option<crate::Reactions>> {
        self.0.react(channel, message, emoji, now)
    }

    /// See [`Session::reaction_rows`].
    pub fn reaction_rows(
        &self,
        channel: Id,
        message: Id,
        skip: u64,
        take: u64,
        now: u64,
    ) -> Result<Option<crate::ReactionRows>> {
        self.0.reaction_rows(channel, message, skip, take, now)
    }

    /// See [`Session::reaction_head`].
    pub fn reaction_head(&self) -> Result<u64> {
        self.0.reaction_head()
    }

    /// See [`Session::reaction_changes`].
    pub fn reaction_changes(
        &self,
        channels: &[Id],
        after: u64,
        limit: u64,
    ) -> Result<Vec<crate::ReactionChange>> {
        self.0.reaction_changes(channels, after, limit)
    }

    /// Messages after `after` in ascending order, for live delivery. Access
    /// to the channel is checked on every call.
    pub fn since(&self, channel: Id, after: u64, limit: u64) -> Result<Page> {
        self.0.since(channel, after, limit)
    }

    /// The Group revision, checking that this session still has access.
    pub fn revision(&self) -> Result<u64> {
        self.0
            .transaction(Deferred, |db, _| crate::view::revision(db))
    }

    /// The channel IDs visible to this session, sorted, or `None` past `most`.
    pub fn visible_channel_ids(&self, most: usize) -> Result<Option<Vec<Id>>> {
        self.0.visible_channel_ids(most)
    }

    /// See [`Session::visibility_floor`].
    pub fn visibility_floor(&self) -> Result<u64> {
        self.0.visibility_floor()
    }

    /// See [`Session::visibility_changes`].
    pub fn visibility_changes(
        &self,
        since: u64,
        upto: Option<u64>,
        after: Option<Id>,
    ) -> Result<Option<crate::VisibilityChanges>> {
        self.0.visibility_changes(since, upto, after)
    }

    /// Send with a signed annotation carrying bot mentions.
    pub fn send_with(&self, signed: &[u8], meta: Option<&[u8]>, now: u64) -> Result<Ack> {
        self.0.send_with(signed, meta, now)
    }

    /// Send with the annotation and the mentions extension (Stage W).
    pub fn send_extended(
        &self,
        signed: &[u8],
        meta: Option<&[u8]>,
        extension: Option<&[u8]>,
        now: u64,
    ) -> Result<Ack> {
        self.0.send_extended(signed, meta, extension, now)
    }

    /// Look up a message this device already sent, by ID. Never sends.
    pub fn sent(&self, id: Id) -> Result<Option<Ack>> {
        self.0.sent(id)
    }

    /// The Group's message retention in days; zero keeps messages.
    pub fn retention_days(&self) -> Result<u64> {
        self.0
            .transaction(Deferred, |db, _| crate::retention::days(db))
    }

    /// Monotonically advance the caller member's synced read position in
    /// `channel`. Returns `(member_id, max_read)`.
    pub fn advance_read(&self, channel: Id, seq: u64) -> Result<(Id, u64)> {
        self.0.advance_read(channel, seq)
    }

    /// Read the caller member's synced read positions for `channels`.
    pub fn read_positions(&self, channels: &[Id]) -> Result<(Option<Id>, Vec<u64>)> {
        self.0.read_positions(channels)
    }
}

impl Session<'_> {
    pub fn pending(&self, now: u64, after: Option<Id>, limit: u64) -> Result<Vec<Pending>> {
        if !(1..=16).contains(&limit) {
            return Err(Limit.into());
        }
        self.transaction(Immediate, |db, actor| {
            moderator(actor)?;
            prune_expired(db, now, None)?;
            // A key bound since it asked is no longer waiting.
            let mut query = db.prepare(&pending_page_sql(after.is_some()))?;
            let mut rows = match after {
                Some(after) => query.query(params![integer(now)?, integer(limit)?, after])?,
                None => query.query(params![integer(now)?, integer(limit)?])?,
            };
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(Pending {
                    id: row.get(0)?,
                    applicant: PublicKey::from_sec1(&row.get::<_, Vec<u8>>(1)?)
                        .map_err(|_| Error::Invalid)?,
                    display: row.get(2)?,
                    expires: counter(row.get(3)?)?,
                });
            }
            Ok(out)
        })
    }

    pub fn apply_signed(&self, signed: &[u8], now: u64) -> Result<(Receipt, Action)> {
        self.signed_command(signed, Some(now), NameRule::Whole)
    }

    pub(crate) fn signed_command(
        &self,
        signed: &[u8],
        execute_at: Option<u64>,
        names: NameRule,
    ) -> Result<(Receipt, Action)> {
        let member = self.transaction(Deferred, |_, actor| match actor {
            Principal::Person { id, .. } => Ok(id),
            _ => Err(Denied.into()),
        })?;
        let m = match execute_at {
            Some(now) => Mutation::verify(signed, self.key, Some(self.group), Some(member), now),
            None => Mutation::verify_record(signed, self.key, Some(self.group), Some(member))
                .map(|(m, _)| m),
        }
        .map_err(|_| Denied)?;
        // The clock isn't part of the stored intent. A lookup cannot execute.
        let now = execute_at.unwrap_or_default();
        let command = match &m.action {
            Action::Create(_) => return Err(Denied.into()),
            Action::Permissions {
                members_can_add_channels,
                members_can_invite,
            } => Command::Permissions {
                members_can_add_channels: *members_can_add_channels,
                members_can_invite: *members_can_invite,
            },
            Action::Invite(t) => Command::Issue { expires: *t, now },
            Action::Withdraw(id) => Command::Withdraw(*id),
            Action::Decide {
                pending: p,
                approve,
            } => Command::Decide {
                id: p.id,
                applicant: p.applicant,
                approve: *approve,
                expires: p.expires,
                now,
            },
            Action::Private(name) => Command::Create(Selection {
                name: name.clone(),
                members: vec![member],
                bots: vec![],
            }),
            Action::CreateChannel(selection) => Command::Create(selection.clone()),
            Action::UpdateChannel(channel, selection) => {
                Command::Update(*channel, selection.clone())
            }
            Action::Revoke { member, device } => Command::RevokeBound {
                member: *member,
                device: *device,
            },
            Action::ApproveDevice { request, applicant } => Command::ApproveDevice {
                id: *request,
                applicant: *applicant,
                now,
            },
            Action::RemoveMember(target) => Command::RemoveMember(*target),
            Action::SetAdmin { member, admin } => Command::SetAdmin {
                member: *member,
                admin: *admin,
            },
            Action::Rename(name) => Command::Rename(name.clone()),
            Action::AllowChannelCreation(v) => Command::AllowChannelCreation(*v),
            Action::RegisterBot { name, key, owner } => Command::RegisterBotFor {
                name: name.clone(),
                key: *key,
                owner: *owner,
            },
            Action::RegisterPersonalBot { name, key } => Command::RegisterPersonalBot {
                name: name.clone(),
                key: *key,
            },
            Action::ApproveBot(bot) => Command::ApproveBot(*bot),
            Action::ApproveBotWithKey { bot, key } => Command::ApproveBotWithKey {
                bot: *bot,
                key: *key,
            },
            Action::RemoveBot(bot) => Command::RemoveBot(*bot),
            Action::WithdrawPersonalBot(bot) => Command::WithdrawPersonalBot(*bot),
            Action::SetBotLook { bot, look } => Command::SetBotLook {
                bot: *bot,
                look: look.clone(),
            },
            Action::TransferOwner {
                successor,
                acceptance,
            } => Command::TransferOwner {
                successor: *successor,
                acceptance: acceptance.clone(),
                now,
            },
            Action::DeleteGroup => Command::DeleteGroup,
            Action::SetRetention(days) => Command::SetRetention { days: *days, now },
            Action::SetPosting {
                channel,
                admins_only,
            } => Command::SetPosting {
                channel: *channel,
                admins_only: *admins_only,
            },
            Action::SaveRole {
                role,
                name,
                members,
            } => Command::SaveRole {
                role: *role,
                name: name.clone(),
                members: members.clone(),
            },
            Action::RemoveRole(role) => Command::RemoveRole(*role),
            Action::PersonalRightsVersion { bot, version } => Command::PersonalRightsVersion {
                bot: *bot,
                version: *version,
            },
            Action::SetAnswerRight { bot, right } => Command::SetAnswerRight {
                bot: *bot,
                right: right.clone(),
            },
            // Personal and outside the Group revision.
            Action::Mute { channel, muted } => {
                let receipt = self.mute(m.op, *channel, *muted, execute_at)?;
                return Ok((receipt, m.action));
            }
            // Personal and outside the Group revision too: the receipt
            // carries the owner's limits version.
            Action::SetBotLimits { expected, limits } => {
                let receipt = self.set_bot_limits(m.op, *expected, limits.clone(), execute_at)?;
                return Ok((receipt, m.action));
            }
        };
        let expected = m.revision.ok_or(Denied)?;
        let receipt = match execute_at {
            Some(_) => self.apply_named(m.op, expected, command, names)?,
            None => self.resolve(m.op, expected, command, true, names)?,
        };
        Ok((receipt, m.action))
    }

    pub fn send(&self, signed: &[u8], now: u64) -> Result<Ack> {
        self.send_with(signed, None, now)
    }

    pub fn send_with(&self, signed: &[u8], meta: Option<&[u8]>, now: u64) -> Result<Ack> {
        self.send_reply(signed, meta, None, now)
    }

    /// Send, naming the mention a bot's reply answers. A bot's reply commits
    /// only if that mention's author may ask it now, checked in the
    /// committing transaction; a missing right denies. In a Group whose
    /// genesis names a keeper, that right must also be confirmed at the
    /// server's verified head, and with no [`crate::Answers`] it is not
    /// (see [`Self::send_reply_answered`]).
    pub fn send_reply(
        &self,
        signed: &[u8],
        meta: Option<&[u8]>,
        reply_to: Option<Id>,
        now: u64,
    ) -> Result<Ack> {
        self.send_reply_full(signed, meta, reply_to, None, None, now)
    }

    /// [`Self::send_reply`], with the server's confirmed rights (its gate)
    /// asked inside the committing transaction.
    pub fn send_reply_answered(
        &self,
        signed: &[u8],
        meta: Option<&[u8]>,
        reply_to: Option<Id>,
        answers: Option<&mut dyn crate::Answers>,
        now: u64,
    ) -> Result<Ack> {
        self.send_reply_full(signed, meta, reply_to, answers, None, now)
    }

    /// [`Self::send_reply`] with the owner's answer authorization a personal
    /// bot's reply needs (`wire::answer`, PENDING REVIEW).
    pub fn send_authorized(
        &self,
        signed: &[u8],
        meta: Option<&[u8]>,
        reply_to: Option<Id>,
        authorization: Option<&[u8]>,
        now: u64,
    ) -> Result<Ack> {
        self.send_reply_full(signed, meta, reply_to, None, authorization, now)
    }

    /// A bot reply with both: the server's confirmed rights for a Group bot
    /// (`answers`) and its owner's authorization for a personal bot.
    #[allow(clippy::too_many_arguments)]
    pub fn send_reply_full(
        &self,
        signed: &[u8],
        meta: Option<&[u8]>,
        reply_to: Option<Id>,
        answers: Option<&mut dyn crate::Answers>,
        authorization: Option<&[u8]>,
        now: u64,
    ) -> Result<Ack> {
        self.send_records(
            signed,
            meta,
            Extra::default(),
            reply_to,
            answers,
            authorization,
            now,
        )
    }

    /// A send with the mentions extension (`wire::mentions`, Stage W): the
    /// mentions beyond the annotation's, bound to it. The server accepts one
    /// only from a connection that declared `unbounded-v1`.
    pub fn send_extended(
        &self,
        signed: &[u8],
        meta: Option<&[u8]>,
        extension: Option<&[u8]>,
        now: u64,
    ) -> Result<Ack> {
        let extra = Extra {
            extension,
            files: None,
            body: None,
            expected: None,
        };
        self.send_records(signed, meta, extra, None, None, None, now)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_records(
        &self,
        signed: &[u8],
        meta: Option<&[u8]>,
        extra: Extra<'_>,
        reply_to: Option<Id>,
        answers: Option<&mut dyn crate::Answers>,
        authorization: Option<&[u8]>,
        now: u64,
    ) -> Result<Ack> {
        self.send_full(
            signed,
            meta,
            extra,
            None,
            reply_to,
            answers,
            authorization,
            now,
        )
    }

    /// A person's send with files (`files-v1`): the signed file record and
    /// the upload IDs in record order. The message commits only when every
    /// upload is complete and matches its entry; else nothing does. A retry
    /// with the same message and the same record answers the first receipt;
    /// with another record (or none) it is `id_conflict`.
    pub fn send_files(
        &self,
        signed: &[u8],
        meta: Option<&[u8]>,
        record: &[u8],
        uploads: &[Id],
        now: u64,
    ) -> Result<Ack> {
        self.send_files_with(signed, meta, None, record, uploads, now)
    }

    /// A person's send of a long body (`parts-v1`, Stage L): the lead-in
    /// message, the signed body record and the upload holding the body's
    /// bytes, with any annotation, extension and files. The message commits
    /// only when the upload is complete, matches the record and the lead-in
    /// is its canonical one; else nothing does. The body record is part of
    /// the message identity, so a retry with another body is `id_conflict`.
    #[allow(clippy::too_many_arguments)]
    pub fn send_body(
        &self,
        signed: &[u8],
        meta: Option<&[u8]>,
        extension: Option<&[u8]>,
        files: Option<(&[u8], &[Id])>,
        record: &[u8],
        upload: Id,
        now: u64,
    ) -> Result<Ack> {
        let extra = Extra {
            extension,
            files: None,
            body: Some((record, upload)),
            expected: None,
        };
        self.send_full(signed, meta, extra, files, None, None, None, now)
    }

    /// [`Self::send_files`] with the mentions extension (Stage W) too.
    pub fn send_files_with(
        &self,
        signed: &[u8],
        meta: Option<&[u8]>,
        extension: Option<&[u8]>,
        record: &[u8],
        uploads: &[Id],
        now: u64,
    ) -> Result<Ack> {
        let extra = Extra {
            extension,
            files: None,
            body: None,
            expected: None,
        };
        let files = Some((record, uploads));
        self.send_full(signed, meta, extra, files, None, None, None, now)
    }

    /// A person's send as the `send` frame carries it: the mentions
    /// extension, files with their uploads or a long body, and the Group
    /// revision it commits at only (`guarded-send-v1`), else `stale_revision`.
    #[allow(clippy::too_many_arguments)]
    pub fn send_guarded(
        &self,
        signed: &[u8],
        meta: Option<&[u8]>,
        extension: Option<&[u8]>,
        files: Option<(&[u8], &[Id])>,
        body: Option<(&[u8], Id)>,
        expected: Option<u64>,
        now: u64,
    ) -> Result<Ack> {
        let extra = Extra {
            extension,
            files: None,
            body,
            expected,
        };
        self.send_full(signed, meta, extra, files, None, None, None, now)
    }

    #[allow(clippy::too_many_arguments)]
    fn send_full(
        &self,
        signed: &[u8],
        meta: Option<&[u8]>,
        extra: Extra<'_>,
        files: Option<(&[u8], &[Id])>,
        reply_to: Option<Id>,
        answers: Option<&mut dyn crate::Answers>,
        authorization: Option<&[u8]>,
        now: u64,
    ) -> Result<Ack> {
        // A files record comes only with its uploads, through `send_files`.
        if extra.files.is_some() {
            return Err(Denied.into());
        }
        // The files record fills the identity's files slot (`files-v1`).
        let record = files.map(|(record, _)| record);
        let body_record = extra.body.map(|(record, _)| record);
        let records =
            Records::of(meta, extra.extension, body_record, record).map_err(|_| Denied)?;
        let (m, digest) = Message::verify(signed).map_err(|_| Denied)?;
        if m.group != self.group || m.author != self.key {
            return Err(Denied.into());
        }
        let files = files
            .map(|(record, uploads)| {
                crate::message_files::Attach::verify(record, uploads, &m, digest)
            })
            .transpose()?;
        let body = extra
            .body
            .map(|(record, upload)| crate::message_body::Attach::verify(record, upload, &m, digest))
            .transpose()?;
        let files_digest = files
            .as_ref()
            .map(|f| spaces_core::wire::files::MessageFiles::digest(f.signed))
            .transpose()
            .map_err(|_| Error::Request)?;
        let annotation = meta
            .map(|raw| spaces_core::wire::legacy::meta(raw, &m, digest))
            .transpose()
            .map_err(|_| Denied)?;
        // An extension extends an annotation and never repeats its mentions.
        let extension = match (extra.extension, meta, &annotation) {
            (None, ..) => None,
            (Some(raw), Some(meta), Some(a)) => Some(
                spaces_core::wire::mentions::Mentions::verify(raw, &m, digest, meta, a)
                    .map_err(|_| Denied)?,
            ),
            _ => return Err(Denied.into()),
        };
        let bot = annotation.as_ref().and_then(|a| a.bot);
        let expected = extra.expected;
        self.transaction(Immediate, |db, actor| {
            let stored_author = crate::bots::stored_author(db, &actor, self.key, m.member, bot)?;
            // A retry needs current channel access. After losing it, `sent`
            // still reports whether the original attempt committed.
            actor.channel(db, m.channel)?;
            // A bot's reply keeps a receipt, even after retention purged the
            // message and its annotation, so an exact retry never commits
            // twice. Check it before the tombstone, which has no annotation.
            if let Principal::Bot(me) = actor {
                if let Some((hash, ack)) = crate::bots::receipt(db, me, m.id)? {
                    if !crate::identity::retry_matches(db, m.id, &digest, &records, || {
                        Ok(hash == digest)
                    })? {
                        return Err(Conflict.into());
                    }
                    return Ok(ack);
                }
            }
            let prior = db
                .query_row(
                    "SELECT digest,seq,committed,channel,author FROM messages WHERE id=?",
                    [m.id],
                    |r| {
                        Ok((
                            r.get::<_, [u8; 32]>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, Id>(3)?,
                            r.get::<_, Vec<u8>>(4)?,
                        ))
                    },
                )
                .optional()?;
            // A purged message still answers a retry of its own draft.
            let prior = match prior {
                Some(row) => Some(row),
                None => crate::retention::purged(db, m.id)?
                    .map(|(channel, seq, author, hash, time)| (hash, seq, time, channel, author)),
            };
            if let Some((hash, seq, time, channel, author)) = prior {
                if channel != m.channel || author != stored_author {
                    return Err(Denied.into());
                }
                // The annotation is part of the message's identity: a retry
                // that adds, drops or changes it never commits silently. An
                // extended message compares its full identity instead.
                if !crate::identity::retry_matches(db, m.id, &digest, &records, || {
                    Ok(hash == digest && crate::bots::stored_meta(db, &m, digest)? == annotation)
                })? {
                    return Err(Conflict.into());
                }
                // So is the file record. D5: joins #152's identity as slot(files).
                if crate::message_files::stored_digest(db, m.id)? != files_digest {
                    return Err(Conflict.into());
                }
                return Ok(Ack {
                    id: m.id,
                    seq: counter(seq)?,
                    committed: counter(time)?,
                });
            }
            // Who reads the channel now is what the sender checked, or nothing
            // commits: every change of a channel's readers takes a new
            // revision in the transaction that makes it.
            if let Some(want) = expected {
                if crate::view::revision(db)? != want {
                    return Err(Stale.into());
                }
            }
            // Recheck the posting policy inside the committing transaction,
            // after a retry of an already committed message has been answered.
            // Bots never post in an admins-only channel.
            crate::channel_prefs::check_post(db, &actor, m.channel)?;
            // A bot's reply invokes the bots it names under this root.
            let mut root = None;
            if let Principal::Bot(me) = actor {
                root = Some(crate::rights::check_reply(
                    db,
                    self.group,
                    me,
                    m.channel,
                    reply_to,
                    answers,
                    authorization,
                    now,
                )?);
            }
            if let Some(a) = &annotation {
                crate::bots::check_mentions(db, m.channel, &a.mentions)?;
            }
            if let Some(x) = &extension {
                crate::bots::check_mentions(db, m.channel, &x.mentions)?;
            }
            // A bot that this reply starts must be able to read it: its feed
            // row, with the root, fits one reply page.
            if let (Principal::Bot(me), Some(root)) = (&actor, root) {
                let targets = annotation
                    .iter()
                    .flat_map(|a| &a.mentions)
                    .chain(extension.iter().flat_map(|x| &x.mentions));
                let bytes = signed.len()
                    + meta.map_or(0, <[u8]>::len)
                    + extra.extension.map_or(0, <[u8]>::len);
                crate::bots::check_row(db, root, *me, targets, bytes)?;
            }
            // A backward clock adjustment cannot invalidate an authorized retry.
            if m.created > now.saturating_add(120_000) {
                return Err(Denied.into());
            }
            // Retention is what bounds retained messages: expired ones go
            // with each send.
            crate::retention::purge(db, now)?;
            let seq = crate::retention::head(db, m.channel)?
                .checked_add(1)
                .ok_or(Limit)?;
            db.execute(
                "INSERT INTO messages(id,channel,seq,member,author,signed,digest,committed)
                        VALUES(?,?,?,?,?,?,?,?)",
                params![
                    m.id,
                    m.channel,
                    seq,
                    m.member,
                    stored_author,
                    signed,
                    digest,
                    integer(now)?
                ],
            )?;
            if let (Some(a), Some(raw)) = (&annotation, meta) {
                crate::bots::record(db, a, raw, &actor, digest, seq, integer(now)?, root)?;
            }
            if let (Some(x), Some(raw)) = (&extension, extra.extension) {
                crate::bots::record_extension(db, x, raw, &actor, root)?;
            }
            crate::identity::record(db, m.id, &digest, &records)?;
            if let Some(files) = &files {
                crate::message_files::attach(db, &actor, &m, files, now)?;
            }
            if let Some(body) = &body {
                crate::message_body::attach(db, &actor, &m, body)?;
            }
            Ok(Ack {
                id: m.id,
                seq: counter(seq)?,
                committed: now,
            })
        })
    }

    pub fn history(&self, channel: Id, before: Option<u64>, limit: u64) -> Result<Page> {
        self.history_at(channel, before, limit, crate::retention::now())
    }

    /// A history page with its floor and rows taken at one clock reading.
    pub fn history_at(
        &self,
        channel: Id,
        before: Option<u64>,
        limit: u64,
        now: u64,
    ) -> Result<Page> {
        if !(1..=12).contains(&limit) {
            return Err(Limit.into());
        }
        self.transaction(Deferred, |db, actor| {
            actor.channel(db, channel)?;
            let head = crate::retention::head(db, channel)?;
            // Expired messages are hidden even before the next write purges
            // them. The floor is a prefix, shared with live delivery.
            let floor = crate::retention::floor(db, channel, now)?;
            let mut q = db.prepare(&format!(
                "SELECT seq,committed,signed,{},{},{},{} FROM messages
                WHERE channel=? AND seq<? AND seq>? ORDER BY seq DESC LIMIT ?",
                crate::bots::meta_column(db)?,
                crate::bots::extension_column(db)?,
                crate::message_files::record_column_for(db, "messages", &actor)?,
                crate::message_body::record_column(db, "messages")?
            ))?;
            let mut rows = q.query(params![
                channel,
                integer(before.unwrap_or(MAX))?,
                integer(floor)?,
                integer(limit)?
            ])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(Entry {
                    seq: counter(r.get(0)?)?,
                    committed: counter(r.get(1)?)?,
                    signed: r.get(2)?,
                    meta: r.get(3)?,
                    extension: r.get(4)?,
                    files: r.get(5)?,
                    body: r.get(6)?,
                });
            }
            Ok(Page {
                floor,
                head: counter(head)?,
                rows: out,
            })
        })
    }

    pub fn since(&self, channel: Id, after: u64, limit: u64) -> Result<Page> {
        if !(1..=12).contains(&limit) {
            return Err(Limit.into());
        }
        let now = crate::retention::now();
        self.transaction(Deferred, |db, actor| {
            actor.channel(db, channel)?;
            let head = crate::retention::head(db, channel)?;
            // Never deliver a message that retention purged or hides.
            let floor = crate::retention::floor(db, channel, now)?;
            let mut q = db.prepare(&format!(
                "SELECT seq,committed,signed,{},{},{},{} FROM messages
                WHERE channel=? AND seq>? ORDER BY seq ASC LIMIT ?",
                crate::bots::meta_column(db)?,
                crate::bots::extension_column(db)?,
                crate::message_files::record_column_for(db, "messages", &actor)?,
                crate::message_body::record_column(db, "messages")?
            ))?;
            let mut rows = q.query(params![
                channel,
                integer(after.max(floor))?,
                integer(limit)?
            ])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(Entry {
                    seq: counter(r.get(0)?)?,
                    committed: counter(r.get(1)?)?,
                    signed: r.get(2)?,
                    meta: r.get(3)?,
                    extension: r.get(4)?,
                    files: r.get(5)?,
                    body: r.get(6)?,
                });
            }
            Ok(Page {
                floor,
                head: counter(head)?,
                rows: out,
            })
        })
    }
}

impl Session<'_> {
    /// The outcome of a message this principal already sent, by its ID. It
    /// needs only the active principal, not current channel access, so a lost
    /// acknowledgement can be resolved even after access changed.
    pub fn sent(&self, id: Id) -> Result<Option<Ack>> {
        self.transaction(Deferred, |db, actor| {
            let row = db
                .query_row(
                    "SELECT seq,committed,member,author FROM messages WHERE id=?",
                    [id],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, Id>(2)?,
                            r.get::<_, Vec<u8>>(3)?,
                        ))
                    },
                )
                .optional()?;
            let Some((seq, committed, member, author)) = row else {
                return Ok(None);
            };
            // Report only this principal's own messages; anything else stays unknown.
            if !crate::bots::wrote(db, &actor, self.key, id, member, &author)? {
                return Ok(None);
            }
            Ok(Some(Ack {
                id,
                seq: counter(seq)?,
                committed: counter(committed)?,
            }))
        })
    }
}
