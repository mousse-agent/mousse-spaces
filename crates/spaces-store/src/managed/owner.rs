use super::{ManagedStore, StageReceipt};
use crate::{
    files, recovery, seed, Created, Error, GroupLimits, Id, RemoteSession, Result, Session, Source,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use spaces_core::{
    label,
    Error::{Conflict, Denied, Stale},
    PublicKey,
};
use std::time::Instant;

/// A verified, short-lived assignment from the trusted host. The host checks
/// the account, device signature, target boot and operation before each call.
#[derive(Clone, Copy)]
pub struct ManagedGrant {
    pub receipt: StageReceipt,
    pub limits: GroupLimits,
    pub device: PublicKey,
    pub deadline: Instant,
    /// The pass's personRef (key 7). Recorded for the owner at
    /// `initialize`; never shown to clients.
    pub person_ref: [u8; 32],
}

impl ManagedGrant {
    pub(crate) fn current(&self) -> Result<()> {
        if Instant::now() >= self.deadline {
            return Err(Stale.into());
        }
        Ok(())
    }
}

impl ManagedStore {
    pub(crate) fn assigned(&self, grant: ManagedGrant) -> Result<Connection> {
        grant.current()?;
        let r = grant.receipt;
        let l = grant.limits;
        let signed = |v| i64::try_from(v).map_err(|_| Error::Invalid);
        let bound: bool=self.catalog.query_row(
            "SELECT EXISTS(SELECT 1 FROM stages WHERE complete=1 AND space_id=? AND epoch=?
              AND job_id=? AND handle=? AND version=? AND max_people=? AND max_bytes=? AND read_only=?)",
            params![r.space_id,signed(r.epoch)?,r.job_id,r.handle,signed(l.version)?,signed(l.max_people)?,signed(l.max_bytes)?,l.read_only], |row|row.get(0))?;
        if !bound {
            return Err(Denied.into());
        }
        let dir = files::slot(&self.spaces, r.space_id, false)?;
        let mut db = recovery::connect(&dir.join("space.sqlite"), false, |db| r.verify(db, l))?;
        files::enable_wal(&db)?;
        super::migrate_roster(&mut db)?;
        grant.current()?;
        Ok(db)
    }

    /// Bind the original owner and general channel in the staged file. The
    /// same operation can be retried after either process loses its reply.
    pub fn initialize(
        &mut self,
        grant: ManagedGrant,
        op: Id,
        name: &str,
        display: &str,
    ) -> Result<Created> {
        let group = grant.receipt.space_id;
        let name = label(name)?;
        let display = label(display)?;
        let actor = grant.device.as_bytes().as_slice();
        let hash = spaces_core::bootstrap_hash(&name, &display);
        let mut db = self.assigned(grant)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM space)", [], |r| r.get(0))?;
        let result = if exists {
            tx.query_row(
                "SELECT m.id,c.id FROM receipts r JOIN devices d ON d.pub=r.actor
                JOIN members m ON m.id=d.member_id JOIN channels c ON c.id=r.result
                WHERE r.actor=? AND r.op=? AND r.intent=? AND r.revision=1
                AND c.is_general AND m.active AND m.role='owner' AND NOT d.revoked",
                params![actor, op, hash],
                |r| {
                    Ok(Created {
                        group,
                        owner: r.get(0)?,
                        general: r.get(1)?,
                    })
                },
            )
            .optional()?
            .ok_or(Conflict)?
        } else {
            grant.limits.check_initial(&name, &display)?;
            let created = seed(&tx, group, actor, op, hash, &name, &display)?;
            tx.execute(
                "INSERT INTO person_refs VALUES(?,?)",
                params![created.owner, grant.person_ref],
            )?;
            grant.limits.check(&tx)?;
            created
        };
        grant.current()?;
        tx.commit()?;
        // Node clock at the commit, kept with the first finalization record.
        let committed_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_millis()).ok())
            .filter(|ms| *ms > 0)
            .ok_or(Error::Invalid)?;
        let dir = files::slot(&self.spaces, group, false)?;
        files::flush_group(db, &dir)?;
        files::sync_directory(&dir)?;
        // Record only after the file is flushed and its directory synced.
        self.catalog.execute(
            "INSERT OR IGNORE INTO initialized VALUES(?,?,?)",
            params![group, grant.receipt.handle, committed_at],
        )?;
        grant.current()?;
        Ok(result)
    }

    /// Ask to join through an invite. The pass only reaches the Space; the
    /// invite and approval rules decide admission as on a standalone server.
    pub fn request_join(
        &self,
        grant: ManagedGrant,
        invite: Id,
        display: &str,
        now: u64,
    ) -> Result<spaces_core::wire::Pending> {
        let mut db = self.assigned(grant)?;
        // Never commit after the grant ends, even if the writer lock held us.
        crate::exchange::request_join(
            &mut db,
            grant.device,
            invite,
            display,
            now,
            Some(grant.person_ref),
            &|| grant.current(),
        )
    }

    /// Check or cancel the device's own join request for `invite`, under the
    /// same deadline rule as [`Self::request_join`].
    pub fn pending_request(
        &self,
        grant: ManagedGrant,
        id: Id,
        cancel: bool,
        invite: Id,
        now: u64,
    ) -> Result<spaces_core::wire::PendingState> {
        let mut db = self.assigned(grant)?;
        crate::exchange::pending_request(
            &mut db,
            grant.device,
            id,
            cancel,
            Some(invite),
            now,
            &|| grant.current(),
        )
    }

    /// Open only an enrolled device. Every read and write rechecks the grant
    /// and the current membership inside the assigned database.
    pub fn authorized(&self, grant: ManagedGrant) -> Result<RemoteSession<'_>> {
        let session = Session {
            source: Source::Managed(self, grant),
            group: grant.receipt.space_id,
            key: grant.device,
        };
        // A bot key never gets a member session, whatever pass it holds.
        if !matches!(
            session.principal(&self.assigned(grant)?)?,
            crate::Principal::Person { .. }
        ) {
            return Err(spaces_core::Error::Denied.into());
        }
        Ok(RemoteSession(session))
    }

    /// Open a registered bot's session from a verified `bot` pass. Every
    /// call rechecks the grant and the bot's registration.
    pub fn bot(&self, grant: ManagedGrant) -> Result<crate::BotSession<'_>> {
        let session = Session {
            source: Source::Managed(self, grant),
            group: grant.receipt.space_id,
            key: grant.device,
        };
        crate::bots::checked_bot(session, &self.assigned(grant)?)
    }
}
