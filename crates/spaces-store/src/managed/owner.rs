use super::{binding, ManagedStore, StageReceipt};
use crate::{
    files, opened::Held, seed, Created, Error, GroupLimits, Id, RemoteSession, Result, Session,
    Source,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use spaces_core::{
    label,
    Error::{Conflict, Denied, Stale},
    PublicKey,
};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub(super) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| d.as_millis().try_into().ok())
        .unwrap_or(0)
}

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
    /// The pass's endpointRef (key 8). Bound to the device row and checked
    /// against `revoked_endpoints`; never shown to clients.
    pub endpoint_ref: [u8; 32],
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
    /// Whether the grant is current and names this Space's stage and policy.
    fn bound(&self, grant: &ManagedGrant) -> Result<()> {
        grant.current()?;
        let r = grant.receipt;
        let l = grant.limits;
        let signed = |v| i64::try_from(v).map_err(|_| Error::Invalid);
        let bound: bool=self.catalog().query_row(
            "SELECT EXISTS(SELECT 1 FROM stages WHERE complete=1 AND space_id=? AND epoch=?
              AND job_id=? AND handle=? AND version=? AND max_people=? AND max_bytes=? AND read_only=?)",
            params![r.space_id,signed(r.epoch)?,r.job_id,r.handle,signed(l.version)?,signed(l.max_people)?,signed(l.max_bytes)?,l.read_only], |row|row.get(0))?;
        if !bound {
            return Err(Denied.into());
        }
        Ok(())
    }

    /// Close a Space's file. The next request opens and checks it again.
    pub fn close(&self, space: Id) {
        self.opened.close(space);
    }

    /// Open and check a stage's file. Use [`Self::with_held`] instead.
    pub(super) fn database(&self, receipt: StageReceipt) -> Result<Connection> {
        let policy = self.policy(receipt.space_id)?;
        let dir = files::slot(&self.spaces, receipt.space_id, false)?;
        let db = receipt.connect(&dir, false, policy)?;
        files::enable_wal(&db)?;
        crate::usage::audit(&db)?;
        Ok(db)
    }

    /// Run `f` on the one opened file of a completed stage, for the host.
    pub(crate) fn with_held<T>(
        &self,
        held: &Held<'_>,
        receipt: StageReceipt,
        f: impl FnOnce(&mut Connection) -> Result<T>,
    ) -> Result<T> {
        held.with(&self.spaces, || self.database(receipt), f)
    }

    /// [`Self::with_held`] under a grant, checked before the file is used. `f`
    /// authorizes the device, and checks the grant again before a commit.
    pub(crate) fn assigned<T>(
        &self,
        grant: ManagedGrant,
        f: impl FnOnce(&mut Connection) -> Result<T>,
    ) -> Result<T> {
        self.opened.hold(grant.receipt.space_id, |held| {
            self.assigned_held(held, grant, f)
        })
    }

    fn assigned_held<T>(
        &self,
        held: &Held<'_>,
        grant: ManagedGrant,
        f: impl FnOnce(&mut Connection) -> Result<T>,
    ) -> Result<T> {
        self.bound(&grant)?;
        self.with_held(held, grant.receipt, |db| {
            // Opening may have taken a while.
            grant.current()?;
            f(db)
        })
    }

    /// Bind the original owner and general channel in the staged file. A
    /// failure after commit (during checkpoint, flush, or directory sync)
    /// returns an error whose outcome is unknown: retry the same operation to
    /// recover the original receipt and repeat every durability barrier.
    pub fn initialize(
        &self,
        grant: ManagedGrant,
        op: Id,
        name: &str,
        display: &str,
    ) -> Result<Created> {
        self.initialize_with_barriers(
            grant,
            op,
            name,
            display,
            files::flush_group,
            files::sync_directory,
        )
    }

    pub(super) fn initialize_with_barriers(
        &self,
        grant: ManagedGrant,
        op: Id,
        name: &str,
        display: &str,
        flush_group: impl FnOnce(Connection, &std::path::Path) -> Result<()>,
        sync_directory: impl FnOnce(&std::path::Path) -> Result<()>,
    ) -> Result<Created> {
        let group = grant.receipt.space_id;
        let name = label(name)?;
        let display = label(display)?;
        let actor = grant.device.as_bytes().as_slice();
        let hash = spaces_core::bootstrap_hash(&name, &display);
        self.opened.hold(group, |held| {
        let result = self.assigned_held(held, grant, |db| {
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
            binding::record_init_endpoint(&tx, created.owner, actor, grant.endpoint_ref, now_ms())?;
            tx.execute("UPDATE stage SET state='active',initialized_ms=round(unixepoch('subsec')*1000) WHERE state='staged'", [])?;
            grant.limits.check(&tx)?;
            created
        };
        grant.current()?;
        tx.commit()?;
        Ok(result)
        })?;
        // Already committed: any error below leaves the outcome unknown.
        // Retrying the same initialize recovers the original receipt and
        // repeats the flush and directory sync.
        let db = held.take().ok_or(Error::Invalid)?;
        let dir = files::slot(&self.spaces, group, false)?;
        flush_group(db, &dir)?;
        sync_directory(&dir)?;
        grant.current()?;
        Ok(result)
        })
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
        // Never commit after the grant ends, even if the writer lock held us.
        self.assigned(grant, |db| {
            crate::exchange::request_join(
                db,
                grant.device,
                invite,
                display,
                now,
                Some(grant.person_ref),
                Some(grant.endpoint_ref),
                &|| grant.current(),
            )
        })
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
        self.assigned(grant, |db| {
            crate::exchange::pending_request(
                db,
                grant.device,
                id,
                cancel,
                Some(invite),
                now,
                &|| grant.current(),
            )
        })
    }

    /// Open only an enrolled device. Every read and write rechecks the grant
    /// and the current membership inside the assigned database. A key that
    /// is not enrolled yet is refused here; only `open` binds one.
    pub fn authorized(&self, grant: ManagedGrant) -> Result<RemoteSession<'_>> {
        self.open_with(grant, false, now_ms())
    }

    /// Open a device of the pass's Mousse ID. Membership belongs to the
    /// account, so a fresh device key whose pass names the `person_ref` of
    /// exactly one active member joins that member here, with no join request
    /// or approval. Legacy `NULL` `endpoint_ref` rows are backfilled.
    pub fn open_or_bind(&self, grant: ManagedGrant, now_ms: u64) -> Result<RemoteSession<'_>> {
        self.open_with(grant, true, now_ms)
    }

    fn open_with(&self, grant: ManagedGrant, bind: bool, now_ms: u64) -> Result<RemoteSession<'_>> {
        // A bot key never gets a member session, whatever pass it holds.
        let principal = self.assigned(grant, |db| {
            binding::open_or_bind_tx(db, grant, bind, now_ms)
        })?;
        if !matches!(principal, crate::Principal::Person { .. }) {
            return Err(spaces_core::Error::Denied.into());
        }
        let session = Session {
            source: Source::Managed(self, grant),
            group: grant.receipt.space_id,
            key: grant.device,
        };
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
        self.assigned(grant, |db| crate::bots::checked_bot(session, db))
    }
}
