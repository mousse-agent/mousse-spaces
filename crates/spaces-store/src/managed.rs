//! Managed files require the embedding host to authenticate every grant.
mod binding;
pub use binding::RevokeEndpointOutcome;
pub(crate) use binding::{
    is_endpoint_revoked, prune_pending_endpoints, record_device_revoked, record_invite_endpoint,
    record_pending_endpoint, revoke_endpoint_in,
};
mod owner;
pub use owner::ManagedGrant;
mod catalog;
#[cfg(test)]
mod tests;

use crate::{
    files, install_schema, limits, opened::Held, recovery, Error, GroupLimits, Id, Result,
};
use rusqlite::{params, Connection, TransactionBehavior};
use spaces_core::{wire::MAX, Error::Limit};
use std::{
    fs::File,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

pub(super) const MARKER: &str = "managed.v1";

/// An exclusive managed root. The host authenticates assignments before staging.
/// Calls for different Spaces can run side by side; those for one Space wait
/// for each other.
pub struct ManagedStore {
    spaces: PathBuf,
    /// Which Spaces there are. Held for a moment, never while waiting for a
    /// Space: see [`crate::opened`].
    catalog: Mutex<Connection>,
    pub(crate) opened: crate::opened::Opened,
    _lock: File,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StageRequest {
    pub space_id: Id,
    pub epoch: u64,
    pub job_id: Id,
    pub limits: GroupLimits,
}

/// Durable evidence of an empty stage. The opaque handle conveys no authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StageReceipt {
    pub space_id: Id,
    pub epoch: u64,
    pub job_id: Id,
    pub handle: Id,
}

impl ManagedStore {
    fn catalog(&self) -> MutexGuard<'_, Connection> {
        self.catalog.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reserve one assignment and persist its empty database. A failure after
    /// the file commit (during flush, directory sync, or updating the catalog)
    /// returns an error whose outcome is unknown: retry the exact request to
    /// recover the original receipt and finish every barrier. No epoch
    /// transition is implied.
    pub fn stage(&self, request: StageRequest) -> Result<StageReceipt> {
        self.stage_with_sync(request, files::sync_directory)
    }

    fn stage_with_sync(
        &self,
        request: StageRequest,
        sync: impl FnMut(&Path) -> Result<()>,
    ) -> Result<StageReceipt> {
        self.stage_with_barriers(request, files::flush_group, sync)
    }

    fn stage_with_barriers(
        &self,
        request: StageRequest,
        flush: impl FnOnce(Connection, &Path) -> Result<()>,
        sync: impl FnMut(&Path) -> Result<()>,
    ) -> Result<StageReceipt> {
        self.opened.hold(request.space_id, |held| {
            self.stage_held(held, request, flush, sync)
        })
    }

    fn stage_held(
        &self,
        held: &Held<'_>,
        request: StageRequest,
        flush: impl FnOnce(Connection, &Path) -> Result<()>,
        mut sync: impl FnMut(&Path) -> Result<()>,
    ) -> Result<StageReceipt> {
        if !(1..=MAX).contains(&request.epoch) {
            return Err(Limit.into());
        }
        request.limits.validate()?;
        if !files::check(&self.spaces, true)? {
            return Err(Error::Invalid);
        }
        if self.catalog().query_row(
            "SELECT EXISTS(SELECT 1 FROM retired WHERE space_id=?)",
            [request.space_id],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(spaces_core::Error::Stale.into());
        }
        let (receipt, complete) = self.reserve(request)?;
        if !complete {
            files::checkpoint(&self.catalog())?;
            sync(self.spaces.parent().ok_or(Error::Invalid)?)?;
        }

        // A retry checks the file again.
        drop(held.take());
        let dir = files::slot(&self.spaces, request.space_id, !complete)?;
        let mut db = receipt.connect(&dir, !complete, request.limits)?;
        if !complete && files::empty(&db)? {
            files::enable_wal(&db)?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            install_schema(&tx)?;
            request.limits.install(&tx)?;
            // Replace the standalone application ID inside the same transaction.
            let hosted = crate::version::HOSTED;
            tx.execute_batch(&format!("PRAGMA application_id={hosted};"))?;
            tx.execute_batch(
                "CREATE TABLE stage(
                     singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                     space_id BLOB NOT NULL CHECK(length(space_id)=16),
                     epoch INTEGER NOT NULL CHECK(epoch>0),
                     job_id BLOB NOT NULL CHECK(length(job_id)=16),
                     handle BLOB NOT NULL CHECK(length(handle)=16),
                     state TEXT NOT NULL DEFAULT 'staged' CHECK(state IN ('staged','active','deleted')),
                     initialized_ms INTEGER NOT NULL DEFAULT 0, purge_ms INTEGER NOT NULL DEFAULT 0
                 ) STRICT;",
            )?;
            tx.execute_batch(ROSTER_SCHEMA)?;
            tx.execute(
                "INSERT INTO stage(singleton,space_id,epoch,job_id,handle) VALUES(1,?,?,?,?)",
                params![
                    receipt.space_id,
                    receipt.epoch as i64,
                    receipt.job_id,
                    receipt.handle
                ],
            )?;
            tx.commit()?;
        }
        receipt.verify(&db, request.limits)?;
        if !complete {
            // File already committed: any error below leaves the outcome
            // unknown, so retry the same request to recover the receipt and
            // finish every durability barrier.
            flush(db, &dir)?;
            sync(&dir)?;
            sync(&self.spaces)?;
            if self.catalog().execute(
                "UPDATE stages SET complete=1 WHERE handle=? AND complete=0",
                [receipt.handle],
            )? != 1
            {
                return Err(Error::Invalid);
            }
        }
        Ok(receipt)
    }
}

/// Managed-only roster bookkeeping, created with the staged file. Plus's
/// person references never leave through the client protocol. Every change
/// that can alter the active roster bumps `roster_seq` in the same
/// transaction.
const ROSTER_SCHEMA: &str = "
CREATE TABLE roster_seq(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    seq INTEGER NOT NULL CHECK(seq>=0)
) STRICT;
INSERT INTO roster_seq VALUES(1,0);
CREATE TABLE person_refs(
    member_id BLOB PRIMARY KEY REFERENCES members(id),
    person_ref BLOB NOT NULL CHECK(length(person_ref)=32)
) STRICT;
CREATE TRIGGER roster_member_insert AFTER INSERT ON members
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
CREATE TRIGGER roster_member_update AFTER UPDATE OF role,active ON members
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
CREATE TRIGGER roster_member_delete AFTER DELETE ON members
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
CREATE TRIGGER roster_bot_insert AFTER INSERT ON bots
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
CREATE TRIGGER roster_bot_update AFTER UPDATE OF enabled,owner,runner,pub ON bots
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
CREATE TRIGGER roster_bot_delete AFTER DELETE ON bots
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
CREATE TRIGGER roster_device_revoke AFTER UPDATE OF revoked ON devices
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
CREATE TRIGGER roster_person_insert AFTER INSERT ON person_refs
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
CREATE TRIGGER roster_person_update AFTER UPDATE ON person_refs
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
CREATE TRIGGER roster_person_delete AFTER DELETE ON person_refs
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
";

/// A managed Space's roster in Plus's terms. Members without a recorded
/// person reference, and bots whose owner has none, are left out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedRoster {
    pub epoch: u64,
    pub seq: u64,
    /// `(personRef, role)` of each active member.
    pub members: Vec<([u8; 32], String)>,
    /// `(bot public key SEC1, owner personRef)` of each active bot.
    pub bots: Vec<(Vec<u8>, [u8; 32])>,
}

/// One part of a managed Space's roster and, when rows follow, the opaque
/// cursor the next part starts after. Parts with the same `seq` make up one
/// snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterPart {
    pub roster: ManagedRoster,
    pub next: Option<u64>,
}

/// Where a roster part starts, as one integer: 0 for the first row,
/// otherwise just after a row, named by its SQLite rowid in the low 61
/// bits. Bit 61 is always set on such a cursor, so a row index from an
/// older server (a small number) is never read as a rowid: it is refused
/// and the reader starts again at 0. Bit 62 marks a bot row; bit 63 is
/// never set, so every cursor fits an `i64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RosterCursor {
    Start,
    Member(i64),
    Bot(i64),
}
impl RosterCursor {
    const TAG: u64 = 1 << 61;
    const BOT: u64 = 1 << 62;
    const ROWID: u64 = Self::TAG - 1;
    fn decode(c: u64) -> Option<Self> {
        if c == 0 {
            return Some(Self::Start);
        }
        if c & Self::TAG == 0 || c >> 63 != 0 {
            return None;
        }
        let rowid = i64::try_from(c & Self::ROWID).ok().filter(|r| *r != 0)?;
        Some(if c & Self::BOT != 0 {
            Self::Bot(rowid)
        } else {
            Self::Member(rowid)
        })
    }
    fn encode(self) -> Option<u64> {
        let rowid = |r: i64| {
            u64::try_from(r)
                .ok()
                .filter(|r| *r != 0 && *r <= Self::ROWID)
                .map(|r| r | Self::TAG)
        };
        match self {
            Self::Start => Some(0),
            Self::Member(r) => rowid(r),
            Self::Bot(r) => rowid(r).map(|r| r | Self::BOT),
        }
    }
}

/// What reading one roster part asked of SQLite, for tests.
#[cfg(test)]
pub(crate) mod part_reads {
    use std::cell::Cell;
    thread_local! {
        /// (virtual machine steps, sorts, member rows returned).
        pub(crate) static LAST: Cell<(i32, i32, usize)> = const { Cell::new((0, 0, 0)) };
        /// (virtual machine steps, sorts) of the bot read.
        pub(crate) static BOTS: Cell<(i32, i32)> = const { Cell::new((0, 0)) };
    }
    pub(super) fn record(q: &rusqlite::Statement<'_>, rows: usize) {
        use rusqlite::StatementStatus::{Sort, VmStep};
        LAST.set((q.get_status(VmStep), q.get_status(Sort), rows));
    }
    pub(super) fn record_bots(q: &rusqlite::Statement<'_>) {
        use rusqlite::StatementStatus::{Sort, VmStep};
        BOTS.set((q.get_status(VmStep), q.get_status(Sort)));
    }
}

impl ManagedStore {
    /// The stored genesis of an initialized Space, without a session: for
    /// the server's own private gate. `None` for a Space without one.
    pub fn genesis(&self, space_id: Id) -> Result<Option<crate::StoredGenesis>> {
        self.opened.hold(space_id, |held| {
            if self.initialization_held(held, space_id)?.is_none() {
                return Ok(None);
            }
            let receipt = self.assignment(space_id)?.ok_or(Error::Invalid)?;
            self.with_held(held, receipt, |db| crate::genesis::stored(db))
        })
    }

    /// The [`crate::GroupAuthority`] of an initialized Space and its store
    /// revision, without a session: for the host's readiness report.
    /// `None` for a Space not initialized.
    pub fn authority(&self, space_id: Id) -> Result<Option<(crate::GroupAuthority, u64)>> {
        self.opened.hold(space_id, |held| {
            if self.initialization_held(held, space_id)?.is_none() {
                return Ok(None);
            }
            let receipt = self.assignment(space_id)?.ok_or(Error::Invalid)?;
            self.with_held(held, receipt, |db| {
                Ok(Some((
                    crate::genesis::authority(db, space_id)?,
                    crate::view::revision(db)?,
                )))
            })
        })
    }

    /// Up to `limit` rows of an initialized Space's roster after `cursor`,
    /// members before bots, each in roster order, read in one transaction,
    /// and the cursor of the next part when rows follow. A part seeks
    /// straight to its first row (keyset paging), so it reads only its own
    /// rows wherever it starts. `None` when the cursor is not one this
    /// roster gave: malformed, or its row has gone since (the roster `seq`
    /// changed, and reading starts again at 0).
    fn roster_part_held(
        &self,
        held: &Held<'_>,
        space_id: Id,
        cursor: u64,
        limit: usize,
    ) -> Result<Option<RosterPart>> {
        self.initialization_held(held, space_id)?
            .ok_or(Error::Invalid)?;
        let receipt = self.assignment(space_id)?.ok_or(Error::Invalid)?;
        let Some(after) = RosterCursor::decode(cursor) else {
            return Ok(None);
        };
        let limit = limit.max(1);
        let ask = i64::try_from(limit + 1).map_err(|_| Error::Invalid)?;
        self.with_held(held, receipt, |db| {
            // Files from before this read lack the index: build it once.
            db.execute_batch(
                "CREATE INDEX IF NOT EXISTS person_refs_order ON person_refs(person_ref);",
            )?;
            let tx = db.transaction()?;
            let (epoch, seq) = tx.query_row(
                "SELECT s.epoch,r.seq FROM stage s, roster_seq r WHERE s.singleton=1 AND r.singleton=1",
                [],
                |r| {
                    Ok((
                        crate::view::read_revision(r, 0)?,
                        crate::view::read_revision(r, 1)?,
                    ))
                },
            )?;
            use rusqlite::OptionalExtension;
            // One row more than asked says whether more follow.
            let mut members: Vec<(i64, [u8; 32], String)> = Vec::new();
            if !matches!(after, RosterCursor::Bot(_)) {
                let key = match after {
                    RosterCursor::Member(rowid) => {
                        let key: Option<[u8; 32]> = tx
                            .query_row(
                                "SELECT person_ref FROM person_refs WHERE rowid=?",
                                [rowid],
                                |r| r.get(0),
                            )
                            .optional()?;
                        let Some(key) = key else {
                            return Ok(None);
                        };
                        Some((key, rowid))
                    }
                    _ => None,
                };
                let mut q = tx.prepare(
                    "SELECT p.rowid,p.person_ref,m.role
                     FROM person_refs p INDEXED BY person_refs_order
                     CROSS JOIN members m ON m.id=p.member_id
                     WHERE m.active AND (p.person_ref,p.rowid) > (?1,?2)
                     ORDER BY p.person_ref,p.rowid LIMIT ?3",
                )?;
                let (from_key, from_rowid) = key.unwrap_or(([0; 32], i64::MIN));
                let first = if key.is_some() { from_key.to_vec() } else { Vec::new() };
                members = q
                    .query_map(rusqlite::params![first, from_rowid, ask], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                    })?
                    .collect::<rusqlite::Result<_>>()?;
                #[cfg(test)]
                part_reads::record(&q, members.len());
            }
            let room = (limit + 1).saturating_sub(members.len());
            let mut bots: Vec<(i64, Vec<u8>, [u8; 32])> = Vec::new();
            if room > 0 {
                let from_pub = match after {
                    RosterCursor::Bot(rowid) => {
                        let key: Option<Vec<u8>> = tx
                            .query_row("SELECT pub FROM bots WHERE rowid=?", [rowid], |r| {
                                r.get(0)
                            })
                            .optional()?;
                        let Some(key) = key else {
                            return Ok(None);
                        };
                        key
                    }
                    // A blob sorts after every empty blob: all bots.
                    _ => Vec::new(),
                };
                let mut q = tx.prepare(
                    "SELECT (SELECT rowid FROM bots WHERE id=b.id),b.pub,p.person_ref
                     FROM active_bots b JOIN person_refs p ON p.member_id=b.owner
                     WHERE b.pub > ?1 ORDER BY b.pub LIMIT ?2",
                )?;
                bots = q
                    .query_map(
                        rusqlite::params![from_pub, i64::try_from(room).map_err(|_| Error::Invalid)?],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )?
                    .collect::<rusqlite::Result<_>>()?;
                #[cfg(test)]
                part_reads::record_bots(&q);
            }
            tx.finish()?;
            let more = members.len() + bots.len() > limit;
            members.truncate(limit);
            bots.truncate(limit - members.len());
            let last = match (bots.last(), members.last()) {
                (Some((rowid, ..)), _) => Some(RosterCursor::Bot(*rowid)),
                (None, Some((rowid, ..))) => Some(RosterCursor::Member(*rowid)),
                (None, None) => None,
            };
            let next = match last.filter(|_| more) {
                Some(c) => Some(c.encode().ok_or(Error::Invalid)?),
                None => None,
            };
            Ok(Some(RosterPart {
                roster: ManagedRoster {
                    epoch,
                    seq,
                    members: members.into_iter().map(|(_, p, r)| (p, r)).collect(),
                    bots: bots.into_iter().map(|(_, k, o)| (k, o)).collect(),
                },
                next,
            }))
        })
    }

    /// The roster of an initialized Space, read in one transaction so the
    /// epoch, sequence and entries form one snapshot.
    pub fn roster(&self, space_id: Id) -> Result<Option<ManagedRoster>> {
        self.opened
            .hold(space_id, |held| self.roster_held(held, space_id))
    }

    fn roster_held(&self, held: &Held<'_>, space_id: Id) -> Result<Option<ManagedRoster>> {
        if self.initialization_held(held, space_id)?.is_none() {
            return Ok(None);
        }
        let receipt = self.assignment(space_id)?.ok_or(Error::Invalid)?;
        self.with_held(held, receipt, |db| {
        let tx = db.transaction()?;
        let (epoch, seq) = tx.query_row(
            "SELECT s.epoch,r.seq FROM stage s, roster_seq r WHERE s.singleton=1 AND r.singleton=1",
            [],
            |r| {
                Ok((
                    crate::view::read_revision(r, 0)?,
                    crate::view::read_revision(r, 1)?,
                ))
            },
        )?;
        let members = tx
            .prepare(
                "SELECT p.person_ref,m.role FROM members m JOIN person_refs p ON p.member_id=m.id
                 WHERE m.active ORDER BY p.person_ref",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let bots = tx
            .prepare(
                "SELECT b.pub,p.person_ref FROM active_bots b JOIN person_refs p ON p.member_id=b.owner
                 ORDER BY b.pub",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        tx.finish()?;
        Ok(Some(ManagedRoster {
            epoch,
            seq,
            members,
            bots,
        }))
        })
    }

    fn policy(&self, space_id: Id) -> Result<GroupLimits> {
        Ok(self.catalog().query_row(
            "SELECT version,max_people,max_bytes,read_only FROM stages WHERE space_id=?",
            [space_id],
            |r| {
                Ok(GroupLimits {
                    version: crate::view::read_revision(r, 0)?,
                    max_people: crate::view::read_revision(r, 1)?,
                    max_bytes: crate::view::read_revision(r, 2)?,
                    read_only: r.get(3)?,
                })
            },
        )?)
    }
}

impl ManagedStore {
    /// The completed stage currently assigned for `space_id`, if any.
    pub fn assignment(&self, space_id: Id) -> Result<Option<StageReceipt>> {
        use rusqlite::OptionalExtension;
        Ok(self
            .catalog()
            .query_row(
                "SELECT epoch,job_id,handle FROM stages WHERE space_id=? AND complete=1",
                [space_id],
                |r| {
                    Ok(StageReceipt {
                        space_id,
                        epoch: crate::view::read_revision(r, 0)?,
                        job_id: r.get(1)?,
                        handle: r.get(2)?,
                    })
                },
            )
            .optional()?)
    }
}

/// The owner's initialization of a staged Space: the first receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Initialization {
    pub receipt: StageReceipt,
    /// The creator's device public key (65-byte SEC1).
    pub device: Vec<u8>,
    /// The client operation ID that initialized the Space.
    pub op: Id,
    /// The bootstrap intent hash of the name and display name.
    pub intent: [u8; 32],
    /// The permanent `general` channel.
    pub general: Id,
    /// Node clock at the initialization transaction.
    pub initialized_at: u64,
}

impl ManagedStore {
    /// Durably revoke an endpoint inside one managed Space, disabling runner
    /// bots and cancelling pending join requests in the same transaction.
    pub fn revoke_endpoint(
        &self,
        space_id: Id,
        endpoint_ref: [u8; 32],
        now_ms: u64,
    ) -> Result<RevokeEndpointOutcome> {
        self.opened.hold(space_id, |held| {
            revoke_endpoint_in(self, held, space_id, endpoint_ref, now_ms)
        })
    }

    /// The initialization of `space_id`'s completed stage, once the owner
    /// has initialized it.
    pub fn initialization(&self, space_id: Id) -> Result<Option<Initialization>> {
        self.opened
            .hold(space_id, |held| self.initialization_held(held, space_id))
    }

    fn initialization_held(&self, held: &Held<'_>, space_id: Id) -> Result<Option<Initialization>> {
        use rusqlite::OptionalExtension;
        let Some(receipt) = self.assignment(space_id)? else {
            return Ok(None);
        };
        self.with_held(held, receipt, |db| {
            db.query_row(
                "SELECT r.actor,r.op,r.intent,r.result,s.initialized_ms FROM stage s, receipts r
             JOIN channels c ON c.id=r.result WHERE r.revision=1 AND c.is_general",
                [],
                |r| {
                    Ok(Initialization {
                        receipt,
                        device: r.get(0)?,
                        op: r.get(1)?,
                        intent: r.get(2)?,
                        general: r.get(3)?,
                        initialized_at: crate::view::read_revision(r, 4)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
        })
    }
}

impl StageReceipt {
    // The original storage worker could leave an empty, bound stage with
    // no lifecycle columns. Never infer an initialization time for a live
    // Group or repair a partial schema.
    fn legacy_stage(db: &Connection) -> Result<bool> {
        Ok(db.query_row(
            "SELECT group_concat(name, ',') IS 'singleton,space_id,epoch,job_id,handle'
             FROM (SELECT name FROM pragma_table_xinfo('stage') ORDER BY cid)",
            [],
            |r| r.get(0),
        )?)
    }

    fn connect(&self, dir: &Path, create: bool, policy: GroupLimits) -> Result<Connection> {
        // Recovery checks the committed image before opening it for writes.
        // Upgrade only the actual database, never the recovery probe.
        let mut db = recovery::connect(&dir.join("space.sqlite"), create, |db| {
            self.verify(db, policy)
        })?;
        if Self::legacy_stage(&db)? {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            self.verify(&tx, policy)?;
            tx.execute_batch(
                "ALTER TABLE stage ADD COLUMN state TEXT NOT NULL DEFAULT 'staged'
                    CHECK(state IN ('staged','active','deleted'));
                 ALTER TABLE stage ADD COLUMN initialized_ms INTEGER NOT NULL DEFAULT 0;
                 ALTER TABLE stage ADD COLUMN purge_ms INTEGER NOT NULL DEFAULT 0;",
            )?;
            self.verify(&tx, policy)?;
            tx.commit()?;
        }
        Ok(db)
    }

    fn verify(&self, db: &Connection, policy: GroupLimits) -> Result<()> {
        if !crate::version::hosted(db)? || limits::current(db)? != Some(policy) {
            return Err(Error::Invalid);
        }
        let bound: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM stage WHERE singleton=1 AND space_id=? AND epoch=? AND job_id=? AND handle=?)",
            params![self.space_id, self.epoch as i64, self.job_id, self.handle],
            |r| r.get(0),
        )?;
        if !bound {
            return Err(Error::Invalid);
        }
        let initialized: bool =
            db.query_row("SELECT EXISTS(SELECT 1 FROM space)", [], |r| r.get(0))?;
        let staged = Self::legacy_stage(db)?
            || db.query_row(
                "SELECT state='staged' FROM stage WHERE singleton=1",
                [],
                |r| r.get::<_, bool>(0),
            )?;
        if staged == initialized {
            return Err(Error::Invalid);
        }
        if initialized {
            let created: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM receipts r JOIN channels c ON c.id=r.result
                   WHERE r.revision=1 AND c.is_general)",
                [],
                |r| r.get(0),
            )?;
            if !created {
                return Err(Error::Invalid);
            }
            return files::verify_contents(db, self.space_id);
        }
        let valid: bool = db.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM space)
             AND NOT EXISTS(SELECT 1 FROM members)
             AND NOT EXISTS(SELECT 1 FROM devices)
             AND NOT EXISTS(SELECT 1 FROM bots)
             AND NOT EXISTS(SELECT 1 FROM channels)
             AND NOT EXISTS(SELECT 1 FROM channel_members)
             AND NOT EXISTS(SELECT 1 FROM channel_bots)
             AND NOT EXISTS(SELECT 1 FROM receipts)
             AND NOT EXISTS(SELECT 1 FROM invites)
             AND NOT EXISTS(SELECT 1 FROM pending)
             AND NOT EXISTS(SELECT 1 FROM messages)",
            [],
            |r| r.get(0),
        )?;
        if !valid
            || db.query_row("PRAGMA integrity_check(1)", [], |r| r.get::<_, String>(0))? != "ok"
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

/// What a supervisor is told of a Space, serialized with staging and initialization.
pub enum Settlement {
    Pending,
    Active(Initialization),
    Roster(ManagedRoster),
    /// One part of the roster; `None` for a cursor this roster did not give.
    RosterPart(Option<RosterPart>),
    /// Its files may be removed from this time on (Unix milliseconds).
    Deleted(u64),
    Purged(String),
}

impl ManagedStore {
    pub fn settle(&self, id: Id, epoch: u64, intent: &str, now: u64) -> Result<Settlement> {
        self.opened.hold(id, |held| {
            self.settle_held(held, id, epoch, intent, now, None)
        })
    }

    /// [`Self::settle`] for `roster`, answering with up to `limit` rows of
    /// an active Space's roster after `cursor` (0 for the first part, then
    /// each part's `next`) as [`Settlement::RosterPart`].
    pub fn settle_roster_part(
        &self,
        id: Id,
        epoch: u64,
        now: u64,
        cursor: u64,
        limit: usize,
    ) -> Result<Settlement> {
        self.opened.hold(id, |held| {
            self.settle_held(held, id, epoch, "roster", now, Some((cursor, limit)))
        })
    }

    fn settle_held(
        &self,
        held: &Held<'_>,
        id: Id,
        epoch: u64,
        intent: &str,
        now: u64,
        part: Option<(u64, usize)>,
    ) -> Result<Settlement> {
        use rusqlite::OptionalExtension;
        if epoch == 0 {
            return Err(Error::Invalid);
        }
        let retired = self
            .catalog()
            .query_row(
                "SELECT epoch,reason FROM retired WHERE space_id=?",
                [id],
                |r| Ok((crate::view::read_revision(r, 0)?, r.get::<_, String>(1)?)),
            )
            .optional()?;
        let reason = if let Some((old, reason)) = retired {
            if old != epoch {
                return Err(Error::Invalid);
            }
            reason
        } else {
            let stage = self
                .catalog()
                .query_row(
                    "SELECT epoch,job_id,complete FROM stages WHERE space_id=?",
                    [id],
                    |r| {
                        Ok((
                            crate::view::read_revision(r, 0)?,
                            r.get::<_, Id>(1)?,
                            r.get::<_, bool>(2)?,
                        ))
                    },
                )
                .optional()?;
            if stage.is_some_and(|(e, ..)| e != epoch) {
                return Err(Error::Invalid);
            }
            let mut reason = match intent {
                "expire" => "expired",
                "cancel" => "cancelled",
                "inspect" | "roster" => "",
                _ => return Err(Error::Invalid),
            };
            // A crash can leave the file committed before the catalog
            // marks it complete. Replay the same stage to verify its binding
            // before retirement. Never adopt a directory with no reservation.
            if !reason.is_empty() && files::slot(&self.spaces, id, false)?.try_exists()? {
                let (_, job_id, complete) = stage.ok_or(Error::Invalid)?;
                if !complete {
                    let request = StageRequest {
                        space_id: id,
                        epoch,
                        job_id,
                        limits: self.policy(id)?,
                    };
                    self.stage_held(held, request, files::flush_group, files::sync_directory)?;
                }
            }
            if let Some(receipt) = self.assignment(id)? {
                let (state, until) = self.with_held(held, receipt, |db| {
                    Ok(db.query_row("SELECT state,purge_ms FROM stage", [], |r| {
                        Ok((r.get::<_, String>(0)?, crate::view::read_revision(r, 1)?))
                    })?)
                })?;
                match state.as_str() {
                    "active" if intent == "roster" => {
                        return Ok(match part {
                            None => Settlement::Roster(
                                self.roster_held(held, id)?.ok_or(Error::Invalid)?,
                            ),
                            Some((from, limit)) => Settlement::RosterPart(
                                self.roster_part_held(held, id, from, limit)?,
                            ),
                        })
                    }
                    "active" => {
                        return Ok(Settlement::Active(
                            self.initialization_held(held, id)?.ok_or(Error::Invalid)?,
                        ))
                    }
                    "deleted" if now < until => return Ok(Settlement::Deleted(until)),
                    "deleted" => reason = "deleted",
                    "staged" => {}
                    _ => return Err(Error::Invalid),
                }
            }
            if reason.is_empty() {
                return Ok(Settlement::Pending);
            }
            // Fence delayed stage requests before unlinking. A crash after
            // commit resumes removal on the next poll, even with no file.
            let mut catalog = self.catalog();
            let tx = catalog.transaction()?;
            tx.execute("DELETE FROM stages WHERE space_id=?", [id])?;
            tx.execute(
                "INSERT INTO retired VALUES(?,?,?)",
                params![
                    id,
                    i64::try_from(epoch).map_err(|_| Error::Invalid)?,
                    reason
                ],
            )?;
            tx.commit()?;
            reason.to_owned()
        };
        // Close the file before removing it.
        drop(held.take());
        let dir = files::slot(&self.spaces, id, false)?;
        if dir.try_exists()? {
            std::fs::remove_dir_all(dir)?;
        }
        files::sync_directory(&self.spaces)?;
        Ok(Settlement::Purged(reason))
    }
}
