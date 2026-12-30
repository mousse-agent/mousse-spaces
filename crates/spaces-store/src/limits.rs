//! Host-only accounting. The host's policy is stored and reported, never
//! enforced: a Group takes any number of people and bytes, frozen or not.
//! Reporting counts every row; [`crate::usage`] keeps a running total of them.
use crate::{
    exchange::supports_enrollment, view::read_revision, Connection, Error, Id, Result, Service,
};
use rusqlite::{params, Transaction, TransactionBehavior::Immediate};
use spaces_core::Error::{Conflict, Denied, Limit, Stale};

/// The host resolves one complete policy per Group. Every field is kept and
/// reported as the host sent it, but never enforced: a Group takes any number
/// of people and bytes, and `read_only` refuses no write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupLimits {
    pub version: u64,
    pub max_people: u64,
    pub max_bytes: u64,
    pub read_only: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupUsage {
    pub accounting_version: u32,
    pub active_people: u64,
    pub logical_bytes: u64,
}

impl Service {
    /// The embedding host must authenticate the owner and verify possession
    /// of this device key before calling. Never accept limits from the device.
    pub fn create_with_limits(
        &mut self,
        owner: spaces_core::PublicKey,
        op: Id,
        name: &str,
        display: &str,
        limits: GroupLimits,
    ) -> Result<crate::Created> {
        self.bootstrap(
            (owner, owner, None),
            op,
            name,
            display,
            Some(limits),
            crate::files::sync_directory,
        )
    }

    /// Install on v2 or replace a policy with a newer version, without
    /// changing the membership revision or deleting any data.
    pub fn set_limits(&self, group: Id, limits: GroupLimits) -> Result<()> {
        self.with(group, |db| {
            let tx = db.transaction_with_behavior(Immediate)?;
            limits.install(&tx)?;
            tx.commit()?;
            Ok(())
        })
    }

    pub fn limits(&self, group: Id) -> Result<Option<GroupLimits>> {
        self.with(group, |db| current(db))
    }

    /// A consistent observation, never a reservation for a later write.
    pub fn usage(&self, group: Id) -> Result<GroupUsage> {
        self.with(group, |db| {
            let tx = db.transaction()?;
            if !supports_enrollment(&tx)? {
                return Err(Denied.into());
            }
            let usage = measure(&tx)?;
            tx.commit()?;
            Ok(usage)
        })
    }
}

pub(super) fn current(db: &Connection) -> Result<Option<GroupLimits>> {
    match crate::rights::base_version(db)? {
        1 | 2 => Ok(None),
        3 => Ok(Some(db.query_row(
            "SELECT version,max_people,max_bytes,read_only FROM admission
             WHERE singleton=1 AND accounting=1 AND version>0",
            [],
            |r| {
                Ok(GroupLimits {
                    version: read_revision(r, 0)?,
                    max_people: read_revision(r, 1)?,
                    max_bytes: read_revision(r, 2)?,
                    read_only: r.get(3)?,
                })
            },
        )?)),
        _ => Err(Error::Invalid),
    }
}

// Early v3 files have a policy but no message size index. Backfill only
// inside a write transaction, so a failed admission leaves the file alone.
fn ensure_message_sizes(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE INDEX IF NOT EXISTS message_sizes ON messages(length(signed));")?;
    Ok(())
}

impl GroupLimits {
    pub(super) fn validate(self) -> Result<()> {
        if self.version == 0
            || [self.version, self.max_people, self.max_bytes]
                .into_iter()
                .any(|v| v > spaces_core::wire::MAX)
        {
            return Err(Limit.into());
        }
        Ok(())
    }

    pub(super) fn install(self, tx: &Transaction<'_>) -> Result<()> {
        if !supports_enrollment(tx)? {
            return Err(Denied.into());
        }
        self.validate()?;
        match current(tx)? {
            Some(old) if old == self => {
                ensure_message_sizes(tx)?;
                return crate::usage::total(tx).map(|_| ());
            }
            Some(old) if old.version > self.version => return Err(Stale.into()),
            Some(old) if old.version == self.version => return Err(Conflict.into()),
            Some(_) => (),
            None => {
                tx.execute_batch(
                    "CREATE TABLE admission (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    accounting INTEGER NOT NULL CHECK(accounting=1),
                    version INTEGER NOT NULL CHECK(version>0),
                    max_people INTEGER NOT NULL CHECK(max_people>=0),
                    max_bytes INTEGER NOT NULL CHECK(max_bytes>=0),
                    read_only INTEGER NOT NULL CHECK(read_only IN (0,1))
                 ) STRICT;",
                )?;
                // Keep the rights mark: 3, or 5 when roles or rights exist.
                let version = if crate::rights::marked(tx)? { 5 } else { 3 };
                crate::version::set_base(tx, version)?;
            }
        }
        ensure_message_sizes(tx)?;
        tx.execute(
            "INSERT OR REPLACE INTO admission VALUES(1,1,?,?,?,?)",
            params![
                i64::try_from(self.version).map_err(|_| Limit)?,
                i64::try_from(self.max_people).map_err(|_| Limit)?,
                i64::try_from(self.max_bytes).map_err(|_| Limit)?,
                self.read_only
            ],
        )?;
        crate::usage::total(tx)?;
        Ok(())
    }
}

/// The full count: what usage is by definition. [`crate::usage::total`]
/// must always equal it.
pub(crate) fn measure(db: &Connection) -> Result<GroupUsage> {
    // Older files only acquire this table on their first approval.
    let tracked: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='approved_joins')",
        [],
        |r| r.get(0),
    )?;
    let approvals: i64 = if tracked {
        db.query_row("SELECT count(*) FROM approved_joins", [], |r| r.get(0))?
    } else {
        0
    };
    Ok(db.query_row(
        include_str!("usage_v1.sql"),
        [
            approvals,
            crate::bots::usage_bytes(db)?
                + crate::message_files::usage_bytes(db)?
                + crate::reactions::usage_bytes(db)?,
        ],
        |r| {
            Ok(GroupUsage {
                accounting_version: 1,
                active_people: read_revision(r, 0)?,
                logical_bytes: read_revision(r, 1)?,
            })
        },
    )?)
}
