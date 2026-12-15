//! Host-only accounting. Use the same snapshot for reporting and admission.
use crate::{exchange::supports_enrollment, view::read_revision, Connection, Id, Result, Service};
use spaces_core::Error::Denied;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupUsage {
    pub accounting_version: u32,
    pub active_people: u64,
    pub logical_bytes: u64,
}

impl Service {
    /// A consistent observation, never a reservation for a later write.
    pub fn usage(&self, group: Id) -> Result<GroupUsage> {
        let mut db = self.database(group)?;
        let tx = db.transaction()?;
        if !supports_enrollment(&tx)? {
            return Err(Denied.into());
        }
        let usage = measure(&tx)?;
        tx.commit()?;
        Ok(usage)
    }
}

fn measure(db: &Connection) -> Result<GroupUsage> {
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
    Ok(
        db.query_row(include_str!("usage_v1.sql"), [approvals], |r| {
            Ok(GroupUsage {
                accounting_version: 1,
                active_people: read_revision(r, 0)?,
                logical_bytes: read_revision(r, 1)?,
            })
        })?,
    )
}
