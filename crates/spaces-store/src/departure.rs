//! A device revoked by its own leave or by deleting the Group keeps a
//! narrow, time-limited way to read that one receipt. Nothing else.
use crate::{
    exchange::supports_enrollment, Connection, Id, ManagedGrant, ManagedStore, Receipt, Result,
    Service,
};
use rusqlite::{params, OptionalExtension, TransactionBehavior::Deferred};
use spaces_core::{
    wire::{Action, Login, Mutation, Proof},
    Command,
    Error::*,
    PublicKey,
};

/// How long a departed device may resolve its last operation.
const WINDOW_MS: i64 = 3_600_000;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Call inside the committing transaction, before the device is revoked.
pub(crate) fn record(db: &Connection, key: PublicKey, op: Id) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS departures (
            actor BLOB PRIMARY KEY REFERENCES devices(pub),
            op BLOB NOT NULL CHECK(length(op)=16),
            until INTEGER NOT NULL
         ) STRICT;",
    )?;
    db.execute(
        "INSERT OR REPLACE INTO departures VALUES(?,?,?)",
        params![
            key.as_bytes().as_slice(),
            op,
            now().saturating_add(WINDOW_MS)
        ],
    )?;
    Ok(())
}

/// A departed device sees only its own receipt: no live revision,
/// roster or settings.
pub struct Departed {
    pub member: Id,
    pub device: Id,
    /// The revision its own departing operation committed at.
    pub revision: u64,
}

fn lookup(db: &Connection, key: PublicKey) -> Result<(Id, Id, Id)> {
    let tracked: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='departures')",
        [],
        |r| r.get(0),
    )?;
    if !tracked {
        return Err(Denied.into());
    }
    Ok(db
        .query_row(
            "SELECT d.member_id,d.id,x.op FROM departures x JOIN devices d ON d.pub=x.actor
             WHERE x.actor=? AND x.until>? AND d.revoked",
            params![key.as_bytes().as_slice(), now()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .ok_or(Denied)?)
}

fn departed_in(db: &mut Connection, key: PublicKey) -> Result<Departed> {
    if !supports_enrollment(db)? {
        return Err(Denied.into());
    }
    let tx = db.transaction_with_behavior(Deferred)?;
    let (member, device, op) = lookup(&tx, key)?;
    let revision = tx.query_row(
        "SELECT revision FROM receipts WHERE actor=? AND op=?",
        params![key.as_bytes().as_slice(), op],
        |r| crate::view::read_revision(r, 0),
    )?;
    Ok(Departed {
        member,
        device,
        revision,
    })
}

/// The receipt of the departing operation only, never any other.
fn status_in(
    db: &mut Connection,
    group: Id,
    key: PublicKey,
    signed: &[u8],
) -> Result<(Receipt, Action)> {
    let tx = db.transaction_with_behavior(Deferred)?;
    let (member, _, op) = lookup(&tx, key)?;
    let (m, _) =
        Mutation::verify_record(signed, key, Some(group), Some(member)).map_err(|_| Denied)?;
    let mut command = match m.action {
        Action::RemoveMember(target) if target == member => Command::RemoveMember(target),
        Action::DeleteGroup => Command::DeleteGroup,
        _ => return Err(Denied.into()),
    };
    if m.op != op {
        return Err(Denied.into());
    }
    let intent = command.intent(m.revision.ok_or(Denied)?)?;
    let receipt = tx
        .query_row(
            "SELECT result,revision FROM receipts WHERE actor=? AND op=? AND intent=?",
            params![key.as_bytes().as_slice(), op, intent],
            |r| {
                Ok(Receipt {
                    group,
                    id: r.get(0)?,
                    revision: crate::view::read_revision(r, 1)?,
                })
            },
        )
        .optional()?
        .ok_or(Denied)?;
    Ok((receipt, m.action))
}

impl Service {
    /// An `open` from a device that recently left or deleted the Group.
    pub fn departed(&self, proof: &Proof) -> Result<Departed> {
        if !matches!(proof.login(), Login::Open) {
            return Err(Denied.into());
        }
        departed_in(
            &mut self.database(proof.group().ok_or(Denied)?)?,
            proof.actor(),
        )
    }

    pub fn departed_status(&self, proof: &Proof, signed: &[u8]) -> Result<(Receipt, Action)> {
        let group = proof.group().ok_or(Denied)?;
        status_in(&mut self.database(group)?, group, proof.actor(), signed)
    }
}

impl ManagedStore {
    /// The same status-only path for a hosted Space, under a valid pass.
    pub fn departed(&self, grant: ManagedGrant) -> Result<Departed> {
        departed_in(&mut self.assigned(grant)?, grant.device)
    }

    pub fn departed_status(&self, grant: ManagedGrant, signed: &[u8]) -> Result<(Receipt, Action)> {
        let mut db = self.assigned(grant)?;
        let receipt = status_in(&mut db, grant.receipt.space_id, grant.device, signed)?;
        grant.current()?;
        Ok(receipt)
    }
}
