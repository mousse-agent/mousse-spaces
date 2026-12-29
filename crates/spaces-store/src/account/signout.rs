//! Revocation that survives sign-out (§3): `Login::RevokeStatement`.
//!
//! The device's signed statement is the only authority; no session is
//! opened. With `handoff`, the server revokes only if, after the revocation,
//! every pending tag of the member still has an open ticket from an active
//! issuer and the Group still has an active owner device. With `check`, it
//! only evaluates the person's plan for the Group and changes nothing. Each
//! call runs in one immediate transaction, so two sign-outs are serialized.
use super::revoke_device;
use crate::{view::revision, Connection, Id, Result, Service};
use rusqlite::{params, OptionalExtension, TransactionBehavior::Immediate};
use spaces_core::{
    wire::{
        account::{Plan, RevokeStatement},
        Acceptance, Login, Proof,
    },
    Error::*,
    PublicKey,
};

/// The answer to a revoke statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Revoked {
    /// `check`: the plan can run; nothing changed.
    Ready,
    /// The device is revoked (now, or already before).
    Revoked {
        member: Id,
        device: Id,
        key: PublicKey,
    },
    /// The handoff condition does not hold; nothing changed. The tags that
    /// would be left without an open ticket from an active issuer (empty
    /// when only the owner's last device stands in the way).
    HandoffNeeded(Vec<[u8; 16]>),
}

/// The member's pending tags that would have no open ticket from an active
/// issuer once `leaving` is revoked.
fn stranded(db: &Connection, member: Id, leaving: Id) -> Result<Vec<[u8; 16]>> {
    if !super::tracked(db)? {
        return Ok(Vec::new());
    }
    let mut q = db.prepare(
        "SELECT DISTINCT t.tag FROM device_tickets t
         JOIN account_devices a ON a.member=t.member AND a.tag=t.tag
         WHERE t.member=?1 AND a.device IS NULL AND NOT a.removed
           AND NOT EXISTS (SELECT 1 FROM device_tickets o JOIN devices d ON d.id=o.issuer
               WHERE o.member=?1 AND o.tag=t.tag AND o.state='open'
                 AND NOT d.revoked AND o.issuer!=?2)
         ORDER BY t.tag",
    )?;
    let tags = q
        .query_map(params![member, leaving], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(tags)
}

/// Whether the member is the owner and `leaving` is its last active device.
fn last_owner_device(db: &Connection, member: Id, leaving: Id) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM members WHERE id=?1 AND role='owner')
         AND NOT EXISTS(SELECT 1 FROM devices WHERE member_id=?1 AND id!=?2 AND NOT revoked)",
        params![member, leaving],
        |r| r.get(0),
    )?)
}

/// A current acceptance by one of the successor's active devices of
/// ownership at this revision.
fn accepted(db: &Connection, group: Id, successor: Id, raw: &[u8], now: u64) -> Result<bool> {
    let current = revision(db)?;
    let mut q = db.prepare(
        "SELECT d.pub FROM devices d JOIN members m ON m.id=d.member_id
         WHERE m.id=? AND m.active AND NOT d.revoked",
    )?;
    let keys = q
        .query_map([successor], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(keys.iter().any(|k| {
        PublicKey::from_sec1(k)
            .ok()
            .and_then(|k| Acceptance::verify(raw, k).ok())
            .is_some_and(|a| {
                a.group == group
                    && a.successor == successor
                    && a.revision == current
                    && now < a.expires
                    && a.expires <= now.saturating_add(300_000)
            })
    }))
}

impl Service {
    /// `Login::RevokeStatement{statement, handoff, check, plan}`.
    pub fn revoke_statement(&self, proof: &Proof, now: u64) -> Result<Revoked> {
        let Login::RevokeStatement(r) = proof.login() else {
            return Err(Denied.into());
        };
        let group = proof.group().ok_or(Denied)?;
        let claimed = RevokeStatement::claimed(&r.statement).map_err(|_| Denied)?;
        if claimed.group != group {
            return Err(Denied.into());
        }
        self.with_remote(group, |db| {
            let tx = db.transaction_with_behavior(Immediate)?;
            let row: Option<(Id, Vec<u8>, bool, String)> = tx
                .query_row(
                    "SELECT d.member_id,d.pub,d.revoked,m.role FROM devices d
                     JOIN members m ON m.id=d.member_id WHERE d.id=?",
                    [claimed.device],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let (member, key, revoked, role) = row.ok_or(Denied)?;
            let key = PublicKey::from_sec1(&key).map_err(|_| crate::Error::Invalid)?;
            // The statement must be that device's own, for its own member.
            if RevokeStatement::verify(&r.statement, key).ok() != Some(claimed.clone())
                || claimed.member != member
            {
                return Err(Denied.into());
            }
            let device = claimed.device;
            if revoked {
                return Ok(Revoked::Revoked {
                    member,
                    device,
                    key,
                });
            }
            let owner = role == "owner";
            let stranded = stranded(&tx, member, device)?;
            if r.check {
                // Evaluate the state after the plan; change nothing.
                let ready = match &r.plan {
                    // The owner's last device is never revoked, handoff or not.
                    Plan::None => {
                        !last_owner_device(&tx, member, device)?
                            && (!r.handoff || stranded.is_empty())
                    }
                    Plan::Transfer {
                        successor,
                        acceptance,
                    } => {
                        if !owner || *successor == member {
                            return Err(Denied.into());
                        }
                        if !accepted(&tx, group, *successor, acceptance, now)? {
                            return Err(Denied.into());
                        }
                        !r.handoff || stranded.is_empty()
                    }
                    Plan::Delete => {
                        if !owner {
                            return Err(Denied.into());
                        }
                        true
                    }
                };
                return Ok(if ready {
                    Revoked::Ready
                } else {
                    Revoked::HandoffNeeded(stranded)
                });
            }
            // The plan's transfer or deletion runs as its own command first;
            // the revocation itself carries no other plan.
            if r.plan != Plan::None {
                return Err(Denied.into());
            }
            if r.handoff && (!stranded.is_empty() || last_owner_device(&tx, member, device)?) {
                return Ok(Revoked::HandoffNeeded(stranded));
            }
            revoke_device(&tx, device)?;
            tx.commit()?;
            Ok(Revoked::Revoked {
                member,
                device,
                key,
            })
        })
    }
}
