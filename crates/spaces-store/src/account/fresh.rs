//! F3 freshness (§4): a registered device is fresh until `not after` plus
//! the grace of the newest accepted list naming it.
use super::{
    list::{self, Order},
    AccountVerifier, Endpoint,
};
use crate::{Connection, Id, Result};
use rusqlite::{params, OptionalExtension};
use spaces_core::{Error::*, PublicKey};

/// Whether `device` is a registered account device that is fresh at `now`.
pub(crate) fn is_fresh(db: &Connection, device: Id, now: u64) -> Result<bool> {
    if !super::tracked(db)? {
        return Ok(false);
    }
    let until: Option<Option<i64>> = db
        .query_row(
            "SELECT fresh_until FROM account_devices WHERE device=?",
            [device],
            |r| r.get(0),
        )
        .optional()?;
    Ok(matches!(until, Some(Some(t)) if u64::try_from(t).is_ok_and(|t| now < t)))
}

/// Apply `list` for the registered, active `device` of `member` in
/// `group`: it must verify under the pinned chain and pass Net's order rule
/// through the stored checkpoint, and the device's binding must verify
/// against it (`verify_groups_device`: the list names that computer). On
/// success the list is kept, its checkpoint becomes the next one, and the
/// device's `fresh until` follows it. Otherwise nothing changes.
pub(crate) fn renew(
    db: &Connection,
    verifier: &dyn AccountVerifier,
    group: Id,
    (member, device, key): (Id, Id, PublicKey),
    list: &[u8],
    chain: &[Vec<u8>],
    now: u64,
) -> Result<()> {
    super::ensure(db)?;
    let row: Option<(Option<Vec<u8>>, Option<Endpoint>)> = db
        .query_row(
            "SELECT a.binding,a.endpoint FROM account_devices a JOIN devices d ON d.id=a.device
             JOIN members m ON m.id=d.member_id
             WHERE a.device=? AND a.member=? AND NOT a.removed AND NOT d.revoked AND m.active",
            params![device, member],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((Some(binding), known)) = row else {
        return Err(Denied.into());
    };
    let stored = list::stored(db, member)?;
    let presented = list::present(verifier, stored.as_ref(), list, chain, &binding, true, now)
        .map_err(|_| Denied)?;
    if presented.order != Order::Accepted {
        return Err(Denied.into());
    }
    let endpoint = verifier
        .groups_device(
            &binding,
            list,
            &presented.chain,
            presented.list.account,
            now,
            group,
            key,
        )
        .ok_or(Denied)?;
    // A device keeps the endpoint it was first bound to.
    if known.is_some_and(|k| k != endpoint) {
        return Err(Denied.into());
    }
    let was_suspended = suspended(db, device, now)?;
    list::keep(db, member, &presented)?;
    db.execute(
        "UPDATE account_devices SET fresh_until=?,endpoint=? WHERE device=?",
        params![
            list::fresh_until(presented.list.not_after)?,
            endpoint,
            device
        ],
    )?;
    // Back from suspension: the member's sealed devices changed, so its
    // private conversations move to a new epoch that includes it again.
    if was_suspended {
        crate::private::seal_devices_changed(db, member, device)?;
    }
    Ok(())
}

/// Whether `device` is a registered account device without access: past
/// its `fresh until` (suspended), or registered with a binding no list has
/// verified yet. Either way it opens no ordinary session, so it reads,
/// sends and issues nothing; `Login::AccountOpen` with a list that verifies
/// its binding is the only way in.
pub(crate) fn suspended(db: &Connection, device: Id, now: u64) -> Result<bool> {
    if !super::tracked(db)? {
        return Ok(false);
    }
    let until: Option<Option<i64>> = db
        .query_row(
            "SELECT fresh_until FROM account_devices WHERE device=?",
            [device],
            |r| r.get(0),
        )
        .optional()?;
    Ok(match until {
        None => false,
        Some(None) => true,
        Some(Some(t)) => u64::try_from(t).map_or(true, |t| now >= t),
    })
}

/// An SQL condition on `devices d` that leaves out suspended account
/// devices: no key record of a later private epoch is sealed to them.
pub(crate) fn unsuspended(db: &Connection, now: u64) -> Result<String> {
    if !super::tracked(db)? {
        return Ok(String::new());
    }
    Ok(format!(
        " AND d.id NOT IN (SELECT device FROM account_devices
           WHERE device IS NOT NULL AND (fresh_until IS NULL OR fresh_until<={}))",
        i64::try_from(now).map_err(|_| Limit)?
    ))
}

impl crate::Service {
    /// `Login::AccountOpen{list, chain}`: an account device opens with the
    /// newest Plus list naming it. In one transaction the device must be
    /// registered, not revoked and its member active, and the list is
    /// applied as by a refresh; the session opens only if the device is
    /// fresh now. A stale or foreign list opens nothing and changes nothing.
    pub fn account_open(
        &self,
        verifier: &dyn AccountVerifier,
        proof: &spaces_core::wire::Proof,
        now: u64,
    ) -> Result<crate::RemoteSession<'_>> {
        let spaces_core::wire::Login::AccountOpen(r) = proof.login() else {
            return Err(Denied.into());
        };
        // A list named by digest must be attached first (`Proof::attach_list`).
        if r.list_digest.is_some() {
            return Err(Denied.into());
        }
        let group = proof.group().ok_or(Denied)?;
        self.with_remote(group, |db| {
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let found: Option<(Id, Id)> = tx
                .query_row(
                    "SELECT d.member_id,d.id FROM devices d JOIN members m ON m.id=d.member_id
                     WHERE d.pub=? AND NOT d.revoked AND m.active",
                    [proof.actor().as_bytes().as_slice()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let (member, device) = found.ok_or(Denied)?;
            renew(
                &tx,
                verifier,
                group,
                (member, device, proof.actor()),
                &r.list,
                &r.chain,
                now,
            )?;
            if !is_fresh(&tx, device, now)? {
                return Err(Denied.into());
            }
            tx.commit()?;
            Ok(())
        })?;
        self.remote(proof)
    }
}

impl crate::Service {
    /// Why the device with `key` was refused a session in `group`, when it
    /// is one this Group knows: `Revoked` (revoked, or its member left) or
    /// `Suspended` (an account device without access now). `None` for any
    /// other key or reason. Reads only; the caller has already verified a
    /// proof by `key`.
    pub fn device_standing(
        &self,
        group: Id,
        key: PublicKey,
        now: u64,
    ) -> Result<Option<super::Refusal>> {
        self.with_remote(group, |db| {
            let row: Option<(Id, bool)> = db
                .query_row(
                    "SELECT d.id,d.revoked OR NOT m.active FROM devices d
                     JOIN members m ON m.id=d.member_id WHERE d.pub=?",
                    [key.as_bytes().as_slice()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            Ok(match row {
                None => None,
                Some((_, true)) => Some(super::Refusal::Revoked),
                Some((device, false)) => {
                    suspended(db, device, now)?.then_some(super::Refusal::Suspended)
                }
            })
        })
    }
}

impl crate::RemoteSession<'_> {
    /// This session's own device's `fresh until` (Unix ms), when it is an
    /// account device under F3.
    pub fn account_fresh_until(&self) -> Result<Option<u64>> {
        self.0
            .transaction(rusqlite::TransactionBehavior::Deferred, |db, actor| {
                let crate::Principal::Person { device, .. } = actor else {
                    return Ok(None);
                };
                if !super::tracked(db)? {
                    return Ok(None);
                }
                let until: Option<Option<i64>> = db
                    .query_row(
                        "SELECT fresh_until FROM account_devices WHERE device=?",
                        [device],
                        |r| r.get(0),
                    )
                    .optional()?;
                Ok(until.flatten().and_then(|t| u64::try_from(t).ok()))
            })
    }
}
