//! F3 freshness (§4): a registered device is fresh until `not after` plus
//! the grace of the newest accepted list naming it.
use super::{
    list::{self, Order},
    AccountVerifier, Endpoint,
};
use crate::{Connection, Id, Result};
use rusqlite::{params, OptionalExtension};
use spaces_core::Error::*;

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

/// Apply `list` for the registered, active `device` of `member`: it must
/// verify under the pinned chain, pass the order rule and name the device as
/// a computer. On success the list is kept and the device's `fresh until`
/// follows it. Otherwise nothing changes.
pub(crate) fn renew(
    db: &Connection,
    verifier: &dyn AccountVerifier,
    member: Id,
    device: Id,
    list: &[u8],
    chain: &[Vec<u8>],
    now: u64,
) -> Result<()> {
    super::ensure(db)?;
    let endpoint: Option<Option<Endpoint>> = db
        .query_row(
            "SELECT a.endpoint FROM account_devices a JOIN devices d ON d.id=a.device
             JOIN members m ON m.id=d.member_id
             WHERE a.device=? AND a.member=? AND NOT a.removed AND NOT d.revoked AND m.active",
            params![device, member],
            |r| r.get(0),
        )
        .optional()?;
    let Some(Some(endpoint)) = endpoint else {
        return Err(Denied.into());
    };
    let stored = list::stored(db, member)?;
    let presented = list::present(verifier, stored.as_ref(), list, chain, now).ok_or(Denied)?;
    if presented.order != Order::Accepted || !presented.list.names(&endpoint) {
        return Err(Denied.into());
    }
    list::keep(db, member, &presented)?;
    db.execute(
        "UPDATE account_devices SET fresh_until=? WHERE device=?",
        params![list::fresh_until(presented.list.not_after)?, device],
    )?;
    Ok(())
}
