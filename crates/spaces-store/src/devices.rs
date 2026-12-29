//! A member adds a device: the new key applies, and another active device
//! of the same member approves. Requests are short-lived and never grant
//! access on their own.
use crate::{
    apply::new_key, exchange::RemoteSession, Connection, Error, Id, Principal, Result, Service,
    Session,
};
use rusqlite::{params, OptionalExtension, TransactionBehavior::Immediate};
use spaces_core::{
    wire::{DeviceRequest, Login, Proof},
    Error::*,
    PublicKey,
};

/// A request is open for ten minutes.
pub const REQUEST_LIFETIME: u64 = 600_000;
/// Devices listed for one member, including revoked ones.
pub const MAX_LISTED: u64 = 64;
/// Open requests in one `device.list` reply. A client that declares
/// `device-request-pages` pages through all of them by ID. An older client
/// has no cursor for them and gets the member's newest: older ones show as
/// newer ones are approved or expire, within ten minutes.
pub const LISTED_REQUESTS: u64 = spaces_core::wire::DEVICE_REQUEST_PAGE;

/// One of the caller's own devices.
#[derive(Clone, Debug, PartialEq)]
pub struct Device {
    pub id: Id,
    pub revoked: bool,
    pub current: bool,
    pub added_at: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Devices {
    pub devices: Vec<Device>,
    pub requests: Vec<DeviceRequest>,
    /// Pass as `after` for the next page of the same kind.
    pub next: Option<Id>,
    /// Pass as `requests_after` for the next page of requests, when paged.
    pub requests_next: Option<Id>,
}

fn integer(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| Limit.into())
}

// Created lazily so existing v2 Groups need no migration.
pub(crate) fn ensure_table(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS device_requests (
            id BLOB PRIMARY KEY CHECK(length(id)=16),
            member BLOB NOT NULL REFERENCES members(id),
            applicant BLOB NOT NULL UNIQUE CHECK(length(applicant)=65),
            expires INTEGER NOT NULL CHECK(expires>0)
         ) STRICT;
         CREATE INDEX IF NOT EXISTS device_requests_by_member ON device_requests(member,id);
         CREATE INDEX IF NOT EXISTS device_requests_by_expiry ON device_requests(expires);",
    )?;
    Ok(())
}

/// Drop expired requests, requests of inactive members and keys already bound.
fn tracked(db: &Connection) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='device_requests')",
        [],
        |r| r.get(0),
    )?)
}

/// Open requests of one member: `None` for an older client's newest, else a
/// page by ID, `Some(true)` for a next page. A next page is its own
/// statement, so it starts at its cursor.
pub(crate) fn requests_sql(paged: Option<bool>) -> String {
    let unbound = "NOT EXISTS(SELECT 1 FROM devices WHERE pub=r.applicant)
         AND NOT EXISTS(SELECT 1 FROM bots WHERE pub=r.applicant)";
    match paged {
        Some(true) => format!(
            "SELECT id,applicant,expires FROM device_requests r WHERE member=?1
             AND id>?3 AND {unbound} ORDER BY id LIMIT ?2"
        ),
        Some(false) => format!(
            "SELECT id,applicant,expires FROM device_requests r WHERE member=?1
             AND {unbound} ORDER BY id LIMIT ?2"
        ),
        None => format!(
            "SELECT id,applicant,expires FROM (SELECT * FROM device_requests r
             WHERE member=?1 AND {unbound} ORDER BY expires DESC,id LIMIT ?2) ORDER BY id"
        ),
    }
}

/// What a request or a listing cleans up: expired requests, by the expiry
/// index. Requests of a member who left, or of a key bound since, go at the
/// commands that do that ([`prune`]); listings skip them until then.
fn prune_expired(db: &Connection, now: u64) -> Result<()> {
    if tracked(db)? {
        db.execute(
            "DELETE FROM device_requests WHERE expires<=?",
            [integer(now)?],
        )?;
    }
    Ok(())
}

pub(crate) fn prune(db: &Connection, now: u64) -> Result<()> {
    if tracked(db)? {
        db.execute(
            "DELETE FROM device_requests WHERE expires<=?1
             OR member NOT IN (SELECT id FROM members WHERE active)
             OR applicant IN (SELECT pub FROM devices) OR applicant IN (SELECT pub FROM bots)",
            [integer(now)?],
        )?;
    }
    Ok(())
}

/// Drop open requests for the member that owns `device`.
pub(crate) fn drop_requests_of(db: &Connection, device: Id) -> Result<()> {
    if tracked(db)? {
        db.execute(
            "DELETE FROM device_requests WHERE member=(SELECT member_id FROM devices WHERE id=?)",
            [device],
        )?;
    }
    Ok(())
}

/// Bind an approved key to the approver's own member. Returns the new device ID.
pub(crate) fn approve(
    db: &Connection,
    member: Id,
    request: Id,
    applicant: PublicKey,
    now: u64,
) -> Result<Id> {
    ensure_table(db)?;
    // An expired request is not found. The key is checked as unbound below,
    // and the command removes its other requests once bound.
    prune_expired(db, now)?;
    let key = applicant.as_bytes().as_slice();
    let found: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM device_requests WHERE id=? AND applicant=? AND member=?)",
        params![request, key, member],
        |r| r.get(0),
    )?;
    if !found {
        return Err(Denied.into());
    }
    new_key(db, applicant)?;
    let device = crate::random_id()?;
    db.execute(
        "INSERT INTO devices(id,member_id,pub) VALUES(?,?,?)",
        params![device, member, key],
    )?;
    db.execute("DELETE FROM device_requests WHERE id=?", [request])?;
    Ok(device)
}

impl Service {
    /// Record a new key's request to join an active member. Never opens a session.
    pub fn request_device(&self, proof: &Proof, now: u64) -> Result<DeviceRequest> {
        let Login::AddDevice { member } = proof.login() else {
            return Err(Denied.into());
        };
        self.with_remote(proof.group().ok_or(Denied)?, |db| {
            let tx = db.transaction_with_behavior(Immediate)?;
            ensure_table(&tx)?;
            prune_expired(&tx, now)?;
            let applicant = proof.actor();
            // Revoked keys stay bound to their old device, so they can never reapply.
            new_key(&tx, applicant)?;
            let active: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM members m JOIN devices d ON d.member_id=m.id
             WHERE m.id=? AND m.active AND NOT d.revoked)",
                [member],
                |r| r.get(0),
            )?;
            if !active {
                return Err(Denied.into());
            }
            let key = applicant.as_bytes().as_slice();
            let existing = tx
                .query_row(
                    "SELECT id,member,expires FROM device_requests WHERE applicant=?",
                    [key],
                    |r| Ok((r.get::<_, Id>(0)?, r.get::<_, Id>(1)?, r.get::<_, i64>(2)?)),
                )
                .optional()?;
            let (id, expires) = match existing {
                Some((id, owner, expires)) if owner == *member => (id, expires),
                Some(_) => return Err(Denied.into()),
                None => {
                    let id = crate::random_id()?;
                    let expires = integer(now.checked_add(REQUEST_LIFETIME).ok_or(Limit)?)?;
                    tx.execute(
                        "INSERT INTO device_requests VALUES(?,?,?,?)",
                        params![id, member, key, expires],
                    )?;
                    (id, expires)
                }
            };
            tx.commit()?;
            Ok(DeviceRequest {
                id,
                applicant,
                expires: u64::try_from(expires).map_err(|_| Error::Invalid)?,
            })
        })
    }
}

impl Session<'_> {
    /// One page of the caller's own active (or revoked) devices after `after`,
    /// ordered by ID, and the newest open requests to join its member.
    pub fn devices(&self, now: u64, after: Option<Id>, revoked: bool) -> Result<Devices> {
        self.devices_with(now, after, revoked, None)
    }

    /// [`Self::devices`]. With `requests` set, the requests are a page by
    /// ID after its cursor instead, and `requests_next` names the next one.
    pub fn devices_with(
        &self,
        now: u64,
        after: Option<Id>,
        revoked: bool,
        requests: Option<Option<Id>>,
    ) -> Result<Devices> {
        self.transaction(Immediate, |db, actor| {
            let Principal::Person { id, device, .. } = actor else {
                return Err(Denied.into());
            };
            // A read never adds the table to an older file.
            prune_expired(db, now)?;
            let has_added: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('devices') WHERE name='added_at')",
                [],
                |r| r.get(0),
            )?;
            // Each next page is its own statement, starting at its cursor.
            let added = if has_added { "added_at" } else { "NULL" };
            let from = if after.is_some() { "AND id>?4" } else { "" };
            let mut query = db.prepare(&format!(
                "SELECT id,revoked,{added} FROM devices WHERE member_id=?1 AND revoked=?2
                 {from} ORDER BY id LIMIT ?3"
            ))?;
            let take = integer(MAX_LISTED + 1)?;
            let args: Vec<rusqlite::types::Value> = [
                Some(id.to_vec().into()),
                Some(revoked.into()),
                Some(take.into()),
                after.map(|a| a.to_vec().into()),
            ]
            .into_iter()
            .flatten()
            .collect();
            let mut devices: Vec<Device> = query
                .query_map(rusqlite::params_from_iter(args), |r| {
                    let row: Id = r.get(0)?;
                    let added_at: Option<i64> = r.get(2)?;
                    Ok(Device {
                        id: row,
                        revoked: r.get(1)?,
                        current: row == device,
                        added_at: added_at.and_then(|v| u64::try_from(v).ok()),
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
            let next = if devices.len() as u64 > MAX_LISTED {
                devices.truncate(MAX_LISTED as usize);
                devices.last().map(|d| d.id)
            } else {
                None
            };
            let paged = requests;
            let mut requests = Vec::new();
            if !tracked(db)? {
                return Ok(Devices {
                    devices,
                    requests,
                    next,
                    requests_next: None,
                });
            }
            let take = integer(LISTED_REQUESTS + u64::from(paged.is_some()))?;
            let mut query = db.prepare(&requests_sql(paged.map(|p| p.is_some())))?;
            let mut rows = match paged.flatten() {
                Some(after) => query.query(params![id, take, after])?,
                None => query.query(params![id, take])?,
            };
            while let Some(row) = rows.next()? {
                requests.push(DeviceRequest {
                    id: row.get(0)?,
                    applicant: PublicKey::from_sec1(&row.get::<_, Vec<u8>>(1)?)
                        .map_err(|_| Error::Invalid)?,
                    expires: u64::try_from(row.get::<_, i64>(2)?).map_err(|_| Error::Invalid)?,
                });
            }
            let requests_next = if requests.len() as u64 > LISTED_REQUESTS {
                requests.truncate(LISTED_REQUESTS as usize);
                requests.last().map(|r| r.id)
            } else {
                None
            };
            Ok(Devices {
                devices,
                requests,
                next,
                requests_next,
            })
        })
    }
}

impl Session<'_> {
    /// The member and public key of device `id`, revoked or not, for the
    /// server's private gate after it applied a revocation. `None` for a
    /// device this Group never had.
    pub fn device_key(&self, id: Id) -> Result<Option<(Id, PublicKey)>> {
        self.transaction(rusqlite::TransactionBehavior::Deferred, |db, _| {
            let row: Option<(Id, Vec<u8>)> = db
                .query_row("SELECT member_id,pub FROM devices WHERE id=?", [id], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?;
            row.map(|(member, key)| {
                Ok((
                    member,
                    PublicKey::from_sec1(&key).map_err(|_| Error::Invalid)?,
                ))
            })
            .transpose()
        })
    }
}

impl RemoteSession<'_> {
    pub fn devices(&self, now: u64, after: Option<Id>, revoked: bool) -> Result<Devices> {
        self.0.devices(now, after, revoked)
    }

    /// See [`Session::devices_with`].
    pub fn devices_with(
        &self,
        now: u64,
        after: Option<Id>,
        revoked: bool,
        requests: Option<Option<Id>>,
    ) -> Result<Devices> {
        self.0.devices_with(now, after, revoked, requests)
    }

    /// See [`Session::device_key`].
    pub fn device_key(&self, id: Id) -> Result<Option<(Id, PublicKey)>> {
        self.0.device_key(id)
    }
}

#[cfg(test)]
mod tests {
    use crate::{random_id, Service, SoftwareKey};
    use rusqlite::params;

    #[test]
    fn every_active_device_can_be_listed_past_one_page() {
        let root = tempfile::tempdir().unwrap();
        let owner = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let mut service = Service::open(root.path()).unwrap();
        let g = service.create(&owner, [1; 16], "Atlas", "Mina").unwrap();
        let db = service.database(g.group).unwrap();
        for n in 0..100u8 {
            let key = SoftwareKey::from_secret_bytes(&[n + 2; 32]).unwrap();
            db.execute(
                "INSERT INTO devices(id,member_id,pub,revoked) VALUES(?,?,?,?)",
                params![
                    random_id().unwrap(),
                    g.owner,
                    key.public_key().as_bytes().as_slice(),
                    n % 2
                ],
            )
            .unwrap();
        }
        drop(db);
        let session = service.session(g.group, &owner).unwrap();
        for revoked in [false, true] {
            let mut seen = Vec::new();
            let mut after = None;
            loop {
                let page = session.devices(0, after, revoked).unwrap();
                assert!(page.devices.len() <= super::MAX_LISTED as usize);
                assert!(page.devices.iter().all(|d| d.revoked == revoked));
                seen.extend(page.devices.iter().map(|d| d.id));
                match page.next {
                    Some(next) => after = Some(next),
                    None => break,
                }
            }
            seen.dedup();
            assert_eq!(seen.len(), if revoked { 50 } else { 51 });
        }
    }
}
