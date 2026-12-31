use super::ManagedGrant;
use crate::{apply::new_key, random_id, Connection, Error, Id, Principal, Result};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use spaces_core::Error::Denied;

fn table_exists(db: &Connection, name: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)",
        [name],
        |r| r.get(0),
    )?)
}

fn has_column(db: &Connection, table: &str, column: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name=?2)",
        params![table, column],
        |r| r.get(0),
    )?)
}

/// Idempotently add managed device binding columns and audit/revocation tables.
/// Never touches standalone databases (call only on managed Space files).
pub(crate) fn ensure_managed_binding(db: &Connection) -> Result<()> {
    if !has_column(db, "devices", "endpoint_ref")? {
        db.execute_batch(
            "ALTER TABLE devices ADD COLUMN endpoint_ref BLOB CHECK(endpoint_ref IS NULL OR length(endpoint_ref)=32);",
        )?;
    }
    if !has_column(db, "devices", "source")? {
        db.execute_batch(
            "ALTER TABLE devices ADD COLUMN source TEXT CHECK(source IS NULL OR source IN ('init','invite','account','approval','legacy'));",
        )?;
    }
    if !has_column(db, "devices", "added_at")? {
        db.execute_batch(
            "ALTER TABLE devices ADD COLUMN added_at INTEGER CHECK(added_at IS NULL OR added_at>=0);",
        )?;
    }
    db.execute_batch(
        "CREATE INDEX IF NOT EXISTS devices_by_endpoint_ref ON devices(endpoint_ref) WHERE endpoint_ref IS NOT NULL;
         CREATE TABLE IF NOT EXISTS revoked_endpoints(
             endpoint_ref BLOB PRIMARY KEY CHECK(length(endpoint_ref)=32),
             revoked_at INTEGER NOT NULL CHECK(revoked_at>=0)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS pending_endpoint_refs(
             pending BLOB PRIMARY KEY CHECK(length(pending)=16),
             endpoint_ref BLOB NOT NULL CHECK(length(endpoint_ref)=32)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS enrollment_log(
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             event TEXT NOT NULL CHECK(event IN ('init','invite','bind','backfill','revoke_device','revoke_endpoint','cancel_pending')),
             device_id BLOB CHECK(device_id IS NULL OR length(device_id)=16),
             member_id BLOB CHECK(member_id IS NULL OR length(member_id)=16),
             endpoint_ref BLOB CHECK(endpoint_ref IS NULL OR length(endpoint_ref)=32),
             source TEXT,
             created_at INTEGER NOT NULL CHECK(created_at>=0)
         ) STRICT;",
    )?;
    if table_exists(db, "person_refs")? {
        db.execute(
            "DELETE FROM person_refs WHERE member_id IN (SELECT id FROM members WHERE NOT active)",
            [],
        )?;
        let has_dups: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM person_refs p JOIN members m ON m.id=p.member_id
             WHERE m.active GROUP BY p.person_ref HAVING count(*) > 1)",
            [],
            |r| r.get(0),
        )?;
        if !has_dups {
            db.execute_batch(
                "CREATE UNIQUE INDEX IF NOT EXISTS person_refs_unique ON person_refs(person_ref);",
            )?;
        }
    }
    Ok(())
}

pub(crate) fn is_endpoint_revoked(db: &Connection, endpoint_ref: &[u8; 32]) -> Result<bool> {
    if !table_exists(db, "revoked_endpoints")? {
        return Ok(false);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM revoked_endpoints WHERE endpoint_ref=?)",
        [endpoint_ref],
        |r| r.get(0),
    )?)
}

pub(crate) fn log_enrollment(
    db: &Connection,
    event: &str,
    device_id: Option<Id>,
    member_id: Option<Id>,
    endpoint_ref: Option<[u8; 32]>,
    source: Option<&str>,
    now_ms: u64,
) -> Result<()> {
    let ts = i64::try_from(now_ms).unwrap_or(0).max(0);
    db.execute(
        "INSERT INTO enrollment_log(event,device_id,member_id,endpoint_ref,source,created_at) VALUES(?,?,?,?,?,?)",
        params![event, device_id, member_id, endpoint_ref, source, ts],
    )?;
    Ok(())
}

/// Append a `revoke_device` audit entry when the managed `enrollment_log`
/// table exists. Leaves standalone (private) databases untouched.
pub(crate) fn record_device_revoked(db: &Connection, device_id: Id) -> Result<()> {
    if !table_exists(db, "enrollment_log")? {
        return Ok(());
    }
    let (member_id, endpoint_ref): (Id, Option<[u8; 32]>) = db.query_row(
        "SELECT member_id, endpoint_ref FROM devices WHERE id=?",
        [device_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    log_enrollment(
        db,
        "revoke_device",
        Some(device_id),
        Some(member_id),
        endpoint_ref,
        None,
        super::owner::now_ms(),
    )
}

pub(crate) fn record_init_endpoint(
    db: &Connection,
    member_id: Id,
    actor_pub: &[u8],
    endpoint_ref: [u8; 32],
    now_ms: u64,
) -> Result<()> {
    ensure_managed_binding(db)?;
    if is_endpoint_revoked(db, &endpoint_ref)? {
        return Err(Denied.into());
    }
    let device_id: Id = db.query_row("SELECT id FROM devices WHERE pub=?", [actor_pub], |r| {
        r.get(0)
    })?;
    let ts = i64::try_from(now_ms).unwrap_or(0).max(0);
    db.execute(
        "UPDATE devices SET endpoint_ref=?, source='init', added_at=? WHERE id=?",
        params![endpoint_ref, ts, device_id],
    )?;
    log_enrollment(
        db,
        "init",
        Some(device_id),
        Some(member_id),
        Some(endpoint_ref),
        Some("init"),
        now_ms,
    )?;
    Ok(())
}

pub(crate) fn record_pending_endpoint(
    db: &Connection,
    pending_id: Id,
    endpoint_ref: [u8; 32],
) -> Result<()> {
    ensure_managed_binding(db)?;
    if is_endpoint_revoked(db, &endpoint_ref)? {
        return Err(Denied.into());
    }
    db.execute(
        "INSERT OR REPLACE INTO pending_endpoint_refs(pending,endpoint_ref) VALUES(?,?)",
        params![pending_id, endpoint_ref],
    )?;
    Ok(())
}

pub(crate) fn prune_pending_endpoints(db: &Connection) -> Result<()> {
    if table_exists(db, "pending_endpoint_refs")? {
        db.execute(
            "DELETE FROM pending_endpoint_refs WHERE pending NOT IN (SELECT id FROM pending)",
            [],
        )?;
    }
    Ok(())
}

/// On approval of a managed join request, move its `endpoint_ref` onto the
/// newly created device row, refusing revoked or already-bound endpoints.
pub(crate) fn record_invite_endpoint(
    db: &Connection,
    pending_id: Id,
    member_id: Id,
    device_id: Id,
    now_ms: u64,
) -> Result<()> {
    if !table_exists(db, "pending_endpoint_refs")? {
        return Ok(());
    }
    let endpoint_ref: Option<[u8; 32]> = db
        .query_row(
            "SELECT endpoint_ref FROM pending_endpoint_refs WHERE pending=?",
            [pending_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(endpoint_ref) = endpoint_ref else {
        return Ok(());
    };
    ensure_managed_binding(db)?;
    if is_endpoint_revoked(db, &endpoint_ref)? {
        return Err(Denied.into());
    }
    // Refuse only if another *active* device currently holds this endpoint_ref.
    // A previously removed member re-invited by a moderator may rejoin from the
    // same linked endpoint (unlinked endpoints are still refused above).
    let already_bound: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM devices d JOIN members m ON m.id=d.member_id
         WHERE d.endpoint_ref=? AND d.id!=? AND m.active AND NOT d.revoked)",
        params![endpoint_ref, device_id],
        |r| r.get(0),
    )?;
    if already_bound {
        return Err(Denied.into());
    }
    let ts = i64::try_from(now_ms).unwrap_or(0).max(0);
    db.execute(
        "UPDATE devices SET endpoint_ref=?, source='invite', added_at=? WHERE id=?",
        params![endpoint_ref, ts, device_id],
    )?;
    db.execute(
        "DELETE FROM pending_endpoint_refs WHERE pending=?",
        [pending_id],
    )?;
    log_enrollment(
        db,
        "invite",
        Some(device_id),
        Some(member_id),
        Some(endpoint_ref),
        Some("invite"),
        now_ms,
    )?;
    Ok(())
}

/// Outcome of durable endpoint revocation across one hosted Space.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RevokeEndpointOutcome {
    pub revoked_devices: u64,
    pub already_revoked: u64,
    pub canceled_requests: u64,
    pub disabled_bots: u64,
    /// Active unrevoked devices with `endpoint_ref IS NULL`. Reported distinctly
    /// so the caller never treats an unmapped offline legacy device as revoked.
    pub unmapped_legacy_devices: u64,
    /// True only when the Space is durably recorded as retired/purged.
    pub purged: bool,
}

/// Durably revoke `endpoint_ref` in one managed Space in a single `IMMEDIATE`
/// transaction: record `revoked_endpoints`, revoke matching devices (including
/// the owner's last device), disable orphan runner bots, drop device-add
/// requests, drop their private seal keys (a new private epoch for each
/// conversation their member reads), cancel pending join requests for that
/// endpoint, and append `enrollment_log` rows.
pub(crate) fn revoke_endpoint_in(
    store: &super::ManagedStore,
    held: &crate::opened::Held<'_>,
    space_id: Id,
    endpoint_ref: [u8; 32],
    now_ms: u64,
) -> Result<RevokeEndpointOutcome> {
    let retired: bool = store.catalog().query_row(
        "SELECT EXISTS(SELECT 1 FROM retired WHERE space_id=?)",
        [space_id],
        |r| r.get(0),
    )?;
    if retired {
        return Ok(RevokeEndpointOutcome {
            purged: true,
            ..Default::default()
        });
    }
    let receipt = store.assignment(space_id)?.ok_or(Error::Invalid)?;
    store.with_held(held, receipt, |db| {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_managed_binding(&tx)?;
        let ts = i64::try_from(now_ms).unwrap_or(0).max(0);
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO revoked_endpoints(endpoint_ref,revoked_at) VALUES(?,?)",
            params![endpoint_ref, ts],
        )?;

        let already_revoked: i64 = tx.query_row(
            "SELECT count(*) FROM devices WHERE endpoint_ref=? AND revoked=1",
            [endpoint_ref],
            |r| r.get(0),
        )?;

        let to_revoke: Vec<(Id, Id)> = tx
            .prepare("SELECT id, member_id FROM devices WHERE endpoint_ref=? AND NOT revoked")?
            .query_map([endpoint_ref], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        for &(dev_id, member_id) in &to_revoke {
            tx.execute("UPDATE devices SET revoked=1 WHERE id=?", [dev_id])?;
            crate::devices::drop_requests_of(&tx, dev_id)?;
            // As a device revoke does: its seal key goes, and each private
            // conversation its member reads moves to a new epoch without it.
            crate::private::forget_device(&tx, dev_id)?;
            crate::channel_prefs::forget_signer(&tx, "id=?", dev_id)?;
            log_enrollment(
                &tx,
                "revoke_endpoint",
                Some(dev_id),
                Some(member_id),
                Some(endpoint_ref),
                None,
                now_ms,
            )?;
        }
        if to_revoke.is_empty() && inserted == 1 {
            log_enrollment(
                &tx,
                "revoke_endpoint",
                None,
                None,
                Some(endpoint_ref),
                None,
                now_ms,
            )?;
        }

        let bots_before: i64 =
            tx.query_row("SELECT count(*) FROM bots WHERE enabled=1", [], |r| {
                r.get(0)
            })?;
        crate::apply::disable_orphans(&tx)?;
        let bots_after: i64 =
            tx.query_row("SELECT count(*) FROM bots WHERE enabled=1", [], |r| {
                r.get(0)
            })?;
        let disabled_bots = bots_before.saturating_sub(bots_after) as u64;
        // A revoked device no longer runs its bots, which no longer read
        // their channels: as a device revoke does, the Group takes a new
        // revision, so nothing checked against the old readers commits. So
        // does a bot disabled here that an earlier revoke left running.
        if !to_revoke.is_empty() || disabled_bots > 0 {
            crate::account::bump(&tx)?;
        }

        // Cancel any pending join requests tied to this endpoint in the same tx.
        let pending_ids: Vec<Id> = tx
            .prepare("SELECT pending FROM pending_endpoint_refs WHERE endpoint_ref=?")?
            .query_map([endpoint_ref], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let has_pending_persons = table_exists(&tx, "pending_person_refs")?;
        for &pending_id in &pending_ids {
            tx.execute(
                "UPDATE pending SET denied=1, display='' WHERE id=?",
                [pending_id],
            )?;
            tx.execute(
                "DELETE FROM pending_endpoint_refs WHERE pending=?",
                [pending_id],
            )?;
            if has_pending_persons {
                tx.execute(
                    "DELETE FROM pending_person_refs WHERE pending=?",
                    [pending_id],
                )?;
            }
            log_enrollment(
                &tx,
                "cancel_pending",
                None,
                None,
                Some(endpoint_ref),
                None,
                now_ms,
            )?;
        }

        let unmapped_legacy_devices: i64 = tx.query_row(
            "SELECT count(*) FROM devices d JOIN members m ON m.id=d.member_id
         WHERE m.active AND NOT d.revoked AND d.endpoint_ref IS NULL",
            [],
            |r| r.get(0),
        )?;

        tx.commit()?;
        Ok(RevokeEndpointOutcome {
            revoked_devices: to_revoke.len() as u64,
            already_revoked: already_revoked.max(0) as u64,
            canceled_requests: pending_ids.len() as u64,
            disabled_bots,
            unmapped_legacy_devices: unmapped_legacy_devices.max(0) as u64,
            purged: false,
        })
    })
}

/// A device row found by key: member, device, role, member active, device
/// revoked, and its endpoint reference.
type KnownDevice = (Id, Id, String, bool, bool, Option<[u8; 32]>);

/// Authorize a managed `open` session, atomically backfilling legacy `NULL`
/// `endpoint_ref` rows and (when `bind` is true, as on `open`) binding a
/// fresh device key to the single active member owning `grant.person_ref`.
///
/// Revoked device keys are refused without binding so the caller can still
/// check `departed(grant)` for a departure receipt.
pub(crate) fn open_or_bind_tx(
    db: &mut Connection,
    grant: ManagedGrant,
    bind: bool,
    now_ms: u64,
) -> Result<Principal> {
    let key = grant.device.as_bytes().as_slice();
    let has_col = has_column(db, "devices", "endpoint_ref")?;

    // Fast check: is the endpoint already durably revoked?
    if is_endpoint_revoked(db, &grant.endpoint_ref)? {
        return Err(Denied.into());
    }

    // Look up existing device row (active or revoked).
    let existing: Option<KnownDevice> = if has_col {
        db.query_row(
            "SELECT m.id, d.id, m.role, m.active, d.revoked, d.endpoint_ref
             FROM devices d JOIN members m ON m.id=d.member_id
             WHERE d.pub=?",
            [key],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .optional()?
    } else {
        db.query_row(
            "SELECT m.id, d.id, m.role, m.active, d.revoked
             FROM devices d JOIN members m ON m.id=d.member_id
             WHERE d.pub=?",
            [key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, None)),
        )
        .optional()?
    };

    if let Some((member_id, device_id, role, active, revoked, saved_ep)) = existing {
        if revoked || !active {
            return Err(Denied.into());
        }
        match saved_ep {
            Some(ep) if ep == grant.endpoint_ref => {
                return Ok(Principal::Person {
                    id: member_id,
                    device: device_id,
                    role,
                });
            }
            Some(_) => return Err(Denied.into()),
            None => {
                // Legacy row without endpoint_ref: backfill atomically on open.
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                grant.current()?;
                ensure_managed_binding(&tx)?;
                if is_endpoint_revoked(&tx, &grant.endpoint_ref)? {
                    return Err(Denied.into());
                }
                let bound_elsewhere: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM devices WHERE endpoint_ref=? AND id!=?)",
                    params![grant.endpoint_ref, device_id],
                    |r| r.get(0),
                )?;
                if bound_elsewhere {
                    return Err(Denied.into());
                }
                let ts = i64::try_from(now_ms).unwrap_or(0).max(0);
                let updated = tx.execute(
                    "UPDATE devices SET endpoint_ref=?, source=COALESCE(source,'legacy'), added_at=COALESCE(added_at,?)
                     WHERE id=? AND NOT revoked AND endpoint_ref IS NULL",
                    params![grant.endpoint_ref, ts, device_id],
                )?;
                if updated != 1 {
                    // Concurrent backfill or revocation: verify it now matches.
                    let current: Option<(bool, Option<[u8; 32]>)> = tx
                        .query_row(
                            "SELECT revoked, endpoint_ref FROM devices WHERE id=?",
                            [device_id],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .optional()?;
                    if current != Some((false, Some(grant.endpoint_ref))) {
                        return Err(Denied.into());
                    }
                } else {
                    log_enrollment(
                        &tx,
                        "backfill",
                        Some(device_id),
                        Some(member_id),
                        Some(grant.endpoint_ref),
                        Some("legacy"),
                        now_ms,
                    )?;
                }
                grant.current()?;
                tx.commit()?;
                return Ok(Principal::Person {
                    id: member_id,
                    device: device_id,
                    role,
                });
            }
        }
    }

    // Unknown device key: only `open` binds it; per-request rechecks refuse.
    if !bind {
        return Err(Denied.into());
    }

    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    grant.current()?;
    ensure_managed_binding(&tx)?;
    if is_endpoint_revoked(&tx, &grant.endpoint_ref)? {
        return Err(Denied.into());
    }
    // Never bind a bot key or an already-present device key.
    new_key(&tx, grant.device)?;
    // Refuse if ANY row (active OR revoked) already holds this endpoint_ref.
    // Reinstalling on the same linked endpoint is refused; relinking assigns a new endpoint_ref.
    let endpoint_used: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM devices WHERE endpoint_ref=?)",
        [grant.endpoint_ref],
        |r| r.get(0),
    )?;
    if endpoint_used {
        return Err(Denied.into());
    }
    // Require exactly one active member for this person_ref (pause on ambiguous duplicates).
    let active_members: Vec<(Id, String)> = tx
        .prepare(
            "SELECT m.id, m.role FROM person_refs p JOIN members m ON m.id=p.member_id
             WHERE p.person_ref=? AND m.active",
        )?
        .query_map([grant.person_ref], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if active_members.len() != 1 {
        return Err(Denied.into());
    }
    let (member_id, role) = active_members.into_iter().next().unwrap();
    let device_id = random_id()?;
    let ts = i64::try_from(now_ms).unwrap_or(0).max(0);
    // Exempt from max_bytes/read_only and never bumps space.revision.
    tx.execute(
        "INSERT INTO devices(id,member_id,pub,revoked,endpoint_ref,source,added_at) VALUES(?,?,?,0,?,'account',?)",
        params![device_id, member_id, key, grant.endpoint_ref, ts],
    )?;
    log_enrollment(
        &tx,
        "bind",
        Some(device_id),
        Some(member_id),
        Some(grant.endpoint_ref),
        Some("account"),
        now_ms,
    )?;
    grant.current()?;
    tx.commit()?;
    Ok(Principal::Person {
        id: member_id,
        device: device_id,
        role,
    })
}
