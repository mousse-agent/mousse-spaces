//! What each enrolled device says it reads in private conversations
//! (`docs/groups-wire-caps.md` 8.1): its signed abilities declaration, and
//! the effective abilities the server still counts.
//!
//! - A declaration is kept unchanged, as opaque bytes: the server layer
//!   checks the signature, member, seal key and counter before it gets here.
//!   One is taken only for the caller's own device, for the seal key that
//!   device enrolled, and only with a counter above the last one taken, so
//!   an older declaration replayed can never bring back a withdrawn name.
//! - The effective set starts as the declaration's names. A name is
//!   withdrawn when the device connects without declaring it
//!   ([`Session::private_withdraw`]); only a newer declaration restores it.
//! - A new seal key, a revoked device or a departed member drops the row:
//!   a declaration names one seal key.
//!
//! An epoch whose content needs abilities carries an epoch abilities record
//! ([`EpochMark`]), kept beside its key record: it is taken only when every
//! device the key record is sealed to has all of them in its effective set,
//! and a send into that epoch is refused (`readers_changed`) once any of
//! them no longer has.
//!
//! Recovery (8.3): in the transaction that shrinks a device's effective
//! abilities (a withdrawal, or a newer declaration with fewer names), every
//! conversation its member reads whose current epoch those abilities no
//! longer cover moves to a new epoch, so the next sender seals again. A new
//! seal key already moves them all. A device sealed to a capable epoch it
//! no longer reads gets `update_required` for a page with that epoch.
//!
//! The first declaration or epoch record raises the Group file's floor to
//! [`crate::version::FLOOR_S`], so no older build serves the file without
//! knowing the rows.
use crate::{bots::has_table, Connection, Id, Principal, Result, Session};
use rusqlite::{params, OptionalExtension, TransactionBehavior::*};
use spaces_core::Error::*;

/// A device's declaration and the names of it still effective, sorted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceAbilities {
    pub declaration: Vec<u8>,
    pub effective: Vec<String>,
}

/// An epoch's abilities record, checked by the server layer against its key
/// record: the signed bytes, and the abilities the epoch's content needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochMark {
    pub signed: Vec<u8>,
    pub required: Vec<String>,
}

/// Upper bound on one stored declaration, as on an enrollment proof.
const MAX_DECLARATION: usize = 4096;

const TABLE: &str = "private_device_abilities";

fn table(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS private_device_abilities (
            device BLOB PRIMARY KEY CHECK(length(device)=16),
            member BLOB NOT NULL CHECK(length(member)=16),
            declaration BLOB NOT NULL CHECK(length(declaration) BETWEEN 1 AND 4096),
            counter INTEGER NOT NULL CHECK(counter>=0),
            effective TEXT NOT NULL
         ) STRICT;",
    )?;
    Ok(())
}

/// Names as stored: joined by commas (an ability name has none).
fn join(names: &[String]) -> String {
    names.join(",")
}

fn split(stored: &str) -> Vec<String> {
    stored
        .split(',')
        .filter(|n| !n.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The stored abilities of `device`, if it declared any.
pub(crate) fn of(db: &Connection, device: Id) -> Result<Option<DeviceAbilities>> {
    if !has_table(db, TABLE)? {
        return Ok(None);
    }
    let row: Option<(Vec<u8>, String)> = db
        .query_row(
            "SELECT declaration, effective FROM private_device_abilities WHERE device=?",
            [device],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(row.map(|(declaration, effective)| DeviceAbilities {
        declaration,
        effective: split(&effective),
    }))
}

fn epoch_table(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS private_epoch_abilities (
            conversation BLOB NOT NULL CHECK(length(conversation)=16),
            epoch INTEGER NOT NULL CHECK(epoch>0),
            signed BLOB NOT NULL CHECK(length(signed) BETWEEN 1 AND 4096),
            required TEXT NOT NULL,
            PRIMARY KEY(conversation, epoch)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS private_epoch_devices (
            conversation BLOB NOT NULL CHECK(length(conversation)=16),
            epoch INTEGER NOT NULL CHECK(epoch>0),
            seal_key BLOB NOT NULL,
            PRIMARY KEY(conversation, epoch, seal_key)
         ) STRICT;",
    )?;
    Ok(())
}

/// Whether every device sealed to by seal key in `devices` has all of
/// `required` in its effective abilities. A seal key with no device, or a
/// device that never declared, is not covered.
pub(crate) fn covered(db: &Connection, devices: &[Vec<u8>], required: &[String]) -> Result<bool> {
    if !has_table(db, TABLE)? || !has_table(db, "private_seal_keys")? {
        return Ok(false);
    }
    let mut q = db.prepare(
        "SELECT a.effective FROM private_seal_keys s
         LEFT JOIN private_device_abilities a ON a.device=s.device AND a.member=s.member
         WHERE s.seal_key=?",
    )?;
    for seal_key in devices {
        let rows = q
            .query_map([seal_key], |r| r.get::<_, Option<String>>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let ok = !rows.is_empty()
            && rows.iter().all(|effective| {
                let effective = split(effective.as_deref().unwrap_or_default());
                required.iter().all(|r| effective.contains(r))
            });
        if !ok {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The abilities record of `epoch` of conversation `id`, if it has one.
pub(crate) fn mark_of(db: &Connection, id: Id, epoch: i64) -> Result<Option<EpochMark>> {
    if !has_table(db, "private_epoch_abilities")? {
        return Ok(None);
    }
    let row: Option<(Vec<u8>, String)> = db
        .query_row(
            "SELECT signed, required FROM private_epoch_abilities
             WHERE conversation=? AND epoch=?",
            params![id, epoch],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(row.map(|(signed, required)| EpochMark {
        signed,
        required: split(&required),
    }))
}

/// Keep `mark` beside the key record of `epoch`, in the transaction that
/// stores that record, with the seal keys it is sealed to.
pub(crate) fn store_mark(
    db: &Connection,
    id: Id,
    epoch: i64,
    mark: &EpochMark,
    devices: &[Vec<u8>],
) -> Result<()> {
    if mark.signed.is_empty() || mark.required.is_empty() {
        return Err(Denied.into());
    }
    if mark.signed.len() > MAX_DECLARATION {
        return Err(Limit.into());
    }
    epoch_table(db)?;
    db.execute(
        "INSERT INTO private_epoch_abilities VALUES(?,?,?,?)",
        params![id, epoch, mark.signed, join(&mark.required)],
    )?;
    let mut q = db.prepare("INSERT OR IGNORE INTO private_epoch_devices VALUES(?,?,?)")?;
    for seal_key in devices {
        q.execute(params![id, epoch, seal_key])?;
    }
    crate::version::raise(db, crate::version::FLOOR_S)
}

/// Whether `device` was sealed to capable `epoch` of conversation `id` and
/// no longer has all the abilities it needs.
pub(crate) fn downgraded(db: &Connection, id: Id, epoch: i64, device: Id) -> Result<bool> {
    let Some(mark) = mark_of(db, id, epoch)? else {
        return Ok(false);
    };
    let seal_key: Option<Vec<u8>> = db
        .query_row(
            "SELECT seal_key FROM private_seal_keys WHERE device=?",
            [device],
            |r| r.get(0),
        )
        .optional()?;
    let Some(seal_key) = seal_key else {
        return Ok(false);
    };
    let sealed: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM private_epoch_devices
         WHERE conversation=? AND epoch=? AND seal_key=?)",
        params![id, epoch, seal_key],
        |r| r.get(0),
    )?;
    Ok(sealed && !covered(db, &[seal_key], &mark.required)?)
}

/// Move every conversation `member` reads whose current epoch its devices'
/// effective abilities no longer cover to a new epoch.
fn recover(db: &Connection, member: Id) -> Result<()> {
    if !has_table(db, "private_epoch_abilities")? || !crate::private::exists(db)? {
        return Ok(());
    }
    let conversations: Vec<Id> = db
        .prepare("SELECT conversation FROM private_readers WHERE member=?")?
        .query_map([member], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    for id in conversations {
        let epoch = crate::private::current_epoch(db, id)?;
        let epoch = i64::try_from(epoch).map_err(|_| crate::Error::Invalid)?;
        let Some(mark) = mark_of(db, id, epoch)? else {
            continue;
        };
        let (readers, _) = crate::private::members(db, id)?;
        let devices = crate::private::recipients(db, &readers)?;
        if !covered(db, &devices, &mark.required)? {
            crate::private::advance_for_devices(db, id)?;
        }
    }
    Ok(())
}

/// Drop the abilities records whose key records were purged.
pub(crate) fn forget_epochs(db: &Connection, id: Id) -> Result<()> {
    if has_table(db, "private_epoch_abilities")? {
        for table in ["private_epoch_abilities", "private_epoch_devices"] {
            db.execute(
                &format!(
                    "DELETE FROM {table} WHERE conversation=?1
                     AND epoch NOT IN (SELECT epoch FROM private_keys WHERE conversation=?1)"
                ),
                [id],
            )?;
        }
    }
    Ok(())
}

/// Drop `device`'s declaration: its seal key changed or it was revoked.
pub(crate) fn forget_device(db: &Connection, device: Id) -> Result<()> {
    if has_table(db, TABLE)? {
        db.execute(
            "DELETE FROM private_device_abilities WHERE device=?",
            [device],
        )?;
    }
    Ok(())
}

/// Drop every declaration of a departed member's devices.
pub(crate) fn forget_member(db: &Connection, member: Id) -> Result<()> {
    if has_table(db, TABLE)? {
        db.execute(
            "DELETE FROM private_device_abilities WHERE member=?",
            [member],
        )?;
    }
    Ok(())
}

impl Session<'_> {
    /// Keep the caller device's checked abilities declaration: `abilities`
    /// (sorted names) at `counter`, naming `member` and `seal_key`, which
    /// must be the caller and the seal key this device enrolled
    /// (`access_denied` otherwise). A counter at or
    /// below the last one kept is `stale_revision`, and nothing changes. The
    /// effective set becomes the declaration's names. People only.
    pub fn private_declare(
        &self,
        seal_key: &[u8],
        member: Id,
        declaration: &[u8],
        counter: u64,
        abilities: &[String],
    ) -> Result<()> {
        self.transaction(Immediate, |db, actor| {
            let Principal::Person { id, device, .. } = &actor else {
                return Err(Denied.into());
            };
            if *id != member || crate::private::pending(db, *id)? || declaration.is_empty() {
                return Err(Denied.into());
            }
            if declaration.len() > MAX_DECLARATION {
                return Err(Limit.into());
            }
            let counter = i64::try_from(counter).map_err(|_| Limit)?;
            if !has_table(db, "private_seal_keys")? {
                return Err(Denied.into());
            }
            let enrolled: Option<bool> = db
                .query_row(
                    "SELECT seal_key=?1 AND member=?2 FROM private_seal_keys WHERE device=?3",
                    params![seal_key, id, device],
                    |r| r.get(0),
                )
                .optional()?;
            if enrolled != Some(true) {
                return Err(Denied.into());
            }
            table(db)?;
            let last: Option<i64> = db
                .query_row(
                    "SELECT counter FROM private_device_abilities WHERE device=?",
                    [device],
                    |r| r.get(0),
                )
                .optional()?;
            if last.is_some_and(|last| counter <= last) {
                return Err(Stale.into());
            }
            db.execute(
                "INSERT INTO private_device_abilities VALUES(?1,?2,?3,?4,?5)
                 ON CONFLICT(device) DO UPDATE SET member=excluded.member,
                    declaration=excluded.declaration, counter=excluded.counter,
                    effective=excluded.effective",
                params![device, id, declaration, counter, join(abilities)],
            )?;
            crate::version::raise(db, crate::version::FLOOR_S)?;
            // Fewer names than before: what they no longer cover moves on.
            recover(db, *id)
        })
    }

    /// `private.advance` (8.1, on demand): move conversation `id` on from
    /// its current `epoch`, so the next sender can seal it for content that
    /// needs `required`. Only a person reading it now. Refused with:
    /// - `id_conflict` when `epoch` is no longer current (someone moved it:
    ///   use the current one), when it has no key record yet (seal that
    ///   one), or when its abilities record already covers `required`;
    /// - [`crate::Error::UpdateRequired`] when an enrolled device of a reader
    ///   lacks any of them, and nothing changes.
    ///
    /// The new epoch is a device-only one, so the audience version stays.
    /// Answers the new epoch.
    pub fn private_advance(&self, id: Id, epoch: u64, required: &[String]) -> Result<u64> {
        self.transaction(Immediate, |db, actor| {
            if matches!(actor, Principal::Bot(_))
                || required.is_empty()
                || crate::private::reads_from(db, &actor, id)?.is_none()
            {
                return Err(Denied.into());
            }
            let current = crate::private::current_epoch(db, id)?;
            let at = i64::try_from(current).map_err(|_| crate::Error::Invalid)?;
            let sealed: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM private_keys WHERE conversation=? AND epoch=?)",
                params![id, at],
                |r| r.get(0),
            )?;
            let covers = |mark: &EpochMark| required.iter().all(|r| mark.required.contains(r));
            if current != epoch || !sealed || mark_of(db, id, at)?.is_some_and(|m| covers(&m)) {
                return Err(Conflict.into());
            }
            let (readers, _) = crate::private::members(db, id)?;
            let devices = crate::private::recipients(db, &readers)?;
            if devices.is_empty() || !covered(db, &devices, required)? {
                return Err(crate::Error::UpdateRequired);
            }
            crate::private::advance_for_devices(db, id)?;
            crate::private::current_epoch(db, id)
        })
    }

    /// The caller's device connected declaring `declared` in `hello`: every
    /// effective name it did not declare is withdrawn, until a newer
    /// declaration restores it. Answers whether anything was withdrawn. A
    /// device that never declared anything changes nothing.
    pub fn private_withdraw(&self, declared: &[String]) -> Result<bool> {
        let keep = |effective: &[String]| -> Vec<String> {
            effective
                .iter()
                .filter(|n| declared.contains(n))
                .cloned()
                .collect()
        };
        // Read first: almost every connection withdraws nothing.
        let needed = self.transaction(Deferred, |db, actor| {
            let Principal::Person { device, .. } = &actor else {
                return Ok(false);
            };
            let Some(a) = of(db, *device)? else {
                return Ok(false);
            };
            Ok(keep(&a.effective) != a.effective)
        })?;
        if !needed {
            return Ok(false);
        }
        self.transaction(Immediate, |db, actor| {
            let Principal::Person { id, device, .. } = &actor else {
                return Ok(false);
            };
            let Some(a) = of(db, *device)? else {
                return Ok(false);
            };
            let kept = keep(&a.effective);
            if kept == a.effective {
                return Ok(false);
            }
            db.execute(
                "UPDATE private_device_abilities SET effective=? WHERE device=?",
                params![join(&kept), device],
            )?;
            recover(db, *id)?;
            Ok(true)
        })
    }
}

#[cfg(test)]
mod floor_tests {
    use crate::{Service, SoftwareKey};

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    /// A frozen copy of the Group file check of builds that read up to
    /// Stage L's floor (3), as a server rolled back past S would be.
    fn l_build_opens(version: i64) -> bool {
        (1..=5).contains(&(version % 16)) && (0..=3).contains(&(version / 16))
    }

    fn version(store: &Service, group: crate::Id) -> i64 {
        store
            .with(group, |db| {
                let v = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
                Ok(v)
            })
            .unwrap()
    }

    /// The first declaration raises the floor in its own transaction: when
    /// that write is cut off, neither the row nor the floor stays, and the
    /// file still opens on a build from before S. Once it goes in, such a
    /// build refuses the file rather than serve it without the rows.
    #[test]
    fn an_interrupted_first_declaration_leaves_the_floor_and_rolls_back() {
        let root = tempfile::tempdir().unwrap();
        let mut store = Service::open(root.path()).unwrap();
        let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
        let mina = store.session(g.group, &key(1)).unwrap();
        mina.private_enroll(&[2; 65], &[2; 8]).unwrap();
        let before = version(&store, g.group);
        assert!(l_build_opens(before));
        let names = vec!["sealed-unbounded-v1".to_string()];
        // The write fails after the row went in: SQLite rolls all of it back.
        store
            .with(g.group, |db| {
                super::table(db)?;
                db.execute_batch(
                    "CREATE TEMP TRIGGER cut AFTER INSERT ON main.private_device_abilities
                     BEGIN SELECT RAISE(ABORT, 'interrupted'); END;",
                )?;
                Ok(())
            })
            .unwrap();
        let cut = mina.private_declare(&[2; 65], g.owner, &[1; 8], 1, &names);
        assert!(cut.is_err());
        assert_eq!(version(&store, g.group), before);
        let rows: i64 = store
            .with(g.group, |db| {
                db.execute_batch("DROP TRIGGER IF EXISTS temp.cut;")?;
                let n = db.query_row("SELECT COUNT(*) FROM private_device_abilities", [], |r| {
                    r.get(0)
                })?;
                Ok(n)
            })
            .unwrap();
        assert_eq!(rows, 0);
        assert!(l_build_opens(version(&store, g.group)));
        // Retried, it goes in once, and only a build that reads S opens it.
        let retried = mina.private_declare(&[2; 65], g.owner, &[1; 8], 1, &names);
        assert!(retried.is_ok());
        let after = version(&store, g.group);
        assert_eq!((after % 16, after / 16), (before % 16, 4));
        assert!(!l_build_opens(after));
        assert!(crate::version::readable(after));
    }
}
