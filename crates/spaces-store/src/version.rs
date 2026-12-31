//! A Group file's `user_version`: its base format plus a monotonic minimum
//! reader format, the floor (`docs/groups-wire-caps.md`, section 7.4).
//!
//! `user_version = base + STEP × floor`. The base is the format from before
//! floors (1, 2 or 3), plus [`crate::rights::RIGHTS`] once roles or rights
//! exist. The floor is raised in the transaction that upgrades the file, and
//! never lowered. Builds from before floors refuse any floored value, because
//! they accept only 1 and 2..=5.
//!
//! Every write of a Group file's `user_version` goes through [`set_base`] or
//! [`raise`], so changing the base keeps the floor and raising the floor keeps
//! the base.
use crate::Error::Invalid;
use crate::{Connection, Result};

/// One floor step in `user_version`. Bases stay below it.
const STEP: i64 = 16;
/// The floor this build writes and the highest it reads, an ordinal: a build
/// that reads floor N reads every format at or below N. Taken so far: 1 records
/// beyond the v1 annotation, 2 files, 3 long bodies, 4 private device
/// abilities, 5 replies and changes ([`crate::upgrade`]).
const READS: i64 = 5;

/// The application ID of a hosted Group's file, from the floor [`CHANGES`] on.
/// Builds from before it look at this ID and at the base, never at the floor.
/// They know only [`HOSTED_BEFORE`], so they refuse the file.
pub(crate) const HOSTED: i64 = 0x4d53_5448;
const HOSTED_BEFORE: i64 = 0x4d53_5447;
const CHANGES: i64 = 5;

/// The file's base (with the rights mark) and floor.
pub(crate) fn read(db: &Connection) -> Result<(i64, i64)> {
    split(db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?)
}

/// Whether a Group file of this `user_version` is one this build reads.
pub(crate) fn readable(version: i64) -> bool {
    split(version).is_ok_and(|(base, floor)| (1..=5).contains(&base) && floor <= READS)
}

/// Whether this is a hosted Group's file, in a format this build reads.
pub(crate) fn hosted(db: &Connection) -> Result<bool> {
    let (base, floor) = read(db)?;
    let before = floor < CHANGES;
    let id = if before { HOSTED_BEFORE } else { HOSTED };
    Ok(app(db)? == id && readable(base + STEP * floor))
}

pub(crate) fn app(db: &Connection) -> Result<i64> {
    Ok(db.query_row("PRAGMA application_id", [], |r| r.get(0))?)
}

fn split(version: i64) -> Result<(i64, i64)> {
    if version < 0 {
        return Err(Invalid);
    }
    Ok((version % STEP, version / STEP))
}

fn write(db: &Connection, base: i64, floor: i64) -> Result<()> {
    if !(0..STEP).contains(&base) || !(0..=READS).contains(&floor) {
        return Err(Invalid);
    }
    db.execute_batch(&format!("PRAGMA user_version={};", base + STEP * floor))?;
    Ok(())
}

/// Change the base format, keeping the floor.
pub(crate) fn set_base(db: &Connection, base: i64) -> Result<()> {
    let (_, floor) = read(db)?;
    write(db, base, floor)
}

/// Whether the file has this build's format, so nothing is left to upgrade.
pub(crate) fn current(db: &Connection) -> Result<bool> {
    Ok(read(db)?.1 == READS)
}

/// Raise the floor to this build's, keeping the base, and give a hosted file
/// its new ID. Call it in the transaction that makes the format.
pub(crate) fn raise(db: &Connection) -> Result<()> {
    let (base, _) = read(db)?;
    if app(db)? == HOSTED_BEFORE {
        db.execute_batch(&format!("PRAGMA application_id={HOSTED};"))?;
    }
    write(db, base, READS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db(version: i64) -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(&format!("PRAGMA user_version={version};"))
            .unwrap();
        db
    }

    fn version(db: &Connection) -> i64 {
        db.query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn changing_the_base_keeps_the_floor_and_raising_the_floor_the_base() {
        let db = db(2);
        raise(&db).unwrap();
        assert_eq!(read(&db).unwrap(), (2, READS));
        // The rights mark (2 becomes 4) and limits (3 or 5) keep it.
        set_base(&db, 5).unwrap();
        assert_eq!(version(&db), 5 + STEP * READS);
    }

    #[test]
    fn this_build_reads_floors_up_to_its_own() {
        for floor in 0..=READS {
            for base in 1..=5 {
                assert!(readable(base + STEP * floor), "{base} {floor}");
            }
        }
        // Bad bases, and a format that ships later.
        for v in [0, 6, 15, 16, 22, 32, 38, 48, 54, 64, 70, 80, 86, 97, 98, -1] {
            assert!(!readable(v), "{v}");
        }
    }
}
