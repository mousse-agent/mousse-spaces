//! A Group file's `user_version`: its base format plus a monotonic minimum
//! reader format, the floor (`docs/groups-wire-caps.md`, section 7.4).
//!
//! `user_version = base + STEP × floor`. The base is the format from before
//! floors (1, 2 or 3), plus [`crate::rights::RIGHTS`] once roles or rights
//! exist. The floor is raised in the same transaction as the first write an
//! older build would read differently, and never lowered. Builds from before
//! floors refuse any floored value, because they accept only 1 and 2..=5.
//!
//! Every write of a Group file's `user_version` goes through [`set_base`] or
//! [`raise`], so changing the base keeps the floor and raising the floor keeps
//! the base.
use crate::Error::Invalid;
use crate::{Connection, Result};

/// One floor step in `user_version`. Bases stay below it.
const STEP: i64 = 16;
/// Format floors, ordinal (`docs/groups-wire-caps.md`, section 7.4): a build
/// that reads floor N reads every format at or below N. Each format takes the
/// next value when it ships, never reserved ahead: W took 1 and files 2. It
/// raises it with [`raise`] in its first write's transaction, and moves
/// [`READS`] up to it in the same change.
///
/// Readers of Stage W: message identities and records beyond the v1 annotation.
pub(crate) const FLOOR_W: i64 = 1;
/// Readers of files in channel messages (`files-v1`), the format that shipped
/// after W: raised with the first stored file record.
pub(crate) const FLOOR_FILES: i64 = 2;
/// Readers of long message bodies (Stage L, `parts-v1`), the format that
/// shipped after files: raised with the first stored body record.
pub(crate) const FLOOR_L: i64 = 3;
/// Readers of private device abilities (S1, `sealed-unbounded-v1`), the
/// format that shipped after L: raised with the first stored declaration.
pub(crate) const FLOOR_S: i64 = 4;
/// The highest floor this build reads.
pub(crate) const READS: i64 = FLOOR_S;

/// The file's base (with the rights mark) and floor.
pub(crate) fn read(db: &Connection) -> Result<(i64, i64)> {
    split(db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?)
}

/// Whether a Group file of this `user_version` is one this build reads.
pub(crate) fn readable(version: i64) -> bool {
    split(version).is_ok_and(|(base, floor)| (1..=5).contains(&base) && floor <= READS)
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

/// Raise the floor to at least `floor`, keeping the base. Never lowers it, and
/// raising to the current floor changes nothing. The hook for every format
/// that needs a floor: call it inside the committing transaction of the
/// first write of that format (the send path does for Stage W).
pub(crate) fn raise(db: &Connection, floor: i64) -> Result<()> {
    let (base, current) = read(db)?;
    if current >= floor {
        return Ok(());
    }
    write(db, base, floor)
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
    fn the_floor_is_raised_once_and_never_lowered() {
        let db = db(3);
        raise(&db, FLOOR_W).unwrap();
        assert_eq!(version(&db), 3 + 16);
        raise(&db, FLOOR_W).unwrap();
        raise(&db, 0).unwrap();
        assert_eq!(read(&db).unwrap(), (3, FLOOR_W));
    }

    #[test]
    fn changing_the_base_keeps_the_floor() {
        let db = db(2);
        raise(&db, FLOOR_W).unwrap();
        // The rights mark (2 becomes 4) and limits (3 or 5) keep it.
        set_base(&db, 4).unwrap();
        assert_eq!(read(&db).unwrap(), (4, FLOOR_W));
        set_base(&db, 5).unwrap();
        assert_eq!(version(&db), 5 + 16);
    }

    #[test]
    fn this_build_reads_floors_up_to_its_own() {
        // Floors 0 (legacy), 1 (W), 2 (files), 3 (L) and 4 (S), each on
        // bases 1..=5.
        for floor in 0..=FLOOR_S {
            for base in 1..=5 {
                assert!(readable(base + STEP * floor), "{base} {floor}");
            }
        }
        // Bad bases, and floor 5 and up: formats that ship after S.
        for v in [0, 6, 15, 16, 22, 32, 38, 48, 54, 64, 70, 81, 82, -1] {
            assert!(!readable(v), "{v}");
        }
        assert!(raise(&db(3), READS + 1).is_err());
    }
}
