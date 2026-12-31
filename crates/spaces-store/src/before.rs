//! The file of a Group on a server of its own from before an update, beside
//! the updated one. With it whoever runs the server can go back to the program
//! before (`README.md`, "Going back after an update"). It still holds what
//! people delete later, so it goes with its Group, and after a week.
use crate::{files, Connection, Result};
use rusqlite::MAIN_DB;
use std::{
    fs::{self, File},
    io::ErrorKind::NotFound,
    path::Path,
    time::Duration,
};

const WEEK: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Whoever goes back takes the file with this name, so only a whole copy has it.
const COPY: &str = "space.sqlite.before-update";
/// What is written of one so far. It stays when the server is killed, and
/// SQLite's journal beside it.
const PART: &str = "space.sqlite.before-update-part";
const JOURNAL: &str = "space.sqlite.before-update-part-journal";

/// Copy all that `db` holds, whose file this is, before the update changes
/// anything. When this returns the copy survives a power cut.
pub(crate) fn keep(db: &Connection, file: &Path) -> Result<()> {
    remove(file)?;
    let part = file.with_file_name(PART);
    // Empty until nobody can read it who can't read the file.
    File::create_new(&part)?.set_permissions(file.metadata()?.permissions())?;
    db.backup(MAIN_DB, &part, None)?;
    File::options().write(true).open(&part)?.sync_all()?;
    fs::rename(&part, file.with_file_name(COPY))?;
    sync_folder(file)
}

/// Remove the copy and what is left of one that was cut off.
pub(crate) fn remove(file: &Path) -> Result<()> {
    remove_each(file, &[COPY, PART, JOURNAL])
}

/// Remove the copy a week after the update, by the time it was written, and
/// what is left of one at once.
pub(crate) fn remove_old(file: &Path) -> Result<()> {
    remove_each(file, &[PART, JOURNAL])?;
    let written = match file.with_file_name(COPY).symlink_metadata() {
        Err(e) if e.kind() == NotFound => return Ok(()),
        found => found?.modified()?,
    };
    if written.elapsed().is_ok_and(|age| age >= WEEK) {
        remove(file)?;
    }
    Ok(())
}

fn remove_each(file: &Path, names: &[&str]) -> Result<()> {
    let mut removed = false;
    for name in names {
        match fs::remove_file(file.with_file_name(name)) {
            Err(e) if e.kind() == NotFound => {}
            done => {
                done?;
                removed = true;
            }
        }
    }
    if removed {
        sync_folder(file)?;
    }
    Ok(())
}

fn sync_folder(file: &Path) -> Result<()> {
    files::sync_directory(file.parent().unwrap_or(file))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Else whoever goes back puts a broken file in the place of a good one.
    #[test]
    fn a_copy_that_was_cut_off_never_has_the_name_of_a_whole_one() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("space.sqlite");
        let db = Connection::open(&file).unwrap();
        db.execute_batch("CREATE TABLE words(word)").unwrap();
        let names = || {
            let entries = fs::read_dir(&dir).unwrap();
            let names = entries.map(|e| e.unwrap().file_name().into_string().unwrap());
            let mut names: Vec<_> = names.filter(|n| n.starts_with(COPY)).collect();
            names.sort_unstable();
            names
        };
        let cut_off = || {
            // SQLite copies nothing while this is open.
            db.execute_batch("BEGIN IMMEDIATE").unwrap();
            assert!(keep(&db, &file).is_err());
            db.execute_batch("ROLLBACK").unwrap();
            fs::write(file.with_file_name(JOURNAL), "").unwrap();
            assert_eq!(names(), [PART, JOURNAL]);
        };
        cut_off();
        remove_old(&file).unwrap();
        assert!(names().is_empty(), "the daily look");
        cut_off();
        remove(&file).unwrap();
        assert!(names().is_empty(), "with its Group");
        cut_off();
        keep(&db, &file).unwrap();
        assert_eq!(names(), [COPY], "the next attempt");
        let copy = Connection::open(file.with_file_name(COPY)).unwrap();
        copy.prepare("SELECT word FROM words").unwrap();
    }
}
