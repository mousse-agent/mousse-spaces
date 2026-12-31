//! The file of a Group on a server of its own from before an update, beside
//! the updated one. With it whoever runs the server can go back to the program
//! before (`README.md`, "Going back after an update"). It still holds what
//! people delete later, so it goes with its Group, and after a week.
use crate::{files, Connection, Result};
use rusqlite::MAIN_DB;
use std::{
    fs::{self, File},
    io::ErrorKind::NotFound,
    path::{Path, PathBuf},
    time::Duration,
};

const WEEK: Duration = Duration::from_secs(7 * 24 * 60 * 60);

fn copy_of(file: &Path) -> PathBuf {
    file.with_file_name("space.sqlite.before-update")
}

/// Copy all that `db` holds, whose file this is, before the update changes
/// anything. When this returns the copy survives a power cut.
pub(crate) fn keep(db: &Connection, file: &Path) -> Result<()> {
    // An earlier attempt that was cut off may have left a part of one.
    remove(file)?;
    let copy = copy_of(file);
    // Empty until nobody can read it who can't read the file.
    File::create_new(&copy)?.set_permissions(file.metadata()?.permissions())?;
    db.backup(MAIN_DB, &copy, None)?;
    sync_name(&copy)
}

pub(crate) fn remove(file: &Path) -> Result<()> {
    let copy = copy_of(file);
    match fs::remove_file(&copy) {
        Err(e) if e.kind() == NotFound => Ok(()),
        removed => {
            removed?;
            sync_name(&copy)
        }
    }
}

/// Remove the copy a week after the update, by the time it was written.
pub(crate) fn remove_old(file: &Path) -> Result<()> {
    let written = match copy_of(file).symlink_metadata() {
        Err(e) if e.kind() == NotFound => return Ok(()),
        found => found?.modified()?,
    };
    if written.elapsed().is_ok_and(|age| age >= WEEK) {
        remove(file)?;
    }
    Ok(())
}

fn sync_name(copy: &Path) -> Result<()> {
    files::sync_directory(copy.parent().unwrap_or(copy))
}
