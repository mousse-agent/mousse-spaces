use super::{Connection, Error, File, Id, Path, PathBuf, Result};
use rusqlite::OpenFlags;
use std::{fs, io::ErrorKind, time::Duration};

// The operator provisions the root. Check every managed component,
// including SQLite sidecars, before passing paths to SQLite.
fn check(path: &Path) -> Result<()> {
    let metadata = match path.symlink_metadata() {
        Ok(value) => value,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(Error::Invalid);
        }
        if metadata.is_file()
            && winapi_util::file::information(File::open(path)?)?.number_of_links() != 1
        {
            return Err(Error::Invalid);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.is_file() && metadata.nlink() != 1 {
            return Err(Error::Invalid);
        }
    }
    if !metadata.is_dir() && !metadata.is_file() {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn connect(path: &Path, create: bool) -> Result<Connection> {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut file = path.as_os_str().to_owned();
        file.push(suffix);
        check(Path::new(&file))?;
    }
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if create {
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }
    let db = Connection::open_with_flags(path, flags)?;
    db.busy_timeout(Duration::from_secs(2))?;
    // Keep connection setup local until the file's identity is known.
    db.execute_batch(
        "PRAGMA synchronous=FULL;
        PRAGMA foreign_keys=ON;
        PRAGMA trusted_schema=OFF;
        PRAGMA temp_store=MEMORY;",
    )?;
    Ok(db)
}

pub(super) fn enable_wal(db: &Connection) -> Result<()> {
    let mode: String = db.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
    if mode != "wal" {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(super) fn checkpoint(db: &Connection) -> Result<()> {
    // SQLite reports a blocked checkpoint in the result row, even on SQL success.
    let busy: bool = db.query_row("PRAGMA main.wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
    if busy {
        return Err(Error::Busy);
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

#[cfg(windows)]
pub(super) fn sync_directory(path: &Path) -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    // Directory handles require backup semantics. Windows can deny a writable
    // directory handle or reject its flush even when regular file flushes work.
    let result = File::options()
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .and_then(|dir| dir.sync_all());
    match result {
        Ok(()) => Ok(()),
        // INVALID_FUNCTION, ACCESS_DENIED, INVALID_HANDLE, NOT_SUPPORTED.
        Err(e) if matches!(e.raw_os_error(), Some(1 | 5 | 6 | 50)) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(not(any(unix, windows)))]
pub(super) fn sync_directory(_: &Path) -> Result<()> {
    Err(std::io::Error::from(ErrorKind::Unsupported).into())
}

pub(super) fn flush_group(db: Connection, directory: &Path) -> Result<()> {
    checkpoint(&db)?;
    // Close SQLite before opening another handle to the same file on Unix.
    db.close().map_err(|(_, err)| err)?;
    File::options()
        .write(true)
        .open(directory.join("space.sqlite"))?
        .sync_all()?;
    Ok(())
}

pub(super) fn empty(db: &Connection) -> Result<bool> {
    Ok(db.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema)
        AND (SELECT application_id FROM pragma_application_id)=0
        AND (SELECT user_version FROM pragma_user_version)=0",
        [],
        |r| r.get(0),
    )?)
}

fn format(db: &Connection, app: i64) -> Result<()> {
    if db.query_row("PRAGMA application_id", [], |r| r.get::<_, i64>(0))? != app
        || db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? != 1
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(super) fn open(root: &Path) -> Result<(PathBuf, Connection, File)> {
    let root = std::path::absolute(root)?;
    check(&root)?;
    if !root.metadata()?.is_dir() {
        return Err(Error::Invalid);
    }
    let path = root.join("service.lock");
    check(&path)?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)?;
    lock.try_lock().map_err(|_| Error::Busy)?;
    let spaces = root.join("spaces");
    check(&spaces)?;
    if !spaces.try_exists()? {
        fs::create_dir(&spaces)?;
    }
    let catalog = connect(&root.join("catalog.sqlite"), true)?;
    if empty(&catalog)? {
        enable_wal(&catalog)?;
        catalog.execute_batch(
            "BEGIN IMMEDIATE;
            PRAGMA application_id=0x4d534341;
            PRAGMA user_version=1;
            CREATE TABLE groups(
                id BLOB PRIMARY KEY CHECK(length(id)=16),
                actor BLOB NOT NULL CHECK(length(actor)=65),
                op BLOB NOT NULL CHECK(length(op)=16),
                intent BLOB NOT NULL CHECK(length(intent)=32),
                ready INTEGER NOT NULL CHECK(ready IN (0,1)),
                UNIQUE(actor,op)
            ) STRICT;
            COMMIT;",
        )?;
    } else {
        format(&catalog, 0x4d534341)?;
        catalog.prepare("SELECT id,actor,op,intent,ready FROM groups")?;
        enable_wal(&catalog)?;
    }
    Ok((spaces, catalog, lock))
}

pub(super) fn database(spaces: &Path, group: Id, create: bool) -> Result<Connection> {
    check(spaces)?;
    let dir = spaces.join(hex::encode(group));
    check(&dir)?;
    if create && !dir.try_exists()? {
        fs::create_dir(&dir)?;
    }
    connect(&dir.join("space.sqlite"), create)
}

pub(super) fn verify(db: &Connection, group: Id) -> Result<()> {
    format(db, 0x4d535043)?;
    let valid: bool = db.query_row(
        "SELECT (SELECT id FROM space WHERE singleton=1)=?
            AND (SELECT count(*) FROM members WHERE active AND role='owner')=1
            AND (SELECT count(*) FROM channels WHERE is_general AND name='general' COLLATE BINARY)=1
            AND NOT EXISTS(SELECT 1 FROM devices JOIN bots USING(pub))
            AND NOT EXISTS(SELECT 1 FROM channels c JOIN channel_members m ON c.id=m.channel_id WHERE is_general)
            AND NOT EXISTS(SELECT 1 FROM channels c JOIN channel_bots b ON c.id=b.channel_id WHERE is_general)
            AND NOT EXISTS(SELECT 1 FROM pragma_foreign_key_check)",
        [group],
        |r| r.get(0),
    )?;
    if !valid || db.query_row("PRAGMA integrity_check(1)", [], |r| r.get::<_, String>(0))? != "ok" {
        return Err(Error::Invalid);
    }
    Ok(())
}
