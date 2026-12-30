use super::{recovery, Connection, Error, File, Id, Path, PathBuf, Result};
use std::{fs, io::ErrorKind};

// The operator provisions the root. Check every managed component,
// including SQLite sidecars, before passing paths to SQLite.
pub(super) fn check(path: &Path, directory: bool) -> Result<bool> {
    let metadata = match path.symlink_metadata() {
        Ok(value) => value,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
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
    let expected = if directory {
        metadata.is_dir()
    } else {
        metadata.is_file()
    };
    if !expected {
        return Err(Error::Invalid);
    }
    Ok(true)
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

pub(super) fn format(db: &Connection, app: i64) -> Result<()> {
    let version = db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?;
    if db.query_row("PRAGMA application_id", [], |r| r.get::<_, i64>(0))? != app
        || !(version == 1 || (app == 0x4d535043 && crate::version::readable(version)))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn verify_catalog(db: &Connection) -> Result<()> {
    format(db, 0x4d534341)?;
    db.prepare("SELECT id,actor,op,intent,ready FROM groups")?;
    Ok(())
}

/// Tests only: a test that starts child processes holds this for writing
/// while they run. Until a child calls `exec`, it holds a copy of every open
/// file, the service lock's too, so a lock taken in that window by another
/// test of this binary would find it held. Taking a lock waits for it.
#[cfg(any(test, feature = "test-spawn-guard"))]
pub(crate) static SPAWNING: std::sync::RwLock<()> = std::sync::RwLock::new(());

pub(super) fn lock(root: &Path) -> Result<File> {
    if !check(root, true)? || check(&root.join("space.sqlite"), false)? {
        return Err(Error::Invalid);
    }
    let path = root.join("service.lock");
    check(&path, false)?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)?;
    #[cfg(any(test, feature = "test-spawn-guard"))]
    let _spawning = SPAWNING.read().unwrap_or_else(|e| e.into_inner());
    lock.try_lock().map_err(|_| Error::Busy)?;
    Ok(lock)
}

pub(super) fn open(root: &Path) -> Result<(PathBuf, Connection, File)> {
    let root = std::path::absolute(root)?;
    let lock = lock(&root)?;
    // Even a missing catalog must not turn a managed volume into a fresh service.
    if check(&root.join(super::managed::MARKER), false)? {
        return Err(Error::Invalid);
    }
    let spaces = root.join("spaces");
    if !check(&spaces, true)? {
        fs::create_dir(&spaces)?;
    }
    let catalog = recovery::connect(&root.join("catalog.sqlite"), true, verify_catalog)?;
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
        verify_catalog(&catalog)?;
        enable_wal(&catalog)?;
    }
    Ok((spaces, catalog, lock))
}

pub(super) fn database(
    spaces: &Path,
    group: Id,
    create: bool,
    binding: impl Fn(&Connection) -> Result<()>,
) -> Result<Connection> {
    let dir = slot(spaces, group, create)?;
    recovery::connect(&dir.join("space.sqlite"), create, |db| {
        verify(db, group)?;
        binding(db)
    })
}

pub(super) fn slot(spaces: &Path, group: Id, create: bool) -> Result<PathBuf> {
    if !check(spaces, true)? {
        return Err(Error::Invalid);
    }
    let dir = spaces.join(hex::encode(group));
    if !check(&dir, true)? && create {
        fs::create_dir(&dir)?;
    }
    Ok(dir)
}

pub(super) fn space(spaces: &Path, group: Id) -> PathBuf {
    spaces.join(hex::encode(group)).join("space.sqlite")
}

/// Tells a Group's file from one put in its place. Windows does not let an
/// open file be replaced.
#[derive(PartialEq, Eq)]
pub(super) struct Identity(#[cfg(unix)] (u64, u64));

/// What is at the path of `group`'s file now. Opens nothing on Unix, where
/// closing a second handle would release SQLite's locks.
pub(super) fn identity(spaces: &Path, group: Id) -> Result<Option<Identity>> {
    let path = space(spaces, group);
    if !check(spaces, true)?
        || !check(&spaces.join(hex::encode(group)), true)?
        || !check(&path, false)?
    {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let file = path.symlink_metadata()?;
        Ok(Some(Identity((file.dev(), file.ino()))))
    }
    #[cfg(not(unix))]
    Ok(Some(Identity()))
}

pub(super) fn verify(db: &Connection, group: Id) -> Result<()> {
    format(db, 0x4d535043)?;
    verify_contents(db, group)
}

pub(super) fn verify_contents(db: &Connection, group: Id) -> Result<()> {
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
