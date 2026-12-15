//! No writable SQLite access to an existing file until the committed image
//! matches its slot. The service holds the root lock for this entire sequence.
use crate::{files, Connection, Error, Result};
use rusqlite::OpenFlags;
use std::{
    fmt::Write,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    time::Duration,
};

fn open(path: &Path, flags: OpenFlags) -> Result<Connection> {
    let db = Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    db.busy_timeout(Duration::from_secs(2))?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF;
         PRAGMA temp_store=MEMORY;
         PRAGMA synchronous=FULL;
         PRAGMA foreign_keys=ON;",
    )?;
    Ok(db)
}

// Even a read-only WAL connection can create sidecars. Use immutable only for
// a stable, sidecar-free image. Escape path bytes so names cannot add URI options.
fn immutable(path: &Path) -> Result<Connection> {
    let mut uri = String::from("file:");
    for byte in path.as_os_str().as_encoded_bytes() {
        write!(uri, "%{byte:02X}").expect("writing to a String");
    }
    uri.push_str("?immutable=1");
    open(
        Path::new(&uri),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
}

fn sidecar(path: &Path, suffix: &str) -> Result<Option<PathBuf>> {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    let file = PathBuf::from(name);
    Ok(files::check(&file, false)?.then_some(file))
}

fn copy(source: &Path, target: &Path) -> Result<()> {
    let mut from = File::open(source)?;
    let len = from.metadata()?.len();
    if io::copy(&mut from, &mut File::create_new(target)?)? != len {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn single_database_journal(path: &Path) -> Result<()> {
    // An ATTACH transaction can embed an external super-journal path. SQLite
    // may delete that file during recovery, even when operating on a copy.
    const JOURNAL_MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
    let mut journal = File::open(path)?;
    if journal.metadata()?.len() >= 16 {
        journal.seek(SeekFrom::End(-8))?;
        let mut tail = [0; 8];
        journal.read_exact(&mut tail)?;
        if tail == JOURNAL_MAGIC {
            return Err(Error::Invalid);
        }
    }
    Ok(())
}

fn staged(
    path: &Path,
    journal: Option<&Path>,
    wal: Option<&Path>,
    validate: impl FnOnce(&Connection) -> Result<()>,
) -> Result<()> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(".recovery-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let dir = builder.tempdir_in(path.parent().ok_or(Error::Invalid)?)?;
    let result: Result<()> = (|| {
        let image = dir.path().join("probe.sqlite");
        copy(path, &image)?;
        if let Some(journal) = journal {
            copy(journal, &dir.path().join("probe.sqlite-journal"))?;
        }
        if let Some(wal) = wal {
            copy(wal, &dir.path().join("probe.sqlite-wal"))?;
        }
        // Let SQLite rebuild the disposable WAL index from committed frames.
        let db = open(&image, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        validate(&db)?;
        db.close().map_err(|(_, err)| err)?;
        Ok(())
    })();
    // Surface cleanup errors on both success and rejection.
    dir.close()?;
    result
}

pub(super) fn connect(
    path: &Path,
    create: bool,
    verify: impl Fn(&Connection) -> Result<()>,
) -> Result<Connection> {
    let exists = files::check(path, false)?;
    let journal = sidecar(path, "-journal")?;
    let wal = sidecar(path, "-wal")?;
    let shm = sidecar(path, "-shm")?;
    let has_sidecars = journal.is_some() || wal.is_some() || shm.is_some();
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE;
    if !exists {
        if !create || has_sidecars {
            return Err(Error::Invalid);
        }
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    } else {
        if let Some(journal) = &journal {
            if wal.is_some() || shm.is_some() {
                return Err(Error::Invalid);
            }
            single_database_journal(journal)?;
        }
        let validate = |db: &Connection| {
            // Bootstrap uses WAL and can stop before its first schema commit.
            if create && journal.is_none() && files::empty(db)? {
                return Ok(());
            }
            verify(db)
        };
        if has_sidecars {
            staged(path, journal.as_deref(), wal.as_deref(), validate)?;
        } else {
            validate(&immutable(path)?)?;
        }
    }
    open(path, flags)
}
