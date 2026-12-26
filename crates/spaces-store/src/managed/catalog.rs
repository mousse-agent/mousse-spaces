use super::{ManagedStore, StageReceipt, StageRequest, MARKER};
use crate::{files, random_id, recovery, view::read_revision, Error, Id, Result};
use rusqlite::{params, Connection, OptionalExtension};
use spaces_core::Error::{Conflict, Stale};
use std::{
    fs::{self, File},
    path::{Component, Path},
    sync::Mutex,
};

fn verify(db: &Connection) -> Result<()> {
    files::format(db, 0x4d534d43)?;
    db.prepare("SELECT space_id,epoch,job_id,version,max_people,max_bytes,read_only,handle,complete FROM stages")?;
    Ok(())
}

impl ManagedStore {
    /// Provision a dedicated empty private directory before first use.
    /// Reopen the same directory to reconcile interrupted jobs.
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        // Strip trailing separators and "." before checking the final component.
        let normalized: std::path::PathBuf = root.as_ref().components().collect();
        let root = normalized.as_path();
        if !root.is_absolute()
            || root.components().any(|c| c == Component::ParentDir)
            || !files::check(root, true)?
        {
            return Err(Error::Invalid);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if root.metadata()?.permissions().mode() & 0o077 != 0 {
                return Err(Error::Invalid);
            }
        }
        let lock = files::lock(root)?;
        let marker = root.join(MARKER);
        let marker_file = if files::check(&marker, false)? {
            File::options().write(true).open(&marker)?
        } else {
            // Claim only a fresh volume. Never infer managed mode from a database.
            for entry in fs::read_dir(root)? {
                if entry?.file_name() != "service.lock" {
                    return Err(Error::Invalid);
                }
            }
            File::create_new(&marker)?
        };
        marker_file.sync_all()?;
        files::sync_directory(root)?;

        let spaces = root.join("spaces");
        let existing = files::check(&spaces, true)?;
        let catalog = recovery::connect(&root.join("catalog.sqlite"), !existing, verify)?;
        if files::empty(&catalog)? {
            files::enable_wal(&catalog)?;
            catalog.execute_batch(
                "BEGIN IMMEDIATE;
                PRAGMA application_id=0x4d534d43;
                PRAGMA user_version=1;
                CREATE TABLE stages(
                    space_id BLOB PRIMARY KEY CHECK(length(space_id)=16),
                    epoch INTEGER NOT NULL CHECK(epoch>0),
                    job_id BLOB NOT NULL UNIQUE CHECK(length(job_id)=16),
                    version INTEGER NOT NULL CHECK(version>0),
                    max_people INTEGER NOT NULL CHECK(max_people>=0),
                    max_bytes INTEGER NOT NULL CHECK(max_bytes>=0),
                    read_only INTEGER NOT NULL CHECK(read_only IN (0,1)),
                    handle BLOB NOT NULL UNIQUE CHECK(length(handle)=16),
                    complete INTEGER NOT NULL CHECK(complete IN (0,1))
                ) STRICT;
                COMMIT;",
            )?;
        } else {
            verify(&catalog)?;
            files::enable_wal(&catalog)?;
        }
        if !existing {
            if catalog.query_row("SELECT EXISTS(SELECT 1 FROM stages)", [], |r| {
                r.get::<_, bool>(0)
            })? {
                return Err(Error::Invalid);
            }
            files::checkpoint(&catalog)?;
            files::sync_directory(root)?;
            fs::create_dir(&spaces)?;
            files::sync_directory(root)?;
        }
        catalog.execute_batch(
            "CREATE TABLE IF NOT EXISTS retired(
            space_id BLOB PRIMARY KEY CHECK(length(space_id)=16),
            epoch INTEGER NOT NULL CHECK(epoch>0),
            reason TEXT NOT NULL CHECK(reason IN ('deleted','cancelled','expired'))
        ) STRICT;",
        )?;
        Ok(Self {
            spaces,
            catalog: Mutex::new(catalog),
            opened: Default::default(),
            _lock: lock,
        })
    }

    // The root lock and the catalog's serialize lookup and reservation. A
    // pending row fences the Space and job even before the first file write.
    pub(super) fn reserve(&self, req: StageRequest) -> Result<(StageReceipt, bool)> {
        let StageRequest {
            space_id,
            epoch,
            job_id,
            limits,
        } = req;
        // stage checked the wire bounds before entering the catalog.
        let [version, people, bytes] =
            [limits.version, limits.max_people, limits.max_bytes].map(|v| v as i64);
        let catalog = self.catalog();
        let prior = catalog
            .query_row(
                "SELECT epoch,handle,complete,
                 job_id=?2 AND version=?3 AND max_people=?4 AND max_bytes=?5 AND read_only=?6
                 FROM stages WHERE space_id=?1",
                params![space_id, job_id, version, people, bytes, limits.read_only],
                |r| {
                    Ok((
                        read_revision(r, 0)?,
                        r.get::<_, Id>(1)?,
                        r.get::<_, bool>(2)?,
                        r.get::<_, bool>(3)?,
                    ))
                },
            )
            .optional()?;
        let (handle, complete) = match prior {
            Some((saved, ..)) if saved > epoch => return Err(Stale.into()),
            Some((saved, handle, complete, true)) if saved == epoch => (handle, complete),
            Some(_) => return Err(Conflict.into()),
            None => {
                if files::check(&self.spaces.join(hex::encode(space_id)), true)? {
                    return Err(Error::Invalid);
                }
                let handle = random_id()?;
                let changed = catalog.execute(
                    "INSERT INTO stages VALUES(?,?,?,?,?,?,?,?,0) ON CONFLICT(job_id) DO NOTHING",
                    params![
                        space_id,
                        epoch as i64,
                        job_id,
                        version,
                        people,
                        bytes,
                        limits.read_only,
                        handle
                    ],
                )?;
                if changed != 1 {
                    return Err(Conflict.into());
                }
                (handle, false)
            }
        };
        Ok((
            StageReceipt {
                space_id,
                epoch,
                job_id,
                handle,
            },
            complete,
        ))
    }
}
