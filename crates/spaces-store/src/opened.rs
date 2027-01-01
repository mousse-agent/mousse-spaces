//! Group files kept open between requests.
//!
//! Opening a Group's file checks all of it, which takes longer the more it
//! holds. Requests and live polls share one opened file for each Group, so it
//! is checked when it is first opened. Membership, access and policy are never
//! kept: every use reads them again. A file that was moved away or replaced is
//! not used any more.
//!
//! A Group's file has at most one connection here. A second one would have to
//! copy the whole file to check it, and on Unix closing it could release the
//! locks of the first.
//!
//! Each Group has a lock of its own, so one that takes long holds up nobody
//! else. Whoever holds it may take the catalog's lock for a moment, never the
//! other way round, and never waits for a second Group.
use crate::{files, upgrade, Connection, Error, Id, Result};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::{Arc, Mutex, MutexGuard, TryLockError, Weak},
    time::{Duration, Instant},
};

/// Files kept while nobody uses them. Past this the one unused for longest is
/// closed. Those in use come on top, one for each running request.
const KEPT: usize = 64;
/// A file unused for this long is closed when another one is used.
const IDLE: Duration = Duration::from_secs(600);

struct Kept {
    db: Connection,
    file: files::Identity,
    used: Instant,
}

#[derive(Default)]
struct Files {
    /// Open files that nobody uses now.
    kept: HashMap<Id, Kept>,
    /// An entry lives only while somebody holds or waits for the lock.
    locks: HashMap<Id, Weak<Mutex<()>>>,
    /// Groups whose file didn't open the last time, or wasn't converted.
    failed: HashSet<Id>,
}

impl Files {
    fn lock(&mut self, group: Id) -> Arc<Mutex<()>> {
        if let Some(lock) = self.locks.get(&group).and_then(Weak::upgrade) {
            return lock;
        }
        self.locks.retain(|_, lock| lock.strong_count() > 0);
        let lock = Arc::default();
        self.locks.insert(group, Arc::downgrade(&lock));
        lock
    }
}

/// The lock on `files` is only ever held for a moment, and nothing is waited
/// for under it.
#[derive(Default)]
pub(crate) struct Opened {
    files: Mutex<Files>,
}

/// One Group while its lock is held.
pub(crate) struct Held<'a> {
    opened: &'a Opened,
    group: Id,
}

impl Opened {
    fn files(&self) -> MutexGuard<'_, Files> {
        self.files.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Run `f` with `group` locked. `f` must not lock a Group again.
    pub(crate) fn hold<T>(&self, group: Id, f: impl FnOnce(&Held<'_>) -> T) -> T {
        let lock = self.files().lock(group);
        // A panic closed the file it was using, so nothing is left half done.
        let _held = lock.lock().unwrap_or_else(|e| e.into_inner());
        f(&Held {
            opened: self,
            group,
        })
    }

    pub(crate) fn close(&self, group: Id) {
        self.hold(group, |held| drop(held.take()));
    }

    fn keep(&self, group: Id, file: Kept) {
        let now = file.used;
        let mut files = self.files();
        files.kept.insert(group, file);
        let mut oldest: Vec<_> = files.kept.iter().map(|(id, k)| (k.used, *id)).collect();
        drop(files);
        oldest.sort_unstable();
        for (used, id) in oldest {
            let mut files = self.files();
            if files.kept.len() <= KEPT && now.saturating_duration_since(used) < IDLE {
                return;
            }
            // Used again meanwhile, or about to be: leave it.
            if files.kept.get(&id).is_none_or(|k| k.used != used) {
                continue;
            }
            let lock = files.lock(id);
            let _held = match lock.try_lock() {
                Ok(held) => held,
                Err(TryLockError::Poisoned(e)) => e.into_inner(),
                Err(TryLockError::WouldBlock) => continue,
            };
            // Closed under its Group's lock: nobody opens it a second time
            // before that is done.
            let unused = files.kept.remove(&id);
            drop(files);
            drop(unused);
        }
    }
}

impl Held<'_> {
    /// Run `f` on the Group's kept file, or on the one `open` checks and opens
    /// and this brings to the format of this build.
    /// Any answer keeps the file, a refusal too: nobody can make the server
    /// check all of it again. After a fault it is closed and checked anew.
    pub(crate) fn with<T>(
        &self,
        spaces: &Path,
        open: impl FnOnce() -> Result<Connection>,
        f: impl FnOnce(&mut Connection) -> Result<T>,
    ) -> Result<T> {
        let kept = self.opened.files().kept.remove(&self.group);
        let there = files::identity(spaces, self.group);
        let kept = kept.filter(|k| matches!(&there, Ok(Some(file)) if *file == k.file));
        let (mut db, file) = match kept {
            Some(kept) => (kept.db, kept.file),
            None => {
                let mut db = self.noted("opened", open())?;
                self.noted(
                    "brought to this version's format",
                    upgrade::run(&mut db, &files::space(spaces, self.group)),
                )?;
                self.opened.files().failed.remove(&self.group);
                (
                    db,
                    files::identity(spaces, self.group)?.ok_or(Error::Invalid)?,
                )
            }
        };
        let result = f(&mut db);
        if result.as_ref().err().is_none_or(Error::is_answer) {
            let used = Instant::now();
            self.opened.keep(self.group, Kept { db, file, used });
        }
        result
    }

    /// Tell whoever runs the server why the Group's file can't be used: once,
    /// until it can be again. Others hear only that there is a fault.
    fn noted<T>(&self, step: &str, result: Result<T>) -> Result<T> {
        if let Some(fault) = result.as_ref().err().filter(|e| !e.is_answer()) {
            if self.opened.files().failed.insert(self.group) {
                let group = hex::encode(self.group);
                eprintln!("Group {group} could not be {step}: {}.", fault.reason());
            }
        }
        result
    }

    pub(crate) fn take(&self) -> Option<Connection> {
        let kept = self.opened.files().kept.remove(&self.group);
        kept.map(|kept| kept.db)
    }
}

#[cfg(test)]
impl Opened {
    /// How many use or wait for `group`.
    pub(crate) fn users(&self, group: Id) -> usize {
        self.files().locks.get(&group).map_or(0, Weak::strong_count)
    }
    /// How many files are open that nobody uses.
    pub(crate) fn unused(&self) -> usize {
        self.files().kept.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Service, SoftwareKey};

    #[test]
    fn the_file_unused_for_longest_is_closed_first_and_an_idle_one_too() {
        let opened = Opened::default();
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join(hex::encode([0; 16]))).unwrap();
        std::fs::write(files::space(root.path(), [0; 16]), "").unwrap();
        let keep = |n: u8, s| {
            let db = Connection::open_in_memory().unwrap();
            let file = files::identity(root.path(), [0; 16]).unwrap().unwrap();
            opened.keep(
                [n; 16],
                Kept {
                    db,
                    file,
                    used: at(s),
                },
            );
        };
        let has = |n: u8| opened.files().kept.contains_key(&[n; 16]);
        for n in 0..KEPT as u8 {
            keep(n, u64::from(n));
        }
        // Group 0 is used again, so Group 1 is now the oldest.
        keep(0, 64);
        keep(100, 65);
        assert_eq!(opened.files().kept.len(), KEPT);
        assert!(has(0) && !has(1) && has(2) && has(100));
        // Somebody is about to use Group 2: the next oldest goes instead, and
        // nobody waits.
        opened.hold([2; 16], |_| keep(102, 66));
        assert_eq!(opened.files().kept.len(), KEPT);
        assert!(has(2) && !has(3) && has(4) && has(102));
        // Used up again: none of that leaves an entry behind for good.
        opened.close([102; 16]);
        assert_eq!(opened.files().locks.len(), 1);

        // Group 0 has been idle for just under the limit, Group 63 for all of it.
        keep(101, 663);
        assert!(has(0) && has(100) && has(101) && !has(63));
        assert_eq!(opened.files().kept.len(), 3);
    }

    /// Whoever runs the server reads why a Group's file can't be used: once,
    /// and again only after it could be used in between. A refusal is no such
    /// line.
    #[test]
    fn a_file_that_fails_is_told_once_until_it_opens_again() {
        let root = tempfile::tempdir().unwrap();
        let [owner, stranger] = [3, 4].map(|n| SoftwareKey::from_secret_bytes(&[n; 32]).unwrap());
        let mut store = Service::open(root.path()).unwrap();
        let group = store.create(&owner, [1; 16], "Atlas", "Mina").unwrap();
        let group = group.group;
        let failed = |store: &Service| store.opened.files().failed.clone();
        store.opened.close(group);
        assert!(store.session(group, &stranger).is_err());
        assert!(failed(&store).is_empty());
        let file = files::space(&root.path().join("spaces"), group);
        let away = root.path().join("away");
        for _ in 0..2 {
            store.opened.close(group);
            std::fs::rename(&file, &away).unwrap();
            for _ in 0..2 {
                let fault = store.session(group, &owner).err().unwrap();
                assert!(!fault.is_answer(), "{fault:?}");
                assert_eq!(failed(&store), HashSet::from([group]));
            }
            std::fs::rename(&away, &file).unwrap();
            assert!(store.session(group, &owner).is_ok());
            assert!(failed(&store).is_empty());
        }
    }
}
