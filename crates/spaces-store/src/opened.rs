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
use crate::{files, Connection, Error, Id, Result};
use std::{
    cell::RefCell,
    collections::HashMap,
    path::Path,
    time::{Duration, Instant},
};

/// Files kept at once. Past this the one unused for longest is closed.
const KEPT: usize = 64;
/// A file unused for this long is closed when another one is used.
const IDLE: Duration = Duration::from_secs(600);

struct Kept {
    db: Connection,
    file: files::Identity,
    used: Instant,
}

#[derive(Default)]
pub(crate) struct Opened(RefCell<HashMap<Id, Kept>>);

impl Opened {
    /// Run `f` on `group`'s kept file, or on the one `open` checks and opens.
    /// A refusal keeps the file: nobody without access can make the server
    /// check it again. After any other failure it is closed and checked anew.
    pub(crate) fn with<T>(
        &self,
        spaces: &Path,
        group: Id,
        open: impl FnOnce() -> Result<Connection>,
        f: impl FnOnce(&mut Connection) -> Result<T>,
    ) -> Result<T> {
        let kept = self.0.borrow_mut().remove(&group);
        let there = files::identity(spaces, group);
        let kept = kept.filter(|k| matches!(&there, Ok(Some(file)) if *file == k.file));
        let (mut db, file) = match kept {
            Some(kept) => (kept.db, kept.file),
            None => {
                let db = open()?;
                (db, files::identity(spaces, group)?.ok_or(Error::Invalid)?)
            }
        };
        let result = f(&mut db);
        if matches!(result, Ok(_) | Err(Error::Policy(_))) {
            let used = Instant::now();
            self.keep(group, Kept { db, file, used });
        }
        result
    }

    pub(crate) fn take(&self, group: Id) -> Option<Connection> {
        self.0.borrow_mut().remove(&group).map(|kept| kept.db)
    }

    fn keep(&self, group: Id, file: Kept) {
        let now = file.used;
        let mut kept = self.0.borrow_mut();
        kept.retain(|_, k| now.saturating_duration_since(k.used) < IDLE);
        if kept.len() >= KEPT {
            let oldest = kept.iter().min_by_key(|(_, k)| k.used).map(|(id, _)| *id);
            oldest.map(|id| kept.remove(&id));
        }
        kept.insert(group, file);
    }

    pub(crate) fn close(&self, group: Id) {
        drop(self.take(group));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let has = |n: u8| opened.0.borrow().contains_key(&[n; 16]);
        for n in 0..KEPT as u8 {
            keep(n, u64::from(n));
        }
        // Group 0 is used again, so Group 1 is now the oldest.
        keep(0, 64);
        keep(100, 65);
        assert_eq!(opened.0.borrow().len(), KEPT);
        assert!(has(0) && !has(1) && has(2) && has(100));

        // Group 0 has been idle for just under the limit, Group 63 for all of it.
        keep(101, 663);
        assert!(has(0) && has(100) && has(101) && !has(63));
        assert_eq!(opened.0.borrow().len(), 3);
    }
}
