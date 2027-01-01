//! What ownership-transfer lookups need from channel history, kept so a
//! long channel is read once. Each channel's scan progress is saved after
//! every page, together with the transfer messages found on it: a later
//! lookup reads only what is newer than the last complete scan, and an
//! interrupted scan goes on from the page where it stopped. Only verified
//! messages with a transfer prefix, not written by a bot, are kept.
use super::{
    history::{Back, Pages},
    restored,
};
use crate::{Result, STORAGE};
use mousse_net_core::identity::PublicKey;
use rusqlite::{params, Connection, OptionalExtension};
use spaces_client::messages::{Post, Said, Text};
use spaces_core::Id;

/// A transfer message seen in a channel, as its signed message verified.
pub(super) struct Seen {
    #[cfg_attr(not(test), allow(dead_code))]
    pub seq: u64,
    pub author: PublicKey,
    pub text: String,
}

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS transfer_scans (
        scope TEXT NOT NULL, channel BLOB NOT NULL CHECK(length(channel)=16),
        member BLOB NOT NULL CHECK(length(member)=16),
        done INTEGER NOT NULL, top INTEGER, low INTEGER,
        PRIMARY KEY(scope, channel)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS transfer_seen (
        scope TEXT NOT NULL, channel BLOB NOT NULL CHECK(length(channel)=16),
        seq INTEGER NOT NULL, id BLOB NOT NULL CHECK(length(id)=16),
        member BLOB NOT NULL CHECK(length(member)=16), author BLOB NOT NULL,
        text TEXT NOT NULL,
        PRIMARY KEY(scope, channel, seq)
    ) STRICT;";

/// Create the cache tables. Both are disposable: a scan table of an
/// earlier shape (before it named the reader) is dropped with what it found
/// and created again, in one savepoint, so it also works inside a caller's
/// transaction.
fn tables(db: &Connection) -> Result<()> {
    let columns: Vec<String> = db
        .prepare("SELECT name FROM pragma_table_info('transfer_scans')")?
        .query_map([], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    if columns.is_empty() || columns.iter().any(|c| c == "member") {
        db.execute_batch(SCHEMA)?;
        return Ok(());
    }
    let rebuilt = db.execute_batch(&format!(
        "SAVEPOINT transfer_cache;
         DROP TABLE IF EXISTS transfer_scans;
         DROP TABLE IF EXISTS transfer_seen;
         {SCHEMA}
         RELEASE transfer_cache;"
    ));
    if rebuilt.is_err() {
        let _ = db.execute_batch("ROLLBACK TO transfer_cache; RELEASE transfer_cache;");
    }
    Ok(rebuilt?)
}

fn int(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| STORAGE)
}

/// Scan progress: every sequence up to `done` (down to the floor) was read,
/// and a pass in progress from `top` has read down to `low`.
struct Progress {
    done: u64,
    top: Option<u64>,
    low: Option<u64>,
}

/// How far `channel` was read for `reader`. A scan kept for another
/// membership (the Group left and joined again) is dropped: it starts over.
fn progress(db: &Connection, scope: &str, channel: &Id, reader: &Id) -> Result<Progress> {
    type Stored = (Vec<u8>, i64, Option<i64>, Option<i64>);
    let row: Option<Stored> = db
        .query_row(
            "SELECT member,done,top,low FROM transfer_scans WHERE scope=? AND channel=?",
            params![scope, channel],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let fresh = Progress {
        done: 0,
        top: None,
        low: None,
    };
    let Some((member, done, top, low)) = row else {
        return Ok(fresh);
    };
    if member != reader {
        drop_channel(db, scope, channel)?;
        return Ok(fresh);
    }
    let n = |v: i64| u64::try_from(v).map_err(|_| STORAGE);
    Ok(Progress {
        done: n(done)?,
        top: top.map(n).transpose()?,
        low: low.map(n).transpose()?,
    })
}

/// Forget how far `channel` was read, so that the next lookup reads all of it.
pub(super) fn drop_channel(db: &Connection, scope: &str, channel: &Id) -> Result<()> {
    tables(db)?;
    db.execute(
        "DELETE FROM transfer_seen WHERE scope=? AND channel=?",
        params![scope, channel],
    )?;
    db.execute(
        "DELETE FROM transfer_scans WHERE scope=? AND channel=?",
        params![scope, channel],
    )?;
    Ok(())
}

/// The text of a transfer message: one a person sent, in its first words.
fn kept<'a>(post: &'a Post, prefixes: &[&str]) -> Option<&'a str> {
    let Ok(Said {
        text: Text::Whole(text),
        edited: None,
        ..
    }) = &post.said
    else {
        return None;
    };
    let known = post.wrote.bot.is_none() && prefixes.iter().any(|p| text.starts_with(p));
    known.then_some(text)
}

/// Read what `channel` holds past its last complete scan, going on with an
/// interrupted scan from where it stopped, and keep the messages that start
/// with one of `prefixes`. A resumed scan is followed by one more pass from
/// the channel's head now, so the answer is never older than this call. A
/// failed page fails the call; what was read before it stays saved. Kept
/// messages at or below the retention floor are dropped as it is seen.
pub(super) async fn sync<P: Pages>(
    p: &mut P,
    db: &mut Connection,
    scope: &str,
    reader: Id,
    channel: Id,
    prefixes: &[&str],
) -> Result<()> {
    tables(db)?;
    let Progress {
        mut done,
        mut top,
        mut low,
    } = progress(db, scope, &channel, &reader)?;
    let mut resumed = matches!((top, low), (Some(_), Some(_)));
    let mut back = match (top, low) {
        (Some(_), Some(l)) => Back::from(channel, l),
        _ => {
            top = None;
            Back::new(channel)
        }
    };
    loop {
        let Some(page) = back.next(p).await? else {
            return Ok(());
        };
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let pass = *top.get_or_insert(page.head);
        // Up to `done` everything was read before.
        let mut reached = false;
        for post in &page.posts {
            if post.seq <= done {
                reached = true;
                continue;
            }
            if let Some(text) = kept(post, prefixes) {
                let wrote = &post.wrote;
                tx.execute(
                    "INSERT OR IGNORE INTO transfer_seen(scope,channel,seq,id,member,author,text)
                     VALUES(?,?,?,?,?,?,?)",
                    params![
                        scope,
                        channel,
                        int(post.seq)?,
                        post.id(),
                        wrote.member,
                        wrote.author.as_bytes().as_slice(),
                        text
                    ],
                )?;
            }
        }
        if page.floor > 0 {
            tx.execute(
                "DELETE FROM transfer_seen WHERE scope=? AND channel=? AND seq<=?",
                params![scope, channel, int(page.floor)?],
            )?;
        }
        low = Some(page.from);
        let finished = reached || page.from <= done.saturating_add(1) || !page.older;
        if finished {
            done = done.max(pass);
            (top, low) = (None, None);
        }
        tx.execute(
            "INSERT INTO transfer_scans(scope,channel,member,done,top,low) VALUES(?,?,?,?,?,?)
             ON CONFLICT(scope,channel) DO UPDATE SET member=excluded.member,
             done=excluded.done, top=excluded.top, low=excluded.low",
            params![
                scope,
                channel,
                reader,
                int(done)?,
                top.map(int).transpose()?,
                low.map(int).transpose()?
            ],
        )?;
        restored::heard(&tx, scope, channel, page.place)?;
        tx.commit()?;
        if finished {
            if !resumed {
                return Ok(());
            }
            // The resumed pass ended at the head of the call it began in:
            // catch up to this call's own head.
            resumed = false;
            back = Back::new(channel);
        }
    }
}

/// Keep scans only for `channels`, the Group's channels now: a removed
/// channel's scan and what it found are dropped.
pub(super) fn keep_channels(db: &Connection, scope: &str, channels: &[Id]) -> Result<()> {
    tables(db)?;
    let mut q = db.prepare("SELECT DISTINCT channel FROM transfer_scans WHERE scope=?")?;
    let stale: Vec<Id> = q
        .query_map([scope], |r| r.get::<_, [u8; 16]>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|c| !channels.contains(c))
        .collect();
    drop(q);
    for channel in stale {
        drop_channel(db, scope, &channel)?;
    }
    Ok(())
}

/// Drop everything kept for a Group this profile left.
pub(super) fn forget(db: &Connection, scope: &str) -> Result<()> {
    tables(db)?;
    db.execute("DELETE FROM transfer_seen WHERE scope=?", [scope])?;
    db.execute("DELETE FROM transfer_scans WHERE scope=?", [scope])?;
    Ok(())
}

/// The first kept message of `channel` by `author_member` starting with
/// `prefix`, newest first, that `f` picks: read one row at a time.
pub(super) fn find_map<T>(
    db: &Connection,
    scope: &str,
    channel: &Id,
    prefix: &str,
    author_member: &Id,
    mut f: impl FnMut(Seen) -> Option<T>,
) -> Result<Option<T>> {
    tables(db)?;
    let mut q = db.prepare(
        "SELECT seq,author,text FROM transfer_seen
         WHERE scope=?1 AND channel=?2 AND member=?4 AND substr(text,1,length(?3))=?3
         ORDER BY seq DESC",
    )?;
    let mut rows = q.query(params![scope, channel, prefix, author_member])?;
    while let Some(r) = rows.next()? {
        let seen = Seen {
            seq: u64::try_from(r.get::<_, i64>(0)?).map_err(|_| STORAGE)?,
            author: PublicKey::from_sec1(&r.get::<_, Vec<u8>>(1)?).map_err(|_| STORAGE)?,
            text: r.get(2)?,
        };
        if let Some(found) = f(seen) {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

/// Where the kept message `id` of `channel` committed, if it did.
pub(super) fn sent(db: &Connection, scope: &str, channel: &Id, id: &Id) -> Result<Option<u64>> {
    tables(db)?;
    let seq: Option<i64> = db
        .query_row(
            "SELECT seq FROM transfer_seen WHERE scope=? AND channel=? AND id=?",
            params![scope, channel, id],
            |r| r.get(0),
        )
        .optional()?;
    seq.map(|s| u64::try_from(s).map_err(|_| STORAGE))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::history::tests::{id, Channel};

    const CH: Id = [3; 16];
    const OFFER: &str = "[offer] ";
    /// The reader; every fake message is by member [2; 16].
    const ME: Id = [9; 16];
    const AUTHOR: Id = [2; 16];

    fn block<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    fn run_as(c: &mut Channel, db: &mut Connection, reader: Id) -> Result<usize> {
        let before = c.pages;
        block(sync(c, db, "g", reader, CH, &[OFFER]))?;
        Ok(c.pages - before)
    }

    fn run(c: &mut Channel, db: &mut Connection) -> Result<usize> {
        run_as(c, db, ME)
    }

    fn found_in(db: &Connection, scope: &str) -> Vec<u64> {
        let mut out = Vec::new();
        find_map(db, scope, &CH, OFFER, &AUTHOR, |s| {
            out.push(s.seq);
            None::<()>
        })
        .unwrap();
        out
    }

    fn found(db: &Connection) -> Vec<u64> {
        found_in(db, "g")
    }

    fn offers(c: &mut Channel, seqs: &[u64]) {
        for seq in seqs {
            c.texts.insert(*seq, format!("{OFFER}{seq}"));
        }
    }

    #[test]
    fn a_long_channel_is_read_once_and_then_only_what_is_new() {
        let mut db = Connection::open_in_memory().unwrap();
        let mut c = Channel::new(1_200);
        offers(&mut c, &[3, 600, 900, 1_190]);
        // Words that only an edit made an offer are none.
        c.edited = Some(900);
        assert_eq!(run(&mut c, &mut db), Ok(100));
        assert_eq!(found(&db), [1_190, 600, 3]);
        assert_eq!(sent(&db, "g", &CH, &id(600)), Ok(Some(600)));
        assert_eq!(sent(&db, "g", &CH, &id(601)), Ok(None));
        // The lookup stops at the first match, newest first.
        let first = find_map(&db, "g", &CH, OFFER, &AUTHOR, |s| Some(s.seq)).unwrap();
        assert_eq!(first, Some(1_190));
        // Nothing new: one page, which reaches what was read.
        assert_eq!(run(&mut c, &mut db), Ok(1));
        // 30 new messages, one an offer: only the pages that hold them.
        c.head = 1_230;
        offers(&mut c, &[1_222]);
        assert_eq!(run(&mut c, &mut db), Ok(3));
        assert_eq!(found(&db), [1_222, 1_190, 600, 3]);
    }

    #[test]
    fn a_scan_resumed_after_a_crash_catches_up_to_the_head_of_its_own_call() {
        let mut db = Connection::open_in_memory().unwrap();
        let mut c = Channel {
            fail_at: Some(40),
            ..Channel::new(1_200)
        };
        offers(&mut c, &[5, 1_100]);
        assert_eq!(run(&mut c, &mut db), Err(crate::Failure("unavailable")));
        // What the first 39 pages held is kept.
        assert_eq!(found(&db), [1_100]);
        // Meanwhile an acceptance arrived at 1,205: the recovery finishes
        // the old pass and then reads up to its own head, 1,212.
        c.head = 1_212;
        offers(&mut c, &[1_205]);
        assert_eq!(run(&mut c, &mut db), Ok(100 - 39 + 1));
        assert_eq!(found(&db), [1_205, 1_100, 5]);
        assert_eq!(run(&mut c, &mut db), Ok(1));
    }

    #[test]
    fn kept_rows_follow_the_floor_the_channel_and_the_membership() {
        let mut db = Connection::open_in_memory().unwrap();
        let mut c = Channel::new(300);
        offers(&mut c, &[10, 150, 290]);
        run(&mut c, &mut db).unwrap();
        assert_eq!(found(&db), [290, 150, 10]);
        // Retention moved past 150: what lies at or below it is dropped.
        c.floor = 150;
        c.head = 301;
        run(&mut c, &mut db).unwrap();
        assert_eq!(found(&db), [290]);
        // Another membership of this profile (left and joined again)
        // reads the channel afresh.
        assert_eq!(run_as(&mut c, &mut db, [8; 16]), Ok(151usize.div_ceil(12)));
        assert_eq!(found(&db), [290]);
        // The channel was removed: its scan and what it found are gone.
        keep_channels(&db, "g", &[[4; 16]]).unwrap();
        assert!(found(&db).is_empty());
        assert_eq!(run(&mut c, &mut db), Ok(151usize.div_ceil(12)));
    }

    #[test]
    fn another_text_or_another_groups_scan_is_never_kept() {
        let mut db = Connection::open_in_memory().unwrap();
        let mut c = Channel::new(30);
        c.texts.insert(10, format!("x{OFFER}"));
        run(&mut c, &mut db).unwrap();
        assert!(found(&db).is_empty());
        // Another Group's scan is its own, and leaving drops this one.
        offers(&mut c, &[31]);
        c.head = 31;
        run(&mut c, &mut db).unwrap();
        assert!(found_in(&db, "other").is_empty());
        assert_eq!(found(&db), [31]);
        forget(&db, "g").unwrap();
        assert!(found(&db).is_empty());
        let p = progress(&db, "g", &CH, &ME).unwrap();
        assert_eq!((p.done, p.top, p.low), (0, None, None));
    }

    #[test]
    fn a_cache_of_the_earlier_shape_is_dropped_and_rebuilt_with_its_rows() {
        let mut db = Connection::open_in_memory().unwrap();
        // The schema a scan left on de3bf11, with a scan and a kept row.
        db.execute_batch(
            "CREATE TABLE transfer_scans (
                scope TEXT NOT NULL, channel BLOB NOT NULL CHECK(length(channel)=16),
                done INTEGER NOT NULL, top INTEGER, low INTEGER,
                PRIMARY KEY(scope, channel)
            ) STRICT;
            CREATE TABLE transfer_seen (
                scope TEXT NOT NULL, channel BLOB NOT NULL CHECK(length(channel)=16),
                seq INTEGER NOT NULL, id BLOB NOT NULL CHECK(length(id)=16),
                member BLOB NOT NULL CHECK(length(member)=16), author BLOB NOT NULL,
                text TEXT NOT NULL,
                PRIMARY KEY(scope, channel, seq)
            ) STRICT;",
        )
        .unwrap();
        db.execute(
            "INSERT INTO transfer_scans VALUES('g',?,30,NULL,NULL)",
            params![CH],
        )
        .unwrap();
        db.execute(
            "INSERT INTO transfer_seen VALUES('g',?,7,?,?,x'00','[offer] 7')",
            params![CH, id(7), AUTHOR],
        )
        .unwrap();
        // Inside a caller's transaction, as leaving a Group runs it.
        {
            let tx = db.transaction().unwrap();
            forget(&tx, "other").unwrap();
            tx.commit().unwrap();
        }
        // The old scan and its row are gone; the channel is read afresh.
        assert!(found(&db).is_empty());
        let mut c = Channel::new(30);
        offers(&mut c, &[20]);
        assert_eq!(run(&mut c, &mut db), Ok(3));
        assert_eq!(found(&db), [20]);
        // Once rebuilt, the cache is kept.
        assert_eq!(run(&mut c, &mut db), Ok(1));
        assert_eq!(found(&db), [20]);
    }
}
