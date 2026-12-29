//! What ownership-transfer lookups need from channel history, kept so a
//! long channel is read once. Each channel's scan progress is saved after
//! every page, together with the transfer messages found on it: a later
//! lookup reads only what is newer than the last complete scan, and an
//! interrupted scan goes on from the page where it stopped. Only verified
//! messages with a transfer prefix, not written by a bot, are kept.
use super::history::{Back, Pages};
use crate::{Result, STORAGE};
use mousse_net_core::identity::PublicKey;
use rusqlite::{params, Connection, OptionalExtension};
use spaces_client::Row;
use spaces_core::Id;

/// A transfer message seen in a channel, as its signed message verified.
pub(super) struct Seen {
    #[cfg_attr(not(test), allow(dead_code))]
    pub seq: u64,
    pub member: Id,
    pub author: PublicKey,
    pub text: String,
}

fn tables(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS transfer_scans (
            scope TEXT NOT NULL, channel BLOB NOT NULL CHECK(length(channel)=16),
            done INTEGER NOT NULL, top INTEGER, low INTEGER,
            PRIMARY KEY(scope, channel)
        ) STRICT;
        CREATE TABLE IF NOT EXISTS transfer_seen (
            scope TEXT NOT NULL, channel BLOB NOT NULL CHECK(length(channel)=16),
            seq INTEGER NOT NULL, id BLOB NOT NULL CHECK(length(id)=16),
            member BLOB NOT NULL CHECK(length(member)=16), author BLOB NOT NULL,
            text TEXT NOT NULL,
            PRIMARY KEY(scope, channel, seq)
        ) STRICT;",
    )?;
    Ok(())
}

fn int(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| STORAGE)
}

/// How far `channel` was read: every sequence up to `done` (down to the
/// floor), and a pass in progress from `top` that has read down to `low`.
fn progress(db: &Connection, scope: &str, channel: &Id) -> Result<(u64, Option<u64>, Option<u64>)> {
    let row: Option<(i64, Option<i64>, Option<i64>)> = db
        .query_row(
            "SELECT done,top,low FROM transfer_scans WHERE scope=? AND channel=?",
            params![scope, channel],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((done, top, low)) = row else {
        return Ok((0, None, None));
    };
    let n = |v: i64| u64::try_from(v).map_err(|_| STORAGE);
    Ok((n(done)?, top.map(n).transpose()?, low.map(n).transpose()?))
}

fn kept(row: &Row, prefixes: &[&str]) -> bool {
    row.meta.as_ref().is_none_or(|m| m.bot.is_none())
        && prefixes.iter().any(|p| row.message.text.starts_with(p))
}

/// Read what `channel` holds past its last complete scan, going on with an
/// interrupted scan from where it stopped, and keep the messages that start
/// with one of `prefixes`. A failed page fails the call; what was read
/// before it stays saved.
pub(super) async fn sync<P: Pages>(
    p: &mut P,
    db: &mut Connection,
    scope: &str,
    channel: Id,
    prefixes: &[&str],
) -> Result<()> {
    tables(db)?;
    let (mut done, mut top, mut low) = progress(db, scope, &channel)?;
    let mut back = match (top, low) {
        (Some(_), Some(l)) => Back::from(channel, l),
        _ => {
            top = None;
            Back::new(channel)
        }
    };
    while let Some(page) = back.next(p).await? {
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let pass = *top.get_or_insert(page.head);
        // Newest first: below `done` everything was read before.
        let mut reached = false;
        for row in &page.rows {
            if row.seq <= done {
                reached = true;
                continue;
            }
            if kept(row, prefixes) {
                let m = &row.message;
                tx.execute(
                    "INSERT OR IGNORE INTO transfer_seen(scope,channel,seq,id,member,author,text)
                     VALUES(?,?,?,?,?,?,?)",
                    params![
                        scope,
                        channel,
                        int(row.seq)?,
                        m.id,
                        m.member,
                        m.author.as_bytes().as_slice(),
                        m.text
                    ],
                )?;
            }
        }
        if let Some(oldest) = page.rows.iter().map(|r| r.seq).min() {
            low = Some(oldest);
        }
        let finished = reached || page.older().is_none();
        if finished {
            done = done.max(pass);
            (top, low) = (None, None);
        }
        tx.execute(
            "INSERT INTO transfer_scans(scope,channel,done,top,low) VALUES(?,?,?,?,?)
             ON CONFLICT(scope,channel) DO UPDATE SET done=excluded.done, top=excluded.top, low=excluded.low",
            params![scope, channel, int(done)?, top.map(int).transpose()?, low.map(int).transpose()?],
        )?;
        tx.commit()?;
        if finished {
            break;
        }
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

/// The kept messages of `channel` starting with `prefix`, newest first.
pub(super) fn seen(db: &Connection, scope: &str, channel: &Id, prefix: &str) -> Result<Vec<Seen>> {
    tables(db)?;
    let mut q = db.prepare(
        "SELECT seq,member,author,text FROM transfer_seen
         WHERE scope=?1 AND channel=?2 AND substr(text,1,length(?3))=?3 ORDER BY seq DESC",
    )?;
    let rows = q.query_map(params![scope, channel, prefix], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, [u8; 16]>(1)?,
            r.get::<_, Vec<u8>>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (seq, member, author, text) = row?;
        out.push(Seen {
            seq: u64::try_from(seq).map_err(|_| STORAGE)?,
            member,
            author: PublicKey::from_sec1(&author).map_err(|_| STORAGE)?,
            text,
        });
    }
    Ok(out)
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

    fn block<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    fn run(c: &mut Channel, db: &mut Connection) -> Result<usize> {
        let before = c.pages;
        block(sync(c, db, "g", CH, &[OFFER]))?;
        Ok(c.pages - before)
    }

    fn found(db: &Connection) -> Vec<u64> {
        seen(db, "g", &CH, OFFER)
            .unwrap()
            .iter()
            .map(|s| s.seq)
            .collect()
    }

    #[test]
    fn a_long_channel_is_read_once_and_then_only_what_is_new() {
        let mut db = Connection::open_in_memory().unwrap();
        let mut c = Channel::new(1_200);
        for seq in [3, 600, 1_190] {
            c.texts.insert(seq, format!("{OFFER}{seq}"));
        }
        assert_eq!(run(&mut c, &mut db), Ok(100));
        assert_eq!(found(&db), [1_190, 600, 3]);
        assert_eq!(sent(&db, "g", &CH, &id(600)), Ok(Some(600)));
        assert_eq!(sent(&db, "g", &CH, &id(601)), Ok(None));
        // Nothing new: one page, which reaches what was read.
        assert_eq!(run(&mut c, &mut db), Ok(1));
        // 30 new messages, one an offer: only the pages that hold them.
        c.head = 1_230;
        c.texts.insert(1_222, format!("{OFFER}1222"));
        assert_eq!(run(&mut c, &mut db), Ok(3));
        assert_eq!(found(&db), [1_222, 1_190, 600, 3]);
    }

    #[test]
    fn an_interrupted_scan_goes_on_from_the_page_where_it_stopped() {
        let mut db = Connection::open_in_memory().unwrap();
        let mut c = Channel {
            fail_at: Some(40),
            ..Channel::new(1_200)
        };
        for seq in [5, 1_100] {
            c.texts.insert(seq, format!("{OFFER}{seq}"));
        }
        assert_eq!(run(&mut c, &mut db), Err(crate::Failure("unavailable")));
        // What the first 39 pages held is kept.
        assert_eq!(found(&db), [1_100]);
        // Meanwhile 12 more arrived: the rest of the pass, then the new page.
        c.head = 1_212;
        assert_eq!(run(&mut c, &mut db), Ok(100 - 39));
        assert_eq!(found(&db), [1_100, 5]);
        assert_eq!(run(&mut c, &mut db), Ok(2));
        assert_eq!(run(&mut c, &mut db), Ok(1));
    }

    #[test]
    fn another_text_or_another_groups_scan_is_never_kept() {
        let mut db = Connection::open_in_memory().unwrap();
        let mut c = Channel::new(30);
        c.texts.insert(10, format!("x{OFFER}"));
        run(&mut c, &mut db).unwrap();
        assert!(found(&db).is_empty());
        // Another Group's scan is its own, and leaving drops this one.
        c.texts.insert(31, format!("{OFFER}31"));
        c.head = 31;
        run(&mut c, &mut db).unwrap();
        assert!(seen(&db, "other", &CH, OFFER).unwrap().is_empty());
        assert_eq!(found(&db), [31]);
        forget(&db, "g").unwrap();
        assert!(found(&db).is_empty());
        assert_eq!(progress(&db, "g", &CH), Ok((0, None, None)));
    }
}
