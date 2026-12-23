//! No message text stays in `client.sqlite`.
//!
//! Earlier versions stored every sent message and pending bot reply whole. Each open turns such rows into outlines,
//! which still answer retries, and wipes what SQLite left of the text. The profile does not open when that fails: it
//! is tried again at the next open, and nothing is lost meanwhile.
use crate::{Result, STORAGE};
use rusqlite::{params, Connection};
use spaces_client::Outline;

/// The file's usual size limit in pages, and the room a conversion may use beyond it.
const PAGES: i64 = 24576;
const SPARE: i64 = 1024;

/// Must run before the first transaction. Deleted content is overwritten, and neither the journal of a finished
/// transaction nor a temporary file keeps a copy.
pub(crate) fn leave_no_traces(db: &Connection) -> Result<()> {
    db.execute_batch(
        "PRAGMA secure_delete=ON;
        PRAGMA temp_store=MEMORY;
        PRAGMA journal_mode=TRUNCATE;",
    )?;
    let secure: i64 = db.query_row("PRAGMA secure_delete", [], |r| r.get(0))?;
    let journal: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    if secure != 1 || journal != "truncate" {
        return Err(STORAGE);
    }
    Ok(())
}

pub(crate) fn remove_text(db: &mut Connection) -> Result<()> {
    // A row can need a new page before its old ones are free, also in a full file.
    db.pragma_update(None, "max_page_count", PAGES + SPARE)?;
    let tx = db.transaction()?;
    // One update for each row, so that its text makes room for its outline.
    for (table, column, emptied) in [
        ("drafts", "record", ""),
        ("bot_replies", "draft", ", text=NULL"),
    ] {
        let rows: Vec<i64> = tx
            .prepare(&format!(
                "SELECT rowid FROM {table} WHERE length({column})>0"
            ))?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for row in rows {
            let stored: Vec<u8> = tx.query_row(
                &format!("SELECT {column} FROM {table} WHERE rowid=?"),
                [row],
                |r| r.get(0),
            )?;
            if Outline::decode(&stored).is_ok() {
                continue;
            }
            // A damaged record could never be sent again. Its row stays, empty, so that its ID is still refused
            // instead of being taken for a new message.
            let outline = Outline::of_record(&stored).map_or(Vec::new(), |o| o.encode());
            tx.execute(
                &format!("UPDATE {table} SET {column}=?{emptied} WHERE rowid=?"),
                params![outline, row],
            )?;
        }
    }
    tx.execute(
        "UPDATE bot_replies SET text=NULL WHERE text IS NOT NULL",
        [],
    )?;
    tx.commit()?;
    // Writes the whole file anew: what an earlier version deleted is still in its unused parts. Done at each open, as
    // nothing tells whether an earlier version ran since the last one.
    db.execute_batch("VACUUM")?;
    db.pragma_update(None, "max_page_count", PAGES)?;
    Ok(())
}
