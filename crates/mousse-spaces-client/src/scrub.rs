//! No message text stays in `client.sqlite`.
//!
//! Earlier versions stored every sent message and pending bot reply whole. An open turns such rows into outlines,
//! which still answer retries, and wipes what SQLite left of the text. The profile does not open when that fails: it
//! is tried again at the next open, and nothing is lost meanwhile.
//!
//! That reads and rewrites the whole file, so it is only done when needed. The file itself tells: its triggers run in
//! every version that writes to it, and clear the mark of a wiped file in the transaction that stores the text.
//! A transaction that is rolled back takes that back too, but can leave its text in pages that were free before it. So
//! a wiped file also has `auto_vacuum=FULL`, which every version follows: it never keeps a free page.
use crate::{Result, STORAGE};
use rusqlite::{params, Connection, OptionalExtension};
use spaces_client::Outline;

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

/// Whether this column of a new row holds anything but an outline. An outline names its kind right behind the headers
/// of its two maps, the outer one with a length of one or two bytes. A whole message has the server's key there, 65
/// bytes long. What is not known to be an outline counts as text.
fn whole(column: &str) -> String {
    let kind = hex::encode(b"\x01\x78\x1emousse-spaces-draft-outline-v1");
    format!(
        "length({column})>0 AND (substr({column},3,2)=x'5841'
         OR (substr({column},6,33)<>x'{kind}' AND substr({column},7,33)<>x'{kind}'))"
    )
}

/// The triggers that notice text, by name.
fn triggers() -> [(&'static str, String); 4] {
    let drafts = whole("NEW.record");
    let replies = format!("NEW.text IS NOT NULL OR ({})", whole("NEW.draft"));
    [
        ("text_in_new_draft", "INSERT ON drafts", &drafts),
        ("text_in_draft", "UPDATE OF record ON drafts", &drafts),
        ("text_in_new_reply", "INSERT ON bot_replies", &replies),
        (
            "text_in_reply",
            "UPDATE OF draft,text ON bot_replies",
            &replies,
        ),
    ]
    .map(|(name, event, text)| {
        let sql = format!(
            "CREATE TRIGGER {name} AFTER {event} WHEN {text}
             BEGIN UPDATE wiped SET clean=0; END"
        );
        (name, sql)
    })
}

/// Sets up the mark and its triggers, within the transaction that opens the profile. The mark says nothing about the
/// time one of them was missing.
pub(crate) fn watch(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS wiped (
            id INTEGER PRIMARY KEY CHECK(id=1),
            clean INTEGER NOT NULL CHECK(clean IN (0,1))
        ) STRICT;
        INSERT OR IGNORE INTO wiped VALUES(1,0);",
    )?;
    for (name, sql) in triggers() {
        let found: Option<String> = db
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE type='trigger' AND name=?",
                [name],
                |r| r.get(0),
            )
            .optional()?;
        if found.as_ref() != Some(&sql) {
            db.execute_batch(&format!(
                "UPDATE wiped SET clean=0; DROP TRIGGER IF EXISTS {name}; {sql};"
            ))?;
        }
    }
    Ok(())
}

/// Nothing has stored text since the last wipe, and no free page may hold any.
fn is_wiped(db: &Connection) -> Result<bool> {
    let clean: bool = db.query_row("SELECT clean FROM wiped", [], |r| r.get(0))?;
    let full: i64 = db.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?;
    let free: i64 = db.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    Ok(clean && full == 1 && free == 0)
}

/// File names of uploads begun but not sent (`groups/files.rs`), removed
/// at every open. Only that table: drafts, outlines, receipts and every
/// other row stay. It needs no rewrite of the file: `secure_delete` (set by
/// [`leave_no_traces`]) overwrites what a delete frees, so the file is not
/// marked for the whole-file wipe below. The desktop begins those uploads
/// again and the server resumes each one.
fn remove_upload_names(db: &Connection) -> Result<()> {
    let uploads: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='file_uploads')",
        [],
        |r| r.get(0),
    )?;
    if uploads {
        // Builds before this one marked the file for a full wipe instead.
        db.execute_batch("DROP TRIGGER IF EXISTS text_in_file_upload; DELETE FROM file_uploads;")?;
    }
    Ok(())
}

/// Needs [`watch`] first, and the lock it was called under.
pub(crate) fn remove_text(db: &mut Connection) -> Result<()> {
    remove_upload_names(db)?;
    if is_wiped(db)? {
        return Ok(());
    }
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
    // Writes the whole file anew: what an earlier version deleted is still in its unused parts. A stop anywhere before
    // the mark is set has all of this done again.
    db.execute_batch("PRAGMA auto_vacuum=FULL; VACUUM; UPDATE wiped SET clean=1;")?;
    Ok(())
}
