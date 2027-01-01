//! One format for every Group file. A new file gets it when it is created, an
//! older one when this build first opens it, in one transaction: either all
//! of it is there afterwards or the file is as it was. No older build opens
//! the file again ([`crate::version`]).
use crate::{
    before,
    bots::{has_column, has_table},
    stream, version, Connection, Id, Result,
};
use rusqlite::{params, TransactionBehavior::Immediate};
use spaces_core::wire::{
    identity::{identity, Records},
    Hash,
};
use std::path::Path;

/// What stands beside a message and goes with it, whether it expires or
/// somebody removes it.
const BESIDE: &str = "
    DELETE FROM message_meta WHERE message=OLD.id;
    DELETE FROM message_mentions WHERE message=OLD.id;
    DELETE FROM message_contexts WHERE message=OLD.id;
    DELETE FROM message_bodies WHERE message=OLD.id;
    DELETE FROM message_files WHERE message=OLD.id;
    DELETE FROM message_questions WHERE message=OLD.id;
    DELETE FROM file_chunks WHERE upload IN (SELECT id FROM file_uploads WHERE message=OLD.id);
    DELETE FROM file_uploads WHERE message=OLD.id;
    DELETE FROM reactions WHERE message_id=OLD.id;";

/// Bring a Group file that was just opened to this build's format. Plus keeps
/// backups of its own; elsewhere the file from before stays beside the new
/// one, and no change begins without it.
pub(crate) fn run(db: &mut Connection, file: &Path) -> Result<()> {
    stream::name_run(db)?;
    if version::current(db)? {
        return Ok(());
    }
    if version::hosted(db)? {
        return convert(db);
    }
    let done = before::keep(db, file).and_then(|()| convert(db));
    done.inspect_err(|_| {
        // Nothing changed, so it is of no use, and room may be what is missing.
        let _ = before::remove(file);
    })
}

fn convert(db: &mut Connection) -> Result<()> {
    let tx = db.transaction_with_behavior(Immediate)?;
    older(&tx)?;
    install(&tx)?;
    asked(&tx)?;
    if has_table(&tx, "older_reactions")? {
        tx.execute_batch(
            "INSERT INTO reactions SELECT * FROM older_reactions ORDER BY rowid;
             DROP TABLE older_reactions;",
        )?;
    }
    identities(&tx)?;
    stream::start(&tx)?;
    if has_table(&tx, "member_reads")? {
        tx.execute_batch(
            "INSERT INTO read_places(member,channel,parent,seq)
                SELECT member_id,channel_id,x'',seq FROM member_reads WHERE seq>0;
             DROP TABLE member_reads;",
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// The message tables of a file that has none of the newer ones yet.
pub(crate) fn install(db: &Connection) -> Result<()> {
    db.execute_batch(include_str!("messages.sql"))?;
    db.execute_batch(&format!(
        "CREATE TRIGGER forget_message AFTER DELETE ON messages BEGIN {BESIDE}
            DELETE FROM mentions WHERE message=OLD.id;
            DELETE FROM message_changes WHERE message=OLD.id;
         END;
         CREATE TRIGGER remove_message AFTER UPDATE OF removed ON messages WHEN NEW.removed
         BEGIN {BESIDE} END;"
    ))?;
    version::raise(db)
}

/// What older builds added with first use, or kept for even older ones.
fn older(db: &Connection) -> Result<()> {
    for (table, column, kind) in [
        (
            "space",
            "retention_days",
            "INTEGER NOT NULL DEFAULT 0 CHECK(retention_days BETWEEN 0 AND 36500)",
        ),
        (
            "file_uploads",
            "device",
            "BLOB CHECK(device IS NULL OR length(device)=16)",
        ),
        (
            "messages",
            "parent",
            "BLOB CHECK(parent IS NULL OR length(parent)=16)",
        ),
        (
            "messages",
            "also",
            "INTEGER NOT NULL DEFAULT 0 CHECK(also IN (0,1) AND (NOT also OR parent IS NOT NULL))",
        ),
        (
            "messages",
            "removed",
            "INTEGER NOT NULL DEFAULT 0 CHECK(removed IN (0,1))",
        ),
        (
            "messages",
            "clock",
            "INTEGER NOT NULL DEFAULT 0 CHECK(clock>=0)",
        ),
    ] {
        if has_table(db, table)? && !has_column(db, table, column)? {
            db.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {kind};"))?;
        }
    }
    for table in ["mentions", "reactions"] {
        if has_table(db, table)? {
            db.execute_batch(&format!("ALTER TABLE {table} RENAME TO older_{table};"))?;
        }
    }
    db.execute_batch("DROP INDEX IF EXISTS reactions_by_member;")?;
    let triggers: Vec<String> = db
        .prepare(
            "SELECT name FROM sqlite_schema WHERE type='trigger' AND (name GLOB 'usage_v1_*'
             OR name IN ('forget_message_meta','forget_message_mentions','forget_message_files',
                'forget_message_body','forget_reactions','forget_bot_asks'))",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for name in triggers {
        db.execute_batch(&format!("DROP TRIGGER {name};"))?;
    }
    // A running total for servers that enforced a budget, digests that
    // `message_identity` holds too, and versions of the reactions alone.
    db.execute_batch(
        "DROP TABLE IF EXISTS usage_total;
         DROP TABLE IF EXISTS reaction_versions;
         DROP TABLE IF EXISTS reaction_clock;
         DROP TABLE IF EXISTS purged_file_records;",
    )?;
    Ok(())
}

/// Whom messages ask is one table now. The bots' cursors go on in it.
fn asked(db: &Connection) -> Result<()> {
    if !has_table(db, "older_mentions")? {
        return Ok(());
    }
    if has_table(db, "bot_asks")? {
        db.execute_batch(
            "INSERT OR IGNORE INTO mentions(seq,message,bot,root,caller)
                SELECT a.seq,a.message,a.bot,a.root,a.caller FROM bot_asks a
                JOIN messages m ON m.id=a.message JOIN bots b ON b.id=a.bot;
             DROP TABLE bot_asks;",
        )?;
    }
    db.execute_batch(
        "INSERT OR IGNORE INTO mentions(seq,message,bot,root)
            SELECT a.seq,a.message,a.bot,a.message FROM older_mentions a
            JOIN messages m ON m.id=a.message JOIN bots b ON b.id=a.bot;
         DELETE FROM sqlite_sequence WHERE name='mentions';
         UPDATE sqlite_sequence SET name='mentions' WHERE name='older_mentions';
         DROP TABLE older_mentions;",
    )?;
    Ok(())
}

/// Every message with an annotation has a stored identity from now on; older
/// builds kept none for one that had nothing else.
fn identities(db: &Connection) -> Result<()> {
    let mut q = db.prepare(
        "SELECT m.id,m.digest,a.signed FROM messages m JOIN message_meta a ON a.message=m.id
         WHERE NOT EXISTS(SELECT 1 FROM message_identity i WHERE i.id=m.id)",
    )?;
    let mut rows = q.query([])?;
    while let Some(r) = rows.next()? {
        let (id, digest, meta): (Id, Hash, Vec<u8>) = (r.get(0)?, r.get(1)?, r.get(2)?);
        let records =
            Records::of(Some(&meta), None, None, None, None).map_err(|_| crate::Error::Invalid)?;
        db.execute(
            "INSERT INTO message_identity VALUES(?,?,1)",
            params![id, identity(&digest, &records)],
        )?;
    }
    Ok(())
}
