//! The running total of a limited Group's logical bytes.
//!
//! `usage_v1.sql` counts every row there is, which takes longer the more a
//! Group holds. A limited Group also keeps the sum in its file, in
//! `usage_total`, and triggers on each counted table keep it right in the
//! transaction of the change. They are part of the file, so an older server
//! that writes to it runs them too.
//!
//! No write reads the total: the policy decides nothing, and
//! [`crate::Service::usage`] reports the full count. It is kept for older
//! servers that open the file and still enforce a budget with it.
//!
//! An older server can also add one of the tables that come with first use,
//! and that table has no triggers then. That is seen before the total is used,
//! and all is counted once more. When a file is opened, the full count checks
//! the total. If they differ, it is set aside until a policy refresh replaces
//! it.
use crate::{limits::measure, Connection, Result};
use rusqlite::OptionalExtension;

/// Counted tables, the fixed bytes of a row and the column whose length is
/// added. Must charge what `usage_v1.sql`, `bots::usage_bytes` and
/// `message_files::usage_bytes` and `reactions::usage_bytes` count.
const CHARGES: [(&str, u32, Option<&str>); 21] = [
    ("space", 26, Some("name")),
    ("members", 18, Some("display")),
    ("devices", 98, None),
    ("bots", 114, Some("name")),
    ("channels", 33, Some("name")),
    ("channel_members", 32, None),
    ("channel_bots", 32, None),
    ("receipts", 137, None),
    ("invites", 42, None),
    ("pending", 98, Some("display")),
    ("messages", 169, Some("signed")),
    // Added with first use.
    ("approved_joins", 81, None),
    ("message_meta", 32, Some("signed")),
    ("mentions", 40, None),
    ("bot_receipts", 80, None),
    // Files (`message_files::usage_bytes`), added with first use.
    ("file_uploads", 271, Some("name")),
    ("file_chunks", 24, Some("bytes")),
    ("message_files", 16, Some("signed")),
    ("reactions", crate::reactions::REACTION_BYTES, Some("emoji")),
    ("reaction_versions", crate::reactions::VERSION_BYTES, None),
    ("bot_asks", 72, None),
];

fn triggers(table: &str, fixed: u32, column: Option<&str>) -> String {
    let charge = |row: &str| match column {
        Some(column) => format!("({fixed}+length(CAST({row}.{column} AS BLOB)))"),
        None => fixed.to_string(),
    };
    let trigger = |event: &str, on: &str, change: String| {
        let name = format!("usage_v1_{table}_{event}");
        format!(
            "DROP TRIGGER IF EXISTS {name};
             CREATE TRIGGER {name} AFTER {on} ON {table}
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes{change}; END;"
        )
    };
    let mut sql = trigger("insert", "INSERT", format!("+{}", charge("NEW")));
    sql += &trigger("delete", "DELETE", format!("-{}", charge("OLD")));
    if let Some(column) = column {
        let change = format!("-{}+{}", charge("OLD"), charge("NEW"));
        sql += &trigger("update", &format!("UPDATE OF {column}"), change);
    }
    sql
}

/// The total of this Group, from inside a write transaction. Counts all rows
/// only when the file has no total yet or can't be relied on.
pub(crate) fn total(db: &Connection) -> Result<u64> {
    if let Some(total) = kept(db)? {
        return Ok(total);
    }
    let mut sql = String::from(
        "DROP TABLE IF EXISTS temp.usage_stale;
         CREATE TABLE IF NOT EXISTS usage_total (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            logical_bytes INTEGER NOT NULL
         ) STRICT;",
    );
    for (table, fixed, column) in CHARGES {
        if crate::bots::has_table(db, table)? {
            sql += &triggers(table, fixed, column);
        }
    }
    db.execute_batch(&sql)?;
    let total = count(db)?;
    db.execute(
        "INSERT OR REPLACE INTO usage_total VALUES(1,?)",
        [i64::try_from(total).map_err(|_| crate::Error::Invalid)?],
    )?;
    Ok(total)
}

/// Compare the total of a file that was just opened with the full count. This
/// only notes a difference, in memory: opening a file never changes it.
pub(crate) fn audit(db: &Connection) -> Result<()> {
    if let Some(total) = kept(db)? {
        if total != count(db)? {
            db.execute_batch("CREATE TEMP TABLE usage_stale(singleton)")?;
        }
    }
    Ok(())
}

/// The total, if every counted table there is has its triggers and nothing
/// showed that it is wrong. Reads the schema and one row.
fn kept(db: &Connection) -> Result<Option<u64>> {
    let tables = CHARGES.map(|(table, ..)| format!("'{table}'")).join(",");
    let complete: bool = db.query_row(
        &format!(
            "SELECT coalesce(max(type='table' AND name='usage_total'),0)
                AND sum(type='table' AND name IN ({tables}))
                  = sum(type='trigger' AND name GLOB 'usage_v1_*_insert')
                AND NOT EXISTS(SELECT 1 FROM sqlite_temp_schema WHERE name='usage_stale')
             FROM sqlite_schema"
        ),
        [],
        |r| r.get(0),
    )?;
    if !complete {
        return Ok(None);
    }
    let total: Option<i64> = db
        .query_row("SELECT logical_bytes FROM usage_total", [], |r| r.get(0))
        .optional()?;
    Ok(total.and_then(|total| u64::try_from(total).ok()))
}

/// The full count. A staged Space that nobody initialized yet has no rows.
fn count(db: &Connection) -> Result<u64> {
    match db.query_row("SELECT EXISTS(SELECT 1 FROM space)", [], |r| r.get(0))? {
        true => Ok(measure(db)?.logical_bytes),
        false => Ok(0),
    }
}

#[cfg(test)]
mod tests;
