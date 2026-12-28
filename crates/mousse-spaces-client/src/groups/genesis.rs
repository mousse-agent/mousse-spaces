//! Send a new Group's genesis from the device that created it (Groups
//! stage 4).
//!
//! A create journals the Group here; the genesis goes out right after a
//! create on a private server, and otherwise on the next `groups.list` that
//! reached the Group (a hosted Group needs an `open` pass, which a create
//! does not have, and asking for one here would raise `pass.needed`). Only
//! this profile's enrolled device for that Group ever sends it, and only for
//! Groups it created through this build: nothing is sent for any other
//! Group. A failure never fails the create.
//!
//! The signed bytes are kept once made, so a retry after a lost reply sends
//! the same bytes, which the server answers with `ok`. A definitive refusal
//! (an older Group, another device, a conflict) ends it; so do
//! [`ATTEMPTS`] attempts without an answer, so a server without
//! `group.genesis` is not asked forever.
use super::{connect, Profile};
use crate::Result;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use std::time::Duration;

/// Attempts before giving up on a server that never answers.
const ATTEMPTS: i64 = 8;
/// How long one attempt may take, login included.
const WAIT: Duration = Duration::from_secs(10);

fn table(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS genesis_outbox (
            scope TEXT PRIMARY KEY,
            signed BLOB,
            attempts INTEGER NOT NULL DEFAULT 0
         ) STRICT;",
    )?;
    Ok(())
}

/// Journal a Group this device just created, by its handle.
pub(super) fn journal(db: &Connection, handle: &str) -> Result<()> {
    table(db)?;
    db.execute(
        "INSERT OR IGNORE INTO genesis_outbox(scope) VALUES(?)",
        [handle],
    )?;
    Ok(())
}

/// Right after a successful create, whose result names the Group as
/// `groupId`: journal it and, on a private server, send its genesis now.
/// Never fails the create.
pub(super) async fn submit_after_create(profile: &mut Profile, created: &Value) {
    let Some(handle) = created["groupId"].as_str() else {
        return;
    };
    if journal(&profile.db, handle).is_err() {
        return;
    }
    let private = profile
        .groups
        .iter()
        .any(|b| b.handle == handle && b.hosted().is_none());
    if private {
        let _ = send(profile, handle).await;
    }
}

/// After `groups.list` reached the Group: send a genesis still journaled.
pub(super) async fn retry(profile: &mut Profile, handle: &str) {
    let _ = send(profile, handle).await;
}

async fn send(profile: &mut Profile, handle: &str) -> Result<()> {
    let journaled: bool = profile.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='genesis_outbox')",
        [],
        |r| r.get(0),
    )?;
    if !journaled {
        return Ok(());
    }
    let Some((saved, attempts)) = profile
        .db
        .query_row(
            "SELECT signed,attempts FROM genesis_outbox WHERE scope=?",
            [handle],
            |r| Ok((r.get::<_, Option<Vec<u8>>>(0)?, r.get::<_, i64>(1)?)),
        )
        .optional()?
    else {
        return Ok(());
    };
    let done = |db: &Connection| -> Result<()> {
        db.execute("DELETE FROM genesis_outbox WHERE scope=?", [handle])?;
        Ok(())
    };
    if attempts >= ATTEMPTS {
        return done(&profile.db);
    }
    profile.db.execute(
        "UPDATE genesis_outbox SET attempts=attempts+1 WHERE scope=?",
        [handle],
    )?;
    let Ok(Ok(mut client)) = tokio::time::timeout(WAIT, connect(&profile.groups, handle)).await
    else {
        return Ok(());
    };
    let signed = match saved {
        Some(signed) => signed,
        None => {
            let signed = client.prepare_genesis(spaces_client::now()?)?;
            profile.db.execute(
                "UPDATE genesis_outbox SET signed=? WHERE scope=?",
                params![signed, handle],
            )?;
            signed
        }
    };
    use spaces_client::Error::*;
    match tokio::time::timeout(WAIT, client.send_genesis(&signed)).await {
        // Stored, or refused for good: an older Group, not the creating
        // device any more, other bytes already stored, or a bad record.
        Ok(Ok(()) | Err(Denied | Conflict | Invalid)) => done(&profile.db),
        // No answer, busy or a lost connection: the next list tries again.
        _ => Ok(()),
    }
}
