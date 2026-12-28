//! Bot key bindings in local mode: this device, as the runner of the bots
//! it holds keys for, signs each one's binding (Group, this member, the
//! assigned bot ID, the bot's public key, this device) once it knows the
//! ID, so other members can check what those bots sign. Readers keep a key
//! only when it verifies against the owner's current devices and the live
//! directory (`spaces_client::Client::bot_keys`).
//!
//! A bind that fails (an older server, a stop, a bot not enabled yet) is
//! retried by the next [`bind_unbound`]; one the server took is remembered
//! so it is not sent again.
use super::Result;
use rusqlite::{params, Connection};
use spaces_client::Client;
use spaces_core::wire::SpaceSigner;
use spaces_core::Id;

fn table(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS bot_key_binds (
            scope TEXT NOT NULL,
            bot BLOB NOT NULL,
            key BLOB NOT NULL,
            PRIMARY KEY(scope, bot)
         );",
    )?;
    Ok(())
}

/// Bind each bot this profile runs in `scope` that the server has not taken
/// a binding for yet. Best effort: a refusal leaves it for the next call.
pub(super) async fn bind_unbound<K: SpaceSigner + ?Sized>(
    db: &mut Connection,
    client: &mut Client<'_, K>,
    scope: &str,
) -> Result<()> {
    table(db)?;
    for (bot, key) in super::requests::local_bots(db, scope)? {
        let done: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM bot_key_binds WHERE scope=? AND bot=? AND key=?)",
            params![scope, bot, key.as_bytes().as_slice()],
            |r| r.get(0),
        )?;
        if done || client.bind_bot_key(bot, key).await.is_err() {
            continue;
        }
        db.execute(
            "INSERT OR REPLACE INTO bot_key_binds VALUES(?,?,?)",
            params![scope, bot, key.as_bytes().as_slice()],
        )?;
    }
    Ok(())
}

/// Whether a bot this profile runs in `scope` has no binding the server took.
fn any_unbound(db: &Connection, scope: &str) -> Result<bool> {
    table(db)?;
    for (bot, key) in super::requests::local_bots(db, scope)? {
        let done: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM bot_key_binds WHERE scope=? AND bot=? AND key=?)",
            params![scope, bot, key.as_bytes().as_slice()],
            |r| r.get(0),
        )?;
        if !done {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The runner's catch-up as its bot polls (after a restart, or a bind that
/// failed when it committed): connects only when something is unbound.
pub(super) async fn catch_up(profile: &mut super::Profile, scope: &str) {
    if any_unbound(&profile.db, scope).unwrap_or(false) {
        after_commit(profile, scope).await;
    }
}

/// [`bind_unbound`] on a fresh connection, after a registration or approval
/// settled. Its failure never fails the command that committed.
pub(super) async fn after_commit(profile: &mut super::Profile, scope: &str) {
    if let Ok(mut client) = super::connect(&profile.groups, scope).await {
        let _ = bind_unbound(&mut profile.db, &mut client, scope).await;
    }
}

/// The verified keys of other people's live bots in `scope` (local mode):
/// the bots the directory lists active, minus `mine`, read with `bot.keys`
/// in `place` and kept only when their binding checks against `devices`.
pub(super) async fn others<K: SpaceSigner + ?Sized>(
    client: &mut Client<'_, K>,
    directory: &spaces_client::GroupDirectory,
    place: Id,
    mine: &[(Id, spaces_core::PublicKey)],
    devices: &[(Id, spaces_core::PublicKey)],
) -> spaces_client::Result<Vec<(Id, spaces_core::PublicKey)>> {
    let live: Vec<(Id, Id)> = directory
        .bots
        .iter()
        .filter(|b| !b.inactive)
        .map(|b| (b.id, b.owner_member_id))
        .collect();
    let mut asked: Vec<Id> = live
        .iter()
        .map(|(b, _)| *b)
        .filter(|b| !mine.iter().any(|(m, _)| m == b))
        .collect();
    asked.sort_unstable();
    asked.dedup();
    let mut out = Vec::new();
    for chunk in asked.chunks(spaces_core::wire::private::MAX_PEOPLE) {
        out.extend(client.bot_keys(chunk, place, &live, devices).await?);
    }
    Ok(out)
}
