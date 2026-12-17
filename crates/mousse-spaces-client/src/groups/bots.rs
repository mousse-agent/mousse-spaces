//! A member's own bots. The bot key is made and kept here, in `client.sqlite`;
//! the parent sees only bot IDs and names. Registering and removing go through
//! the same opId journal as the other Group edits.
use super::{commands, commands::token, connect, counter, object, Profile};
use crate::{profile::fixed, Result, INVALID, STORAGE};
use mousse_net_core::identity::SoftwareKey;
use rusqlite::params;
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_core::wire::Action;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Register {
    group_id: String,
    op_id: String,
    expected_revision: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Remove {
    group_id: String,
    op_id: String,
    expected_revision: String,
    bot_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Group {
    group_id: String,
}

fn bot_name(name: &str) -> bool {
    let chars = name.chars().count();
    (1..=120).contains(&chars) && name.trim() == name && !name.chars().any(char::is_control)
}

/// A fresh bot key. Kept only together with the journal entry of the
/// registration that names it.
fn new_key() -> Result<SoftwareKey> {
    loop {
        let secret = Zeroizing::new(spaces_client::random::<32>()?);
        if let Ok(key) = SoftwareKey::from_secret_bytes(&secret) {
            return Ok(key);
        }
    }
}

/// The local side of a committed bot command: a registration binds its bot ID
/// to the key of its journal entry (unless that bot was since removed); a
/// removal forgets the key for good. Also run by `groups.commands.status`, so
/// a stop between the commit and this step is finished later.
pub(super) fn settle(
    db: &rusqlite::Connection,
    scope: &str,
    request: &Value,
    receipt: &commands::Receipt,
) -> Result<()> {
    match request["kind"].as_str() {
        Some("bots.register") => {
            let bot = receipt.id.ok_or(STORAGE)?;
            let op = request["opId"].as_str().ok_or(STORAGE)?;
            db.execute(
                "UPDATE bot_keys SET bot=? WHERE scope=? AND op_id=? AND removed=0",
                params![bot, scope, op],
            )?;
        }
        Some("bots.remove") => {
            let bot: [u8; 16] = fixed(request["botId"].as_str().ok_or(STORAGE)?)?;
            db.execute(
                "UPDATE bot_keys SET secret=NULL, removed=1 WHERE scope=? AND bot=?",
                params![scope, bot],
            )?;
        }
        _ => {}
    }
    Ok(())
}

/// Proof that the server refused a new command, so it never committed.
fn refused(failure: &crate::Failure) -> bool {
    matches!(failure.code(), "stale_revision" | "invalid_request")
}

/// `groups.bots.register`: register a bot owned by this member. The server
/// enables a member's own bot at once, run by this device. The key is made
/// once per opId and kept with its journal entry, so a retry registers the
/// same key, and a retry after the bot was removed never brings it back.
pub(super) async fn register(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Register = object(input)?;
    if !token(&req.op_id) || !bot_name(&req.name) {
        return Err(INVALID);
    }
    let expected = counter(&req.expected_revision)?;
    if !profile.groups.iter().any(|g| g.handle == req.group_id) {
        return Err(crate::DENIED);
    }
    let request = json!({"kind":"bots.register","opId":req.op_id,
        "expectedRevision":req.expected_revision,"name":req.name});
    let text = request.to_string();
    let journaled: bool = profile.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM commands WHERE scope=? AND op_id=?)",
        params![req.group_id, req.op_id],
        |r| r.get(0),
    )?;
    let receipt = if journaled {
        // Replays the kept command (or refuses a changed request); never a new key.
        commands::execute(
            &mut profile.db,
            &profile.endpoint,
            &profile.groups,
            &req.group_id,
            &req.op_id,
            &text,
            expected,
            None,
        )
        .await?
    } else {
        let owner = {
            let mut client = connect(&profile.endpoint, &profile.groups, &req.group_id).await?;
            client.group_directory().await?.my_member_id
        };
        let key = new_key()?;
        let action = Action::RegisterBot {
            name: req.name.clone(),
            key: key.public_key(),
            owner,
        };
        let secret = Zeroizing::new(*key.secret_bytes());
        let sent = commands::execute_with(
            &mut profile.db,
            &profile.endpoint,
            &profile.groups,
            &req.group_id,
            &req.op_id,
            &text,
            expected,
            Some(action),
            Some(commands::BotKey {
                name: &req.name,
                secret: &secret,
            }),
        )
        .await;
        match sent {
            Ok(receipt) => receipt,
            Err(failure) => {
                if refused(&failure) {
                    // The server refused it: nothing committed, so nothing is kept.
                    profile.db.execute(
                        "DELETE FROM bot_keys WHERE scope=? AND op_id=?",
                        params![req.group_id, req.op_id],
                    )?;
                    profile.db.execute(
                        "DELETE FROM commands WHERE scope=? AND op_id=?",
                        params![req.group_id, req.op_id],
                    )?;
                }
                return Err(failure);
            }
        }
    };
    settle(&profile.db, &req.group_id, &request, &receipt)?;
    commands::output(profile, &req.group_id, &request, &receipt)
}

/// `groups.bots.remove`: remove a bot (its owner, or a moderator). This
/// profile forgets the key of a bot it ran once the removal committed.
pub(super) async fn remove(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Remove = object(input)?;
    if !token(&req.op_id) {
        return Err(INVALID);
    }
    let bot: [u8; 16] = fixed(&req.bot_id)?;
    let expected = counter(&req.expected_revision)?;
    let request =
        json!({"kind":"bots.remove","expectedRevision":req.expected_revision,"botId":req.bot_id});
    let receipt = commands::execute(
        &mut profile.db,
        &profile.endpoint,
        &profile.groups,
        &req.group_id,
        &req.op_id,
        &request.to_string(),
        expected,
        Some(Action::RemoveBot(bot)),
    )
    .await?;
    settle(&profile.db, &req.group_id, &request, &receipt)?;
    commands::output(profile, &req.group_id, &request, &receipt)
}

/// `groups.bots.list`: the bots this profile runs in a Group (it holds their
/// keys), read locally. Never a key.
pub(super) fn list(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Group = object(input)?;
    if !profile.groups.iter().any(|g| g.handle == req.group_id) {
        return Err(crate::DENIED);
    }
    let mut query = profile
        .db
        .prepare("SELECT bot,name FROM bot_keys WHERE scope=? AND bot IS NOT NULL AND removed=0 AND secret IS NOT NULL ORDER BY bot")?;
    let bots = query
        .query_map([&req.group_id], |r| {
            Ok(json!({"botId":hex::encode(r.get::<_, [u8; 16]>(0)?),"name":r.get::<_, String>(1)?}))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(json!({"groupId":req.group_id,"bots":bots}))
}

/// `groups.bots.pending`: moderators only, bots registered for members who
/// have not approved them yet.
pub(super) async fn pending(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Group = object(input)?;
    let mut client = connect(&profile.endpoint, &profile.groups, &req.group_id).await?;
    let rows = client.pending_bots().await?;
    let bots: Vec<Value> = rows
        .into_iter()
        .map(|(bot, name, owner)| {
            json!({"botId":hex::encode(bot),"name":name,"ownerMemberId":hex::encode(owner)})
        })
        .collect();
    Ok(json!({"groupId":req.group_id,"bots":bots}))
}
