//! A member's own bots. The bot key is made and kept here, in `client.sqlite`;
//! the parent sees only bot IDs and names. Registering and removing go through
//! the same opId journal as the other Group edits.
use super::{
    commands,
    commands::token,
    connect, counter,
    messages::{version, version_of},
    object, Profile,
};
use crate::{
    profile::{fixed, Binding, BotSession, Home, Hosted, MAX_BOT_SESSIONS, PASS_REQUIRED},
    Result, INVALID, STORAGE,
};
use mousse_net_core::identity::SoftwareKey;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_client::{messages::Text, BotClient, Mention, Outline, ReplyStatus};
use spaces_core::{
    wire::{self, bots::Place, Action},
    PublicKey,
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Prepare {
    group_id: String,
    op_id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Register {
    group_id: String,
    op_id: String,
    expected_revision: String,
    name: String,
    #[serde(default)]
    owner_member_id: Option<String>,
    #[serde(default)]
    public_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Approve {
    group_id: String,
    op_id: String,
    expected_revision: String,
    bot_id: String,
    public_key: String,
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
struct SetLook {
    group_id: String,
    op_id: String,
    expected_revision: String,
    bot_id: String,
    look: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Group {
    group_id: String,
}

/// Any length a name may have; past the old 120 characters only where the
/// server echoes `long-names-v1` (spaces-client checks that).
fn bot_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= spaces_core::MAX_LABEL_BYTES
        && name.trim() == name
        && !name.chars().any(char::is_control)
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

/// Find the local key row matching an uncompressed SEC1 public key.
fn find_key_op(
    db: &rusqlite::Connection,
    scope: &str,
    public_key: &[u8; 65],
) -> Result<Option<(String, Option<[u8; 16]>)>> {
    let mut query = db.prepare(
        "SELECT op_id,secret,bot FROM bot_keys WHERE scope=? AND removed=0 AND secret IS NOT NULL",
    )?;
    let mut rows = query.query([scope])?;
    while let Some(row) = rows.next()? {
        let op: String = row.get(0)?;
        let secret = Zeroizing::new(row.get::<_, [u8; 32]>(1)?);
        let bot: Option<[u8; 16]> = row.get(2)?;
        let key = SoftwareKey::from_secret_bytes(&secret).map_err(|_| STORAGE)?;
        if key.public_key().as_bytes() == public_key.as_slice() {
            return Ok(Some((op, bot)));
        }
    }
    Ok(None)
}

fn check_private_group(profile: &Profile, group_id: &str) -> Result<()> {
    let entry = profile
        .groups
        .iter()
        .find(|g| g.handle == group_id)
        .ok_or(crate::DENIED)?;
    if entry.hosted().is_some() {
        return Err(crate::Failure("unsupported"));
    }
    Ok(())
}

/// The local side of a committed bot command: a registration or approval binds
/// its bot ID to the key of its journal entry (unless that bot was since
/// removed); a removal forgets the key for good. Also run by
/// `groups.commands.status`, so a stop between the commit and this step is
/// finished later.
pub(super) fn settle(
    db: &rusqlite::Connection,
    groups: &[Binding],
    scope: &str,
    request: &Value,
    receipt: &commands::Receipt,
) -> Result<()> {
    match request["kind"].as_str() {
        Some("bots.register") => {
            if request.get("ownerMemberId").is_some() {
                return Ok(());
            }
            let bot = receipt.id.ok_or(STORAGE)?;
            let op = request["opId"].as_str().ok_or(STORAGE)?;
            db.execute(
                "UPDATE bot_keys SET bot=? WHERE scope=? AND op_id=? AND removed=0",
                params![bot, scope, op],
            )?;
        }
        Some("bots.approve") => {
            let bot: [u8; 16] = fixed(request["botId"].as_str().ok_or(STORAGE)?)?;
            let pub_bytes: [u8; 65] = fixed(request["publicKey"].as_str().ok_or(STORAGE)?)?;
            if let Some((key_op, _)) = find_key_op(db, scope, &pub_bytes)? {
                db.execute(
                    "UPDATE bot_keys SET bot=? WHERE scope=? AND op_id=? AND removed=0 AND (bot IS NULL OR bot=?)",
                    params![bot, scope, key_op, bot],
                )?;
            }
        }
        Some("bots.remove") => {
            let bot_hex = request["botId"].as_str().ok_or(STORAGE)?;
            let bot: [u8; 16] = fixed(bot_hex)?;
            if let Some(hosted) = groups
                .iter()
                .find(|g| g.handle == scope)
                .and_then(|g| g.hosted())
            {
                let secret: Option<Zeroizing<[u8; 32]>> = db
                    .query_row(
                        "SELECT secret FROM bot_keys WHERE scope=? AND bot=? AND secret IS NOT NULL",
                        params![scope, bot],
                        |r| Ok(Zeroizing::new(r.get(0)?)),
                    )
                    .optional()?;
                if let Some(secret) = secret {
                    if let Ok(key) = SoftwareKey::from_secret_bytes(&secret) {
                        hosted.bot_forget(key.public_key().fingerprint());
                    }
                }
            }
            db.execute(
                "UPDATE bot_keys SET secret=NULL, removed=1 WHERE scope=? AND bot=?",
                params![scope, bot],
            )?;
            // If an approval reply was lost before settling, also retire its prepared key
            // so a later `groups.commands.status` for that approval never revives the bot.
            let mut q = db.prepare("SELECT request FROM commands WHERE scope=?")?;
            let saved: Vec<String> = q
                .query_map([scope], |r| r.get(0))?
                .collect::<std::result::Result<_, _>>()?;
            for raw in saved {
                if let Ok(req) = serde_json::from_str::<Value>(&raw) {
                    if req["kind"].as_str() == Some("bots.approve")
                        && req["botId"].as_str() == Some(bot_hex)
                    {
                        if let Some(pub_hex) = req["publicKey"].as_str() {
                            if let Ok(pub_bytes) = fixed::<65>(pub_hex) {
                                if let Some((key_op, _)) = find_key_op(db, scope, &pub_bytes)? {
                                    // Never touch a key already bound to another bot: a stale,
                                    // rejected approval may name this bot with another bot's key.
                                    db.execute(
                                        "UPDATE bot_keys SET secret=NULL, removed=1 WHERE scope=? AND op_id=? AND (bot IS NULL OR bot=?)",
                                        params![scope, key_op, bot],
                                    )?;
                                }
                            }
                        }
                    }
                }
            }
            // A removed bot never reads mentions or replies again.
            for table in ["bot_starts", "bot_asks"] {
                db.execute(
                    &format!("DELETE FROM {table} WHERE scope=? AND bot=?"),
                    params![scope, bot],
                )?;
            }
            db.execute(
                "DELETE FROM bot_replies WHERE scope=? AND bot=?",
                params![scope, bot],
            )?;
        }
        _ => {}
    }
    Ok(())
}

/// Whether this profile runs an active bot with key fingerprint `hash` in `scope`.
pub(super) fn has_bot_key(db: &rusqlite::Connection, scope: &str, hash: &[u8; 32]) -> Result<bool> {
    let mut query = db.prepare(
        "SELECT secret FROM bot_keys WHERE scope=? AND bot IS NOT NULL AND removed=0 AND secret IS NOT NULL",
    )?;
    let rows = query.query_map([scope], |r| Ok(Zeroizing::new(r.get::<_, [u8; 32]>(0)?)))?;
    for row in rows {
        let secret = row?;
        if let Ok(key) = SoftwareKey::from_secret_bytes(&secret) {
            if key.public_key().fingerprint() == *hash {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Proof that the server refused a new command, so it never committed.
fn refused(failure: &crate::Failure) -> bool {
    matches!(failure.code(), "stale_revision" | "invalid_request")
}

/// `groups.bots.prepare`: generate and store a fresh bot key locally under an
/// opId, returning only its public key so a moderator can register the bot for
/// this member. Retrying with the same opId and name returns the same public
/// key; a changed name conflicts.
pub(super) fn prepare(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Prepare = object(input)?;
    if !token(&req.op_id) || !bot_name(&req.name) {
        return Err(INVALID);
    }
    check_private_group(profile, &req.group_id)?;
    struct PreparedKey {
        name: String,
        secret: Option<Zeroizing<[u8; 32]>>,
        removed: i64,
    }
    let prior = profile
        .db
        .query_row(
            "SELECT name,secret,removed FROM bot_keys WHERE scope=? AND op_id=?",
            params![req.group_id, req.op_id],
            |r| {
                let secret: Option<[u8; 32]> = r.get(1)?;
                Ok(PreparedKey {
                    name: r.get(0)?,
                    secret: secret.map(Zeroizing::new),
                    removed: r.get(2)?,
                })
            },
        )
        .optional()?;
    if let Some(PreparedKey {
        name: saved_name,
        secret,
        removed,
    }) = prior
    {
        if saved_name != req.name || removed != 0 {
            return Err(crate::Failure("id_conflict"));
        }
        let secret = secret.ok_or(crate::Failure("id_conflict"))?;
        let key = SoftwareKey::from_secret_bytes(&secret).map_err(|_| STORAGE)?;
        return Ok(json!({
            "groupId": req.group_id,
            "name": req.name,
            "publicKey": hex::encode(key.public_key().as_bytes())
        }));
    }
    let command_exists: bool = profile.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM commands WHERE scope=? AND op_id=?)",
        params![req.group_id, req.op_id],
        |r| r.get(0),
    )?;
    if command_exists {
        return Err(crate::Failure("id_conflict"));
    }
    let key = new_key()?;
    let secret = Zeroizing::new(*key.secret_bytes());
    let inserted = profile.db.execute(
        "INSERT INTO bot_keys(scope,op_id,name,secret)
         VALUES(?,?,?,?)",
        params![req.group_id, req.op_id, req.name, secret.as_slice()],
    )?;
    if inserted != 1 {
        return Err(crate::FULL);
    }
    Ok(json!({
        "groupId": req.group_id,
        "name": req.name,
        "publicKey": hex::encode(key.public_key().as_bytes())
    }))
}

/// `groups.bots.register`: register a bot owned by this member (omitting
/// `ownerMemberId` and `publicKey`), or as a moderator register a bot for
/// another member with the public key that member prepared. The server enables
/// a member's own bot at once; another member's bot stays pending until they
/// approve it with `groups.bots.approve`.
pub(super) async fn register(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Register = object(input)?;
    if !token(&req.op_id)
        || !bot_name(&req.name)
        || req.owner_member_id.is_some() != req.public_key.is_some()
    {
        return Err(INVALID);
    }
    let expected = counter(&req.expected_revision)?;
    if req.owner_member_id.is_some() {
        check_private_group(profile, &req.group_id)?;
    }
    let external = match (&req.owner_member_id, &req.public_key) {
        (Some(owner_hex), Some(pub_hex)) => {
            let owner: [u8; 16] = fixed(owner_hex)?;
            let pub_bytes: [u8; 65] = fixed(pub_hex)?;
            let key = PublicKey::from_sec1(&pub_bytes).map_err(|_| INVALID)?;
            Some((owner, key, owner_hex.as_str(), pub_hex.as_str()))
        }
        (None, None) => None,
        _ => return Err(INVALID),
    };
    let request = match external {
        Some((_, _, owner_hex, pub_hex)) => json!({
            "kind": "bots.register",
            "opId": req.op_id,
            "expectedRevision": req.expected_revision,
            "name": req.name,
            "ownerMemberId": owner_hex,
            "publicKey": pub_hex
        }),
        None => json!({
            "kind": "bots.register",
            "opId": req.op_id,
            "expectedRevision": req.expected_revision,
            "name": req.name
        }),
    };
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
            &profile.groups,
            &req.group_id,
            &req.op_id,
            &text,
            expected,
            None,
        )
        .await?
    } else if let Some((owner, key, _, _)) = external {
        let key_exists: bool = profile.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM bot_keys WHERE scope=? AND op_id=?)",
            params![req.group_id, req.op_id],
            |r| r.get(0),
        )?;
        if key_exists {
            return Err(crate::Failure("id_conflict"));
        }
        let me = {
            let mut client = connect(&profile.groups, &req.group_id).await?;
            client.group_directory().await?.my_member_id
        };
        if owner == me {
            return Err(INVALID);
        }
        let action = Action::RegisterBot {
            name: req.name.clone(),
            key,
            owner,
        };
        let sent = commands::execute_with(
            &mut profile.db,
            &profile.groups,
            &req.group_id,
            &req.op_id,
            &text,
            Some(expected),
            Some(action),
            None,
        )
        .await;
        match sent {
            Ok(receipt) => receipt,
            Err(failure) => {
                if refused(&failure) {
                    profile.db.execute(
                        "DELETE FROM commands WHERE scope=? AND op_id=?",
                        params![req.group_id, req.op_id],
                    )?;
                }
                return Err(failure);
            }
        }
    } else {
        let owner = {
            let mut client = connect(&profile.groups, &req.group_id).await?;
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
            &profile.groups,
            &req.group_id,
            &req.op_id,
            &text,
            Some(expected),
            Some(action),
            Some(commands::Beside::Key(commands::BotKey {
                name: &req.name,
                secret: &secret,
            })),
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
    settle(
        &profile.db,
        &profile.groups,
        &req.group_id,
        &request,
        &receipt,
    )?;
    super::bot_binds::after_commit(profile, &req.group_id).await;
    commands::output(profile, &req.group_id, &request, &receipt)
}

/// `groups.bots.approve`: approve a pending bot registered for this member by a
/// moderator. Requires that this device holds the private key matching
/// `publicKey` (prepared with `groups.bots.prepare`), so approval binds this
/// device as the runner on the server and binds `botId` to the local key.
pub(super) async fn approve(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Approve = object(input)?;
    if !token(&req.op_id) {
        return Err(INVALID);
    }
    let bot: [u8; 16] = fixed(&req.bot_id)?;
    let expected = counter(&req.expected_revision)?;
    let pub_bytes: [u8; 65] = fixed(&req.public_key)?;
    let key = PublicKey::from_sec1(&pub_bytes).map_err(|_| INVALID)?;
    check_private_group(profile, &req.group_id)?;
    let request = json!({
        "kind": "bots.approve",
        "expectedRevision": req.expected_revision,
        "botId": req.bot_id,
        "publicKey": req.public_key
    });
    let text = request.to_string();
    let journaled: bool = profile.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM commands WHERE scope=? AND op_id=?)",
        params![req.group_id, req.op_id],
        |r| r.get(0),
    )?;
    if !journaled {
        match find_key_op(&profile.db, &req.group_id, &pub_bytes)? {
            None => return Err(crate::Failure("not_found")),
            Some((_, Some(existing))) if existing != bot => {
                return Err(crate::Failure("id_conflict"))
            }
            Some(_) => {}
        }
    }
    let sent = commands::execute(
        &mut profile.db,
        &profile.groups,
        &req.group_id,
        &req.op_id,
        &text,
        expected,
        (!journaled).then_some(Action::ApproveBotWithKey { bot, key }),
    )
    .await;
    let receipt = match sent {
        Ok(receipt) => receipt,
        Err(failure) => {
            if !journaled && (refused(&failure) || failure.code() == "access_denied") {
                profile.db.execute(
                    "DELETE FROM commands WHERE scope=? AND op_id=?",
                    params![req.group_id, req.op_id],
                )?;
            }
            return Err(failure);
        }
    };
    settle(
        &profile.db,
        &profile.groups,
        &req.group_id,
        &request,
        &receipt,
    )?;
    super::bot_binds::after_commit(profile, &req.group_id).await;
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
        &profile.groups,
        &req.group_id,
        &req.op_id,
        &request.to_string(),
        expected,
        Some(Action::RemoveBot(bot)),
    )
    .await?;
    settle(
        &profile.db,
        &profile.groups,
        &req.group_id,
        &request,
        &receipt,
    )?;
    commands::output(profile, &req.group_id, &request, &receipt)
}

/// `groups.bots.look`: update a bot's shared appearance token (`v1|...`).
/// Only the bot's owner is authorized by the server.
pub(super) async fn set_look(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: SetLook = object(input)?;
    if !token(&req.op_id) || !spaces_core::valid_bot_look(&req.look) {
        return Err(INVALID);
    }
    let bot: [u8; 16] = fixed(&req.bot_id)?;
    let expected = counter(&req.expected_revision)?;
    let request = json!({
        "kind": "bots.look",
        "expectedRevision": req.expected_revision,
        "botId": req.bot_id,
        "look": req.look
    });
    let receipt = commands::execute(
        &mut profile.db,
        &profile.groups,
        &req.group_id,
        &req.op_id,
        &request.to_string(),
        expected,
        Some(Action::SetBotLook {
            bot,
            look: req.look,
        }),
    )
    .await?;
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
    let mut client = connect(&profile.groups, &req.group_id).await?;
    let rows = client.pending_bots().await?;
    let bots: Vec<Value> = rows
        .into_iter()
        .map(|(bot, name, owner)| {
            json!({"botId":hex::encode(bot),"name":name,"ownerMemberId":hex::encode(owner)})
        })
        .collect();
    Ok(json!({"groupId":req.group_id,"bots":bots}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Feed {
    group_id: String,
    bot_id: String,
    #[serde(default)]
    after: Option<String>,
    /// Also other bots' mentions of this bot (`groups.bots.asks`).
    #[serde(default)]
    bots: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Reply {
    group_id: String,
    bot_id: String,
    op_id: String,
    channel_id: String,
    text: String,
    /// The question it answers, and the version of the words the bot read.
    reply_to: String,
    version: String,
    /// The message whose replies it was asked in.
    #[serde(default)]
    parent_id: Option<String>,
    /// For the second and later messages of one answer: the first of them.
    #[serde(default)]
    first: Option<String>,
    /// Other bots this reply invokes (`groups.bots.asks`).
    #[serde(default)]
    mentions: Option<Vec<String>>,
    /// The Group revision, in decimal, its readers were checked at
    /// (`groups.bots.reply.guarded`): it commits only at that revision. Not
    /// part of the kept reply, so a retry checked again names the new one.
    #[serde(default)]
    expected_revision: Option<String>,
}

/// A decimal revision as the desktop writes it: digits only, no sign, and
/// no leading zero, within the wire's bound.
fn revision(raw: &str) -> Result<u64> {
    let digits = !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit());
    if !digits || (raw.len() > 1 && raw.starts_with('0')) {
        return Err(INVALID);
    }
    match raw.parse::<u64>() {
        Ok(n) if n <= spaces_core::wire::MAX => Ok(n),
        _ => Err(INVALID),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ReplyOp {
    group_id: String,
    bot_id: String,
    op_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Check {
    group_id: String,
    bot_id: String,
    channel_id: String,
    reply_to: String,
    version: String,
    /// The answer's first message, once that is sent.
    #[serde(default)]
    first: Option<String>,
}

/// The key of a bot this profile runs in that Group.
fn run_key(profile: &Profile, scope: &str, bot: &[u8; 16]) -> Result<SoftwareKey> {
    let secret: Option<Zeroizing<[u8; 32]>> = profile
        .db
        .query_row(
            "SELECT secret FROM bot_keys WHERE scope=? AND bot=? AND removed=0 AND secret IS NOT NULL",
            params![scope, bot],
            |r| Ok(Zeroizing::new(r.get(0)?)),
        )
        .optional()?;
    let secret = secret.ok_or(crate::DENIED)?;
    SoftwareKey::from_secret_bytes(&secret).map_err(|_| STORAGE)
}

/// A bot session on either a private server or a Plus-hosted node.
/// Hosted sessions are kept across requests and renewed in place with `reauth`
/// when a fresh `bot` pass is supplied.
enum BotConn<'a> {
    Private(Box<BotClient<'static>>),
    Hosted {
        hosted: &'a Hosted,
        hash: [u8; 32],
        session: Option<Box<BotSession>>,
        reused: bool,
    },
}

impl<'a> BotConn<'a> {
    async fn open(groups: &'a [Binding], scope: &str, key: &'a SoftwareKey) -> Result<Self> {
        let entry = groups
            .iter()
            .find(|g| g.handle == scope)
            .ok_or(crate::DENIED)?;
        let hosted = match &entry.home {
            Home::Plus(hosted) => hosted,
            Home::Private(server) => {
                let owned = SoftwareKey::from_secret_bytes(&Zeroizing::new(*key.secret_bytes()))
                    .map_err(|_| STORAGE)?;
                return Ok(Self::Private(Box::new(
                    server.open_bot_owned(owned, entry.group).await?,
                )));
            }
        };
        let public = key.public_key();
        let hash = public.fingerprint();
        let supplied = hosted.bot_usable(hash, public)?;
        let cached = hosted.bot_sessions().lock().await.remove(&hash);
        if let Some(mut session) = cached {
            if session.address == supplied.endpoint.address
                && session.server == supplied.endpoint.server
            {
                if supplied.expires > session.expires {
                    match session.client.reauth(supplied.pass.clone()).await {
                        Ok(_) => {
                            session.pass = supplied.pass;
                            session.expires = supplied.expires;
                            return Ok(Self::Hosted {
                                hosted,
                                hash,
                                session: Some(Box::new(session)),
                                reused: true,
                            });
                        }
                        Err(spaces_client::Error::Denied) => {
                            hosted.bot_reject(hash, public);
                            return Err(PASS_REQUIRED);
                        }
                        Err(_) => {
                            // Idle or dropped socket: open a fresh session with the new pass.
                        }
                    }
                } else {
                    return Ok(Self::Hosted {
                        hosted,
                        hash,
                        session: Some(Box::new(session)),
                        reused: true,
                    });
                }
            }
        }
        let owned = SoftwareKey::from_secret_bytes(&Zeroizing::new(*key.secret_bytes()))
            .map_err(|_| STORAGE)?;
        let client = match supplied
            .endpoint
            .open_managed_bot_owned(owned, entry.group, supplied.pass.clone())
            .await
        {
            Ok(client) => client,
            Err(spaces_client::Error::Denied) => {
                hosted.bot_reject(hash, public);
                return Err(PASS_REQUIRED);
            }
            Err(e) => return Err(e.into()),
        };
        Ok(Self::Hosted {
            hosted,
            hash,
            session: Some(Box::new(BotSession {
                client,
                address: supplied.endpoint.address,
                server: supplied.endpoint.server,
                pass: supplied.pass,
                expires: supplied.expires,
                used: 0,
            })),
            reused: false,
        })
    }

    fn client(&mut self) -> &mut BotClient<'static> {
        match self {
            Self::Private(c) => c,
            Self::Hosted { session, .. } => &mut session.as_mut().expect("session present").client,
        }
    }

    /// After a failure of something that may be asked twice: a new session to
    /// ask once more on, in place of a kept one that may be what failed.
    async fn again(
        self,
        groups: &'a [Binding],
        scope: &str,
        key: &'a SoftwareKey,
        error: spaces_client::Error,
    ) -> Result<Self> {
        use spaces_client::Error::{Denied, QuestionChanged, QuestionRemoved};
        let kept = matches!(self, Self::Hosted { reused: true, .. });
        if !kept || matches!(error, Denied | QuestionChanged | QuestionRemoved) {
            return Err(self.fail(error));
        }
        drop(self);
        Self::open(groups, scope, key).await
    }

    /// Errors after authentication (for example posting in an admins-only
    /// channel) are returned as-is without dropping a valid pass.
    fn fail(self, error: spaces_client::Error) -> crate::Failure {
        error.into()
    }

    async fn finish(self) {
        if let Self::Hosted {
            hosted,
            hash,
            session: Some(mut session),
            ..
        } = self
        {
            let mut sessions = hosted.bot_sessions().lock().await;
            let next_used = sessions
                .values()
                .map(|s| s.used)
                .max()
                .unwrap_or(0)
                .saturating_add(1);
            session.used = next_used;
            while sessions.len() >= MAX_BOT_SESSIONS {
                if let Some((&oldest, _)) = sessions.iter().min_by_key(|(_, s)| s.used) {
                    sessions.remove(&oldest);
                } else {
                    break;
                }
            }
            sessions.insert(hash, *session);
        }
    }
}

/// A place as a reply gave it out. A number is from an app that kept only that.
fn place(raw: &str) -> Result<Place> {
    counter(raw).map(Place::from).or_else(|_| {
        let raw = hex::decode(raw).map_err(|_| INVALID)?;
        Place::decode(&raw).map_err(|_| INVALID)
    })
}

/// `groups.bots.mentions`: who asks this bot, oldest first, with the words of
/// now. The first read records the newest mention as the bot's start and
/// returns none: earlier mentions are context, never invocations. Later reads
/// never reach back past the start, whatever `after` says.
pub(super) async fn mentions(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Feed = object(input)?;
    let bot: [u8; 16] = fixed(&req.bot_id)?;
    let after = req.after.as_deref().map(place).transpose()?;
    let key = run_key(profile, &req.group_id, &bot)?;
    // Other members check what this bot signs only once its key is bound.
    super::bot_binds::catch_up(profile, &req.group_id).await;
    // A personal bot's `allowed` is the sealed record's answer, for its own
    // owner; the server keeps no holders for it. Unknown: left out.
    let personal = if super::personal::admitted(&profile.db, &req.group_id, &bot)? {
        Some(super::personal_io::allowance(profile, &req.group_id, bot).await)
    } else {
        None
    };
    let (db, groups) = (&mut profile.db, &profile.groups);
    let start: Option<(i64, Option<Vec<u8>>)> = db
        .query_row(
            "SELECT start,place FROM bot_starts WHERE scope=? AND bot=?",
            params![req.group_id, bot],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let mut conn = BotConn::open(groups, &req.group_id, &key).await?;
    let Some(start) = start else {
        let head = loop {
            match conn.client().mention_head().await {
                Ok(answer) => break answer,
                Err(e) => conn = conn.again(groups, &req.group_id, &key, e).await?,
            }
        };
        conn.finish().await;
        let inserted = db.execute(
            "INSERT INTO bot_starts(scope,bot,start,place) VALUES(?,?,?,?)",
            params![
                req.group_id,
                bot,
                i64::try_from(head.cursor).map_err(|_| STORAGE)?,
                head.encode()
            ],
        )?;
        if inserted != 1 {
            return Err(crate::FULL);
        }
        return Ok(
            json!({"groupId":req.group_id,"botId":req.bot_id,"start":head.cursor.to_string(),
            "head":head.cursor.to_string(),"place":hex::encode(head.encode()),"mentions":[]}),
        );
    };
    let start = match start {
        (_, Some(raw)) => Place::decode(&raw).map_err(|_| STORAGE)?,
        (start, None) => Place::from(u64::try_from(start).map_err(|_| STORAGE)?),
    };
    let after = after.unwrap_or_else(|| start.clone());
    let page = loop {
        let (after, start) = (after.clone(), Some(start.clone()));
        match conn.client().mentions(after, start, req.bots).await {
            Ok(answer) => break answer,
            Err(e) => conn = conn.again(groups, &req.group_id, &key, e).await?,
        }
    };
    let page_of = |rows: &[Value]| {
        let mut out = json!({"groupId":req.group_id,"botId":req.bot_id,
            "start":start.cursor.to_string(),"head":page.head.cursor.to_string(),
            "place":hex::encode(page.head.encode()),"mentions":rows});
        if page.reset {
            out["reset"] = json!(true);
        }
        out
    };
    // One reply frame holds at most FRAME bytes: the longest oldest-first
    // prefix that fits. The caller reads on after its last cursor.
    let mut rows = Vec::with_capacity(page.rows.len());
    for m in &page.rows {
        let mut row = asked(m, &personal);
        row["place"] = json!(hex::encode(page.place(m).encode()));
        if let Ok(said) = &m.post.said {
            // The whole words, also of a long message, unless they are too
            // long for any reply frame.
            match &said.text {
                Text::Whole(text) => row["text"] = json!(text),
                Text::Long { length, lead, .. } if *length >= crate::FRAME as u64 => {
                    row["text"] = json!(lead.as_deref().unwrap_or_default());
                    row["truncated"] = json!(true);
                }
                Text::Long { .. } => {
                    let words = loop {
                        match conn.client().long_words(&m.post).await {
                            Ok(answer) => break answer,
                            Err(e) => conn = conn.again(groups, &req.group_id, &key, e).await?,
                        }
                    };
                    row["text"] = json!(words);
                }
            }
        }
        profile.file_checks.signed.remember(&req.group_id, &m.post);
        rows.push(row);
        if !fits(&page_of(&rows))? {
            if rows.len() > 1 {
                rows.pop();
                break;
            }
            truncate(&mut rows[0], |row| {
                fits(&page_of(std::slice::from_ref(row)))
            })?;
        }
        // The root's author, for a personal bot's authorization.
        if let Some(root) = &m.root {
            let (question, asker) = (m.post.id(), root.wrote.member);
            keep_ask(db, &req.group_id, &bot, &question, &asker)?;
        }
    }
    conn.finish().await;
    Ok(page_of(&rows))
}

/// One question of a feed, without its text. `personal`: for a personal bot,
/// its sealed record and the live roster, if this device could read them.
fn asked(
    m: &Mention,
    personal: &Option<Option<(super::personal::Admission, super::personal::Snapshot)>>,
) -> Value {
    let post = &m.post;
    let mut row = json!({"cursor":m.cursor.to_string(),"channelId":hex::encode(post.channel),
        "messageId":hex::encode(post.id()),"memberId":hex::encode(post.wrote.member),
        "sequence":post.seq.to_string(),"version":version_of(m.version()),
        "created":post.wrote.created,"committed":post.committed});
    if let Some(parent) = post.parent {
        row["parentId"] = json!(hex::encode(parent));
    }
    if let Ok(said) = &post.said {
        if !said.people.is_empty() {
            row["people"] = said.people.iter().map(hex::encode).collect();
        }
        super::files::annotate(&mut row, said.files.as_ref());
    }
    if m.answered {
        row["answered"] = json!(true);
    }
    // Another bot's question: that bot, and the author of the person's
    // message the chain began with.
    if let (Some(caller), Some(root)) = (post.wrote.bot, &m.root) {
        row["botId"] = json!(hex::encode(caller));
        row["askerId"] = json!(hex::encode(root.wrote.member));
    }
    // Whether everybody who asks may ask this bot now. For a personal bot
    // that is in its sealed record, the server doesn't know it.
    let allowed = match personal {
        None => Some(m.allowed),
        Some(rights) => rights.as_ref().map(|(body, live)| {
            // `allowance` reads only an active bot (`Live::rights`).
            std::iter::once(post)
                .chain(&m.root)
                .map(|p| hex::encode(p.wrote.member))
                .all(|who| super::personal_rights::may_answer(body, live, &who, false))
        }),
    };
    if let Some(allowed) = allowed {
        row["allowed"] = json!(allowed);
    }
    row
}

/// Room for the reply envelope (`{"re":…,"result":…}`) around a result.
const ENVELOPE: usize = 64;

fn fits(result: &Value) -> Result<bool> {
    Ok(serde_json::to_vec(result).map_err(|_| STORAGE)?.len() + ENVELOPE < crate::FRAME)
}

/// Shorten one mention's text until its page fits, and flag it. Its IDs are
/// kept, so the whole message can still be read with `groups.history`.
fn truncate(row: &mut Value, fits: impl Fn(&Value) -> Result<bool>) -> Result<()> {
    let text: Vec<char> = row["text"].as_str().ok_or(STORAGE)?.chars().collect();
    row["truncated"] = json!(true);
    let (mut low, mut high) = (0, text.len());
    while low < high {
        let mid = (low + high).div_ceil(2);
        row["text"] = json!(text[..mid].iter().collect::<String>());
        if fits(row)? {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    row["text"] = json!(text[..low].iter().collect::<String>());
    Ok(())
}

/// Final reply receipts kept for retries and status reads; older ones are
/// dropped. A reply still in flight is never dropped, and any number of
/// replies may be in flight at once.
const RECEIPTS: i64 = 1024;

/// Instead of the digest of a reply that an app from before messages could
/// change kept: it didn't say all that a retry says now.
const EARLIER: [u8; 32] = [0; 32];

/// One reply's journal row: its outline (never its text) while in flight, and
/// only a small receipt once it has a final outcome.
struct Saved {
    channel: [u8; 16],
    digest: [u8; 32],
    message: [u8; 16],
    draft: Option<Vec<u8>>,
    seq: Option<i64>,
    purged: bool,
}

/// What a retry under the same opId has to repeat: the reply's text, where it
/// stands, what it answers and the bots it asks.
fn reply_digest(
    text: &str,
    parent: Option<&[u8; 16]>,
    to: &wire::bots::Reply,
    mentions: &[[u8; 16]],
) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut fields = to.fields();
    fields.push((1, wire::text(text)));
    let mentions = mentions.iter().map(|id| wire::bytes(id)).collect();
    fields.push((2, wire::Value::Array(mentions)));
    fields.extend(parent.map(|id| (8, wire::bytes(id))));
    Sha256::digest(wire::pack(fields)).into()
}

/// A reply's `mentions`: unique bot IDs, never `bot` itself, sorted. Any
/// number: the client splits them between the annotation and the mentions
/// extension (`Draft::sign`).
fn reply_mentions(bot: &[u8; 16], mentions: Option<&[String]>) -> Result<Vec<[u8; 16]>> {
    let Some(mentions) = mentions else {
        return Ok(Vec::new());
    };
    let mut ids = mentions
        .iter()
        .map(|m| fixed::<16>(m))
        .collect::<Result<Vec<_>>>()?;
    ids.sort_unstable();
    let unique = ids.windows(2).all(|w| w[0] != w[1]);
    if !unique || ids.contains(bot) {
        return Err(INVALID);
    }
    Ok(ids)
}

/// Remember the root's author of a bot's mention `message` of `bot`, for
/// the owner's authorization of a personal bot's answer. The newest
/// [`ASKS`] are kept.
fn keep_ask(
    db: &rusqlite::Connection,
    scope: &str,
    bot: &[u8; 16],
    message: &[u8; 16],
    asker: &[u8; 16],
) -> Result<()> {
    db.execute(
        "INSERT OR REPLACE INTO bot_asks(scope,bot,message,asker) VALUES(?,?,?,?)",
        params![scope, bot, message, asker],
    )?;
    db.execute(
        "DELETE FROM bot_asks WHERE rowid NOT IN
         (SELECT rowid FROM bot_asks ORDER BY rowid DESC LIMIT ?)",
        [ASKS],
    )?;
    Ok(())
}

/// Bots' mentions whose root's author is kept.
const ASKS: i64 = 4096;

/// The root's author of a bot's mention `message` of `bot`, as its verified
/// feed row showed it, if this profile read it.
pub(super) fn ask_root(
    db: &rusqlite::Connection,
    scope: &str,
    bot: &[u8; 16],
    message: &[u8; 16],
) -> Result<Option<[u8; 16]>> {
    Ok(db
        .query_row(
            "SELECT asker FROM bot_asks WHERE scope=? AND bot=? AND message=?",
            params![scope, bot, message],
            |r| r.get(0),
        )
        .optional()?)
}

fn saved(
    db: &rusqlite::Connection,
    scope: &str,
    bot: &[u8; 16],
    op: &str,
) -> Result<Option<Saved>> {
    Ok(db
        .query_row(
            "SELECT channel,digest,message,draft,seq,purged FROM bot_replies
             WHERE scope=? AND bot=? AND op_id=?",
            params![scope, bot, op],
            |r| {
                Ok(Saved {
                    channel: r.get(0)?,
                    digest: r.get(1)?,
                    message: r.get(2)?,
                    draft: r.get(3)?,
                    seq: r.get(4)?,
                    purged: r.get(5)?,
                })
            },
        )
        .optional()?)
}

/// Journal a reply before it is first sent: its outline, never its text.
fn hold(
    db: &rusqlite::Connection,
    scope: &str,
    bot: &[u8; 16],
    op: &str,
    saved: &Saved,
) -> Result<()> {
    db.execute(
        "INSERT INTO bot_replies(scope,bot,op_id,channel,digest,message,draft)
         VALUES(?,?,?,?,?,?,?)",
        params![
            scope,
            bot,
            op,
            saved.channel,
            saved.digest,
            saved.message,
            saved.draft
        ],
    )?;
    Ok(())
}

/// Drop the row of a reply that never committed and is not sent again.
fn forget(db: &rusqlite::Connection, scope: &str, bot: &[u8; 16], op: &str) -> Result<()> {
    db.execute(
        "DELETE FROM bot_replies WHERE scope=? AND bot=? AND op_id=?",
        params![scope, bot, op],
    )?;
    Ok(())
}

/// Keep only the receipt of a reply with a final outcome, and prune the
/// oldest final receipts.
fn finish(
    db: &rusqlite::Connection,
    scope: &str,
    bot: &[u8; 16],
    op: &str,
    ack: &spaces_client::Ack,
    purged: bool,
) -> Result<()> {
    db.execute(
        "UPDATE bot_replies SET draft=NULL, seq=?, purged=?
         WHERE scope=? AND bot=? AND op_id=?",
        params![
            i64::try_from(ack.seq).map_err(|_| STORAGE)?,
            purged,
            scope,
            bot,
            op
        ],
    )?;
    db.execute(
        "DELETE FROM bot_replies WHERE draft IS NULL AND rowid NOT IN
         (SELECT rowid FROM bot_replies WHERE draft IS NULL ORDER BY rowid DESC LIMIT ?)",
        [RECEIPTS],
    )?;
    Ok(())
}

fn receipt(saved: &Saved, seq: i64) -> Value {
    json!({"messageId":hex::encode(saved.message),"sequence":seq.to_string()})
}

fn sent(ack: &spaces_client::Ack) -> Value {
    json!({"messageId":hex::encode(ack.id),"sequence":ack.seq.to_string()})
}

/// `groups.bots.reply`: post as this bot under an opId. The reply's outline is
/// kept before it is first sent, never its text. A retry of a reply with a final outcome
/// answers from its receipt and sends nothing; a retry of one still in flight
/// reads its status and sends it again only if it never committed. A reply
/// asks the bots in its `mentions` once per root; a retry rebuilds it with the
/// same mentions. One that an app from before the update kept ([`EARLIER`])
/// and that never committed is forgotten: the retry is a new reply.
pub(super) async fn reply(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Reply = object(input)?;
    let bot: [u8; 16] = fixed(&req.bot_id)?;
    let channel: [u8; 16] = fixed(&req.channel_id)?;
    let parent: Option<[u8; 16]> = req.parent_id.as_deref().map(fixed).transpose()?;
    let mentions = reply_mentions(&bot, req.mentions.as_deref())?;
    let mut to = wire::bots::Reply {
        question: fixed(&req.reply_to)?,
        version: version(&req.version)?,
        first: req.first.as_deref().map(fixed).transpose()?,
        authorization: None,
        expected: None,
    };
    let kept = reply_digest(&req.text, parent.as_ref(), &to, &mentions);
    to.expected = req.expected_revision.as_deref().map(revision).transpose()?;
    if !token(&req.op_id) || req.text.trim().is_empty() {
        return Err(INVALID);
    }
    if req.text.len() > spaces_core::wire::MESSAGE {
        return Err(crate::FULL);
    }
    let key = run_key(profile, &req.group_id, &bot)?;
    // A retry answered from its kept receipt needs no authorization (and no
    // server).
    let answered =
        saved(&profile.db, &req.group_id, &bot, &req.op_id)?.is_some_and(|p| p.seq.is_some());
    if !answered {
        to.authorization = authorization(profile, &req.group_id, bot, channel, to.question).await?;
    }
    let (db, groups) = (&mut profile.db, &profile.groups);
    let prior = saved(db, &req.group_id, &bot, &req.op_id)?;
    if let Some(p) = &prior {
        if p.digest != EARLIER && (p.channel != channel || p.digest != kept) {
            return Err(crate::Failure("id_conflict"));
        }
        if let Some(seq) = p.seq {
            return Ok(receipt(p, seq));
        }
    }
    let mut conn = BotConn::open(groups, &req.group_id, &key).await?;
    let unsent = match prior {
        None => None,
        Some(p) => {
            let status = loop {
                match conn.client().status_of(p.message).await {
                    Ok(answer) => break answer,
                    Err(e) => conn = conn.again(groups, &req.group_id, &key, e).await?,
                }
            };
            match status {
                ReplyStatus::Committed(ack) => {
                    conn.finish().await;
                    finish(db, &req.group_id, &bot, &req.op_id, &ack, false)?;
                    return Ok(sent(&ack));
                }
                ReplyStatus::Purged(ack) => {
                    conn.finish().await;
                    finish(db, &req.group_id, &bot, &req.op_id, &ack, true)?;
                    return Ok(sent(&ack));
                }
                ReplyStatus::NotCommitted if p.digest == EARLIER => {
                    forget(db, &req.group_id, &bot, &req.op_id)?;
                    None
                }
                ReplyStatus::NotCommitted => Some(p.draft.ok_or(STORAGE)?),
            }
        }
    };
    // An earlier try of this reply may still be on its way to the server.
    let retried = unsent.is_some();
    let draft = match unsent {
        Some(record) => {
            let outline = Outline::decode(&record).map_err(|_| STORAGE)?;
            conn.client().rebuild_reply(outline, channel, &req.text)?
        }
        None => {
            let draft = conn
                .client()
                .prepare_reply(channel, &req.text, mentions, parent)?;
            // Refused before anything is sent (limit for a frame too large):
            // nothing is kept, so the same opId can be used again with a
            // shorter list.
            conn.client().ready_reply(&draft, &to)?;
            let saved = Saved {
                channel,
                digest: kept,
                message: draft.id(),
                draft: Some(draft.outline().encode()),
                seq: None,
                purged: false,
            };
            hold(db, &req.group_id, &bot, &req.op_id, &saved)?;
            draft
        }
    };
    let outcome = match conn.client().transmit(&draft, &to).await {
        Ok(in_flight) => in_flight.acknowledge().await,
        Err(e) => Err(e),
    };
    match outcome {
        Ok(ack) => {
            conn.finish().await;
            finish(db, &req.group_id, &bot, &req.op_id, &ack, false)?;
            Ok(sent(&ack))
        }
        Err(e) => {
            let failure = conn.fail(e);
            // The server refused this reply, or it was refused here before
            // it was sent: it never committed, so nothing is kept. Anything
            // else may have committed, and keeps its row for a status read.
            // `stale_revision`: its readers changed since they were checked,
            // so the same opId goes again only once they are checked anew.
            // On a retry the row stays for those two: an earlier try of the
            // same message may still commit, and the next call reads its
            // status before sending it again, so it is never posted twice.
            let over = match failure.code() {
                "access_denied" | "invalid_request" | "update_required" | "limit"
                | "question_changed" | "question_removed" | "question_answered" => true,
                "stale_revision" | "unsupported" => !retried,
                _ => false,
            };
            if over {
                forget(db, &req.group_id, &bot, &req.op_id)?;
            }
            Err(failure)
        }
    }
}

/// A personal bot answers only on its owner's authorization, checked against
/// the sealed record now and signed by the owner's device.
async fn authorization(
    profile: &mut Profile,
    scope: &str,
    bot: [u8; 16],
    channel: [u8; 16],
    question: [u8; 16],
) -> Result<Option<Vec<u8>>> {
    if !super::personal::admitted(&profile.db, scope, &bot)? {
        return Ok(None);
    }
    super::personal_io::authorize(profile, scope, bot, channel, question)
        .await
        .map(Some)
}

/// `groups.bots.check`: right before an act outside, whether the question
/// still stands as this bot read it.
pub(super) async fn check(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Check = object(input)?;
    let bot: [u8; 16] = fixed(&req.bot_id)?;
    let channel: [u8; 16] = fixed(&req.channel_id)?;
    let mut on = wire::bots::Reply {
        question: fixed(&req.reply_to)?,
        version: version(&req.version)?,
        first: req.first.as_deref().map(fixed).transpose()?,
        ..Default::default()
    };
    let key = run_key(profile, &req.group_id, &bot)?;
    on.authorization = authorization(profile, &req.group_id, bot, channel, on.question).await?;
    let groups = &profile.groups;
    let mut conn = BotConn::open(groups, &req.group_id, &key).await?;
    loop {
        match conn.client().check(channel, &on).await {
            Ok(()) => break,
            Err(e) => conn = conn.again(groups, &req.group_id, &key, e).await?,
        }
    }
    conn.finish().await;
    Ok(json!({"current":true}))
}

/// `groups.bots.reply.status`: whether a reply committed, by its opId. Never
/// sends. A reply with a final outcome is answered from its receipt.
pub(super) async fn reply_status(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: ReplyOp = object(input)?;
    let bot: [u8; 16] = fixed(&req.bot_id)?;
    let key = run_key(profile, &req.group_id, &bot)?;
    let (db, groups) = (&mut profile.db, &profile.groups);
    let p =
        saved(db, &req.group_id, &bot, &req.op_id)?.ok_or(crate::Failure("unknown_operation"))?;
    let id = hex::encode(p.message);
    if let Some(seq) = p.seq {
        let state = if p.purged { "purged" } else { "committed" };
        return Ok(json!({"state":state,"messageId":id,"sequence":seq.to_string()}));
    }
    let mut conn = BotConn::open(groups, &req.group_id, &key).await?;
    let status = loop {
        match conn.client().status_of(p.message).await {
            Ok(answer) => break answer,
            Err(e) => conn = conn.again(groups, &req.group_id, &key, e).await?,
        }
    };
    conn.finish().await;
    Ok(match status {
        ReplyStatus::NotCommitted => json!({"state":"not_committed","messageId":id}),
        ReplyStatus::Committed(ack) => {
            finish(db, &req.group_id, &bot, &req.op_id, &ack, false)?;
            json!({"state":"committed","messageId":id,"sequence":ack.seq.to_string()})
        }
        ReplyStatus::Purged(ack) => {
            finish(db, &req.group_id, &bot, &req.op_id, &ack, true)?;
            json!({"state":"purged","messageId":id,"sequence":ack.seq.to_string()})
        }
    })
}

/// Bytes of a file for a bot this profile runs, read with the bot's own key:
/// the server serves only the files of a message that mentions the bot, in a
/// channel it reads now (`groups.files.read` with `botId`).
pub(super) async fn file_read(
    profile: &mut Profile,
    scope: &str,
    bot: [u8; 16],
    channel: [u8; 16],
    message: [u8; 16],
    index: u64,
    offset: u64,
) -> Result<spaces_client::FileBytes> {
    let key = run_key(profile, scope, &bot)?;
    let groups = &profile.groups;
    let mut conn = BotConn::open(groups, scope, &key).await?;
    let out = loop {
        match conn
            .client()
            .file_read(channel, message, index, offset)
            .await
        {
            Ok(answer) => break answer,
            Err(e) => conn = conn.again(groups, scope, &key, e).await?,
        }
    };
    conn.finish().await;
    Ok(out)
}

#[cfg(test)]
mod journal_tests {
    use super::*;

    fn in_flight(db: &rusqlite::Connection) -> i64 {
        db.query_row(
            "SELECT count(*) FROM bot_replies WHERE draft IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap()
    }

    #[test]
    fn replies_past_the_old_in_flight_cap_are_all_held_and_finish() {
        let root = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let profile = Profile::open_hosted(root.path(), [9; 16]).unwrap();
        let db = &profile.db;
        let bot = [4; 16];
        // The old journal refused the 4,097th reply in flight.
        let n = 5_000u32;
        let tx = rusqlite::Transaction::new_unchecked(db, rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        for i in 0..n {
            let mut message = [0; 16];
            message[12..].copy_from_slice(&i.to_be_bytes());
            let saved = Saved {
                channel: [5; 16],
                digest: [6; 32],
                message,
                draft: Some(vec![1; 64]),
                seq: None,
                purged: false,
            };
            hold(db, "g", &bot, &format!("op{i}"), &saved).unwrap();
        }
        tx.commit().unwrap();
        assert_eq!(in_flight(db), i64::from(n));
        // The same opId again is still one reply, never a second.
        let again = saved(db, "g", &bot, "op0").unwrap().unwrap();
        assert!(hold(db, "g", &bot, "op0", &again).is_err());
        // Every one finishes; only the newest final receipts are kept.
        let tx = rusqlite::Transaction::new_unchecked(db, rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        for i in 0..n {
            let mut id = [0; 16];
            id[12..].copy_from_slice(&i.to_be_bytes());
            let ack = spaces_client::Ack {
                id,
                seq: u64::from(i) + 1,
                committed: 1,
            };
            finish(db, "g", &bot, &format!("op{i}"), &ack, false).unwrap();
        }
        tx.commit().unwrap();
        assert_eq!(in_flight(db), 0);
        let kept: i64 = db
            .query_row("SELECT count(*) FROM bot_replies", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kept, RECEIPTS);
        assert!(saved(db, "g", &bot, &format!("op{}", n - 1))
            .unwrap()
            .is_some());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_retry_repeats_everything_a_reply_says() {
        let to = |question, version, first| wire::bots::Reply {
            question,
            version,
            first,
            ..Default::default()
        };
        let (a, b) = ([1; 16], [2; 16]);
        let said = [
            reply_digest("hi", None, &to(a, None, None), &[]),
            reply_digest("ho", None, &to(a, None, None), &[]),
            reply_digest("hi", Some(&b), &to(a, None, None), &[]),
            reply_digest("hi", None, &to(b, None, None), &[]),
            reply_digest("hi", None, &to(a, Some(b), None), &[]),
            reply_digest("hi", None, &to(a, None, Some(b)), &[]),
            reply_digest("hi", None, &to(a, None, None), &[b]),
        ];
        for (n, one) in said.iter().enumerate() {
            assert!(!said[n + 1..].contains(one), "{n}");
        }
    }

    #[test]
    fn reply_mentions_are_unique_bots_other_than_itself() {
        let me = [5u8; 16];
        let ids = |v: &[[u8; 16]]| v.iter().map(hex::encode).collect::<Vec<_>>();
        assert_eq!(reply_mentions(&me, None), Ok(vec![]));
        assert_eq!(
            reply_mentions(&me, Some(ids(&[[2; 16], [1; 16]]).as_slice())),
            Ok(vec![[1; 16], [2; 16]])
        );
        // Any number: past 32 the client puts the rest in the extension.
        let many: Vec<[u8; 16]> = (10..=200u8).map(|n| [n; 16]).collect();
        assert_eq!(
            reply_mentions(&me, Some(ids(&many).as_slice())).map(|v| v.len()),
            Ok(191)
        );
        for bad in [
            ids(&[me]),
            ids(&[[1; 16], [1; 16]]),
            vec![hex::encode([0xabu8; 16]).to_uppercase()],
            vec!["01".into()],
        ] {
            assert_eq!(
                reply_mentions(&me, Some(bad.as_slice())),
                Err(INVALID),
                "{bad:?}"
            );
        }
    }
}
