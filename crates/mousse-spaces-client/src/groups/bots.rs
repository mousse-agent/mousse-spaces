//! A member's own bots. The bot key is made and kept here, in `client.sqlite`;
//! the parent sees only bot IDs and names. Registering and removing go through
//! the same opId journal as the other Group edits.
use super::{commands, commands::token, connect, counter, object, Profile};
use crate::{
    profile::{fixed, Binding, BotSession, Hosted, MAX_BOT_SESSIONS, PASS_REQUIRED},
    Result, INVALID, STORAGE,
};
use mousse_net_core::identity::SoftwareKey;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_client::ReplyStatus;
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
    groups: &[Binding],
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
            if let Some(hosted) = groups
                .iter()
                .find(|g| g.handle == scope)
                .and_then(|g| g.hosted.as_ref())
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
            // A removed bot never reads mentions or replies again.
            db.execute(
                "DELETE FROM bot_starts WHERE scope=? AND bot=?",
                params![scope, bot],
            )?;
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
            Some(expected),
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
    settle(
        &profile.db,
        &profile.groups,
        &req.group_id,
        &request,
        &receipt,
    )?;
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
    settle(
        &profile.db,
        &profile.groups,
        &req.group_id,
        &request,
        &receipt,
    )?;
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Feed {
    group_id: String,
    bot_id: String,
    #[serde(default)]
    after: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Reply {
    group_id: String,
    bot_id: String,
    op_id: String,
    channel_id: String,
    text: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ReplyOp {
    group_id: String,
    bot_id: String,
    op_id: String,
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
    Private(Box<spaces_client::BotClient<'static>>),
    Hosted {
        hosted: &'a Hosted,
        hash: [u8; 32],
        session: Option<Box<BotSession>>,
        reused: bool,
    },
}

impl<'a> BotConn<'a> {
    async fn open(
        endpoint: &'a spaces_client::Endpoint,
        groups: &'a [Binding],
        scope: &str,
        key: &'a SoftwareKey,
    ) -> Result<Self> {
        let entry = groups
            .iter()
            .find(|g| g.handle == scope)
            .ok_or(crate::DENIED)?;
        let Some(hosted) = &entry.hosted else {
            let owned = SoftwareKey::from_secret_bytes(&Zeroizing::new(*key.secret_bytes()))
                .map_err(|_| STORAGE)?;
            return Ok(Self::Private(Box::new(
                endpoint.open_bot_owned(owned, entry.group).await?,
            )));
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

    fn client(&mut self) -> &mut spaces_client::BotClient<'static> {
        match self {
            Self::Private(c) => c,
            Self::Hosted { session, .. } => &mut session.as_mut().expect("session present").client,
        }
    }

    fn is_reused(&self) -> bool {
        matches!(self, Self::Hosted { reused: true, .. })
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

/// `groups.bots.mentions`: people's mentions of this bot, oldest first. The
/// first read records the newest mention as the bot's start and returns none:
/// earlier mentions are context, never invocations. Later reads never reach
/// back past the start, whatever `after` says. A bot's message never appears.
pub(super) async fn mentions(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Feed = object(input)?;
    let bot: [u8; 16] = fixed(&req.bot_id)?;
    let after = req.after.as_deref().map(counter).transpose()?;
    let key = run_key(profile, &req.group_id, &bot)?;
    let (db, endpoint, groups) = (&mut profile.db, &profile.endpoint, &profile.groups);
    let start: Option<i64> = db
        .query_row(
            "SELECT start FROM bot_starts WHERE scope=? AND bot=?",
            params![req.group_id, bot],
            |r| r.get(0),
        )
        .optional()?;
    let mut conn = BotConn::open(endpoint, groups, &req.group_id, &key).await?;
    let Some(start) = start else {
        let head = match conn.client().mention_head().await {
            Ok(head) => head,
            Err(e) if conn.is_reused() && !matches!(e, spaces_client::Error::Denied) => {
                drop(conn);
                conn = BotConn::open(endpoint, groups, &req.group_id, &key).await?;
                match conn.client().mention_head().await {
                    Ok(head) => head,
                    Err(e) => return Err(conn.fail(e)),
                }
            }
            Err(e) => return Err(conn.fail(e)),
        };
        conn.finish().await;
        let inserted = db.execute(
            "INSERT INTO bot_starts(scope,bot,start) SELECT ?,?,? WHERE (SELECT count(*) FROM bot_starts)<256",
            params![req.group_id, bot, i64::try_from(head).map_err(|_| STORAGE)?],
        )?;
        if inserted != 1 {
            return Err(crate::FULL);
        }
        return Ok(
            json!({"groupId":req.group_id,"botId":req.bot_id,"start":head.to_string(),
            "head":head.to_string(),"mentions":[]}),
        );
    };
    let start = u64::try_from(start).map_err(|_| STORAGE)?;
    let cursor = Some(after.unwrap_or(start).max(start));
    let page = match conn.client().mentions(cursor).await {
        Ok(page) => page,
        Err(e) if conn.is_reused() && !matches!(e, spaces_client::Error::Denied) => {
            drop(conn);
            conn = BotConn::open(endpoint, groups, &req.group_id, &key).await?;
            match conn.client().mentions(cursor).await {
                Ok(page) => page,
                Err(e) => return Err(conn.fail(e)),
            }
        }
        Err(e) => return Err(conn.fail(e)),
    };
    conn.finish().await;
    let mut rows: Vec<Value> = page
        .rows
        .iter()
        .map(|m| {
            json!({"cursor":m.cursor.to_string(),"channelId":hex::encode(m.row.message.channel),
                "messageId":hex::encode(m.row.message.id),"memberId":hex::encode(m.row.message.member),
                "sequence":m.row.seq.to_string(),"text":m.row.message.text})
        })
        .collect();
    let page_of = |rows: &[Value]| {
        json!({"groupId":req.group_id,"botId":req.bot_id,"start":start.to_string(),
            "head":page.head.to_string(),"mentions":rows})
    };
    // One reply frame holds at most LIMIT bytes. Keep the longest oldest-first
    // prefix that fits; the caller reads on after its last cursor.
    while rows.len() > 1 && !fits(&page_of(&rows))? {
        rows.pop();
    }
    if let Some(only) = rows.first_mut() {
        if !fits(&page_of(std::slice::from_ref(only)))? {
            truncate(only, |row| fits(&page_of(std::slice::from_ref(row))))?;
        }
    }
    Ok(page_of(&rows))
}

/// Room for the reply envelope (`{"re":…,"result":…}`) around a result.
const ENVELOPE: usize = 64;

fn fits(result: &Value) -> Result<bool> {
    Ok(serde_json::to_vec(result).map_err(|_| STORAGE)?.len() + ENVELOPE < crate::LIMIT)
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
/// dropped. A reply still in flight is never dropped.
const RECEIPTS: i64 = 1024;
/// Replies in flight, each with its signed draft.
const IN_FLIGHT: i64 = 4096;

/// One reply's journal row: its signed draft and text while in flight, and
/// only a small receipt once it has a final outcome.
struct Saved {
    channel: [u8; 16],
    digest: [u8; 32],
    message: [u8; 16],
    draft: Option<Vec<u8>>,
    text: Option<String>,
    seq: Option<i64>,
    purged: bool,
}

fn digest(text: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(text.as_bytes()).into()
}

fn saved(
    db: &rusqlite::Connection,
    scope: &str,
    bot: &[u8; 16],
    op: &str,
) -> Result<Option<Saved>> {
    Ok(db
        .query_row(
            "SELECT channel,digest,message,draft,text,seq,purged FROM bot_replies
             WHERE scope=? AND bot=? AND op_id=?",
            params![scope, bot, op],
            |r| {
                Ok(Saved {
                    channel: r.get(0)?,
                    digest: r.get(1)?,
                    message: r.get(2)?,
                    draft: r.get(3)?,
                    text: r.get(4)?,
                    seq: r.get(5)?,
                    purged: r.get(6)?,
                })
            },
        )
        .optional()?)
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
        "UPDATE bot_replies SET draft=NULL, text=NULL, seq=?, purged=?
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

fn restore_error(e: spaces_client::Error) -> crate::Failure {
    match e {
        spaces_client::Error::Invalid => STORAGE,
        other => other.into(),
    }
}

/// `groups.bots.reply`: post as this bot under an opId. The signed reply is
/// kept before it is first sent. A retry of a reply with a final outcome
/// answers from its receipt and sends nothing; a retry of one still in flight
/// reads its status and sends it again only if it never committed. A reply
/// mentions nobody, so it never invokes another bot.
pub(super) async fn reply(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Reply = object(input)?;
    let bot: [u8; 16] = fixed(&req.bot_id)?;
    let channel: [u8; 16] = fixed(&req.channel_id)?;
    if !token(&req.op_id) || req.text.trim().is_empty() {
        return Err(INVALID);
    }
    if req.text.len() > spaces_core::wire::MESSAGE {
        return Err(crate::FULL);
    }
    let key = run_key(profile, &req.group_id, &bot)?;
    let (db, endpoint, groups) = (&mut profile.db, &profile.endpoint, &profile.groups);
    let prior = saved(db, &req.group_id, &bot, &req.op_id)?;
    if let Some(p) = &prior {
        if p.channel != channel || p.digest != digest(&req.text) {
            return Err(crate::Failure("id_conflict"));
        }
        if let Some(seq) = p.seq {
            return Ok(receipt(p, seq));
        }
    }
    let mut conn = BotConn::open(endpoint, groups, &req.group_id, &key).await?;
    let draft = match prior {
        Some(p) => {
            let record = p.draft.ok_or(STORAGE)?;
            let draft = conn
                .client()
                .restore_reply(&record, channel, &req.text)
                .map_err(restore_error)?;
            let status = match conn.client().reply_status(&draft).await {
                Ok(status) => status,
                Err(e) if conn.is_reused() && !matches!(e, spaces_client::Error::Denied) => {
                    drop(conn);
                    conn = BotConn::open(endpoint, groups, &req.group_id, &key).await?;
                    match conn.client().reply_status(&draft).await {
                        Ok(status) => status,
                        Err(e) => return Err(conn.fail(e)),
                    }
                }
                Err(e) => return Err(conn.fail(e)),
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
                ReplyStatus::NotCommitted => draft,
            }
        }
        None => {
            let draft = conn.client().prepare_reply(channel, &req.text, vec![])?;
            let inserted = db.execute(
                "INSERT INTO bot_replies(scope,bot,op_id,channel,digest,message,draft,text)
                 SELECT ?,?,?,?,?,?,?,? WHERE (SELECT count(*) FROM bot_replies WHERE draft IS NOT NULL)<?",
                params![
                    req.group_id,
                    bot,
                    req.op_id,
                    channel,
                    digest(&req.text),
                    draft.id(),
                    draft.record(),
                    req.text,
                    IN_FLIGHT
                ],
            )?;
            if inserted != 1 {
                return Err(crate::FULL);
            }
            draft
        }
    };
    let outcome = match conn.client().transmit(&draft).await {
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
            // The server refused this reply: it never committed, so nothing is kept.
            if matches!(failure.code(), "access_denied" | "invalid_request") {
                db.execute(
                    "DELETE FROM bot_replies WHERE scope=? AND bot=? AND op_id=?",
                    params![req.group_id, bot, req.op_id],
                )?;
            }
            Err(failure)
        }
    }
}

/// `groups.bots.reply.status`: whether a reply committed, by its opId. Never
/// sends. A reply with a final outcome is answered from its receipt.
pub(super) async fn reply_status(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: ReplyOp = object(input)?;
    let bot: [u8; 16] = fixed(&req.bot_id)?;
    let key = run_key(profile, &req.group_id, &bot)?;
    let (db, endpoint, groups) = (&mut profile.db, &profile.endpoint, &profile.groups);
    let p =
        saved(db, &req.group_id, &bot, &req.op_id)?.ok_or(crate::Failure("unknown_operation"))?;
    let id = hex::encode(p.message);
    if let Some(seq) = p.seq {
        let state = if p.purged { "purged" } else { "committed" };
        return Ok(json!({"state":state,"messageId":id,"sequence":seq.to_string()}));
    }
    let (record, text) = (p.draft.ok_or(STORAGE)?, p.text.ok_or(STORAGE)?);
    let mut conn = BotConn::open(endpoint, groups, &req.group_id, &key).await?;
    let draft = conn
        .client()
        .restore_reply(&record, p.channel, &text)
        .map_err(restore_error)?;
    let status = match conn.client().reply_status(&draft).await {
        Ok(status) => status,
        Err(e) if conn.is_reused() && !matches!(e, spaces_client::Error::Denied) => {
            drop(conn);
            conn = BotConn::open(endpoint, groups, &req.group_id, &key).await?;
            match conn.client().reply_status(&draft).await {
                Ok(status) => status,
                Err(e) => return Err(conn.fail(e)),
            }
        }
        Err(e) => return Err(conn.fail(e)),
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
