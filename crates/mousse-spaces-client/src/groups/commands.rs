//! Signed Group edits with a durable journal. A command is committed locally
//! before it is sent. Only an explicit retry with the same opId resends it.
use super::{connect, connect_anew, counter, fixed, object, Profile};
use crate::{
    profile::{Binding, Home},
    Failure, Result, DENIED, INVALID, STORAGE,
};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_client::{locator, Client, Endpoint, PreparedCommand, Trust};
use spaces_core::{
    wire::{Action, Pending},
    Id,
};

const UNSUPPORTED: Failure = Failure("unsupported");
const UNKNOWN: Failure = Failure("unknown_operation");
// The command signature expires after 60 seconds. Allow for clock skew.
const SETTLED_MS: u64 = 61_000;
/// The signed record of a row `c` of `commands`. One too large for that table
/// is beside it, and the row's own is empty.
const RECORD: &str = "coalesce((SELECT l.record FROM large_commands l
    WHERE length(c.record)=0 AND l.scope=c.scope AND l.op_id=c.op_id),c.record)";
/// What a large record becomes once its receipt is known: this byte and the
/// result ID. The opId, its request and its answer stay; the bulk goes.
const RECEIVED: u8 = 1;

/// The result ID of a large command whose receipt is kept.
fn received(record: &[u8]) -> Option<Id> {
    let (first, id) = record.split_first()?;
    (*first == RECEIVED).then(|| id.try_into().ok()).flatten()
}

/// The result ID of a journaled command, if this device may still read it.
async fn receipt_id(
    client: &mut Client<'_, Binding>,
    request: &str,
    record: &[u8],
) -> Result<spaces_client::Result<Option<Id>>> {
    let Some(id) = received(record) else {
        let saved = restore(client, record)?;
        return Ok(client.command_status(&saved).await);
    };
    // Only a channel's selection is ever that large.
    let request: Value = serde_json::from_str(request).map_err(|_| STORAGE)?;
    let created = request["kind"] == "channels.create";
    Ok(client
        .may_read_receipt(id, created)
        .await
        .map(|()| Some(id)))
}

/// Keep the receipt of a large command in place of its record.
fn keep_receipt(
    db: &mut rusqlite::Connection,
    scope: &str,
    op: &str,
    id: Option<Id>,
) -> Result<()> {
    let Some(id) = id else { return Ok(()) };
    let tx = db.transaction()?;
    let large = tx.execute(
        "DELETE FROM large_commands WHERE scope=? AND op_id=?",
        params![scope, op],
    )?;
    if large == 1 {
        let kept = [&[RECEIVED][..], &id].concat();
        tx.execute(
            "UPDATE commands SET record=? WHERE scope=? AND op_id=?",
            params![kept, scope, op],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// Forget a large command the server refused outright: it never ran.
fn drop_refused(db: &mut rusqlite::Connection, scope: &str, op: &str) -> Result<()> {
    let tx = db.transaction()?;
    let large = tx.execute(
        "DELETE FROM large_commands WHERE scope=? AND op_id=?",
        params![scope, op],
    )?;
    if large == 1 {
        tx.execute(
            "DELETE FROM commands WHERE scope=? AND op_id=?",
            params![scope, op],
        )?;
    }
    tx.commit()?;
    Ok(())
}

pub(super) fn token(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_:.".contains(&b))
}

/// The receipt of one command: the new revision and an optional result ID.
pub(super) struct Receipt {
    pub revision: u64,
    pub id: Option<Id>,
}

/// Look up a journaled command. A changed request under the same opId conflicts.
pub(super) fn journaled(
    db: &rusqlite::Connection,
    scope: &str,
    op: &str,
    request: &str,
) -> Result<Option<(Vec<u8>, u64)>> {
    let row = db
        .query_row(
            &format!("SELECT request,{RECORD},expected FROM commands c WHERE scope=? AND op_id=?"),
            params![scope, op],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?;
    match row {
        Some((saved, _, _)) if saved != request => Err(Failure("id_conflict")),
        Some((_, record, expected)) => Ok(Some((record, expected as u64))),
        None => {
            // An ownership transfer reserves its opId before finalizing into `commands`.
            let reserved: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM transfers WHERE scope=? AND op_id=?)",
                params![scope, op],
                |r| r.get(0),
            )?;
            if reserved {
                return Err(Failure("id_conflict"));
            }
            Ok(None)
        }
    }
}

/// Resend a journaled command. The server returns the original receipt when it
/// already committed, and never runs a command twice. A denied status read is
/// not proof that no receipt exists, and the server closes that connection, so
/// the resend uses a fresh one and rechecks access itself.
async fn replay(
    groups: &[Binding],
    scope: &str,
    request: &str,
    record: &[u8],
    expected: u64,
) -> Result<Receipt> {
    let mut client = connect_anew(groups, scope).await?;
    let id = match receipt_id(&mut client, request, record).await? {
        Ok(id) => id,
        // A denied read is not proof of absence: access may have changed after
        // the command committed. Never resend; it stays journaled, outcome unknown.
        Err(spaces_client::Error::Denied) => return Err(Failure("uncertain")),
        Err(other) => return Err(other.into()),
    };
    Ok(Receipt {
        revision: expected + 1,
        id,
    })
}

pub(super) fn restore(client: &Client<'_, Binding>, record: &[u8]) -> Result<PreparedCommand> {
    client.restore_command(record).map_err(|e| match e {
        spaces_client::Error::Invalid => STORAGE,
        other => other.into(),
    })
}

/// Run one edit under its opId. `action` runs only for a new opId.
#[allow(clippy::too_many_arguments)]
pub(super) async fn execute(
    db: &mut rusqlite::Connection,
    groups: &[Binding],
    scope: &str,
    op: &str,
    request: &str,
    expected: u64,
    action: Option<Action>,
) -> Result<Receipt> {
    execute_with(db, groups, scope, op, request, Some(expected), action, None).await
}

/// [`execute`] for a personal command that takes no reviewed revision (a mute):
/// it is signed at the revision of the very session that sends it.
#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_current(
    db: &mut rusqlite::Connection,
    groups: &[Binding],
    scope: &str,
    op: &str,
    request: &str,
    action: Action,
) -> Result<Receipt> {
    execute_with(db, groups, scope, op, request, None, Some(action), None).await
}

/// A new bot's key, kept beside the journal entry of its registration and
/// written in the same transaction, so neither exists without the other.
pub(super) struct BotKey<'a> {
    pub name: &'a str,
    pub secret: &'a [u8; 32],
}

/// [`execute`], with a bot key written together with a new journal entry.
#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_with(
    db: &mut rusqlite::Connection,
    groups: &[Binding],
    scope: &str,
    op: &str,
    request: &str,
    expected: Option<u64>,
    action: Option<Action>,
    beside: Option<BotKey<'_>>,
) -> Result<Receipt> {
    if let Some((record, expected)) = journaled(db, scope, op, request)? {
        let receipt = replay(groups, scope, request, &record, expected).await?;
        keep_receipt(db, scope, op, receipt.id)?;
        return Ok(receipt);
    }
    let mut client = connect(groups, scope).await?;
    let action = action.ok_or(STORAGE)?;
    // Without a reviewed revision, sign at this session's own.
    // Asked in any case: a device without access saves nothing.
    let current = client.revision().await?;
    let expected = expected.unwrap_or(current);
    let prepared = client.prepare_command_at(spaces_client::random()?, expected, action)?;
    // The transaction ends before anything is sent.
    journal(db, scope, op, request, &prepared, expected, beside)?;
    let sent = async {
        client
            .transmit_command(&prepared)
            .await?
            .acknowledge()
            .await
    }
    .await;
    use spaces_client::Error::{InvalidName, Limit, NameUnavailable, Stale};
    if matches!(sent, Err(InvalidName | Limit | NameUnavailable | Stale)) {
        drop_refused(db, scope, op)?;
    }
    let id = sent?;
    keep_receipt(db, scope, op, id)?;
    Ok(Receipt {
        revision: expected + 1,
        id,
    })
}

/// Journal a new command under `op` before it is first sent, with its
/// request, its signed record and `expected`, and `beside` in the same
/// transaction.
pub(super) fn journal(
    db: &mut rusqlite::Connection,
    scope: &str,
    op: &str,
    request: &str,
    prepared: &PreparedCommand,
    expected: u64,
    beside: Option<BotKey<'_>>,
) -> Result<()> {
    let settled = spaces_client::now()? + SETTLED_MS;
    let tx = db.transaction()?;
    let record = prepared.record();
    let large = record.len() >= 18_000;
    if large {
        tx.execute(
            "INSERT INTO large_commands(scope,op_id,record) VALUES(?,?,?)",
            params![scope, op, record],
        )?;
    }
    tx.execute(
        "INSERT INTO commands(scope,op_id,request,record,expected,settled)
         VALUES(?,?,?,?,?,?)",
        params![
            scope,
            op,
            request,
            if large { Default::default() } else { record },
            expected as i64,
            settled as i64
        ],
    )?;
    if let Some(key) = beside {
        tx.execute(
            "INSERT INTO bot_keys(scope,op_id,name,secret)
             VALUES(?,?,?,?)",
            params![scope, op, key.name, key.secret],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// Proof that nothing under `op` committed or ever can (D7): never
/// journaled, or its signature has expired and a status lookup found no
/// receipt on a session that is still this member's. A refusal is that
/// absence only because the member is still active afterwards: revocation
/// is permanent, so it was active at the lookup too. Only for commands any
/// active member may run (a personal bot's registration), where the store
/// refuses a lookup for nothing but a missing receipt.
pub(super) async fn proven_absent(
    db: &mut rusqlite::Connection,
    groups: &[Binding],
    scope: &str,
    op: &str,
) -> Result<bool> {
    let row = db
        .query_row(
            &format!("SELECT {RECORD},settled FROM commands c WHERE scope=? AND op_id=?"),
            params![scope, op],
            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)),
        )
        .optional()?;
    let Some((record, settled)) = row else {
        return Ok(true);
    };
    if received(&record).is_some() || spaces_client::now()? <= settled as u64 {
        return Ok(false);
    }
    let mut client = connect_anew(groups, scope).await?;
    let saved = restore(&client, &record)?;
    match client.command_status(&saved).await {
        Err(spaces_client::Error::Denied) => {}
        _ => return Ok(false),
    }
    let mut fresh = connect(groups, scope).await?;
    Ok(fresh.group_directory().await.is_ok())
}

/// Forget a command the server refused outright, and the key beside it, so
/// the same opId signs afresh. Only for refusals that prove it never ran.
pub(super) fn forget_refused(db: &mut rusqlite::Connection, scope: &str, op: &str) -> Result<()> {
    let tx = db.transaction()?;
    tx.execute(
        "DELETE FROM large_commands WHERE scope=? AND op_id=?",
        params![scope, op],
    )?;
    tx.execute(
        "DELETE FROM commands WHERE scope=? AND op_id=?",
        params![scope, op],
    )?;
    tx.execute(
        "DELETE FROM bot_keys WHERE scope=? AND op_id=? AND bot IS NULL",
        params![scope, op],
    )?;
    tx.commit()?;
    Ok(())
}

/// Resolve or replay an opId: returns the journaled request and its receipt.
async fn resume(profile: &mut Profile, scope: &str, op: &str) -> Result<Option<Value>> {
    let row = profile
        .db
        .query_row(
            &format!("SELECT request,{RECORD},expected,settled FROM commands c WHERE scope=? AND op_id=?"),
            params![scope, op],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((request, record, expected, _settled)) = row else {
        return Err(UNKNOWN);
    };
    let mut client = connect_anew(&profile.groups, scope).await?;
    // A bot limits set answers with the owner's limits version.
    let kind = serde_json::from_str::<Value>(&request).map_err(|_| STORAGE)?["kind"].clone();
    if kind == super::bot_limits::KIND {
        return match super::bot_limits::status_of(&mut client, &record).await? {
            Ok(version) => Ok(Some(json!({"opId":op,"state":"committed",
                "result":super::bot_limits::answer(scope, version)}))),
            Err(spaces_client::Error::Denied) => Err(DENIED),
            Err(other) => Err(other.into()),
        };
    }
    match receipt_id(&mut client, &request, &record).await? {
        Ok(id) => {
            keep_receipt(&mut profile.db, scope, op, id)?;
            let request: Value = serde_json::from_str(&request).map_err(|_| STORAGE)?;
            let receipt = Receipt {
                revision: expected as u64 + 1,
                id,
            };
            // Finish what a stop after the commit left undone locally.
            super::bots::settle(&profile.db, &profile.groups, scope, &request, &receipt)?;
            Ok(Some(json!({"opId":op,"state":"committed",
                "result":output(profile, scope, &request, &receipt)?})))
        }
        // Denied is not proof of absence: access may have changed after the
        // command committed. Report the outcome as unknown.
        Err(spaces_client::Error::Denied) => Err(DENIED),
        Err(other) => Err(other.into()),
    }
}

/// The reply for a committed command, rebuilt from its request and receipt.
pub(super) fn output(
    profile: &Profile,
    scope: &str,
    request: &Value,
    r: &Receipt,
) -> Result<Value> {
    let revision = r.revision.to_string();
    let id = || r.id.map(hex::encode).ok_or(STORAGE);
    Ok(match request["kind"].as_str() {
        Some("invite.issue") => {
            let expires = request["expires"].as_u64().ok_or(STORAGE)?;
            let invite = r.id.ok_or(STORAGE)?;
            json!({"groupId":scope,"inviteId":hex::encode(invite),"purpose":"member",
                "locator":invitation(profile, scope, invite, expires)?,"expires":expires})
        }
        Some("bots.register") => json!({"revision":revision,"botId":id()?}),
        Some("channels.create" | "channels.update") => {
            json!({"revision":revision,"channelId":id()?})
        }
        // A mute is personal: it changes no revision and answers with the new state.
        Some("channels.mute") => json!({"groupId":scope,"channelId":request["channelId"],
            "muted":request["muted"].as_bool().ok_or(STORAGE)?}),
        Some("transfer.offer") => json!({"revision":revision,
            "successorMemberId":request["successorMemberId"]}),
        // Roles and rights answer with the Group revision as a number.
        Some("roles.save") => json!({"version":r.revision,"roleId":request["roleId"]}),
        Some("roles.remove" | "rights.save") => json!({ "version": r.revision }),
        Some(_) => json!({ "revision": revision }),
        None => return Err(STORAGE),
    })
}

/// A private invitation must name a publicly reachable server.
pub(super) fn private_destination(endpoint: &Endpoint) -> Result<locator::Destination> {
    use sha2::{Digest, Sha256};
    if endpoint.address.loopback().is_some() {
        return Err(UNSUPPORTED);
    }
    let origin: locator::Origin = format!("https://{}", endpoint.address)
        .parse()
        .map_err(|_| UNSUPPORTED)?;
    let trust = match &endpoint.trust {
        Trust::Pinned { spki, .. }
        | Trust::WebPki {
            spki: Some(spki), ..
        } => locator::Trust::Pinned(*spki),
        Trust::WebPki { spki: None, .. } => locator::Trust::Ca,
    };
    let fingerprint: [u8; 32] = Sha256::digest(endpoint.server.as_bytes()).into();
    Ok(locator::Destination::Standalone(locator::Connection {
        origin,
        fingerprint,
        trust,
    }))
}

/// A link to one Group on the server that holds it.
fn invitation(profile: &Profile, scope: &str, invite: Id, expires: u64) -> Result<String> {
    let binding = profile
        .groups
        .iter()
        .find(|b| b.handle == scope)
        .ok_or(DENIED)?;
    let destination = match &binding.home {
        Home::Plus(_) => locator::Destination::Managed,
        Home::Private(server) => private_destination(server)?,
    };
    let link = locator::Locator::Join {
        destination,
        group: binding.group,
        invite,
        expires,
    };
    let now = spaces_client::now()?;
    match link.encode(locator::Format::AppUri, now, locator::Context::Remote) {
        Ok(encoded) => Ok(encoded.as_str().to_owned()),
        Err(locator::Error::Expired) => Err(Failure("expired")),
        Err(_) => Err(UNSUPPORTED),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Invite {
    group_id: String,
    op_id: String,
    action: String,
    #[serde(default)]
    purpose: Option<String>,
    #[serde(default)]
    expires: Option<u64>,
    #[serde(default)]
    invite_id: Option<String>,
}

pub(super) async fn invite(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Invite = object(input)?;
    if !token(&req.op_id) {
        return Err(INVALID);
    }
    let (action, request) = match (
        req.action.as_str(),
        req.purpose.as_deref(),
        req.expires,
        &req.invite_id,
    ) {
        ("invite.issue", Some("member"), Some(expires), None) => (
            Action::Invite(expires),
            json!({"kind":"invite.issue","expires":expires}),
        ),
        ("invite.revoke", None, None, Some(id)) => (
            Action::Withdraw(fixed(id)?),
            json!({"kind":"invite.revoke","inviteId":id}),
        ),
        _ => return Err(INVALID),
    };
    let mut client = connect(&profile.groups, &req.group_id).await?;
    let expected = client.revision().await?;
    if let Action::Invite(expires) = action {
        // Check the locator can be issued before creating a live invitation.
        invitation(profile, &req.group_id, [1; 16], expires)?;
    }
    let text = request.to_string();
    drop(client);
    let receipt = execute(
        &mut profile.db,
        &profile.groups,
        &req.group_id,
        &req.op_id,
        &text,
        expected,
        Some(action),
    )
    .await?;
    output(profile, &req.group_id, &request, &receipt)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PendingList {
    group_id: String,
    #[serde(default, deserialize_with = "super::present")]
    cursor: Option<String>,
}

pub(super) async fn pending_list(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: PendingList = object(input)?;
    let after = req.cursor.as_deref().map(fixed).transpose()?;
    let mut client = connect(&profile.groups, &req.group_id).await?;
    let group = client.group();
    let rows = client.pending(after).await?;
    let requests: Vec<Value> = rows
        .iter()
        .map(|p| {
            json!({"requestId":hex::encode(p.id),"displayName":p.display,
                "comparison":hex::encode(p.comparison(group)),"expires":p.expires})
        })
        .collect();
    let mut result = json!({"groupId":req.group_id,"requests":requests});
    if rows.len() == 16 {
        result["next"] = json!(hex::encode(rows[15].id));
    }
    Ok(result)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Decide {
    group_id: String,
    op_id: String,
    expected_revision: String,
    request_id: String,
    approve: bool,
}

/// One page of a Group's waiting join requests after `after` (a live
/// client, or a test's fake).
pub(super) trait PendingPages {
    async fn page(&mut self, after: Option<Id>) -> Result<Vec<Pending>>;
}

impl PendingPages for Client<'_, Binding> {
    async fn page(&mut self, after: Option<Id>) -> Result<Vec<Pending>> {
        Ok(self.pending(after).await?)
    }
}

/// The waiting request `id`, however many wait before it: pages are walked
/// to the end. The server orders them by ID, so every row must come past
/// the cursor in order; one that doesn't is `cannot_check`, never a loop.
async fn find_pending<P: PendingPages>(client: &mut P, id: Id) -> Result<Pending> {
    let mut after: Option<Id> = None;
    loop {
        let rows = client.page(after).await?;
        let mut prev = after;
        for p in &rows {
            if prev.is_some_and(|a| p.id <= a) {
                return Err(Failure("cannot_check"));
            }
            prev = Some(p.id);
        }
        if let Some(found) = rows.iter().find(|p| p.id == id) {
            return Ok(found.clone());
        }
        match prev {
            Some(last) if prev != after => after = Some(last),
            _ => return Err(Failure("not_found")),
        }
    }
}

pub(super) async fn pending_decide(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Decide = object(input)?;
    let id: Id = fixed(&req.request_id)?;
    let expected = counter(&req.expected_revision)?;
    if !token(&req.op_id) {
        return Err(INVALID);
    }
    let request = json!({"kind":"pending.decide","requestId":req.request_id,
        "approve":req.approve,"expectedRevision":req.expected_revision});
    let text = request.to_string();
    let mut client = connect(&profile.groups, &req.group_id).await?;
    let action = if journaled(&profile.db, &req.group_id, &req.op_id, &text)?.is_some() {
        // The journal holds the signed decision. It is never re-signed.
        None
    } else {
        Some(Action::Decide {
            pending: find_pending(&mut client, id).await?,
            approve: req.approve,
        })
    };
    drop(client);
    let receipt = execute(
        &mut profile.db,
        &profile.groups,
        &req.group_id,
        &req.op_id,
        &text,
        expected,
        action,
    )
    .await?;
    output(profile, &req.group_id, &request, &receipt)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Status {
    group_id: String,
    op_id: String,
}

pub(super) async fn status(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Status = object(input)?;
    if !token(&req.op_id) {
        return Err(INVALID);
    }
    if let Some(result) = departed(&profile.db, &req.group_id, &req.op_id, None)? {
        return Ok(json!({"opId":req.op_id,"state":"committed","result":result}));
    }
    let stored = profile
        .db
        .query_row(
            "SELECT request FROM commands WHERE scope=? AND op_id=?",
            params![req.group_id, req.op_id],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .and_then(|r| serde_json::from_str::<Value>(&r).ok());
    let departing = stored.clone().filter(leaving);
    let transfer = stored
        .as_ref()
        .is_some_and(|r| r["kind"].as_str() == Some("transfer.offer"));
    match resume(profile, &req.group_id, &req.op_id).await {
        Ok(Some(read)) => {
            if let Some(request) = departing {
                retire(
                    profile,
                    &req.group_id,
                    &req.op_id,
                    &request,
                    &read["result"],
                )?;
            }
            Ok(read)
        }
        // After a departure or transfer, a denied lookup is not proof either way.
        Err(e) if (departing.is_some() || transfer) && e.code() == "access_denied" => {
            Err(Failure("uncertain"))
        }
        other => other?.ok_or(UNKNOWN),
    }
}

/// A journaled leave or delete.
fn leaving(request: &Value) -> bool {
    matches!(
        request["kind"].as_str(),
        Some("member.leave" | "group.delete")
    )
}

/// The confirmed receipt of a Group this profile left or deleted. A different
/// request under that opId conflicts; any other opId finds the Group gone.
fn departed(
    db: &rusqlite::Connection,
    scope: &str,
    op: &str,
    request: Option<&str>,
) -> Result<Option<Value>> {
    let row: Option<(String, String, String)> = db
        .query_row(
            "SELECT op_id,request,result FROM departures WHERE scope=?",
            [scope],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((saved_op, saved_request, result)) = row else {
        return Ok(None);
    };
    if saved_op != op {
        return Err(DENIED);
    }
    if request.is_some_and(|r| r != saved_request) {
        return Err(Failure("id_conflict"));
    }
    serde_json::from_str(&result).map(Some).map_err(|_| STORAGE)
}

/// Keep the confirmed receipt, then retire the Group here: its binding, bot
/// keys, mention starts and reply journal. Retries keep answering from the receipt.
fn retire(
    profile: &mut Profile,
    scope: &str,
    op: &str,
    request: &Value,
    result: &Value,
) -> Result<()> {
    let mut deleted_aliases: Vec<String> = Vec::new();
    let tx = profile.db.transaction()?;
    tx.execute(
        "INSERT OR REPLACE INTO departures(scope,op_id,request,result) VALUES(?,?,?,?)",
        params![scope, op, request.to_string(), result.to_string()],
    )?;
    // Retire a hosted binding's persisted enrollment rows in the same
    // transaction so a restart or later re-invite cannot reload a departed key.
    if let Some(binding) = profile
        .groups
        .iter()
        .find(|g| g.handle == scope && g.hosted().is_some())
    {
        let group = binding.group;
        deleted_aliases = tx
            .prepare(
                "SELECT key_alias FROM discovered_hosted WHERE space=? AND key_alias IS NOT NULL
                 UNION SELECT key_alias FROM hosted WHERE space=? AND state='created' AND key_alias IS NOT NULL
                 UNION SELECT key_alias FROM joins WHERE destination='managed' AND grp=? AND state='joined' AND key_alias IS NOT NULL",
            )?
            .query_map(params![group, group, group], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        tx.execute("DELETE FROM discovered_hosted WHERE space=?", [group])?;
        tx.execute(
            "DELETE FROM hosted WHERE space=? AND state='created' AND key_alias IS NOT NULL",
            [group],
        )?;
        tx.execute(
            "DELETE FROM joins WHERE destination='managed' AND grp=? AND state='joined' AND key_alias IS NOT NULL",
            [group],
        )?;
        tx.execute(
            "UPDATE joins SET state='closed' WHERE destination='managed' AND grp=? AND state='joined'",
            [group],
        )?;
    }
    for table in [
        "bot_keys",
        "bot_starts",
        "bot_asks",
        "bot_replies",
        "transfers",
        "transfer_accepts",
        "baselines",
        "names",
    ] {
        tx.execute(&format!("DELETE FROM {table} WHERE scope=?"), [scope])?;
    }
    super::private::forget(&tx, scope)?;
    super::transfer_scan::forget(&tx, scope)?;
    tx.commit()?;
    if let Some(store) = &profile.hosted_key_store {
        for alias in deleted_aliases {
            store.delete(&alias);
        }
    }
    profile.groups.retain(|g| g.handle != scope);
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ChannelEdit {
    group_id: String,
    op_id: String,
    expected_revision: String,
    #[serde(default)]
    channel_id: Option<String>,
    name: String,
    member_ids: Vec<String>,
    bot_ids: Vec<String>,
}

fn ids(raw: &[String]) -> Result<Vec<Id>> {
    raw.iter().map(|s| fixed(s)).collect()
}

/// `groups.channels.create` (no channelId) and `groups.channels.update`.
pub(super) async fn channel(profile: &mut Profile, input: &str, update: bool) -> Result<Value> {
    let req: ChannelEdit = object(input)?;
    if !token(&req.op_id) || req.channel_id.is_some() != update {
        return Err(INVALID);
    }
    let expected = counter(&req.expected_revision)?;
    let selection = spaces_core::Selection {
        name: req.name.clone(),
        members: ids(&req.member_ids)?,
        bots: ids(&req.bot_ids)?,
    };
    let (kind, action) = match &req.channel_id {
        Some(id) => (
            "channels.update",
            Action::UpdateChannel(fixed(id)?, selection),
        ),
        None => ("channels.create", Action::CreateChannel(selection)),
    };
    // Journal the roster as the signer orders it, so a reordered retry matches.
    // A long list is kept as its digest, which tells a changed retry as well.
    let sorted = |raw: &[String]| {
        let mut ids = raw.to_vec();
        ids.sort_unstable();
        if ids.len() <= 256 {
            return json!(ids);
        }
        use sha2::{Digest, Sha256};
        json!(hex::encode(Sha256::digest(ids.join(","))))
    };
    let request = json!({"kind":kind,"expectedRevision":req.expected_revision,
        "channelId":req.channel_id,"name":req.name,"memberIds":sorted(&req.member_ids),
        "botIds":sorted(&req.bot_ids)});
    let text = request.to_string();
    let receipt = execute(
        &mut profile.db,
        &profile.groups,
        &req.group_id,
        &req.op_id,
        &text,
        expected,
        Some(action),
    )
    .await?;
    output(profile, &req.group_id, &request, &receipt)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Permissions {
    group_id: String,
    op_id: String,
    expected_revision: String,
    members_can_add_channels: bool,
    members_can_invite: bool,
}

pub(super) async fn permissions(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Permissions = object(input)?;
    if !token(&req.op_id) {
        return Err(INVALID);
    }
    let expected = counter(&req.expected_revision)?;
    let request = json!({"kind":"permissions","expectedRevision":req.expected_revision,
        "membersCanAddChannels":req.members_can_add_channels,
        "membersCanInvite":req.members_can_invite});
    let text = request.to_string();
    let action = Action::Permissions {
        members_can_add_channels: req.members_can_add_channels,
        members_can_invite: req.members_can_invite,
    };
    let receipt = execute(
        &mut profile.db,
        &profile.groups,
        &req.group_id,
        &req.op_id,
        &text,
        expected,
        Some(action),
    )
    .await?;
    output(profile, &req.group_id, &request, &receipt)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Retention {
    group_id: String,
    op_id: String,
    expected_revision: String,
    retention_days: u64,
}

/// `policy.set`: message retention in days, zero for none. An older server answers `update_required`.
pub(super) async fn retention(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Retention = object(input)?;
    if !token(&req.op_id) {
        return Err(INVALID);
    }
    let expected = counter(&req.expected_revision)?;
    let request = json!({"kind":"retention","expectedRevision":req.expected_revision,
        "retentionDays":req.retention_days});
    let text = request.to_string();
    let receipt = execute(
        &mut profile.db,
        &profile.groups,
        &req.group_id,
        &req.op_id,
        &text,
        expected,
        Some(Action::SetRetention(req.retention_days)),
    )
    .await?;
    output(profile, &req.group_id, &request, &receipt)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Posting {
    group_id: String,
    op_id: String,
    expected_revision: String,
    channel_id: String,
    admins_only: bool,
}

/// Only admins may post in one channel, or everyone again.
pub(super) async fn posting(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Posting = object(input)?;
    if !token(&req.op_id) {
        return Err(INVALID);
    }
    let expected = counter(&req.expected_revision)?;
    let channel = fixed(&req.channel_id)?;
    let request = json!({"kind":"channels.posting","expectedRevision":req.expected_revision,
        "channelId":req.channel_id,"adminsOnly":req.admins_only});
    let text = request.to_string();
    let receipt = execute(
        &mut profile.db,
        &profile.groups,
        &req.group_id,
        &req.op_id,
        &text,
        expected,
        Some(Action::SetPosting {
            channel,
            admins_only: req.admins_only,
        }),
    )
    .await?;
    output(profile, &req.group_id, &request, &receipt)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Mute {
    group_id: String,
    op_id: String,
    channel_id: String,
    muted: bool,
}

/// Mute or unmute one channel for this member only. It takes no revision.
pub(super) async fn mute(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Mute = object(input)?;
    if !token(&req.op_id) {
        return Err(INVALID);
    }
    let channel = fixed(&req.channel_id)?;
    let request = json!({"kind":"channels.mute","channelId":req.channel_id,"muted":req.muted});
    let text = request.to_string();
    // Prepared and sent on one session, at its revision: a mute does not change it.
    let receipt = execute_current(
        &mut profile.db,
        &profile.groups,
        &req.group_id,
        &req.op_id,
        &text,
        Action::Mute {
            channel,
            muted: req.muted,
        },
    )
    .await?;
    output(profile, &req.group_id, &request, &receipt)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Departure {
    group_id: String,
    op_id: String,
    expected_revision: String,
}

/// Leave the Group (remove your own member) or, as its owner, delete it. Both
/// revoke this device once they commit. The server keeps its receipt readable
/// by this device for an hour, so a retry and `groups.commands.status` still
/// answer; a lost reply stays unknown until one of them does.
pub(super) async fn depart(profile: &mut Profile, input: &str, delete: bool) -> Result<Value> {
    let req: Departure = object(input)?;
    if !token(&req.op_id) {
        return Err(INVALID);
    }
    let expected = counter(&req.expected_revision)?;
    let kind = if delete {
        "group.delete"
    } else {
        "member.leave"
    };
    let request = json!({"kind":kind,"expectedRevision":req.expected_revision});
    let text = request.to_string();
    if let Some(result) = departed(&profile.db, &req.group_id, &req.op_id, Some(&text))? {
        return Ok(result);
    }
    // The journal answers a retry without a session: the device may already be revoked.
    let journaled = journaled(&profile.db, &req.group_id, &req.op_id, &text)?.is_some();
    let action = if journaled {
        None
    } else if delete {
        Some(Action::DeleteGroup)
    } else {
        let client = connect(&profile.groups, &req.group_id).await?;
        let me = client.member();
        drop(client);
        Some(Action::RemoveMember(me))
    };
    let receipt = match execute(
        &mut profile.db,
        &profile.groups,
        &req.group_id,
        &req.op_id,
        &text,
        expected,
        action,
    )
    .await
    {
        Ok(receipt) => receipt,
        // Once journaled, a refusal may be the end of the departed device's hour.
        Err(e) if journaled && e.code() == "access_denied" => return Err(Failure("uncertain")),
        Err(e) => return Err(e),
    };
    let result = output(profile, &req.group_id, &request, &receipt)?;
    retire(profile, &req.group_id, &req.op_id, &request, &result)?;
    Ok(result)
}

#[cfg(test)]
mod pending_tests {
    use super::*;

    /// `n` waiting requests, IDs 1..=n in order, served 16 a page.
    struct Waiting {
        n: u32,
        pages: usize,
        /// Answer the first page again whatever is asked.
        stale: bool,
    }

    fn rid(n: u32) -> Id {
        let mut id = [0; 16];
        id[12..].copy_from_slice(&n.to_be_bytes());
        id
    }

    impl PendingPages for Waiting {
        async fn page(&mut self, after: Option<Id>) -> Result<Vec<Pending>> {
            self.pages += 1;
            let after = if self.stale { None } else { after };
            let from = after.map_or(1, |a| u32::from_be_bytes(a[12..].try_into().unwrap()) + 1);
            let key = mousse_net_core::identity::SoftwareKey::from_secret_bytes(&[5; 32]).unwrap();
            Ok((from..=self.n)
                .take(16)
                .map(|n| Pending {
                    id: rid(n),
                    applicant: key.public_key(),
                    display: format!("Applicant {n}"),
                    expires: 1,
                })
                .collect())
        }
    }

    fn find(w: &mut Waiting, n: u32) -> Result<Id> {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(find_pending(w, rid(n)))
            .map(|p| p.id)
    }

    #[test]
    fn a_request_past_the_old_page_limit_is_found_to_decide() {
        // The old walk stopped after 256 pages of 16: 4,096 requests.
        let mut w = Waiting {
            n: 5_000,
            pages: 0,
            stale: false,
        };
        assert_eq!(find(&mut w, 4_097), Ok(rid(4_097)));
        assert_eq!(w.pages, 257);
        assert_eq!(find(&mut w, 5_000), Ok(rid(5_000)));
        // Absent: every page read once, then not_found.
        w.pages = 0;
        assert_eq!(find(&mut w, 5_001), Err(Failure("not_found")));
        assert_eq!(w.pages, 5_000usize.div_ceil(16) + 1);
    }

    #[test]
    fn a_page_that_does_not_move_on_is_cannot_check_not_a_loop() {
        let mut w = Waiting {
            n: 100,
            pages: 0,
            stale: true,
        };
        assert_eq!(find(&mut w, 90), Err(Failure("cannot_check")));
        assert_eq!(w.pages, 2);
    }
}
