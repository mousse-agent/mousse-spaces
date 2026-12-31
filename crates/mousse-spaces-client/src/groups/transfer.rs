//! In-band ownership transfer handoff with Rule 4 journaling.
//! The owner posts an offer in `#general` (or a shared open channel if `#general`
//! is admins-only for a regular member), the successor signs an `Acceptance`
//! with its own device key and posts it back, and the owner submits
//! `Action::TransferOwner` within the 60-second acceptance window.
use super::history::Pages;
use super::transfer_scan::{self as scan, Seen};

/// The IDs of the Group's channels now, for [`scan::keep_channels`].
fn channel_ids(d: &GroupDirectory) -> Vec<Id> {
    d.channels.iter().map(|c| c.id).collect()
}
use super::{commands::token, connect, connect_anew, counter, fixed, object, Profile};
use crate::{profile::Binding, Failure, Result, DENIED, INVALID, STORAGE};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_client::{Client, GroupDirectory};
use spaces_core::{
    wire::{Acceptance, Action, SpaceSigner},
    Id,
};
use std::collections::HashSet;

const OFFER_PREFIX: &str = "[mousse:transfer:offer:v1] ";
const ACCEPT_PREFIX: &str = "[mousse:transfer:accept:v1] ";
/// What a channel scan keeps.
const PREFIXES: [&str; 2] = [OFFER_PREFIX, ACCEPT_PREFIX];
/// How long an unaccepted offer stays open for the successor to click Accept.
/// Once accepted, the signed `Acceptance` itself expires in 60 seconds.
const OFFER_TTL_MS: u64 = 300_000;
const SETTLED_MS: u64 = 61_000;
const UNKNOWN: Failure = Failure("unknown_operation");
const UNCERTAIN: Failure = Failure("uncertain");

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct OfferReq {
    group_id: String,
    op_id: String,
    expected_revision: String,
    successor_member_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PendingReq {
    group_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AcceptReq {
    group_id: String,
    op_id: String,
    transfer_id: String,
    expected_revision: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct StatusReq {
    group_id: String,
    op_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct OfferPayload {
    transfer_id: String,
    successor_id: String,
    revision: String,
    expires: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AcceptPayload {
    transfer_id: String,
    revision: String,
    #[serde(rename = "expires")]
    _expires: u64,
    acceptance: String,
}

struct TransferRow {
    request: String,
    transfer_op: Id,
    successor: Id,
    expected: u64,
    expires: u64,
    channel: Id,
    offer_text: String,
    offer_draft: Vec<u8>,
    offer_seq: Option<u64>,
    submit_record: Option<Vec<u8>>,
}

struct AcceptRow {
    request: String,
    expires: u64,
    channel: Id,
    reply_text: String,
    reply_draft: Vec<u8>,
    reply_seq: Option<u64>,
}

fn general_channel(d: &GroupDirectory) -> Result<Id> {
    d.channels
        .iter()
        .find(|c| c.is_general)
        .map(|c| c.id)
        .ok_or(STORAGE)
}

/// Pick a channel both the owner and successor can post to. Prefers `#general`,
/// falling back to a shared non-admins-only channel if `#general` is admins-only
/// and the successor is a regular member.
async fn pick_channel(
    client: &mut Client<'_, Binding>,
    d: &GroupDirectory,
    successor: Id,
) -> Result<Id> {
    let general = general_channel(d)?;
    let successor_is_member = d
        .members
        .iter()
        .find(|m| m.id == successor)
        .is_some_and(|m| m.role == "member");
    let info = client.channel_state(general).await?;
    if !info.admins_only || !successor_is_member {
        return Ok(general);
    }
    for ch in &d.channels {
        if ch.id == general {
            continue;
        }
        let info = client.channel_info(ch.id).await?;
        if !info.admins_only && info.member_ids.contains(&successor) {
            return Ok(ch.id);
        }
    }
    Err(DENIED)
}

/// Channels where an offer for this member could live. Always checks `#general`,
/// plus any non-admins-only channels when `#general` is admins-only for a member.
async fn offer_channels(client: &mut Client<'_, Binding>, d: &GroupDirectory) -> Result<Vec<Id>> {
    let general = general_channel(d)?;
    let mut channels = vec![general];
    if d.role == "member" && client.channel_state(general).await?.admins_only {
        for ch in &d.channels {
            if ch.id != general && !client.channel_state(ch.id).await?.admins_only {
                channels.push(ch.id);
            }
        }
    }
    Ok(channels)
}

/// What a journaled draft's retry does once the lookup is done.
#[derive(Debug, PartialEq)]
enum Retry {
    /// It committed at this sequence: never sent again.
    Sent(u64),
    /// Not committed, and its deadline passed during or before the lookup:
    /// never sent.
    Lapsed,
    Send,
}

fn retry(found: Option<u64>, now: u64, expires: u64) -> Retry {
    match found {
        Some(seq) => Retry::Sent(seq),
        None if now >= expires => Retry::Lapsed,
        None => Retry::Send,
    }
}

/// Look up whether a journaled draft already committed in channel history before
/// retransmitting it (Rule 4), however far back: read to the channel floor.
async fn find_sent_seq<P: Pages>(
    client: &mut P,
    db: &mut rusqlite::Connection,
    scope: &str,
    reader: Id,
    channel: Id,
    message_id: Id,
) -> Result<Option<u64>> {
    scan::sync(client, db, scope, reader, channel, &PREFIXES).await?;
    scan::sent(db, scope, &channel, &message_id)
}

fn load_transfer(
    db: &rusqlite::Connection,
    scope: &str,
    op_id: &str,
) -> Result<Option<TransferRow>> {
    db.query_row(
        "SELECT request,transfer_op,successor,expected,expires,channel,offer_text,offer_draft,offer_seq,submit_record
         FROM transfers WHERE scope=? AND op_id=?",
        params![scope, op_id],
        |r| {
            Ok(TransferRow {
                request: r.get(0)?,
                transfer_op: r.get(1)?,
                successor: r.get(2)?,
                expected: r.get::<_, i64>(3)? as u64,
                expires: r.get::<_, i64>(4)? as u64,
                channel: r.get(5)?,
                offer_text: r.get(6)?,
                offer_draft: r.get(7)?,
                offer_seq: r.get::<_, Option<i64>>(8)?.map(|n| n as u64),
                submit_record: r.get(9)?,
            })
        },
    )
    .optional()
    .map_err(Into::into)
}

fn load_accept(db: &rusqlite::Connection, scope: &str, op_id: &str) -> Result<Option<AcceptRow>> {
    db.query_row(
        "SELECT request,expires,channel,reply_text,reply_draft,reply_seq
         FROM transfer_accepts WHERE scope=? AND op_id=?",
        params![scope, op_id],
        |r| {
            Ok(AcceptRow {
                request: r.get(0)?,
                expires: r.get::<_, i64>(1)? as u64,
                channel: r.get(2)?,
                reply_text: r.get(3)?,
                reply_draft: r.get(4)?,
                reply_seq: r.get::<_, Option<i64>>(5)?.map(|n| n as u64),
            })
        },
    )
    .optional()
    .map_err(Into::into)
}

fn transfer_reply(scope: &str, op_id: &str, row: &TransferRow, state: &str, expires: u64) -> Value {
    json!({
        "opId": op_id,
        "groupId": scope,
        "transferId": hex::encode(row.transfer_op),
        "successorMemberId": hex::encode(row.successor),
        "expectedRevision": row.expected.to_string(),
        "expires": expires,
        "state": state
    })
}

async fn resolve_submitted(
    groups: &[Binding],
    scope: &str,
    op_id: &str,
    row: &TransferRow,
) -> Result<Value> {
    let record = row.submit_record.as_deref().ok_or(STORAGE)?;
    let mut client = match connect_anew(groups, scope).await {
        Ok(client) => client,
        // A revoked device after a lost transfer reply is not proof either way.
        Err(e) if e.code() == "access_denied" => return Err(UNCERTAIN),
        Err(e) => return Err(e),
    };
    let saved = client.restore_command(record).map_err(|e| match e {
        spaces_client::Error::Invalid => STORAGE,
        other => other.into(),
    })?;
    match client.command_status(&saved).await {
        Ok(_) => Ok(json!({
            "opId": op_id,
            "groupId": scope,
            "transferId": hex::encode(row.transfer_op),
            "successorMemberId": hex::encode(row.successor),
            "expectedRevision": row.expected.to_string(),
            "state": "committed",
            "revision": (row.expected + 1).to_string()
        })),
        // Denied is not proof of absence: never resend a prepared transfer.
        Err(spaces_client::Error::Denied) => Err(UNCERTAIN),
        Err(other) => Err(other.into()),
    }
}

async fn ensure_offer_sent(
    profile: &mut Profile,
    scope: &str,
    op_id: &str,
    row: &TransferRow,
) -> Result<bool> {
    if row.offer_seq.is_some() {
        return Ok(true);
    }
    let mut client = connect(&profile.groups, scope).await?;
    let draft = client
        .restore_draft(&row.offer_draft, row.channel, &row.offer_text)
        .map_err(|e| match e {
            spaces_client::Error::Invalid => STORAGE,
            other => other.into(),
        })?;
    let me = client.member();
    let db = &mut profile.db;
    let sent = find_sent_seq(&mut client, db, scope, me, row.channel, draft.id()).await?;
    let seq = match retry(sent, spaces_client::now()?, row.expires) {
        Retry::Sent(seq) => seq,
        Retry::Lapsed => return Ok(false),
        Retry::Send => client.transmit(&draft).await?.acknowledge().await?.seq,
    };
    let seq = i64::try_from(seq).map_err(|_| STORAGE)?;
    profile.db.execute(
        "UPDATE transfers SET offer_seq=?1 WHERE scope=?2 AND op_id=?3 AND (offer_seq IS NULL OR offer_seq=?1)",
        params![seq, scope, op_id],
    )?;
    Ok(true)
}

/// `groups.transfer.offer`: owner starts an in-band ownership transfer to one member.
pub(super) async fn offer(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: OfferReq = object(input)?;
    if !token(&req.op_id) {
        return Err(INVALID);
    }
    let expected = counter(&req.expected_revision)?;
    let successor: Id = fixed(&req.successor_member_id)?;
    let request = json!({
        "kind": "transfer.offer",
        "expectedRevision": req.expected_revision,
        "successorMemberId": req.successor_member_id
    });
    let text = request.to_string();

    if let Some(row) = load_transfer(&profile.db, &req.group_id, &req.op_id)? {
        if row.request != text {
            return Err(Failure("id_conflict"));
        }
        if row.submit_record.is_some() {
            return resolve_submitted(&profile.groups, &req.group_id, &req.op_id, &row).await;
        }
        let now = spaces_client::now()?;
        if now >= row.expires {
            return Ok(transfer_reply(
                &req.group_id,
                &req.op_id,
                &row,
                "expired",
                row.expires,
            ));
        }
        let state = if ensure_offer_sent(profile, &req.group_id, &req.op_id, &row).await? {
            "offered"
        } else {
            "expired"
        };
        return Ok(transfer_reply(
            &req.group_id,
            &req.op_id,
            &row,
            state,
            row.expires,
        ));
    }

    let command_taken: bool = profile.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM commands WHERE scope=? AND op_id=?)",
        params![req.group_id, req.op_id],
        |r| r.get(0),
    )?;
    if command_taken {
        return Err(Failure("id_conflict"));
    }

    let mut client = connect(&profile.groups, &req.group_id).await?;
    let d = client.group_directory().await?;
    // Before any early return: a removed channel's kept rows never linger.
    scan::keep_channels(&profile.db, &req.group_id, &channel_ids(&d))?;
    if d.role != "owner" {
        return Err(DENIED);
    }
    if d.settings.revision != expected {
        return Err(Failure("stale_revision"));
    }
    if successor == d.my_member_id || !d.members.iter().any(|m| m.id == successor) {
        return Err(INVALID);
    }
    let channel = pick_channel(&mut client, &d, successor).await?;
    let transfer_op: Id = spaces_client::random()?;
    let now = spaces_client::now()?;
    let expires = now.saturating_add(OFFER_TTL_MS);
    let offer_text = format!(
        "{OFFER_PREFIX}{}",
        json!({
            "transferId": hex::encode(transfer_op),
            "successorId": req.successor_member_id,
            "revision": req.expected_revision,
            "expires": expires
        })
    );
    let draft = client.prepare(channel, &offer_text)?;
    profile.db.execute(
        "INSERT INTO transfers(scope,op_id,request,transfer_op,successor,expected,expires,channel,offer_text,offer_draft)
         VALUES(?,?,?,?,?,?,?,?,?,?)",
        params![
            req.group_id,
            req.op_id,
            text,
            transfer_op,
            successor,
            expected as i64,
            expires as i64,
            channel,
            offer_text,
            draft.record()
        ],
    )?;
    let ack = client.transmit(&draft).await?.acknowledge().await?;
    let seq = i64::try_from(ack.seq).map_err(|_| STORAGE)?;
    profile.db.execute(
        "UPDATE transfers SET offer_seq=?1 WHERE scope=?2 AND op_id=?3 AND (offer_seq IS NULL OR offer_seq=?1)",
        params![seq, req.group_id, req.op_id],
    )?;
    Ok(json!({
        "opId": req.op_id,
        "groupId": req.group_id,
        "transferId": hex::encode(transfer_op),
        "successorMemberId": req.successor_member_id,
        "expectedRevision": req.expected_revision,
        "expires": expires,
        "state": "offered"
    }))
}

/// `groups.transfer.pending`: list live ownership transfer offers addressed to this member.
pub(super) async fn pending(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: PendingReq = object(input)?;
    let mut client = connect(&profile.groups, &req.group_id).await?;
    let d = client.group_directory().await?;
    // Before any early return: a removed channel's kept rows never linger.
    scan::keep_channels(&profile.db, &req.group_id, &channel_ids(&d))?;
    if d.role == "owner" {
        return Ok(json!({"groupId": req.group_id, "offers": []}));
    }
    let Some(owner) = d.members.iter().find(|m| m.role == "owner") else {
        return Ok(json!({"groupId": req.group_id, "offers": []}));
    };
    let channels = offer_channels(&mut client, &d).await?;
    let me = client.member();
    for channel in &channels {
        let db = &mut profile.db;
        scan::sync(&mut client, db, &req.group_id, me, *channel, &PREFIXES).await?;
    }
    // After every scan, however long it took.
    let now = spaces_client::now()?;
    let mut seen = HashSet::new();
    // Only live offers to this member are kept while the scan is read.
    let mut live = Vec::new();
    for channel in channels {
        scan::find_map(
            &profile.db,
            &req.group_id,
            &channel,
            OFFER_PREFIX,
            &owner.id,
            |row| {
                let raw = row.text.strip_prefix(OFFER_PREFIX)?;
                let payload = serde_json::from_str::<OfferPayload>(raw).ok()?;
                let transfer_op = fixed::<16>(&payload.transfer_id).ok()?;
                let successor = fixed::<16>(&payload.successor_id).ok()?;
                let rev = counter(&payload.revision).ok()?;
                if successor == d.my_member_id
                    && rev == d.settings.revision
                    && payload.expires > now
                    && seen.insert(transfer_op)
                {
                    live.push((payload, transfer_op, rev));
                }
                None::<()>
            },
        )?;
    }
    let mut offers = Vec::new();
    for (payload, transfer_op, rev) in live {
        let accepted_expires: Option<i64> = profile
                .db
                .query_row(
                    "SELECT max(expires) FROM transfer_accepts WHERE scope=? AND transfer_op=? AND expected=?",
                    params![req.group_id, transfer_op, rev as i64],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
        if let Some(exp) = accepted_expires {
            let exp = exp as u64;
            if now >= exp {
                continue;
            }
            offers.push(json!({
                "transferId": payload.transfer_id,
                "fromMemberId": hex::encode(owner.id),
                "expectedRevision": payload.revision,
                "expires": payload.expires,
                "state": "accepted",
                "acceptanceExpires": exp
            }));
        } else {
            offers.push(json!({
                "transferId": payload.transfer_id,
                "fromMemberId": hex::encode(owner.id),
                "expectedRevision": payload.revision,
                "expires": payload.expires,
                "state": "pending"
            }));
        }
    }
    Ok(json!({"groupId": req.group_id, "offers": offers}))
}

/// `groups.transfer.accept`: successor signs acceptance with its device key and posts it back.
pub(super) async fn accept(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: AcceptReq = object(input)?;
    if !token(&req.op_id) {
        return Err(INVALID);
    }
    let transfer_op: Id = fixed(&req.transfer_id)?;
    let expected = counter(&req.expected_revision)?;
    let request = json!({
        "kind": "transfer.accept",
        "transferId": req.transfer_id,
        "expectedRevision": req.expected_revision
    });
    let text = request.to_string();

    if let Some(row) = load_accept(&profile.db, &req.group_id, &req.op_id)? {
        if row.request != text {
            return Err(Failure("id_conflict"));
        }
        let now = spaces_client::now()?;
        if now >= row.expires {
            return Ok(json!({
                "opId": req.op_id,
                "groupId": req.group_id,
                "transferId": req.transfer_id,
                "expectedRevision": req.expected_revision,
                "expires": row.expires,
                "state": "expired"
            }));
        }
        if row.reply_seq.is_none() {
            let mut client = connect(&profile.groups, &req.group_id).await?;
            let draft = client
                .restore_draft(&row.reply_draft, row.channel, &row.reply_text)
                .map_err(|e| match e {
                    spaces_client::Error::Invalid => STORAGE,
                    other => other.into(),
                })?;
            let (db, scope, me) = (&mut profile.db, req.group_id.as_str(), client.member());
            let sent = find_sent_seq(&mut client, db, scope, me, row.channel, draft.id()).await?;
            let seq = match retry(sent, spaces_client::now()?, row.expires) {
                Retry::Sent(seq) => seq,
                Retry::Send => client.transmit(&draft).await?.acknowledge().await?.seq,
                Retry::Lapsed => {
                    return Ok(json!({
                        "opId": req.op_id,
                        "groupId": req.group_id,
                        "transferId": req.transfer_id,
                        "expectedRevision": req.expected_revision,
                        "expires": row.expires,
                        "state": "expired"
                    }))
                }
            };
            let seq = i64::try_from(seq).map_err(|_| STORAGE)?;
            profile.db.execute(
                "UPDATE transfer_accepts SET reply_seq=?1 WHERE scope=?2 AND op_id=?3 AND (reply_seq IS NULL OR reply_seq=?1)",
                params![seq, req.group_id, req.op_id],
            )?;
        }
        return Ok(json!({
            "opId": req.op_id,
            "groupId": req.group_id,
            "transferId": req.transfer_id,
            "expectedRevision": req.expected_revision,
            "expires": row.expires,
            "state": "accepted"
        }));
    }

    let public = profile
        .groups
        .iter()
        .find(|g| g.handle == req.group_id)
        .ok_or(DENIED)?
        .public_key();
    let mut client = connect(&profile.groups, &req.group_id).await?;
    let d = client.group_directory().await?;
    // Before any early return: a removed channel's kept rows never linger.
    scan::keep_channels(&profile.db, &req.group_id, &channel_ids(&d))?;
    if d.role == "owner" {
        return Err(DENIED);
    }
    if d.settings.revision != expected || client.revision().await? != expected {
        return Err(Failure("stale_revision"));
    }
    let owner = d.members.iter().find(|m| m.role == "owner").ok_or(DENIED)?;
    let channels = offer_channels(&mut client, &d).await?;
    let me = client.member();
    let mut matching = None;
    for ch in channels {
        scan::sync(
            &mut client,
            &mut profile.db,
            &req.group_id,
            me,
            ch,
            &PREFIXES,
        )
        .await?;
        if let Some(payload) = scan::find_map(
            &profile.db,
            &req.group_id,
            &ch,
            OFFER_PREFIX,
            &owner.id,
            |row| {
                let raw = row.text.strip_prefix(OFFER_PREFIX)?;
                let payload = serde_json::from_str::<OfferPayload>(raw).ok()?;
                if fixed::<16>(&payload.transfer_id).ok()? == transfer_op
                    && fixed::<16>(&payload.successor_id).ok()? == d.my_member_id
                    && counter(&payload.revision).ok()? == expected
                {
                    Some(payload)
                } else {
                    None
                }
            },
        )? {
            matching = Some((ch, payload));
            break;
        }
    }
    let Some((channel, offer_payload)) = matching else {
        return Err(Failure("not_found"));
    };
    // Read after the scan, however long it took.
    if spaces_client::now()? >= offer_payload.expires {
        return Err(Failure("expired"));
    }

    let acceptance = client.accept_ownership(transfer_op).await?;
    let verified = Acceptance::verify(&acceptance, public).map_err(|_| STORAGE)?;
    let expires = verified.expires;
    let reply_text = format!(
        "{ACCEPT_PREFIX}{}",
        json!({
            "transferId": req.transfer_id,
            "revision": req.expected_revision,
            "expires": expires,
            "acceptance": hex::encode(&acceptance)
        })
    );
    let draft = client.prepare(channel, &reply_text)?;
    // Once more right before accepting: never an acceptance of a lapsed offer.
    if spaces_client::now()? >= offer_payload.expires {
        return Err(Failure("expired"));
    }
    profile.db.execute(
        "INSERT INTO transfer_accepts(scope,op_id,request,transfer_op,expected,expires,channel,reply_text,reply_draft)
         VALUES(?,?,?,?,?,?,?,?,?)",
        params![
            req.group_id,
            req.op_id,
            text,
            transfer_op,
            expected as i64,
            expires as i64,
            channel,
            reply_text,
            draft.record()
        ],
    )?;
    let ack = client.transmit(&draft).await?.acknowledge().await?;
    let seq = i64::try_from(ack.seq).map_err(|_| STORAGE)?;
    profile.db.execute(
        "UPDATE transfer_accepts SET reply_seq=?1 WHERE scope=?2 AND op_id=?3 AND (reply_seq IS NULL OR reply_seq=?1)",
        params![seq, req.group_id, req.op_id],
    )?;
    Ok(json!({
        "opId": req.op_id,
        "groupId": req.group_id,
        "transferId": req.transfer_id,
        "expectedRevision": req.expected_revision,
        "expires": expires,
        "state": "accepted"
    }))
}

/// `groups.transfer.status`: owner polls or completes a journaled transfer, or recovers a lost reply.
pub(super) async fn status(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: StatusReq = object(input)?;
    if !token(&req.op_id) {
        return Err(INVALID);
    }
    let Some(row) = load_transfer(&profile.db, &req.group_id, &req.op_id)? else {
        return Err(UNKNOWN);
    };
    if row.submit_record.is_some() {
        return resolve_submitted(&profile.groups, &req.group_id, &req.op_id, &row).await;
    }

    let mut client = connect(&profile.groups, &req.group_id).await?;
    let d = client.group_directory().await?;
    // Before any early return: a removed channel's kept rows never linger.
    scan::keep_channels(&profile.db, &req.group_id, &channel_ids(&d))?;
    if d.settings.revision != row.expected {
        return Ok(transfer_reply(
            &req.group_id,
            &req.op_id,
            &row,
            "expired",
            row.expires,
        ));
    }
    if d.role != "owner" {
        return Err(DENIED);
    }

    let group_id = client.group();
    let me = client.member();
    let db = &mut profile.db;
    scan::sync(&mut client, db, &req.group_id, me, row.channel, &PREFIXES).await?;
    // Read after the scan, however long it took.
    let now = spaces_client::now()?;
    // Verify the signed Acceptance against the message author key before journaling.
    let (scope, channel) = (&req.group_id, &row.channel);
    let accepted = scan::find_map(
        &profile.db,
        scope,
        channel,
        ACCEPT_PREFIX,
        &row.successor,
        |msg: Seen| {
            let raw = msg.text.strip_prefix(ACCEPT_PREFIX)?;
            let payload = serde_json::from_str::<AcceptPayload>(raw).ok()?;
            if fixed::<16>(&payload.transfer_id).ok()? != row.transfer_op
                || counter(&payload.revision).ok()? != row.expected
                || payload.acceptance.bytes().any(|b| b.is_ascii_uppercase())
            {
                return None;
            }
            let acceptance = hex::decode(&payload.acceptance).ok()?;
            let verified = Acceptance::verify(&acceptance, msg.author).ok()?;
            if verified.group != group_id
                || verified.op != row.transfer_op
                || verified.successor != row.successor
                || verified.revision != row.expected
                || verified.expires > now.saturating_add(300_000)
            {
                return None;
            }
            Some((acceptance, verified.expires))
        },
    )?;

    let Some((acceptance, signed_expires)) = accepted else {
        let state = if now >= row.expires {
            "expired"
        } else {
            "offered"
        };
        return Ok(transfer_reply(
            &req.group_id,
            &req.op_id,
            &row,
            state,
            row.expires,
        ));
    };

    if now >= signed_expires {
        return Ok(transfer_reply(
            &req.group_id,
            &req.op_id,
            &row,
            "expired",
            signed_expires,
        ));
    }

    let prepared = client.prepare_command_at(
        row.transfer_op,
        row.expected,
        Action::TransferOwner {
            successor: row.successor,
            acceptance,
        },
    )?;
    // Once more right before submitting: never a lapsed acceptance.
    let now = spaces_client::now()?;
    if now >= signed_expires {
        return Ok(transfer_reply(
            &req.group_id,
            &req.op_id,
            &row,
            "expired",
            signed_expires,
        ));
    }
    let settled = now + SETTLED_MS;
    {
        let tx = profile.db.transaction()?;
        let updated = tx.execute(
            "UPDATE transfers SET submit_record=?1 WHERE scope=?2 AND op_id=?3 AND submit_record IS NULL",
            params![prepared.record(), req.group_id, req.op_id],
        )?;
        if updated != 1 {
            return Err(STORAGE);
        }
        tx.execute(
            "INSERT INTO commands(scope,op_id,request,record,expected,settled)
             VALUES(?,?,?,?,?,?)",
            params![
                req.group_id,
                req.op_id,
                row.request,
                prepared.record(),
                row.expected as i64,
                settled as i64
            ],
        )?;
        tx.commit()?;
    }

    match client
        .transmit_command(&prepared)
        .await?
        .acknowledge()
        .await
    {
        Ok(_) => Ok(json!({
            "opId": req.op_id,
            "groupId": req.group_id,
            "transferId": hex::encode(row.transfer_op),
            "successorMemberId": hex::encode(row.successor),
            "expectedRevision": row.expected.to_string(),
            "state": "committed",
            "revision": (row.expected + 1).to_string()
        })),
        Err(spaces_client::Error::Denied)
            if spaces_client::now().unwrap_or(u64::MAX) >= signed_expires =>
        {
            Ok(transfer_reply(
                &req.group_id,
                &req.op_id,
                &row,
                "expired",
                signed_expires,
            ))
        }
        Err(other) => Err(other.into()),
    }
}

#[cfg(test)]
mod scan_tests {
    use super::*;
    use crate::groups::history::tests::{id, Channel};

    fn block<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    fn sent(c: &mut Channel, db: &mut rusqlite::Connection, seq: u64) -> Result<Option<u64>> {
        block(find_sent_seq(c, db, "g", [9; 16], [3; 16], id(seq)))
    }

    /// A channel of `head` messages with offer drafts at `drafts`.
    fn channel(head: u64, drafts: &[u64]) -> Channel {
        let mut c = Channel::new(head);
        for seq in drafts {
            c.texts
                .insert(*seq, format!("{OFFER_PREFIX}{{\"n\":{seq}}}"));
        }
        c
    }

    #[test]
    fn a_draft_committed_far_back_is_found_before_it_is_sent_again() {
        // The old scan read 4 pages (about 48 messages).
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        let mut c = channel(600, &[551, 500, 1]);
        for seq in [551, 500, 1] {
            assert_eq!(sent(&mut c, &mut db, seq), Ok(Some(seq)));
        }
        // The channel was read once; later lookups read one page.
        assert_eq!(c.pages, 50 + 2);
        // Not committed: the whole channel was read, down to its floor.
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        let mut c = Channel {
            floor: 200,
            ..channel(600, &[150])
        };
        assert_eq!(sent(&mut c, &mut db, 150), Ok(None));
        assert_eq!(c.pages, 400usize.div_ceil(12));
    }

    #[test]
    fn a_retry_never_sends_a_draft_whose_deadline_passed_during_the_lookup() {
        assert_eq!(retry(Some(7), 1_000, 10), Retry::Sent(7));
        assert_eq!(retry(None, 999, 1_000), Retry::Send);
        assert_eq!(retry(None, 1_000, 1_000), Retry::Lapsed);
    }

    #[test]
    fn a_lost_page_is_an_error_never_not_sent_and_the_retry_goes_on() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        let mut c = Channel {
            fail_at: Some(5),
            ..channel(600, &[100])
        };
        assert!(sent(&mut c, &mut db, 100).is_err());
        // The retry goes on from the page that failed, not from the top.
        c.pages = 0;
        assert_eq!(sent(&mut c, &mut db, 100), Ok(Some(100)));
        // ...and then reads the head once more, to be no older than this call.
        assert_eq!(c.pages, 50 - 4 + 1);
    }
}
