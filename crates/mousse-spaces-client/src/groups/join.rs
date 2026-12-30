//! Join a Group on one of this profile's servers with a member invitation. The
//! applicant key and request are journaled before the server is contacted.
mod managed;
use super::{commands::token, object, Profile};
use crate::{
    profile::{destination, StoredKey},
    Endpoint, Failure, PublicKey, Result, INVALID, STORAGE,
};
pub(super) use managed::applicant;
use mousse_net_core::identity::SoftwareKey;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spaces_client::{locator, Found, PendingState};
use spaces_core::{wire::Pending, Id};
use std::sync::Arc;
use zeroize::Zeroizing;

const UNKNOWN: Failure = Failure("unknown_operation");
/// The application may or may not have reached the server.
const UNCERTAIN: Failure = Failure("uncertain");

struct Invitation {
    group: Id,
    invite: Id,
    // Read by the trust checks' tests; preview now reads the link itself.
    #[allow(dead_code)]
    expires: u64,
    #[allow(dead_code)]
    host: String,
    #[allow(dead_code)]
    fingerprint: [u8; 32],
    server: Arc<Endpoint>,
}

/// Refuse to recover a join on any server but the one it was reviewed for.
fn bound(profile: &Profile, row: &Row) -> Result<()> {
    if row.destination == "managed" {
        return managed::available(profile);
    }
    profile.server_for(&row.destination).map(|_| ())
}

pub(super) fn parse(input: &str) -> Result<locator::Locator> {
    let now = spaces_client::now()?;
    locator::Locator::parse(input, now, locator::Context::Remote).map_err(|e| match e {
        locator::Error::Expired => Failure("expired"),
        _ => INVALID,
    })
}

/// A first-time guest has no endpoint, profile or issuer pins. Only a
/// managed invitation can be previewed without matching private trust.
pub fn preview_hosted_join(input: &str) -> Result<Value> {
    preview_for(None, input)
}

fn invitation(profile: &Profile, link: locator::Locator) -> Result<Invitation> {
    // Without the server's stored trust there is nothing to join.
    if profile.servers.is_empty() {
        return Err(Failure("trust_failed"));
    }
    let locator::Locator::Join {
        destination: locator::Destination::Standalone(c),
        group,
        invite,
        expires,
    } = link
    else {
        return Err(Failure("unsupported"));
    };
    let server = profile.server_for(&reviewed(&c))?;
    let fingerprint = c.fingerprint;
    Ok(Invitation {
        group,
        invite,
        expires,
        host: c.origin.https(),
        fingerprint,
        server,
    })
}

/// A link's server as a join or device add reviews it: origin, server key
/// fingerprint and TLS pin, matched against this profile's servers.
pub(super) fn reviewed(c: &locator::Connection) -> String {
    let pin = match c.trust {
        locator::Trust::Pinned(spki) => hex::encode(spki),
        locator::Trust::Ca => "ca".into(),
    };
    format!("{} {} {pin}", c.origin.https(), hex::encode(c.fingerprint))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preview {
    locator: String,
}

pub(super) async fn preview(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Preview = object(input)?;
    preview_for(Some(profile), &req.locator)
}

fn preview_for(profile: Option<&Profile>, input: &str) -> Result<Value> {
    let link = parse(input)?;
    if let locator::Locator::Join {
        destination: locator::Destination::Managed,
        expires,
        ..
    } = link
    {
        if profile.is_some_and(|p| !p.hosted_visible) {
            return Err(Failure("unsupported"));
        }
        return Ok(json!({"kind":"managed","expires":expires}));
    }
    let profile = profile.ok_or(Failure("unsupported"))?;
    // An invitation, or a device of a member adding this profile to that
    // member (`groups.devices`). Offline: how this profile knows the server
    // is told, never decided here; `groups.server.review` and `trust` add
    // a new one.
    let (kind, c, expires) = match &link {
        locator::Locator::Join {
            destination: locator::Destination::Standalone(c),
            expires,
            ..
        } => ("standalone", c, *expires),
        locator::Locator::AddDevice {
            connection,
            expires,
            ..
        } => ("device", connection, *expires),
        _ => return Err(Failure("unsupported")),
    };
    Ok(
        json!({"kind":kind,"host":c.origin.https(),"fingerprint":hex::encode(c.fingerprint),
        "expires":expires,"trust":super::servers::standing(profile, c)}),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Join {
    operation_id: String,
    locator: String,
    display_name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Operation {
    operation_id: String,
}

struct Row {
    group: Id,
    key: StoredKey,
    display: String,
    invite: Id,
    pending: Option<Id>,
    expires: Option<u64>,
    state: String,
    destination: String,
    started: u64,
}

fn row(profile: &Profile, op: &str) -> Result<Option<(String, Row)>> {
    let found = profile
        .db
        .query_row(
            "SELECT request,grp,secret,key_alias,display,invite,pending,expires,state,destination,started FROM joins WHERE op_id=?",
            [op],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Id>(1)?,
                    r.get::<_, Option<[u8; 32]>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Id>(5)?,
                    r.get::<_, Option<Id>>(6)?,
                    r.get::<_, Option<i64>>(7)?.map(|e| e as u64),
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, i64>(10)? as u64,
                ))
            },
        )
        .optional()?;
    found
        .map(
            |(
                request,
                group,
                secret,
                alias,
                display,
                invite,
                pending,
                expires,
                state,
                destination,
                started,
            )| {
                Ok((
                    request,
                    Row {
                        group,
                        key: StoredKey::from_row(secret, alias)?,
                        display,
                        invite,
                        pending,
                        expires,
                        state,
                        destination,
                        started,
                    },
                ))
            },
        )
        .transpose()
}

fn row_of(profile: &Profile, op: &str) -> Result<Row> {
    Ok(row(profile, op)?.ok_or(STORAGE)?.1)
}

fn key(row: &Row) -> Result<SoftwareKey> {
    match &row.key {
        StoredKey::Secret(secret) => SoftwareKey::from_secret_bytes(secret).map_err(|_| STORAGE),
        StoredKey::Alias(_) => Err(STORAGE),
    }
}

fn pending_result(op: &str, row: &Row, applicant: PublicKey) -> Result<Value> {
    let pending = Pending {
        id: row.pending.ok_or(STORAGE)?,
        applicant,
        display: row.display.clone(),
        expires: row.expires.ok_or(STORAGE)?,
    };
    Ok(json!({"operationId":op,"state":"pending",
        "comparison":hex::encode(pending.comparison(row.group)),"expires":pending.expires}))
}

fn set_state(profile: &Profile, op: &str, state: &str) -> Result<()> {
    profile
        .db
        .execute("UPDATE joins SET state=? WHERE op_id=?", params![state, op])?;
    Ok(())
}

/// Enroll an approved Group and report its handle, member and general channel.
async fn joined(profile: &mut Profile, op: &str, row: &Row) -> Result<Value> {
    let server = profile.server_for(&row.destination)?;
    let handle = profile.bind(&server, row.group, key(row)?)?;
    set_state(profile, op, "joined")?;
    // Left since: only the key of a new join opens it.
    let binding = profile
        .groups
        .iter()
        .find(|g| g.handle == handle)
        .ok_or(crate::DENIED)?;
    let mut client = server.open_with_signer(binding, binding.group).await?;
    let member = client.member();
    let directory = client.group_directory().await?;
    let mut result = json!({"operationId":op,"state":"joined","groupId":handle,
        "memberId":hex::encode(member)});
    if let Some(general) = directory.channels.iter().find(|c| c.is_general) {
        result["channelId"] = json!(hex::encode(general.id));
    }
    Ok(result)
}

pub(super) async fn join(profile: &mut Profile, input: &str) -> Result<Value> {
    // Only the original, explicitly confirmed operation can be replayed.
    // This lets a restarted desktop keep just its operation ID, never a
    // second copy of the invitation. Private joins still require the locator.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct Resume {
        operation_id: String,
        resume: bool,
    }
    if let Ok(req) = object::<Resume>(input) {
        let op = &req.operation_id;
        if !req.resume || !token(op) {
            return Err(INVALID);
        }
        let (_, saved) = row(profile, op)?.ok_or(UNKNOWN)?;
        if saved.destination != "managed" {
            return Err(INVALID);
        }
        managed::available(profile)?;
        return managed::resume(profile, op, saved, managed::Action::Apply).await;
    }
    let req: Join = object(input)?;
    let display = spaces_core::read_label(&req.display_name).map_err(|_| INVALID)?;
    if !token(&req.operation_id) || display != req.display_name {
        return Err(INVALID);
    }
    let request = json!({"locator":req.locator,"displayName":req.display_name}).to_string();
    let op = req.operation_id.as_str();
    if let Some((saved, row)) = row(profile, op)? {
        if saved != request {
            return Err(Failure("id_conflict"));
        }
        bound(profile, &row)?;
        if row.destination == "managed" {
            return managed::resume(profile, op, row, managed::Action::Apply).await;
        }
        if row.state != "new" {
            return status_of(profile, op, row).await;
        }
        // The reply may have been lost after the server recorded or even
        // approved the application. Look it up before an explicit resend.
        return match locate(profile, op, row).await? {
            Located::Pending(row) => pending_result(op, &row, key(&row)?.public_key()),
            Located::Settled(result) => Ok(result),
            Located::Absent => {
                let row = row_of(profile, op)?;
                match apply(profile, op, row).await {
                    Err(e) if e.code() == "access_denied" || e.code() == "id_conflict" => {
                        Err(UNCERTAIN)
                    }
                    other => other,
                }
            }
        };
    }
    let (group, invite, server) = match parse(&req.locator)? {
        locator::Locator::Join {
            destination: locator::Destination::Managed,
            group,
            invite,
            ..
        } => {
            managed::available(profile)?;
            (group, invite, None)
        }
        link => {
            let i = invitation(profile, link)?;
            (i.group, i.invite, Some(i.server))
        }
    };
    let reviewed = match &server {
        None => {
            managed::check_destination(profile, group, invite)?;
            "managed".to_owned()
        }
        Some(server) => {
            if profile.on_server(server, group).is_some() {
                return Err(Failure("existing"));
            }
            destination(server)?
        }
    };
    if reviewed == "managed" {
        if let Some(store) = profile.hosted_key_store.clone() {
            let digest = Sha256::new()
                .chain_update(b"spaces-join-key-v1")
                .chain_update(group)
                .chain_update(op.as_bytes())
                .finalize();
            let mut key_id = [0u8; 16];
            key_id.copy_from_slice(&digest[..16]);
            let (alias, _signer) = store.create(key_id).map_err(|_| STORAGE)?;
            let res = profile.db.execute(
                "INSERT INTO joins(op_id,request,grp,invite,display,secret,key_alias,state,destination,started)
                 VALUES(?,?,?,?,?,NULL,?,'new',?,?)",
                params![
                    op,
                    request,
                    group,
                    invite,
                    req.display_name,
                    alias,
                    reviewed,
                    0i64
                ],
            );
            if let Err(err) = res {
                store.delete(&alias);
                return Err(err.into());
            }
        } else {
            let key = loop {
                let secret = Zeroizing::new(spaces_client::random::<32>()?);
                if let Ok(key) = SoftwareKey::from_secret_bytes(&secret) {
                    break key;
                }
            };
            profile.db.execute(
                "INSERT INTO joins(op_id,request,grp,invite,display,secret,key_alias,state,destination,started)
                 VALUES(?,?,?,?,?,?,NULL,'new',?,?)",
                params![
                    op,
                    request,
                    group,
                    invite,
                    req.display_name,
                    &*key.secret_bytes(),
                    reviewed,
                    0i64
                ],
            )?;
        }
    } else {
        let key = loop {
            let secret = Zeroizing::new(spaces_client::random::<32>()?);
            if let Ok(key) = SoftwareKey::from_secret_bytes(&secret) {
                break key;
            }
        };
        profile.db.execute(
            "INSERT INTO joins(op_id,request,grp,invite,display,secret,key_alias,state,destination,started)
             VALUES(?,?,?,?,?,?,NULL,'new',?,?)",
            params![
                op,
                request,
                group,
                invite,
                req.display_name,
                &*key.secret_bytes(),
                reviewed,
                // Private joins note the challenge, managed joins note the first send.
                0i64
            ],
        )?;
    }
    let row = row_of(profile, op)?;
    if row.destination == "managed" {
        return managed::resume(profile, op, row, managed::Action::Apply).await;
    }
    apply(profile, op, row).await
}

async fn apply(profile: &mut Profile, op: &str, mut row: Row) -> Result<Value> {
    let key = key(&row)?;
    let server = profile.server_for(&row.destination)?;
    // Record when the server's challenge arrived, before the application is
    // signed and sent. The application can land only while it is live.
    let db = std::sync::Mutex::new(&mut profile.db);
    let pending = server
        .join_noting(&key, row.group, row.invite, &row.display, || {
            let now = spaces_client::now()?;
            let db = db.lock().map_err(|_| spaces_client::Error::Outbox)?;
            db.execute(
                "UPDATE joins SET started=? WHERE op_id=?",
                params![now as i64, op],
            )
            .map_err(|_| spaces_client::Error::Outbox)?;
            Ok(())
        })
        .await?;
    save_pending(profile, op, &mut row, key.public_key(), pending)
}

fn save_pending(
    profile: &Profile,
    op: &str,
    row: &mut Row,
    applicant: PublicKey,
    pending: Pending,
) -> Result<Value> {
    profile.db.execute(
        "UPDATE joins SET pending=?,expires=?,state='pending' WHERE op_id=?",
        params![pending.id, pending.expires as i64, op],
    )?;
    row.pending = Some(pending.id);
    row.expires = Some(pending.expires);
    pending_result(op, row, applicant)
}

/// Where a join whose reply was lost before its request ID was saved stands.
enum Located {
    /// Found pending. The row now holds its request ID.
    Pending(Row),
    /// Joined, closed or withdrawn: the reply to give.
    Settled(Value),
    /// The server holds no request for this key and invitation, and was asked
    /// only after any application could still land. Final.
    Absent,
}

// A join proof is signed for a 60-second challenge. Allow for clock skew.
const SETTLED_MS: u64 = 61_000;

/// Look up this key's own request on the reviewed server. Only an unreachable
/// server leaves the outcome uncertain.
async fn locate(profile: &mut Profile, op: &str, mut row: Row) -> Result<Located> {
    let key = key(&row)?;
    // An answer is only as fresh as the moment the question was sent: a
    // "none" asked before the deadline says nothing about a join landing later.
    let asked = spaces_client::now()?;
    let found = profile
        .server_for(&row.destination)?
        .find_pending(&key, row.group, row.invite)
        .await;
    match found {
        Ok(Found::Request(p, PendingState::Pending)) => {
            profile.db.execute(
                "UPDATE joins SET pending=?,expires=?,state='pending' WHERE op_id=?",
                params![p.id, p.expires as i64, op],
            )?;
            row.pending = Some(p.id);
            row.expires = Some(p.expires);
            row.state = "pending".into();
            Ok(Located::Pending(row))
        }
        Ok(Found::Request(_, PendingState::Approved)) => {
            Ok(Located::Settled(joined(profile, op, &row).await?))
        }
        Ok(Found::Request(_, PendingState::Closed)) => {
            set_state(profile, op, "closed")?;
            Ok(Located::Settled(
                json!({"operationId":op,"state":"failed","errorCode":"closed"}),
            ))
        }
        // Only the server's explicit answer proves there is no request.
        Ok(Found::None) if asked >= row.started.saturating_add(SETTLED_MS) => Ok(Located::Absent),
        Ok(Found::None | Found::Unknown) | Err(_) => Err(UNCERTAIN),
    }
}

async fn status_of(profile: &mut Profile, op: &str, mut row: Row) -> Result<Value> {
    if row.state == "new" {
        row = match locate(profile, op, row).await? {
            Located::Pending(row) => row,
            Located::Settled(result) => return Ok(result),
            Located::Absent => return Ok(json!({"operationId":op,"state":"retry"})),
        };
    }
    match row.state.as_str() {
        "joined" => return joined(profile, op, &row).await,
        "cancelled" => return Ok(json!({"operationId":op,"state":"cancelled"})),
        "closed" => return Ok(json!({"operationId":op,"state":"failed","errorCode":"closed"})),
        "pending" => {}
        _ => return Err(STORAGE),
    }
    let key = key(&row)?;
    let id = row.pending.ok_or(STORAGE)?;
    let server = profile.server_for(&row.destination)?;
    match server.pending_status(&key, row.group, id).await? {
        PendingState::Pending => pending_result(op, &row, key.public_key()),
        PendingState::Approved => joined(profile, op, &row).await,
        PendingState::Closed => {
            set_state(profile, op, "closed")?;
            Ok(json!({"operationId":op,"state":"failed","errorCode":"closed"}))
        }
    }
}

pub(super) async fn status(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Operation = object(input)?;
    let (_, row) = row(profile, &req.operation_id)?.ok_or(UNKNOWN)?;
    bound(profile, &row)?;
    if row.destination == "managed" {
        return managed::resume(profile, &req.operation_id, row, managed::Action::Status).await;
    }
    status_of(profile, &req.operation_id, row).await
}

pub(super) async fn cancel(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Operation = object(input)?;
    let op = req.operation_id.as_str();
    let (_, mut row) = row(profile, op)?.ok_or(UNKNOWN)?;
    bound(profile, &row)?;
    if row.destination == "managed" {
        return managed::resume(profile, op, row, managed::Action::Cancel).await;
    }
    if row.state == "new" {
        row = match locate(profile, op, row).await? {
            Located::Pending(row) => row,
            Located::Settled(result) => return Ok(result),
            // Nothing was recorded and nothing still can be: withdraw locally.
            Located::Absent => {
                set_state(profile, op, "cancelled")?;
                return Ok(json!({"operationId":op,"state":"cancelled"}));
            }
        };
    }
    match row.state.as_str() {
        "pending" => {}
        "joined" => return joined(profile, op, &row).await,
        _ => {
            set_state(profile, op, "cancelled")?;
            return Ok(json!({"operationId":op,"state":"cancelled"}));
        }
    }
    let key = key(&row)?;
    let id = row.pending.ok_or(STORAGE)?;
    // An approval that committed first wins and is reported as joined.
    let server = profile.server_for(&row.destination)?;
    match server.cancel_pending(&key, row.group, id).await? {
        PendingState::Approved => joined(profile, op, &row).await,
        _ => {
            set_state(profile, op, "cancelled")?;
            Ok(json!({"operationId":op,"state":"cancelled"}))
        }
    }
}
