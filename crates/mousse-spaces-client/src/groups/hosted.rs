//! Groups hosted by Mousse Plus. The child never contacts Plus: the parent
//! reserves Spaces and fetches passes, and supplies each pass with the node
//! that serves it. Device keys are generated and kept in `client.sqlite`.
use super::object;
use crate::{
    profile::{enroll_hosted, fixed, Profile, Supplied, PASS_REQUIRED},
    Endpoint, Failure, PublicKey, Result, Trust, FULL, INVALID, STORAGE,
};
use mousse_net_core::identity::SoftwareKey;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_client::{locator::Origin, Address};
use spaces_core::Id;
use zeroize::Zeroizing;

const UNKNOWN: Failure = Failure("unknown_operation");
const EXPIRED: Failure = Failure("pass_expired");
/// Creations journaled per profile, including finished ones.
const JOURNAL: i64 = 64;
/// A Space pass is a few hundred bytes; refuse anything far larger.
const PASS_MAX: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Create {
    target: String,
    op_id: String,
    name: String,
    display_name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Status {
    op_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Supply {
    space_id: String,
    purpose: String,
    #[serde(default)]
    creation_op_id: Option<String>,
    origin: String,
    server_key: String,
    pass: String,
    expires: u64,
}

struct Row {
    request: String,
    secret: Zeroizing<[u8; 32]>,
    group: Option<Id>,
    owner: Option<Id>,
    general: Option<Id>,
}

fn row(profile: &Profile, op: Id) -> Result<Option<Row>> {
    Ok(profile
        .db
        .query_row(
            "SELECT request,secret,grp,owner,general FROM hosted WHERE op_id=?",
            [op],
            |r| {
                Ok(Row {
                    request: r.get(0)?,
                    secret: Zeroizing::new(r.get(1)?),
                    group: r.get(2)?,
                    owner: r.get(3)?,
                    general: r.get(4)?,
                })
            },
        )
        .optional()?)
}

fn public_hex(secret: &[u8; 32]) -> Result<String> {
    let key = SoftwareKey::from_secret_bytes(secret).map_err(|_| STORAGE)?;
    Ok(hex::encode(key.public_key().as_bytes()))
}

fn result(profile: &Profile, op: &str, row: &Row) -> Result<Value> {
    match (row.group, row.owner, row.general) {
        (Some(group), Some(owner), Some(general)) => {
            let handle = profile
                .groups
                .iter()
                .find(|b| b.group == group && b.hosted.is_some())
                .ok_or(STORAGE)?
                .handle
                .clone();
            Ok(json!({"opId":op,"state":"created","groupId":handle,
                "spaceId":hex::encode(group),"memberId":hex::encode(owner),
                "channelId":hex::encode(general)}))
        }
        _ => Ok(json!({"opId":op,"state":"reserving",
            "devicePublicKey":public_hex(&row.secret)?})),
    }
}

/// `groups.create {target:"hosted", opId, name, displayName}`.
///
/// The first call journals a new device key and returns
/// `{state:"reserving", devicePublicKey}` with a `pass.needed` event for the
/// `initialize` purpose. After `groups.pass.supply`, the same call
/// initializes the Space and returns `{state:"created", ...}`. Retrying with
/// the same opId is safe at every step: the server's `initialize` is
/// idempotent for the same key and operation.
pub(super) async fn create(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Create = object(input)?;
    if req.target != "hosted" {
        return Err(Failure("unsupported"));
    }
    let op: Id = fixed(&req.op_id)?;
    let label = |s: &str| !s.trim().is_empty() && s.len() <= 256;
    if !label(&req.name) || !label(&req.display_name) {
        return Err(INVALID);
    }
    let request = json!({"name":req.name,"displayName":req.display_name}).to_string();
    let saved = match row(profile, op)? {
        Some(row) => row,
        None => {
            let count: i64 = profile
                .db
                .query_row("SELECT count(*) FROM hosted", [], |r| r.get(0))?;
            if count >= JOURNAL || profile.groups.len() >= 16 {
                return Err(FULL);
            }
            let secret = loop {
                let secret = Zeroizing::new(spaces_client::random::<32>()?);
                if SoftwareKey::from_secret_bytes(&secret).is_ok() {
                    break secret;
                }
            };
            profile.db.execute(
                "INSERT INTO hosted(op_id,request,secret,state) VALUES(?,?,?,'reserving')",
                params![op, request, &secret[..]],
            )?;
            row(profile, op)?.ok_or(STORAGE)?
        }
    };
    if saved.request != request {
        return Err(Failure("id_conflict"));
    }
    if saved.group.is_some() {
        return result(profile, &req.op_id, &saved);
    }
    let now = spaces_client::now()?;
    let Some((space, supplied)) = profile
        .initializing
        .get(&op)
        .filter(|(_, s)| s.expires > now.saturating_add(5_000))
        .cloned()
    else {
        profile.initializing.remove(&op);
        want(profile, op);
        return result(profile, &req.op_id, &saved);
    };
    if profile.groups.len() >= 16 {
        return Err(FULL);
    }
    let key = SoftwareKey::from_secret_bytes(&saved.secret).map_err(|_| STORAGE)?;
    let created = match supplied
        .endpoint
        .initialize(
            &key,
            space,
            supplied.pass.clone(),
            op,
            &req.name,
            &req.display_name,
        )
        .await
    {
        Ok(created) => created,
        Err(spaces_client::Error::Denied) => {
            profile.initializing.remove(&op);
            want(profile, op);
            return Err(PASS_REQUIRED);
        }
        Err(other) => return Err(other.into()),
    };
    profile.db.execute(
        "UPDATE hosted SET grp=?,owner=?,general=?,state='created' WHERE op_id=?",
        params![created.group, created.owner, created.general, op],
    )?;
    profile.initializing.remove(&op);
    enroll_hosted(
        &mut profile.groups,
        profile.profile_id,
        created.group,
        &saved.secret,
    )?;
    profile.sort();
    let done = row(profile, op)?.ok_or(STORAGE)?;
    result(profile, &req.op_id, &done)
}

fn want(profile: &mut Profile, op: Id) {
    if !profile.wanted.contains(&op) {
        profile.wanted.push(op);
    }
}

/// `groups.create.status {opId}`: the journaled state, without contacting
/// anything. `reserving` means `groups.create` must be called again.
pub(super) fn status(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Status = object(input)?;
    let saved = row(profile, fixed(&req.op_id)?)?.ok_or(UNKNOWN)?;
    result(profile, &req.op_id, &saved)
}

/// A hosted node is named and WebPKI-trusted, never a bare address.
/// `https://localhost:PORT` is accepted only with private hosted roots.
fn node(profile: &Profile, origin: &str) -> Result<(String, u16)> {
    if let Ok(o) = origin.parse::<Origin>() {
        if o.host().parse::<std::net::IpAddr>().is_ok() || o.host().starts_with('[') {
            return Err(INVALID);
        }
        return Ok((o.host().to_owned(), o.port()));
    }
    let port = origin
        .strip_prefix("https://localhost:")
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|p| *p != 0)
        .ok_or(INVALID)?;
    if profile.hosted_roots.is_none() || format!("https://localhost:{port}") != origin {
        return Err(INVALID);
    }
    Ok(("localhost".into(), port))
}

/// `groups.pass.supply`: a pass Plus issued for this profile's device, with
/// the node that serves the Space (from `/v1/spaces/resolve` or `reserve`).
/// Kept in memory only.
pub(super) fn supply(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Supply = object(input)?;
    let space: Id = fixed(&req.space_id)?;
    let (host, port) = node(profile, &req.origin)?;
    let server = PublicKey::from_sec1(&fixed::<65>(&req.server_key)?).map_err(|_| INVALID)?;
    if req.pass.is_empty() || req.pass.len() > PASS_MAX * 2 {
        return Err(INVALID);
    }
    let pass = hex::decode(&req.pass).map_err(|_| INVALID)?;
    if req.pass.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(INVALID);
    }
    if req.expires <= spaces_client::now()? {
        return Err(EXPIRED);
    }
    let supplied = Supplied {
        endpoint: Endpoint {
            address: Address::Name { host, port },
            trust: Trust::WebPki {
                spki: None,
                roots: profile.hosted_roots.clone(),
            },
            server,
        },
        pass,
        expires: req.expires,
    };
    match (req.purpose.as_str(), req.creation_op_id.as_deref()) {
        ("open", None) => {
            let hosted = profile
                .groups
                .iter()
                .find(|b| b.group == space)
                .and_then(|b| b.hosted.as_ref())
                .ok_or(crate::DENIED)?;
            hosted.supply(supplied)?;
        }
        ("initialize", Some(op)) => {
            let op: Id = fixed(op)?;
            let saved = row(profile, op)?.ok_or(UNKNOWN)?;
            if saved.group.is_none() {
                profile.wanted.retain(|w| *w != op);
                profile.initializing.insert(op, (space, supplied));
            }
        }
        ("join", _) => return Err(Failure("unsupported")),
        _ => return Err(INVALID),
    }
    Ok(json!({}))
}
