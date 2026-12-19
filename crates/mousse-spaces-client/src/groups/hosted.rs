//! Groups hosted by Mousse Plus. The child never contacts Plus: the parent
//! reserves Spaces and fetches passes, and supplies each pass with the node
//! that serves it. Device keys are generated and kept in `client.sqlite`.
use super::object;
mod plus;
use crate::{
    profile::{enroll_hosted, fixed, pinned, Profile, Supplied, PASS_REQUIRED},
    Endpoint, Failure, PublicKey, Result, Trust, INVALID, STORAGE,
};
use mousse_net_core::identity::SoftwareKey;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_client::{locator::Origin, Address};
use spaces_core::{
    pass::{issuer_key_id, IssuerKeys, SpacePass},
    Id,
};
use zeroize::Zeroizing;

const UNKNOWN: Failure = Failure("unknown_operation");
const EXPIRED: Failure = Failure("pass_expired");
const INVALID_PASS: Failure = Failure("pass_invalid");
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
    #[serde(default)]
    join_op_id: Option<String>,
    #[serde(default)]
    bot_key_hash: Option<String>,
    origin: String,
    server_key: String,
    pass: String,
    expires: u64,
}

/// Only the original journal can lack a Space ID after a lost reply.
/// Match that operation by the device in the signed pass. An already
/// bound operation can only be recovered for its recorded Space.
fn recovering(profile: &Profile, space: Id, device: [u8; 32]) -> Result<(Id, PublicKey)> {
    let mut query = profile.db.prepare(
        "SELECT op_id,secret FROM hosted
         WHERE (space=? AND state='initializing') OR state='unconfirmed'",
    )?;
    let mut rows = query.query([space])?;
    while let Some(row) = rows.next()? {
        let secret = Zeroizing::new(row.get::<_, [u8; 32]>(1)?);
        let key = SoftwareKey::from_secret_bytes(&secret).map_err(|_| STORAGE)?;
        let public = key.public_key();
        if public.fingerprint() == device {
            return Ok((row.get(0)?, public));
        }
    }
    Err(crate::DENIED)
}

#[derive(Clone, Copy)]
enum Phase {
    Cancelling,
    Reserving,
    Initializing(Id),
    Created { group: Id, owner: Id, general: Id },
}
struct Row {
    request: String,
    secret: Zeroizing<[u8; 32]>,
    phase: Phase,
}
fn row(profile: &Profile, op: Id) -> Result<Option<Row>> {
    Ok(profile
        .db
        .query_row(
            "SELECT request,secret,state,space,owner,general FROM hosted WHERE op_id=?",
            [op],
            |r| {
                let phase = match r.get::<_, String>(2)?.as_str() {
                    "cancelling" => Phase::Cancelling,
                    "reserving" | "unconfirmed" => Phase::Reserving,
                    "initializing" => Phase::Initializing(r.get(3)?),
                    "created" => Phase::Created {
                        group: r.get(3)?,
                        owner: r.get(4)?,
                        general: r.get(5)?,
                    },
                    _ => return Err(rusqlite::Error::InvalidQuery),
                };
                Ok(Row {
                    request: r.get(0)?,
                    secret: Zeroizing::new(r.get(1)?),
                    phase,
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
    match row.phase {
        Phase::Created {
            group,
            owner,
            general,
        } => {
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
    if matches!(saved.phase, Phase::Created { .. }) {
        return result(profile, &req.op_id, &saved);
    }
    if profile.pins().is_empty() {
        return Err(Failure("unsupported"));
    }
    let now = spaces_client::now()?;
    let pins = profile.plus_issuers.clone();
    let Some((space, supplied, recover)) = profile
        .initializing
        .get(&op)
        // A pass whose issuer is no longer pinned is never used.
        .filter(|(_, s, _)| s.expires > now.saturating_add(5_000) && pinned(&pins, &s.issuer))
        .cloned()
    else {
        profile.initializing.remove(&op);
        want(profile, op, saved.phase);
        return result(profile, &req.op_id, &saved);
    };
    let key = SoftwareKey::from_secret_bytes(&saved.secret).map_err(|_| STORAGE)?;
    let outcome = if recover {
        // initialize may have committed before a restart: this device must
        // already own the Space.
        owned(&supplied, &key, space).await
    } else {
        // Record the attempt first: once sent, it may commit without a reply.
        profile.db.execute(
            "UPDATE hosted SET space=?,state='initializing' WHERE op_id=?",
            params![space, op],
        )?;
        supplied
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
    };
    // Only a trust failure is definitive: the node failed `hello`, before the
    // pass or the initialize request was sent. Any answer after sending,
    // even a refusal, may follow a commit (for example a failed file sync),
    // so the attempt stays recorded and recovery goes through an `open` pass
    // and the owner check.
    if !recover && matches!(outcome, Err(spaces_client::Error::Trust)) {
        profile.db.execute(
            "UPDATE hosted SET space=NULL,state='reserving' WHERE op_id=?",
            [op],
        )?;
    }
    let created = match outcome {
        Ok(created) => created,
        Err(spaces_client::Error::Denied) => {
            profile.initializing.remove(&op);
            want(profile, op, Phase::Initializing(space));
            return Err(PASS_REQUIRED);
        }
        Err(other) => return Err(other.into()),
    };
    profile.db.execute(
        "UPDATE hosted SET space=?,owner=?,general=?,state='created' WHERE op_id=?",
        params![created.group, created.owner, created.general, op],
    )?;
    profile.initializing.remove(&op);
    enroll_hosted(
        &mut profile.groups,
        profile.profile_id,
        created.group,
        &saved.secret,
        &profile.plus_issuers,
        false,
    )?;
    profile.sort();
    let done = row(profile, op)?.ok_or(STORAGE)?;
    result(profile, &req.op_id, &done)
}

/// Ask for an `initialize` pass, or, once an initialize was sent, for an
/// `open` pass on its Space so recovery can confirm ownership.
fn want(profile: &mut Profile, op: Id, phase: Phase) {
    let attempted = match phase {
        Phase::Initializing(space) => Some(space),
        Phase::Reserving => None,
        Phase::Cancelling | Phase::Created { .. } => return,
    };
    if !profile.wanted.iter().any(|(w, _)| *w == op) {
        profile.wanted.push((op, attempted));
    }
}

/// Open the Space with an `open` pass and confirm this device is its owner,
/// returning what `initialize` would have.
async fn owned(
    supplied: &Supplied,
    key: &SoftwareKey,
    space: Id,
) -> spaces_client::Result<spaces_client::Created> {
    let mut client = supplied
        .endpoint
        .open_managed(key, space, supplied.pass.clone())
        .await?;
    let view = client.group_directory().await?;
    let general = view.channels.iter().find(|c| c.is_general);
    match general {
        Some(general) if view.role == "owner" => Ok(spaces_client::Created {
            group: space,
            owner: view.my_member_id,
            general: general.id,
        }),
        _ => Err(spaces_client::Error::Denied),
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
    if !cfg!(any(test, debug_assertions))
        || profile.hosted_roots.is_none()
        || format!("https://localhost:{port}") != origin
    {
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
    let now = spaces_client::now()?;
    if req.expires <= now {
        return Err(EXPIRED);
    }
    let pins = profile.pins();
    if pins.is_empty() {
        return Err(Failure("unsupported"));
    }
    // The parent alone is not trusted with the destination: Plus signs the
    // pass, and the pass names the node by the key it proves in `hello`.
    let applicant = if let Some(op) = &req.join_op_id {
        if req.creation_op_id.is_some() || req.bot_key_hash.is_some() {
            return Err(INVALID);
        }
        Some(super::join::applicant(profile, op, space, &req.purpose)?)
    } else {
        None
    };
    let issuers = IssuerKeys::new(pins.iter().copied());
    let signed = SpacePass::open(&pass, &issuers).map_err(|_| INVALID_PASS)?;
    let mut recovery_op = None;
    let (expected_device_hash, expected_bot_hash) = if let Some((device, _)) = applicant {
        (device.fingerprint(), None)
    } else {
        match (
            req.purpose.as_str(),
            req.creation_op_id.as_deref(),
            req.bot_key_hash.as_deref(),
        ) {
            ("bot", None, Some(bot_hash_hex)) => {
                let bot_hash: [u8; 32] = fixed(bot_hash_hex)?;
                let b = profile
                    .groups
                    .iter()
                    .find(|b| b.group == space && b.hosted.is_some())
                    .ok_or(crate::DENIED)?;
                if !super::bots::has_bot_key(&profile.db, &b.handle, &bot_hash)? {
                    return Err(crate::DENIED);
                }
                (bot_hash, Some(bot_hash))
            }
            ("bot", _, _) => return Err(INVALID),
            ("join", _, _) => return Err(Failure("unsupported")),
            (_, _, Some(_)) => return Err(INVALID),
            (_, Some(op), None) => {
                let saved = row(profile, fixed(op)?)?.ok_or(UNKNOWN)?;
                let pubkey = SoftwareKey::from_secret_bytes(&saved.secret)
                    .map_err(|_| STORAGE)?
                    .public_key();
                (pubkey.fingerprint(), None)
            }
            (_, None, None) => {
                let pubkey = match profile.groups.iter().find(|b| b.group == space) {
                    Some(b) => b.hosted.as_ref().ok_or(crate::DENIED)?.key.public_key(),
                    None => {
                        let (op, public) = recovering(profile, space, signed.device_key_hash)?;
                        recovery_op = Some(op);
                        public
                    }
                };
                (pubkey.fingerprint(), None)
            }
        }
    };
    let issuer = *pins
        .iter()
        .find(|k| issuer_key_id(k) == signed.issuer_key_id)
        .ok_or(INVALID_PASS)?;
    if signed.space_id != space
        || signed.purpose != req.purpose
        || signed.expires != req.expires
        || signed.creation_op_id.map(hex::encode) != req.creation_op_id
        || signed.bot_key_hash != expected_bot_hash
        || signed.invite_id != applicant.and_then(|(_, invite)| invite)
    {
        return Err(INVALID_PASS);
    }
    if signed.device_key_hash != expected_device_hash {
        return Err(INVALID_PASS);
    }
    if signed.node_id != server.fingerprint() {
        return Err(Failure("trust_failed"));
    }
    let supplied = Supplied {
        endpoint: Endpoint {
            address: Address::Name { host, port },
            trust: Trust::WebPki {
                spki: None,
                roots: profile.hosted_roots.clone(),
            },
            server,
            // This client reads pages that start after a retention floor.
            declare_features: true,
        },
        pass,
        expires: req.expires,
        issuer,
    };
    if let Some(op) = req.join_op_id {
        profile
            .joining
            .insert(op, (supplied, req.purpose == "open"));
        return Ok(json!({}));
    }
    match (req.purpose.as_str(), req.creation_op_id.as_deref()) {
        ("open", None) => {
            if let Some(b) = profile.groups.iter().find(|b| b.group == space) {
                b.hosted.as_ref().ok_or(crate::DENIED)?.supply(supplied)?;
            } else {
                let op = recovery_op.ok_or(crate::DENIED)?;
                // Only persist the signed destination after all pass checks.
                // create() still requires an owner session before enrollment.
                profile.db.execute(
                    "UPDATE hosted SET space=?,state='initializing' WHERE op_id=? AND state='unconfirmed'",
                    params![space, op],
                )?;
                profile.wanted.retain(|(w, _)| *w != op);
                profile.initializing.insert(op, (space, supplied, true));
            }
        }
        ("initialize", Some(op)) => {
            let op: Id = fixed(op)?;
            let saved = row(profile, op)?.ok_or(UNKNOWN)?;
            if !matches!(saved.phase, Phase::Created { .. }) {
                profile.wanted.retain(|(w, _)| *w != op);
                profile.initializing.insert(op, (space, supplied, false));
            }
        }
        ("bot", None) => {
            let bot_hash = expected_bot_hash.ok_or(INVALID)?;
            let b = profile
                .groups
                .iter()
                .find(|b| b.group == space)
                .ok_or(crate::DENIED)?;
            b.hosted
                .as_ref()
                .ok_or(crate::DENIED)?
                .bot_supply(bot_hash, supplied)?;
        }
        _ => return Err(INVALID),
    }
    Ok(json!({}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issuers {
    issuers: Vec<String>,
    generation: u64,
}

/// `groups.issuers.set {issuers, generation}`: replace the pinned Plus issuer
/// keys. Saved in `client.sqlite` in one statement, so a restart sees the old
/// set or the new one, and kept over the keys in `profile.json`. An empty set
/// is refused. An older generation returns `stale_generation`; the same
/// generation with other keys returns `id_conflict`.
pub(super) fn issuers(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Issuers = object(input)?;
    if req.issuers.is_empty()
        || req.issuers.len() > 8
        || req.generation == 0
        || req.generation > i64::MAX as u64
    {
        return Err(INVALID);
    }
    // Canonical form: a sorted set, so the order given never matters.
    let mut hexes = req.issuers.clone();
    hexes.sort();
    hexes.dedup();
    let keys = hexes
        .iter()
        .map(|h| PublicKey::from_sec1(&fixed::<65>(h)?).map_err(|_| INVALID))
        .collect::<Result<Vec<_>>>()?;
    let text = hexes.join(",");
    if let Some(current) = profile.issuer_generation {
        if req.generation < current {
            return Err(Failure("stale_generation"));
        }
        if req.generation == current {
            let saved: Option<String> = profile
                .db
                .query_row("SELECT keys FROM issuers WHERE id=1", [], |r| r.get(0))
                .optional()?;
            return match saved {
                Some(saved) if saved == text => Ok(json!({"generation":req.generation})),
                _ => Err(Failure("id_conflict")),
            };
        }
    }
    profile.db.execute(
        "INSERT INTO issuers(id,generation,keys) VALUES(1,?,?)
        ON CONFLICT(id) DO UPDATE SET generation=excluded.generation,keys=excluded.keys",
        params![req.generation as i64, text],
    )?;
    profile.set_pins(keys)?;
    profile.issuer_generation = Some(req.generation);
    Ok(json!({"generation":req.generation}))
}
