//! Groups hosted by Mousse Plus. The child never contacts Plus: the parent
//! reserves Spaces and fetches passes, and supplies each pass with the node
//! that serves it. Device keys are generated and kept in `client.sqlite`.
use super::object;
mod plus;
use crate::{
    profile::{
        enroll_hosted_signer, fixed, hosted_handle, pinned, Profile, StoredKey, Supplied,
        MARGIN_MS, PASS_REQUIRED,
    },
    Endpoint, Failure, PublicKey, Result, SpaceSigner, Trust, INVALID, STORAGE, UNAVAILABLE,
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
        "SELECT op_id,secret,key_alias FROM hosted
         WHERE (space=? AND state='initializing') OR state='unconfirmed'",
    )?;
    let mut rows = query.query([space])?;
    while let Some(row) = rows.next()? {
        let key = StoredKey::from_row(row.get(1)?, row.get(2)?)?;
        let public = key.public_key(profile)?;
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
    key: StoredKey,
    phase: Phase,
}
fn row(profile: &Profile, op: Id) -> Result<Option<Row>> {
    let found = profile
        .db
        .query_row(
            "SELECT request,secret,key_alias,state,space,owner,general FROM hosted WHERE op_id=?",
            [op],
            |r| {
                let phase = match r.get::<_, String>(3)?.as_str() {
                    "cancelling" => Phase::Cancelling,
                    "reserving" | "unconfirmed" => Phase::Reserving,
                    "initializing" => Phase::Initializing(r.get(4)?),
                    "created" => Phase::Created {
                        group: r.get(4)?,
                        owner: r.get(5)?,
                        general: r.get(6)?,
                    },
                    _ => return Err(rusqlite::Error::InvalidQuery),
                };
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<[u8; 32]>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    phase,
                ))
            },
        )
        .optional()?;
    found
        .map(|(request, secret, alias, phase)| {
            Ok(Row {
                request,
                key: StoredKey::from_row(secret, alias)?,
                phase,
            })
        })
        .transpose()
}

fn public_hex(profile: &Profile, key: &StoredKey) -> Result<String> {
    Ok(hex::encode(key.public_key(profile)?.as_bytes()))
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
                .find(|b| b.hosts(group))
                .ok_or(STORAGE)?
                .handle
                .clone();
            Ok(json!({"opId":op,"state":"created","groupId":handle,
                "spaceId":hex::encode(group),"memberId":hex::encode(owner),
                "channelId":hex::encode(general)}))
        }
        _ => Ok(json!({"opId":op,"state":"reserving",
            "devicePublicKey":public_hex(profile, &row.key)?})),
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
    let label = |s: &str| !s.trim().is_empty() && s.len() <= spaces_core::MAX_LABEL_BYTES;
    if !label(&req.name) || !label(&req.display_name) {
        return Err(INVALID);
    }
    let request = json!({"name":req.name,"displayName":req.display_name}).to_string();
    let saved = match row(profile, op)? {
        Some(row) => row,
        None => {
            if let Some(store) = profile.hosted_key_store.clone() {
                let (alias, _signer) = store.create(op).map_err(|_| STORAGE)?;
                if let Err(err) = profile.db.execute(
                    "INSERT INTO hosted(op_id,request,secret,key_alias,state) VALUES(?,?,NULL,?,'reserving')",
                    params![op, request, alias],
                ) {
                    store.delete(&alias);
                    return Err(err.into());
                }
            } else {
                let secret = loop {
                    let secret = Zeroizing::new(spaces_client::random::<32>()?);
                    if SoftwareKey::from_secret_bytes(&secret).is_ok() {
                        break secret;
                    }
                };
                profile.db.execute(
                    "INSERT INTO hosted(op_id,request,secret,key_alias,state) VALUES(?,?,?,NULL,'reserving')",
                    params![op, request, &secret[..]],
                )?;
            }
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
    let key = saved.key.open_signer(profile)?;
    let outcome = if recover {
        // initialize may have committed before a restart: this device must
        // already own the Space.
        owned(&supplied, &*key, space).await
    } else {
        // Record the attempt first: once sent, it may commit without a reply.
        profile.db.execute(
            "UPDATE hosted SET space=?,state='initializing' WHERE op_id=?",
            params![space, op],
        )?;
        supplied
            .endpoint
            .initialize_with_signer(
                &*key,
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
    enroll_hosted_signer(
        &mut profile.groups,
        &profile.connections,
        profile.profile_id,
        created.group,
        key,
        &profile.plus_issuers,
        false,
    )?;
    profile.sort();
    let done = row(profile, op)?.ok_or(STORAGE)?;
    let created = result(profile, &req.op_id, &done)?;
    super::genesis::submit_after_create(profile, &created).await;
    Ok(created)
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
    key: &dyn SpaceSigner,
    space: Id,
) -> spaces_client::Result<spaces_client::Created> {
    let mut client = supplied
        .endpoint
        .open_managed_signer(key, space, supplied.pass.clone())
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
/// The hosted Group a member `open` pass supply is for (not a creation's or
/// a join's): called only after [`supply`] accepted it (`groups.rs`).
pub(super) fn open_pass_group(profile: &Profile, input: &str) -> Option<String> {
    let req: Supply = object(input).ok()?;
    if req.purpose != "open"
        || req.creation_op_id.is_some()
        || req.join_op_id.is_some()
        || req.bot_key_hash.is_some()
    {
        return None;
    }
    let space: Id = fixed(&req.space_id).ok()?;
    profile
        .groups
        .iter()
        .find(|b| b.hosts(space))
        .map(|b| b.handle.clone())
}

/// The Group a `bot` pass supply is for: its hosted Group on that Space.
/// Called only after [`supply`] accepted it, so the approval cards that
/// waited for that bot's pass are raised at once (`groups.rs`).
pub(super) fn bot_pass_group(profile: &Profile, input: &str) -> Option<String> {
    let req: Supply = object(input).ok()?;
    if req.purpose != "bot" || req.bot_key_hash.is_none() || req.join_op_id.is_some() {
        return None;
    }
    let space: Id = fixed(&req.space_id).ok()?;
    profile
        .groups
        .iter()
        .find(|b| b.hosts(space))
        .map(|b| b.handle.clone())
}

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
                    .find(|b| b.hosts(space))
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
                let pubkey = saved.key.public_key(profile)?;
                (pubkey.fingerprint(), None)
            }
            (_, None, None) => {
                let pubkey = match profile.groups.iter().find(|b| b.hosts(space)) {
                    Some(b) => b.public,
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
            // A hosted node: named by Plus, not by a link.
            reach: spaces_client::Reach::Any,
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
            // It came so late that the next login would not use it. The one
            // that is there stays.
            if supplied.expires <= now.saturating_add(MARGIN_MS) {
                return Err(UNAVAILABLE);
            }
            if let Some(b) = profile.groups.iter().find(|b| b.hosts(space)) {
                let pass = supplied.pass.clone();
                b.hosted().ok_or(crate::DENIED)?.supply(supplied)?;
                b.kept.renew(pass);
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
                .find(|b| b.hosts(space))
                .ok_or(crate::DENIED)?;
            b.hosted()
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct DiscoveredSpace {
    space_id: String,
    state: String,
    epoch: u64,
    #[serde(default)]
    owned: bool,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncRequest {
    spaces: Vec<DiscoveredSpace>,
    #[serde(default)]
    complete: bool,
}

pub(super) fn discovered_handle(profile_id: Id, space: Id) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::new()
        .chain_update(b"spaces-profile-discovered-v1")
        .chain_update(profile_id)
        .chain_update(space)
        .finalize();
    hex::encode(&digest[..16])
}

/// `groups.hosted.sync {spaces, complete}`: persist read-only discovery from
/// paged `POST /v1/spaces/list`. Never logs in and never generates a device key.
/// Prunes absent discovered-only rows only when `complete` is true.
pub(super) fn sync(profile: &mut Profile, input: &str) -> Result<Value> {
    // Check if the node can still be contacted? No — sync is purely local.
    if !profile.hosted_visible {
        return Err(Failure("unsupported"));
    }
    let req: SyncRequest = object(input)?;
    let now = spaces_client::now()? as i64;
    let mut active_ids = std::collections::HashSet::new();
    let tx = profile.db.transaction()?;
    for entry in req.spaces {
        if entry.state != "active" {
            continue;
        }
        let space: Id = fixed(&entry.space_id)?;
        active_ids.insert(space);
        tx.execute(
            "INSERT INTO discovered_hosted(space,state,epoch,owned,name,secret,updated_at)
             VALUES(?,?,?,?,?,NULL,?)
             ON CONFLICT(space) DO UPDATE SET
               state=excluded.state,
               epoch=excluded.epoch,
               owned=excluded.owned,
               name=COALESCE(excluded.name, discovered_hosted.name),
               updated_at=excluded.updated_at",
            params![
                space,
                entry.state,
                i64::try_from(entry.epoch).map_err(|_| INVALID)?,
                entry.owned,
                entry.name,
                now
            ],
        )?;
    }
    let mut pruned = 0usize;
    if req.complete {
        let existing: Vec<Id> = tx
            .prepare(
                "SELECT space FROM discovered_hosted WHERE secret IS NULL AND key_alias IS NULL",
            )?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for space in existing {
            if !active_ids.contains(&space) {
                tx.execute(
                    "DELETE FROM discovered_hosted WHERE space=? AND secret IS NULL AND key_alias IS NULL",
                    [space],
                )?;
                pruned += 1;
            }
        }
    }
    tx.commit()?;
    Ok(json!({"active": active_ids.len(), "pruned": pruned}))
}

/// `groups.hosted.clear {}`: drop all hosted bindings, discovered Spaces, and
/// hosted-scoped local rows on unlink/sign-out while leaving standalone Groups
/// untouched.
pub(super) fn clear(profile: &mut Profile, input: &str) -> Result<Value> {
    let _: serde_json::Map<String, Value> = object(input)?;
    let scopes: Vec<String> = profile
        .groups
        .iter()
        .filter(|g| g.hosted().is_some())
        .map(|g| g.handle.clone())
        .collect();
    let aliases: Vec<String> = profile
        .db
        .prepare(
            "SELECT key_alias FROM discovered_hosted WHERE key_alias IS NOT NULL
             UNION SELECT key_alias FROM hosted WHERE key_alias IS NOT NULL
             UNION SELECT key_alias FROM joins WHERE destination='managed' AND key_alias IS NOT NULL",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let tx = profile.db.transaction()?;
    for scope in &scopes {
        for table in [
            "positions",
            "drafts",
            "commands",
            "departures",
            "bot_keys",
            "bot_starts",
            "bot_asks",
            "bot_replies",
            "transfers",
            "transfer_accepts",
            "baselines",
            "names",
            "removals",
        ] {
            tx.execute(&format!("DELETE FROM {table} WHERE scope=?"), [scope])?;
        }
        super::private::forget(&tx, scope)?;
    }
    tx.execute("DELETE FROM discovered_hosted", [])?;
    tx.execute("DELETE FROM hosted", [])?;
    tx.execute("DELETE FROM joins WHERE destination='managed'", [])?;
    tx.commit()?;
    if let Some(store) = &profile.hosted_key_store {
        for alias in aliases {
            store.delete(&alias);
        }
    }
    profile.groups.retain(|g| g.hosted().is_none());
    profile.initializing.clear();
    profile.joining.clear();
    profile.join_need = None;
    profile.wanted.clear();
    Ok(json!({"cleared": scopes.len()}))
}

/// Read-only list entries for discovered hosted Spaces that are not currently
/// enrolled (including rows whose keystore alias failed to open). Never
/// triggers login or key generation.
pub(super) fn discovered_entries(profile: &Profile) -> Result<Vec<Value>> {
    if !profile.hosted_visible {
        return Ok(Vec::new());
    }
    let mut stmt = profile.db.prepare(
        "SELECT space,epoch,owned,name FROM discovered_hosted WHERE secret IS NULL ORDER BY space",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, Id>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, bool>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut out = Vec::new();
    for (space, epoch, owned, name) in rows {
        if profile.groups.iter().any(|g| g.hosts(space)) {
            continue;
        }
        out.push(discovered_json(
            profile.profile_id,
            space,
            epoch,
            owned,
            name,
        ));
    }
    Ok(out)
}

/// What a Group whose name this device never saw is called.
pub(super) fn unnamed(space: Id) -> String {
    format!("Group {}", &hex::encode(space)[..6])
}

fn discovered_json(
    profile_id: Id,
    space: Id,
    epoch: i64,
    owned: bool,
    name: Option<String>,
) -> Value {
    let label = name.unwrap_or_else(|| unnamed(space));
    json!({
        "groupId": discovered_handle(profile_id, space),
        "spaceId": hex::encode(space),
        "name": label,
        "discovered": true,
        "owned": owned,
        "epoch": epoch,
        "channels": []
    })
}

/// The discovered entry of a hosted Space whose node refused this device,
/// when Plus listed it for this person. Opening it tries again.
pub(super) fn refused_entry(profile: &Profile, space: Id) -> Result<Option<Value>> {
    if !profile.hosted_visible {
        return Ok(None);
    }
    let row: Option<(i64, bool, Option<String>)> = profile
        .db
        .query_row(
            "SELECT epoch,owned,name FROM discovered_hosted WHERE space=?",
            [space],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    Ok(row
        .map(|(epoch, owned, name)| discovered_json(profile.profile_id, space, epoch, owned, name)))
}

/// A device enrolling in a discovered Group starts with its history read:
/// each channel's first observed head becomes its local read position, and
/// the member's shared read position is left alone (see `summary`).
fn new_device_baseline(db: &rusqlite::Connection, scope: &str) -> Result<()> {
    db.execute("INSERT OR IGNORE INTO baselines(scope) VALUES(?)", [scope])?;
    Ok(())
}

/// If `handle` names a discovered-only hosted Space, generate and durably
/// persist its local device key in `discovered_hosted` (reusing the same key
/// on retry) and return the enrolled handle. Otherwise return `handle`.
pub(super) fn resolve_or_enroll_discovered(profile: &mut Profile, handle: &str) -> Result<String> {
    if profile.groups.iter().any(|g| g.handle == handle) {
        return Ok(handle.to_owned());
    }
    let rows: Vec<(Id, Option<[u8; 32]>, Option<String>)> = profile
        .db
        .prepare("SELECT space, secret, key_alias FROM discovered_hosted")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let Some((space, existing_secret, existing_alias)) = rows
        .into_iter()
        .find(|(space, _, _)| discovered_handle(profile.profile_id, *space) == handle)
    else {
        return Ok(handle.to_owned());
    };
    if let Some(alias) = existing_alias {
        if !profile.groups.iter().any(|g| g.hosts(space)) {
            let store = profile.hosted_key_store.as_ref().ok_or(STORAGE)?;
            let signer = store.open(&alias).map_err(|_| crate::STORAGE)?;
            enroll_hosted_signer(
                &mut profile.groups,
                &profile.connections,
                profile.profile_id,
                space,
                signer,
                &profile.plus_issuers,
                true,
            )?;
            profile.sort();
        }
        return Ok(profile
            .groups
            .iter()
            .find(|g| g.hosts(space))
            .ok_or(STORAGE)?
            .handle
            .clone());
    }
    if existing_secret.is_none() {
        if let Some(store) = profile.hosted_key_store.clone() {
            let (alias, signer) = store.create(space).map_err(|_| crate::STORAGE)?;
            let scope = hosted_handle(profile.profile_id, space, &signer.public_key());
            let tx = profile.db.transaction()?;
            let updated = tx.execute(
                "UPDATE discovered_hosted SET key_alias=? WHERE space=? AND secret IS NULL AND key_alias IS NULL",
                params![alias, space],
            )?;
            if updated != 1 {
                drop(tx);
                store.delete(&alias);
                return Err(STORAGE);
            }
            new_device_baseline(&tx, &scope)?;
            tx.commit()?;
            if !profile.groups.iter().any(|g| g.hosts(space)) {
                enroll_hosted_signer(
                    &mut profile.groups,
                    &profile.connections,
                    profile.profile_id,
                    space,
                    signer,
                    &profile.plus_issuers,
                    true,
                )?;
                profile.sort();
            }
            return Ok(profile
                .groups
                .iter()
                .find(|g| g.hosts(space))
                .ok_or(STORAGE)?
                .handle
                .clone());
        }
    }
    let secret = match existing_secret {
        Some(bytes) => Zeroizing::new(bytes),
        None => {
            let key = loop {
                let bytes = Zeroizing::new(spaces_client::random::<32>()?);
                if SoftwareKey::from_secret_bytes(&bytes).is_ok() {
                    break bytes;
                }
            };
            let public = SoftwareKey::from_secret_bytes(&key)
                .map_err(|_| STORAGE)?
                .public_key();
            let tx = profile.db.transaction()?;
            if tx.execute(
                "UPDATE discovered_hosted SET secret=? WHERE space=? AND secret IS NULL",
                params![&*key, space],
            )? == 1
            {
                new_device_baseline(&tx, &hosted_handle(profile.profile_id, space, &public))?;
            }
            tx.commit()?;
            // Re-read in case of concurrent enrollment; keep the persisted key.
            let saved: [u8; 32] = profile.db.query_row(
                "SELECT secret FROM discovered_hosted WHERE space=?",
                [space],
                |r| r.get(0),
            )?;
            Zeroizing::new(saved)
        }
    };
    if !profile.groups.iter().any(|g| g.hosts(space)) {
        let signer = SoftwareKey::from_secret_bytes(&secret).map_err(|_| STORAGE)?;
        enroll_hosted_signer(
            &mut profile.groups,
            &profile.connections,
            profile.profile_id,
            space,
            Box::new(signer),
            &profile.plus_issuers,
            true,
        )?;
        profile.sort();
    }
    Ok(profile
        .groups
        .iter()
        .find(|g| g.hosts(space))
        .ok_or(STORAGE)?
        .handle
        .clone())
}
