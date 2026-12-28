//! Add a private server a person confirmed from a link, list this profile's
//! servers, and remove one added this way. A link alone trusts nothing: only
//! a trust call with the fingerprint the person confirmed, and only when the
//! server itself proves that signing key and the link's TLS pin. A known
//! address with another identity is never replaced.
//!
//! Two forms of the same steps: `groups.servers.*` (preview offline, trust
//! reaches the server) and the desktop's `groups.server.review` (reaches the
//! server) and `groups.server.trust` (saves what was reviewed, journaled by
//! its operation ID).
use super::{commands::token, object, Profile};
use crate::{
    profile::{destination, fixed, link_trust, ServerCandidate},
    Endpoint, Failure, Result, Trust, INVALID, STORAGE,
};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spaces_client::locator::{self, AddressPolicy, Context, Origin};
use std::sync::Arc;

/// Servers held for confirmation; the oldest goes first.
const MAX_HELD: usize = 8;
/// How long a reviewed server may be trusted without reviewing it again.
const REVIEWED_MS: u64 = 300_000;
const MISMATCH: Failure = Failure("fingerprint_mismatch");
const CHANGED: Failure = Failure("identity_changed");

/// The server a setup, Join or device link names: its signing key
/// fingerprint and TLS pin. A setup link may name this machine.
pub(super) fn connection(input: &str) -> Result<locator::Connection> {
    let now = spaces_client::now()?;
    let link =
        locator::Locator::parse(input, now, Context::AllowLoopbackSetup).map_err(|e| match e {
            locator::Error::Expired => Failure("expired"),
            _ => INVALID,
        })?;
    match link {
        locator::Locator::Setup(c)
        | locator::Locator::AddDevice { connection: c, .. }
        | locator::Locator::Join {
            destination: locator::Destination::Standalone(c),
            ..
        } => Ok(c),
        // A hosted invitation names no server of its own.
        locator::Locator::Join {
            destination: locator::Destination::Managed,
            ..
        } => Err(Failure("trust_material_missing")),
    }
}

fn link_pin(trust: &locator::Trust) -> Option<[u8; 32]> {
    match trust {
        locator::Trust::Pinned(spki) => Some(*spki),
        locator::Trust::Ca => None,
    }
}

fn origin_of(e: &Endpoint) -> Option<Origin> {
    format!("https://{}", e.address).parse().ok()
}

fn fingerprint_of(e: &Endpoint) -> [u8; 32] {
    Sha256::digest(e.server.as_bytes()).into()
}

fn pin_of(e: &Endpoint) -> Option<[u8; 32]> {
    match &e.trust {
        Trust::Pinned { spki, .. }
        | Trust::WebPki {
            spki: Some(spki), ..
        } => Some(*spki),
        Trust::WebPki { spki: None, .. } => None,
    }
}

/// How this profile knows the server at a link's address.
pub(super) enum Known {
    /// The same signing key, and the link's TLS pin if it has one.
    Same(Arc<Endpoint>),
    /// Another identity at the same address.
    Changed,
    New,
}

pub(super) fn known(
    profile: &Profile,
    origin: &Origin,
    fingerprint: [u8; 32],
    pin: Option<[u8; 32]>,
) -> Known {
    let found = profile
        .servers
        .iter()
        .find(|s| origin_of(s).is_some_and(|o| o.https() == origin.https()));
    match found {
        Some(s) if fingerprint_of(s) == fingerprint && (pin.is_none() || pin == pin_of(s)) => {
            Known::Same(s.clone())
        }
        Some(_) => Known::Changed,
        None => Known::New,
    }
}

/// Stable for one server identity at one address.
fn server_id(e: &Endpoint) -> Result<String> {
    Ok(hex::encode(
        &Sha256::digest(destination(e)?.as_bytes())[..16],
    ))
}

fn summary(e: &Endpoint) -> Result<Value> {
    let origin = origin_of(e).ok_or(STORAGE)?;
    Ok(
        json!({"serverId":server_id(e)?,"host":origin.host(),"port":origin.port(),
        "fingerprint":hex::encode(fingerprint_of(e)),"serverKey":hex::encode(e.server.as_bytes())}),
    )
}

/// Hold a candidate for confirmation, dropping the oldest past the limit.
fn hold(profile: &mut Profile, candidate: ServerCandidate) {
    if profile.server_candidates.len() >= MAX_HELD {
        profile.server_candidates.remove(0);
    }
    profile.server_candidates.push(candidate);
}

/// Reach a new server and prove its key; nothing is stored.
async fn reach(origin: &Origin, fingerprint: [u8; 32], pin: Option<[u8; 32]>) -> Result<Endpoint> {
    let (address, trust) = link_trust(origin, pin).ok_or(Failure("trust_material_missing"))?;
    match Endpoint::discover(address, trust, fingerprint).await {
        Ok(server) => Ok(server),
        Err(spaces_client::Error::Trust) => Err(MISMATCH),
        Err(_) => Err(Failure("unreachable")),
    }
}

/// Keep a proven server in this profile, from now on and after a restart.
fn save(profile: &mut Profile, server: Endpoint, pin: Option<[u8; 32]>) -> Result<Arc<Endpoint>> {
    let origin = origin_of(&server).ok_or(STORAGE)?;
    profile.db.execute(
        "INSERT INTO trusted_servers(origin,fingerprint,pin,server,added) VALUES(?,?,?,?,?)",
        params![
            origin.https(),
            fingerprint_of(&server),
            pin,
            server.server.as_bytes().to_vec(),
            i64::try_from(spaces_client::now()?).map_err(|_| STORAGE)?
        ],
    )?;
    let server = Arc::new(server);
    profile.servers.push(server.clone());
    Ok(server)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Linked {
    locator: String,
}

/// `groups.servers.preview {locator}`: offline. What a setup, Join or device
/// link says about its server, and whether this profile knows it. Trusts
/// nothing; holds the candidate in memory for `trust`.
pub(super) fn preview(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Linked = object(input)?;
    let c = connection(&req.locator)?;
    let pin = link_pin(&c.trust);
    let trust = match known(profile, &c.origin, c.fingerprint, pin) {
        Known::Same(_) => "known",
        Known::Changed => "changed",
        Known::New => "new",
    };
    let id = hex::encode(spaces_client::random::<16>()?);
    hold(
        profile,
        ServerCandidate {
            id: id.clone(),
            origin: c.origin.clone(),
            fingerprint: c.fingerprint,
            pin,
            reviewed: None,
            expires: u64::MAX,
        },
    );
    Ok(
        json!({"candidateId":id,"host":c.origin.host(),"port":c.origin.port(),
        "fingerprint":hex::encode(c.fingerprint),"trust":trust}),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Confirm {
    candidate_id: String,
    fingerprint: String,
}

/// The held candidate, and whether `fingerprint` is the one it shows.
fn confirmed(profile: &Profile, id: &str, fingerprint: &str) -> Result<ServerCandidate> {
    let c = profile
        .server_candidates
        .iter()
        .find(|c| c.id == id)
        .cloned()
        .ok_or(INVALID)?;
    let shown: [u8; 32] = fixed(fingerprint)?;
    if shown != c.fingerprint {
        return Err(MISMATCH);
    }
    Ok(c)
}

/// `groups.servers.trust {candidateId, fingerprint}`: the person confirmed
/// the fingerprint shown. Reach the server, require its signing key to have
/// that fingerprint and its TLS leaf the link's pin, then keep it in this
/// profile. Nothing is stored on any refusal; the same call again answers
/// the same, also after a lost reply.
pub(super) async fn trust(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Confirm = object(input)?;
    let c = confirmed(profile, &req.candidate_id, &req.fingerprint)?;
    match known(profile, &c.origin, c.fingerprint, c.pin) {
        Known::Same(server) => return summary(&server),
        Known::Changed => return Err(CHANGED),
        Known::New => {}
    }
    let server = match c.reviewed {
        Some(server) => (*server).clone(),
        None => reach(&c.origin, c.fingerprint, c.pin).await?,
    };
    let server = save(profile, server, c.pin)?;
    summary(&server)
}

/// `groups.server.review {locator}`: reach the server a setup, Join or device
/// link names and prove its signing key against the link's fingerprint.
/// Saves nothing; holds it briefly for `groups.server.trust`.
pub(super) async fn review(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Linked = object(input)?;
    let c = connection(&req.locator)?;
    let pin = link_pin(&c.trust);
    let reviewed = match known(profile, &c.origin, c.fingerprint, pin) {
        Known::Same(server) => server,
        Known::Changed => return Err(CHANGED),
        Known::New => Arc::new(reach(&c.origin, c.fingerprint, pin).await?),
    };
    let id = hex::encode(spaces_client::random::<16>()?);
    let expires = spaces_client::now()?.saturating_add(REVIEWED_MS);
    let network = match c.origin.policy() {
        AddressPolicy::ConfirmPrivate | AddressPolicy::SameMachine => "private",
        AddressPolicy::Resolve | AddressPolicy::Public => "public",
    };
    hold(
        profile,
        ServerCandidate {
            id: id.clone(),
            origin: c.origin.clone(),
            fingerprint: c.fingerprint,
            pin,
            reviewed: Some(reviewed),
            expires,
        },
    );
    Ok(
        // The same host string groups.join.preview shows for the link.
        json!({"candidateId":id,"host":c.origin.https(),
        "fingerprint":hex::encode(c.fingerprint),"network":network,"expires":expires}),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct TrustOperation {
    operation_id: String,
    candidate_id: String,
    fingerprint: String,
}

/// `groups.server.trust {operationId, candidateId, fingerprint}`: save the
/// server `review` proved, after the person confirmed its fingerprint. The
/// same operation again answers `trusted` once saved, also after a lost
/// reply or a restart.
pub(super) fn trust_reviewed(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: TrustOperation = object(input)?;
    if !token(&req.operation_id) {
        return Err(INVALID);
    }
    let done: Option<String> = profile
        .db
        .query_row(
            "SELECT origin FROM server_trusts WHERE op_id=?",
            [&req.operation_id],
            |r| r.get(0),
        )
        .optional()?;
    if done.is_some() {
        return Ok(json!({"state":"trusted"}));
    }
    let c = confirmed(profile, &req.candidate_id, &req.fingerprint)?;
    let reviewed = c.reviewed.clone().ok_or(INVALID)?;
    if spaces_client::now()? >= c.expires {
        return Err(Failure("expired"));
    }
    match known(profile, &c.origin, c.fingerprint, c.pin) {
        Known::Same(_) => {}
        Known::Changed => return Err(CHANGED),
        Known::New => {
            save(profile, (*reviewed).clone(), c.pin)?;
        }
    }
    profile.db.execute(
        "INSERT INTO server_trusts(op_id,origin,fingerprint) VALUES(?,?,?)",
        params![req.operation_id, c.origin.https(), c.fingerprint],
    )?;
    Ok(json!({"state":"trusted"}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nothing {}

/// Whether the person added `e`, rather than the host providing it.
fn added(profile: &Profile, e: &Endpoint) -> Result<bool> {
    let origin = origin_of(e).ok_or(STORAGE)?;
    Ok(profile.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM trusted_servers WHERE origin=? AND fingerprint=?)",
        params![origin.https(), fingerprint_of(e)],
        |r| r.get(0),
    )?)
}

/// `groups.servers.list {}`: every private server of this profile.
pub(super) fn list(profile: &mut Profile, input: &str) -> Result<Value> {
    let _: Nothing = object(input)?;
    let mut servers = Vec::with_capacity(profile.servers.len());
    for e in &profile.servers {
        let mut row = summary(e)?;
        row.as_object_mut().ok_or(STORAGE)?.remove("serverKey");
        row["source"] = json!(if added(profile, e)? {
            "trusted"
        } else {
            "config"
        });
        servers.push(row);
    }
    Ok(json!({ "servers": servers }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Remove {
    server_id: String,
}

/// `groups.servers.remove {serverId}`: forget a server the person added, and
/// its Groups here. One the host provides is refused.
pub(super) fn remove(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Remove = object(input)?;
    let server = profile
        .servers
        .iter()
        .find(|s| server_id(s).is_ok_and(|id| id == req.server_id))
        .cloned()
        .ok_or(INVALID)?;
    if !added(profile, &server)? {
        return Err(Failure("unsupported"));
    }
    let origin = origin_of(&server).ok_or(STORAGE)?;
    profile.db.execute(
        "DELETE FROM trusted_servers WHERE origin=? AND fingerprint=?",
        params![origin.https(), fingerprint_of(&server)],
    )?;
    profile.groups.retain(|g| !g.on(&server.server));
    profile.servers.retain(|s| !Arc::ptr_eq(s, &server));
    Ok(json!({}))
}
