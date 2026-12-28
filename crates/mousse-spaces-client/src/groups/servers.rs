//! `groups.servers.*`: add a private server a person confirmed from a link,
//! list this profile's servers, and remove one added this way. A link alone
//! trusts nothing: only `trust`, with the fingerprint the person confirmed,
//! and only when the server itself proves that fingerprint and the link's
//! TLS pin. A known address with another identity is never replaced.
use super::{join, object, Profile};
use crate::{
    profile::{destination, fixed, link_trust, ServerCandidate},
    Endpoint, Failure, Result, Trust, INVALID, STORAGE,
};
use rusqlite::params;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spaces_client::locator::{self, Origin};
use std::sync::Arc;

/// Previewed servers held for confirmation; the oldest goes first.
const MAX_HELD: usize = 8;
const MISMATCH: Failure = Failure("fingerprint_mismatch");
const CHANGED: Failure = Failure("identity_changed");

/// The server a link names, with its signing key fingerprint and TLS pin.
fn connection(input: &str) -> Result<locator::Connection> {
    match join::parse(input)? {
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
enum Known {
    /// The same signing key, and the link's TLS pin if it has one.
    Same(Arc<Endpoint>),
    /// Another identity at the same address.
    Changed,
    New,
}

fn known(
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preview {
    locator: String,
}

/// `groups.servers.preview {locator}`: offline. What a setup, Join or device
/// link says about its server, and whether this profile knows it. Trusts
/// nothing; holds the candidate in memory for `trust`.
pub(super) fn preview(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Preview = object(input)?;
    let c = connection(&req.locator)?;
    let pin = link_pin(&c.trust);
    let trust = match known(profile, &c.origin, c.fingerprint, pin) {
        Known::Same(_) => "known",
        Known::Changed => "changed",
        Known::New => "new",
    };
    let id = hex::encode(spaces_client::random::<16>()?);
    if profile.server_candidates.len() >= MAX_HELD {
        profile.server_candidates.remove(0);
    }
    profile.server_candidates.push(ServerCandidate {
        id: id.clone(),
        origin: c.origin.clone(),
        fingerprint: c.fingerprint,
        pin,
    });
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

/// `groups.servers.trust {candidateId, fingerprint}`: the person confirmed
/// the fingerprint shown. Reach the server, require its signing key to have
/// that fingerprint and its TLS leaf the link's pin, then keep it in this
/// profile. Nothing is stored on any refusal.
pub(super) async fn trust(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Confirm = object(input)?;
    let c = profile
        .server_candidates
        .iter()
        .find(|c| c.id == req.candidate_id)
        .cloned()
        .ok_or(INVALID)?;
    let confirmed: [u8; 32] = fixed(&req.fingerprint)?;
    if confirmed != c.fingerprint {
        return Err(MISMATCH);
    }
    match known(profile, &c.origin, c.fingerprint, c.pin) {
        // Already trusted: the same answer again.
        Known::Same(server) => return summary(&server),
        Known::Changed => return Err(CHANGED),
        Known::New => {}
    }
    let (address, trust) = link_trust(&c.origin, c.pin).ok_or(Failure("trust_material_missing"))?;
    let server = match Endpoint::discover(address, trust, c.fingerprint).await {
        Ok(server) => server,
        Err(spaces_client::Error::Trust) => return Err(MISMATCH),
        Err(_) => return Err(Failure("unreachable")),
    };
    profile.db.execute(
        "INSERT INTO trusted_servers(origin,fingerprint,pin,server,added) VALUES(?,?,?,?,?)",
        params![
            c.origin.https(),
            c.fingerprint,
            c.pin,
            server.server.as_bytes().to_vec(),
            i64::try_from(spaces_client::now()?).map_err(|_| STORAGE)?
        ],
    )?;
    let server = Arc::new(server);
    profile.servers.push(server.clone());
    profile.server_candidates.retain(|held| held.id != c.id);
    summary(&server)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nothing {}

/// Whether the person added `e` (`trust`), rather than the host providing it.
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
