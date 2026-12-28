//! Add a private server a person confirmed from a link, list this profile's
//! servers, and remove one added this way. A link, a preview or a review
//! alone trusts nothing: only `groups.server.trust`, with the fingerprint the
//! person confirmed, after `groups.server.review` reached the server and it
//! proved that signing key and the link's TLS pin. A known server with
//! another identity is never replaced, and there is no trusting it anyway.
use super::{commands::token, join, object, Profile};
use crate::{
    profile::{destination, fixed, link_reach, link_trust, Home, ServerCandidate},
    Endpoint, Failure, Result, INVALID, STORAGE,
};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spaces_client::{
    locator::{self, AddressPolicy, Context, Origin},
    Address, Reach,
};
use std::sync::Arc;

/// Reviewed servers held for confirmation; the oldest goes first.
const MAX_HELD: usize = 8;
/// How long a reviewed server may be trusted without reviewing it again.
const REVIEWED_MS: u64 = 300_000;
/// The server did not prove the link's key or pin, or nothing could vouch
/// for its certificate.
const TRUST_FAILED: Failure = Failure("trust_failed");
/// This profile keeps the server with another key, pin or trust mode, or
/// the key at another address.
const CHANGED: Failure = Failure("changed");
const BLOCKED: Failure = Failure("blocked_address");

/// The server a setup, Join or device link names: its signing key
/// fingerprint and TLS pin. A setup link may name this machine.
pub(super) fn connection(input: &str) -> Result<locator::Connection> {
    let now = spaces_client::now()?;
    let link =
        locator::Locator::parse(input, now, Context::AllowLoopbackSetup).map_err(|e| match e {
            locator::Error::Expired => Failure("expired"),
            locator::Error::Destination => BLOCKED,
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
        } => Err(Failure("unsupported")),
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

/// How this profile knows the server a link names.
pub(super) enum Known {
    /// Exactly: address, signing key, trust mode and pin.
    Same(Arc<Endpoint>),
    /// The address with another key, pin or mode, or the key elsewhere.
    Changed,
    New,
}

pub(super) fn known(profile: &Profile, c: &locator::Connection) -> Known {
    if let Ok(server) = profile.server_for(&join::reviewed(c)) {
        return Known::Same(server);
    }
    let elsewhere = profile.servers.iter().any(|s| {
        fingerprint_of(s) == c.fingerprint
            || origin_of(s).is_some_and(|o| o.https() == c.origin.https())
    });
    if elsewhere {
        Known::Changed
    } else {
        Known::New
    }
}

/// `known` as `groups.join.preview` and `groups.connect` say it.
pub(super) fn standing(profile: &Profile, c: &locator::Connection) -> &'static str {
    match known(profile, c) {
        Known::Same(_) => "known",
        Known::Changed => "changed",
        Known::New => "new",
    }
}

/// Stable for one server identity at one address.
fn server_id(e: &Endpoint) -> Result<String> {
    Ok(hex::encode(
        &Sha256::digest(destination(e)?.as_bytes())[..16],
    ))
}

/// Where the link's server may be reached, by the address rules of
/// spec/locators.md: every address a host name has is checked, and these
/// are the only addresses `reach` dials, so a name server answering
/// otherwise later gets nothing past the rules. Also answers whether any
/// of them is private.
async fn checked(origin: &Origin) -> Result<(Vec<std::net::SocketAddr>, bool)> {
    // An address literal is the one address; a host name has its own.
    let ips: Vec<std::net::IpAddr> = match link_trust(origin, Some([0; 32])) {
        Some((Address::Socket(a), _)) => vec![a.ip()],
        _ => spaces_client::resolve_host(origin.host(), origin.port())
            .await
            .map_err(|_| Failure("unavailable"))?
            .into_iter()
            .map(|a| a.ip())
            .collect(),
    };
    if ips.is_empty() {
        return Err(Failure("unavailable"));
    }
    let mut private = false;
    let mut dial = Vec::with_capacity(ips.len());
    for ip in ips {
        match origin.check_resolved(ip).map_err(|_| BLOCKED)? {
            AddressPolicy::ConfirmPrivate | AddressPolicy::SameMachine => private = true,
            AddressPolicy::Public | AddressPolicy::Resolve => {}
        }
        dial.push(std::net::SocketAddr::new(ip, origin.port()));
    }
    Ok((dial, private))
}

/// Reach a new server at exactly the `dial` addresses `checked` allowed,
/// and prove its key; nothing is stored.
async fn reach(c: &locator::Connection, dial: &[std::net::SocketAddr]) -> Result<Endpoint> {
    let pin = link_pin(&c.trust);
    let (address, trust) = link_trust(&c.origin, pin).ok_or(TRUST_FAILED)?;
    match Endpoint::discover(address, trust, c.fingerprint, Some(dial)).await {
        Ok(server) => Ok(server),
        Err(spaces_client::Error::Trust) => Err(TRUST_FAILED),
        Err(_) => Err(Failure("unavailable")),
    }
}

/// Exactly one: a link, or a Group whose server this profile keeps.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Review {
    #[serde(default)]
    locator: Option<String>,
    #[serde(default)]
    group_id: Option<String>,
}

/// The server of `group` as this profile keeps it from a link: origin, key
/// and pin from its stored row, never from the caller. Opens no session, so
/// it works while the Group is blocked. Hosted, configured or unknown:
/// `not_available`.
fn kept(profile: &Profile, group: &str) -> Result<locator::Connection> {
    const NOT: Failure = Failure("not_available");
    let binding = profile
        .groups
        .iter()
        .find(|g| g.handle == group)
        .ok_or(NOT)?;
    let Home::Private(server) = &binding.home else {
        return Err(NOT);
    };
    let origin = origin_of(server).ok_or(NOT)?;
    let (origin, fingerprint, pin): (String, [u8; 32], Option<[u8; 32]>) = profile
        .db
        .query_row(
            "SELECT origin,fingerprint,pin FROM trusted_servers WHERE origin=? AND fingerprint=?",
            params![origin.https(), fingerprint_of(server)],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .ok_or(NOT)?;
    Ok(locator::Connection {
        origin: origin.parse().map_err(|_| STORAGE)?,
        fingerprint,
        trust: match pin {
            Some(spki) => locator::Trust::Pinned(spki),
            None => locator::Trust::Ca,
        },
    })
}

/// `groups.server.review {locator}`: reach the server a setup, Join or device
/// link names, by the link's trust mode, and prove its signing key against
/// the link's fingerprint. Saves nothing; holds it briefly for
/// `groups.server.trust`.
pub(super) async fn review(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Review = object(input)?;
    let (c, again) = match (req.locator, req.group_id) {
        (Some(link), None) => (connection(&link)?, false),
        (None, Some(group)) => (kept(profile, &group)?, true),
        _ => return Err(INVALID),
    };
    // Before anything is sent there.
    let (dial, private) = checked(&c.origin).await?;
    let reviewed = match known(profile, &c) {
        Known::Same(server) => {
            // Reviewed for a Group, or kept as public but found on a private
            // address: the server proves its key there again before trust
            // may allow that network.
            if again || (private && server.reach == (Reach::Checked { private: false })) {
                reach(&c, &dial).await?;
            }
            server
        }
        Known::Changed => return Err(CHANGED),
        Known::New => {
            let found = reach(&c, &dial).await?;
            // Later connections are held to the network reviewed now.
            let reach = link_reach(&found.address, private);
            Arc::new(Endpoint { reach, ..found })
        }
    };
    let id = hex::encode(spaces_client::random::<16>()?);
    let expires = spaces_client::now()?.saturating_add(REVIEWED_MS);
    if profile.server_candidates.len() >= MAX_HELD {
        profile.server_candidates.remove(0);
    }
    profile.server_candidates.push(ServerCandidate {
        id: id.clone(),
        origin: c.origin.clone(),
        fingerprint: c.fingerprint,
        pin: link_pin(&c.trust),
        reviewed: Some(reviewed),
        private,
        expires,
    });
    // The same host string groups.join.preview shows for the link.
    Ok(json!({"candidateId":id,"host":c.origin.https(),
        "fingerprint":hex::encode(c.fingerprint),
        "network":if private { "private" } else { "public" },"expires":expires}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct TrustOperation {
    operation_id: String,
    candidate_id: String,
    fingerprint: String,
}

/// `groups.server.trust {operationId, candidateId, fingerprint}`: keep the
/// server `review` proved, after the person confirmed its fingerprint. Its
/// address, full key, mode and pin, with this operation, are stored in one
/// transaction, only if absent: a lost answer or a restart leaves all or
/// none, and the same operation answers `trusted` again. Joins nothing.
pub(super) fn trust(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: TrustOperation = object(input)?;
    if !token(&req.operation_id) {
        return Err(INVALID);
    }
    let done: Option<(String, Vec<u8>)> = profile
        .db
        .query_row(
            "SELECT origin,fingerprint FROM server_trusts WHERE op_id=?",
            [&req.operation_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((origin, fingerprint)) = done {
        // The same operation answers again only for what it saved: another
        // fingerprint, or a candidate for another server, is a conflict.
        let shown: [u8; 32] = fixed(&req.fingerprint)?;
        let other = profile
            .server_candidates
            .iter()
            .find(|c| c.id == req.candidate_id)
            .is_some_and(|c| c.origin.https() != origin);
        if fingerprint != shown || other {
            return Err(Failure("id_conflict"));
        }
        return Ok(json!({"state":"trusted"}));
    }
    let c = profile
        .server_candidates
        .iter()
        .find(|c| c.id == req.candidate_id)
        .cloned()
        .ok_or(INVALID)?;
    let reviewed = c.reviewed.clone().ok_or(INVALID)?;
    let shown: [u8; 32] = fixed(&req.fingerprint)?;
    if shown != c.fingerprint {
        return Err(TRUST_FAILED);
    }
    if spaces_client::now()? >= c.expires {
        return Err(Failure("expired"));
    }
    let link = locator::Connection {
        origin: c.origin.clone(),
        fingerprint: c.fingerprint,
        trust: match c.pin {
            Some(spki) => locator::Trust::Pinned(spki),
            None => locator::Trust::Ca,
        },
    };
    // A known server now reached on a private address, kept as public:
    // the person's yes here, after review found it there, allows that
    // network too (spec/locators.md asks for a fresh confirmation). The
    // other way needs none: public only is stricter.
    let (new, widened) = match known(profile, &link) {
        Known::Same(server) => {
            let public = server.reach == Reach::Checked { private: false };
            (false, (c.private && public).then_some(server))
        }
        Known::Changed => return Err(CHANGED),
        Known::New => (true, None),
    };
    let tx = profile.db.unchecked_transaction()?;
    if new {
        tx.execute(
            "INSERT INTO trusted_servers(origin,fingerprint,pin,server,added,network)
             VALUES(?,?,?,?,?,?)",
            params![
                c.origin.https(),
                c.fingerprint,
                c.pin,
                reviewed.server.as_bytes().to_vec(),
                i64::try_from(spaces_client::now()?).map_err(|_| STORAGE)?,
                if c.private { "private" } else { "public" }
            ],
        )?;
    }
    if widened.is_some() {
        tx.execute(
            "UPDATE trusted_servers SET network='private' WHERE origin=? AND fingerprint=?",
            params![c.origin.https(), c.fingerprint],
        )?;
    }
    tx.execute(
        "INSERT INTO server_trusts(op_id,origin,fingerprint) VALUES(?,?,?)",
        params![req.operation_id, c.origin.https(), c.fingerprint],
    )?;
    tx.commit()?;
    if new {
        profile.servers.push(reviewed);
    }
    if let Some(old) = widened {
        widen(profile, &old);
    }
    Ok(json!({"state":"trusted"}))
}

/// From now on reach `old` on a private address too: the profile's server
/// and every Group bound to it.
fn widen(profile: &mut Profile, old: &Endpoint) {
    let wider = Arc::new(Endpoint {
        reach: Reach::Checked { private: true },
        ..old.clone()
    });
    let same = |e: &Endpoint| e.server == old.server && e.address == old.address;
    for s in profile.servers.iter_mut().filter(|s| same(s)) {
        *s = wider.clone();
    }
    for g in &mut profile.groups {
        if let Home::Private(e) = &mut g.home {
            if same(e) {
                *e = wider.clone();
            }
        }
    }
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
        let origin = origin_of(e).ok_or(STORAGE)?;
        servers.push(json!({"serverId":server_id(e)?,"host":origin.https(),
            "port":origin.port(),"fingerprint":hex::encode(fingerprint_of(e)),
            "source":if added(profile, e)? { "trusted" } else { "config" }}));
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
