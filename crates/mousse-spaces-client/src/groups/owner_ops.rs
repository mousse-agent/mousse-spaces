//! Dispatch of the requests and approvals operations over this profile's
//! owner stream (`owner_stream.rs`). Draft: listed nowhere until verified.
//!
//! Built from the profile only: the Group's session, this device's seal key
//! (`private_seal_keys`), the Group's general channel to list this member's
//! enrolled seal keys, and the personal bots this profile runs there. What
//! the profile cannot give yet fails closed with `cannot_check`:
//! - the keeper's key: no verified genesis or access state names it, so no
//!   effect entry is counted or written (a yes, an allowed card);
//! - the policy source (`approvals::Ports::current`, `agreements`) and the
//!   draft run.
use super::{
    approvals, connect,
    owner_stream::{ApprovalIo, BotSeat, OwnerIo},
    requests, Profile,
};
use crate::{profile::Home, Failure, Operation, Result, INVALID};
use mousse_net_core::identity::{PublicKey, SoftwareKey};
use serde_json::Value;
use spaces_core::Id;
use zeroize::Zeroizing;

const CANNOT_CHECK: Failure = Failure("cannot_check");

/// The Group's keeper key from verified state. Genesis names only the
/// server writer's fingerprint, never a keeper key, so there is none yet.
fn keeper_key() -> Option<PublicKey> {
    None
}

fn unix_ms() -> Result<u64> {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| CANNOT_CHECK)?;
    u64::try_from(d.as_millis()).map_err(|_| CANNOT_CHECK)
}

fn group_of(input: &str) -> Result<String> {
    let raw: Value = serde_json::from_str(input).map_err(|_| INVALID)?;
    // A `RequestWrite` names its Group inside its operation.
    let group = raw
        .get("groupId")
        .or_else(|| raw.pointer("/operation/input/groupId"))
        .and_then(Value::as_str)
        .ok_or(INVALID)?;
    if group.is_empty() || group.len() > 256 {
        return Err(INVALID);
    }
    Ok(group.to_owned())
}

/// Only private-server Groups: hosted Groups get no owner stream here yet.
fn private_entry<'p>(profile: &'p Profile, handle: &str) -> Result<&'p crate::profile::Binding> {
    let entry = profile
        .groups
        .iter()
        .find(|g| g.handle == handle)
        .ok_or(crate::DENIED)?;
    match entry.home {
        Home::Private(_) => Ok(entry),
        _ => Err(CANNOT_CHECK),
    }
}

/// The personal bots this profile runs in `scope`, with their keys.
fn bot_keys(db: &rusqlite::Connection, scope: &str) -> Result<Vec<Zeroizing<[u8; 32]>>> {
    let mut q = db.prepare(
        "SELECT secret FROM bot_keys WHERE scope=? AND bot IS NOT NULL AND removed=0 AND secret IS NOT NULL",
    )?;
    let rows = q.query_map([scope], |r| Ok(Zeroizing::new(r.get::<_, [u8; 32]>(0)?)))?;
    Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
}

async fn general(client: &mut spaces_client::Client<'_, crate::profile::Binding>) -> Result<Id> {
    let d = client.group_directory().await?;
    d.channels
        .iter()
        .find(|c| c.is_general)
        .map(|c| c.id)
        .ok_or(CANNOT_CHECK)
}

/// `groups.requests.list|cancel|confirm|mine` and the desktop's
/// `groups.owner.requests|commit|journal.read|journal.append`.
pub(super) async fn requests(profile: &mut Profile, op: Operation, input: &str) -> Result<Value> {
    let handle = group_of(input)?;
    private_entry(profile, &handle)?;
    let seal = super::private::seal_key(&profile.db, &handle)?;
    let mut client = connect(&profile.groups, &handle).await?;
    if !client.supports_private() {
        return Err(CANNOT_CHECK);
    }
    let place = general(&mut client).await?;
    let mut io = OwnerIo::new(&mut client, handle, seal, place, keeper_key());
    let now = unix_ms()?;
    match op {
        Operation::RequestsList => requests::list(&mut io, input, now).await,
        Operation::RequestsCancel => requests::cancel(&mut io, input, now).await,
        Operation::RequestsConfirm => requests::confirm(&mut io, input, now).await,
        Operation::RequestsMine => requests::mine(&mut io, input, now).await,
        Operation::OwnerRequests => requests::owner_requests(&mut io, input).await,
        Operation::OwnerCommit => requests::owner_commit(&mut io, input, now).await,
        Operation::OwnerJournalRead => requests::journal_read(&mut io, input).await,
        Operation::OwnerJournalAppend => requests::journal_append(&mut io, input).await,
        _ => Err(INVALID),
    }
}

/// `groups.approvals.*`: profile-routed, with no `groupId`. One owner
/// member ID per engine, so only a profile with exactly one private-server
/// Group is served; otherwise `cannot_check`. `utcOffsetMs` is taken from
/// the input (and removed before the engine reads it).
pub(super) async fn approvals(profile: &mut Profile, op: Operation, input: &str) -> Result<Value> {
    let method = match op {
        Operation::ApprovalsList => "groups.approvals.list",
        Operation::ApprovalsDecide => "groups.approvals.decide",
        Operation::ApprovalsRevise => "groups.approvals.revise",
        Operation::ApprovalsEnd => "groups.approvals.end",
        _ => return Err(INVALID),
    };
    let mut raw: Value = crate::object(input)?;
    let offset = match raw.as_object_mut().and_then(|o| o.remove("utcOffsetMs")) {
        None => None,
        Some(v) => Some(v.as_i64().ok_or(INVALID)?),
    };
    let input = serde_json::to_string(&raw).map_err(|_| INVALID)?;
    let mut private = profile
        .groups
        .iter()
        .filter(|g| matches!(g.home, Home::Private(_)));
    let (Some(entry), None) = (private.next(), private.next()) else {
        return Err(CANNOT_CHECK);
    };
    let (handle, group) = (entry.handle.clone(), entry.group);
    let seal = super::private::seal_key(&profile.db, &handle)?;
    let mut bots = Vec::new();
    if let Home::Private(server) = &entry.home {
        for secret in bot_keys(&profile.db, &handle)? {
            let key = SoftwareKey::from_secret_bytes(&secret).map_err(|_| CANNOT_CHECK)?;
            let owned = SoftwareKey::from_secret_bytes(&secret).map_err(|_| CANNOT_CHECK)?;
            // A bot this server no longer admits is simply not seated.
            if let Ok(client) = server.open_bot_owned(owned, group).await {
                bots.push(BotSeat { key, client });
            }
        }
    }
    let mut client = connect(&profile.groups, &handle).await?;
    if !client.supports_private() {
        return Err(CANNOT_CHECK);
    }
    let place = general(&mut client).await?;
    let io = OwnerIo::new(&mut client, handle, seal, place, keeper_key());
    let mut ports = ApprovalIo::new(io, bots, offset);
    let (out, _events) = approvals::call(&mut ports, method, &input).await?;
    Ok(out)
}
