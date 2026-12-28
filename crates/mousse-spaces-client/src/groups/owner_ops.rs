//! Dispatch of the requests and approvals operations over this profile's
//! owner stream (`owner_stream.rs`). Draft: listed nowhere until verified.
//!
//! Built from the profile only: each Group's session (`connect`, the same
//! route the private operations take, self-hosted or hosted), this device's
//! seal key (`private_seal_keys`), the Group's general channel to list this
//! member's enrolled seal keys, and the personal bots this profile runs on
//! a self-hosted Group. What the profile cannot give yet fails closed with
//! `cannot_check`, for that Group only:
//! - the keeper's key: no verified genesis or access state names it, so no
//!   effect entry is counted or written (a yes, an allowed card);
//! - the policy source (`approvals::Ports::current`, `agreements`) and the
//!   draft run.
//!
//! Change notices are sent only after an owner-stream append committed:
//! `what: "requests"` to the Group's watches ([`Notices`], which the watch
//! turns into `groups.changed` with its `watchId`), and `what: "approvals"`
//! profile-wide through the profile's event path, before the reply.
use super::{
    approvals::{Approvals, Ports},
    connect,
    owner_stream::{ApprovalIo, BotSeat, OwnerIo},
    requests, Profile,
};
use crate::{profile::Home, Failure, Operation, Result, INVALID};
use mousse_net_core::identity::{PublicKey, SoftwareKey};
use serde_json::{json, Value};
use spaces_core::Id;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const CANNOT_CHECK: Failure = Failure("cannot_check");
const VOID: Failure = Failure("approval_void");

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

// ——— Request notices to the Group's watches ———

/// By Group handle: bumped once per committed request change.
static NOTICES: std::sync::Mutex<BTreeMap<String, tokio::sync::watch::Sender<u64>>> =
    std::sync::Mutex::new(BTreeMap::new());

/// A watch's subscription to its Group's committed request changes.
// Held by `Watch` once its hook lands (lines reported to the lead).
#[allow(dead_code)]
pub(crate) struct Notices(tokio::sync::watch::Receiver<u64>);

#[allow(dead_code)]
impl Notices {
    pub(crate) fn new(handle: &str) -> Self {
        let rx = NOTICES
            .lock()
            .ok()
            .map(|mut map| {
                map.entry(handle.to_owned())
                    .or_insert_with(|| tokio::sync::watch::channel(0).0)
                    .subscribe()
            })
            .unwrap_or_else(|| tokio::sync::watch::channel(0).1);
        Self(rx)
    }

    /// Resolves after the next committed request change of the Group;
    /// never when the channel is gone.
    pub(crate) async fn changed(&mut self) {
        if self.0.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Tell the Group's watches that its requests changed. Call only after the
/// owner-stream append committed.
pub(crate) fn requests_changed(handle: &str) {
    if let Ok(mut map) = NOTICES.lock() {
        map.entry(handle.to_owned())
            .or_insert_with(|| tokio::sync::watch::channel(0).0)
            .send_modify(|n| *n = n.wrapping_add(1));
    }
}

// ——— Sessions ———

/// How a Group's owner stream is reached: its own session either way; a
/// hosted Group only when hosted Groups are visible to this session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    SelfHosted,
    Hosted,
}

pub(crate) fn route(hosted: bool, hosted_visible: bool) -> Option<Route> {
    match (hosted, hosted_visible) {
        (false, _) => Some(Route::SelfHosted),
        (true, true) => Some(Route::Hosted),
        (true, false) => None,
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

/// Whether this operation's commit changes a request (journal entries and
/// reads do not).
fn changes_requests(op: Operation) -> bool {
    matches!(
        op,
        Operation::RequestsCancel
            | Operation::RequestsConfirm
            | Operation::RequestsMine
            | Operation::OwnerCommit
    )
}

/// `groups.requests.list|cancel|confirm|mine` and the desktop's
/// `groups.owner.requests|commit|journal.read|journal.append`.
pub(super) async fn requests(profile: &mut Profile, op: Operation, input: &str) -> Result<Value> {
    let handle = group_of(input)?;
    let entry = profile
        .groups
        .iter()
        .find(|g| g.handle == handle)
        .ok_or(crate::DENIED)?;
    route(entry.hosted().is_some(), profile.hosted_visible).ok_or(crate::DENIED)?;
    let seal = super::private::seal_key(&profile.db, &handle)?;
    let mut client = connect(&profile.groups, &handle).await?;
    if !client.supports_private() {
        return Err(CANNOT_CHECK);
    }
    let place = general(&mut client).await?;
    let mut io = OwnerIo::new(&mut client, handle.clone(), seal, place, keeper_key());
    let now = unix_ms()?;
    let out = match op {
        Operation::RequestsList => requests::list(&mut io, input, now).await,
        Operation::RequestsCancel => requests::cancel(&mut io, input, now).await,
        Operation::RequestsConfirm => requests::confirm(&mut io, input, now).await,
        Operation::RequestsMine => requests::mine(&mut io, input, now).await,
        Operation::OwnerRequests => requests::owner_requests(&mut io, input).await,
        Operation::OwnerCommit => requests::owner_commit(&mut io, input, now).await,
        Operation::OwnerJournalRead => requests::journal_read(&mut io, input).await,
        Operation::OwnerJournalAppend => requests::journal_append(&mut io, input).await,
        _ => Err(INVALID),
    };
    // After the append committed, whatever the reply: a stale or refused
    // change appended nothing and tells nobody.
    if io.touched() && changes_requests(op) {
        requests_changed(&handle);
    }
    out
}

// ——— Approvals across the profile's Groups ———

/// Which seat holds `approval`: by the card's own `context.group_id`, which
/// must be that seat's Group. `found[i]`: the (approval ID, Group) of each
/// card seat `i` holds, or `Err` when that Group could not be read.
pub(crate) fn pick(
    found: &[Result<Vec<(String, String)>>],
    handles: &[String],
    approval: &str,
) -> Result<usize> {
    let mut hit = None;
    let mut unreadable = false;
    for (i, cards) in found.iter().enumerate() {
        let Ok(cards) = cards else {
            unreadable = true;
            continue;
        };
        for (id, group) in cards {
            if id == approval {
                if *group != handles[i] || hit.is_some_and(|h| h != i) {
                    return Err(CANNOT_CHECK);
                }
                hit = Some(i);
            }
        }
    }
    match hit {
        Some(i) => Ok(i),
        // Not in any Group read; one that could not be read may hold it.
        None if unreadable => Err(CANNOT_CHECK),
        None => Err(VOID),
    }
}

/// Run one approvals call over every seat. `events` gets the engine's
/// `groups.changed` for each Group whose cards were written, also when the
/// call is then refused.
pub(crate) async fn across<P: Ports>(
    seats: &mut [Result<P>],
    handles: &[String],
    method: &str,
    input: &Value,
    events: &mut Vec<Value>,
) -> Result<Value> {
    if method == "groups.approvals.list" {
        if input.as_object().is_none_or(|o| !o.is_empty()) {
            return Err(INVALID);
        }
        let (mut cards, mut agreements) = (Vec::new(), Vec::new());
        for seat in seats.iter_mut() {
            // A list leaves no Group out silently: one that cannot be
            // checked makes the whole list unknown.
            let p = seat.as_mut().map_err(|_| CANNOT_CHECK)?;
            let mut engine = Approvals::new(p);
            let out = engine.list().await;
            events.extend(engine.events());
            let out = out?;
            cards.extend(out["cards"].as_array().cloned().unwrap_or_default());
            agreements.extend(out["agreements"].as_array().cloned().unwrap_or_default());
        }
        return Ok(json!({"cards": cards, "agreements": agreements}));
    }
    let approval = input
        .get("approvalId")
        .and_then(Value::as_str)
        .ok_or(INVALID)?
        .to_owned();
    let mut found = Vec::with_capacity(seats.len());
    for seat in seats.iter_mut() {
        found.push(match seat {
            Ok(p) => p.load().await.map(|rows| {
                rows.iter()
                    .map(|r| (r.approval_id.clone(), r.context.group_id.clone()))
                    .collect()
            }),
            Err(e) => Err(*e),
        });
    }
    let i = pick(&found, handles, &approval)?;
    let p = seats[i].as_mut().map_err(|_| CANNOT_CHECK)?;
    let mut engine = Approvals::new(p);
    let out = match method {
        "groups.approvals.decide" => engine.decide(input).await,
        "groups.approvals.revise" => engine.revise(input).await,
        "groups.approvals.end" => engine.end(input).await,
        _ => Err(INVALID),
    };
    events.extend(engine.events());
    out
}

/// `groups.approvals.*`: profile-routed, with no `groupId`. Each Group the
/// session may see gets its own engine seat (its owner member differs per
/// Group); a call about one card goes to the Group that card names.
/// `utcOffsetMs` is taken from the input and removed before the engine
/// reads it. Approval notices go out through the profile's event path.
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
    let hosted_visible = profile.hosted_visible;
    let groups: Vec<(String, Id, Route)> = profile
        .groups
        .iter()
        .filter_map(|g| {
            route(g.hosted().is_some(), hosted_visible).map(|r| (g.handle.clone(), g.group, r))
        })
        .collect();
    let handles: Vec<String> = groups.iter().map(|g| g.0.clone()).collect();
    // Bot seats and seal keys first (they need the database), then sessions.
    let mut prepared = Vec::with_capacity(groups.len());
    for (handle, group, r) in &groups {
        let seal = super::private::seal_key(&profile.db, handle);
        let mut bots = Vec::new();
        if *r == Route::SelfHosted {
            let entry = profile.groups.iter().find(|g| g.handle == *handle);
            if let (Some(Home::Private(server)), Ok(secrets)) =
                (entry.map(|e| &e.home), bot_keys(&profile.db, handle))
            {
                for secret in secrets {
                    let (Ok(key), Ok(owned)) = (
                        SoftwareKey::from_secret_bytes(&secret),
                        SoftwareKey::from_secret_bytes(&secret),
                    ) else {
                        continue;
                    };
                    // A bot this server no longer admits is simply not seated.
                    if let Ok(client) = server.open_bot_owned(owned, *group).await {
                        bots.push(BotSeat { key, client });
                    }
                }
            }
        }
        // Hosted bots need a pass of their own: none are seated, so a hosted
        // card cannot be published from here (`cannot_check`).
        prepared.push((handle.clone(), seal, bots));
    }
    let mut clients = Vec::with_capacity(prepared.len());
    for (handle, _, _) in &prepared {
        let opened = match connect(&profile.groups, handle).await {
            Ok(mut c) if c.supports_private() => match general(&mut c).await {
                Ok(place) => Ok((c, place)),
                Err(e) => Err(e),
            },
            Ok(_) => Err(CANNOT_CHECK),
            Err(_) => Err(CANNOT_CHECK),
        };
        clients.push(opened);
    }
    let mut seats: Vec<Result<ApprovalIo<'_, '_>>> = Vec::with_capacity(clients.len());
    for (opened, (handle, seal, bots)) in clients.iter_mut().zip(prepared) {
        seats.push(match (opened, seal) {
            (Ok((client, place)), Ok(seal)) => Ok(ApprovalIo::new(
                OwnerIo::new(client, handle, seal, *place, keeper_key()),
                bots,
                offset,
            )),
            _ => Err(CANNOT_CHECK),
        });
    }
    let mut events = Vec::new();
    let out = across(&mut seats, &handles, method, &raw, &mut events).await;
    // Only Groups whose cards were written: after the append committed.
    profile.permission_events.extend(events);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handles() -> Vec<String> {
        vec!["a".into(), "b".into()]
    }

    #[test]
    fn a_card_of_group_b_goes_to_group_b() {
        let found = vec![
            Ok(vec![("x".into(), "a".into())]),
            Ok(vec![("y".into(), "b".into())]),
        ];
        assert_eq!(pick(&found, &handles(), "y"), Ok(1));
        assert_eq!(pick(&found, &handles(), "x"), Ok(0));
        // In no Group read: void.
        assert_eq!(pick(&found, &handles(), "z"), Err(VOID));
    }

    #[test]
    fn a_group_that_cannot_be_checked_fails_only_for_itself() {
        let found = vec![Err(CANNOT_CHECK), Ok(vec![("y".into(), "b".into())])];
        // B's card is still served while A cannot be read.
        assert_eq!(pick(&found, &handles(), "y"), Ok(1));
        // A card nobody could find while A is unreadable is unknown, not void.
        assert_eq!(pick(&found, &handles(), "x"), Err(CANNOT_CHECK));
    }

    #[test]
    fn a_card_naming_another_group_or_held_twice_is_refused() {
        // Group A's stream holds a card that names Group B: never served.
        let found = vec![Ok(vec![("y".into(), "b".into())]), Ok(vec![])];
        assert_eq!(pick(&found, &handles(), "y"), Err(CANNOT_CHECK));
        let twice = vec![
            Ok(vec![("y".into(), "a".into())]),
            Ok(vec![("y".into(), "b".into())]),
        ];
        assert_eq!(pick(&twice, &handles(), "y"), Err(CANNOT_CHECK));
    }

    #[test]
    fn a_hosted_group_takes_the_hosted_route_and_only_when_visible() {
        assert_eq!(route(true, true), Some(Route::Hosted));
        assert_eq!(route(false, true), Some(Route::SelfHosted));
        assert_eq!(route(false, false), Some(Route::SelfHosted));
        assert_eq!(route(true, false), None);
    }

    #[test]
    fn only_committed_request_changes_notify() {
        assert!(changes_requests(Operation::RequestsCancel));
        assert!(changes_requests(Operation::OwnerCommit));
        assert!(!changes_requests(Operation::RequestsList));
        assert!(!changes_requests(Operation::OwnerJournalAppend));
        assert!(!changes_requests(Operation::OwnerRequests));
    }

    #[tokio::test]
    async fn a_watch_hears_a_committed_change_and_nothing_otherwise() {
        let mut quiet = Notices::new("quiet-group");
        let mut busy = Notices::new("busy-group");
        let nothing =
            tokio::time::timeout(std::time::Duration::from_millis(50), quiet.changed()).await;
        assert!(nothing.is_err(), "no notice without a commit");
        requests_changed("busy-group");
        tokio::time::timeout(std::time::Duration::from_secs(1), busy.changed())
            .await
            .expect("a notice after a commit");
        // Another Group heard nothing.
        let other =
            tokio::time::timeout(std::time::Duration::from_millis(50), quiet.changed()).await;
        assert!(other.is_err());
    }

    /// None of these has verified support yet, so none is advertised, and
    /// none is ever a phone permission method.
    #[test]
    fn unverified_owner_operations_are_never_advertised() {
        for name in [
            "groups.owner.requests",
            "groups.owner.commit",
            "groups.owner.journal.read",
            "groups.owner.journal.append",
            "groups.owner.publication.lookup",
            "groups.owner.publication.commit",
            "groups.owner.current",
            "groups.owner.verified",
            "groups.wake.take",
            "groups.requests.list",
            "groups.approvals.list",
        ] {
            assert!(!crate::CAPABILITIES.contains(&name), "{name} advertised");
            assert!(!crate::CAPABILITIES_V1.contains(&name), "{name} in v1");
            assert!(
                !super::super::PERMISSION_METHODS.contains(&name),
                "{name} on the phone"
            );
            // Each is a desktop operation the engine knows by name.
            let op = serde::de::value::StrDeserializer::<serde::de::value::Error>::new(name);
            assert!(
                <Operation as serde::Deserialize>::deserialize(op).is_ok(),
                "{name}"
            );
        }
    }
}
