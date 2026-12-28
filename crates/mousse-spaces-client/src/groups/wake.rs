//! The native wake for Group delegation (stage 4, draft; not registered yet).
//!
//! When a bot this profile runs receives a verified request step addressed to
//! it, the client records a random local wake ID for that step and raises
//! `{ev:"groups.wake", groupId, requestId, wakeId}` to the desktop parent. The
//! parent's trusted worker then calls `groups.wake.take {wakeId}` once to get
//! the signed dispatch its `dispatchDelegation` needs (desktop
//! `src/mms/groups/runtime/delegation.ts` `SignedDispatch` @ 7b4f8fcf),
//! re-verified at that moment. See [`signed`] for the exact shape.
//!
//! - A wake is single use, one per step, and expires with its request.
//! - Only the request ID, step hash, bot and expiry are stored here, never
//!   the input: `take` reads the step again through the requests worker.
//! - The event carries IDs only. The op returns only the signed, structured
//!   dispatch (an approved calendar call's own fields, such as an event title
//!   and invitees, are part of it), never a message or prompt. Neither reaches
//!   the phone: events leave only through [`Profile::take_wakes`], which the
//!   desktop runner calls; the hosted `plus_request` allowlist does not list
//!   `groups.wake.take`.
#![allow(dead_code)] // parts are wired once single-server (local) mode lands

use super::requests::{self, Dispatch, VerifiedStep};
use super::tools;
use crate::{object, profile::Profile, Failure, Result, STORAGE};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_core::Id;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const EVENT: &str = "groups.wake";
/// The step is gone for this caller: expired, already taken, or revoked.
pub(crate) const NOT_AVAILABLE: Failure = Failure("not_available");

const TABLE: &str = "CREATE TABLE IF NOT EXISTS group_wakes (
    wake_id TEXT PRIMARY KEY CHECK(length(wake_id)=32),
    scope TEXT NOT NULL,
    request BLOB NOT NULL CHECK(length(request)=16),
    step BLOB NOT NULL CHECK(length(step)=32),
    bot BLOB NOT NULL CHECK(length(bot)=16),
    expires INTEGER NOT NULL CHECK(expires>0),
    announced INTEGER NOT NULL DEFAULT 0 CHECK(announced IN (0,1)),
    spent INTEGER NOT NULL DEFAULT 0 CHECK(spent IN (0,1)),
    UNIQUE(scope, request, step)
) STRICT;";

fn now_ms() -> Result<u64> {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| STORAGE)?;
    u64::try_from(since.as_millis()).map_err(|_| STORAGE)
}

/// SQLite integers are signed: milliseconds past `i64::MAX` are refused.
fn sql_ms(ms: u64) -> Result<i64> {
    i64::try_from(ms).map_err(|_| STORAGE)
}

/// Create the table if needed and forget wakes whose request has expired.
/// A row stays until then even once spent, so a step delivered again is
/// never woken twice.
fn prepare(db: &Connection, now: u64) -> Result<()> {
    db.execute_batch(TABLE)?;
    db.execute("DELETE FROM group_wakes WHERE expires<=?", [sql_ms(now)?])?;
    Ok(())
}

/// Whether this profile runs `bot` in the Group `scope`: it holds the bot's
/// key and has not removed it.
fn runs_bot(db: &Connection, scope: &str, bot: &Id) -> Result<bool> {
    Ok(db
        .query_row(
            "SELECT 1 FROM bot_keys WHERE scope=? AND bot=? AND removed=0 AND secret IS NOT NULL",
            params![scope, bot],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// Record a wake for one verified step. Returns the new wake ID, or `None`
/// when this step already has one (also spent), or it has expired.
fn record(
    db: &Connection,
    scope: &str,
    request: &Id,
    step: &[u8; 32],
    bot: &Id,
    expires: u64,
    now: u64,
) -> Result<Option<String>> {
    prepare(db, now)?;
    if expires <= now {
        return Ok(None);
    }
    let wake_id = hex::encode(spaces_client::random::<16>()?);
    let added = db.execute(
        "INSERT OR IGNORE INTO group_wakes (wake_id,scope,request,step,bot,expires)
         VALUES (?,?,?,?,?,?)",
        params![wake_id, scope, request, step, bot, sql_ms(expires)?],
    )?;
    Ok((added == 1).then_some(wake_id))
}

/// Events for wakes not yet announced, oldest request expiry first. Each is
/// announced once: the parent gets it with the next reply it reads.
fn announce(db: &Connection, now: u64) -> Result<Vec<Value>> {
    prepare(db, now)?;
    let tx = db.unchecked_transaction()?;
    let events = {
        let mut query = tx.prepare(
            "SELECT wake_id,scope,request FROM group_wakes
             WHERE announced=0 AND spent=0 ORDER BY expires,wake_id",
        )?;
        let rows = query.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Id>(2)?,
            ))
        })?;
        let mut events = Vec::new();
        for row in rows {
            let (wake_id, scope, request) = row?;
            events.push(json!({
                "ev": EVENT,
                "groupId": scope,
                "requestId": hex::encode(request),
                "wakeId": wake_id,
            }));
        }
        events
    };
    tx.execute(
        "UPDATE group_wakes SET announced=1 WHERE announced=0 AND spent=0",
        [],
    )?;
    tx.commit()?;
    Ok(events)
}

/// A live wake: not spent and not expired.
struct Live {
    scope: String,
    request: Id,
    step: [u8; 32],
    bot: Id,
}

fn live(db: &Connection, wake_id: &str, now: u64) -> Result<Option<Live>> {
    prepare(db, now)?;
    Ok(db
        .query_row(
            "SELECT scope,request,step,bot FROM group_wakes
             WHERE wake_id=? AND spent=0 AND expires>?",
            params![wake_id, sql_ms(now)?],
            |row| {
                Ok(Live {
                    scope: row.get(0)?,
                    request: row.get(1)?,
                    step: row.get(2)?,
                    bot: row.get(3)?,
                })
            },
        )
        .optional()?)
}

/// Spend a wake. True for exactly one caller.
fn spend(db: &Connection, wake_id: &str) -> Result<bool> {
    Ok(db.execute(
        "UPDATE group_wakes SET spent=1 WHERE wake_id=? AND spent=0",
        [wake_id],
    )? == 1)
}

/// Revoke the wakes of one request, or of every request in the Group when
/// `request` is `None` (leaving, losing the bot, a revoked device). Later
/// takes answer `not_available`.
pub(crate) fn revoke(db: &Connection, scope: &str, request: Option<&Id>) -> Result<()> {
    // Only marks wakes spent: pruning by time belongs to the callers that
    // pass their clock, so a revoke never removes another Group's wakes.
    db.execute_batch(TABLE)?;
    match request {
        Some(request) => db.execute(
            "UPDATE group_wakes SET spent=1 WHERE scope=? AND request=?",
            params![scope, request],
        )?,
        None => db.execute("UPDATE group_wakes SET spent=1 WHERE scope=?", [scope])?,
    };
    Ok(())
}

/// Called by the requests worker when this profile receives a request step
/// in the Group `group`. Wakes only for a verified step addressed to a bot
/// this profile runs; anything else is ignored, never woken.
pub(crate) async fn on_step(profile: &mut Profile, group: &str, request: Id) -> Result<()> {
    let step = requests::verified_step(profile, group, request).await?;
    if step.request_id != request
        || !runs_bot(&profile.db, group, &step.bot)?
        || signed(&step, group).is_none()
    {
        return Ok(());
    }
    record(
        &profile.db,
        group,
        &step.request_id,
        &step.step,
        &step.bot,
        step.expires,
        now_ms()?,
    )?;
    Ok(())
}

impl Profile {
    /// `groups.wake` events not yet given to the parent. Only the desktop
    /// runner calls this, so a wake never reaches the phone. A storage
    /// failure yields nothing now; the wakes stay for the next call.
    pub fn take_wakes(&mut self) -> Vec<Value> {
        now_ms()
            .and_then(|now| announce(&self.db, now))
            .unwrap_or_default()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Take {
    wake_id: String,
}

/// Whether a failure of the requests worker means the step is gone for good
/// (revoked), rather than not reachable right now.
fn retryable(failure: Failure) -> bool {
    matches!(
        failure.code(),
        "unavailable" | "storage_unavailable" | "busy" | "pass_required"
    )
}

/// The desktop `SignedDispatch` for a verified step, without its three
/// desktop-local fields (`profileId`, `isolatedProfileId`, and the sealed
/// `response` handle of a receive), which the desktop source adds from its own
/// trusted state:
///
/// ```text
/// { localBot: hex bot ID,
///   request: PolicyRequest,   // verified: true, session: "group"
///   fence: Fence,             // route.do: "go"
///   call: CalendarCall,
///   invitees: string[],       // call.input.invitees for create_event, else []
///   kind: "run", to?: hex bot ID
/// | kind: "receive", header: { steps, call, item, content } }
/// ```
///
/// `None` when the parts do not bind to each other or to this Group, request
/// and step as `dispatchDelegation` requires; such a step is never woken or
/// taken. The desktop checks all of this again.
fn signed(step: &VerifiedStep, group: &str) -> Option<Value> {
    let request_id = hex::encode(step.request_id);
    let (request, fence, call) = (&step.request, &step.fence, &step.call);
    let slip = &request["slip"];
    let last = request["steps"]
        .as_array()?
        .last()
        .map_or(&slip["id"], |last| &last["id"]);
    let ability = call["ability"].as_str()?;
    if request["verified"] != true
        || request["session"] != "group"
        || slip["group"] != group
        || slip["id"] != request_id.as_str()
        || fence["group"] != group
        || fence["requestId"] != request_id.as_str()
        || !matches!(fence["step"].as_str(), Some(id) if !id.is_empty())
        || &fence["step"] != last
        || fence["audienceVersion"] != request["audienceVersion"]
        || fence["route"]["do"] != "go"
        || fence["route"]["place"] != slip["place"]
        || !matches!(ability, "free_busy" | "create_event")
    {
        return None;
    }
    let invitees = if ability == "create_event" {
        call["input"]["invitees"].as_array()?.clone()
    } else {
        Vec::new()
    };
    let mut signed = json!({
        "localBot": hex::encode(step.bot),
        "request": request,
        "fence": fence,
        "call": call,
        "invitees": invitees,
    });
    match &step.kind {
        Dispatch::Run { to } => {
            signed["kind"] = json!("run");
            if let Some(to) = to {
                if fence["route"]["botIds"] != json!([hex::encode(to)]) {
                    return None;
                }
                signed["to"] = json!(hex::encode(to));
            }
        }
        Dispatch::Receive { header } => {
            if &header["call"] != call {
                return None;
            }
            signed["kind"] = json!("receive");
            signed["header"] = header.clone();
        }
    }
    Some(signed)
}

/// `groups.wake.take {wakeId}`: `{groupId, requestId, wakeId, expires, signed, selection}` once,
/// `signed` as [`signed`] gives it.
pub(crate) async fn take(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Take = object(input)?;
    if req.wake_id.len() != 32 || hex::decode(&req.wake_id).is_err() {
        return Err(NOT_AVAILABLE);
    }
    let Some(wake) = live(&profile.db, &req.wake_id, now_ms()?)? else {
        return Err(NOT_AVAILABLE);
    };
    // A hosted Group only where this session may reach it; the wake stays.
    super::owner_ops::reachable(profile, &wake.scope)?;
    if !profile.groups.iter().any(|g| g.handle == wake.scope)
        || !runs_bot(&profile.db, &wake.scope, &wake.bot)?
    {
        revoke(&profile.db, &wake.scope, Some(&wake.request))?;
        return Err(NOT_AVAILABLE);
    }
    // Read the step again now: membership, consent or the request itself may
    // have changed since the wake.
    let step = match requests::verified_step(profile, &wake.scope, wake.request).await {
        Ok(step) => step,
        Err(failure) if retryable(failure) => return Err(failure),
        // Anything else (access_denied, not_available, a step that no longer
        // verifies) ends the wake: it fails closed, never falls back.
        Err(_) => {
            revoke(&profile.db, &wake.scope, Some(&wake.request))?;
            return Err(NOT_AVAILABLE);
        }
    };
    let now = now_ms()?;
    if step.request_id != wake.request
        || step.step != wake.step
        || step.bot != wake.bot
        || step.expires <= now
    {
        // A later step replaced this one, or the request has expired.
        revoke(&profile.db, &wake.scope, Some(&wake.request))?;
        return Err(NOT_AVAILABLE);
    }
    let Some(signed) = signed(&step, &wake.scope) else {
        revoke(&profile.db, &wake.scope, Some(&wake.request))?;
        return Err(NOT_AVAILABLE);
    };
    // The owner's tool approval for this ability and resource: for the
    // ability's current server version, unpaused, still in scope, and equal
    // to the digest last observed here. The isolated profile and
    // installation the desktop runs the tool in come from the verified
    // observation, never from the desktop source.
    let resource = step.call["resource"].as_str().unwrap_or_default();
    let ability = step.call["ability"].as_str().unwrap_or_default();
    let selection =
        match tools::for_dispatch(profile, &wake.scope, resource, wake.bot, ability).await {
            Ok(selection) => selection,
            Err(failure) if retryable(failure) => return Err(failure),
            Err(_) => {
                revoke(&profile.db, &wake.scope, Some(&wake.request))?;
                return Err(NOT_AVAILABLE);
            }
        };
    if !spend(&profile.db, &req.wake_id)? {
        return Err(NOT_AVAILABLE);
    }
    let mut out = projection(&wake.scope, &step, signed, selection);
    out["wakeId"] = json!(req.wake_id);
    Ok(out)
}

/// What `take` and `verified` both give for one verified step, built in one
/// place so they never differ: `{groupId, requestId, expires, signed,
/// selection, snapshot, confirmations}`. `take` adds its `wakeId`.
fn projection(scope: &str, step: &VerifiedStep, signed: Value, selection: Value) -> Value {
    json!({
        "groupId": scope,
        "requestId": hex::encode(step.request_id),
        // Until when the step holds (Unix ms); the worker stops by then.
        "expires": step.expires,
        "signed": signed,
        "selection": selection,
        "snapshot": {
            "state": step.state,
            "request": step.request,
            "localBot": hex::encode(step.bot),
        },
        "confirmations": step.confirmations,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Ask {
    group_id: String,
    request_id: String,
}

fn request_id(s: &str) -> Result<Id> {
    let raw = hex::decode(s).map_err(|_| crate::INVALID)?;
    raw.try_into().map_err(|_| crate::INVALID)
}

/// `groups.wake.verified {groupId, requestId}`: the step `take` would give,
/// verified now, without claiming or spending any wake. `signed` and
/// `selection` are made by the same functions as `take`'s.
pub(crate) async fn verified(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Ask = object(input)?;
    let request = request_id(&req.request_id)?;
    let scope = req.group_id;
    super::owner_ops::reachable(profile, &scope)?;
    if !profile.groups.iter().any(|g| g.handle == scope) {
        return Err(NOT_AVAILABLE);
    }
    let step = requests::verified_step(profile, &scope, request).await?;
    if step.request_id != request
        || step.expires <= now_ms()?
        || !runs_bot(&profile.db, &scope, &step.bot)?
    {
        return Err(NOT_AVAILABLE);
    }
    let signed = signed(&step, &scope).ok_or(NOT_AVAILABLE)?;
    let resource = step.call["resource"].as_str().unwrap_or_default();
    let ability = step.call["ability"].as_str().unwrap_or_default();
    let selection = tools::for_dispatch(profile, &scope, resource, step.bot, ability).await?;
    Ok(projection(&scope, &step, signed, selection))
}

const OPENS: &str = "CREATE TABLE IF NOT EXISTS group_opens (
    scope TEXT NOT NULL,
    request BLOB NOT NULL CHECK(length(request)=16),
    step BLOB NOT NULL CHECK(length(step)=32),
    PRIMARY KEY(scope, request, step)
) STRICT;";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OpenReq {
    group_id: String,
    request_id: String,
    fence: Value,
}

/// `groups.wake.open {groupId, requestId, fence}` → `{data, item}`: the
/// structured result the bot this profile's bot passed to returned, opened
/// from its sealed reply once per step (`handoff::open_result`).
pub(crate) async fn open(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: OpenReq = object(input)?;
    let request = request_id(&req.request_id)?;
    let scope = req.group_id;
    super::owner_ops::reachable(profile, &scope)?;
    if !profile.groups.iter().any(|g| g.handle == scope)
        || req.fence["group"] != scope.as_str()
        || req.fence["requestId"] != req.request_id.as_str()
    {
        return Err(NOT_AVAILABLE);
    }
    let step: [u8; 32] = req.fence["step"]
        .as_str()
        .and_then(|s| hex::decode(s).ok())
        .and_then(|b| b.try_into().ok())
        .ok_or(crate::INVALID)?;
    profile.db.execute_batch(OPENS)?;
    let spent = profile
        .db
        .query_row(
            "SELECT 1 FROM group_opens WHERE scope=? AND request=? AND step=?",
            params![scope, request, step],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if spent {
        return Err(NOT_AVAILABLE);
    }
    let result = super::handoff::open_result(profile, &scope, request, &step, &req.fence).await?;
    // Single use: the first open records it; a second gets nothing.
    let n = profile.db.execute(
        "INSERT OR IGNORE INTO group_opens VALUES(?,?,?)",
        params![scope, request, step],
    )?;
    if n == 0 {
        return Err(NOT_AVAILABLE);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000_000;
    const LATER: u64 = NOW + 60_000;
    const SCOPE: &str = "g1";
    const REQUEST: Id = [1; 16];
    const STEP: [u8; 32] = [2; 32];
    const BOT: Id = [3; 16];

    fn db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        // The columns of profile.rs's bot_keys that `runs_bot` reads.
        db.execute_batch(
            "CREATE TABLE bot_keys (
                scope TEXT NOT NULL, op_id TEXT NOT NULL, name TEXT NOT NULL,
                secret BLOB CHECK(length(secret)=32),
                bot BLOB CHECK(length(bot)=16),
                removed INTEGER NOT NULL DEFAULT 0 CHECK(removed IN (0,1)),
                PRIMARY KEY(scope,op_id)
            ) STRICT;",
        )
        .unwrap();
        db
    }

    fn wake(db: &Connection) -> String {
        record(db, SCOPE, &REQUEST, &STEP, &BOT, LATER, NOW)
            .unwrap()
            .expect("a new wake")
    }

    #[test]
    fn one_wake_per_step_even_when_delivered_again() {
        let db = db();
        let id = wake(&db);
        assert_eq!(id.len(), 32);
        assert_eq!(
            record(&db, SCOPE, &REQUEST, &STEP, &BOT, LATER, NOW).unwrap(),
            None
        );
        assert!(spend(&db, &id).unwrap());
        assert_eq!(
            record(&db, SCOPE, &REQUEST, &STEP, &BOT, LATER, NOW).unwrap(),
            None,
            "a spent step is not woken again"
        );
        let next = record(&db, SCOPE, &REQUEST, &[4; 32], &BOT, LATER, NOW).unwrap();
        assert!(next.is_some(), "a later step of the request wakes again");
    }

    #[test]
    fn an_expired_step_is_not_woken() {
        let db = db();
        assert_eq!(
            record(&db, SCOPE, &REQUEST, &STEP, &BOT, NOW, NOW).unwrap(),
            None
        );
    }

    #[test]
    fn the_event_names_ids_only_and_is_announced_once() {
        let db = db();
        let id = wake(&db);
        let events = announce(&db, NOW).unwrap();
        assert_eq!(
            events,
            vec![json!({"ev":"groups.wake","groupId":SCOPE,
                "requestId":hex::encode(REQUEST),"wakeId":id})]
        );
        assert!(announce(&db, NOW).unwrap().is_empty());
    }

    #[test]
    fn a_wake_is_live_once_and_expires_with_its_request() {
        let db = db();
        let id = wake(&db);
        let found = live(&db, &id, NOW).unwrap().expect("live");
        assert_eq!(
            (found.scope.as_str(), found.request, found.step, found.bot),
            (SCOPE, REQUEST, STEP, BOT)
        );
        assert!(spend(&db, &id).unwrap());
        assert!(!spend(&db, &id).unwrap(), "single use");
        assert!(live(&db, &id, NOW).unwrap().is_none());

        let other = record(&db, SCOPE, &[9; 16], &STEP, &BOT, LATER, NOW)
            .unwrap()
            .unwrap();
        assert!(live(&db, &other, LATER).unwrap().is_none(), "expired");
        assert!(
            announce(&db, LATER).unwrap().is_empty(),
            "an expired wake is never announced"
        );
    }

    #[test]
    fn revoked_wakes_are_gone() {
        let db = db();
        let id = wake(&db);
        revoke(&db, SCOPE, Some(&REQUEST)).unwrap();
        assert!(live(&db, &id, NOW).unwrap().is_none());
        assert!(announce(&db, NOW).unwrap().is_empty());

        let a = record(&db, SCOPE, &[5; 16], &STEP, &BOT, LATER, NOW)
            .unwrap()
            .unwrap();
        let b = record(&db, "g2", &[5; 16], &STEP, &BOT, LATER, NOW)
            .unwrap()
            .unwrap();
        revoke(&db, SCOPE, None).unwrap();
        assert!(live(&db, &a, NOW).unwrap().is_none());
        assert!(
            live(&db, &b, NOW).unwrap().is_some(),
            "other Groups keep theirs"
        );
    }

    fn verified(kind: Dispatch) -> VerifiedStep {
        let request_id = hex::encode(REQUEST);
        let call = json!({"ability":"create_event","resource":"cal",
            "input":{"start":1,"end":2,"title":"Sync","invitees":["a@x.test"]}});
        VerifiedStep {
            request_id: REQUEST,
            step: STEP,
            bot: BOT,
            expires: LATER,
            request: json!({"verified":true,"session":"group","audienceVersion":3,
                "slip":{"id":request_id,"group":SCOPE,"asker":"m1","bot":"b0",
                    "place":"p1","question":"q"},
                "steps":[{"id":"s2","previous":request_id,"kind":"steer","by":"m1"}],
                "read":[]}),
            fence: json!({"group":SCOPE,"requestId":request_id,"step":"s2",
                "audienceVersion":3,"sourceVersion":"v1","rightsVersion":"r1",
                "route":{"do":"go","place":"p1","readers":["m1"],"botIds":[hex::encode([8u8;16])]}}),
            call,
            kind,
            state: json!({"current":true}),
            confirmations: json!([]),
        }
    }

    #[test]
    fn take_and_verified_give_the_same_projection() {
        let selection = json!({"resourceId":"cal","digest":"d","isolatedProfileId":"p",
            "installationId":"i"});
        for kind in [
            Dispatch::Run { to: Some([8; 16]) },
            Dispatch::Receive {
                header: json!({"steps":[],"item":{},"content":"c","call":
                    {"ability":"create_event","resource":"cal","input":{"start":1,"end":2,
                    "title":"Sync","invitees":["a@x.test"]}}}),
            },
        ] {
            let step = verified(kind);
            let signed = signed(&step, SCOPE).expect("binds");
            let mut taken = projection(SCOPE, &step, signed.clone(), selection.clone());
            taken["wakeId"] = json!("w");
            let looked = projection(SCOPE, &step, signed, selection.clone());
            let mut without = taken.clone();
            without.as_object_mut().unwrap().remove("wakeId");
            assert_eq!(without, looked);
            assert_eq!(
                serde_json::to_string(&taken["signed"]).unwrap(),
                serde_json::to_string(&looked["signed"]).unwrap()
            );
            assert_eq!(looked["expires"], LATER);
            assert_eq!(looked["snapshot"]["localBot"], hex::encode(BOT));
        }
    }

    #[test]
    fn signed_dispatch_has_the_desktop_shape() {
        let step = verified(Dispatch::Run { to: Some([8; 16]) });
        let signed = signed(&step, SCOPE).expect("binds");
        assert_eq!(signed["localBot"], hex::encode(BOT));
        assert_eq!(signed["kind"], "run");
        assert_eq!(signed["to"], hex::encode([8u8; 16]));
        assert_eq!(signed["invitees"], json!(["a@x.test"]));
        assert_eq!(signed["request"], step.request);
        assert_eq!(signed["fence"], step.fence);
        assert_eq!(signed["call"], step.call);
        assert!(signed.get("profileId").is_none());
        assert!(signed.get("isolatedProfileId").is_none());

        let mut free = verified(Dispatch::Run { to: None });
        free.call = json!({"ability":"free_busy","resource":"cal","input":{"start":1,"end":2}});
        let signed = super::signed(&free, SCOPE).expect("binds");
        assert_eq!(signed["invitees"], json!([]));
        assert!(signed.get("to").is_none());

        let call = step.call.clone();
        let header = json!({"steps":[],"call":call,"item":{},"content":"c"});
        let receive = super::signed(
            &verified(Dispatch::Receive {
                header: header.clone(),
            }),
            SCOPE,
        )
        .expect("binds");
        assert_eq!(receive["kind"], "receive");
        assert_eq!(receive["header"], header);
    }

    #[test]
    fn unbound_dispatches_are_refused() {
        let ok = verified(Dispatch::Run { to: None });
        assert!(signed(&ok, SCOPE).is_some());
        assert!(signed(&ok, "g2").is_none(), "another Group");
        fn refuse(edit: impl Fn(&mut VerifiedStep)) -> bool {
            let mut step = verified(Dispatch::Run { to: None });
            edit(&mut step);
            signed(&step, SCOPE).is_none()
        }
        assert!(refuse(|s| s.request["verified"] = json!(false)));
        assert!(refuse(|s| s.request["session"] = json!("draft")));
        assert!(refuse(|s| s.request_id = [9; 16]));
        assert!(
            refuse(|s| s.fence["step"] = json!("s1")),
            "not the last step"
        );
        assert!(refuse(|s| s.fence["audienceVersion"] = json!(4)));
        assert!(refuse(|s| s.fence["route"]["do"] = json!("hold")));
        assert!(refuse(|s| s.fence["route"]["place"] = json!("p2")));
        assert!(refuse(|s| s.call["ability"] = json!("send_mail")));
        assert!(
            refuse(|s| s.kind = Dispatch::Run { to: Some([7; 16]) }),
            "to is not the route"
        );
        assert!(refuse(|s| s.kind = Dispatch::Receive {
            header: json!({"call":{"ability":"free_busy"}})
        }));
    }

    #[test]
    fn only_bots_this_profile_runs() {
        let db = db();
        assert!(!runs_bot(&db, SCOPE, &BOT).unwrap());
        db.execute(
            "INSERT INTO bot_keys (scope,op_id,name,secret,bot) VALUES (?,?,?,?,?)",
            params![SCOPE, "op", "bot", [7u8; 32], BOT],
        )
        .unwrap();
        assert!(runs_bot(&db, SCOPE, &BOT).unwrap());
        assert!(!runs_bot(&db, "g2", &BOT).unwrap());
        db.execute("UPDATE bot_keys SET removed=1, secret=NULL", [])
            .unwrap();
        assert!(!runs_bot(&db, SCOPE, &BOT).unwrap());
    }
}
