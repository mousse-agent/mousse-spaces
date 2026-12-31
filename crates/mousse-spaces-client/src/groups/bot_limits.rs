//! `groups.bots.limits.read` and `groups.bots.limits.set`: which bots each
//! of this member's bots may start by mentioning them in a reply
//! (`bot-limits-v1`). The server keeps one limit per calling bot and only
//! takes away: a bot without one starts bots as before. Offered only where
//! the Group's server echoed the feature; elsewhere both answer
//! `unsupported`, and the caller goes on as before.
use super::{commands, connect, connect_anew, counter, fixed, object, Profile};
use crate::{profile::Binding, Failure, Result, FULL, INVALID};
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_client::Client;
use spaces_core::{
    rights::{normalize_limits, BotLimit},
    wire::Action,
};

const UNSUPPORTED: Failure = Failure("unsupported");
/// The journal's request kind.
pub(super) const KIND: &str = "bots.limits.set";

/// Listed in `groups.features` together, and only where the server keeps
/// bot limits.
pub(super) const METHODS: [&str; 2] = ["groups.bots.limits.read", "groups.bots.limits.set"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Read {
    group_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Limit {
    bot_id: String,
    may_ask: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Set {
    group_id: String,
    op_id: String,
    expected_version: String,
    bots: Vec<Limit>,
}

fn shown(limits: &[BotLimit]) -> Value {
    limits
        .iter()
        .map(|l| {
            json!({"botId":hex::encode(l.bot),
                "mayAsk":l.may_ask.iter().map(hex::encode).collect::<Vec<_>>()})
        })
        .collect()
}

pub(super) fn answer(scope: &str, version: u64) -> Value {
    json!({"groupId":scope,"version":version.to_string()})
}

/// `groups.bots.limits.read`: `{groupId, version, bots: [{botId, mayAsk}]}`,
/// this member's own bots only.
pub(super) async fn read(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Read = object(input)?;
    let mut client = connect(&profile.groups, &req.group_id).await?;
    if !client.supports_bot_limits() {
        return Err(UNSUPPORTED);
    }
    let read = client.bot_limits().await?;
    Ok(
        json!({"groupId":req.group_id,"version":read.version.to_string(),
        "bots":shown(&read.limits)}),
    )
}

/// The limits asked for, as the server keeps them: sorted, repeats in a
/// `mayAsk` folded and a bot naming itself dropped. A bot named twice is
/// `invalid_request`, more than 64 bots per set (limits, not IDs) `limit`.
/// One bot's list has no count of its own, but the whole set must fit one
/// signed command of 16 KiB (about 900 IDs in total), else `limit` before
/// it is journaled. There is no cap per owner. The server refuses an ID
/// that was never a bot of the Group.
fn limits(bots: &[Limit]) -> Result<Vec<BotLimit>> {
    let mut limits = bots
        .iter()
        .map(|b| {
            Ok(BotLimit {
                bot: fixed(&b.bot_id)?,
                may_ask: b
                    .may_ask
                    .iter()
                    .map(|id| fixed(id))
                    .collect::<Result<_>>()?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    normalize_limits(&mut limits).map_err(|e| match e {
        spaces_core::Error::Limit => FULL,
        _ => INVALID,
    })?;
    Ok(limits)
}

/// The limits version a journaled set answered, read from the server's
/// receipt without running it.
pub(super) async fn status_of(
    client: &mut Client<'_, Binding>,
    record: &[u8],
) -> Result<spaces_client::Result<u64>> {
    let saved = commands::restore(client, record)?;
    Ok(client.bot_limits_status(&saved).await)
}

/// `groups.bots.limits.set`: replace the limits of the bots it names at
/// `expectedVersion`. Journaled under `opId` before it is sent: the same
/// `opId` and input answer as the first time, other input is `id_conflict`.
pub(super) async fn set(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Set = object(input)?;
    if !commands::token(&req.op_id) {
        return Err(INVALID);
    }
    let expected = counter(&req.expected_version)?;
    let limits = limits(&req.bots)?;
    let scope = req.group_id.as_str();
    let op = req.op_id.as_str();
    let request = json!({"kind":KIND,"expectedVersion":req.expected_version,
        "bots":shown(&limits)})
    .to_string();
    if let Some((record, _)) = commands::journaled(&profile.db, scope, op, &request)? {
        let mut client = connect_anew(&profile.groups, scope).await?;
        match status_of(&mut client, &record).await? {
            Ok(version) => return Ok(answer(scope, version)),
            // No receipt yet. Only once its signature has expired and this
            // member is still here is it known never to commit; then it is
            // signed again below. Until then the outcome is unknown.
            Err(spaces_client::Error::Denied) => {
                drop(client);
                if !commands::proven_absent(&mut profile.db, &profile.groups, scope, op).await? {
                    return Err(Failure("uncertain"));
                }
                commands::forget_refused(&mut profile.db, scope, op)?;
            }
            Err(other) => return Err(other.into()),
        }
    }
    let mut client = connect(&profile.groups, scope).await?;
    if !client.supports_bot_limits() {
        return Err(UNSUPPORTED);
    }
    // Signed at this session's revision: a set does not change it.
    let current = client.revision().await?;
    let action = Action::SetBotLimits { expected, limits };
    let prepared = client.prepare_command_at(spaces_client::random()?, current, action)?;
    commands::journal(
        &mut profile.db,
        scope,
        op,
        &request,
        &prepared,
        expected,
        None,
    )?;
    use spaces_client::Error::{Denied, Limit, Request, Stale};
    match client.set_bot_limits(&prepared).await {
        Ok(version) => Ok(answer(scope, version)),
        // Refused outright: nothing ran, so the same opId may sign afresh.
        Err(e @ (Stale | Limit | Denied | Request)) => {
            commands::forget_refused(&mut profile.db, scope, op)?;
            Err(e.into())
        }
        Err(other) => Err(other.into()),
    }
}
