//! `groups.owner.access`: who may read a bot's receipts, from verified
//! native state (desktop `receipts/index.ts` `ReceiptAccess`). Draft, not
//! registered as an operation, not in `PERMISSION_METHODS`.
//!
//! The desktop reader pairs this with `groups.owner.receipts`, which does
//! not exist natively: nothing writes receipts yet, and their owner-stream
//! entry format is open for architecture review. Until both exist the
//! method is not offered.
//!
//! - `viewer` is the authenticated reader's stay, never input.
//! - `groupOwnerSince` and `botOwnerSince` are where the current
//!   memberships of the Group owner and the bot's owner started in the
//!   confirmed log ([`super::policy_source::tenures`]). The log does not
//!   record a bot's registration; a bot's owner can't change and departure
//!   ends the bot, so the owner's membership start is the earliest position
//!   their tenure as its owner can have. Unknown: `cannot_check`.
//! - `epoch` changes with the profile, device, reader, either tenure and
//!   either owner, so a cursor taken before any of them changed is refused.
use super::policy::{outward, state, token, Access, PolicySource, PolicyState};
use crate::{Failure, Result, INVALID};
use serde::Deserialize;
use serde_json::{json, Value as Json};
use sha2::{Digest, Sha256};

const CANNOT_CHECK: Failure = Failure("cannot_check");
const NOT_AVAILABLE: Failure = Failure("not_available");

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Query {
    profile_id: String,
    group_id: String,
    bot_id: String,
}

fn since(access: &Access, stay: &str) -> Result<u64> {
    access.since.get(stay).copied().ok_or(CANNOT_CHECK)
}

/// The desktop `ReceiptAccess` for one bot, or why not.
pub fn project(profile: &str, bot: &str, state: &PolicyState, access: &Access) -> Result<Json> {
    let viewer = access.reader.stay.as_str();
    if !state.current || state.group != access.group || !token(&access.device) {
        return Err(CANNOT_CHECK);
    }
    let me = state.members.iter().filter(|m| m.stay == viewer).count();
    if me != 1 {
        return Err(CANNOT_CHECK);
    }
    let found = state
        .bots
        .iter()
        .find(|b| b.id == bot)
        .ok_or(NOT_AVAILABLE)?;
    let owner = found.owner.as_deref();
    if owner != Some(viewer) && state.group_owner != viewer {
        return Err(NOT_AVAILABLE);
    }
    let viewer_since = since(access, viewer)?;
    let group_owner_since = since(access, &state.group_owner)?;
    let bot_owner_since = owner.map(|o| since(access, o)).transpose()?;
    let mut h = Sha256::new().chain_update(b"mousse receipt epoch v1");
    for part in [
        profile,
        &access.device,
        viewer,
        &state.group_owner,
        owner.unwrap_or(""),
    ] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    for n in [Some(viewer_since), Some(group_owner_since), bot_owner_since] {
        h.update(n.map_or([0xff; 9], |n| {
            let mut b = [0; 9];
            b[1..].copy_from_slice(&n.to_be_bytes());
            b
        }));
    }
    Ok(json!({
        "profileId": profile,
        "viewer": viewer,
        "epoch": hex::encode(h.finalize()),
        "state": state,
        "groupOwnerSince": group_owner_since,
        "botOwnerSince": bot_owner_since,
    }))
}

/// `groups.owner.access` (desktop `OwnerRuntime` call `access`).
pub async fn owner_access<S: PolicySource>(s: &mut S, input: &str) -> Result<Json> {
    let q: Query = crate::object(input)?;
    if ![&q.profile_id, &q.group_id, &q.bot_id]
        .iter()
        .all(|t| token(t))
    {
        return Err(INVALID);
    }
    outward(
        async {
            let (state, access) = state(s, &q.group_id).await?;
            project(&q.profile_id, &q.bot_id, &state, &access)
        }
        .await,
    )
}
