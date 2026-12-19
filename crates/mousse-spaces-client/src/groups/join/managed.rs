//! An application belongs to one journaled device and invitation. The parent
//! can supply a Plus pass but only the node can confirm admission of the key.
use super::{key, pending_result, row, save_pending, set_state, Profile, Row, UNCERTAIN, UNKNOWN};
use crate::{
    profile::{enroll_hosted, pinned, Supplied, MARGIN_MS, PASS_REQUIRED},
    Failure, Id, PublicKey, Result, DENIED, STORAGE,
};
use rusqlite::params;
use serde_json::{json, Value};
use spaces_client::PendingState;

pub(super) enum Action {
    Apply,
    Status,
    Cancel,
}

pub(super) fn available(profile: &Profile) -> Result<()> {
    if !profile.hosted_visible || !profile.has_plus_issuers() {
        return Err(Failure("unsupported"));
    }
    Ok(())
}

/// A join pass must match the actual invitation. If Plus already sees
/// membership, an open pass can prove approval after a lost reply.
pub(in crate::groups) fn applicant(
    profile: &Profile,
    op: &str,
    space: Id,
    purpose: &str,
) -> Result<(PublicKey, Option<Id>)> {
    let (_, r) = row(profile, op)?.ok_or(UNKNOWN)?;
    if r.destination != "managed" || r.group != space {
        return Err(DENIED);
    }
    let invite = match (purpose, r.state.as_str()) {
        ("join", "new" | "pending") => Some(r.invite),
        ("open", "new" | "pending" | "approved") if r.started != 0 => None,
        _ => return Err(DENIED),
    };
    Ok((key(&r)?.public_key(), invite))
}

fn need(profile: &mut Profile, op: &str, r: &Row) -> Result<Value> {
    let open = r.state == "approved";
    let mut event = json!({"ev":"pass.needed","joinOpId":op,"spaceId":hex::encode(r.group),
        "devicePublicKey":hex::encode(key(r)?.public_key().as_bytes()),
        "purpose":if open {"open"} else {"join"}});
    if !open {
        event["inviteId"] = json!(hex::encode(r.invite));
    }
    profile.join_need = Some(event);
    Err(PASS_REQUIRED)
}

fn cancel(profile: &mut Profile, op: &str) -> Result<Value> {
    profile.joining.remove(op);
    set_state(profile, op, "cancelled")?;
    Ok(json!({"operationId":op,"state":"cancelled"}))
}

pub(super) async fn resume(
    profile: &mut Profile,
    op: &str,
    mut r: Row,
    action: Action,
) -> Result<Value> {
    match r.state.as_str() {
        "cancelled" => return Ok(json!({"operationId":op,"state":"cancelled"})),
        "closed" => return Ok(json!({"operationId":op,"state":"failed","errorCode":"closed"})),
        "joined" => return open(profile, op, &r, None).await,
        "new" if r.started == 0 && matches!(action, Action::Cancel) => return cancel(profile, op),
        "new" if r.started == 0 && matches!(action, Action::Status) => {
            return Ok(json!({"operationId":op,"state":"retry"}))
        }
        "new" | "pending" | "approved" => {}
        _ => return Err(STORAGE),
    }
    let now = spaces_client::now()?;
    let Some((s, opening)) = profile.joining.remove(op).filter(|(s, _)| {
        s.expires > now.saturating_add(MARGIN_MS) && pinned(&profile.plus_issuers, &s.issuer)
    }) else {
        return need(profile, op, &r);
    };
    if opening {
        return open(profile, op, &r, Some(s)).await;
    }
    let device = key(&r)?;
    let Some(id) = r.pending else {
        // With no receipt there is no pending ID to query. Only explicit
        // application can replay the identical request. Status and cancel
        // never create a request or pretend a lost one was withdrawn.
        match action {
            Action::Cancel => return Err(UNCERTAIN),
            Action::Status => return Ok(json!({"operationId":op,"state":"replay"})),
            Action::Apply => {}
        }
        profile.db.execute(
            "UPDATE joins SET started=? WHERE op_id=?",
            params![now as i64, op],
        )?;
        let result = s
            .endpoint
            .join_managed(&device, r.group, r.invite, &r.display, s.pass)
            .await;
        let pending = match result {
            Err(spaces_client::Error::Denied) if r.started != 0 => return Err(UNCERTAIN),
            other => other?,
        };
        return save_pending(profile, op, &mut r, &device, pending);
    };
    let cancelling = matches!(action, Action::Cancel);
    let outcome = if cancelling {
        s.endpoint
            .cancel_pending_managed(&device, r.group, id, s.pass)
            .await?
    } else {
        s.endpoint
            .pending_status_managed(&device, r.group, id, s.pass)
            .await?
    };
    match outcome {
        PendingState::Approved => {
            set_state(profile, op, "approved")?;
            r.state = "approved".into();
            need(profile, op, &r)
        }
        PendingState::Pending => pending_result(op, &r, &device),
        PendingState::Closed if cancelling => cancel(profile, op),
        PendingState::Closed => {
            set_state(profile, op, "closed")?;
            Ok(json!({"operationId":op,"state":"failed","errorCode":"closed"}))
        }
    }
}

async fn open(
    profile: &mut Profile,
    op: &str,
    r: &Row,
    supplied: Option<Supplied>,
) -> Result<Value> {
    let device = key(r)?;
    if let Some(s) = supplied {
        if profile.groups.iter().any(|g| g.group == r.group) {
            return Err(Failure("existing"));
        }
        // The issuer may know about a different device. Require the node
        // to accept this exact key before recording a durable binding.
        s.endpoint
            .open_managed(&device, r.group, s.pass.clone())
            .await?;
        enroll_hosted(
            &mut profile.groups,
            profile.profile_id,
            r.group,
            &r.secret,
            &profile.plus_issuers,
            true,
        )?;
        if let Err(e) = set_state(profile, op, "joined") {
            profile.groups.retain(|g| g.group != r.group);
            return Err(e);
        }
        profile.sort();
        let b = profile
            .groups
            .iter()
            .find(|b| b.group == r.group)
            .ok_or(STORAGE)?;
        b.hosted.as_ref().ok_or(STORAGE)?.supply(s)?;
    }
    let b = profile
        .groups
        .iter()
        .find(|b| b.group == r.group && b.hosted.is_some() && b.public == device.public_key())
        .ok_or(DENIED)?;
    let mut client = crate::groups::login(&profile.endpoint, b).await??;
    let directory = client.group_directory().await?;
    let mut result = json!({"operationId":op,"state":"joined","groupId":b.handle,"memberId":hex::encode(client.member())});
    if let Some(general) = directory.channels.iter().find(|c| c.is_general) {
        result["channelId"] = json!(hex::encode(general.id));
    }
    Ok(result)
}
