//! An application belongs to one journaled device and invitation. The parent
//! can supply a Plus pass but only the node can confirm admission of the key.
use super::{pending_result, row, save_pending, set_state, Profile, Row, UNCERTAIN, UNKNOWN};
use crate::{
    profile::{hosted_binding_signer, pinned, Supplied, MARGIN_MS, PASS_REQUIRED},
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

/// A moderator can remove a guest while the profile is offline. A new
/// invitation may replace that enrollment, never a creation or private key.
pub(super) fn check_destination(profile: &Profile, group: Id, invite: Id) -> Result<()> {
    if let Some(b) = profile.groups.iter().find(|b| b.group == group) {
        if !b.hosted.as_ref().is_some_and(|h| h.joined)
            || profile.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM joins WHERE destination='managed'
             AND grp=? AND invite=? AND state='joined')",
                params![group, invite],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Err(Failure("existing"));
        }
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
    Ok((r.key.public_key(profile)?, invite))
}

fn need(profile: &mut Profile, op: &str, r: &Row) -> Result<Value> {
    let open = r.state == "approved";
    let mut event = json!({"ev":"pass.needed","joinOpId":op,"spaceId":hex::encode(r.group),
        "devicePublicKey":hex::encode(r.key.public_key(profile)?.as_bytes()),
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
        let device = r.key.open_signer(profile)?;
        let result = s
            .endpoint
            .join_managed_with_signer(&*device, r.group, r.invite, &r.display, s.pass)
            .await;
        let pending = match result {
            Err(spaces_client::Error::Denied) if r.started != 0 => return Err(UNCERTAIN),
            other => other?,
        };
        return save_pending(profile, op, &mut r, device.public_key(), pending);
    };
    let device = r.key.open_signer(profile)?;
    let cancelling = matches!(action, Action::Cancel);
    let outcome = if cancelling {
        s.endpoint
            .cancel_pending_managed_with_signer(&*device, r.group, id, s.pass)
            .await?
    } else {
        s.endpoint
            .pending_status_managed_with_signer(&*device, r.group, id, s.pass)
            .await?
    };
    match outcome {
        PendingState::Approved => {
            set_state(profile, op, "approved")?;
            r.state = "approved".into();
            need(profile, op, &r)
        }
        PendingState::Pending => pending_result(op, &r, device.public_key()),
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
    let device = r.key.open_signer(profile)?;
    let public = device.public_key();
    let (handle, directory) = if let Some(s) = supplied {
        check_destination(profile, r.group, r.invite)?;
        // Departed devices can authenticate to read a receipt, but only
        // an active member can read the directory on that same session.
        let mut client = s
            .endpoint
            .open_managed_signer(&*device, r.group, s.pass.clone())
            .await?;
        let directory = client.group_directory().await?;
        let binding = hosted_binding_signer(
            profile.profile_id,
            r.group,
            device,
            &profile.plus_issuers,
            true,
        );
        if profile.groups.iter().any(|g| g.handle == binding.handle) {
            return Err(Failure("existing"));
        }
        let handle = binding.handle.clone();
        binding.hosted.as_ref().ok_or(STORAGE)?.supply(s)?;
        // Keep the prior guest key until the new enrollment is durable.
        let tx = profile.db.transaction()?;
        tx.execute(
            "UPDATE joins SET state='closed' WHERE destination='managed' AND grp=? AND state='joined'",
            [r.group],
        )?;
        tx.execute("UPDATE joins SET state='joined' WHERE op_id=?", [op])?;
        tx.commit()?;
        profile.groups.retain(|g| g.group != r.group);
        profile.groups.push(binding);
        profile.sort();
        (handle, directory)
    } else {
        let b = profile
            .groups
            .iter()
            .find(|b| b.group == r.group && b.hosted.is_some() && b.public == public)
            .ok_or(DENIED)?;
        let mut client =
            crate::groups::connect(&profile.endpoint, &profile.groups, &b.handle).await?;
        (b.handle.clone(), client.group_directory().await?)
    };
    let mut result = json!({"operationId":op,"state":"joined","groupId":handle,"memberId":hex::encode(directory.my_member_id)});
    if let Some(general) = directory.channels.iter().find(|c| c.is_general) {
        result["channelId"] = json!(hex::encode(general.id));
    }
    Ok(result)
}
