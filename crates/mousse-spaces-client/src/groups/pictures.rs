//! Pictures of people (`spaces_core::wire::pictures`). `groups.info` names
//! them; the bytes only pass through here, and the host keeps them.
use super::{
    commands::{self, Beside},
    connect, counter, files, fixed, object, Profile,
};
use crate::{Result, FULL, INVALID};
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_core::wire::{
    pictures::{self, Picture},
    Action,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Read {
    group_id: String,
    member_id: String,
    picture: String,
}

/// `groups.picture.read`: the bytes of the picture a member's row names.
pub(super) async fn read(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Read = object(input)?;
    let (member, picture) = (fixed(&req.member_id)?, fixed(&req.picture)?);
    let mut client = connect(&profile.groups, &req.group_id).await?;
    let raw = client.picture(member, picture).await?;
    Ok(
        json!({"groupId":req.group_id,"memberId":req.member_id,"picture":req.picture,
        "data":files::encode(&raw)}),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Set {
    group_id: String,
    op_id: String,
    expected_revision: String,
    /// Named in any case: only `null` takes the picture away.
    #[serde(deserialize_with = "Option::deserialize")]
    picture: Option<New>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct New {
    data: String,
    #[serde(default, deserialize_with = "super::present")]
    follows: Option<String>,
}

/// `groups.picture.set`: put in this member's own picture, or take it away.
pub(super) async fn set(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Set = object(input)?;
    if !commands::token(&req.op_id) {
        return Err(INVALID);
    }
    let expected = counter(&req.expected_revision)?;
    let new = match req.picture {
        None => None,
        Some(new) => {
            let raw = files::decode(&new.data).ok_or(INVALID)?;
            if raw.len() > pictures::BYTES {
                return Err(FULL);
            }
            if !pictures::takes(&raw) {
                return Err(INVALID);
            }
            let picture = Picture {
                fingerprint: pictures::fingerprint(&raw),
                follows: new.follows.as_deref().map(fixed).transpose()?,
            };
            Some((picture, raw))
        }
    };
    let (picture, raw) = new.unzip();
    let request = json!({"kind":"picture.set","expectedRevision":req.expected_revision,
        "picture":picture.map(|p| hex::encode(p.fingerprint)),
        "follows":picture.and_then(|p| p.follows).map(hex::encode)});
    let receipt = commands::execute_with(
        &mut profile.db,
        &profile.groups,
        &req.group_id,
        &req.op_id,
        &request.to_string(),
        Some(expected),
        Some(Action::SetPicture(picture)),
        raw.map(Beside::Picture),
    )
    .await?;
    commands::output(profile, &req.group_id, &request, &receipt)
}
