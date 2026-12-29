//! `groups.reactions` and `groups.react`: emoji reactions on Group channel
//! messages (`docs/groups-files-reactions.md`). Offered only where the
//! Group's server echoed `reactions-v1`; elsewhere both answer
//! `update_required`. Private conversations get no reactions in this version.
use super::{connect, fixed, object, Profile};
use crate::{Result, INVALID};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use spaces_core::wire::reactions::{valid_emoji, Entry, MAX_IDS};
use spaces_core::Id;

/// Listed in `groups.features` together, and only together.
pub(super) const METHODS: [&str; 2] = ["groups.reactions", "groups.react"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Read {
    group_id: String,
    channel_id: String,
    message_ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct React {
    group_id: String,
    channel_id: String,
    message_id: String,
    /// Present, and `null` to remove.
    #[serde(deserialize_with = "nullable")]
    emoji: Option<String>,
}

fn nullable<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    Option::deserialize(d)
}

/// 1 to 64 message IDs, none twice.
fn message_ids(raw: &[String]) -> Result<Vec<Id>> {
    if raw.is_empty() || raw.len() > MAX_IDS {
        return Err(INVALID);
    }
    let ids = raw
        .iter()
        .map(|m| fixed::<16>(m))
        .collect::<Result<Vec<Id>>>()?;
    let mut seen = std::collections::HashSet::with_capacity(ids.len());
    if !ids.iter().all(|id| seen.insert(*id)) {
        return Err(INVALID);
    }
    Ok(ids)
}

fn reactions_json(entry: &Entry) -> Value {
    let reactions: Vec<Value> = entry
        .reactions
        .iter()
        .map(|(emoji, members)| {
            json!({"emoji":emoji,"memberIds":members.iter().map(hex::encode).collect::<Vec<_>>()})
        })
        .collect();
    Value::Array(reactions)
}

pub(super) async fn read(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Read = object(input)?;
    let channel = fixed::<16>(&req.channel_id)?;
    let ids = message_ids(&req.message_ids)?;
    let mut client = connect(&profile.groups, &req.group_id).await?;
    let entries = client.reactions(channel, &ids).await?;
    let messages: Vec<Value> = entries
        .iter()
        .map(|e| {
            json!({
                "messageId":hex::encode(e.message),
                "version":e.version.to_string(),
                "reactions":reactions_json(e),
            })
        })
        .collect();
    Ok(json!({"groupId":req.group_id,"channelId":req.channel_id,"messages":messages}))
}

pub(super) async fn react(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: React = object(input)?;
    let channel = fixed::<16>(&req.channel_id)?;
    let message = fixed::<16>(&req.message_id)?;
    if req.emoji.as_deref().is_some_and(|e| !valid_emoji(e)) {
        return Err(INVALID);
    }
    let mut client = connect(&profile.groups, &req.group_id).await?;
    let entry = client.react(channel, message, req.emoji.as_deref()).await?;
    Ok(json!({
        "groupId":req.group_id,
        "channelId":req.channel_id,
        "messageId":hex::encode(entry.message),
        "version":entry.version.to_string(),
        "reactions":reactions_json(&entry),
    }))
}

/// Whether this Group's session offers reactions, for `groups.features`.
pub(super) fn offered<K: spaces_core::wire::SpaceSigner + ?Sized>(
    client: &spaces_client::Client<'_, K>,
) -> bool {
    client.supports_reactions()
}
