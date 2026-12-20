use super::{connect, fixed, object, Profile};
use crate::{Failure, Result, FULL, INVALID, STORAGE};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_core::{
    wire::{MAX_MENTIONS, MESSAGE},
    Id,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SendText {
    group_id: String,
    channel_id: String,
    client_message_id: String,
    text: String,
    mentions: Vec<String>,
}

fn parse_mentions(raw: &[String]) -> Result<Vec<Id>> {
    if raw.len() > MAX_MENTIONS {
        return Err(INVALID);
    }
    let mut ids = Vec::with_capacity(raw.len());
    for entry in raw {
        ids.push(fixed::<16>(entry)?);
    }
    ids.sort_unstable();
    if ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(INVALID);
    }
    Ok(ids)
}

pub(super) async fn send(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: SendText = object(input)?;
    let channel: Id = fixed(&req.channel_id)?;
    let token = &req.client_message_id;
    if !(1..=128).contains(&token.len())
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_:.".contains(&b))
        || req.text.trim().is_empty()
    {
        return Err(INVALID);
    }
    if req.text.len() > MESSAGE {
        return Err(FULL);
    }
    let mentions = parse_mentions(&req.mentions)?;

    let mut client = connect(&profile.endpoint, &profile.groups, &req.group_id).await?;
    client.channel_info(channel).await?;
    // The profile holds the exclusive DB lock. Never span a network await
    // with a transaction, and never transmit before the insert has committed.
    let prior = profile
        .db
        .query_row(
            "SELECT channel,record FROM drafts WHERE scope=? AND client_id=?",
            params![req.group_id, token],
            |row| Ok((row.get::<_, Id>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?;
    let draft = if let Some((original, record)) = prior {
        if original != channel {
            client.channel_info(original).await?;
            return Err(Failure("id_conflict"));
        }
        let draft = client
            .restore_draft(&record, channel, &req.text)
            .map_err(|e| match e {
                spaces_client::Error::Invalid => STORAGE,
                other => other.into(),
            })?;
        if draft.mentions() != mentions.as_slice() {
            return Err(Failure("id_conflict"));
        }
        draft
    } else {
        let draft = client.prepare_mentioning(channel, &req.text, mentions)?;
        let inserted = profile.db.execute(
            "INSERT INTO drafts(scope,client_id,channel,record)
             SELECT ?,?,?,? WHERE (SELECT count(*) FROM drafts)<4096",
            params![req.group_id, token, channel, draft.record()],
        )?;
        if inserted != 1 {
            return Err(FULL);
        }
        draft
    };

    // Even acknowledged records go back through the current server grant.
    let ack = client.transmit(&draft).await?.acknowledge().await?;
    let seq = i64::try_from(ack.seq).map_err(|_| STORAGE)?;
    if profile.db.execute(
        "UPDATE drafts SET seq=?1 WHERE scope=?2 AND client_id=?3
         AND (seq IS NULL OR seq=?1)",
        params![seq, req.group_id, token],
    )? != 1
    {
        return Err(STORAGE);
    }
    Ok(json!({
        "groupId":req.group_id, "channelId":req.channel_id, "clientMessageId":token,
        "messageId":hex::encode(ack.id), "sequence":ack.seq.to_string()
    }))
}
