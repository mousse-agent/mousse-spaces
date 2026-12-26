use super::{connect, fixed, journal, object, Profile};
use crate::{Failure, Result, FULL, INVALID, STORAGE};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_client::Outline;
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
    client.channel_state(channel).await?;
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
            client.channel_state(original).await?;
            return Err(Failure("id_conflict"));
        }
        let outline = Outline::decode(&record).map_err(|_| STORAGE)?;
        if outline.mentions != mentions {
            return Err(Failure("id_conflict"));
        }
        client.rebuild_draft(outline, channel, &req.text)?
    } else {
        let draft = client.prepare_mentioning(channel, &req.text, mentions)?;
        {
            let tx = profile.db.transaction()?;
            journal::trim_drafts(&tx)?;
            tx.execute(
                "INSERT INTO drafts(scope,client_id,channel,record) VALUES(?,?,?,?)",
                params![req.group_id, token, channel, draft.outline().encode()],
            )?;
            tx.commit()?;
        }
        draft
    };

    // Even acknowledged records go back through the current server grant.
    let ack = client.transmit(&draft).await?.acknowledge().await?;
    let seq = i64::try_from(ack.seq).map_err(|_| STORAGE)?;
    if profile.db.execute(
        concat!(
            "UPDATE drafts SET seq=?1,",
            journal::newest!("drafts"),
            " WHERE scope=?2 AND client_id=?3 AND (seq IS NULL OR seq=?1)"
        ),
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
