use super::{connect, fixed, object, Binding, Profile};
use crate::{Failure, Result, FULL, INVALID, STORAGE};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_client::{Client, Outline, Row};
use spaces_core::{
    wire::{MAX_MENTIONS, MESSAGE},
    Id,
};
use std::collections::{HashMap, HashSet};

/// The most sends one page is checked for.
const CANDIDATES: usize = 64;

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

fn is_token(token: &str) -> bool {
    (1..=128).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_:.".contains(&b))
}

/// Refuse a request for matches before anything is contacted. Version 1 never
/// had the field, so there it stays an unknown one.
pub(super) fn check(profile: &Profile, asked: Option<&[String]>) -> Result<()> {
    let Some(tokens) = asked else {
        return Ok(());
    };
    let mut seen = HashSet::new();
    if profile.floorless
        || tokens.len() > CANDIDATES
        || !tokens.iter().all(|t| is_token(t) && seen.insert(t))
    {
        return Err(INVALID);
    }
    Ok(())
}

/// Which rows of a page are sends of this device, by sequence, among the
/// client message IDs the caller asks about. Reads only. The page must come
/// from `client`, so its server allowed this read just now.
///
/// A row is named only when it is the one message saved under that ID. A
/// record that is damaged, contradicts its receipt or shares its message with
/// another one names nothing: the send then stays as uncertain as it was.
pub(super) fn sent<'t>(
    db: &Connection,
    client: &Client<'_, Binding>,
    scope: &str,
    channel: Id,
    asked: Option<&'t [String]>,
    rows: &[Row],
) -> Result<HashMap<u64, &'t str>> {
    let mut found = HashMap::new();
    let Some(tokens) = asked else {
        return Ok(found);
    };
    let mut claims: HashMap<Id, usize> = HashMap::new();
    let mut saved =
        db.prepare("SELECT record,seq FROM drafts WHERE scope=? AND client_id=? AND channel=?")?;
    for token in tokens {
        let draft = saved
            .query_row(params![scope, token, channel], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Option<i64>>(1)?))
            })
            .optional()?;
        let Some((record, receipt)) = draft else {
            continue;
        };
        let Ok(outline) = Outline::decode(&record) else {
            continue;
        };
        for row in rows.iter().filter(|row| client.is_outlined(&outline, row)) {
            *claims.entry(row.message.id).or_default() += 1;
            if receipt.is_none_or(|seq| u64::try_from(seq) == Ok(row.seq)) {
                found.insert(row.seq, token.as_str());
            }
        }
    }
    let contested = |row: &Row| claims.get(&row.message.id).is_some_and(|n| *n > 1);
    for row in rows.iter().filter(|row| contested(row)) {
        found.remove(&row.seq);
    }
    Ok(found)
}

pub(super) async fn send(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: SendText = object(input)?;
    let channel: Id = fixed(&req.channel_id)?;
    let token = &req.client_message_id;
    if !is_token(token) || req.text.trim().is_empty() {
        return Err(INVALID);
    }
    if req.text.len() > MESSAGE {
        return Err(FULL);
    }
    let mentions = parse_mentions(&req.mentions)?;

    let mut client = connect(&profile.groups, &req.group_id).await?;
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
        profile.db.execute(
            "INSERT INTO drafts(scope,client_id,channel,record)
             VALUES(?,?,?,?)",
            params![req.group_id, token, channel, draft.outline().encode()],
        )?;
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
