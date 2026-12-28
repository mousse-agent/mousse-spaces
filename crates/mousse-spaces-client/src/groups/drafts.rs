//! Private drafts (`groups.private.drafts.list|save`): the author's edits of
//! one channel's locked composers, in the order this device saved them, for
//! the desktop's `privateDrafts` projection (`groupPrivateDrafts.ts`).
//!
//! Fenced like every private operation: refused without a verified watch of
//! the Group, and once its owner has changed since its genesis.
//!
//! THIS DEVICE ONLY. Edits live in this profile's database and nowhere else.
//! Another device of the same person sees none of them: syncing needs the
//! owner's sealed stream, which does not exist yet. Every reply says so with
//! `"sync":"this_device"`, so nothing is shown as synced that is not.

use super::{fixed, object, Profile};
use crate::{Failure, Result, DENIED, FULL, INVALID, STORAGE};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_core::wire::{MAX_MENTIONS, MESSAGE};
use std::collections::HashSet;

/// JSON numbers are exact up to here.
const SAFE: u64 = (1 << 53) - 1;
/// The most edits kept for one channel. A replaced edit stays, because the
/// projection checks each edit's predecessor.
const EDITS: i64 = 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Channel {
    group_id: String,
    channel_id: String,
}

#[derive(Deserialize, serde::Serialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Body {
    locked: bool,
    text: String,
    mentions: Vec<String>,
    member_ids: Vec<String>,
    bot_ids: Vec<String>,
    audience_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    under: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    conversation_id: Option<String>,
}

#[derive(Deserialize, serde::Serialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Edit {
    group_id: String,
    channel_id: String,
    op_id: String,
    replaces: Option<String>,
    draft: Option<Body>,
}

fn id(s: &str) -> Result<()> {
    fixed::<16>(s).map(|_| ())
}

fn unique_ids(list: &[String]) -> Result<()> {
    let mut seen = HashSet::new();
    for s in list {
        id(s)?;
        if !seen.insert(s) {
            return Err(INVALID);
        }
    }
    Ok(())
}

fn check_body(b: &Body) -> Result<()> {
    if !b.locked || b.audience_version > SAFE || b.mentions.len() > MAX_MENTIONS {
        return Err(INVALID);
    }
    if b.text.len() > MESSAGE {
        return Err(FULL);
    }
    unique_ids(&b.mentions)?;
    unique_ids(&b.member_ids)?;
    unique_ids(&b.bot_ids)?;
    b.under.as_deref().map(id).transpose()?;
    b.conversation_id.as_deref().map(id).transpose()?;
    Ok(())
}

/// `validDraftInput('groups.private.drafts.save', …)`, but for the group
/// handle, which is this profile's own.
fn check_edit(e: &Edit) -> Result<()> {
    id(&e.channel_id)?;
    id(&e.op_id)?;
    if e.replaces.as_deref() == Some(e.op_id.as_str()) {
        return Err(INVALID);
    }
    e.replaces.as_deref().map(id).transpose()?;
    match &e.draft {
        None if e.replaces.is_none() => Err(INVALID),
        None => Ok(()),
        Some(b) => check_body(b),
    }
}

fn tables(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS private_drafts (
            ord INTEGER PRIMARY KEY AUTOINCREMENT,
            scope TEXT NOT NULL,
            channel TEXT NOT NULL,
            op_id TEXT NOT NULL,
            edit TEXT NOT NULL,
            live INTEGER NOT NULL,
            UNIQUE(scope, op_id)
         ) STRICT;",
    )?;
    Ok(())
}

fn enrolled(profile: &Profile, group: &str) -> Result<()> {
    if !profile.groups.iter().any(|g| g.handle == group) {
        return Err(DENIED);
    }
    Ok(())
}

/// Every edit of one channel, in the order saved here.
fn edits(db: &Connection, scope: &str, channel: &str) -> Result<Value> {
    let mut q =
        db.prepare("SELECT edit FROM private_drafts WHERE scope=? AND channel=? ORDER BY ord")?;
    let rows = q.query_map(params![scope, channel], |r| r.get::<_, String>(0))?;
    let mut out = Vec::new();
    for raw in rows {
        out.push(serde_json::from_str::<Value>(&raw?).map_err(|_| STORAGE)?);
    }
    Ok(json!({"edits":out,"sync":"this_device"}))
}

/// `groups.private.drafts.list`
pub(super) async fn list(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Channel = object(input)?;
    id(&req.channel_id)?;
    enrolled(profile, &req.group_id)?;
    super::private::fence(&profile.groups, &req.group_id).await?;
    tables(&profile.db)?;
    edits(&profile.db, &req.group_id, &req.channel_id)
}

/// `groups.private.drafts.save`: one new version. The same opId with the same
/// edit again changes nothing; with another edit it is `id_conflict`.
pub(super) async fn save(profile: &mut Profile, input: &str) -> Result<Value> {
    // `replaces` must be present, even when null.
    let raw: Value = object(input)?;
    if raw.get("replaces").is_none() || raw.get("draft").is_none() {
        return Err(INVALID);
    }
    let e: Edit = serde_json::from_value(raw).map_err(|_| INVALID)?;
    check_edit(&e)?;
    enrolled(profile, &e.group_id)?;
    // Locked like every private read and write: only with a verified watch,
    // and never after the Group's owner changed.
    super::private::fence(&profile.groups, &e.group_id).await?;
    let db = &profile.db;
    tables(db)?;
    let text = serde_json::to_string(&e).map_err(|_| INVALID)?;
    let prior: Option<String> = db
        .query_row(
            "SELECT edit FROM private_drafts WHERE scope=? AND op_id=?",
            params![e.group_id, e.op_id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(prior) = prior {
        if prior != text {
            return Err(Failure("id_conflict"));
        }
        return edits(db, &e.group_id, &e.channel_id);
    }
    if let Some(replaces) = &e.replaces {
        // Only a version with words can be replaced, and only in its channel.
        let live: Option<bool> = db
            .query_row(
                "SELECT live FROM private_drafts WHERE scope=? AND op_id=? AND channel=?",
                params![e.group_id, replaces, e.channel_id],
                |r| r.get(0),
            )
            .optional()?;
        if live != Some(true) {
            return Err(INVALID);
        }
    }
    let kept: i64 = db.query_row(
        "SELECT count(*) FROM private_drafts WHERE scope=? AND channel=?",
        params![e.group_id, e.channel_id],
        |r| r.get(0),
    )?;
    if kept >= EDITS {
        return Err(FULL);
    }
    db.execute(
        "INSERT INTO private_drafts(scope,channel,op_id,edit,live) VALUES(?,?,?,?,?)",
        params![e.group_id, e.channel_id, e.op_id, text, e.draft.is_some()],
    )?;
    edits(db, &e.group_id, &e.channel_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: u8) -> String {
        hex::encode([n; 16])
    }

    fn edit(op: u8, replaces: Option<u8>, text: Option<&str>) -> Edit {
        Edit {
            group_id: "g".into(),
            channel_id: h(1),
            op_id: h(op),
            replaces: replaces.map(h),
            draft: text.map(|t| Body {
                locked: true,
                text: t.into(),
                mentions: vec![],
                member_ids: vec![h(7)],
                bot_ids: vec![],
                audience_version: 1,
                under: None,
                conversation_id: None,
            }),
        }
    }

    #[test]
    fn edits_follow_the_contract() {
        assert_eq!(check_edit(&edit(2, None, Some("hi"))), Ok(()));
        assert_eq!(check_edit(&edit(3, Some(2), None)), Ok(()));
        // A discard names what it discards; nothing replaces itself.
        assert_eq!(check_edit(&edit(2, None, None)), Err(INVALID));
        assert_eq!(check_edit(&edit(2, Some(2), Some("x"))), Err(INVALID));
        let mut open = edit(2, None, Some("hi"));
        open.draft.as_mut().unwrap().locked = false;
        assert_eq!(check_edit(&open), Err(INVALID));
        let mut twice = edit(2, None, Some("hi"));
        twice.draft.as_mut().unwrap().member_ids = vec![h(7), h(7)];
        assert_eq!(check_edit(&twice), Err(INVALID));
    }

    #[test]
    fn the_stored_edit_reads_back_in_the_contract_shape() {
        let e = edit(2, None, Some("hi"));
        let v: Value = serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
        assert_eq!(
            v,
            json!({"groupId":"g","channelId":h(1),"opId":h(2),"replaces":null,
                "draft":{"locked":true,"text":"hi","mentions":[],"memberIds":[h(7)],
                "botIds":[],"audienceVersion":1}})
        );
    }
}
