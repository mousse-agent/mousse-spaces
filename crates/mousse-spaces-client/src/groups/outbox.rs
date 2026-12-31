use super::{connect, fixed, object, present, Binding, Profile};
use crate::{Failure, Result, FULL, INVALID, STORAGE};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spaces_client::{Client, Error, Outline, Row};
use spaces_core::Id;
use std::collections::{HashMap, HashSet};

/// The most sends one page is checked for.
const CANDIDATES: usize = 64;
/// The largest integer every JSON parser keeps exact.
const SAFE_INTEGER: u64 = (1 << 53) - 1;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SendText {
    group_id: String,
    channel_id: String,
    client_message_id: String,
    /// When the person sent it, in Unix ms. Makes the send recoverable.
    #[serde(default, deserialize_with = "present")]
    created_at: Option<u64>,
    text: String,
    mentions: Vec<String>,
    /// Upload IDs begun here (`groups.files.begin`), in order (`files-v1`).
    /// With files the text may be blank: the fallback line is signed then.
    #[serde(default)]
    files: Vec<String>,
    /// The Group revision, in decimal, its readers were checked at
    /// (`groups.send.guarded`): it commits only at that revision, else
    /// `stale_revision` with the draft kept, so the same `clientMessageId`
    /// goes again once its readers are checked anew. Not part of the draft.
    #[serde(default)]
    expected_revision: Option<String>,
}

/// Any number of distinct bots. Past the annotation's 32 the draft needs a
/// server that echoed `unbounded-v1`, which the send checks on its own
/// connection (`update_required` otherwise, before anything is sent).
fn parse_mentions(raw: &[String]) -> Result<Vec<Id>> {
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

/// The message ID of a recoverable send. A profile that went back to an older
/// copy, or lost its file, comes to the same one again, so the server
/// recognises a message it has. The handle stands for this profile, Group and
/// device key. The token is random, so the ID gives neither away.
fn recoverable_id(handle: &str, token: Id) -> Id {
    let digest = Sha256::new()
        .chain_update(b"mousse-spaces-recoverable-send-v1")
        .chain_update(handle)
        .chain_update(token)
        .finalize();
    let mut id = Id::default();
    id.copy_from_slice(&digest[..16]);
    id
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

/// The saved receipt of an acknowledged file send this request retries, or
/// `None` when it is not one. Another message under its `clientMessageId`
/// is `id_conflict`.
///
/// Only this profile's own draft for this Group and device key answers
/// (`scope` is that handle), and only after the server confirms this
/// device still reads the draft's channel now: a member taken out of the
/// channel or the Group gets the server's refusal, never the receipt. No
/// message is sent, so a replay after a lost reply stays one message.
async fn acknowledged_files(
    profile: &mut Profile,
    req: &SendText,
    channel: Id,
) -> Result<Option<Value>> {
    if req.files.is_empty() {
        return Ok(None);
    }
    let token = &req.client_message_id;
    let saved = profile
        .db
        .query_row(
            "SELECT channel,record,seq,committed FROM drafts WHERE scope=? AND client_id=? AND seq IS NOT NULL",
            params![req.group_id, token],
            |row| {
                Ok((
                    row.get::<_, Id>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((original, record, seq, committed)) = saved else {
        return Ok(None);
    };
    // Current access first, through the server grant, as every other retry.
    let mut client = connect(&profile.groups, &req.group_id).await?;
    client.channel_state(original).await?;
    drop(client);
    let outline = Outline::decode(&record).map_err(|_| STORAGE)?;
    let mentions = parse_mentions(&req.mentions)?;
    let other_time = req.created_at.is_some_and(|created| {
        fixed(token).is_ok_and(|t| outline.id == recoverable_id(&req.group_id, t))
            && outline.created != created
    });
    if original != channel
        || outline.mentions != mentions
        || other_time
        || !super::files::same_acknowledged(
            &profile.db,
            &req.group_id,
            token,
            channel,
            &req.files,
            &req.text,
        )?
    {
        return Err(Failure("id_conflict"));
    }
    // Fresh uploads a restart began for this retry: their names go too.
    super::files::drop_names(&profile.db, &req.group_id, &req.files)?;
    let mut receipt = json!({
        "groupId":req.group_id, "channelId":req.channel_id, "clientMessageId":token,
        "messageId":hex::encode(outline.id), "sequence":u64::try_from(seq).map_err(|_| STORAGE)?.to_string(),
        "created":outline.created
    });
    // Not known for one saved before the column was.
    if let Some(committed) = committed {
        receipt["committed"] = json!(committed);
    }
    Ok(Some(receipt))
}

/// What a send transmits: an ordinary message, or a long one (`parts-v1`).
enum Outgoing {
    Plain(spaces_client::Draft),
    Long(spaces_client::LongDraft),
}

impl Outgoing {
    /// The message that goes on the wire: the long one's lead-in.
    fn draft(&self) -> &spaces_client::Draft {
        match self {
            Self::Plain(draft) => draft,
            Self::Long(long) => &long.draft,
        }
    }
}

pub(super) async fn send(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: SendText = object(input)?;
    let channel: Id = fixed(&req.channel_id)?;
    let token = &req.client_message_id;
    if !is_token(token) || (req.text.trim().is_empty() && req.files.is_empty()) {
        return Err(INVALID);
    }
    // A text past one message goes as a long body (`parts-v1`, Stage L), not
    // beside files yet.
    let long = spaces_client::is_long(&req.text);
    if long && !req.files.is_empty() {
        return Err(FULL);
    }
    // A file send whose receipt is saved: answered from it once the server
    // confirms access, with nothing sent, since its uploads' names were
    // dropped with the receipt.
    if let Some(receipt) = acknowledged_files(profile, &req, channel).await? {
        return Ok(receipt);
    }
    let files =
        super::files::SendFiles::of(&profile.db, &req.group_id, channel, &req.files, &req.text)?;
    let text = files
        .as_ref()
        .map_or_else(|| req.text.clone(), |f| f.text(&req.text));
    let mentions = parse_mentions(&req.mentions)?;
    let expected = req
        .expected_revision
        .as_deref()
        .map(super::bots::revision)
        .transpose()?;
    let recoverable = match req.created_at {
        None => None,
        Some(created) if !profile.floorless && (1..=SAFE_INTEGER).contains(&created) => {
            Some((recoverable_id(&req.group_id, fixed(token)?), created))
        }
        // Version 1 never had the field.
        Some(_) => return Err(INVALID),
    };

    let mut client = connect(&profile.groups, &req.group_id).await?;
    if files.is_some() && !client.supports_files() {
        return Err(Failure("update_required"));
    }
    // Never sent where it would not be enforced, and nothing is kept.
    if expected.is_some() && !client.guarded() {
        return Err(Failure("unsupported"));
    }
    // A server without long bodies gets nothing past one message: `limit`,
    // refused here before anything is sent, as for any text too long.
    if long && !client.supports_parts() {
        return Err(FULL);
    }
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
    let unsaved = prior.is_none();
    let draft = if let Some((original, record)) = prior {
        if original != channel {
            client.channel_state(original).await?;
            return Err(Failure("id_conflict"));
        }
        let outline = Outline::decode(&record).map_err(|_| STORAGE)?;
        // A send first tried without a time has an ID of its own and keeps it.
        let other_time =
            recoverable.is_some_and(|(id, created)| outline.id == id && outline.created != created);
        // A retry names the same files (name, type, size, hash, order), not
        // the same uploads: after a restart they are uploaded again.
        if outline.mentions != mentions
            || other_time
            || !super::files::same(&profile.db, &req.group_id, token, files.as_ref())?
        {
            return Err(Failure("id_conflict"));
        }
        if long {
            Outgoing::Long(client.rebuild_long(outline, channel, &text)?)
        } else {
            Outgoing::Plain(client.rebuild_draft(outline, channel, &text)?)
        }
    } else {
        let (id, created) = match recoverable {
            Some(at) => at,
            None => (spaces_client::random()?, spaces_client::now()?),
        };
        let outgoing = if long {
            Outgoing::Long(client.prepare_long(id, created, channel, &text, mentions)?)
        } else {
            Outgoing::Plain(client.prepare_as(id, created, channel, &text, mentions)?)
        };
        let draft = outgoing.draft();
        let tx = profile.db.transaction()?;
        tx.execute(
            "INSERT INTO drafts(scope,client_id,channel,record)
             VALUES(?,?,?,?)",
            params![req.group_id, token, channel, draft.outline().encode()],
        )?;
        super::files::save(&tx, &req.group_id, token, files.as_ref(), &text)?;
        tx.commit()?;
        outgoing
    };

    // Even acknowledged records go back through the current server grant.
    // The file record is signed again on each try; the server compares its
    // content, so a retry with new uploads answers the first receipt.
    // A stale revision commits nothing and keeps the draft: the same
    // message, never another, goes again at the next one.
    let in_flight = match (&draft, &files) {
        (Outgoing::Long(long), _) => client.transmit_long_guarded(long, expected).await?,
        (Outgoing::Plain(draft), None) => client.transmit_guarded(draft, expected).await?,
        (Outgoing::Plain(draft), Some(f)) => {
            let record = client.sign_files(draft, f.files.clone(), f.fallback)?;
            client
                .transmit_files_guarded(draft, &record, &f.uploads, expected)
                .await?
        }
    };
    let ack = match in_flight.acknowledge().await {
        Err(refused @ (Error::Conflict | Error::Denied)) if unsaved && recoverable.is_some() => {
            // The server may have the original of this send, which this one is
            // not. Left here, its outline would stand in the original's way.
            if profile.db.execute(
                "DELETE FROM drafts WHERE scope=? AND client_id=? AND seq IS NULL",
                params![req.group_id, token],
            )? == 1
            {
                super::files::forget_draft(&profile.db, &req.group_id, token)?;
            }
            return Err(refused.into());
        }
        ack => ack?,
    };
    let seq = i64::try_from(ack.seq).map_err(|_| STORAGE)?;
    let committed = i64::try_from(ack.committed).map_err(|_| STORAGE)?;
    // The receipt, and for a file send the end of its uploads' names, in one
    // transaction: until it commits, a retry still sends the same record.
    let tx = profile.db.transaction()?;
    if tx.execute(
        "UPDATE drafts SET seq=?1,committed=?4 WHERE scope=?2 AND client_id=?3
         AND (seq IS NULL OR seq=?1)",
        params![seq, req.group_id, token, committed],
    )? != 1
    {
        return Err(STORAGE);
    }
    if let Some(f) = &files {
        super::files::acknowledged(&tx, &req.group_id, token, f)?;
    }
    tx.commit()?;
    Ok(json!({
        "groupId":req.group_id, "channelId":req.channel_id, "clientMessageId":token,
        "messageId":hex::encode(ack.id), "sequence":ack.seq.to_string(),
        "created":draft.draft().outline().created, "committed":ack.committed
    }))
}
