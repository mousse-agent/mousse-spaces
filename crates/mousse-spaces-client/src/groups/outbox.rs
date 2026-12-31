use super::{
    connect, fixed,
    messages::{ids, Called},
    object, present, Binding, Profile,
};
use crate::{Failure, Result, FULL, INVALID, STORAGE};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spaces_client::{messages::Post, Client, Error, Outline};
use spaces_core::{wire::context::Everyone, Id};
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
    /// The bots it names, any number of them.
    mentions: Vec<String>,
    /// The message it replies to, and whether it stands in the main list too.
    #[serde(default, deserialize_with = "present")]
    parent_id: Option<String>,
    #[serde(default)]
    also_in_channel: bool,
    /// The members it names, and whether it calls all of them.
    #[serde(default)]
    people: Vec<String>,
    #[serde(default, deserialize_with = "present")]
    everyone: Option<Called>,
    /// Upload IDs begun here (`groups.files.begin`), in order (`files-v1`).
    /// With files the text may be blank: the fallback line is signed then.
    #[serde(default)]
    files: Vec<String>,
}

/// Where a message stands and whom it names.
#[derive(Clone, Default, PartialEq)]
struct Place {
    bots: Vec<Id>,
    parent: Option<Id>,
    also: bool,
    people: Vec<Id>,
    everyone: Option<Everyone>,
}

impl Place {
    fn asked(req: &SendText) -> Result<Self> {
        let parent = req.parent_id.as_deref().map(fixed).transpose()?;
        if req.also_in_channel && parent.is_none() {
            return Err(INVALID);
        }
        Ok(Self {
            bots: ids(&req.mentions)?,
            parent,
            also: req.also_in_channel,
            people: ids(&req.people)?,
            everyone: req.everyone.map(Into::into),
        })
    }

    /// Of a message that was prepared before.
    fn saved(outline: &Outline) -> Result<Self> {
        let bots = outline.mentions.clone();
        let context = outline.context().map_err(|_| STORAGE)?;
        Ok(context.map_or(
            Self {
                bots: bots.clone(),
                ..Default::default()
            },
            |c| Self {
                bots,
                parent: c.parent,
                also: c.also,
                people: c.people,
                everyone: c.everyone,
            },
        ))
    }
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

/// Which messages of a page are sends of this device, among the client
/// message IDs the caller asks about. Reads only. The page must come from
/// `client`, so its server allowed this read just now.
///
/// One is named only when it is the one message saved under that ID. A
/// record that is damaged, contradicts its receipt or shares its message with
/// another one names nothing: the send then stays as uncertain as it was.
pub(super) fn sent<'t>(
    db: &Connection,
    client: &Client<'_, Binding>,
    scope: &str,
    channel: Id,
    asked: Option<&'t [String]>,
    posts: &[Post],
) -> Result<HashMap<Id, &'t str>> {
    let Some(tokens) = asked else {
        return Ok(HashMap::new());
    };
    let mut found: HashMap<Id, Option<&str>> = HashMap::new();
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
        let Some(post) = posts.iter().find(|post| client.is_outlined(&outline, post)) else {
            continue;
        };
        let agrees = receipt.is_none_or(|seq| u64::try_from(seq) == Ok(post.seq));
        found
            .entry(post.id())
            .and_modify(|token| *token = None)
            .or_insert(agrees.then_some(token.as_str()));
    }
    let named = found
        .into_iter()
        .filter_map(|(id, token)| Some((id, token?)));
    Ok(named.collect())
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
    place: &Place,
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
    let other_time = req.created_at.is_some_and(|created| {
        fixed(token).is_ok_and(|t| outline.id == recoverable_id(&req.group_id, t))
            && outline.created != created
    });
    if original != channel
        || Place::saved(&outline)? != *place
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
    let seq = u64::try_from(seq).map_err(|_| STORAGE)?;
    let mut receipt = receipt(req, outline.id, seq, outline.created);
    // Not known for one saved before the column was.
    if let Some(committed) = committed {
        receipt["committed"] = json!(committed);
    }
    Ok(Some(receipt))
}

fn receipt(req: &SendText, id: Id, seq: u64, created: u64) -> Value {
    let mut receipt = json!({
        "groupId":req.group_id, "channelId":req.channel_id,
        "clientMessageId":req.client_message_id,
        "messageId":hex::encode(id), "sequence":seq.to_string(), "created":created
    });
    if let Some(parent) = &req.parent_id {
        receipt["parentId"] = json!(parent);
    }
    receipt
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
    let place = Place::asked(&req)?;
    if let Some(receipt) = acknowledged_files(profile, &req, channel, &place).await? {
        return Ok(receipt);
    }
    let files =
        super::files::SendFiles::of(&profile.db, &req.group_id, channel, &req.files, &req.text)?;
    let text = files
        .as_ref()
        .map_or_else(|| req.text.clone(), |f| f.text(&req.text));
    let recoverable = match req.created_at {
        None => None,
        Some(created) if !profile.floorless && (1..=SAFE_INTEGER).contains(&created) => {
            Some((recoverable_id(&req.group_id, fixed(token)?), created))
        }
        // Version 1 never had the field.
        Some(_) => return Err(INVALID),
    };

    let mut client = connect(&profile.groups, &req.group_id).await?;
    if !client.supports_changes() {
        return Err(Failure("server_update_required"));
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
        if Place::saved(&outline)? != place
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
        let Place {
            bots,
            parent,
            also,
            people,
            everyone,
        } = place;
        let within = |draft| client.in_context(draft, parent, also, people, everyone);
        let outgoing = if long {
            let mut long = client.prepare_long(id, created, channel, &text, bots)?;
            long.draft = within(long.draft)?;
            Outgoing::Long(long)
        } else {
            Outgoing::Plain(within(
                client.prepare_as(id, created, channel, &text, bots)?,
            )?)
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
    let in_flight = match (&draft, &files) {
        (Outgoing::Long(long), _) => client.transmit_long(long).await?,
        (Outgoing::Plain(draft), None) => client.transmit(draft).await?,
        (Outgoing::Plain(draft), Some(f)) => {
            let record = client.sign_files(draft, f.files.clone(), f.fallback)?;
            client.transmit_files(draft, &record, &f.uploads).await?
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
    let created = draft.draft().outline().created;
    let mut receipt = receipt(&req, ack.id, ack.seq, created);
    receipt["committed"] = json!(ack.committed);
    Ok(receipt)
}
