//! Messages as the apps get them: a page of a list, messages by their IDs,
//! what became of a change, and what a watch tells. One shape everywhere,
//! always the message as it stands now, so an app replaces and never merges.
use super::{
    awaiting_baseline, connect, counter, directory, files, fixed, hosted, object, outbox, present,
    Binding, Profile,
};
use crate::{Failure, Operation, Result, FRAME, FULL, INVALID};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_client::{
    messages::{Outcome, Page, Post, Said, Text},
    Client, Error,
};
use spaces_core::{
    wire::{
        body::CONTINUATION,
        change::{Reference, State, Words},
        context::Everyone,
        messages::{At, List, Place, Watched, MAX_IDS},
        reactions::valid_emoji,
    },
    Id,
};
use std::collections::{HashMap, HashSet, VecDeque};

/// Listed in `groups.features` together, and only together.
pub(super) const METHODS: [&str; 6] = [
    "groups.messages.get",
    "groups.messages.read",
    "groups.messages.edit",
    "groups.messages.remove",
    "groups.messages.answer",
    "groups.react",
];

/// Most messages on one page.
const PAGE: u64 = 50;
/// Bytes kept free in a frame for what is only known at its end.
const SPARE: usize = 1024;
/// A message changed while its long words were read.
const CHANGED: Failure = Failure("message_changed");
/// The largest integer every JSON parser keeps exact.
const SAFE_INTEGER: u64 = (1 << 53) - 1;

/// The version of a message's words, or of a choice: `0` for the first words
/// and before any choice, else the ID of the change that made them.
pub(super) fn version(of: &str) -> Result<Option<Id>> {
    match of {
        "0" => Ok(None),
        id => fixed(id).map(Some),
    }
}
pub(super) fn version_of(version: Option<Id>) -> String {
    version.map_or_else(|| "0".into(), hex::encode)
}

/// Distinct IDs, sorted.
pub(super) fn ids(raw: &[String]) -> Result<Vec<Id>> {
    let mut ids = raw
        .iter()
        .map(|id| fixed(id))
        .collect::<Result<Vec<Id>>>()?;
    ids.sort_unstable();
    if ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(INVALID);
    }
    Ok(ids)
}

/// Whom `@channel` and `@here` call, as the apps say it.
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Called {
    Channel,
    Here,
}
impl From<Called> for Everyone {
    fn from(called: Called) -> Self {
        match called {
            Called::Channel => Self::Channel,
            Called::Here => Self::Here,
        }
    }
}

fn size(value: &Value) -> Result<usize> {
    Ok(serde_json::to_vec(value).map_err(|_| FULL)?.len())
}

/// Say that a message is here without one of its parts.
fn lacks(message: &mut Value, part: &str) {
    match message["partial"].as_array_mut() {
        Some(parts) if parts.iter().any(|p| p == part) => {}
        Some(parts) => parts.push(json!(part)),
        None => message["partial"] = json!([part]),
    }
}

/// A message as it came. Long words are not in it, and neither is what a live
/// event had no room for: `partial` names that.
fn message(post: &Post) -> Value {
    let wrote = &post.wrote;
    let mut m = json!({
        "messageId": hex::encode(post.id()),
        "sequence": post.seq.to_string(),
        "clock": post.clock.to_string(),
        "memberId": hex::encode(wrote.member),
        "created": wrote.created,
        "committed": post.committed,
        "text": "",
        "version": version_of(post.version()),
    });
    if let Some(parent) = post.parent {
        m["parentId"] = json!(hex::encode(parent));
    }
    if post.also {
        m["alsoInChannel"] = json!(true);
    }
    if let Some(bot) = wrote.bot {
        m["botId"] = json!(hex::encode(bot));
    }
    match &post.said {
        Ok(said) => says(&mut m, said),
        Err((by, at)) => m["removed"] = json!({"by": hex::encode(by), "at": at}),
    }
    if !post.reactions.is_empty() {
        let reactions = post.reactions.iter().map(|(emoji, who)| {
            json!({"emoji": emoji, "memberIds": who.iter().map(hex::encode).collect::<Vec<_>>()})
        });
        m["reactions"] = reactions.collect();
    }
    if let Some(r) = &post.replies {
        let writers = r.writers.iter().map(|(member, bot)| {
            let mut writer = json!({"memberId": hex::encode(member)});
            if let Some(bot) = bot {
                writer["botId"] = json!(hex::encode(bot));
            }
            writer
        });
        m["replies"] = json!({
            "count": r.count,
            "lastSequence": r.last_seq.to_string(),
            "lastAt": r.last_committed,
            "writers": writers.collect::<Vec<_>>(),
        });
        if let Some(unread) = r.unread {
            m["replies"]["following"] = json!(true);
            m["replies"]["unread"] = json!(unread);
        }
    }
    if post.partial.reactions {
        lacks(&mut m, "reactions");
    }
    if post.partial.answer {
        lacks(&mut m, "answer");
    }
    if let Some(a) = &post.answer {
        let state = match (&a.chosen, &a.reply) {
            (None, _) => "none",
            (Some(chosen), Some(reply)) if reply.said.is_ok() => {
                let same = chosen.version == reply.version();
                if same {
                    "chosen"
                } else {
                    "changed"
                }
            }
            (Some(_), None) if post.partial.answer => "chosen",
            (Some(_), _) => "removed",
        };
        m["answer"] = json!({"version": hex::encode(a.version), "state": state,
            "by": hex::encode(a.by), "at": a.at});
        if let Some(reply) = a.reply.as_ref().filter(|r| r.said.is_ok()) {
            let reply = message(reply);
            if reply.get("partial").is_some() {
                lacks(&mut m, "answer");
            }
            m["answer"]["message"] = reply;
        }
    }
    if let Some(q) = &post.question {
        m["question"] = json!({"messageId": hex::encode(q.message)});
        if q.changed {
            m["question"]["changed"] = json!(true);
        }
    }
    m
}

fn says(m: &mut Value, said: &Said) {
    match &said.text {
        Text::Whole(text) => m["text"] = json!(text),
        Text::Long { lead, .. } => {
            // Without the line that tells older apps to update.
            let lead = lead.as_deref().unwrap_or_default();
            m["text"] = json!(lead.strip_suffix(CONTINUATION).unwrap_or(lead));
            lacks(m, "text");
        }
    }
    if let Some((_, at)) = said.edited {
        m["edited"] = json!(at);
    }
    for (name, ids) in [("mentions", &said.bots), ("people", &said.people)] {
        if !ids.is_empty() {
            m[name] = ids.iter().map(hex::encode).collect();
        }
    }
    if let Some(everyone) = said.everyone {
        m["everyone"] = json!(match everyone {
            Everyone::Channel => "channel",
            Everyone::Here => "here",
        });
    }
    files::annotate(m, said.files.as_ref());
}

/// The bytes of the long words of a message and of its chosen answer.
fn long(post: &Post) -> u64 {
    let words = |post: &Post| match &post.said {
        Ok(Said {
            text: Text::Long { length, .. },
            ..
        }) => *length,
        _ => 0,
    };
    let reply = post.answer.as_ref().and_then(|a| a.reply.as_deref());
    words(post) + reply.map_or(0, words)
}

/// Put the long words of a message into it. The rest of it is there.
async fn read_words(client: &mut Client<'_, Binding>, post: &Post, m: &mut Value) -> Result<()> {
    if let Ok(Said {
        text: Text::Long { .. },
        ..
    }) = &post.said
    {
        let words = client.long_words(post).await.map_err(|e| match e {
            Error::Invalid | Error::Gone => CHANGED,
            e => e.into(),
        })?;
        m["text"] = json!(words);
    }
    if let Some(m) = m.as_object_mut() {
        m.remove("partial");
    }
    Ok(())
}

/// A message with everything, also the words of the answer chosen under it.
async fn whole(client: &mut Client<'_, Binding>, post: &Post) -> Result<Value> {
    let mut m = message(post);
    read_words(client, post, &mut m).await?;
    let reply = post.answer.as_ref().and_then(|a| a.reply.as_deref());
    if let Some(reply) = reply.filter(|r| r.said.is_ok()) {
        read_words(client, reply, &mut m["answer"]["message"]).await?;
    }
    Ok(m)
}

/// One that is no longer kept.
fn expired(id: Id) -> Value {
    json!({"messageId": hex::encode(id), "expired": true})
}

/// Put the messages of a page into `out`, as many as fit one frame: the one
/// at `at`, and from there on to both sides. A message larger than a frame
/// comes alone, and the reply goes in parts (`groups.reply.parts`).
async fn fill(
    client: &mut Client<'_, Binding>,
    out: &mut Value,
    page: &Page,
    at: usize,
    sent: &HashMap<Id, &str>,
) -> Result<()> {
    let posts = &page.posts;
    let mut room = FRAME.saturating_sub(size(out)? + SPARE);
    let mut messages = VecDeque::new();
    let mut parents: Vec<(Id, Value)> = Vec::new();
    // `from..to` are in, and each side goes on while the next one fits.
    let (mut from, mut to) = (at, at);
    let (mut older, mut newer) = (true, true);
    loop {
        older &= from > 0;
        newer &= to < posts.len();
        let up = newer && (!older || to - at <= at - from);
        if !up && !older {
            break;
        }
        let post = &posts[if up { to } else { from - 1 }];
        let mut fits = messages.is_empty() || long(post) <= room as u64;
        if fits {
            let mut m = whole(client, post).await?;
            if let Some(token) = sent.get(&post.id()) {
                m["clientMessageId"] = json!(token);
            }
            // In the main list a reply shows what it answers.
            let id = post.parent.filter(|_| page.parent.is_none());
            let parent = match id.filter(|id| parents.iter().all(|(known, _)| known != id)) {
                None => None,
                Some(id) => Some((id, parent_of(client, page, id).await?)),
            };
            let cost = size(&m)? + 2 + parent.as_ref().map_or(Ok(0), |(_, p)| size(p))?;
            fits = messages.is_empty() || cost <= room;
            if fits {
                room = room.saturating_sub(cost);
                parents.extend(parent);
                if up {
                    messages.push_back(m);
                    to += 1;
                } else {
                    messages.push_front(m);
                    from -= 1;
                }
            }
        }
        if !fits && up {
            newer = false;
        } else if !fits {
            older = false;
        }
    }
    if from > 0 {
        out["from"] = json!((posts[from - 1].seq + 1).to_string());
        out["older"] = json!(true);
    }
    if to < posts.len() {
        out["to"] = json!((posts[to].seq - 1).to_string());
        out["newer"] = json!(true);
    }
    parents.retain(|(id, _)| posts[from..to].iter().all(|p| p.id() != *id));
    if !parents.is_empty() {
        out["parents"] = parents.into_iter().map(|(_, p)| p).collect();
    }
    out["messages"] = messages.into_iter().collect();
    Ok(())
}

/// The message `id` that others of a page answer.
async fn parent_of(client: &mut Client<'_, Binding>, page: &Page, id: Id) -> Result<Value> {
    let beside = page.parents.iter().filter_map(|(_, p)| p.as_ref());
    match page.posts.iter().chain(beside).find(|p| p.id() == id) {
        Some(post) => whole(client, post).await,
        None => Ok(expired(id)),
    }
}

/// One page of a list, without this device's place in it.
async fn show(
    client: &mut Client<'_, Binding>,
    group: &str,
    ask: &List,
    page: &Page,
    sent: &HashMap<Id, &str>,
) -> Result<Value> {
    let mut out = json!({
        "groupId": group,
        "channelId": hex::encode(ask.channel),
        "clock": page.clock.to_string(),
        "head": page.head.to_string(),
        "from": page.from.to_string(),
        "to": page.to.to_string(),
        "messages": [],
    });
    if page.floor > 0 {
        out["floor"] = json!(page.floor.min(page.head).to_string());
    }
    for (side, more) in [("older", page.older), ("newer", page.newer)] {
        if more {
            out[side] = json!(true);
        }
    }
    if let Some(parent) = page.parent {
        out["parentId"] = json!(hex::encode(parent));
        out["parent"] = parent_of(client, page, parent).await?;
    }
    if let Some(read) = page.read {
        out["maxRead"] = json!(read.to_string());
    }
    let last = page.posts.len().saturating_sub(1);
    let at = match ask.at {
        At::Newest | At::Before(_) => last,
        At::After(_) => 0,
        At::Around(id) => page.posts.iter().position(|p| p.id() == id).unwrap_or(last),
    };
    fill(client, &mut out, page, at, sent).await?;
    Ok(out)
}

/// `groups.open`, `groups.history` and `groups.messages.get`. If a message
/// changes while its long words are read, everything is read again.
pub(super) async fn read(profile: &mut Profile, op: Operation, input: &str) -> Result<Value> {
    for _ in 0..3 {
        let read = match op {
            Operation::Open => open(profile, input).await,
            Operation::History => history(profile, input).await,
            _ => get(profile, input).await,
        };
        match read {
            Err(CHANGED) => {}
            read => return read,
        }
    }
    Err(Failure("busy"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Open {
    group_id: String,
    channel_id: String,
    #[serde(default, deserialize_with = "present")]
    parent_id: Option<String>,
    /// Sends of this profile to name in the reply, where they are on the page.
    #[serde(default, deserialize_with = "present")]
    client_message_ids: Option<Vec<String>>,
}

/// The newest page of a list, which is read by that.
async fn open(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Open = object(input)?;
    let asked = req.client_message_ids.as_deref();
    outbox::check(asked)?;
    let group = hosted::resolve_or_enroll_discovered(profile, &req.group_id)?;
    let ask = List {
        channel: fixed(&req.channel_id)?,
        parent: req.parent_id.as_deref().map(fixed).transpose()?,
        at: At::Newest,
        limit: PAGE,
    };
    let mut client = connect(&profile.groups, &group).await?;
    // Whether this device had read this channel before; checked before a new
    // device's baseline is set.
    let known: Option<i64> = profile
        .db
        .query_row(
            "SELECT head FROM positions WHERE scope=? AND channel=?",
            params![group, ask.channel],
            |row| row.get(0),
        )
        .optional()?;
    if awaiting_baseline(&profile.db, &group)? {
        let view = client.group_directory().await?;
        directory(&profile.db, &group, view, false, false, &Default::default())?;
    }
    let page = client.list(&ask).await?;
    let sent = outbox::sent(
        &profile.db,
        &client,
        &group,
        ask.channel,
        asked,
        &page.posts,
    )?;
    let mut out = show(&mut client, &group, &ask, &page, &sent).await?;
    profile.file_checks.signed.remember_page(&group, &page);
    if !page.unread.is_empty() {
        out["repliesTo"] = page.unread.iter().map(hex::encode).collect();
    }
    if ask.parent.is_none() {
        seen(profile, &group, ask.channel, page.head)?;
    }
    // The first look of a new device at a channel leaves the shared place
    // where it is (owner decision #3).
    if known.is_some() || ask.parent.is_some() {
        if let Ok((read, _)) = client.read_to(ask.channel, ask.parent, page.to).await {
            out["maxRead"] = json!(read.to_string());
        }
    }
    Ok(out)
}

/// This device saw the main list of a channel up to `seq`.
fn seen(profile: &Profile, group: &str, channel: Id, seq: u64) -> Result<()> {
    profile.db.execute(
        "INSERT INTO positions VALUES(?,?,?)
         ON CONFLICT(scope,channel) DO UPDATE SET head=max(head,excluded.head)",
        params![group, channel, i64::try_from(seq).map_err(|_| INVALID)?],
    )?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct History {
    group_id: String,
    channel_id: String,
    #[serde(default, deserialize_with = "present")]
    parent_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    before: Option<String>,
    #[serde(default, deserialize_with = "present")]
    after: Option<String>,
    #[serde(default, deserialize_with = "present")]
    around: Option<String>,
    #[serde(default, deserialize_with = "present")]
    client_message_ids: Option<Vec<String>>,
}

/// Any page of a list. It marks nothing as read.
async fn history(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: History = object(input)?;
    let asked = req.client_message_ids.as_deref();
    outbox::check(asked)?;
    let ask = List {
        channel: fixed(&req.channel_id)?,
        parent: req.parent_id.as_deref().map(fixed).transpose()?,
        at: match (&req.before, &req.after, &req.around) {
            (None, None, None) => At::Newest,
            (Some(seq), None, None) => At::Before(counter(seq)?),
            (None, Some(seq), None) => At::After(counter(seq)?),
            (None, None, Some(id)) => At::Around(fixed(id)?),
            _ => return Err(INVALID),
        },
        limit: PAGE,
    };
    let group = &req.group_id;
    let mut client = connect(&profile.groups, group).await?;
    let page = client.list(&ask).await?;
    let sent = outbox::sent(&profile.db, &client, group, ask.channel, asked, &page.posts)?;
    let out = show(&mut client, group, &ask, &page, &sent).await?;
    profile.file_checks.signed.remember_page(group, &page);
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Get {
    group_id: String,
    channel_id: String,
    message_ids: Vec<String>,
}

async fn get(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Get = object(input)?;
    let channel = fixed(&req.channel_id)?;
    let asked = ids(&req.message_ids)?;
    if asked.is_empty() || asked.len() > MAX_IDS {
        return Err(INVALID);
    }
    let mut client = connect(&profile.groups, &req.group_id).await?;
    let (clock, posts) = client.posts(channel, &asked).await?;
    let mut messages = Vec::with_capacity(posts.len());
    for post in &posts {
        messages.push(whole(&mut client, post).await?);
        profile.file_checks.signed.remember(&req.group_id, post);
    }
    let here: HashSet<Id> = posts.iter().map(Post::id).collect();
    let gone = asked.iter().filter(|id| !here.contains(*id));
    Ok(json!({
        "groupId": req.group_id,
        "channelId": req.channel_id,
        "clock": clock.to_string(),
        "messages": messages,
        "gone": gone.map(hex::encode).collect::<Vec<_>>(),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Read {
    group_id: String,
    channel_id: String,
    #[serde(default, deserialize_with = "present")]
    parent_id: Option<String>,
    sequence: String,
}

/// `groups.messages.read`: this member read a list up to a number.
pub(super) async fn mark(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Read = object(input)?;
    let channel = fixed(&req.channel_id)?;
    let parent = req.parent_id.as_deref().map(fixed).transpose()?;
    let seq = counter(&req.sequence)?;
    let mut client = connect(&profile.groups, &req.group_id).await?;
    let (read, unread) = client.read_to(channel, parent, seq).await?;
    let mut out = json!({
        "groupId": req.group_id,
        "channelId": req.channel_id,
        "maxRead": read.to_string(),
        "unread": unread.unwrap_or(0),
    });
    match req.parent_id {
        Some(parent) => out["parentId"] = json!(parent),
        None => seen(profile, &req.group_id, channel, read)?,
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Edit {
    group_id: String,
    channel_id: String,
    message_id: String,
    op_id: String,
    created_at: u64,
    seen: String,
    text: String,
    mentions: Vec<String>,
    #[serde(default)]
    people: Vec<String>,
    #[serde(default, deserialize_with = "present")]
    everyone: Option<Called>,
}

/// `groups.messages.edit`: other words.
pub(super) async fn edit(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Edit = object(input)?;
    let state = State::Words(Words {
        seen: version(&req.seen)?,
        bots: ids(&req.mentions)?,
        people: ids(&req.people)?,
        everyone: req.everyone.map(Into::into),
        ..Default::default()
    });
    let on = [&req.channel_id, &req.message_id, &req.op_id];
    change(profile, &req.group_id, on, req.created_at, state, &req.text).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Remove {
    group_id: String,
    channel_id: String,
    message_id: String,
    op_id: String,
    created_at: u64,
}

/// `groups.messages.remove`: final.
pub(super) async fn remove(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Remove = object(input)?;
    let on = [&req.channel_id, &req.message_id, &req.op_id];
    change(
        profile,
        &req.group_id,
        on,
        req.created_at,
        State::Removed,
        "",
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Choose {
    group_id: String,
    channel_id: String,
    message_id: String,
    op_id: String,
    created_at: u64,
    seen: String,
    /// `null` takes the choice back.
    #[serde(deserialize_with = "Option::deserialize")]
    answer: Option<Chosen>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Chosen {
    message_id: String,
    version: String,
}

/// `groups.messages.answer`: the reply that answers a question.
pub(super) async fn choose(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Choose = object(input)?;
    let reply = req.answer.map(|chosen| {
        Ok::<_, Failure>(Reference {
            message: fixed(&chosen.message_id)?,
            version: version(&chosen.version)?,
        })
    });
    let state = State::Answer {
        seen: version(&req.seen)?,
        reply: reply.transpose()?,
    };
    let on = [&req.channel_id, &req.message_id, &req.op_id];
    change(profile, &req.group_id, on, req.created_at, state, "").await
}

/// Sign and send the change `op` of a message and say what became of it. The
/// same request again is the same change, which the server answers with the
/// first receipt.
async fn change(
    profile: &mut Profile,
    group: &str,
    [channel, id, op]: [&String; 3],
    created: u64,
    state: State,
    text: &str,
) -> Result<Value> {
    let (channel, id, op): (Id, Id, Id) = (fixed(channel)?, fixed(id)?, fixed(op)?);
    if !(1..=SAFE_INTEGER).contains(&created) {
        return Err(INVALID);
    }
    let mut client = connect(&profile.groups, group).await?;
    // A change names the message as it was first signed.
    let Some(post) = client.posts(channel, &[id]).await?.1.pop() else {
        return Ok(gone(id, false));
    };
    // With files the text may be blank.
    let bare = |said: &Said| said.files.is_none();
    if matches!(state, State::Words(_))
        && text.trim().is_empty()
        && post.said.as_ref().is_ok_and(bare)
    {
        return Err(INVALID);
    }
    let removes = state == State::Removed;
    let signed = client.sign_change(channel, op, created, post.wrote, state, text)?;
    let outcome = client.change(&signed, text).await?;
    let (state, post) = match outcome {
        Outcome::Gone { message, removed } => return Ok(gone(message, removed)),
        Outcome::Saved(post) => ("saved", post),
        Outcome::Changed(post) => ("changed", post),
    };
    if removes {
        profile.db.execute(
            "INSERT OR REPLACE INTO removals(scope,channel,message,record,clock,again)
             VALUES(?,?,?,?,?,0)",
            params![group, channel, id, signed, clock(post.clock)?],
        )?;
    }
    profile.file_checks.signed.remember(group, &post);
    Ok(json!({"state": state, "message": told(&mut client, &post).await?}))
}

fn gone(message: Id, removed: bool) -> Value {
    let reason = if removed { "removed" } else { "expired" };
    json!({"state": "gone", "messageId": hex::encode(message), "reason": reason})
}

/// A message that came with the answer to a write. The write is in: if the
/// message changed since, the app sends it once more and gets it as it is then.
async fn told(client: &mut Client<'_, Binding>, post: &Post) -> Result<Value> {
    let busy = |e| if e == CHANGED { Failure("busy") } else { e };
    whole(client, post).await.map_err(busy)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct React {
    group_id: String,
    channel_id: String,
    message_id: String,
    emoji: String,
    on: bool,
}

/// `groups.react`: one emoji of this member, on or off.
pub(super) async fn react(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: React = object(input)?;
    let (channel, id) = (fixed(&req.channel_id)?, fixed(&req.message_id)?);
    if !valid_emoji(&req.emoji) {
        return Err(INVALID);
    }
    let mut client = connect(&profile.groups, &req.group_id).await?;
    let post = client.react(channel, id, &req.emoji, req.on).await?;
    profile.file_checks.signed.remember(&req.group_id, &post);
    let message = told(&mut client, &post).await?;
    Ok(json!({"groupId": req.group_id, "channelId": req.channel_id, "message": message}))
}

fn clock(clock: u64) -> Result<i64> {
    i64::try_from(clock).map_err(|_| INVALID)
}

/// A watch of a channel goes on from `place`. If the server was restored from
/// a copy, what this device removed after that place may be back: all of it,
/// if the app has no place or the server never got to it. In that case the
/// numbers began again lower, so of what was read only the server's word counts.
pub(super) fn went_on(
    profile: &mut Profile,
    group: &str,
    place: Option<Place>,
    on: &Watched,
) -> Result<()> {
    let known = place.filter(|_| !on.reset).map(|place| place.clock);
    let tx = profile.db.transaction()?;
    tx.execute(
        "UPDATE removals SET again=1 WHERE scope=? AND channel=? AND clock>?",
        params![
            group,
            on.channel,
            known.map(clock).transpose()?.unwrap_or(-1)
        ],
    )?;
    if on.reset {
        tx.execute(
            "UPDATE positions SET head=? WHERE scope=? AND channel=?",
            params![clock(on.read.unwrap_or(0))?, group, on.channel],
        )?;
        super::transfer_scan::drop_channel(&tx, group, &on.channel)?;
    }
    tx.commit()?;
    Ok(())
}

/// Whether something this device removed may be back.
pub(super) fn may_be_back(profile: &Profile, group: &str) -> Result<bool> {
    let marked = "SELECT EXISTS(SELECT 1 FROM removals WHERE scope=? AND again)";
    Ok(profile.db.query_row(marked, [group], |r| r.get(0))?)
}

/// Look at what may be back, and remove what is. What can't be done now waits
/// for the next watch.
pub(super) async fn remove_again(profile: &mut Profile, group: &str) -> Result<()> {
    let marked: Vec<(Id, Id, Vec<u8>)> = profile
        .db
        .prepare(
            "SELECT channel,message,record FROM removals WHERE scope=? AND again ORDER BY channel",
        )?
        .query_map([group], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut client = connect(&profile.groups, group).await?;
    let channels = marked.chunk_by(|a, b| a.0 == b.0);
    for part in channels.flat_map(|of_one| of_one.chunks(MAX_IDS)) {
        let ids: Vec<Id> = part.iter().map(|(_, id, _)| *id).collect();
        let posts = match client.posts(part[0].0, &ids).await {
            Ok((_, posts)) => posts,
            // The channel is gone, or no longer this person's.
            Err(Error::Denied) => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        for (_, id, record) in part {
            // Its clock as the server counts now, whoever removed it.
            let removed = match posts.iter().find(|post| post.id() == *id) {
                Some(post) if post.said.is_err() => Some(post.clock),
                Some(_) => match client.change(record, "").await {
                    Ok(Outcome::Saved(post) | Outcome::Changed(post)) => Some(post.clock),
                    // No longer this person's to remove.
                    Ok(Outcome::Gone { .. })
                    | Err(Error::Denied | Error::Conflict | Error::Request) => None,
                    Err(e) => return Err(e.into()),
                },
                // Not kept there any more.
                None => None,
            };
            match removed {
                Some(at) => profile.db.execute(
                    "UPDATE removals SET again=0,clock=? WHERE scope=? AND message=?",
                    params![clock(at)?, group, id],
                )?,
                None => profile.db.execute(
                    "DELETE FROM removals WHERE scope=? AND message=?",
                    params![group, id],
                )?,
            };
        }
    }
    Ok(())
}

/// Leave out of a live message what a frame has no room for.
fn fit(m: &mut Value, room: usize) -> Result<usize> {
    for part in ["reactions", "answer", "files", "text"] {
        let size = size(m)?;
        if size <= room {
            return Ok(size);
        }
        let from = if part == "answer" {
            m.get_mut(part)
        } else {
            Some(&mut *m)
        };
        let Some(from) = from.and_then(Value::as_object_mut) else {
            continue;
        };
        let left_out = match part {
            "answer" => from.remove("message"),
            // The names belong to the words.
            "text" => {
                from.remove("mentions");
                from.remove("people");
                from.insert("text".into(), json!(""))
            }
            part => from.remove(part),
        };
        if left_out.is_some() {
            lacks(m, part);
        }
    }
    size(m)
}

/// New and changed messages of a channel as events of a watch. What the
/// server told in one can need several frames here. Each has the place it
/// goes up to, so an app that stops between two misses nothing.
pub(super) fn events(
    group: &str,
    channel: Id,
    place: Place,
    posts: &[Post],
    more: bool,
) -> Result<Vec<Value>> {
    let event = |messages: Vec<Value>, clock: u64, more: bool| {
        let place = Place { clock, ..place };
        let mut event = json!({
            "ev": "groups.changed",
            "reason": "messages",
            "groupId": group,
            "channelId": hex::encode(channel),
            "place": hex::encode(place.encode()),
            "clock": clock.to_string(),
            "messages": messages,
        });
        if more {
            event["more"] = json!(true);
        }
        event
    };
    let room = FRAME - SPARE - group.len();
    let (mut out, mut held, mut used) = (Vec::new(), Vec::new(), 0);
    let mut clock = 0;
    for post in posts {
        let mut m = message(post);
        let size = fit(&mut m, room)? + 1;
        if used + size > room && !held.is_empty() {
            out.push(event(std::mem::take(&mut held), clock, true));
            used = 0;
        }
        used += size;
        held.push(m);
        clock = post.clock;
    }
    out.push(event(held, place.clock, more));
    Ok(out)
}
