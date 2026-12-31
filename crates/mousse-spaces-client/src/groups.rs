mod abilities;

/// The abilities in `declared` this build knows, sorted.
pub(crate) fn known_abilities(declared: &[String]) -> std::collections::BTreeSet<String> {
    abilities::known(declared)
}
mod agree;
mod agreements;
mod approval_source;
mod approval_trigger;
mod approvals;
mod asks;
mod audience;
mod drafts;
mod private;
mod roles;
pub use roles::METHODS as PERMISSION_METHODS;
mod account;
mod bot_binds;
mod bot_limits;
mod bots;
mod commands;
mod creation;
mod devices;
mod files;
mod genesis;
mod hosted;
mod join;
mod servers;
pub(crate) use files::{has_column, FileChecks};
pub use join::preview_hosted_join;
#[cfg(test)]
mod abilities_live;
#[cfg(test)]
mod approval_trigger_live;
#[cfg(test)]
mod approvals_live;
#[cfg(test)]
mod asks_live;
mod authority;
#[cfg(test)]
mod files_live;
mod handoff;
mod history;
mod outbox;
mod owner;
mod owner_ops;
mod owner_stream;
mod personal;
mod personal_io;
mod personal_rights;
mod policy;
mod policy_local;
mod policy_source;
mod publication;
mod reactions;
mod receipt_log;
mod receipts;
mod requests;
#[cfg(test)]
mod requests_live;
#[cfg(test)]
mod tests;
mod tools;
mod transfer;
mod transfer_scan;
mod unread;
mod wake;

use crate::{
    object,
    profile::{fixed, pinned, Admission, Binding, Home, Pins, Profile, Supplied, PASS_REQUIRED},
    Failure, Operation, Result, DENIED, FULL, INVALID, UNAVAILABLE,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use spaces_client::{Ahead, ChannelSummary, Client, GroupDirectory};
use spaces_core::{wire::MAX, Id};
use std::time::{Duration, Instant};

/// The longest one Group may take while listing, well under the deadline of
/// the whole request.
const GROUP_TIMEOUT: Duration = Duration::from_secs(20);
/// A server that kept us waiting this long is not asked again in this listing.
const SLOW: Duration = Duration::from_secs(5);

fn present<'de, D, T>(d: D) -> std::result::Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct List {
    #[serde(default, deserialize_with = "present")]
    cursor: Option<String>,
    #[serde(default)]
    unreachable: Option<Unreachable>,
}

/// The parent could not get a pass for this Group.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Unreachable {
    group_id: String,
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Channel {
    group_id: String,
    channel_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Info {
    group_id: String,
    #[serde(default)]
    include_look: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Open {
    group_id: String,
    channel_id: String,
    #[serde(default, deserialize_with = "present")]
    after: Option<String>,
    #[serde(default)]
    include_meta: bool,
    /// Sends of this profile to name in the reply, where they are on the page.
    #[serde(default, deserialize_with = "present")]
    client_message_ids: Option<Vec<String>>,
}

/// How logging in to one enrolled Group ended. Short-lived, so the size
/// of the open client does not matter.
#[allow(clippy::large_enum_variant)]
enum Login<'a> {
    Open(spaces_client::Result<Client<'a, Binding>>),
    /// The node refused a fresh pass once; another one was asked for.
    Refused,
}

/// A connection to one enrolled Group: the one kept since the last request
/// ([`Binding::kept`]), or else a new one ([`sign_in`]). The server checks
/// access on every request, not here: a caller that acts on this alone, with
/// no request after it, asks for `revision` first.
async fn login(entry: &Binding) -> Result<Login<'_>> {
    let (endpoint, pass) = match &entry.home {
        Home::Plus(hosted) => {
            let s = hosted.usable()?;
            (s.endpoint.into(), Some((hosted, s.pass, s.expires)))
        }
        Home::Private(server) => (server.clone(), None),
    };
    let kept = entry.kept.take(&endpoint, entry, entry.group, entry);
    let Some(mut client) = kept.await else {
        return sign_in(entry).await;
    };
    if let Some((hosted, pass, expires)) = pass {
        // A pass that came while the connection was in use.
        if client.pass_ends().is_none_or(|end| end < expires) && client.reauth(pass).await.is_err()
        {
            // A sign-in finds out why.
            return sign_in(entry).await;
        }
        if hosted.is_fresh() && client.pass_ends() == Some(expires) {
            hosted.accepted();
        }
    }
    Ok(Login::Open(Ok(client)))
}

/// Log in to one enrolled Group, at its own server and no other, on a new
/// connection. A hosted Group uses the node and `open`
/// pass its parent supplied; without a live pass this fails with
/// `pass_required` and raises `pass.needed`. A node that refuses a pass it
/// may have accepted before is treated the same way, so the parent fetches
/// a fresh one. A node that refuses a fresh pass twice in a row does not
/// admit this device (revoked, reinstalled, or enrollment off): that is
/// `access_denied`, and no further pass is asked for.
async fn sign_in(entry: &Binding) -> Result<Login<'_>> {
    let hosted = match &entry.home {
        Home::Plus(hosted) => hosted,
        Home::Private(server) => {
            let opened = server.open_with_signer(entry, entry.group).await;
            return Ok(Login::Open(
                opened.map(|client| client.keep(&entry.kept, server, entry)),
            ));
        }
    };
    let s = hosted.usable()?;
    let fresh = hosted.is_fresh();
    let opened = s
        .endpoint
        .open_managed_signer(entry, entry.group, s.pass)
        .await;
    match &opened {
        Ok(_) => hosted.accepted(),
        Err(spaces_client::Error::Denied) if fresh => {
            if hosted.refuse(spaces_client::now().unwrap_or(1)) {
                return Err(DENIED);
            }
            return Ok(Login::Refused);
        }
        Err(spaces_client::Error::Denied) => {
            hosted.reject();
            return Err(PASS_REQUIRED);
        }
        Err(_) => {}
    }
    Ok(Login::Open(opened.map(|client| {
        client.keep(&entry.kept, &s.endpoint, entry)
    })))
}

/// For a client that found its kept connection lost.
impl spaces_client::SignIn<Binding> for Binding {
    fn sign_in(&self) -> spaces_client::SigningIn<'_, Binding> {
        use spaces_client::Error;
        Box::pin(async {
            match sign_in(self).await {
                Ok(Login::Open(opened)) => opened,
                Ok(Login::Refused) | Err(PASS_REQUIRED) => Err(Error::PassRequired),
                Err(DENIED) => Err(Error::Denied),
                Err(UNAVAILABLE) => Err(Error::Transport),
                Err(_) => Err(Error::StorageUnavailable),
            }
        })
    }
}

fn opened(login: Login<'_>) -> Result<Client<'_, Binding>> {
    match login {
        Login::Open(opened) => Ok(opened?),
        Login::Refused => Err(PASS_REQUIRED),
    }
}

fn binding<'a>(groups: &'a [Binding], handle: &str) -> Result<&'a Binding> {
    groups.iter().find(|g| g.handle == handle).ok_or(DENIED)
}

async fn connect<'a>(groups: &'a [Binding], handle: &str) -> Result<Client<'a, Binding>> {
    opened(login(binding(groups, handle)?).await?)
}

/// A new connection, where the sign-in itself is asked for: a live watch has
/// one of its own, a saved command's receipt may be of a device that left, and
/// a device whose account list ran out opens with the next one instead.
async fn connect_anew<'a>(groups: &'a [Binding], handle: &str) -> Result<Client<'a, Binding>> {
    opened(sign_in(binding(groups, handle)?).await?)
}

/// True until a newly enrolled device has seen this Group's channels once.
fn awaiting_baseline(db: &Connection, handle: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM baselines WHERE scope=?)",
        [handle],
        |r| r.get(0),
    )?)
}

/// How many of the messages after `read` this device sent itself, by the
/// sequences the server acknowledged. A send without a receipt yet is not
/// known here, and still counts as unread until its receipt is.
fn own_sends(db: &Connection, handle: &str, c: &ChannelSummary, read: u64) -> Result<u64> {
    if c.head <= read {
        return Ok(0);
    }
    let (Ok(after), Ok(head)) = (i64::try_from(read), i64::try_from(c.head)) else {
        return Ok(0);
    };
    let own: i64 = db.query_row(
        "SELECT count(DISTINCT seq) FROM drafts
         WHERE scope=? AND channel=? AND seq>? AND seq<=?",
        params![handle, c.id, after, head],
        |row| row.get(0),
    )?;
    Ok(u64::try_from(own).unwrap_or(0))
}

/// One channel's entry. `server` is the server's count of messages after the
/// read that are not the member's own from any device, when it gave one.
fn summary(
    db: &Connection,
    handle: &str,
    c: &ChannelSummary,
    server: Option<u64>,
) -> Result<Value> {
    let mut seen: Option<i64> = db
        .query_row(
            "SELECT head FROM positions WHERE scope=? AND channel=?",
            params![handle, c.id],
            |row| row.get(0),
        )
        .optional()?;
    // A newly enrolled device starts each channel read at its first observed
    // head. Only this device's position moves; the shared one is untouched.
    if seen.is_none() && awaiting_baseline(db, handle)? {
        let head = i64::try_from(c.head).map_err(|_| INVALID)?;
        db.execute(
            "INSERT OR IGNORE INTO positions VALUES(?,?,?)",
            params![handle, c.id, head],
        )?;
        seen = Some(head);
    }
    let read = (seen.unwrap_or_default() as u64).max(c.max_read.unwrap_or(0));
    // Purged messages are never unread.
    let read = read.max(c.floor);
    let after = c.head.saturating_sub(read);
    let unread = match server {
        // Never more than the head shows, should messages arrive in between.
        Some(count) => count.min(after),
        None => after.saturating_sub(own_sends(db, handle, c, read)?),
    }
    .min(u32::MAX as u64);
    let mut out = json!({"channelId":hex::encode(c.id),"name":c.name,"isGeneral":c.is_general,"unread":unread});
    if let Some(max_read) = c.max_read {
        out["maxRead"] = json!(max_read.to_string());
    }
    Ok(out)
}

fn directory(
    db: &Connection,
    handle: &str,
    d: GroupDirectory,
    detail: bool,
    include_look: bool,
    counts: &unread::Counts,
) -> Result<Value> {
    let baseline = awaiting_baseline(db, handle)?;
    let channels = d
        .channels
        .iter()
        .map(|c| summary(db, handle, c, counts.get(&c.id).copied()))
        .collect::<Result<Vec<_>>>()?;
    if baseline {
        // Every channel now has a position: the baseline is complete.
        db.execute("DELETE FROM baselines WHERE scope=?", [handle])?;
    }
    // Kept for the list while the Group cannot be reached.
    db.execute(
        "INSERT INTO names VALUES(?,?) ON CONFLICT(scope) DO UPDATE
         SET name=excluded.name WHERE name!=excluded.name",
        [handle, &d.settings.name],
    )?;
    let mut output = json!({
        "groupId":handle,"name":d.settings.name,"revision":d.settings.revision.to_string(),
        "myMemberId":hex::encode(d.my_member_id),"role":d.role,
        "membersCanAddChannels":d.settings.members_can_add_channels,
        "membersCanInvite":d.settings.members_can_invite,"channels":channels
    });
    if detail {
        output["retentionDays"] = json!(d.settings.retention_days);
        output["members"] = Value::Array(
            d.members
                .into_iter()
                .map(|m| {
                    json!({
                        "memberId":hex::encode(m.id),"name":m.name,"role":m.role
                    })
                })
                .collect(),
        );
        output["bots"] = Value::Array(
            d.bots
                .into_iter()
                .map(|b| {
                    let mut entry = json!({
                        "botId": hex::encode(b.id), "name": b.name,
                        "ownerMemberId": hex::encode(b.owner_member_id),
                        "online": b.online && !b.inactive
                    });
                    if b.inactive {
                        entry["inactive"] = json!(true);
                    }
                    if include_look {
                        if let Some(look) = b.look {
                            entry["look"] = json!(look);
                        }
                    }
                    entry
                })
                .collect(),
        );
    }
    Ok(output)
}

#[cfg(test)]
async fn listed_directory(
    opened: spaces_client::Result<Client<'_, Binding>>,
) -> Result<Option<GroupDirectory>> {
    match opened {
        Ok(mut client) => read_directory(&mut client).await,
        Err(spaces_client::Error::Denied) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// The directory on an open session. Authorization can change between login
/// and any page of the directory: omit only this enrollment.
async fn read_directory(client: &mut Client<'_, Binding>) -> Result<Option<GroupDirectory>> {
    match client.group_directory().await {
        Err(spaces_client::Error::Denied) => Ok(None),
        other => other.map(Some).map_err(Into::into),
    }
}

/// One Group's directory, or `None` when access ended during the read.
/// `seal` is this Group's seal key, read before any await so the list stays
/// `Send` (a shared database handle is not).
async fn look(
    seal: Option<mousse_net_core::identity::SoftwareKey>,
    local: Option<unread::Local>,
    entry: &Binding,
) -> Result<Option<(GroupDirectory, genesis::Seen, unread::Counts)>> {
    let now = spaces_client::now().map_err(|_| UNAVAILABLE)?;
    // A device the node just refused is not logged in again while listing.
    if let Some(hosted) = entry.hosted() {
        if hosted.refused_recently(now) {
            return Err(DENIED);
        }
    }
    match login(entry).await? {
        Login::Open(opened) => {
            let (opened, seen) = genesis::status(opened).await;
            let mut client = match opened {
                Ok(client) => client,
                Err(spaces_client::Error::Denied) => return Ok(None),
                Err(error) => return Err(error.into()),
            };
            // The directory first: a refused enrollment may close the session.
            let Some(directory) = read_directory(&mut client).await? else {
                return Ok(None);
            };
            // A member can be sealed to from its first list with a verified
            // genesis on. A failed enrollment never costs the list.
            if let (Some(seal), genesis::Seen::Held(_)) = (seal.as_ref(), &seen) {
                private::enroll_with(seal, &entry.handle, &mut client).await;
            }
            // Access that ended before the count is a refused directory read.
            let Ok(counts) =
                unread::ask(&mut client, entry, local.as_ref(), &directory.channels).await
            else {
                return Ok(None);
            };
            Ok(Some((directory, seen, counts)))
        }
        Login::Refused => Err(DENIED),
    }
}

/// A Group that cannot be read right now, with the reason and its last known
/// name. It holds no other detail: nothing about it was checked.
fn unreachable(db: &Connection, entry: &Binding, code: &str) -> Result<Value> {
    let name: Option<String> = db
        .query_row(
            "SELECT name FROM names WHERE scope=?",
            [&entry.handle],
            |r| r.get(0),
        )
        .optional()?;
    let name = name.unwrap_or_else(|| hosted::unnamed(entry.group));
    Ok(json!({"groupId":entry.handle,"name":name,"unreachable":code,"channels":[]}))
}

/// One enrolled Group per page, so a Group never costs another its place:
/// whatever is wrong with one is an entry, not a failed list.
async fn list(profile: &mut Profile, req: List) -> Result<Value> {
    // Discovered-only hosted Spaces come after every enrolled Group, on the
    // last page. Enrolled pages must point onward while any remain.
    let discovered = hosted::discovered_entries(profile)?;
    // The Groups this session may see: hosted ones only from version 2.
    let shown: Vec<usize> = (0..profile.groups.len())
        .filter(|&i| profile.hosted_visible || profile.groups[i].hosted().is_none())
        .collect();
    let at = match req.cursor {
        None => {
            profile.silent.clear();
            0
        }
        Some(cursor) => {
            let last = shown
                .iter()
                .position(|&i| profile.groups[i].handle == cursor);
            last.ok_or(INVALID)? + 1
        }
    };
    let Some(&index) = shown.get(at) else {
        // Read-only discovered-only hosted rows, listed without logging in or generating keys.
        return Ok(json!({ "groups": discovered }));
    };
    let entry = &profile.groups[index];
    let address = match &entry.home {
        Home::Plus(hosted) => hosted.address(),
        Home::Private(server) => Some(server.address.clone()),
    };
    let mut reached = false;
    let reported = req.unreachable.filter(|u| u.group_id == entry.handle);
    let group = if let Some(Unreachable { code, .. }) = reported {
        // Plus does not know this person in the Group: leave it out.
        match code.as_str() {
            "not_found" => None,
            code => Some(unreachable(&profile.db, entry, code)?),
        }
    } else {
        let began = Instant::now();
        let seen = if address.as_ref().is_some_and(|a| profile.silent.contains(a)) {
            Err(UNAVAILABLE)
        } else {
            let seal = private::seal_key(&profile.db, &entry.handle).ok();
            let local = unread::Local::read(&profile.db, &entry.handle).ok();
            tokio::time::timeout(GROUP_TIMEOUT, look(seal, local, entry))
                .await
                .unwrap_or(Err(UNAVAILABLE))
        };
        if seen == Err(UNAVAILABLE) && began.elapsed() >= SLOW {
            profile.silent.extend(address);
        }
        match seen {
            Ok(Some((d, seen, counts))) => {
                reached = true;
                genesis::observe(&profile.db, &entry.handle, &d, &seen);
                Some(directory(
                    &profile.db,
                    &entry.handle,
                    d,
                    false,
                    false,
                    &counts,
                )?)
            }
            Ok(None) => None,
            // Plus still lists the Space for this person: show it as discovered,
            // so opening it reports why. Otherwise leave it out.
            Err(DENIED) => hosted::refused_entry(profile, entry.group)?,
            Err(PASS_REQUIRED) => return Err(PASS_REQUIRED),
            Err(other) => Some(unreachable(&profile.db, entry, other.code())?),
        }
    };
    let mut result = json!({"groups":Vec::from_iter(group)});
    if at + 1 < shown.len() || !discovered.is_empty() {
        result["next"] = json!(entry.handle);
    }
    if reached {
        let handle = entry.handle.clone();
        genesis::retry(profile, &handle).await;
        // Asks lost after their send, checked afresh; never fails the list.
        private::retry_asks(profile, &handle).await;
    }
    Ok(result)
}

fn counter(s: &str) -> Result<u64> {
    let n = s.parse::<u64>().map_err(|_| INVALID)?;
    if n > MAX || n.to_string() != s {
        return Err(INVALID);
    }
    Ok(n)
}

/// The signed hashes of the file records on a page, for `groups.files.read`.
fn remember_files(checks: &mut FileChecks, scope: &str, rows: &[spaces_client::Row]) {
    for row in rows {
        if let Some(record) = &row.files {
            checks.remember(scope, row.message.id, record);
        }
    }
}

/// The text to show for `row`: a long message's whole body (`parts-v1`),
/// read and checked against its record, else the message's own text (for a
/// long one read without `parts-v1`, its bounded lead-in).
async fn full_text<K: spaces_client::SpaceSigner + ?Sized>(
    client: &mut spaces_client::Client<'_, K>,
    row: &spaces_client::Row,
) -> Result<Option<String>> {
    if row.body.is_none() || !client.supports_parts() {
        return Ok(None);
    }
    Ok(Some(client.long_text(row).await?))
}

fn message_json(
    row: &spaces_client::Row,
    text: Option<String>,
    include_meta: bool,
    sent: Option<&&str>,
) -> Value {
    let mut message = json!({
        "messageId": hex::encode(row.message.id),
        "sequence": row.seq.to_string(),
        "memberId": hex::encode(row.message.member),
        "created": row.message.created,
        "committed": row.committed,
        "text": text.as_deref().unwrap_or(&row.message.text)
    });
    if let Some(token) = sent {
        message["clientMessageId"] = json!(token);
    }
    files::annotate(&mut message, row.files.as_ref());
    if include_meta {
        if let Some(meta) = &row.meta {
            if let Some(bot) = meta.bot {
                message["botId"] = json!(hex::encode(bot));
            }
            // One list: the annotation's mentions and the extension's.
            let mentions = row.mentions();
            if !mentions.is_empty() {
                message["mentions"] = json!(mentions.iter().map(hex::encode).collect::<Vec<_>>());
            }
        }
    }
    message
}

async fn open(profile: &mut Profile, req: Open) -> Result<Value> {
    let asked = req.client_message_ids.as_deref();
    outbox::check(profile, asked)?;
    let group_id = hosted::resolve_or_enroll_discovered(profile, &req.group_id)?;
    let id: Id = fixed(&req.channel_id)?;
    let after = req.after.as_deref().map(counter).transpose()?;
    let mut client = connect(&profile.groups, &group_id).await?;
    // Whether this device had read this channel before this open; checked
    // before a new device's baseline is set.
    let had_local: Option<i64> = profile
        .db
        .query_row(
            "SELECT head FROM positions WHERE scope=? AND channel=?",
            params![group_id, id],
            |row| row.get(0),
        )
        .optional()?;
    if awaiting_baseline(&profile.db, &group_id)? {
        let view = client.group_directory().await?;
        directory(
            &profile.db,
            &group_id,
            view,
            false,
            false,
            &Default::default(),
        )?;
    }
    let history = client.history(id, None).await?;
    // Purged sequences cannot be delivered; start after the retention floor.
    let after = after.map(|seq| seq.max(history.floor.min(history.head)));
    if let Some(seq) = after {
        if seq > history.head {
            return Err(INVALID);
        }
        if history.head - seq > history.rows.len() as u64 {
            return Err(FULL);
        }
    }
    let mut result = json!({"groupId":group_id,"channelId":req.channel_id,
        "head":history.head.to_string(),"messages":[]});
    // Messages up to the floor were removed by retention; say so when there are any.
    if history.floor > 0 {
        if profile.floorless {
            return Err(Failure("update_required"));
        }
        result["floor"] = json!(history.floor.min(history.head).to_string());
    }
    // Owner decision #3: first open on a new device seeds local positions at
    // the observed head WITHOUT advancing the shared read position. Subsequent
    // reads advance synced read state when the server negotiated read-sync.
    let syncs = had_local.is_some() && client.supports_read_sync();
    // Budget the frame tag, the widest reply ID and the read position, which
    // is only known once the page is marked as read. The signed page is bounded
    // separately and JSON escaping can expand its text several times over.
    let head = history.head.to_string();
    let mut frame = json!({"re":u32::MAX,"result":&result});
    if syncs {
        frame["result"]["maxRead"] = json!(head);
    }
    let mut size = 1 + serde_json::to_vec(&frame).map_err(|_| FULL)?.len();
    let sent = outbox::sent(&profile.db, &client, &group_id, id, asked, &history.rows)?;
    remember_files(&mut profile.file_checks, &group_id, &history.rows);
    let mut messages = Vec::new();
    for row in history.rows {
        if row.seq <= after.unwrap_or_default() {
            break;
        }
        let text = full_text(&mut client, &row).await?;
        let message = message_json(&row, text, req.include_meta, sent.get(&row.seq));
        let with = size
            + serde_json::to_vec(&message).map_err(|_| FULL)?.len()
            + usize::from(!messages.is_empty());
        if with > crate::FRAME {
            // One message larger than a frame by itself (thousands of files)
            // goes out alone, and the reply goes in parts (`groups.reply.parts`).
            // It is never refused while it is the only message left to cover,
            // or no page would ever get past it.
            if messages.is_empty() && after.is_none_or(|seq| row.seq == seq + 1) {
                size = with;
                messages.push(message);
                break;
            }
            // Only an initial open may omit older messages. An explicit
            // continuation must cover every sequence or leave unread intact.
            if after.is_some() || messages.is_empty() {
                return Err(FULL);
            }
            break;
        }
        size = with;
        messages.push(message);
    }
    messages.reverse();
    result["messages"] = Value::Array(messages);
    profile.db.execute(
        "INSERT INTO positions VALUES(?,?,?)
        ON CONFLICT(scope,channel) DO UPDATE SET head=max(head,excluded.head)",
        params![group_id, id, history.head as i64],
    )?;
    if syncs {
        if let Ok(Some(max_read)) = client.advance_read(id, history.head).await {
            let max_read = max_read.to_string();
            // Another device may have read past this page meanwhile. Then the
            // number can be longer than `head`. The page is marked as read by
            // now, so it goes out without the position rather than not at all.
            if size + max_read.len().saturating_sub(head.len()) <= crate::FRAME {
                result["maxRead"] = json!(max_read);
            }
        }
    }
    Ok(result)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Older {
    group_id: String,
    channel_id: String,
    before: String,
    #[serde(default)]
    include_meta: bool,
    #[serde(default, deserialize_with = "present")]
    client_message_ids: Option<Vec<String>>,
}

/// Messages just before `before`, ascending. Read positions are unchanged.
/// Page on with the lowest returned sequence until it is "1" or none remain.
async fn history(profile: &mut Profile, req: Older) -> Result<Value> {
    let asked = req.client_message_ids.as_deref();
    outbox::check(profile, asked)?;
    let id: Id = fixed(&req.channel_id)?;
    let before = counter(&req.before)?;
    if before == 0 {
        return Err(INVALID);
    }
    let mut client = connect(&profile.groups, &req.group_id).await?;
    let page = client.history(id, Some(before)).await?;
    let mut result = json!({"groupId":req.group_id,"channelId":req.channel_id,
        "head":page.head.to_string(),"messages":[]});
    if page.floor > 0 {
        if profile.floorless {
            return Err(Failure("update_required"));
        }
        result["floor"] = json!(page.floor.min(page.head).to_string());
    }
    let mut size = 1 + serde_json::to_vec(&json!({"re":u32::MAX,"result":&result}))
        .map_err(|_| FULL)?
        .len();
    let sent = outbox::sent(&profile.db, &client, &req.group_id, id, asked, &page.rows)?;
    remember_files(&mut profile.file_checks, &req.group_id, &page.rows);
    let mut messages = Vec::new();
    // Rows arrive newest first. Keep the contiguous run that fits next to `before`.
    for row in page.rows {
        let text = full_text(&mut client, &row).await?;
        let message = message_json(&row, text, req.include_meta, sent.get(&row.seq));
        size += serde_json::to_vec(&message).map_err(|_| FULL)?.len()
            + usize::from(!messages.is_empty());
        if size > crate::FRAME {
            // A message larger than a frame by itself goes out alone, in
            // parts (`groups.reply.parts`), so the next page goes on past it.
            if messages.is_empty() {
                messages.push(message);
            }
            break;
        }
        messages.push(message);
    }
    messages.reverse();
    result["messages"] = Value::Array(messages);
    Ok(result)
}

/// Make an operation's future inside this call and return it boxed. In a
/// debug build every match arm's temporary gets a stack slot of its own, so
/// `Box::pin(op(..)).await` in [`dispatch`] made its frame the sum of every
/// operation's future (about 775 KiB; mousse-spaces#224). Made here, the
/// future is moved to the heap before this frame returns, and `dispatch`
/// holds only the box.
#[inline(never)]
fn boxed<Fut: std::future::Future, F: FnOnce() -> Fut>(make: F) -> std::pin::Pin<Box<Fut>> {
    Box::pin(make())
}

/// Device and private-server creation operations.
async fn owned(profile: &mut Profile, op: Operation, input: &str) -> Result<Value> {
    match op {
        Operation::Create => boxed(move || create(profile, input)).await,
        Operation::Devices => boxed(move || devices::devices(profile, input)).await,
        Operation::Account => boxed(move || account::account(profile, input)).await,
        Operation::ServersList => servers::list(profile, input),
        Operation::ServersRemove => servers::remove(profile, input),
        Operation::ServerReview => boxed(move || servers::review(profile, input)).await,
        Operation::ServerTrust => servers::trust(profile, input),
        Operation::Protect => creation::protect(profile, input),
        Operation::Connect => creation::connect(profile, input),
        Operation::Confirm => boxed(move || creation::confirm(profile, input)).await,
        Operation::Status => boxed(move || creation::status(profile, input)).await,
        _ => Err(INVALID),
    }
}

/// A string target is a hosted Group; `{serverHandle}` is a private server.
async fn create(profile: &mut Profile, input: &str) -> Result<Value> {
    let hosted = serde_json::from_str::<Value>(input)
        .map_err(|_| INVALID)?
        .get("target")
        .is_some_and(Value::is_string);
    if hosted {
        boxed(move || hosted::create(profile, input)).await
    } else {
        boxed(move || creation::create(profile, input)).await
    }
}

/// `groups.list` names a discovered hosted Group by a handle of its own until
/// this device enrolls in it (`groups.info`, `groups.open` or `groups.watch`),
/// and by its binding's handle after. Once enrolled, every op takes either:
/// the listed handle in `groupId` becomes the binding's. Nothing is enrolled
/// here, and any other handle is left as it is. `None` when nothing changes.
fn bind_named(profile: &Profile, input: &str) -> Option<String> {
    if !profile.hosted_visible {
        return None;
    }
    let mut value = serde_json::from_str::<Value>(input).ok()?;
    let handle = value.get("groupId")?.as_str()?;
    let bound = bound_handle(profile, handle);
    if bound == handle {
        return None;
    }
    value["groupId"] = json!(bound);
    Some(value.to_string())
}

/// The binding a discovered handle names once this device has enrolled in
/// its Group, without enrolling; otherwise `handle` itself.
pub(crate) fn bound_handle(profile: &Profile, handle: &str) -> String {
    profile
        .groups
        .iter()
        .find(|g| {
            g.hosted().is_some() && hosted::discovered_handle(profile.profile_id, g.group) == handle
        })
        .map_or_else(|| handle.to_owned(), |g| g.handle.clone())
}

pub(crate) async fn dispatch(profile: &mut Profile, op: Operation, input: &str) -> Result<Value> {
    // Setup (protect, connect, confirm, status) works before the first
    // trusted server: connect answers `new` and confirm needs a trusted
    // candidate. Bot setup needs a private server.
    if profile.servers.is_empty() && matches!(op, Operation::BotsPrepare | Operation::BotsApprove) {
        return Err(Failure("unsupported"));
    }
    if !profile.hosted_visible {
        // A version 1 session cannot satisfy passes: hosted Groups do not
        // exist for it, under any operation.
        if matches!(
            op,
            Operation::Create
                | Operation::CreateStatus
                | Operation::PassSupply
                | Operation::IssuersSet
        ) {
            return Err(Failure("unsupported"));
        }
        let named = serde_json::from_str::<Value>(input)
            .ok()
            .and_then(|v| v.get("groupId").and_then(Value::as_str).map(str::to_owned));
        if let Some(handle) = named {
            if profile
                .groups
                .iter()
                .any(|g| g.handle == handle && g.hosted().is_some())
            {
                return Err(DENIED);
            }
        }
    }
    let bound = bind_named(profile, input);
    let input = bound.as_deref().unwrap_or(input);
    match op {
        Operation::List => list(profile, object(input)?).await,
        Operation::Info => {
            let req: Info = object(input)?;
            let group_id = hosted::resolve_or_enroll_discovered(profile, &req.group_id)?;
            let mut client = connect(&profile.groups, &group_id).await?;
            let directory_view = client.group_directory().await?;
            let local = unread::Local::read(&profile.db, &group_id)?;
            let entry = profile.groups.iter().find(|g| g.handle == group_id);
            let entry = entry.ok_or(DENIED)?;
            let channels = &directory_view.channels;
            let counts = unread::ask(&mut client, entry, Some(&local), channels).await?;
            directory(
                &profile.db,
                &group_id,
                directory_view,
                true,
                req.include_look,
                &counts,
            )
        }
        Operation::ChannelInfo => {
            let req: Channel = object(input)?;
            let id = fixed(&req.channel_id)?;
            let mut client = connect(&profile.groups, &req.group_id).await?;
            let info = client.channel_info(id).await?;
            let local = unread::Local::read(&profile.db, &req.group_id)?;
            let channel = std::slice::from_ref(&info.summary);
            let entry = profile.groups.iter().find(|g| g.handle == req.group_id);
            let entry = entry.ok_or(DENIED)?;
            let counts = unread::ask(&mut client, entry, Some(&local), channel).await?;
            let server = counts.get(&id).copied();
            let mut result = summary(&profile.db, &req.group_id, &info.summary, server)?;
            result["groupId"] = json!(req.group_id);
            result["revision"] = json!(info.revision.to_string());
            result["memberIds"] =
                json!(info.member_ids.iter().map(hex::encode).collect::<Vec<_>>());
            result["botIds"] = json!(info.bot_ids.iter().map(hex::encode).collect::<Vec<_>>());
            result["canManage"] = json!(info.can_manage);
            result["adminsOnly"] = json!(info.admins_only);
            result["muted"] = json!(info.muted);
            Ok(result)
        }
        Operation::Audience => boxed(move || audience::audience(profile, input)).await,
        Operation::Features => boxed(move || roles::features(profile, input)).await,
        Operation::BotsLimitsRead => boxed(move || bot_limits::read(profile, input)).await,
        Operation::BotsLimitsSet => boxed(move || bot_limits::set(profile, input)).await,
        Operation::RolesList => boxed(move || roles::list(profile, input)).await,
        Operation::RolesSave => boxed(move || roles::save(profile, input)).await,
        Operation::RolesRemove => boxed(move || roles::remove(profile, input)).await,
        // A personal bot's owner gets their tool approvals merged in; anyone
        // else, and every other bot, is exactly `roles::*` (tools.rs).
        Operation::RightsRead => boxed(move || agree::read(profile, input)).await,
        Operation::RightsSave => boxed(move || tools::save(profile, input)).await,
        Operation::RightsAgree => boxed(move || agree::run(profile, input)).await,
        Operation::ReceiptsList => boxed(move || receipt_log::run_list(profile, input)).await,
        Operation::OwnerReceipt => boxed(move || receipt_log::run_record(profile, input)).await,
        Operation::OwnerAccess => {
            let now = spaces_client::now()?;
            let mut source = policy_local::GroupSource {
                profile,
                now,
                found: None,
                seen: Default::default(),
            };
            {
                let source = &mut source;
                boxed(move || receipts::owner_access(source, input)).await
            }
        }
        Operation::OwnerToolsObserve => boxed(move || tools::observe(profile, input)).await,
        Operation::OwnerSession => boxed(move || owner_ops::session(profile, input)).await,
        Operation::PrivateChannels => boxed(move || private::channels(profile, input)).await,
        Operation::PrivateList => boxed(move || private::list(profile, input)).await,
        Operation::PrivateStart => boxed(move || private::start(profile, input)).await,
        Operation::PrivateOpen => boxed(move || private::open(profile, input)).await,
        Operation::PrivateHistory => boxed(move || private::history(profile, input)).await,
        Operation::PrivateSend => boxed(move || private::send(profile, input)).await,
        Operation::PrivatePeople => boxed(move || private::people(profile, input)).await,
        Operation::PrivatePreview => boxed(move || private::preview(profile, input)).await,
        Operation::PrivateStatus => boxed(move || private::status(profile, input)).await,
        Operation::RequestsList
        | Operation::RequestsCancel
        | Operation::RequestsConfirm
        | Operation::RequestsMine => boxed(move || owner_ops::requests(profile, op, input)).await,
        Operation::ApprovalsList
        | Operation::ApprovalsDecide
        | Operation::ApprovalsRevise
        | Operation::ApprovalsEnd
        | Operation::ApprovalsDraftContext
        | Operation::ApprovalsDraftSupply
        | Operation::ApprovalsDraftFail => {
            boxed(move || owner_ops::approvals(profile, op, input)).await
        }
        Operation::OwnerRequests
        | Operation::OwnerCommit
        | Operation::OwnerJournalRead
        | Operation::OwnerJournalAppend
        | Operation::OwnerReceipts => boxed(move || owner_ops::requests(profile, op, input)).await,
        Operation::OwnerReceiptsRecord => {
            boxed(move || owner_ops::record_receipt(profile, input)).await
        }
        Operation::OwnerPublicationLookup => {
            boxed(move || publication::lookup(profile, input)).await
        }
        Operation::OwnerPublicationCommit => {
            boxed(move || publication::commit(profile, input)).await
        }
        Operation::OwnerCurrent | Operation::OwnerVerified => {
            let handle = owner_ops::policy_group(input)?;
            owner_ops::reachable(profile, &handle)?;
            // Refused by the node moments ago: closed, and no pass asked for.
            if owner_ops::refused_now(profile, &handle) {
                return Err(crate::Failure("cannot_check"));
            }
            let now = spaces_client::now()?;
            let mut source = policy_local::GroupSource {
                profile,
                now,
                found: None,
                seen: Default::default(),
            };
            if op == Operation::OwnerCurrent {
                {
                    let source = &mut source;
                    boxed(move || policy::current(source, input)).await
                }
            } else {
                {
                    let source = &mut source;
                    boxed(move || policy::verified(source, input)).await
                }
            }
        }
        Operation::WakeTake => boxed(move || wake::take(profile, input)).await,
        Operation::WakeVerified => boxed(move || wake::verified(profile, input)).await,
        Operation::WakeOpen => boxed(move || wake::open(profile, input)).await,
        Operation::PersonalList => boxed(move || personal_io::list(profile, input)).await,
        Operation::PersonalAdd => boxed(move || personal_io::add(profile, input)).await,
        Operation::PersonalStatus => boxed(move || personal_io::status(profile, input)).await,
        Operation::PhonePersonalReserve => {
            boxed(move || personal_io::phone(profile, "reserve", input)).await
        }
        Operation::PhonePersonalConfirm => {
            boxed(move || personal_io::phone(profile, "confirm", input)).await
        }
        Operation::PhonePersonalEnd => {
            boxed(move || personal_io::phone(profile, "end", input)).await
        }
        Operation::PhonePersonalExpire => {
            boxed(move || personal_io::phone(profile, "expire", input)).await
        }
        Operation::PhonePersonalStatus => {
            boxed(move || personal_io::phone(profile, "status", input)).await
        }
        Operation::PhonePersonalPending => {
            boxed(move || personal_io::phone_pending(profile, input)).await
        }
        Operation::PhonePersonalRevoke => {
            boxed(move || personal_io::phone_revoke(profile, input)).await
        }
        Operation::PrivateDraftsList => boxed(move || drafts::list(profile, input)).await,
        Operation::PrivateDraftsSave => boxed(move || drafts::save(profile, input)).await,
        Operation::Open => {
            let req = object(input)?;
            boxed(move || open(profile, req)).await
        }
        Operation::Send => boxed(move || outbox::send(profile, input)).await,
        Operation::FilesBegin => boxed(move || files::begin(profile, input)).await,
        Operation::FilesPart => boxed(move || files::part(profile, input)).await,
        Operation::FilesRead => boxed(move || files::read(profile, input)).await,
        Operation::Invite => boxed(move || commands::invite(profile, input)).await,
        Operation::PendingList => boxed(move || commands::pending_list(profile, input)).await,
        Operation::PendingDecide => boxed(move || commands::pending_decide(profile, input)).await,
        Operation::CommandStatus => boxed(move || commands::status(profile, input)).await,
        Operation::ChannelCreate => boxed(move || commands::channel(profile, input, false)).await,
        Operation::ChannelUpdate => boxed(move || commands::channel(profile, input, true)).await,
        Operation::History => {
            let req = object(input)?;
            boxed(move || history(profile, req)).await
        }
        Operation::Reactions => boxed(move || reactions::read(profile, input)).await,
        Operation::React => boxed(move || reactions::react(profile, input)).await,
        Operation::Permissions => boxed(move || commands::permissions(profile, input)).await,
        Operation::Retention => boxed(move || commands::retention(profile, input)).await,
        Operation::ChannelPosting => boxed(move || commands::posting(profile, input)).await,
        Operation::ChannelMute => boxed(move || commands::mute(profile, input)).await,
        Operation::Leave => boxed(move || commands::depart(profile, input, false)).await,
        Operation::Delete => boxed(move || commands::depart(profile, input, true)).await,
        Operation::TransferOffer => boxed(move || transfer::offer(profile, input)).await,
        Operation::TransferPending => boxed(move || transfer::pending(profile, input)).await,
        Operation::TransferAccept => boxed(move || transfer::accept(profile, input)).await,
        Operation::TransferStatus => boxed(move || transfer::status(profile, input)).await,
        Operation::JoinPreview => boxed(move || join::preview(profile, input)).await,
        Operation::Join => boxed(move || join::join(profile, input)).await,
        Operation::JoinStatus => boxed(move || join::status(profile, input)).await,
        Operation::JoinCancel => boxed(move || join::cancel(profile, input)).await,
        Operation::BotsPrepare => bots::prepare(profile, input),
        Operation::BotsRegister => boxed(move || bots::register(profile, input)).await,
        Operation::BotsApprove => boxed(move || bots::approve(profile, input)).await,
        Operation::BotsRemove => boxed(move || bots::remove(profile, input)).await,
        Operation::BotsLook => boxed(move || bots::set_look(profile, input)).await,
        Operation::BotsList => bots::list(profile, input),
        Operation::BotsPending => boxed(move || bots::pending(profile, input)).await,
        Operation::BotsMentions => boxed(move || bots::mentions(profile, input)).await,
        Operation::BotsReply => boxed(move || bots::reply(profile, input)).await,
        Operation::BotsReplyStatus => boxed(move || bots::reply_status(profile, input)).await,
        // Kept out of this frame: the main thread's stack is small in debug builds.
        Operation::Create
        | Operation::Devices
        | Operation::Account
        | Operation::ServersList
        | Operation::ServersRemove
        | Operation::ServerReview
        | Operation::ServerTrust
        | Operation::Protect
        | Operation::Connect
        | Operation::Confirm
        | Operation::Status => boxed(move || owned(profile, op, input)).await,
        Operation::CreateStatus => hosted::status(profile, input),
        Operation::PassSupply => {
            let supplied = hosted::supply(profile, input)?;
            // A bot pass accepted: the cards that waited for it are raised
            // now, by the same scan as a watch's (exactly once per request),
            // with no other private change or watch needed. Bounded, and its
            // outcome never changes the supply's: a scan that cannot finish
            // settles nothing and the next one starts from the same place.
            if let Some(handle) = hosted::bot_pass_group(profile, input) {
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(20),
                    Box::pin(approval_trigger::raise(profile, &handle, None)),
                )
                .await;
            }
            // A member pass accepted: the draft jobs the hello-time
            // announcement skipped for this Group are announced now, once,
            // with the pass live (no other request or watch needed). Bounded;
            // never changes the supply's outcome.
            if let Some(handle) = hosted::open_pass_group(profile, input) {
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(20),
                    Box::pin(approval_trigger::announce_waiting(profile, &handle)),
                )
                .await;
            }
            Ok(supplied)
        }
        Operation::IssuersSet => hosted::issuers(profile, input),
        Operation::Names => names(input),
        Operation::Abilities => abilities_declare(profile, input),
        Operation::HostedSync => hosted::sync(profile, input),
        Operation::HostedClear => hosted::clear(profile, input),
    }
}

/// `groups.names`: only `{"long":true}`. The host reads names of any length
/// that a Group can hold, so connections opened from now on declare
/// `long-names-v1` and their servers may send such names. There is no way
/// back for this process.
fn names(input: &str) -> Result<Value> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Names {
        long: bool,
    }
    if !input.trim_start().starts_with('{') {
        return Err(INVALID);
    }
    let req: Names = serde_json::from_str(input).map_err(|_| INVALID)?;
    if !req.long {
        return Err(INVALID);
    }
    spaces_client::declare_long_names();
    Ok(json!({"long": true}))
}

/// `groups.abilities {"abilities":[...]}`: what the host's readers take past
/// old caps, the same as `hello` `abilities` and
/// [`crate::Profile::declare_abilities`]. The known names are announced at
/// each Group's next watch, and an empty list withdraws them there. Returns
/// `{"abilities": [...]}`, the known names taken, sorted.
fn abilities_declare(profile: &mut Profile, input: &str) -> Result<Value> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Declare {
        abilities: Vec<String>,
    }
    if !input.trim_start().starts_with('{') {
        return Err(INVALID);
    }
    let req: Declare = serde_json::from_str(input).map_err(|_| INVALID)?;
    Ok(json!({"abilities": profile.declare_abilities(&req.abilities)}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WatchRequest {
    group_id: String,
    channel_ids: Vec<String>,
    #[serde(default)]
    mentions: bool,
    #[serde(default)]
    read_sync: bool,
    /// Opt in to `reason: "reaction"` notices. Only a Group whose server
    /// echoed `reactions-v1` sends any.
    #[serde(default)]
    reactions: bool,
    /// Opt in to `limits: {unbounded, longBody}` in the reply and to
    /// `groups.changed` with reason `capabilities`. Without it the reply keeps
    /// its earlier shape, which strict readers check key by key.
    #[serde(default)]
    limits: bool,
    /// Opt in to `uncapped: {approvals, botText}` in the reply and to
    /// `groups.changed` with reason `uncapped`: whether every device of this
    /// member announced it reads approval cards, or personal bot text, past
    /// the old caps (owner device abilities). A host may drop its own copy of
    /// those caps while true. Without it the reply keeps its earlier shape.
    #[serde(default)]
    uncapped: bool,
    /// Opt in to the resumable watch reply shape (`revision`, per-channel
    /// `floor` / `maxRead`, and explicit `reason: "reset"` floor events).
    #[serde(default)]
    resume: bool,
    /// Optional start sequence per channel ID (`channelId -> decimal seq`).
    /// Channels omitted from the map start at the server's current head.
    #[serde(default)]
    cursors: Option<std::collections::HashMap<String, String>>,
    /// Optional last seen Group revision (decimal string).
    #[serde(default)]
    revision: Option<String>,
    /// Optional last seen synced read position per channel ID.
    #[serde(default)]
    read_marks: Option<std::collections::HashMap<String, String>>,
}

/// Live credential renewal state for a hosted Group watch.
struct HostedRenewal {
    space_id: Id,
    joined: bool,
    device_public: spaces_core::PublicKey,
    pass_rx: tokio::sync::watch::Receiver<Option<Supplied>>,
    pins: Pins,
    admission: std::sync::Arc<Admission>,
    server: spaces_core::PublicKey,
    address: spaces_client::Address,
    asked_for: Option<u64>,
}

impl HostedRenewal {
    fn pass_needed_event(&self, handle: &str) -> Value {
        let mut event = json!({
            "ev": "pass.needed",
            "purpose": "open",
            "groupId": handle,
            "spaceId": hex::encode(self.space_id),
        });
        if self.joined {
            event["devicePublicKey"] = json!(hex::encode(self.device_public.as_bytes()));
        }
        event
    }

    fn newer_pass(&self, current_expires: u64) -> Option<Vec<u8>> {
        let supplied = self.pass_rx.borrow().clone()?;
        if !pinned(&self.pins, &supplied.issuer) {
            return None;
        }
        if supplied.endpoint.server != self.server || supplied.endpoint.address != self.address {
            return None;
        }
        (supplied.expires > current_expires).then_some(supplied.pass)
    }

    /// The node took `pass` on the open socket.
    fn accepted(&mut self, pass: &[u8], refused: u64) {
        self.asked_for = None;
        let supplied = self.pass_rx.borrow();
        let current = supplied.as_ref().is_some_and(|s| s.pass == pass);
        self.admission.renewed(refused, current);
    }
}

/// Live change notices for one Group, from each channel's current head.
pub struct Watch {
    handle: String,
    subscription: spaces_client::Subscription,
    mentions: bool,
    read_sync: bool,
    /// Opted in, on a server that offers reactions.
    reactions: bool,
    resumable: bool,
    hosted_renewal: Option<HostedRenewal>,
    /// Notices already decided, written before reading the socket again.
    pending: std::collections::VecDeque<Value>,
    /// Held while this watch verifies private conversations for its Group.
    private: Option<private::Verified>,
    /// Committed changes to the Group's requests on this device.
    requests: owner_ops::Notices,
}

/// Until the Group's native authority is revoked (`rights`) or its private
/// availability flips (`features`); never without a verified watch.
async fn revocation(private: &mut Option<private::Verified>) -> &'static str {
    if let Some(v) = private {
        tokio::select! {
            r = v.revoked.changed() => if r.is_ok() { return "rights" },
            r = v.features.changed() => if r.is_ok() { return "features" },
        }
    }
    std::future::pending::<&'static str>().await
}

/// A `permissions` notice. It says what to read again, never what changed.
fn permissions(handle: &str, what: &str) -> Value {
    json!({"ev":"groups.changed","reason":"permissions","what":what,"groupId":handle})
}

impl Watch {
    /// The next `groups.changed` (or `pass.needed` for hosted credential
    /// renewal) event. An error ends the watch.
    pub async fn next(&mut self) -> Result<Value> {
        let result = self.next_event().await;
        if result.is_err() && self.private.take().is_some() {
            // Disconnected: features are unverified until a fresh offer, and
            // other watches of the Group are told. This one ends (`ended`).
            private::revoke(&self.handle);
        }
        result
    }

    async fn next_event(&mut self) -> Result<Value> {
        loop {
            if let Some(event) = self.pending.pop_front() {
                return Ok(event);
            }
            let can_reauth = self.subscription.can_reauth();
            let current_expires = self.subscription.pass_expires();
            let renew_at = self.subscription.renew_at();
            let event = if let (Some(renewal), true, Some(current_expires), Some(due)) = (
                self.hosted_renewal.as_mut(),
                can_reauth,
                current_expires,
                renew_at,
            ) {
                let ask_now = renewal.asked_for != Some(current_expires);
                let sleep_dur = if ask_now {
                    let now_ms = spaces_client::now().unwrap_or(0);
                    Some(Duration::from_millis(due.saturating_sub(now_ms)))
                } else {
                    None
                };
                #[allow(clippy::large_enum_variant)]
                enum Step {
                    Event(spaces_client::Result<spaces_client::LiveEvent>),
                    PassSupplied,
                    RenewDue,
                    Revoked(&'static str),
                }
                let step = tokio::select! {
                    ev = self.subscription.next_live() => Step::Event(ev),
                    res = renewal.pass_rx.changed() => {
                        if res.is_err() {
                            Step::Event(self.subscription.next_live().await)
                        } else {
                            Step::PassSupplied
                        }
                    }
                    () = async {
                        match sleep_dur {
                            Some(d) => tokio::time::sleep(d).await,
                            None => std::future::pending().await,
                        }
                    } => Step::RenewDue,
                    what = revocation(&mut self.private) => Step::Revoked(what),
                    () = self.requests.changed() => return Ok(permissions(&self.handle, "requests")),
                };
                match step {
                    Step::Event(ev) => ev?,
                    Step::Revoked(what) => return Ok(permissions(&self.handle, what)),
                    Step::PassSupplied => {
                        if let Some(pass) = renewal.newer_pass(current_expires) {
                            let refused = renewal.admission.refused();
                            self.subscription.reauth(pass.clone()).await?;
                            renewal.accepted(&pass, refused);
                        }
                        continue;
                    }
                    Step::RenewDue => {
                        if let Some(pass) = renewal.newer_pass(current_expires) {
                            let refused = renewal.admission.refused();
                            self.subscription.reauth(pass.clone()).await?;
                            renewal.accepted(&pass, refused);
                            continue;
                        }
                        renewal.asked_for = Some(current_expires);
                        return Ok(renewal.pass_needed_event(&self.handle));
                    }
                }
            } else {
                tokio::select! {
                    ev = self.subscription.next_live() => ev?,
                    // Revoked elsewhere (a feature no longer offered, an owner
                    // change): already invalidated, now told.
                    what = revocation(&mut self.private) => {
                        return Ok(permissions(&self.handle, what));
                    }
                    () = self.requests.changed() => return Ok(permissions(&self.handle, "requests")),
                }
            };
            match event {
                spaces_client::LiveEvent::Message {
                    channel,
                    seq,
                    message,
                    meta,
                    extension,
                    ..
                } => {
                    let mut event = json!({
                        "ev":"groups.changed","groupId":self.handle,"channelId":hex::encode(channel),
                        "reason":"message","head":seq.to_string()
                    });
                    if self.mentions {
                        // One list: the annotation's mentions and the extension's.
                        let mentions = meta
                            .map(|m| spaces_core::wire::mentions::merged(&m, extension.as_deref()));
                        if let Some(mentions) = mentions.filter(|m| !m.is_empty()) {
                            event["mentions"] =
                                json!(mentions.iter().map(hex::encode).collect::<Vec<_>>());
                            // The annotation was verified against this message; the parent
                            // matches highlights by ID, not by sequence alone.
                            event["messageId"] = json!(hex::encode(message.id));
                        }
                    }
                    return Ok(event);
                }
                spaces_client::LiveEvent::Changed {
                    revision,
                    channels_added,
                    channels_removed,
                } => {
                    // Older reads of who holds what are late from now on.
                    roles::saw_change(&self.handle, revision);
                    // A revision may change roles, rights, members or the
                    // owner, and it does not say which: invalidate first, then
                    // tell, after the revision itself. This watch has already
                    // heard its own revocation.
                    private::revoke(&self.handle);
                    if let Some(v) = self.private.as_mut() {
                        v.revoked.borrow_and_update();
                    }
                    self.pending.push_back(permissions(&self.handle, "rights"));
                    let mut event = json!({
                        "ev":"groups.changed","groupId":self.handle,
                        "reason":"revision","revision":revision.to_string()
                    });
                    if self.resumable {
                        if !channels_added.is_empty() {
                            event["channelsAdded"] =
                                json!(channels_added.iter().map(hex::encode).collect::<Vec<_>>());
                        }
                        if !channels_removed.is_empty() {
                            event["channelsRemoved"] =
                                json!(channels_removed.iter().map(hex::encode).collect::<Vec<_>>());
                        }
                    }
                    return Ok(event);
                }
                spaces_client::LiveEvent::Private {
                    channel,
                    conversation,
                } => {
                    // Only a watch that verified private on this server.
                    if self.private.is_some() {
                        let mut event = permissions(&self.handle, "private");
                        if let Some(channel) = channel {
                            event["channelId"] = json!(hex::encode(channel));
                        }
                        if let Some(conversation) = conversation {
                            event["conversationId"] = json!(hex::encode(conversation));
                        }
                        return Ok(event);
                    }
                }
                spaces_client::LiveEvent::Read { channel, max_read } => {
                    if self.read_sync {
                        return Ok(json!({
                            "ev":"groups.changed","groupId":self.handle,
                            "channelId":hex::encode(channel),
                            "reason":"read","maxRead":max_read.to_string()
                        }));
                    }
                }
                spaces_client::LiveEvent::Floor { channel, floor } => {
                    if self.resumable {
                        return Ok(json!({
                            "ev":"groups.changed","groupId":self.handle,
                            "channelId":hex::encode(channel),
                            "reason":"reset","cause":"floor","floor":floor.to_string()
                        }));
                    }
                }
                spaces_client::LiveEvent::Reaction {
                    channel,
                    message,
                    version,
                } => {
                    // Which message and its version only: the desktop reads
                    // `groups.reactions` for it.
                    if self.reactions {
                        return Ok(json!({
                            "ev":"groups.changed","groupId":self.handle,
                            "channelId":hex::encode(channel),"reason":"reaction",
                            "messageId":hex::encode(message),"version":version.to_string()
                        }));
                    }
                }
            }
        }
    }

    /// Whether this watch's server offers private conversations, verified on
    /// its session and not fenced by an owner change. False once it ended.
    pub fn private(&self) -> bool {
        self.private.is_some()
    }

    pub fn group_id(&self) -> &str {
        &self.handle
    }
}

/// Raise approval cards for new requests to this owner's personal bots in
/// one Group's private conversations (`approval_trigger.rs`).
pub(crate) async fn raise_approvals(
    profile: &mut Profile,
    group: &str,
    only: Option<Id>,
) -> Result<usize> {
    approval_trigger::raise(profile, group, only).await
}

/// A watch refused for good (removed, at connect or at subscribe): asks lost
/// after their send are dropped, never recorded (`retry_asks` meets the same
/// refusal and clears them). Gives back the refusal.
async fn refused(profile: &mut Profile, handle: &str, f: Failure) -> Failure {
    if private::asks_gone(f) {
        private::retry_asks(profile, handle).await;
    }
    f
}

/// Announce again the draft jobs still waiting in one Group
/// (`approval_trigger::announce`).
pub(crate) async fn announce_drafts(profile: &mut Profile, group: &str) -> Result<()> {
    approval_trigger::announce(profile, group).await
}

/// What a started watch still owes its Group. None of it decides what the
/// watch tells, so it is done after the watch answered, one at a time
/// ([`Profile::settle`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Owed {
    /// Announce what the host declared, once per Group and session, and read
    /// what all of the owner's devices take (`asked`: tell the watch).
    Abilities { group: String, asked: bool },
    /// Raise the approval cards of requests that came while no watch ran.
    Cards { group: String },
}

/// Do what [`Owed::Abilities`] says: (approvals, bot text). What cannot be read
/// keeps the old caps, and the Group's next watch owes it again.
pub(crate) async fn settle_abilities(profile: &mut Profile, group: &str) -> (bool, bool) {
    let due = !profile.announced_in.contains(group);
    let wanted = profile.declared.clone().filter(|_| due);
    let settled = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        abilities::settle(&profile.db, &profile.groups, group, wanted),
    )
    .await
    .ok()
    .and_then(Result::ok);
    if settled.is_some() && profile.declared.is_some() {
        profile.announced_in.insert(group.to_owned());
    }
    settled.unwrap_or_default()
}

/// A watch's `uncapped`.
pub(crate) fn gates((approvals, bot_text): (bool, bool)) -> Value {
    json!({"approvals": approvals, "botText": bot_text})
}

pub(crate) fn uncapped_notice(group: &str, uncapped: &Value) -> Value {
    json!({"ev":"groups.changed","reason":"uncapped","groupId":group,"uncapped":uncapped})
}

/// [`start_watch`], with the owner's abilities settled before the answer. A
/// change since this Group's last opted-in watch is a notice as well.
pub(crate) async fn watch(profile: &mut Profile, input: &str) -> Result<(Value, Watch)> {
    let (mut reply, mut watch, owed) = start_watch(profile, input).await?;
    for owed in owed {
        if let Owed::Abilities { group, asked } = owed {
            let now = Box::pin(settle_abilities(profile, &group)).await;
            if asked {
                reply["uncapped"] = gates(now);
            }
        }
    }
    if let Some(now) = reply.get("uncapped") {
        let before = profile.uncapped.insert(watch.handle.clone(), now.clone());
        if before.is_some_and(|before| before != *now) {
            watch.pending.push_back(uncapped_notice(&watch.handle, now));
        }
    }
    Ok((reply, watch))
}

pub(crate) async fn start_watch(
    profile: &mut Profile,
    input: &str,
) -> Result<(Value, Watch, Vec<Owed>)> {
    let mut req: WatchRequest = object(input)?;
    let channels = req
        .channel_ids
        .iter()
        .map(|c| fixed::<16>(c))
        .collect::<Result<Vec<Id>>>()?;
    let mut seen = std::collections::HashSet::with_capacity(channels.len());
    if channels.is_empty() || !channels.iter().all(|id| seen.insert(*id)) {
        return Err(INVALID);
    }
    let resumable =
        req.resume || req.cursors.is_some() || req.revision.is_some() || req.read_marks.is_some();
    if req.read_marks.is_some() && !req.read_sync {
        return Err(INVALID);
    }
    let parse_map =
        |map: Option<std::collections::HashMap<String, String>>| -> Result<Vec<(Id, u64)>> {
            let mut out = Vec::new();
            if let Some(map) = map {
                for (k, v) in map {
                    let id: Id = fixed(&k)?;
                    if !channels.contains(&id) {
                        return Err(INVALID);
                    }
                    out.push((id, counter(&v)?));
                }
            }
            Ok(out)
        };
    let cursor_map = parse_map(req.cursors)?;
    let read_marks = parse_map(req.read_marks)?;
    let last_revision = req.revision.as_deref().map(counter).transpose()?;
    // Watching opens the Group: a discovered one is enrolled, as by
    // `groups.open`, once the request is known to be well formed.
    if profile.hosted_visible {
        req.group_id = hosted::resolve_or_enroll_discovered(profile, &req.group_id)?;
    }
    let hosted_renewal = {
        let entry = profile
            .groups
            .iter()
            .find(|g| g.handle == req.group_id)
            .ok_or(DENIED)?;
        if let Some(hosted) = entry.hosted() {
            let s = hosted.usable()?;
            let (pass_rx, pins) = hosted.watch_passes();
            Some(HostedRenewal {
                space_id: entry.group,
                joined: hosted.joined,
                device_public: entry.public,
                pass_rx,
                pins,
                admission: hosted.admission(),
                server: s.endpoint.server,
                address: s.endpoint.address,
                asked_for: None,
            })
        } else {
            None
        }
    };
    let connected = connect_anew(&profile.groups, &req.group_id).await;
    let mut client = match connected {
        Ok(client) => client,
        Err(f) => return Err(refused(profile, &req.group_id, f).await),
    };
    // Offered on this session and not fenced by an owner change. Settings that
    // cannot be read leave it unoffered: fail closed.
    let echoes = client.supports_private();
    let mut has_private = false;
    if echoes {
        client.read_ahead(&[Ahead::Directory, Ahead::Group]).await;
        if let Ok(d) = client.group_directory().await {
            has_private = private::owner_unchanged(&mut client, &d).await;
        }
    }
    // This device can be sealed to from its first verified watch on.
    if has_private {
        private::enroll(&profile.db, &req.group_id, &mut client).await;
    }
    let reactions = req.reactions && reactions::offered(&client);
    let opts_channels: Vec<(Id, Option<u64>)> = channels
        .iter()
        .map(|id| {
            let after = cursor_map.iter().find(|(c, _)| c == id).map(|(_, s)| *s);
            (*id, after)
        })
        .collect();
    // Read before the connection becomes the subscription.
    let unbounded = client.supports_unbounded();
    // Long bodies (`parts-v1`, Stage L) on this watch's connection.
    let long_body = client.supports_parts();
    let subscribed = client
        .subscribe_with(spaces_client::SubscribeOptions {
            channels: &opts_channels,
            revision: last_revision,
            read_marks: &read_marks,
        })
        .await;
    // A directory read that fails leaves private unoffered and goes on; a
    // removed member is refused here at the latest.
    let (subscription, ack) = match subscribed {
        Ok(subscribed) => subscribed,
        Err(e) => {
            return Err(refused(profile, &req.group_id, e.into()).await);
        }
    };
    let listed: Vec<Value> = ack
        .channels
        .iter()
        .map(|c| {
            let mut item = json!({"channelId":hex::encode(c.id),"head":c.head.to_string()});
            if resumable {
                if c.floor > 0 {
                    item["floor"] = json!(c.floor.to_string());
                }
                if req.read_sync {
                    if let Some(max_read) = c.max_read {
                        item["maxRead"] = json!(max_read.to_string());
                    }
                }
            }
            item
        })
        .collect();
    let mut reply = json!({"groupId":req.group_id,"channels":listed});
    if has_private {
        reply["private"] = json!(true);
    }
    // What this watch's own connection allows (docs/groups-wire-caps.md 9.3),
    // only for a parent that asked: a hint for the composer; the send on its
    // connection decides.
    let limits = json!({"unbounded": unbounded, "longBody": long_body});
    if req.limits {
        reply["limits"] = limits.clone();
    }
    // A change since this Group's last opted-in watch goes on this watch's own
    // event stream, with the new values, so a host that reads only watch
    // events (Android) sees it without watching again.
    let mut pending = std::collections::VecDeque::new();
    if req.limits
        && profile
            .limits
            .insert(req.group_id.clone(), (unbounded, long_body))
            .is_some_and(|before| before != (unbounded, long_body))
    {
        pending.push_back(json!({"ev":"groups.changed","reason":"capabilities",
            "groupId":req.group_id,"limits":limits}));
    }
    // Otherwise not said before it is read (`settle_abilities`).
    if req.uncapped && !has_private {
        reply["uncapped"] = gates((false, false));
    }
    let mut owed = Vec::new();
    let announce = profile.declared.is_some() && !profile.announced_in.contains(&req.group_id);
    if has_private && (req.uncapped || announce) {
        owed.push(Owed::Abilities {
            group: req.group_id.clone(),
            asked: req.uncapped,
        });
    }
    owed.push(Owed::Cards {
        group: req.group_id.clone(),
    });
    if resumable {
        reply["revision"] = json!(ack.revision.to_string());
        if !ack.not_live.is_empty() {
            let ids: Vec<String> = ack.not_live.iter().map(hex::encode).collect();
            reply["notLive"] = json!({"channelIds":ids,"reason":"server_update"});
        }
    }
    // Verified once subscribed on a server that echoed `private-v0`. When the
    // owner could not be proven unchanged yet (a hosted Group's genesis is
    // sent by the first list, which may come after this watch), the watch
    // still holds the Group's authority, unverified: the next features read
    // or private session that proves it, as after a revocation, renews it.
    let verified = echoes.then(|| private::Verified::new(&req.group_id, has_private));
    // Asks lost after their send, checked afresh once this watch makes
    // private work available (before it, the session is not offered and
    // nothing could be recorded); never fails the watch.
    private::retry_asks(profile, &req.group_id).await;
    Ok((
        reply,
        Watch {
            requests: owner_ops::Notices::new(&req.group_id),
            handle: req.group_id,
            subscription,
            mentions: req.mentions,
            read_sync: req.read_sync,
            reactions,
            resumable,
            hosted_renewal,
            pending,
            private: verified,
        },
        owed,
    ))
}
