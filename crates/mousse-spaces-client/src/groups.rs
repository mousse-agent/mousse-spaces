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
mod messages;
#[cfg(test)]
mod messages_live;
mod outbox;
mod owner;
mod owner_ops;
mod owner_stream;
mod personal;
mod personal_io;
mod personal_rights;
mod pictures;
mod policy;
mod policy_local;
mod policy_source;
mod publication;
mod receipt_log;
mod receipts;
mod requests;
#[cfg(test)]
mod requests_live;
mod restored;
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
    Failure, Operation, Result, DENIED, INVALID, UNAVAILABLE,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use spaces_client::{Ahead, ChannelSummary, Client, GroupDirectory};
use spaces_core::{
    wire::{
        messages::{Place, Since},
        MAX,
    },
    Id,
};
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

/// A connection to a Group whose server has everything this app does.
///
/// Whatever writes connects here before it keeps or sends anything. An older
/// server would take the first half of some actions and refuse the second: a
/// file and not its message, an offer that its reader can't read.
async fn connect<'a>(groups: &'a [Binding], handle: &str) -> Result<Client<'a, Binding>> {
    let client = connect_to_any(groups, handle).await?;
    up_to_date(&client)?;
    Ok(client)
}

fn up_to_date(client: &Client<'_, Binding>) -> Result<()> {
    if client.supports_changes() {
        Ok(())
    } else {
        Err(spaces_client::Error::ServerUpdateRequired.into())
    }
}

/// [`connect`], to an older server too: only to look at the Group, to leave
/// it, and to finish what is whole already.
async fn connect_to_any<'a>(groups: &'a [Binding], handle: &str) -> Result<Client<'a, Binding>> {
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

/// One channel's entry, with what is unread in its main list.
fn summary(db: &Connection, handle: &str, c: &ChannelSummary, unread: u64) -> Result<Value> {
    // A newly enrolled device starts each channel read at its first observed
    // head. Only this device's position moves; the shared one is untouched.
    if awaiting_baseline(db, handle)? {
        let head = i64::try_from(c.head).map_err(|_| INVALID)?;
        db.execute(
            "INSERT OR IGNORE INTO positions VALUES(?,?,?)",
            params![handle, c.id, head],
        )?;
    }
    let mut out = json!({"channelId":hex::encode(c.id),"name":c.name,"isGeneral":c.is_general,
        "unread":unread,"unreadReplies":c.unread_replies});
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
        .map(|c| {
            summary(
                db,
                handle,
                c,
                counts.get(&c.id).copied().unwrap_or_default(),
            )
        })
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
                    let mut entry = json!({
                        "memberId":hex::encode(m.id),"name":m.name,"role":m.role
                    });
                    if let Some(picture) = m.picture {
                        entry["picture"] = json!(hex::encode(picture.fingerprint));
                        if let Some(mark) = picture.follows {
                            entry["follows"] = json!(hex::encode(mark));
                        }
                    }
                    entry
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
    local: unread::Local,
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
            let counts = match unread::ask(&mut client, &local, &directory.channels).await {
                // Access that ended before the count is a refused directory read.
                Err(DENIED) => return Ok(None),
                counts => counts?,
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
    let at = match req.cursor {
        None => {
            profile.silent.clear();
            0
        }
        Some(cursor) => {
            let last = profile.groups.iter().position(|g| g.handle == cursor);
            last.ok_or(INVALID)? + 1
        }
    };
    let Some(entry) = profile.groups.get(at) else {
        // Read-only discovered-only hosted rows, listed without logging in or generating keys.
        return Ok(json!({ "groups": discovered }));
    };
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
            let local = unread::Local::read(&profile.db, &entry.handle)?;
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
    if at + 1 < profile.groups.len() || !discovered.is_empty() {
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
    let bound = bind_named(profile, input);
    let input = bound.as_deref().unwrap_or(input);
    match op {
        Operation::List => list(profile, object(input)?).await,
        Operation::Info => {
            let req: Info = object(input)?;
            let group_id = hosted::resolve_or_enroll_discovered(profile, &req.group_id)?;
            let mut client = connect_to_any(&profile.groups, &group_id).await?;
            let directory_view = client.group_directory().await?;
            let local = unread::Local::read(&profile.db, &group_id)?;
            let counts = unread::ask(&mut client, &local, &directory_view.channels).await?;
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
            let mut client = connect_to_any(&profile.groups, &req.group_id).await?;
            let info = client.channel_info(id).await?;
            let local = unread::Local::read(&profile.db, &req.group_id)?;
            let channel = std::slice::from_ref(&info.summary);
            let counts = unread::ask(&mut client, &local, channel).await?;
            let unread = counts.get(&id).copied().unwrap_or_default();
            let mut result = summary(&profile.db, &req.group_id, &info.summary, unread)?;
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
        Operation::Open | Operation::History | Operation::MessagesGet => {
            boxed(move || messages::read(profile, op, input)).await
        }
        Operation::MessagesRead => boxed(move || messages::mark(profile, input)).await,
        Operation::MessagesEdit => boxed(move || messages::edit(profile, input)).await,
        Operation::MessagesRemove => boxed(move || messages::remove(profile, input)).await,
        Operation::MessagesAnswer => boxed(move || messages::choose(profile, input)).await,
        Operation::React => boxed(move || messages::react(profile, input)).await,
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
        Operation::PictureRead => boxed(move || pictures::read(profile, input)).await,
        Operation::PictureSet => boxed(move || pictures::set(profile, input)).await,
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
        Operation::BotsCheck => boxed(move || bots::check(profile, input)).await,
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
    /// Where to go on in each channel: the last `place` the host kept.
    /// Channels left out start now.
    #[serde(default)]
    places: std::collections::HashMap<String, String>,
    /// Optional last seen Group revision (decimal string).
    #[serde(default)]
    revision: Option<String>,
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

/// Live changes of one Group.
pub struct Watch {
    handle: String,
    subscription: spaces_client::Subscription,
    signed_files: files::SignedFiles,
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
                    if !channels_added.is_empty() {
                        event["channelsAdded"] = channels_added.iter().map(hex::encode).collect();
                    }
                    if !channels_removed.is_empty() {
                        event["channelsRemoved"] =
                            channels_removed.iter().map(hex::encode).collect();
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
                spaces_client::LiveEvent::Messages {
                    channel,
                    place,
                    posts,
                    more,
                } => {
                    for post in &posts {
                        self.signed_files.remember(&self.handle, post);
                    }
                    let events = messages::events(&self.handle, channel, place, &posts, more)?;
                    self.pending.extend(events);
                }
                spaces_client::LiveEvent::Moved(read) => {
                    let mut event = json!({
                        "ev":"groups.changed","groupId":self.handle,"reason":"read",
                        "channelId":hex::encode(read.channel),"maxRead":read.seq.to_string(),
                        "place":hex::encode(read.place.encode())
                    });
                    if let Some(parent) = read.parent {
                        event["parentId"] = json!(hex::encode(parent));
                        event["unread"] = json!(read.unread.unwrap_or(0));
                    }
                    return Ok(event);
                }
                spaces_client::LiveEvent::Expired {
                    channel,
                    floor,
                    place,
                } => {
                    return Ok(json!({
                        "ev":"groups.changed","groupId":self.handle,
                        "channelId":hex::encode(channel),
                        "reason":"reset","cause":"floor","floor":floor.to_string(),
                        "place":hex::encode(place.encode())
                    }));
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
    /// Look whether what this device removed is back, on a server that was
    /// perhaps restored from a copy, and remove that again.
    Removals { group: String },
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

/// Do what [`Owed::Removals`] says. Bounded: what is left goes with the next
/// watch.
pub(crate) async fn settle_removals(profile: &mut Profile, group: &str) {
    let again = restored::remove_again(profile, group);
    let _ = tokio::time::timeout(Duration::from_secs(10), again).await;
}

/// A watch's `uncapped`.
pub(crate) fn gates((approvals, bot_text): (bool, bool)) -> Value {
    json!({"approvals": approvals, "botText": bot_text})
}

pub(crate) fn uncapped_notice(group: &str, uncapped: &Value) -> Value {
    json!({"ev":"groups.changed","reason":"uncapped","groupId":group,"uncapped":uncapped})
}

/// [`start_watch`], with the owner's abilities and what may be back settled
/// before the answer. A change of the abilities since this Group's last
/// opted-in watch is a notice as well.
pub(crate) async fn watch(profile: &mut Profile, input: &str) -> Result<(Value, Watch)> {
    let (mut reply, mut watch, owed) = start_watch(profile, input).await?;
    for owed in owed {
        match owed {
            Owed::Removals { group } => Box::pin(settle_removals(profile, &group)).await,
            Owed::Abilities { group, asked } => {
                let now = Box::pin(settle_abilities(profile, &group)).await;
                if asked {
                    reply["uncapped"] = gates(now);
                }
            }
            Owed::Cards { .. } => {}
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
    let place = |raw: &String| Place::decode(&hex::decode(raw).ok()?).ok();
    let mut from = channels
        .iter()
        .map(|id| match req.places.remove(&hex::encode(id)) {
            Some(raw) => Ok(Since::from((*id, Some(place(&raw).ok_or(INVALID)?)))),
            None => Ok(Since::from((*id, None))),
        })
        .collect::<Result<Vec<_>>>()?;
    // A place of a channel that isn't watched.
    if !req.places.is_empty() {
        return Err(INVALID);
    }
    let last_revision = req.revision.as_deref().map(counter).transpose()?;
    // Watching opens the Group: a discovered one is enrolled, as by
    // `groups.open`, once the request is known to be well formed.
    req.group_id = hosted::resolve_or_enroll_discovered(profile, &req.group_id)?;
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
    for since in &mut from {
        since.had = restored::had(&profile.db, &req.group_id, since.channel)?;
    }
    let connected = connect_anew(&profile.groups, &req.group_id).await;
    let mut client = match connected {
        Ok(client) => client,
        Err(f) => return Err(refused(profile, &req.group_id, f).await),
    };
    // Before anything is written there.
    up_to_date(&client)?;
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
    // Read before the connection becomes the subscription.
    let unbounded = client.supports_unbounded();
    // Long bodies (`parts-v1`, Stage L) on this watch's connection.
    let long_body = client.supports_parts();
    let subscribed = client.watch(&from, last_revision).await;
    // A directory read that fails leaves private unoffered and goes on; a
    // removed member is refused here at the latest.
    let (subscription, watched) = match subscribed {
        Ok(subscribed) => subscribed,
        Err(e) => {
            return Err(refused(profile, &req.group_id, e.into()).await);
        }
    };
    let listed: Vec<Value> = watched
        .iter()
        .map(|c| {
            let mut item = json!({"channelId":hex::encode(c.channel),
                "place":hex::encode(c.place.encode()),"head":c.head.to_string()});
            if c.floor > 0 {
                item["floor"] = json!(c.floor.to_string());
            }
            if let Some(read) = c.read {
                item["maxRead"] = json!(read.to_string());
            }
            if c.reset {
                item["reset"] = json!(true);
            }
            item
        })
        .collect();
    restored::watched(&mut profile.db, &req.group_id, &watched)?;
    let mut reply = json!({"groupId":req.group_id,"channels":listed,
        "revision":subscription.revision().to_string()});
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
    if restored::may_be_back(profile, &req.group_id)? {
        owed.push(Owed::Removals {
            group: req.group_id.clone(),
        });
    }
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
            signed_files: profile.file_checks.signed.clone(),
            hosted_renewal,
            pending,
            private: verified,
        },
        owed,
    ))
}
