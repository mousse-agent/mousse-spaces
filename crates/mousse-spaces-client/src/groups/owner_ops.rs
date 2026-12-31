//! Dispatch of the requests and approvals operations over this profile's
//! owner stream (`owner_stream.rs`). A Group offers them only with verified
//! support (`request_features`; approvals wait for their policy source).
//!
//! Built from the profile only: each Group's session (`connect`, the same
//! route the private operations take, self-hosted or hosted), this device's
//! seal key (`private_seal_keys`), the Group's general channel to list this
//! member's enrolled seal keys, and the personal bots this profile runs on
//! a self-hosted Group. What the profile cannot give yet fails closed with
//! `cannot_check`, for that Group only:
//! - who confirms effects: from the verified genesis (`authority.rs`), the
//!   keeper, or the genesis writer where the owner signed local authority;
//!   with neither (or no verified genesis) no effect is counted or written;
//! - the policy source (`approvals::Ports::current`, `agreements`) and the
//!   draft run.
//!
//! Change notices are sent only after an owner-stream append committed:
//! `what: "requests"` to the Group's watches ([`Notices`], which the watch
//! turns into `groups.changed` with its `watchId`), and `what: "approvals"`
//! profile-wide through the profile's event path, before the reply.
use super::{
    approvals::{Approvals, Ports},
    connect,
    owner_stream::{ApprovalIo, BotSeat, OwnerIo},
    requests, Profile,
};
use crate::{profile::Home, Failure, Operation, Result, INVALID};
use mousse_net_core::identity::SoftwareKey;
use serde_json::{json, Value};
use spaces_core::Id;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const CANNOT_CHECK: Failure = Failure("cannot_check");
const VOID: Failure = Failure("approval_void");

fn unix_ms() -> Result<u64> {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| CANNOT_CHECK)?;
    u64::try_from(d.as_millis()).map_err(|_| CANNOT_CHECK)
}

fn group_of(input: &str) -> Result<String> {
    let raw: Value = serde_json::from_str(input).map_err(|_| INVALID)?;
    // A `RequestWrite` names its Group inside its operation.
    let group = raw
        .get("groupId")
        .or_else(|| raw.pointer("/operation/input/groupId"))
        .and_then(Value::as_str)
        .ok_or(INVALID)?;
    if group.is_empty() || group.len() > 256 {
        return Err(INVALID);
    }
    Ok(group.to_owned())
}

// ——— The owner session (desktop `ownerSession.ts`) ———

fn sha_hex(domain: &[u8], parts: &[&[u8]]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update((domain.len() as u64).to_be_bytes());
    h.update(domain);
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    hex::encode(h.finalize())
}

/// The profile login: the profile this runner loaded at hello, and the
/// epoch drawn then.
pub(crate) fn owner_id(profile_id: &Id) -> String {
    sha_hex(b"mousse owner id v1", &[profile_id])
}

/// One Group's session epoch: the login epoch, the Group, the member the
/// server bound this device's signed login to, and that device.
pub(crate) fn group_epoch(login: &[u8; 32], group: &Id, member: &Id, device: &Id) -> String {
    sha_hex(b"mousse owner epoch v1", &[login, group, member, device])
}

/// `groups.owner.session {groupId?}` (desktop version 2 only):
/// `{profileId, ownerId, epoch, groupId?, actor?: {memberId, stay}}`.
/// Every call checks again; nothing is cached.
pub(super) async fn session(profile: &mut Profile, input: &str) -> Result<Value> {
    let raw: Value = crate::object(input)?;
    let o = raw.as_object().ok_or(INVALID)?;
    if o.keys().any(|k| k != "groupId") {
        return Err(INVALID);
    }
    let profile_id = profile.profile_id;
    let login = profile.login_epoch;
    let mut out = json!({
        "profileId": hex::encode(profile_id),
        "ownerId": owner_id(&profile_id),
        "epoch": hex::encode(login),
    });
    let Some(handle) = o.get("groupId") else {
        return Ok(out);
    };
    let handle = handle.as_str().filter(|h| !h.is_empty()).ok_or(INVALID)?;
    let entry = profile
        .groups
        .iter()
        .find(|g| g.handle == handle)
        .ok_or(crate::DENIED)?;
    route(entry.hosted().is_some(), profile.hosted_visible).ok_or(crate::DENIED)?;
    let group = entry.group;
    // A device the node refused moments ago is not logged in again and asks
    // for no pass: closed, as the Group list treats it.
    if refused_now(profile, handle) {
        return Err(CANNOT_CHECK);
    }
    // A hosted Group's member challenge stays explicit: a missing or
    // expiring pass answers `pass_required` (with `pass.needed`) before
    // anything is read or written, so the desktop can renew it. Every other
    // failure stays closed.
    let closed = |e| {
        if e == crate::profile::PASS_REQUIRED {
            e
        } else {
            CANNOT_CHECK
        }
    };
    let opened = connect(&profile.groups, handle).await;
    let mut client = opened.map_err(closed)?;
    let read = client.group_directory().await;
    let d = read.map_err(|e| closed(e.into()))?;
    let member = client.member();
    // The member the login was bound to must be the one the verified
    // directory names as this reader, in this Group.
    if d.my_member_id != member || client.group() != group {
        return Err(CANNOT_CHECK);
    }
    let device = client.device_id();
    out["epoch"] = json!(group_epoch(&login, &group, &member, &device));
    out["groupId"] = json!(handle);
    // A membership stay is the member ID on this server: a rejoin always
    // gets a new one (genesis `owner_stay`).
    out["actor"] = json!({"memberId": hex::encode(member), "stay": hex::encode(member)});
    Ok(out)
}

// ——— What a Group's features list ———

/// The owner-stream methods one Group's `groups.features` lists, and
/// whether it lists `ownerTools`. Only to a version 2 desktop session, for a
/// self-hosted or hosted Group alike, and only when its session offered both
/// private conversations (verified, see `private::features`) and the owner
/// stream. Publication, policy and wake methods have no verified support
/// yet (keeper key, member-facing log, sealed handoff), so none is listed.
pub(crate) fn owner_features(
    desktop_v2: bool,
    hosted: bool,
    private_offered: bool,
    owner_stream: bool,
) -> (Vec<&'static str>, bool) {
    // Hosted (Plus) Groups too: their session reaches the owner stream the
    // same way, and the verified genesis decides who confirms there.
    let _ = hosted;
    let supported = desktop_v2 && private_offered && owner_stream;
    let methods = if supported {
        vec![
            "groups.owner.requests",
            "groups.owner.commit",
            "groups.owner.journal.read",
            "groups.owner.journal.append",
        ]
    } else {
        Vec::new()
    };
    let tools = super::tools::advertise(desktop_v2, hosted, supported);
    let mut methods = methods;
    if tools {
        methods.push("groups.owner.tools.observe");
    }
    (methods, tools)
}

/// The requests and approvals methods one Group's `groups.features` lists:
/// only with private conversations offered and verified for this Group,
/// the owner stream offered, and a verified genesis whose authority (Local
/// or Keepers) can confirm effects. Never for an Unspecified genesis.
///
/// Approvals also need the Group's policy state to verify now
/// (`GroupSource`): every card is drawn and refreshed from it.
pub(crate) fn request_features(
    private_offered: bool,
    owner_stream: bool,
    authority_known: bool,
    policy_verified: bool,
) -> Vec<&'static str> {
    if !(private_offered && owner_stream && authority_known) {
        return Vec::new();
    }
    let mut methods = vec![
        "groups.requests.list",
        "groups.requests.cancel",
        "groups.requests.confirm",
        "groups.requests.mine",
    ];
    if policy_verified {
        methods.extend([
            "groups.approvals.list",
            "groups.approvals.decide",
            "groups.approvals.revise",
            "groups.approvals.end",
        ]);
    }
    methods
}

/// Publication, receipts, policy and wake methods one Group's
/// `groups.features` lists: a version 2 desktop session only (never the
/// phone), with private conversations and the owner stream offered and a
/// verified genesis whose authority can confirm effects. Self-hosted and
/// Plus-hosted Groups alike: the same native code runs over the Group's own
/// session, opened with its member pass, behind the same route gate
/// (`reachable`). Policy reads and wakes also need the Group's policy state
/// to verify now. The bot's draft calls (`DRAFT_METHODS`) also need `draft`:
/// approvals offered to this owner, personal bots offered, and a personal
/// bot of theirs run here.
pub(crate) fn policy_features(
    desktop_v2: bool,
    hosted: bool,
    supported: bool,
    policy_verified: bool,
    draft: bool,
) -> Vec<&'static str> {
    if !desktop_v2 || !supported {
        return Vec::new();
    }
    let _ = hosted;
    let mut methods = vec![
        "groups.owner.publication.lookup",
        "groups.owner.publication.commit",
        "groups.owner.receipts",
        "groups.owner.receipts.record",
    ];
    if policy_verified {
        methods.extend(POLICY_AND_WAKE);
        if draft {
            methods.extend(DRAFT_METHODS);
        }
    }
    methods
}

/// The bot's draft for a card, asked of the owner's desktop.
pub(crate) const DRAFT_METHODS: [&str; 3] = [
    "groups.approvals.draft.context",
    "groups.approvals.draft.supply",
    "groups.approvals.draft.fail",
];

/// Whether this profile runs a personal bot it admitted in `scope`: committed
/// in its admission journal, with the bot's key held here. No network.
pub(crate) fn runs_personal(db: &rusqlite::Connection, scope: &str) -> bool {
    let Ok(admitted) = super::personal::admitted_bots(db, scope) else {
        return false;
    };
    admitted.iter().any(|(bot, _)| {
        hex::decode(bot).is_ok_and(|id| {
            db.query_row(
                "SELECT 1 FROM bot_keys WHERE scope=? AND bot=? AND removed=0 AND secret IS NOT NULL",
                rusqlite::params![scope, id],
                |_| Ok(()),
            )
            .is_ok()
        })
    })
}

/// The policy reads and wakes, for self-hosted and Plus-hosted Groups alike.
pub(crate) const POLICY_AND_WAKE: [&str; 5] = [
    "groups.owner.current",
    "groups.owner.verified",
    "groups.wake.take",
    "groups.wake.verified",
    "groups.wake.open",
];

// ——— Request notices to the Group's watches ———

/// By Group handle: bumped once per committed request change.
static NOTICES: std::sync::Mutex<BTreeMap<String, tokio::sync::watch::Sender<u64>>> =
    std::sync::Mutex::new(BTreeMap::new());

/// A watch's subscription to its Group's committed request changes.
pub(crate) struct Notices(tokio::sync::watch::Receiver<u64>);

impl Notices {
    pub(crate) fn new(handle: &str) -> Self {
        let rx = NOTICES
            .lock()
            .ok()
            .map(|mut map| {
                map.entry(handle.to_owned())
                    .or_insert_with(|| tokio::sync::watch::channel(0).0)
                    .subscribe()
            })
            .unwrap_or_else(|| tokio::sync::watch::channel(0).1);
        Self(rx)
    }

    /// Resolves after the next committed request change of the Group;
    /// never when the channel is gone.
    pub(crate) async fn changed(&mut self) {
        if self.0.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Tell the Group's watches that its requests changed. Call only after the
/// owner-stream append committed.
pub(crate) fn requests_changed(handle: &str) {
    if let Ok(mut map) = NOTICES.lock() {
        map.entry(handle.to_owned())
            .or_insert_with(|| tokio::sync::watch::channel(0).0)
            .send_modify(|n| *n = n.wrapping_add(1));
    }
}

// ——— Sessions ———

/// How a Group's owner stream is reached: its own session either way; a
/// hosted Group only when hosted Groups are visible to this session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    SelfHosted,
    Hosted,
}

pub(crate) fn route(hosted: bool, hosted_visible: bool) -> Option<Route> {
    match (hosted, hosted_visible) {
        (false, _) => Some(Route::SelfHosted),
        (true, true) => Some(Route::Hosted),
        (true, false) => None,
    }
}

/// Whether this session may reach the Group `handle` by its route: a hosted
/// Group only when hosted Groups are visible to it (never the phone), as
/// [`route`] says. A Group this profile does not have is left to the caller,
/// which answers it as its own contract says. Used by the policy and wake
/// methods, which take no other gate.
pub(crate) fn reachable(profile: &Profile, handle: &str) -> Result<()> {
    match profile.groups.iter().find(|g| g.handle == handle) {
        Some(g) => route(g.hosted().is_some(), profile.hosted_visible)
            .map(|_| ())
            .ok_or(crate::DENIED),
        None => Ok(()),
    }
}

/// Whether the node refused this device's fresh passes for the hosted Group
/// `handle` within the last minute (`Hosted::refused_recently`, which the
/// Group list honours too). Such a Group is not logged in again and no pass
/// is asked for: the owner and policy reads answer `cannot_check`.
pub(crate) fn refused_now(profile: &Profile, handle: &str) -> bool {
    let Ok(now) = spaces_client::now() else {
        return false;
    };
    profile
        .groups
        .iter()
        .find(|g| g.handle == handle)
        .and_then(|g| g.hosted())
        .is_some_and(|h| h.refused_recently(now))
}

/// `groupId` of a policy read's input, for [`reachable`] before it runs.
pub(crate) fn policy_group(input: &str) -> Result<String> {
    group_of(input)
}

/// The keys this profile holds for bots in `scope`, by bot ID. Holding a key
/// says nothing about a bot's kind: [`personal_keys`] asks the server.
fn bot_keys(db: &rusqlite::Connection, scope: &str) -> Result<Vec<(Id, Zeroizing<[u8; 32]>)>> {
    let mut q = db.prepare(
        "SELECT bot,secret FROM bot_keys WHERE scope=? AND bot IS NOT NULL AND removed=0 AND secret IS NOT NULL",
    )?;
    let rows = q.query_map([scope], |r| {
        Ok((r.get::<_, Id>(0)?, Zeroizing::new(r.get::<_, [u8; 32]>(1)?)))
    })?;
    Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
}

/// Of `held`, the keys of bots the server's directory records as this
/// member's own personal bots (signed kind, `personal-v0`). A server
/// without the kind has none.
fn personal_keys(
    directory: &spaces_client::GroupDirectory,
    negotiated: bool,
    held: Vec<(Id, Zeroizing<[u8; 32]>)>,
) -> Vec<Zeroizing<[u8; 32]>> {
    if !negotiated {
        return Vec::new();
    }
    held.into_iter()
        .filter(|(bot, _)| {
            directory
                .bots
                .iter()
                .any(|b| b.id == *bot && b.personal && b.owner_member_id == directory.my_member_id)
        })
        .map(|(_, secret)| secret)
        .collect()
}

pub(super) async fn general(
    client: &mut spaces_client::Client<'_, crate::profile::Binding>,
) -> Result<Id> {
    general_in(&client.group_directory().await?)
}

pub(super) fn general_in(d: &spaces_client::GroupDirectory) -> Result<Id> {
    let general = d.channels.iter().find(|c| c.is_general);
    general.map(|c| c.id).ok_or(CANNOT_CHECK)
}

/// Whether this operation's commit changes a request (journal entries and
/// reads do not).
fn changes_requests(op: Operation) -> bool {
    matches!(
        op,
        Operation::RequestsCancel
            | Operation::RequestsConfirm
            | Operation::RequestsMine
            | Operation::OwnerCommit
    )
}

/// `groups.requests.list|cancel|confirm|mine` and the desktop's
/// `groups.owner.requests|commit|journal.read|journal.append`.
pub(super) async fn requests(profile: &mut Profile, op: Operation, input: &str) -> Result<Value> {
    let handle = group_of(input)?;
    let entry = profile
        .groups
        .iter()
        .find(|g| g.handle == handle)
        .ok_or(crate::DENIED)?;
    route(entry.hosted().is_some(), profile.hosted_visible).ok_or(crate::DENIED)?;
    let seal = super::private::seal_key(&profile.db, &handle)?;
    let mut client = connect(&profile.groups, &handle).await?;
    if !client.supports_private() {
        return Err(CANNOT_CHECK);
    }
    let place = general(&mut client).await?;
    let authority = super::authority::Authority::of_session(&mut client).await;
    let mut io = OwnerIo::new(&mut client, handle.clone(), seal, place, authority);
    let now = unix_ms()?;
    let out = match op {
        Operation::RequestsList => requests::list(&mut io, input, now).await,
        Operation::RequestsCancel => requests::cancel(&mut io, input, now).await,
        Operation::RequestsConfirm => requests::confirm(&mut io, input, now).await,
        Operation::RequestsMine => requests::mine(&mut io, input, now).await,
        Operation::OwnerRequests => requests::owner_requests(&mut io, input).await,
        Operation::OwnerCommit => requests::owner_commit(&mut io, input, now).await,
        Operation::OwnerJournalRead => requests::journal_read(&mut io, input).await,
        Operation::OwnerJournalAppend => requests::journal_append(&mut io, input).await,
        Operation::OwnerReceipts => super::receipts::list(&mut io, input).await,
        _ => Err(INVALID),
    };
    // After the append committed, whatever the reply: a stale or refused
    // change appended nothing and tells nobody.
    if io.touched() && changes_requests(op) {
        requests_changed(&handle);
    }
    out
}

// ——— The owner's receipts ———

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RecordReq {
    group_id: String,
    op_id: String,
    receipt: super::receipts::AbilityReceipt,
}

/// `groups.owner.receipts.record {groupId, opId, receipt}` → the stored
/// row. Every verified field comes from the verified chain, this reader's
/// live policy state and the request conversation now (`receipts::row`).
pub(super) async fn record_receipt(profile: &mut Profile, input: &str) -> Result<Value> {
    use super::policy::PolicySource;
    let req: RecordReq = crate::object(input)?;
    let handle = req.group_id.clone();
    let entry = profile
        .groups
        .iter()
        .find(|g| g.handle == handle)
        .ok_or(crate::DENIED)?;
    route(entry.hosted().is_some(), profile.hosted_visible).ok_or(crate::DENIED)?;
    // A retry of a receipt already stored gives the first row, before any
    // re-check against versions that may have moved since (the member pass
    // is still needed to read this member's own stream).
    let uncapped = {
        let seal = super::private::seal_key(&profile.db, &handle)?;
        let mut client = connect(&profile.groups, &handle).await?;
        if !client.supports_private() {
            return Err(CANNOT_CHECK);
        }
        let place = general(&mut client).await?;
        let authority = super::authority::Authority::of_session(&mut client).await;
        let mut io = OwnerIo::new(&mut client, handle.clone(), seal, place, authority);
        if let Some(row) =
            super::receipts::replay(&mut io, &handle, &req.op_id, &req.receipt).await?
        {
            return Ok(row);
        }
        // Read only when the receipt needs it.
        req.receipt.bot_ids.len() <= super::receipts::BOTS
            || super::abilities::uncapped(&mut io, super::abilities::RECEIPTS_UNCAPPED).await
    };
    let request: Id = hex::decode(&req.receipt.request_id)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(INVALID)?;
    let chain = requests::local_chain(profile, &handle, request).await?;
    let now = unix_ms()?;
    let (state, position) = {
        let mut source = super::policy_local::GroupSource {
            profile: &mut *profile,
            now,
            found: None,
            seen: Default::default(),
        };
        let a = source.access(&handle).await?;
        let v = source.view(&handle).await?;
        (super::policy::build(&handle, &a, &v, now)?, a.position)
    };
    let (owner_unchanged, readers, me) = {
        let (mut client, d) = super::private::session(&profile.groups, &handle).await?;
        let unchanged = super::private::owner_unchanged(&mut client, &d).await;
        let c = super::private::find(&mut client, &d, chain.slip.place).await?;
        let readers: Vec<String> = c.readers.iter().map(hex::encode).collect();
        (unchanged, readers, hex::encode(client.member()))
    };
    let held = bot_keys(&profile.db, &handle)?
        .into_iter()
        .map(|(id, _)| hex::encode(id))
        .collect();
    let bots = owned_bots(held, &state.bots, &me);
    let ctx = super::receipts::Context {
        group: handle.clone(),
        me,
        bots,
        group_owner: state.group_owner.clone(),
        owner_unchanged,
        request: hex::encode(request),
        steps: super::handoff::step_ids(&chain),
        asker: hex::encode(chain.slip.asker),
        place: hex::encode(chain.slip.place),
        readers,
        rights_version: state.rights_version.clone(),
        source_version: state.source_version.clone(),
        position,
        now,
        uncapped,
    };
    let row = super::receipts::row(&ctx, &req.op_id, &req.receipt)?;
    let seal = super::private::seal_key(&profile.db, &handle)?;
    let mut client = connect(&profile.groups, &handle).await?;
    if !client.supports_private() {
        return Err(CANNOT_CHECK);
    }
    let place = general(&mut client).await?;
    let authority = super::authority::Authority::of_session(&mut client).await;
    let mut io = OwnerIo::new(&mut client, handle.clone(), seal, place, authority);
    super::receipts::write(&mut io, &handle, &req.op_id, row).await
}

/// Of the bots this profile holds keys for, those the verified policy state
/// lists as live, active and owned by `me`: a key kept after the bot was
/// removed or its runner device revoked, or for a bot someone else owns,
/// writes no receipt.
fn owned_bots(held: Vec<String>, live: &[super::policy::Bot], me: &str) -> Vec<String> {
    held.into_iter()
        .filter(|id| {
            live.iter()
                .any(|b| b.id == *id && b.owner.as_deref() == Some(me) && !b.paused)
        })
        .collect()
}

// ——— Approvals across the profile's Groups ———

/// Which seat holds `approval`: by the card's own `context.group_id`, which
/// must be that seat's Group. `found[i]`: the (approval ID, Group) of each
/// card seat `i` holds, or `Err` when that Group could not be read.
pub(crate) fn pick(
    found: &[Result<Vec<(String, String)>>],
    handles: &[String],
    approval: &str,
) -> Result<usize> {
    let mut hit = None;
    let mut unreadable = false;
    for (i, cards) in found.iter().enumerate() {
        let Ok(cards) = cards else {
            unreadable = true;
            continue;
        };
        for (id, group) in cards {
            if id == approval {
                if *group != handles[i] || hit.is_some_and(|h| h != i) {
                    return Err(CANNOT_CHECK);
                }
                hit = Some(i);
            }
        }
    }
    match hit {
        Some(i) => Ok(i),
        // Not in any Group read; one that could not be read may hold it.
        None if unreadable => Err(CANNOT_CHECK),
        None => Err(VOID),
    }
}

/// Run one approvals call over every seat. `events` gets the engine's
/// `groups.changed` for each Group whose cards were written, also when the
/// call is then refused.
pub(crate) async fn across<P: Ports>(
    seats: &mut [Result<P>],
    handles: &[String],
    method: &str,
    input: &Value,
    events: &mut Vec<Value>,
) -> Result<Value> {
    if method == "groups.approvals.list" {
        if input.as_object().is_none_or(|o| !o.is_empty()) {
            return Err(INVALID);
        }
        let (mut cards, mut agreements) = (Vec::new(), Vec::new());
        for seat in seats.iter_mut() {
            // A list leaves no Group out silently: one that cannot be
            // checked makes the whole list unknown.
            let p = seat.as_mut().map_err(|_| CANNOT_CHECK)?;
            let mut engine = Approvals::new(p);
            let out = engine.list().await;
            events.extend(engine.events());
            let out = out?;
            cards.extend(out["cards"].as_array().cloned().unwrap_or_default());
            agreements.extend(out["agreements"].as_array().cloned().unwrap_or_default());
        }
        return Ok(json!({"cards": cards, "agreements": agreements}));
    }
    // A draft call names its job; any other, its card.
    let draft = method.starts_with("groups.approvals.draft.");
    let key = if draft { "jobId" } else { "approvalId" };
    let wanted = input
        .get(key)
        .and_then(Value::as_str)
        .ok_or(INVALID)?
        .to_owned();
    let mut found = Vec::with_capacity(seats.len());
    for seat in seats.iter_mut() {
        found.push(match seat {
            Ok(p) => p.load().await.map(|rows| {
                rows.iter()
                    .filter_map(|r| {
                        let id = if draft {
                            r.draft.as_ref()?.job.clone()
                        } else {
                            r.approval_id.clone()
                        };
                        Some((id, r.context.group_id.clone()))
                    })
                    .collect()
            }),
            Err(e) => Err(*e),
        });
    }
    // A job no card holds is not available; a card none holds is void.
    let i = match pick(&found, handles, &wanted) {
        Err(e) if draft && e == VOID => return Err(Failure("not_available")),
        other => other?,
    };
    let p = seats[i].as_mut().map_err(|_| CANNOT_CHECK)?;
    let mut engine = Approvals::new(p);
    let out = match method {
        "groups.approvals.decide" => engine.decide(input).await,
        "groups.approvals.revise" => engine.revise(input).await,
        "groups.approvals.end" => engine.end(input).await,
        "groups.approvals.draft.context" => engine.draft_context(input).await,
        "groups.approvals.draft.supply" => engine.supply(input).await,
        "groups.approvals.draft.fail" => engine.fail(input).await,
        _ => Err(INVALID),
    };
    events.extend(engine.events());
    out
}

/// Whether any hosted Group this call reaches lacks its member pass or a
/// `bot` pass for a bot this profile runs there. Each missing pass is asked
/// for (`pass.needed`, raised with the reply) in the same call.
pub(crate) fn hosted_passes_missing(
    profile: &Profile,
    groups: &[(String, Id, Route)],
) -> Result<bool> {
    let mut missing = false;
    for (handle, _, r) in groups {
        if *r != Route::Hosted {
            continue;
        }
        let Some(hosted) = profile
            .groups
            .iter()
            .find(|g| g.handle == *handle)
            .and_then(|g| g.hosted())
        else {
            continue;
        };
        if hosted.usable().is_err() {
            missing = true;
        }
        for (_, secret) in bot_keys(&profile.db, handle)? {
            let Ok(key) = SoftwareKey::from_secret_bytes(&secret) else {
                continue;
            };
            let public = key.public_key();
            if hosted.bot_usable(public.fingerprint(), public).is_err() {
                missing = true;
            }
        }
    }
    Ok(missing)
}

/// The personal bots this profile runs in a self-hosted Group, opened with
/// their own keys: only bots the server's directory records as this
/// member's personal bots. One the server no longer admits is not seated.
pub(crate) async fn self_hosted_seats(
    profile: &mut Profile,
    handle: &str,
    group: Id,
) -> Vec<BotSeat> {
    let mut bots = Vec::new();
    let entry = profile.groups.iter().find(|g| g.handle == handle);
    let (Some(Home::Private(server)), Ok(held)) =
        (entry.map(|e| &e.home), bot_keys(&profile.db, handle))
    else {
        return bots;
    };
    let secrets = match connect(&profile.groups, handle).await {
        Ok(mut c) => {
            let negotiated = c.supports_personal();
            match c.group_directory().await {
                Ok(d) => personal_keys(&d, negotiated, held),
                Err(_) => Vec::new(),
            }
        }
        Err(_) => Vec::new(),
    };
    for secret in secrets {
        let (Ok(key), Ok(owned)) = (
            SoftwareKey::from_secret_bytes(&secret),
            SoftwareKey::from_secret_bytes(&secret),
        ) else {
            continue;
        };
        if let Ok(client) = server.open_bot_owned(owned, group).await {
            bots.push(BotSeat { key, client });
        }
    }
    bots
}

/// The personal bots this profile runs in a hosted Group, each opened with
/// its OWN `bot` pass (never the member pass). A pass the node refuses is
/// dropped and asked for again: `pass_required`, before any write.
pub(crate) async fn hosted_seats(
    profile: &mut Profile,
    handle: &str,
    group: Id,
) -> Result<Vec<BotSeat>> {
    let Some(hosted) = profile
        .groups
        .iter()
        .find(|g| g.handle == handle)
        .and_then(|g| g.hosted())
    else {
        return Ok(Vec::new());
    };
    let held = bot_keys(&profile.db, handle)?;
    let secrets = match connect(&profile.groups, handle).await {
        Ok(mut c) => {
            let negotiated = c.supports_personal();
            match c.group_directory().await {
                Ok(d) => personal_keys(&d, negotiated, held),
                Err(_) => Vec::new(),
            }
        }
        Err(_) => Vec::new(),
    };
    let mut seats = Vec::new();
    for secret in secrets {
        let (Ok(key), Ok(owned)) = (
            SoftwareKey::from_secret_bytes(&secret),
            SoftwareKey::from_secret_bytes(&secret),
        ) else {
            continue;
        };
        let public = key.public_key();
        let hash = public.fingerprint();
        let supplied = hosted.bot_usable(hash, public)?;
        match supplied
            .endpoint
            .open_managed_bot_owned(owned, group, supplied.pass.clone())
            .await
        {
            Ok(client) => seats.push(BotSeat { key, client }),
            Err(spaces_client::Error::Denied) => {
                hosted.bot_reject(hash, public);
                return Err(crate::profile::PASS_REQUIRED);
            }
            // Not reachable now: that bot is simply not seated.
            Err(_) => {}
        }
    }
    Ok(seats)
}

/// One Group's verified policy state now, from its `GroupSource`.
pub(crate) async fn group_policy(
    profile: &mut Profile,
    handle: &str,
    now: u64,
) -> Result<super::policy::PolicyState> {
    let (state, term, _) = policy_in_term(profile, handle, now).await?;
    if super::agree::term(&profile.groups, handle).await? != term {
        return Err(CANNOT_CHECK);
    }
    Ok(state)
}

/// [`group_policy`] with the owner's term it was read in, and the directory
/// in local mode. It holds only if that is still the term when read again
/// after this.
pub(crate) async fn policy_in_term(
    profile: &mut Profile,
    handle: &str,
    now: u64,
) -> Result<(
    super::policy::PolicyState,
    u64,
    Option<spaces_client::GroupDirectory>,
)> {
    use super::policy::PolicySource;
    // The owner's term, read on both sides of the policy read, as agree does:
    // the agreements a card list carries are judged in it.
    let (mut state, reader, seen) = {
        let mut source = super::policy_local::GroupSource {
            profile: &mut *profile,
            now,
            found: None,
            seen: Default::default(),
        };
        let access = source.access(handle).await?;
        let view = source.view(handle).await?;
        let state = super::policy::build(handle, &access, &view, now)?;
        (state, access.reader.stay, source.seen)
    };
    let term = seen.term.ok_or(CANNOT_CHECK)?;
    super::agree::in_term(&mut state, term);
    // After a transfer, a grant holds only once its owner agreed to the new
    // owner's term: their committed answers count here as in agree.
    super::agree::settle_terms(profile, handle, &mut state, &reader).await?;
    Ok((state, term, seen.directory))
}

/// `groups.approvals.*`: profile-routed, with no `groupId`. Each Group the
/// session may see gets its own engine seat (its owner member differs per
/// Group); a call about one card goes to the Group that card names.
/// `utcOffsetMs` is taken from the input and removed before the engine
/// reads it. Approval notices go out through the profile's event path.
pub(super) async fn approvals(profile: &mut Profile, op: Operation, input: &str) -> Result<Value> {
    let method = match op {
        Operation::ApprovalsList => "groups.approvals.list",
        Operation::ApprovalsDecide => "groups.approvals.decide",
        Operation::ApprovalsRevise => "groups.approvals.revise",
        Operation::ApprovalsEnd => "groups.approvals.end",
        Operation::ApprovalsDraftContext => "groups.approvals.draft.context",
        Operation::ApprovalsDraftSupply => "groups.approvals.draft.supply",
        Operation::ApprovalsDraftFail => "groups.approvals.draft.fail",
        _ => return Err(INVALID),
    };
    let mut raw: Value = crate::object(input)?;
    let offset = match raw.as_object_mut().and_then(|o| o.remove("utcOffsetMs")) {
        None => None,
        Some(v) => Some(v.as_i64().ok_or(INVALID)?),
    };
    let hosted_visible = profile.hosted_visible;
    let groups: Vec<(String, Id, Route)> = profile
        .groups
        .iter()
        .filter_map(|g| {
            route(g.hosted().is_some(), hosted_visible).map(|r| (g.handle.clone(), g.group, r))
        })
        .collect();
    let handles: Vec<String> = groups.iter().map(|g| g.0.clone()).collect();
    // Hosted Groups: every pass this call needs is checked first, the member
    // pass and each bot's own `bot` pass, before anything is opened or
    // written. Any missing one asks for all of them together (the parent
    // answers every `pass.needed`, then retries once) and nothing happens.
    if hosted_passes_missing(profile, &groups)? {
        return Err(crate::profile::PASS_REQUIRED);
    }
    // Bot seats and seal keys first (they need the database), then sessions.
    let mut prepared = Vec::with_capacity(groups.len());
    for (handle, group, r) in &groups {
        let seal = super::private::seal_key(&profile.db, handle);
        let mut bots = Vec::new();
        if *r == Route::SelfHosted {
            bots = self_hosted_seats(profile, handle, *group).await;
        }
        if *r == Route::Hosted {
            bots = hosted_seats(profile, handle, *group).await?;
        }
        let admitted = super::personal::admitted_bots(&profile.db, handle).unwrap_or_default();
        prepared.push((handle.clone(), seal, bots, admitted));
    }
    // Each Group's verified policy state, read once for this call: the
    // keeper log, or live server reads for a local-authority Group. One that
    // cannot be verified draws and refreshes no card (`cannot_check`).
    let now = unix_ms()?;
    let mut policies = Vec::with_capacity(prepared.len());
    for (handle, _, _, _) in &prepared {
        policies.push(group_policy(profile, handle, now).await.ok());
    }
    let mut clients = Vec::with_capacity(prepared.len());
    for (handle, _, _, _) in &prepared {
        let opened = match connect(&profile.groups, handle).await {
            Ok(mut c) if c.supports_private() => match general(&mut c).await {
                Ok(place) => {
                    let authority = super::authority::Authority::of_session(&mut c).await;
                    Ok((c, place, authority))
                }
                Err(e) => Err(e),
            },
            Ok(_) => Err(CANNOT_CHECK),
            Err(_) => Err(CANNOT_CHECK),
        };
        clients.push(opened);
    }
    let mut seats: Vec<Result<ApprovalIo<'_, '_>>> = Vec::with_capacity(clients.len());
    for ((opened, (handle, seal, bots, admitted)), policy) in
        clients.iter_mut().zip(prepared).zip(policies)
    {
        seats.push(match (opened, seal) {
            (Ok((client, place, authority)), Ok(seal)) => Ok(ApprovalIo::new(
                OwnerIo::new(client, handle, seal, *place, *authority),
                bots,
                offset,
                policy,
            )
            .with_admitted(admitted)),
            _ => Err(CANNOT_CHECK),
        });
    }
    let mut events = Vec::new();
    let out = across(&mut seats, &handles, method, &raw, &mut events).await;
    // Only Groups whose cards were written: after the append committed.
    profile.permission_events.extend(events);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handles() -> Vec<String> {
        vec!["a".into(), "b".into()]
    }

    #[test]
    fn a_held_key_seats_a_bot_only_when_the_server_says_it_is_mine_and_personal() {
        use spaces_client::{Bot, GroupDirectory, GroupInfo};
        let bot = |n: u8, owner: u8, personal: bool| Bot {
            id: [n; 16],
            name: format!("b{n}"),
            owner_member_id: [owner; 16],
            online: false,
            look: None,
            inactive: false,
            personal,
        };
        let d = GroupDirectory {
            group_id: [9; 16],
            my_member_id: [1; 16],
            role: "member".into(),
            settings: GroupInfo {
                name: "Atlas".into(),
                revision: 1,
                retention_days: 0,
                members_can_add_channels: true,
                members_can_invite: false,
            },
            channels: vec![],
            members: vec![],
            // A Group bot I run, my personal bot, someone else's personal bot.
            bots: vec![bot(2, 1, false), bot(3, 1, true), bot(4, 5, true)],
        };
        let held = || {
            [2u8, 3, 4, 6]
                .map(|n| ([n; 16], Zeroizing::new([n; 32])))
                .to_vec()
        };
        let seated = personal_keys(&d, true, held());
        assert_eq!(seated.len(), 1);
        assert_eq!(*seated[0], [3; 32]);
        // Without the negotiated kind nothing is personal, keys or not.
        assert!(personal_keys(&d, false, held()).is_empty());
    }

    #[test]
    fn draft_calls_are_for_a_version_2_desktop_only() {
        for name in [
            "groups.approvals.draft.context",
            "groups.approvals.draft.supply",
            "groups.approvals.draft.fail",
        ] {
            assert!(crate::CAPABILITIES.contains(&name), "{name}");
            assert!(!crate::CAPABILITIES_V1.contains(&name), "{name} in v1");
            assert!(
                !super::super::PERMISSION_METHODS.contains(&name),
                "{name} on the phone"
            );
            // Never among the requests and approvals every session gets.
            assert!(!request_features(true, true, true, true).contains(&name));
        }
        // Per Group, on the owner's path only: a version 2 desktop, private,
        // the owner stream and a confirming authority, the policy state
        // verified, and `draft` (approvals and personal bots offered, a
        // personal bot run here).
        let owner = policy_features(true, false, true, true, true);
        assert!(DRAFT_METHODS.iter().all(|n| owner.contains(n)), "{owner:?}");
        assert_eq!(policy_features(true, true, true, true, true), owner);
        let drafts = |m: Vec<&str>| m.iter().any(|n| n.starts_with("groups.approvals.draft."));
        for (v2, supported, verified, draft) in [
            // A version 1 or phone session.
            (false, true, true, true),
            // No private, owner stream or confirming authority.
            (true, false, true, true),
            // The policy state (so approvals) not verified.
            (true, true, false, true),
            // A member: no personal bot of theirs run here, or none offered.
            (true, true, true, false),
        ] {
            assert!(!drafts(policy_features(
                v2, false, supported, verified, draft
            )));
            assert!(!drafts(policy_features(
                v2, true, supported, verified, draft
            )));
        }
    }

    #[test]
    fn a_card_of_group_b_goes_to_group_b() {
        let found = vec![
            Ok(vec![("x".into(), "a".into())]),
            Ok(vec![("y".into(), "b".into())]),
        ];
        assert_eq!(pick(&found, &handles(), "y"), Ok(1));
        assert_eq!(pick(&found, &handles(), "x"), Ok(0));
        // In no Group read: void.
        assert_eq!(pick(&found, &handles(), "z"), Err(VOID));
    }

    #[test]
    fn a_group_that_cannot_be_checked_fails_only_for_itself() {
        let found = vec![Err(CANNOT_CHECK), Ok(vec![("y".into(), "b".into())])];
        // B's card is still served while A cannot be read.
        assert_eq!(pick(&found, &handles(), "y"), Ok(1));
        // A card nobody could find while A is unreadable is unknown, not void.
        assert_eq!(pick(&found, &handles(), "x"), Err(CANNOT_CHECK));
    }

    #[test]
    fn a_card_naming_another_group_or_held_twice_is_refused() {
        // Group A's stream holds a card that names Group B: never served.
        let found = vec![Ok(vec![("y".into(), "b".into())]), Ok(vec![])];
        assert_eq!(pick(&found, &handles(), "y"), Err(CANNOT_CHECK));
        let twice = vec![
            Ok(vec![("y".into(), "a".into())]),
            Ok(vec![("y".into(), "b".into())]),
        ];
        assert_eq!(pick(&twice, &handles(), "y"), Err(CANNOT_CHECK));
    }

    #[test]
    fn a_receipt_counts_only_bots_the_verified_state_says_are_mine() {
        let bot = |id: &str, owner: Option<&str>, paused: bool| super::super::policy::Bot {
            id: id.into(),
            owner: owner.map(Into::into),
            operators: None,
            paused,
        };
        let live = [
            bot("b1", Some("me"), false),
            bot("b2", Some("jo"), false),
            bot("b4", None, false),
            bot("b5", Some("me"), true),
        ];
        let held = ["b1", "b2", "b3", "b4", "b5"].map(String::from).to_vec();
        // b2 is Jo's, b3 was removed (gone from the state), b4 has no owner,
        // b5's runner device was revoked.
        assert_eq!(owned_bots(held, &live, "me"), ["b1"]);
        assert!(owned_bots(vec!["b1".into()], &live, "jo").is_empty());
        assert!(owned_bots(vec!["b1".into()], &[], "me").is_empty());
    }

    #[test]
    fn a_hosted_group_takes_the_hosted_route_and_only_when_visible() {
        assert_eq!(route(true, true), Some(Route::Hosted));
        assert_eq!(route(false, true), Some(Route::SelfHosted));
        assert_eq!(route(false, false), Some(Route::SelfHosted));
        assert_eq!(route(true, false), None);
    }

    #[test]
    fn only_committed_request_changes_notify() {
        assert!(changes_requests(Operation::RequestsCancel));
        assert!(changes_requests(Operation::OwnerCommit));
        assert!(!changes_requests(Operation::RequestsList));
        assert!(!changes_requests(Operation::OwnerJournalAppend));
        assert!(!changes_requests(Operation::OwnerRequests));
    }

    #[tokio::test]
    async fn a_watch_hears_a_committed_change_and_nothing_otherwise() {
        let mut quiet = Notices::new("quiet-group");
        let mut busy = Notices::new("busy-group");
        let nothing =
            tokio::time::timeout(std::time::Duration::from_millis(50), quiet.changed()).await;
        assert!(nothing.is_err(), "no notice without a commit");
        requests_changed("busy-group");
        tokio::time::timeout(std::time::Duration::from_secs(1), busy.changed())
            .await
            .expect("a notice after a commit");
        // Another Group heard nothing.
        let other =
            tokio::time::timeout(std::time::Duration::from_millis(50), quiet.changed()).await;
        assert!(other.is_err());
    }

    /// Methods without verified support are never advertised; the owner
    /// stream methods are in the version 2 list only as private-server
    /// operations, and a Group lists them only with verified support. None
    /// is ever a phone permission method.
    #[test]
    fn advertisement_only_with_support() {
        let published = [
            "groups.owner.publication.lookup",
            "groups.owner.publication.commit",
            "groups.owner.receipts",
            "groups.owner.receipts.record",
        ];
        let policy = [
            "groups.owner.current",
            "groups.owner.verified",
            "groups.wake.take",
            "groups.wake.verified",
            "groups.wake.open",
        ];
        let unsupported: Vec<&str> = published.iter().chain(policy.iter()).copied().collect();
        let owner = [
            "groups.owner.requests",
            "groups.owner.commit",
            "groups.owner.journal.read",
            "groups.owner.journal.append",
            "groups.owner.tools.observe",
        ];
        for name in unsupported.iter().chain(owner.iter()) {
            assert!(!crate::CAPABILITIES_V1.contains(name), "{name} in v1");
            assert!(
                !super::super::PERMISSION_METHODS.contains(name),
                "{name} on the phone"
            );
            let op = serde::de::value::StrDeserializer::<serde::de::value::Error>::new(name);
            assert!(
                <Operation as serde::Deserialize>::deserialize(op).is_ok(),
                "{name}"
            );
        }
        // Listed at a version 2 hello; a Group offers them only with
        // verified support (`policy_features`), self-hosted or Plus-hosted.
        for name in &unsupported {
            assert!(crate::CAPABILITIES.contains(name), "{name} not at hello");
            assert!(!crate::PRIVATE_ONLY.contains(name), "{name} not for hosted");
        }
        let all = policy_features(true, false, true, true, false);
        assert_eq!(all.len(), unsupported.len());
        assert!(unsupported.iter().all(|n| all.contains(n)));
        // Without the policy state verified: publication and receipts only.
        assert_eq!(policy_features(true, false, true, false, false).len(), 4);
        assert!(!policy_features(true, false, true, false, false).contains(&"groups.wake.take"));
        // A Plus-hosted Group: the same, publication and receipts always,
        // policy reads and wakes with the policy state verified.
        assert_eq!(policy_features(true, true, true, true, false), all);
        assert_eq!(
            policy_features(true, true, true, false, false),
            published.to_vec()
        );
        // Never a version 1 or phone session, or without private, the owner
        // stream and a confirming authority, hosted or not.
        for hosted in [false, true] {
            assert!(policy_features(false, hosted, true, true, false).is_empty());
            assert!(policy_features(true, hosted, false, true, false).is_empty());
        }
        for name in owner {
            assert!(crate::CAPABILITIES.contains(&name), "{name}");
            // Hosted-only profiles list them too; a Group decides.
            assert!(!crate::PRIVATE_ONLY.contains(&name), "{name} for hosted");
        }
        // Requests and approvals: implemented on every session and for the
        // phone; a Group offers them only with verified support.
        for name in [
            "groups.requests.list",
            "groups.requests.cancel",
            "groups.requests.confirm",
            "groups.requests.mine",
            "groups.approvals.list",
            "groups.approvals.decide",
            "groups.approvals.revise",
            "groups.approvals.end",
        ] {
            assert!(crate::CAPABILITIES.contains(&name), "{name}");
            assert!(super::super::PERMISSION_METHODS.contains(&name), "{name}");
            assert!(!crate::PRIVATE_ONLY.contains(&name), "{name}");
        }
        assert_eq!(
            request_features(true, true, true, false),
            vec![
                "groups.requests.list",
                "groups.requests.cancel",
                "groups.requests.confirm",
                "groups.requests.mine",
            ]
        );
        // With the Group's policy state verified, approvals too.
        let all = request_features(true, true, true, true);
        assert_eq!(all.len(), 8);
        assert!(all.contains(&"groups.approvals.decide"));
        // Not without private verified, the owner stream, or a genesis whose
        // authority can confirm (Unspecified, missing, fenced).
        for (private, stream, authority) in [
            (false, true, true),
            (true, false, true),
            (true, true, false),
        ] {
            assert!(request_features(private, stream, authority, true).is_empty());
        }
        // Without a verified policy state, no approvals.
        assert!(!request_features(true, true, true, false).contains(&"groups.approvals.list"));
        // Per Group: everything verified, or nothing.
        let (all, tools) = owner_features(true, false, true, true);
        assert_eq!(all, owner.to_vec());
        assert!(tools);
        // A verified hosted Group gets the same, with ownerTools.
        assert_eq!(
            owner_features(true, true, true, true),
            (owner.to_vec(), true)
        );
        for (v2, hosted, private, stream) in [
            (false, false, true, true),
            (false, true, true, true),
            (true, false, false, true),
            (true, true, true, false),
        ] {
            assert_eq!(owner_features(v2, hosted, private, stream), (vec![], false));
        }
    }

    #[test]
    fn a_session_epoch_changes_with_the_login_member_or_device_only() {
        let (login, other_login) = ([1u8; 32], [2u8; 32]);
        let (g, m, d) = ([3u8; 16], [4u8; 16], [5u8; 16]);
        let e = group_epoch(&login, &g, &m, &d);
        assert_eq!(e, group_epoch(&login, &g, &m, &d));
        assert_eq!(e.len(), 64);
        assert_ne!(e, group_epoch(&other_login, &g, &m, &d), "a new login");
        assert_ne!(e, group_epoch(&login, &g, &[6; 16], &d), "a rejoin");
        assert_ne!(e, group_epoch(&login, &g, &m, &[7; 16]), "another device");
        assert_ne!(e, group_epoch(&login, &[8; 16], &m, &d), "another Group");
        // The owner ID is the same everywhere for one profile.
        assert_eq!(owner_id(&[9; 16]), owner_id(&[9; 16]));
        assert_ne!(owner_id(&[9; 16]), owner_id(&[10; 16]));
        // A desktop v2 operation, never v1 or the phone.
        let name = "groups.owner.session";
        assert!(crate::CAPABILITIES.contains(&name));
        assert!(!crate::CAPABILITIES_V1.contains(&name));
        assert!(!super::super::PERMISSION_METHODS.contains(&name));
    }
}
