//! Where this person's requests stand (permissions plan §5, §6, §8). In the
//! phone's `PERMISSION_METHODS`; a Group's `groups.features` lists them only
//! where its effects can be verified (`owner_ops::request_features`).
//!
//! The four `groups.requests.*` ops answer exactly as desktop
//! `src/mms/groups/requests/index.ts` (`requestHandlers`, `project`): a
//! reader gets only the filtered `GroupRequest`, never a raw record, its
//! `answerReaders`, `status`, asker or actor. Mutations answer `{}`.
//!
//! The two desktop-only ops are that file's `RequestSource`:
//! `groups.owner.requests` is `current(query)` (actor, revision, records
//! for this reader, and the committed identity under the opId), and
//! `groups.owner.commit` is `commit(write)` (a `RequestWrite`, or `null` on
//! a stale revision or request version). They are never offered to the
//! phone. `groups.owner.journal.read|append` are desktop
//! `abilities/reservations.ts` `ActionJournal`.
//!
//! Storage: the caller's own owner stream (sealed to their devices; see
//! `spaces_core::wire::owner`), named stream [`STREAM`]. The revision is
//! that stream's head; a commit appends at exactly that head, so a moved
//! head is `stale_revision` and nothing is stored. Each change is appended
//! under an intent made of its opId alone: the same opId and input again is
//! the first result, other input under it is `id_conflict`, and a lost
//! answer is found by opId. A yes to a confirmation gives authority, so it
//! is an effect entry, stored only with the keeper's receipt.
//!
//! A prompt's digest is recomputed here from the exact step link,
//! approver, request version, expiry, ability, target bot, every input in
//! order (every Invite included) and every receiver in order. A record
//! whose stored digest differs is refused.
#![allow(dead_code)] // parts are wired once single-server (local) mode lands
use crate::{Failure, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use sha2::{Digest, Sha256};
use spaces_core::{
    wire::{requests, Hash},
    Id,
};

/// The owner stream's name: `wire::owner::named_stream(group, STREAM)`.
pub const STREAM: &str = "requests";
/// Action journal streams: `named_stream(group, JOURNAL + id)`.
pub const JOURNAL: &str = "action:";
const MAX_TOKEN: usize = 256;

const APPROVAL_VOID: Failure = Failure("approval_void");
const STALE: Failure = Failure("stale_revision");
const ID_CONFLICT: Failure = Failure("id_conflict");
const NOT_AVAILABLE: Failure = Failure("not_available");
const CANNOT_CHECK: Failure = Failure("cannot_check");

fn fail<T>() -> Result<T> {
    Err(CANNOT_CHECK)
}

// ——— Records (desktop `RequestRecord`) ———

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Actor {
    pub member_id: String,
    pub stay: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExactField {
    pub label: String,
    pub value: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Reader {
    pub member_id: String,
    pub name: String,
    pub why: Why,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bot_id: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    You,
    Started,
    Chosen,
    Member,
    BotOwner,
    RunsComputer,
    GroupOwner,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum As {
    Asker,
    ResourceOwner,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Prompt {
    pub digest: String,
    pub ability: String,
    pub input: Vec<ExactField>,
    pub receivers: Vec<Reader>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_bot_id: Option<String>,
    pub expires: u64,
    #[serde(rename = "as")]
    pub as_: As,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StateKind {
    Waiting,
    Working,
    Done,
    Cancelled,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmNotice {
    ConfirmPassingOn,
    ConfirmAction,
}
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PrivateNotice {
    AnsweredPrivately,
}
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SteeredNotice {
    SteeredWithoutRight,
}
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RunNotice {
    MayHaveRun,
}
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OwnerNotice {
    WaitingForOwner,
}
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EndNotice {
    Refused,
    NoAnswer,
    TooMany,
}
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BareNotice {
    OtherReaderNotAllowed,
    CannotCheck,
    BotAway,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Plain {
    pub state: StateKind,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Private {
    pub notice: PrivateNotice,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opens: Option<String>,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Confirm {
    pub notice: ConfirmNotice,
    pub approver: String,
    pub prompt: Prompt,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Steered {
    pub notice: SteeredNotice,
    pub action_digest: String,
    pub allowed: Vec<String>,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MayHaveRun {
    pub notice: RunNotice,
    pub resource_owner: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opens: Option<String>,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Waiting {
    pub notice: OwnerNotice,
    pub owner: String,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Ended {
    pub notice: EndNotice,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Bare {
    pub notice: BareNotice,
}

/// Desktop `Status`, field for field.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(untagged)]
pub enum Status {
    Plain(Plain),
    Confirm(Confirm),
    Private(Private),
    Steered(Steered),
    MayHaveRun(MayHaveRun),
    Waiting(Waiting),
    Ended(Ended),
    Bare(Bare),
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RequestRecord {
    pub group_id: String,
    pub channel_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    pub request_id: String,
    pub version: u64,
    pub message_id: String,
    pub bot_id: String,
    pub asker: Actor,
    pub answer_readers: Vec<String>,
    pub status: Status,
}

/// A record as sealed: the record and what binds it, never shown.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Stored {
    pub record: RequestRecord,
    /// Hex `wire::requests::link` of the step a prompt answers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    /// Hex signed `wire::requests::Slip` that started it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slip: Option<String>,
    /// Hex signed `wire::requests::Step`s after the slip, oldest first, so
    /// the chain can be verified again from this record alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<String>,
}

// ——— Operations and writes (desktop `Identity`, `RequestWrite`) ———

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ListInput {
    pub group_id: String,
    pub channel_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RequestInput {
    pub group_id: String,
    pub request_id: String,
    pub op_id: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ConfirmInput {
    pub group_id: String,
    pub request_id: String,
    pub op_id: String,
    pub digest: String,
    pub yes: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "method", content = "input", deny_unknown_fields)]
pub enum Operation {
    #[serde(rename = "groups.requests.cancel")]
    Cancel(RequestInput),
    #[serde(rename = "groups.requests.confirm")]
    Confirm(ConfirmInput),
    #[serde(rename = "groups.requests.mine")]
    Mine(RequestInput),
}

impl Operation {
    fn group(&self) -> &str {
        match self {
            Self::Cancel(i) | Self::Mine(i) => &i.group_id,
            Self::Confirm(i) => &i.group_id,
        }
    }
    fn request(&self) -> &str {
        match self {
            Self::Cancel(i) | Self::Mine(i) => &i.request_id,
            Self::Confirm(i) => &i.request_id,
        }
    }
    fn op(&self) -> &str {
        match self {
            Self::Cancel(i) | Self::Mine(i) => &i.op_id,
            Self::Confirm(i) => &i.op_id,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub actor: Actor,
    pub operation: Operation,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Decision {
    Cancel {},
    Confirm {
        digest: String,
        yes: bool,
        expires: u64,
        #[serde(rename = "as")]
        as_: As,
    },
    #[serde(rename_all = "camelCase")]
    Mine {
        action_digest: String,
        new_request_id: String,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RequestWrite {
    pub actor: Actor,
    pub operation: Operation,
    pub revision: String,
    pub request_version: u64,
    pub decision: Decision,
}

impl RequestWrite {
    fn identity(&self) -> Identity {
        Identity {
            actor: self.actor.clone(),
            operation: self.operation.clone(),
        }
    }
}

/// One sealed entry of [`STREAM`]: records as they now stand, and the write
/// that made them (absent for a status the trusted runtime recorded).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write: Option<RequestWrite>,
    pub records: Vec<Stored>,
}

// ——— Digests ———

fn sha(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

/// The digest a prompt must carry: the exact step, approver, request,
/// version, notice and every field of the prompt but its digest, in order.
pub fn prompt_digest(
    group: &str,
    record: &RequestRecord,
    step: &str,
    notice: ConfirmNotice,
    approver: &str,
    prompt: &Prompt,
) -> String {
    let mut bare = prompt.clone();
    bare.digest = String::new();
    let body = serde_json::to_vec(&(notice, approver, &bare)).unwrap_or_default();
    hex::encode(sha(&[
        b"mousse request prompt v1",
        group.as_bytes(),
        record.request_id.as_bytes(),
        &record.version.to_be_bytes(),
        step.as_bytes(),
        &body,
    ]))
}

fn is_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn token(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= MAX_TOKEN && !s.chars().any(char::is_control)
}

/// A stored record is usable only if its prompt digest is the one bound to
/// it. Anything else is refused, never shown.
/// A public ID: 16 bytes as lowercase hex (member, bot, channel, message,
/// conversation). Never a device key, seal key or anything private.
fn public_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Desktop `inputs.ts` `visible`: not blank, no control, format or line
/// and paragraph separator characters.
fn shown(s: &str) -> bool {
    !s.trim().is_empty()
        && !s.contains(['\n', '\u{2028}', '\u{2029}'])
        && super::approvals::visible(s)
}

/// `new Date(..).toISOString()`: `YYYY-MM-DDTHH:MM:SS.sssZ`.
fn iso_time(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 24
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'.',
            23 => *c == b'Z',
            _ => c.is_ascii_digit(),
        })
}

/// Desktop's invitee check: `^[^\s@,;<>]+@[^\s@,;<>]+$`.
fn invitee(s: &str) -> bool {
    let bad = |c: char| c.is_whitespace() || matches!(c, '@' | ',' | ';' | '<' | '>');
    match s.split_once('@') {
        Some((a, b)) => {
            !a.is_empty() && !b.is_empty() && !a.chars().any(bad) && !b.chars().any(bad)
        }
        None => false,
    }
}

/// The exact input of a Calendar call, as desktop `inputs.ts` `fields`
/// lays it out: Calendar, Start, End, then for `create_event` a Title and
/// one Invite per invitee, in that order and nothing else.
pub fn canonical_input(ability: &str, input: &[ExactField]) -> bool {
    let at = |i: usize, label: &str| input.get(i).is_some_and(|f| f.label == label);
    if !(at(0, "Calendar") && at(1, "Start") && at(2, "End")) {
        return false;
    }
    let (start, end) = (&input[1].value, &input[2].value);
    if !shown(&input[0].value) || !iso_time(start) || !iso_time(end) || start >= end {
        return false;
    }
    match ability {
        "free_busy" => input.len() == 3,
        "create_event" => {
            at(3, "Title")
                && shown(&input[3].value)
                && input[4..]
                    .iter()
                    .all(|f| f.label == "Invite" && shown(&f.value) && invitee(&f.value))
        }
        _ => false,
    }
}

fn actor_ok(a: &Actor) -> bool {
    public_id(&a.member_id) && public_id(&a.stay)
}

/// A stored record is usable only with public IDs throughout, a canonical
/// input, and the prompt digest bound to it. Anything else is refused,
/// never shown.
fn checked(s: &Stored) -> Result<()> {
    let r = &s.record;
    let ids_ok = token(&r.group_id)
        && token(&r.request_id)
        && [&r.channel_id, &r.message_id, &r.bot_id]
            .iter()
            .all(|t| public_id(t))
        && r.conversation_id.as_deref().is_none_or(public_id)
        && actor_ok(&r.asker)
        && r.answer_readers.iter().all(|t| public_id(t));
    let status_ok = match &r.status {
        Status::Plain(_) | Status::Bare(_) => true,
        Status::Private(p) => p.opens.as_deref().is_none_or(public_id),
        Status::Steered(st) => st.allowed.iter().all(|t| public_id(t)),
        Status::MayHaveRun(m) => {
            public_id(&m.resource_owner) && m.opens.as_deref().is_none_or(public_id)
        }
        Status::Waiting(w) => public_id(&w.owner),
        Status::Ended(e) => e.owner.as_deref().is_none_or(public_id),
        Status::Confirm(c) => {
            let p = &c.prompt;
            public_id(&c.approver)
                && p.to_bot_id.as_deref().is_none_or(public_id)
                && p.receivers
                    .iter()
                    .all(|x| public_id(&x.member_id) && x.bot_id.as_deref().is_none_or(public_id))
                && canonical_input(&p.ability, &p.input)
        }
    };
    if !ids_ok || !status_ok {
        return fail();
    }
    if let Status::Confirm(c) = &r.status {
        let Some(step) = s.step.as_deref().filter(|s| is_digest(s)) else {
            return fail();
        };
        if prompt_digest(&r.group_id, r, step, c.notice, &c.approver, &c.prompt) != c.prompt.digest
        {
            return fail();
        }
    }
    Ok(())
}

// ——— Projection (desktop `project`) ———

/// What one reader may see of a record, or nothing. `Err` when the record
/// itself is malformed.
pub fn project(row: &RequestRecord, actor: &Actor, now: u64) -> Result<Option<Json>> {
    if !row.answer_readers.contains(&actor.stay) {
        return Ok(None);
    }
    if row.version > (1 << 53) - 1 {
        return fail();
    }
    let asker = actor.stay == row.asker.stay && actor.member_id == row.asker.member_id;
    let mut can: Vec<&str> = Vec::new();
    let mut view = json!({
        "groupId": row.group_id,
        "channelId": row.channel_id,
        "requestId": row.request_id,
        "version": row.version,
        "messageId": row.message_id,
        "botId": row.bot_id,
        "askerId": row.asker.member_id,
        "state": "notice",
    });
    if let Some(c) = &row.conversation_id {
        view["conversationId"] = json!(c);
    }
    let notice = |v: &mut Json, n: Json| v["notice"] = n;
    match &row.status {
        Status::Plain(p) => {
            view["state"] = json!(p.state);
            if asker && matches!(p.state, StateKind::Waiting | StateKind::Working) {
                can.push("cancel");
            }
        }
        Status::Confirm(c) => {
            notice(&mut view, json!(c.notice));
            let p = &c.prompt;
            if actor.stay != c.approver || (p.as_ == As::Asker && !asker) {
                return Ok(None);
            }
            if p.expires > (1 << 53) - 1 || now >= p.expires {
                return Ok(None);
            }
            let malformed = !is_digest(&p.digest)
                || p.ability.is_empty()
                || match c.notice {
                    ConfirmNotice::ConfirmPassingOn => {
                        p.to_bot_id.is_none() || p.as_ != As::Asker || p.receivers.is_empty()
                    }
                    ConfirmNotice::ConfirmAction => p.to_bot_id.is_some(),
                };
            if malformed {
                return fail();
            }
            view["confirm"] = serde_json::to_value(p).map_err(|_| CANNOT_CHECK)?;
            can.push("confirm");
        }
        Status::Steered(s) => {
            notice(&mut view, json!(s.notice));
            if s.allowed.contains(&actor.stay) && is_digest(&s.action_digest) {
                can.push("do_this_myself");
            }
        }
        Status::Private(p) => {
            notice(&mut view, json!(p.notice));
            if !asker {
                return Ok(None);
            }
            if let Some(o) = p.opens.as_deref().filter(|o| token(o)) {
                view["opens"] = json!(o);
                can.push("open_place");
            }
        }
        Status::MayHaveRun(m) => {
            notice(&mut view, json!(m.notice));
            if !asker && actor.stay != m.resource_owner {
                return Ok(None);
            }
            if let Some(o) = m.opens.as_deref().filter(|o| token(o)) {
                view["opens"] = json!(o);
                can.push("open_place");
            }
        }
        Status::Waiting(w) => {
            notice(&mut view, json!(w.notice));
            if !asker {
                return Ok(None);
            }
            view["owner"] = json!(w.owner);
            can.push("cancel");
        }
        Status::Ended(e) => {
            notice(&mut view, json!(e.notice));
            if !asker {
                return Ok(None);
            }
            if let Some(o) = e
                .owner
                .as_deref()
                .filter(|o| !o.trim().is_empty() && *o != actor.member_id)
            {
                view["owner"] = json!(o);
            }
        }
        Status::Bare(b) => {
            notice(&mut view, json!(b.notice));
            if !asker {
                return Ok(None);
            }
            match b.notice {
                BareNotice::BotAway => can.push("cancel"),
                BareNotice::OtherReaderNotAllowed => can.push("ask_privately"),
                BareNotice::CannotCheck => {}
            }
        }
    }
    view["can"] = json!(can);
    Ok(Some(view))
}

/// The one event: what to read again, no words. `watch` is the watch's ID.
pub fn changed(group: &str, watch: &str) -> Json {
    json!({"ev":"groups.changed","reason":"permissions","what":"requests",
        "groupId":group,"watchId":watch})
}

// ——— Snapshot and commit (desktop `RequestSource`) ———

/// The intent of one request operation: the opId alone, in this owner's
/// stream, so other input under it conflicts.
pub fn op_intent(group: Id, op: &str) -> Hash {
    requests::intent(group, [0; 16], "request-op", op)
}

/// The intent a request this member asked is recorded under: one per
/// Group and request, so the first record stands on every device.
pub fn asked_intent(group: Id, request: Id) -> Hash {
    requests::intent(group, request, "request-asked", "slip")
}

/// Record a request this member asked in their own [`STREAM`]: the record
/// with its signed slip, so the chain verifies again from it (receipts,
/// publications, `verified_step`). Idempotent: once recorded, by this or
/// another device, it is never written again; nothing else is touched.
pub async fn record_asked<S: OwnerStreams>(s: &mut S, group: &str, stored: Stored) -> Result<()> {
    checked(&stored)?;
    let request = request_of(&stored).ok_or(CANNOT_CHECK)?;
    if stored.record.request_id != hex::encode(request) {
        return fail();
    }
    let (_, id) = s.actor(group).await?;
    let intent = asked_intent(id, request);
    let plain = serde_json::to_vec(&Entry {
        write: None,
        records: vec![stored],
    })
    .map_err(|_| CANNOT_CHECK)?;
    for _ in 0..4 {
        if s.lookup(group, &intent).await?.is_some() {
            return Ok(());
        }
        // Only the head: the stream is checked as it is read, nothing kept.
        let head = s.fold(group, STREAM, &mut |_| Ok(())).await?;
        match s.append(group, STREAM, &head, &intent, &plain, false).await {
            Appended::Recorded => {
                s.changed(group);
                return Ok(());
            }
            // Another write moved the head: look again, then append there.
            Appended::Stale => continue,
            // Another device recorded this request first: it stands.
            Appended::Conflict => return Ok(()),
            Appended::Limit => return Err(Failure("limit")),
            Appended::Unconfirmed | Appended::Unknown => return Err(crate::UNAVAILABLE),
        }
    }
    Err(STALE)
}

/// Fold entries: the latest version of every request.
pub fn fold(entries: &[Entry]) -> Result<Vec<Stored>> {
    let mut f = Folder::default();
    for e in entries {
        f.push(e)?;
    }
    Ok(f.finish())
}

/// [`fold`] one entry at a time, as a stream is read: only the latest
/// version of each request is kept, never the entries.
#[derive(Default)]
pub struct Folder {
    out: Vec<Stored>,
    at: std::collections::HashMap<String, usize>,
}

impl Folder {
    pub fn push(&mut self, e: &Entry) -> Result<()> {
        for s in &e.records {
            checked(s)?;
            match self.at.get(&s.record.request_id).map(|i| &mut self.out[*i]) {
                Some(o) if s.record.version > o.record.version => *o = s.clone(),
                Some(o) if s.record.version == o.record.version && *o != *s => return fail(),
                Some(_) => {}
                None => {
                    self.at.insert(s.record.request_id.clone(), self.out.len());
                    self.out.push(s.clone());
                }
            }
        }
        Ok(())
    }

    pub fn finish(self) -> Vec<Stored> {
        self.out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub group_id: String,
    pub actor: Actor,
    /// Hex head of [`STREAM`].
    pub revision: String,
    pub records: Vec<Stored>,
    pub receipt: Option<Identity>,
}

impl Snapshot {
    /// `groups.owner.requests`: only records this reader may read, filtered
    /// before they leave.
    pub fn to_json(&self) -> Json {
        let records: Vec<&RequestRecord> = self
            .records
            .iter()
            .map(|s| &s.record)
            .filter(|r| r.answer_readers.contains(&self.actor.stay))
            .collect();
        let mut out = json!({"groupId":self.group_id,"actor":self.actor,
            "revision":self.revision,"records":records});
        if let Some(r) = &self.receipt {
            out["receipt"] = json!(r);
        }
        out
    }
}

/// What a commit should do: the write to answer with, the entry to append
/// at the revision, and whether it is an effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub write: RequestWrite,
    pub entry: Entry,
    pub effect: bool,
    pub intent: Hash,
}

/// The decision this actor may make now, exactly as desktop `change`.
fn decide(snap: &Snapshot, op: &Operation, now: u64) -> Result<(Stored, Decision)> {
    let mut rows = snap
        .records
        .iter()
        .filter(|s| s.record.group_id == op.group() && s.record.request_id == op.request());
    let (Some(row), None) = (rows.next(), rows.next()) else {
        return Err(NOT_AVAILABLE);
    };
    let view = project(&row.record, &snap.actor, now)?.ok_or(NOT_AVAILABLE)?;
    let can = |what: &str| {
        view["can"]
            .as_array()
            .is_some_and(|a| a.contains(&json!(what)))
    };
    let decision = match op {
        Operation::Cancel(_) => {
            if !can("cancel") {
                return Err(NOT_AVAILABLE);
            }
            Decision::Cancel {}
        }
        Operation::Confirm(i) => {
            let Status::Confirm(c) = &row.record.status else {
                return Err(NOT_AVAILABLE);
            };
            if !can("confirm") {
                return Err(NOT_AVAILABLE);
            }
            if c.prompt.digest != i.digest {
                return Err(STALE);
            }
            Decision::Confirm {
                digest: c.prompt.digest.clone(),
                yes: i.yes,
                expires: c.prompt.expires,
                as_: c.prompt.as_,
            }
        }
        Operation::Mine(i) => {
            let Status::Steered(s) = &row.record.status else {
                return Err(NOT_AVAILABLE);
            };
            if !can("do_this_myself") || i.op_id == i.request_id {
                return Err(NOT_AVAILABLE);
            }
            Decision::Mine {
                action_digest: s.action_digest.clone(),
                new_request_id: i.op_id.clone(),
            }
        }
    };
    Ok((row.clone(), decision))
}

fn valid_op(op: &Operation) -> Result<()> {
    let ok = [op.group(), op.request(), op.op()].iter().all(|t| token(t))
        && match op {
            Operation::Confirm(i) => is_digest(&i.digest),
            _ => true,
        };
    if ok {
        Ok(())
    } else {
        Err(crate::INVALID)
    }
}

/// `groups.owner.commit`: recheck the write against the snapshot. `None`
/// is a stale revision or request version: nothing is stored. A receipt
/// under the opId answers with the first write, or `id_conflict`.
pub fn plan_commit(
    group: Id,
    snap: &Snapshot,
    write: &RequestWrite,
    now: u64,
    receipt: Option<&RequestWrite>,
) -> Result<Option<Plan>> {
    valid_op(&write.operation)?;
    if write.actor != snap.actor || write.operation.group() != snap.group_id {
        return Err(NOT_AVAILABLE);
    }
    if let Some(first) = receipt {
        if first.actor != write.actor {
            return Err(NOT_AVAILABLE);
        }
        if first.identity() != write.identity() {
            return Err(ID_CONFLICT);
        }
        // Already committed: the first result, nothing appended.
        return Ok(Some(Plan {
            write: first.clone(),
            entry: Entry {
                write: None,
                records: Vec::new(),
            },
            effect: false,
            intent: op_intent(group, write.operation.op()),
        }));
    }
    if write.revision != snap.revision {
        return Ok(None);
    }
    let (row, decision) = match decide(snap, &write.operation, now) {
        Ok(d) => d,
        Err(STALE) => return Ok(None),
        Err(e) => return Err(e),
    };
    if row.record.version != write.request_version || decision != write.decision {
        return Ok(None);
    }
    let mut next = row.clone();
    next.record.version += 1;
    next.step = None;
    let mut records = Vec::new();
    let mut effect = false;
    match &decision {
        Decision::Cancel {} => {
            next.record.status = Status::Plain(Plain {
                state: StateKind::Cancelled,
            });
            records.push(next);
        }
        Decision::Confirm { yes, .. } => {
            // A yes lets the runtime go on; a no ends the request here.
            next.record.status = Status::Plain(Plain {
                state: if *yes {
                    StateKind::Working
                } else {
                    StateKind::Cancelled
                },
            });
            effect = *yes;
            records.push(next);
        }
        Decision::Mine { new_request_id, .. } => {
            // A new request in the caller's own name: no steering or
            // approval comes with it, and only they read it.
            records.push(Stored {
                record: RequestRecord {
                    group_id: row.record.group_id.clone(),
                    channel_id: row.record.channel_id.clone(),
                    conversation_id: row.record.conversation_id.clone(),
                    request_id: new_request_id.clone(),
                    version: 0,
                    message_id: row.record.message_id.clone(),
                    bot_id: row.record.bot_id.clone(),
                    asker: snap.actor.clone(),
                    answer_readers: vec![snap.actor.stay.clone()],
                    status: Status::Plain(Plain {
                        state: StateKind::Waiting,
                    }),
                },
                step: None,
                slip: None,
                steps: Vec::new(),
            });
        }
    }
    Ok(Some(Plan {
        write: write.clone(),
        entry: Entry {
            write: Some(write.clone()),
            records,
        },
        effect,
        intent: op_intent(group, write.operation.op()),
    }))
}

// ——— Action journal (desktop `ActionJournal`) ———

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ActionRecord {
    pub digest: String,
    pub attempt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
}

/// The intent of one journal append: the id and the exact next record, so
/// a retry of the same append replays and any other append conflicts.
pub fn journal_intent(group: Id, id: &str, next: &ActionRecord) -> Hash {
    let body = serde_json::to_vec(next).unwrap_or_default();
    requests::intent(
        group,
        [1; 16],
        &format!("journal:{id}"),
        &hex::encode(sha(&[&body])),
    )
}

// ——— Transport ———

/// What one append came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Appended {
    /// Stored now, or before under the same intent with the same bytes.
    Recorded,
    /// The head moved: nothing stored.
    Stale,
    /// An effect the keeper did not confirm: nothing stored.
    Unconfirmed,
    /// Other bytes under this intent.
    Conflict,
    /// The stream or this member's streams are full: nothing stored.
    Limit,
    /// No answer: the outcome is unknown.
    Unknown,
}

/// The caller's owner stream in one Group, sealed to their own devices and
/// checked against its chain. Implemented over `owner.*` frames and
/// spaces-seal; not in this file.
#[allow(async_fn_in_trait)]
pub trait OwnerStreams {
    /// The authenticated actor, pinned at profile resolution, and the Group ID.
    async fn actor(&mut self, group: &str) -> Result<(Actor, Id)>;
    /// The head and every entry of a named stream, opened, oldest first.
    async fn load(&mut self, group: &str, name: &str) -> Result<(Hash, Vec<Vec<u8>>)>;
    /// Every opened entry of a stream, oldest first, handed to `f` as it is
    /// read, and the stream's head once all of it was checked.
    async fn fold(
        &mut self,
        group: &str,
        name: &str,
        f: &mut (dyn FnMut(&[u8]) -> Result<()> + Send),
    ) -> Result<Hash> {
        let (head, raw) = self.load(group, name).await?;
        for r in &raw {
            f(r)?;
        }
        Ok(head)
    }
    /// The opened entry under `intent`, in any stream, if any.
    async fn lookup(&mut self, group: &str, intent: &Hash) -> Result<Option<Vec<u8>>>;
    /// Seal `plain` and append it at exactly `expected`.
    async fn append(
        &mut self,
        group: &str,
        name: &str,
        expected: &Hash,
        intent: &Hash,
        plain: &[u8],
        effect: bool,
    ) -> Appended;
    /// To this person's own watching windows; the transport adds the watchId.
    fn changed(&mut self, group: &str);
}

fn decode_entry(raw: &[u8]) -> Result<Entry> {
    serde_json::from_slice(raw).map_err(|_| CANNOT_CHECK)
}

async fn snapshot<S: OwnerStreams>(
    s: &mut S,
    group: &str,
    op: Option<&str>,
) -> Result<(Snapshot, Id)> {
    let (actor, id) = s.actor(group).await?;
    // The requester's current membership, from the authenticated session:
    // every record, receipt and write is checked against exactly this.
    if !actor_ok(&actor) {
        return fail();
    }
    // However long the stream is: every entry is folded as it is read, and
    // the result is used only once the whole stream was checked.
    let mut folder = Folder::default();
    let head = s
        .fold(group, STREAM, &mut |raw| folder.push(&decode_entry(raw)?))
        .await?;
    let records = folder
        .finish()
        .into_iter()
        .filter(|r| r.record.group_id == group)
        .collect();
    let receipt = match op {
        Some(op) => match s.lookup(group, &op_intent(id, op)).await? {
            Some(raw) => Some(decode_entry(&raw)?.write.ok_or(CANNOT_CHECK)?.identity()),
            None => None,
        },
        None => None,
    };
    Ok((
        Snapshot {
            group_id: group.to_owned(),
            actor,
            revision: hex::encode(head),
            records,
            receipt,
        },
        id,
    ))
}

async fn first_write<S: OwnerStreams>(
    s: &mut S,
    group: &str,
    id: Id,
    op: &str,
) -> Result<Option<RequestWrite>> {
    match s.lookup(group, &op_intent(id, op)).await? {
        Some(raw) => Ok(Some(decode_entry(&raw)?.write.ok_or(CANNOT_CHECK)?)),
        None => Ok(None),
    }
}

/// Commit a planned write. `Ok(None)`: stale, nothing stored.
async fn commit<S: OwnerStreams>(
    s: &mut S,
    group: &str,
    id: Id,
    snap: &Snapshot,
    write: &RequestWrite,
    now: u64,
) -> Result<Option<RequestWrite>> {
    let first = first_write(s, group, id, write.operation.op()).await?;
    let Some(plan) = plan_commit(id, snap, write, now, first.as_ref())? else {
        return Ok(None);
    };
    if first.is_some() {
        return Ok(Some(plan.write));
    }
    let head: Hash = hex::decode(&snap.revision)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(CANNOT_CHECK)?;
    let plain = serde_json::to_vec(&plan.entry).map_err(|_| CANNOT_CHECK)?;
    match s
        .append(group, STREAM, &head, &plan.intent, &plain, plan.effect)
        .await
    {
        Appended::Recorded => {
            // A replay must be this exact write.
            match first_write(s, group, id, write.operation.op()).await? {
                Some(w) if w == plan.write => {}
                Some(_) => return Err(ID_CONFLICT),
                None => return fail(),
            }
            s.changed(group);
            Ok(Some(plan.write))
        }
        Appended::Stale => Ok(None),
        Appended::Conflict => Err(ID_CONFLICT),
        Appended::Limit => Err(Failure("limit")),
        Appended::Unconfirmed | Appended::Unknown => fail(),
    }
}

/// Errors a reader may see; anything else is `cannot_check`.
fn outward<T>(r: Result<T>) -> Result<T> {
    r.map_err(|e| {
        if [
            STALE,
            NOT_AVAILABLE,
            ID_CONFLICT,
            APPROVAL_VOID,
            crate::INVALID,
            // Only this owner's own streams are full: nothing about anyone else.
            Failure("limit"),
        ]
        .contains(&e)
        {
            e
        } else {
            CANNOT_CHECK
        }
    })
}

/// `groups.requests.list`.
pub async fn list<S: OwnerStreams>(s: &mut S, input: &str, now: u64) -> Result<Json> {
    let input: ListInput = crate::object(input)?;
    outward(
        async {
            let (snap, _) = snapshot(s, &input.group_id, None).await?;
            let mut requests = Vec::new();
            for row in &snap.records {
                let r = &row.record;
                if r.channel_id != input.channel_id || r.conversation_id != input.conversation_id {
                    continue;
                }
                if let Some(view) = project(r, &snap.actor, now)? {
                    requests.push(view);
                }
            }
            Ok(json!({ "requests": requests }))
        }
        .await,
    )
}

/// `groups.requests.cancel|confirm|mine`: answer `{}`.
pub async fn change<S: OwnerStreams>(s: &mut S, op: Operation, now: u64) -> Result<Json> {
    valid_op(&op)?;
    outward(
        async {
            let group = op.group().to_owned();
            let (snap, id) = snapshot(s, &group, Some(op.op())).await?;
            let identity = Identity {
                actor: snap.actor.clone(),
                operation: op.clone(),
            };
            if let Some(r) = &snap.receipt {
                if r.actor != snap.actor {
                    return Err(NOT_AVAILABLE);
                }
                if *r != identity {
                    return Err(ID_CONFLICT);
                }
                return Ok(json!({}));
            }
            let (row, decision) = decide(&snap, &op, now)?;
            let write = RequestWrite {
                actor: snap.actor.clone(),
                operation: op,
                revision: snap.revision.clone(),
                request_version: row.record.version,
                decision,
            };
            match commit(s, &group, id, &snap, &write, now).await? {
                Some(w) if w == write => Ok(json!({})),
                Some(_) => fail(),
                None => Err(STALE),
            }
        }
        .await,
    )
}

pub async fn cancel<S: OwnerStreams>(s: &mut S, input: &str, now: u64) -> Result<Json> {
    change(s, Operation::Cancel(crate::object(input)?), now).await
}
pub async fn confirm<S: OwnerStreams>(s: &mut S, input: &str, now: u64) -> Result<Json> {
    change(s, Operation::Confirm(crate::object(input)?), now).await
}
pub async fn mine<S: OwnerStreams>(s: &mut S, input: &str, now: u64) -> Result<Json> {
    change(s, Operation::Mine(crate::object(input)?), now).await
}

/// How the step addressed to this profile's bot is to be run: on this
/// computer (`to`: the bot it passes to, if any), or as a returned result
/// arriving back here (`header`: the verified response header).
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Dispatch {
    Run { to: Option<Id> },
    Receive { header: Json },
}

/// The step of a request addressed to one of this profile's bots, as
/// verified now (`wake.rs`): its IDs, until when it holds, and the desktop
/// projections `dispatchDelegation` needs (`PolicyRequest`, `Fence`,
/// `CalendarCall`).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct VerifiedStep {
    pub request_id: Id,
    pub step: Hash,
    pub bot: Id,
    pub expires: u64,
    pub request: Json,
    pub fence: Json,
    pub call: Json,
    pub kind: Dispatch,
    /// This reader's live `PolicyState` (GroupSource), never the fence's.
    pub state: Json,
    /// The confirmations the sealed handoff carried, as desktop `Confirmation[]`.
    pub confirmations: Json,
}

// ——— The signed chain a record keeps ———

fn unhex(s: &str) -> Result<Vec<u8>> {
    hex::decode(s).map_err(|_| CANNOT_CHECK)
}

/// The request ID a stored record's signed slip names, without trusting it:
/// used only to find the record, never to authorize anything.
pub(crate) fn request_of(s: &Stored) -> Option<Id> {
    let raw = hex::decode(s.slip.as_deref()?).ok()?;
    let env = mousse_net_core::relay_hosted::records::SignedEnvelope::decode(&raw).ok()?;
    let mut f = spaces_core::wire::Fields::decode(&env.record).ok()?;
    f.text(1)
        .ok()
        .filter(|t| t == "mousse-spaces-request-slip-v1")?;
    f.fixed(3).ok()
}

/// Verify a stored record's whole chain from its own signed slip and steps
/// against `keys`: every signature, link, hop and repeat. A missing slip, a
/// key that is not known, or a broken link is `cannot_check`.
pub(crate) fn stored_chain(s: &Stored, keys: &dyn requests::Keys) -> Result<requests::Chain> {
    let slip = unhex(s.slip.as_deref().ok_or(CANNOT_CHECK)?)?;
    let steps = s
        .steps
        .iter()
        .map(|h| unhex(h))
        .collect::<Result<Vec<_>>>()?;
    requests::verify_chain(&slip, &steps, keys).map_err(|_| CANNOT_CHECK)
}

/// The record with one more signed step, kept only when the whole chain
/// with it verifies (the step names the current head and its signer's key
/// is known). The version is the caller's to move.
pub(crate) fn with_step(s: &Stored, raw: &[u8], keys: &dyn requests::Keys) -> Result<Stored> {
    let mut next = s.clone();
    next.steps.push(hex::encode(raw));
    stored_chain(&next, keys)?;
    Ok(next)
}

/// Keys this profile can check itself: this member's own enrolled devices
/// (each bound by its device's enrollment proof) and the bots it runs. A
/// chain naming anyone else does not verify with these (`cannot_check`);
/// local mode reads others' keys into [`VerifiedKeys`].
pub(crate) struct LocalKeys {
    pub me: Id,
    pub devices: Vec<spaces_core::PublicKey>,
    pub bots: Vec<(Id, spaces_core::PublicKey)>,
}

impl requests::Keys for LocalKeys {
    fn person(&self, member: Id) -> Vec<spaces_core::PublicKey> {
        if member == self.me {
            self.devices.clone()
        } else {
            Vec::new()
        }
    }
    fn bot(&self, bot: Id) -> Option<spaces_core::PublicKey> {
        self.bots.iter().find(|(id, _)| *id == bot).map(|(_, k)| *k)
    }
}

/// Keys from the Group's verified state in local mode: every current
/// member's devices whose binding proof holds (`private.devices`, live), the
/// bots this profile runs, and other people's live bots whose runner-signed
/// binding checks against their owner's devices (`bot.keys`, see
/// `bot_binds`). A bot without one, e.g. bound by nobody yet, has no key, so
/// a pass it signed does not verify (`cannot_check`).
pub(crate) struct VerifiedKeys {
    pub devices: Vec<(Id, spaces_core::PublicKey)>,
    pub bots: Vec<(Id, spaces_core::PublicKey)>,
}

impl requests::Keys for VerifiedKeys {
    fn person(&self, member: Id) -> Vec<spaces_core::PublicKey> {
        self.devices
            .iter()
            .filter(|(m, _)| *m == member)
            .map(|(_, k)| *k)
            .collect()
    }
    fn bot(&self, bot: Id) -> Option<spaces_core::PublicKey> {
        self.bots.iter().find(|(id, _)| *id == bot).map(|(_, k)| *k)
    }
}

/// The bot a verified chain is with now: the last pass's target, else the
/// slip's bot.
pub(crate) fn addressed(chain: &requests::Chain) -> Id {
    chain.current_bot()
}

/// The latest step of `request` addressed to one of this profile's bots,
/// verified now. The chain itself is verified from the record's own signed
/// slip and steps ([`stored_chain`]); what `dispatchDelegation` also needs
/// (the fence's rights and source versions and route, and the exact call,
/// which travels sealed between bots) comes from the policy source, which
/// cannot check yet. So this answers `unavailable` (retryable: a wake is
/// kept), never a step it could not verify.
pub(crate) async fn verified_step(
    profile: &mut super::Profile,
    group: &str,
    request: Id,
) -> Result<VerifiedStep> {
    let chain = local_chain(profile, group, request).await?;
    let mine = local_bots(&profile.db, group)?;
    let runs = |bot: Id| mine.iter().any(|(id, _)| *id == bot);
    // With one of this profile's bots now: run the pass it was handed. Asked
    // of one and passed on from it: receive what came back. Otherwise none.
    if runs(addressed(&chain)) {
        run_step(profile, group, request, chain).await
    } else if runs(chain.slip.bot) {
        receive_step(profile, group, request, chain).await
    } else {
        Err(Failure("not_available"))
    }
}

/// This reader's live `PolicyState`, from `GroupSource` (never the fence).
async fn live_state(
    profile: &mut super::Profile,
    group: &str,
    now: u64,
) -> Result<super::policy::PolicyState> {
    use super::policy::PolicySource;
    let mut source = super::policy_local::GroupSource {
        profile,
        now,
        found: None,
        seen: Default::default(),
    };
    let a = source.access(group).await?;
    let v = source.view(group).await?;
    super::policy::build(group, &a, &v, now)
}

/// The sealed audience a handoff was made for must be who reads the
/// conversation now; otherwise the step is stale.
fn same_audience(
    conversation: &spaces_client::private::Conversation,
    h: &super::handoff::Handoff,
) -> Result<u64> {
    let audience = h.fence["audienceVersion"].as_u64().ok_or(CANNOT_CHECK)?;
    let hexes = |v: &[Id]| {
        let mut out = v.iter().map(hex::encode).collect::<Vec<_>>();
        out.sort();
        out
    };
    let (mut readers, mut bots) = (h.readers.clone(), h.bots.clone());
    readers.sort();
    bots.sort();
    if conversation.audience_version != audience
        || conversation.epoch != h.epoch
        || hexes(&conversation.readers) != readers
        || hexes(&conversation.bots) != bots
    {
        return Err(Failure("not_available"));
    }
    Ok(audience)
}

/// The pass handed to this profile's bot, with its sealed call and route.
async fn run_step(
    profile: &mut super::Profile,
    group: &str,
    request: Id,
    chain: requests::Chain,
) -> Result<VerifiedStep> {
    let bot = addressed(&chain);
    // The exact call and the route come sealed from the passing bot's
    // runner (`handoff.rs`); none yet is retryable, a mismatch fails closed.
    let Some((h, conversation)) = super::handoff::find(profile, group, &chain, bot).await? else {
        return Err(crate::UNAVAILABLE);
    };
    let audience = same_audience(&conversation, &h)?;
    let now = spaces_client::now()?;
    let state = live_state(profile, group, now).await?;
    let fence = super::handoff::fence_json(
        &chain,
        group,
        &h,
        (&state.rights_version, &state.source_version),
    )?;
    let expires = super::handoff::expires(&chain, &h)?;
    if expires <= now {
        return Err(Failure("not_available"));
    }
    let last = chain.steps.len() - 1;
    let request_json = super::handoff::request_json(
        &chain,
        group,
        audience,
        &conversation.readers,
        chain.steps.len(),
        &[(last, &h)],
    )?;
    Ok(VerifiedStep {
        request_id: request,
        step: chain.head(),
        bot,
        expires,
        request: request_json,
        fence,
        call: h.call,
        kind: Dispatch::Run { to: None },
        state: serde_json::to_value(&state).map_err(|_| CANNOT_CHECK)?,
        confirmations: h.confirmed,
    })
}

/// Back with the asked bot: the request as it stood when that bot passed it
/// on (before the pass), the fence it passed under (its own handoff's), and
/// the desktop `ReturnedAbility.verified` header of the result.
async fn receive_step(
    profile: &mut super::Profile,
    group: &str,
    request: Id,
    chain: requests::Chain,
) -> Result<VerifiedStep> {
    let bot = chain.slip.bot;
    let Some((r, conversation)) =
        super::handoff::find_returned(profile, group, &chain, bot).await?
    else {
        return Err(crate::UNAVAILABLE);
    };
    let audience = same_audience(&conversation, &r.mine)?;
    // Its own fence, under this profile's handle, back to the slip's place.
    if r.mine.fence["group"] != group
        || r.mine.fence["route"]["place"] != hex::encode(chain.slip.place)
    {
        return Err(CANNOT_CHECK);
    }
    let now = spaces_client::now()?;
    let state = live_state(profile, group, now).await?;
    let expires = super::handoff::expires(&chain, &r.mine)?;
    if expires <= now {
        return Err(Failure("not_available"));
    }
    let before = chain.steps.len() - 1;
    let request_json =
        super::handoff::request_json(&chain, group, audience, &conversation.readers, before, &[])?;
    let header = super::handoff::header_json(&chain, &r)?;
    Ok(VerifiedStep {
        request_id: request,
        step: chain.head(),
        bot,
        expires,
        request: request_json,
        fence: r.mine.fence.clone(),
        call: r.mine.call.clone(),
        kind: Dispatch::Receive { header },
        state: serde_json::to_value(&state).map_err(|_| CANNOT_CHECK)?,
        confirmations: r.mine.confirmed,
    })
}

/// The bots this profile runs in `scope`, with their public keys.
pub(super) fn local_bots(
    db: &rusqlite::Connection,
    scope: &str,
) -> Result<Vec<(Id, spaces_core::PublicKey)>> {
    let mut q = db.prepare(
        "SELECT bot,secret FROM bot_keys WHERE scope=? AND bot IS NOT NULL AND removed=0 AND secret IS NOT NULL",
    )?;
    let rows = q.query_map([scope], |r| {
        Ok((
            r.get::<_, Id>(0)?,
            zeroize::Zeroizing::new(r.get::<_, [u8; 32]>(1)?),
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (bot, secret) = row?;
        let key = mousse_net_core::identity::SoftwareKey::from_secret_bytes(&secret)
            .map_err(|_| CANNOT_CHECK)?;
        out.push((bot, key.public_key()));
    }
    Ok(out)
}

/// The verified chain of `request` from this member's own owner stream.
pub(crate) async fn local_chain(
    profile: &mut super::Profile,
    group: &str,
    request: Id,
) -> Result<requests::Chain> {
    let seal = super::private::seal_key(&profile.db, group)?;
    let mut bots = local_bots(&profile.db, group)?;
    let mut client = super::connect(&profile.groups, group).await?;
    // Whose keys count depends on where the Group's access is verified.
    let status = client.genesis_status().await?;
    let mode = super::policy_local::mode(
        status.as_ref().map(|s| &s.record),
        status
            .as_ref()
            .is_some_and(|s| !super::authority::owner_verified(s)),
        client_group(&profile.groups, group)?,
    )?;
    if mode != super::policy_local::Mode::Local {
        // Keeper mode takes keys only through the confirmed log, which needs
        // both authorities' current proofs (no witness relay yet).
        return Err(CANNOT_CHECK);
    }
    let directory = client.group_directory().await?;
    let general = directory
        .channels
        .iter()
        .find(|c| c.is_general)
        .map(|c| c.id)
        .ok_or(CANNOT_CHECK)?;
    let mut members: Vec<Id> = directory.members.iter().map(|m| m.id).collect();
    members.sort_unstable();
    members.dedup();
    let devices = client
        .member_device_keys(&members, general)
        .await
        .map_err(|_| CANNOT_CHECK)?;
    // A read writes nothing, not even this device's own bot bindings: the
    // bot's poll (`bot_binds::catch_up`) and `after_commit` catch those up.
    // The writes built on it (receipts, publication, wake open) connect
    // again after it; a pass refused there is `pass_required` with nothing
    // written.
    let others = super::bot_binds::others(&mut client, &directory, general, &bots, &devices)
        .await
        .map_err(|_| CANNOT_CHECK)?;
    bots.extend(others);
    let mut io = super::owner_stream::OwnerIo::new(
        &mut client,
        group.to_owned(),
        seal,
        general,
        super::authority::Authority::Unknown,
    );
    let mut folder = Folder::default();
    io.fold(group, STREAM, &mut |raw| folder.push(&decode_entry(raw)?))
        .await?;
    let stored = folder
        .finish()
        .into_iter()
        .find(|s| request_of(s) == Some(request))
        .ok_or(Failure("not_available"))?;
    let keys = VerifiedKeys { devices, bots };
    let chain = stored_chain(&stored, &keys)?;
    if chain.slip.request != request || chain.slip.group != client_group(&profile.groups, group)? {
        return Err(CANNOT_CHECK);
    }
    Ok(chain)
}

fn client_group(groups: &[crate::profile::Binding], handle: &str) -> Result<Id> {
    groups
        .iter()
        .find(|g| g.handle == handle)
        .map(|g| g.group)
        .ok_or(CANNOT_CHECK)
}

/// `groups.owner.requests` (desktop only): `ListInput` or an operation's
/// input. With an opId, the committed identity under it, if any.
pub async fn owner_requests<S: OwnerStreams>(s: &mut S, input: &str) -> Result<Json> {
    let raw: Json = serde_json::from_str(input).map_err(|_| crate::INVALID)?;
    let group = raw["groupId"].as_str().ok_or(crate::INVALID)?.to_owned();
    let op = raw["opId"].as_str().map(str::to_owned);
    if !token(&group) || op.as_deref().is_some_and(|o| !token(o)) {
        return Err(crate::INVALID);
    }
    let (snap, _) = snapshot(s, &group, op.as_deref()).await?;
    Ok(snap.to_json())
}

/// `groups.owner.commit` (desktop only): a `RequestWrite` → the committed
/// write, or `null` when stale.
pub async fn owner_commit<S: OwnerStreams>(s: &mut S, input: &str, now: u64) -> Result<Json> {
    let write: RequestWrite = crate::object(input)?;
    valid_op(&write.operation)?;
    let group = write.operation.group().to_owned();
    let (snap, id) = snapshot(s, &group, None).await?;
    match commit(s, &group, id, &snap, &write, now).await? {
        Some(w) => Ok(json!(w)),
        None => Ok(Json::Null),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct JournalRead {
    group_id: String,
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct JournalAppend {
    group_id: String,
    id: String,
    #[serde(default)]
    expected: Option<ActionRecord>,
    next: ActionRecord,
}

async fn journal_last<S: OwnerStreams>(
    s: &mut S,
    group: &str,
    id: &str,
) -> Result<(Hash, Option<ActionRecord>)> {
    if !is_digest(id) {
        return Err(crate::INVALID);
    }
    // Only the last record is kept as the journal is read.
    let mut raw: Option<Vec<u8>> = None;
    let head = s
        .fold(group, &format!("{JOURNAL}{id}"), &mut |r| {
            raw = Some(r.to_vec());
            Ok(())
        })
        .await?;
    let last = match raw {
        Some(r) => Some(serde_json::from_slice(&r).map_err(|_| CANNOT_CHECK)?),
        None => None,
    };
    Ok((head, last))
}

/// `groups.owner.journal.read` → `{record?}`.
pub async fn journal_read<S: OwnerStreams>(s: &mut S, input: &str) -> Result<Json> {
    let i: JournalRead = crate::object(input)?;
    let (_, last) = journal_last(s, &i.group_id, &i.id).await?;
    Ok(match last {
        Some(r) => json!({ "record": r }),
        None => json!({}),
    })
}

/// `groups.owner.journal.append` → `{accepted}`: only after exactly
/// `expected` (absent: an empty journal).
pub async fn journal_append<S: OwnerStreams>(s: &mut S, input: &str) -> Result<Json> {
    let i: JournalAppend = crate::object(input)?;
    if !token(&i.next.digest) || !token(&i.next.attempt) {
        return Err(crate::INVALID);
    }
    let (head, last) = journal_last(s, &i.group_id, &i.id).await?;
    let (_, gid) = s.actor(&i.group_id).await?;
    let intent = journal_intent(gid, &i.id, &i.next);
    if last != i.expected {
        // Already appended by this exact call before its answer was lost?
        let replay =
            last.as_ref() == Some(&i.next) && s.lookup(&i.group_id, &intent).await?.is_some();
        return Ok(json!({ "accepted": replay }));
    }
    let plain = serde_json::to_vec(&i.next).map_err(|_| CANNOT_CHECK)?;
    let accepted = match s
        .append(
            &i.group_id,
            &format!("{JOURNAL}{}", i.id),
            &head,
            &intent,
            &plain,
            false,
        )
        .await
    {
        Appended::Recorded => true,
        Appended::Stale | Appended::Conflict => false,
        Appended::Limit => return Err(Failure("limit")),
        Appended::Unconfirmed | Appended::Unknown => return fail(),
    };
    Ok(json!({ "accepted": accepted }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: Id = [1; 16];

    fn me() -> Actor {
        Actor {
            member_id: "0000000000000000000000000000aa01".into(),
            stay: "0000000000000000000000000000bb01".into(),
        }
    }

    fn record(version: u64, status: Status) -> RequestRecord {
        RequestRecord {
            group_id: "g".into(),
            channel_id: "0000000000000000000000000000cc01".into(),
            conversation_id: None,
            request_id: "r".into(),
            version,
            message_id: "0000000000000000000000000000dd01".into(),
            bot_id: "0000000000000000000000000000ee01".into(),
            asker: me(),
            answer_readers: vec!["0000000000000000000000000000bb01".into()],
            status,
        }
    }

    const STEP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn prompted(version: u64, invitee: &str) -> Stored {
        let mut prompt = Prompt {
            digest: String::new(),
            ability: "create_event".into(),
            input: vec![
                ExactField {
                    label: "Calendar".into(),
                    value: "work".into(),
                },
                ExactField {
                    label: "Start".into(),
                    value: "2026-12-28T10:00:00.000Z".into(),
                },
                ExactField {
                    label: "End".into(),
                    value: "2026-12-28T11:00:00.000Z".into(),
                },
                ExactField {
                    label: "Title".into(),
                    value: "Launch".into(),
                },
                ExactField {
                    label: "Invite".into(),
                    value: invitee.into(),
                },
            ],
            receivers: vec![],
            to_bot_id: None,
            expires: 1_000,
            as_: As::Asker,
        };
        let mut r = record(
            version,
            Status::Plain(Plain {
                state: StateKind::Waiting,
            }),
        );
        prompt.digest = prompt_digest(
            "g",
            &r,
            STEP,
            ConfirmNotice::ConfirmAction,
            "0000000000000000000000000000bb01",
            &prompt,
        );
        r.status = Status::Confirm(Confirm {
            notice: ConfirmNotice::ConfirmAction,
            approver: "0000000000000000000000000000bb01".into(),
            prompt,
        });
        Stored {
            record: r,
            step: Some(STEP.into()),
            slip: None,
            steps: Vec::new(),
        }
    }

    fn snap(records: Vec<Stored>) -> Snapshot {
        Snapshot {
            group_id: "g".into(),
            actor: me(),
            revision: "00".repeat(32),
            records,
            receipt: None,
        }
    }

    fn confirm_op(digest: &str, op: &str) -> Operation {
        Operation::Confirm(ConfirmInput {
            group_id: "g".into(),
            request_id: "r".into(),
            op_id: op.into(),
            digest: digest.into(),
            yes: true,
        })
    }

    fn write_for(s: &Snapshot, op: Operation) -> RequestWrite {
        let (row, decision) = decide(s, &op, 10).unwrap();
        RequestWrite {
            actor: me(),
            operation: op,
            revision: s.revision.clone(),
            request_version: row.record.version,
            decision,
        }
    }

    #[test]
    fn a_reader_sees_only_the_filtered_shape() {
        let s = prompted(1, "a@b.c");
        let view = project(&s.record, &me(), 10).unwrap().unwrap();
        for raw in ["answerReaders", "status", "asker", "actor", "approver"] {
            assert!(view.get(raw).is_none(), "{raw} leaked");
        }
        assert_eq!(view["can"], json!(["confirm"]));
        assert_eq!(view["confirm"]["as"], "asker");
        // Not a reader: nothing. Expired: nothing.
        let other = Actor {
            member_id: "0000000000000000000000000000aa02".into(),
            stay: "0000000000000000000000000000bb02".into(),
        };
        assert_eq!(project(&s.record, &other, 10).unwrap(), None);
        assert_eq!(project(&s.record, &me(), 1_000).unwrap(), None);
        // The snapshot leaves out records this reader may not read.
        let mut hidden = prompted(1, "a@b.c");
        hidden.record.request_id = "r2".into();
        hidden.record.answer_readers = vec!["0000000000000000000000000000bb02".into()];
        let out = snap(vec![s, hidden]).to_json();
        assert_eq!(out["records"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn a_changed_invite_breaks_the_digest() {
        let mut s = prompted(1, "a@b.c");
        assert!(checked(&s).is_ok());
        if let Status::Confirm(c) = &mut s.record.status {
            c.prompt.input[4].value = "x@y.z".into();
        }
        assert!(checked(&s).is_err());
        // Another step, the same prompt: refused too.
        let mut moved = prompted(1, "a@b.c");
        moved.step = Some("b".repeat(64));
        assert!(checked(&moved).is_err());
    }

    #[test]
    fn a_confirmation_for_another_digest_is_stale_and_a_yes_is_an_effect() {
        let s = snap(vec![prompted(1, "a@b.c")]);
        let Status::Confirm(c) = &s.records[0].record.status else {
            unreachable!()
        };
        let digest = c.prompt.digest.clone();
        assert_eq!(
            decide(&s, &confirm_op(&"f".repeat(64), "op1"), 10).unwrap_err(),
            STALE
        );
        let w = write_for(&s, confirm_op(&digest, "op1"));
        let plan = plan_commit(G, &s, &w, 10, None).unwrap().unwrap();
        assert!(plan.effect);
        assert_eq!(plan.entry.records[0].record.version, 2);
        // A stale revision or request version stores nothing.
        let mut old = w.clone();
        old.revision = "11".repeat(32);
        assert_eq!(plan_commit(G, &s, &old, 10, None).unwrap(), None);
        let mut ver = w.clone();
        ver.request_version = 0;
        assert_eq!(plan_commit(G, &s, &ver, 10, None).unwrap(), None);
        // Expired by commit time: not offered any more.
        assert_eq!(
            plan_commit(G, &s, &w, 1_000, None).unwrap_err(),
            NOT_AVAILABLE
        );
    }

    #[test]
    fn the_same_op_id_replays_and_other_input_conflicts() {
        let s = snap(vec![prompted(1, "a@b.c")]);
        let Status::Confirm(c) = &s.records[0].record.status else {
            unreachable!()
        };
        let w = write_for(&s, confirm_op(&c.prompt.digest.clone(), "op1"));
        // After the head moved, the first write is still the answer.
        let mut later = s.clone();
        later.revision = "22".repeat(32);
        let again = plan_commit(G, &later, &w, 10, Some(&w)).unwrap().unwrap();
        assert_eq!(again.write, w);
        assert!(again.entry.records.is_empty());
        let mut other = w.clone();
        if let Operation::Confirm(i) = &mut other.operation {
            i.yes = false;
        }
        assert_eq!(
            plan_commit(G, &later, &other, 10, Some(&w)).unwrap_err(),
            ID_CONFLICT
        );
    }

    #[test]
    fn mine_starts_a_new_request_with_nothing_inherited() {
        let r = record(
            3,
            Status::Steered(Steered {
                notice: SteeredNotice::SteeredWithoutRight,
                action_digest: "c".repeat(64),
                allowed: vec!["0000000000000000000000000000bb01".into()],
            }),
        );
        let s = snap(vec![Stored {
            record: r,
            step: None,
            slip: None,
            steps: Vec::new(),
        }]);
        let op = Operation::Mine(RequestInput {
            group_id: "g".into(),
            request_id: "r".into(),
            op_id: "new".into(),
        });
        let w = write_for(&s, op);
        let plan = plan_commit(G, &s, &w, 10, None).unwrap().unwrap();
        let new = &plan.entry.records[0].record;
        assert_eq!(new.request_id, "new");
        assert_eq!(new.asker, me());
        assert_eq!(
            new.answer_readers,
            vec!["0000000000000000000000000000bb01".to_string()]
        );
        assert!(matches!(
            new.status,
            Status::Plain(Plain {
                state: StateKind::Waiting
            })
        ));
        assert!(!plan.effect);
        // The opId may not reuse the request's own ID.
        let same = Operation::Mine(RequestInput {
            group_id: "g".into(),
            request_id: "r".into(),
            op_id: "r".into(),
        });
        assert_eq!(decide(&s, &same, 10).unwrap_err(), NOT_AVAILABLE);
    }

    #[test]
    fn records_and_writes_read_back_in_the_desktop_shape() {
        let s = prompted(1, "a@b.c");
        let raw = serde_json::to_string(&s.record).unwrap();
        assert!(raw.contains("\"answerReaders\"") && raw.contains("\"as\":\"asker\""));
        assert_eq!(
            serde_json::from_str::<RequestRecord>(&raw).unwrap(),
            s.record
        );
        let w = RequestWrite {
            actor: me(),
            operation: confirm_op(&"a".repeat(64), "op"),
            revision: "r".into(),
            request_version: 1,
            decision: Decision::Mine {
                action_digest: "d".into(),
                new_request_id: "n".into(),
            },
        };
        let j = serde_json::to_value(&w).unwrap();
        assert_eq!(j["operation"]["method"], "groups.requests.confirm");
        assert_eq!(j["decision"]["kind"], "mine");
        assert_eq!(j["decision"]["newRequestId"], "n");
        assert_eq!(serde_json::from_value::<RequestWrite>(j).unwrap(), w);
        assert_eq!(changed("g", "w1")["watchId"], "w1");
    }
}

/// The operations end to end over an in-memory owner stream with the same
/// compare-and-set, intent and effect rules as `wire::owner`.
#[cfg(test)]
mod stream_tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        entries: Vec<(Hash, Vec<u8>, bool)>,
        keeper: bool,
        /// Store the next append but lose its answer.
        lose: bool,
        /// The server's cap: the next stream append is refused, nothing stored.
        full: bool,
        events: usize,
        actor: Option<Actor>,
        /// One action journal: (intent, plain).
        journal: Vec<(Hash, Vec<u8>)>,
        /// Another device appends to the journal just before ours lands.
        race: bool,
    }

    impl Fake {
        fn head(&self) -> Hash {
            let mut h = [0u8; 32];
            h[..8].copy_from_slice(&(self.entries.len() as u64).to_be_bytes());
            h
        }
        fn seed(&mut self, records: Vec<Stored>) {
            let plain = serde_json::to_vec(&Entry {
                write: None,
                records,
            })
            .unwrap();
            let intent = sha(&[&plain, &(self.entries.len() as u64).to_be_bytes()]);
            self.entries.push((intent, plain, false));
        }
        fn writes(&self) -> usize {
            self.entries
                .iter()
                .filter(|(_, p, _)| decode_entry(p).unwrap().write.is_some())
                .count()
        }
    }

    impl OwnerStreams for Fake {
        async fn actor(&mut self, group: &str) -> Result<(Actor, Id)> {
            assert_eq!(group, "g");
            Ok((self.actor.clone().unwrap_or_else(me), [1; 16]))
        }
        async fn load(&mut self, _: &str, name: &str) -> Result<(Hash, Vec<Vec<u8>>)> {
            if name != STREAM {
                assert!(name.starts_with(JOURNAL));
                let mut h = [9u8; 32];
                h[..8].copy_from_slice(&(self.journal.len() as u64).to_be_bytes());
                return Ok((h, self.journal.iter().map(|(_, p)| p.clone()).collect()));
            }
            Ok((
                self.head(),
                self.entries.iter().map(|(_, p, _)| p.clone()).collect(),
            ))
        }
        async fn lookup(&mut self, _: &str, intent: &Hash) -> Result<Option<Vec<u8>>> {
            if let Some((_, p)) = self.journal.iter().find(|(i, _)| i == intent) {
                return Ok(Some(p.clone()));
            }
            Ok(self
                .entries
                .iter()
                .find(|(i, _, _)| i == intent)
                .map(|(_, p, _)| p.clone()))
        }
        async fn append(
            &mut self,
            _: &str,
            name: &str,
            expected: &Hash,
            intent: &Hash,
            plain: &[u8],
            effect: bool,
        ) -> Appended {
            if name != STREAM {
                if std::mem::take(&mut self.race) {
                    let other = br#"{"digest":"other","attempt":"b"}"#.to_vec();
                    self.journal.push(([7; 32], other));
                }
                if let Some((_, p)) = self.journal.iter().find(|(i, _)| i == intent) {
                    return if p == plain {
                        Appended::Recorded
                    } else {
                        Appended::Conflict
                    };
                }
                let mut h = [9u8; 32];
                h[..8].copy_from_slice(&(self.journal.len() as u64).to_be_bytes());
                if *expected != h {
                    return Appended::Stale;
                }
                self.journal.push((*intent, plain.to_vec()));
                return Appended::Recorded;
            }
            if let Some((_, p, e)) = self.entries.iter().find(|(i, _, _)| i == intent) {
                return if p == plain && *e == effect {
                    Appended::Recorded
                } else {
                    Appended::Conflict
                };
            }
            if *expected != self.head() {
                return Appended::Stale;
            }
            if effect && !self.keeper {
                return Appended::Unconfirmed;
            }
            if self.full {
                return Appended::Limit;
            }
            self.entries.push((*intent, plain.to_vec(), effect));
            if std::mem::take(&mut self.lose) {
                return Appended::Unknown;
            }
            Appended::Recorded
        }
        fn changed(&mut self, _: &str) {
            self.events += 1;
        }
    }

    fn me() -> Actor {
        Actor {
            member_id: "0000000000000000000000000000aa01".into(),
            stay: "0000000000000000000000000000bb01".into(),
        }
    }

    fn waiting() -> Stored {
        Stored {
            record: RequestRecord {
                group_id: "g".into(),
                channel_id: "0000000000000000000000000000cc01".into(),
                conversation_id: None,
                request_id: "r".into(),
                version: 1,
                message_id: "0000000000000000000000000000dd01".into(),
                bot_id: "0000000000000000000000000000ee01".into(),
                asker: me(),
                answer_readers: vec!["0000000000000000000000000000bb01".into()],
                status: Status::Plain(Plain {
                    state: StateKind::Waiting,
                }),
            },
            step: None,
            slip: None,
            steps: Vec::new(),
        }
    }

    const CANCEL: &str = r#"{"groupId":"g","requestId":"r","opId":"op1"}"#;

    #[tokio::test]
    async fn a_moved_head_between_read_and_commit_is_stale_and_stores_nothing() {
        let mut f = Fake::default();
        f.seed(vec![waiting()]);
        let (snap, id) = snapshot(&mut f, "g", None).await.unwrap();
        let (row, decision) = decide(
            &snap,
            &Operation::Cancel(serde_json::from_str(CANCEL).unwrap()),
            10,
        )
        .unwrap();
        let write = RequestWrite {
            actor: me(),
            operation: Operation::Cancel(serde_json::from_str(CANCEL).unwrap()),
            revision: snap.revision.clone(),
            request_version: row.record.version,
            decision,
        };
        // Another device writes first.
        f.seed(vec![]);
        assert_eq!(commit(&mut f, "g", id, &snap, &write, 10).await, Ok(None));
        assert_eq!(f.writes(), 0);
        assert_eq!(f.events, 0);
    }

    #[tokio::test]
    async fn a_stream_past_the_old_entry_cap_is_read_completely() {
        // The old reader refused a stream of more than 4,096 entries.
        let mut f = Fake::default();
        for _ in 0..5_000 {
            f.seed(vec![]);
        }
        f.seed(vec![waiting()]);
        // Someone else still may not cancel the asker's request.
        f.actor = Some(Actor {
            member_id: "0000000000000000000000000000aa02".into(),
            stay: "0000000000000000000000000000bb02".into(),
        });
        assert!(cancel(&mut f, CANCEL, 10).await.is_err());
        assert_eq!(f.writes(), 0);
        f.actor = None;
        assert_eq!(cancel(&mut f, CANCEL, 10).await, Ok(json!({})));
        assert_eq!(f.writes(), 1);
    }

    #[tokio::test]
    async fn a_full_stream_is_limit_and_stores_nothing() {
        let mut f = Fake::default();
        f.seed(vec![waiting()]);
        f.full = true;
        assert_eq!(cancel(&mut f, CANCEL, 10).await, Err(Failure("limit")));
        assert_eq!(f.writes(), 0);
        assert_eq!(f.events, 0);
        // Room again: the same opId goes through once.
        f.full = false;
        assert_eq!(cancel(&mut f, CANCEL, 10).await, Ok(json!({})));
        assert_eq!(f.writes(), 1);
    }

    #[tokio::test]
    async fn a_lost_answer_replays_by_op_id_and_other_input_conflicts() {
        let mut f = Fake::default();
        f.seed(vec![waiting()]);
        f.lose = true;
        assert_eq!(cancel(&mut f, CANCEL, 10).await, Err(CANNOT_CHECK));
        assert_eq!(f.writes(), 1);
        // The retry finds the committed identity: the first result.
        assert_eq!(cancel(&mut f, CANCEL, 10).await, Ok(json!({})));
        assert_eq!(f.writes(), 1);
        // The same opId for another operation conflicts.
        let mine = r#"{"groupId":"g","requestId":"r","opId":"op1"}"#;
        assert_eq!(super::mine(&mut f, mine, 10).await, Err(ID_CONFLICT));
        // And it is cancelled now: a new cancel is no longer offered.
        let again = r#"{"groupId":"g","requestId":"r","opId":"op2"}"#;
        assert_eq!(cancel(&mut f, again, 10).await, Err(NOT_AVAILABLE));
        let listed = list(
            &mut f,
            r#"{"groupId":"g","channelId":"0000000000000000000000000000cc01"}"#,
            10,
        )
        .await
        .unwrap();
        assert_eq!(listed["requests"][0]["state"], "cancelled");
        assert_eq!(listed["requests"][0]["can"], json!([]));
    }

    #[tokio::test]
    async fn a_yes_without_the_keeper_fails_closed_and_a_no_is_stored() {
        let mut f = Fake::default();
        let mut s = waiting();
        let mut prompt = Prompt {
            digest: String::new(),
            ability: "free_busy".into(),
            input: vec![
                ExactField {
                    label: "Calendar".into(),
                    value: "work".into(),
                },
                ExactField {
                    label: "Start".into(),
                    value: "2026-12-28T10:00:00.000Z".into(),
                },
                ExactField {
                    label: "End".into(),
                    value: "2026-12-28T11:00:00.000Z".into(),
                },
            ],
            receivers: vec![],
            to_bot_id: None,
            expires: 1_000,
            as_: As::Asker,
        };
        let step = "a".repeat(64);
        prompt.digest = prompt_digest(
            "g",
            &s.record,
            &step,
            ConfirmNotice::ConfirmAction,
            "0000000000000000000000000000bb01",
            &prompt,
        );
        let digest = prompt.digest.clone();
        s.record.status = Status::Confirm(Confirm {
            notice: ConfirmNotice::ConfirmAction,
            approver: "0000000000000000000000000000bb01".into(),
            prompt,
        });
        s.step = Some(step);
        f.seed(vec![s]);
        let yes = format!(
            r#"{{"groupId":"g","requestId":"r","opId":"y","digest":"{digest}","yes":true}}"#
        );
        assert_eq!(confirm(&mut f, &yes, 10).await, Err(CANNOT_CHECK));
        assert_eq!(f.writes(), 0);
        // A stale digest is stale_revision, before anything is written.
        let old = format!(
            r#"{{"groupId":"g","requestId":"r","opId":"o","digest":"{}","yes":true}}"#,
            "f".repeat(64)
        );
        assert_eq!(confirm(&mut f, &old, 10).await, Err(STALE));
        let no = format!(
            r#"{{"groupId":"g","requestId":"r","opId":"n","digest":"{digest}","yes":false}}"#
        );
        assert_eq!(confirm(&mut f, &no, 10).await, Ok(json!({})));
        assert_eq!(f.writes(), 1);
        assert_eq!(f.events, 1);
        // With the keeper confirming, a yes would be stored as an effect.
        let mut k = Fake {
            keeper: true,
            ..Fake::default()
        };
        k.entries = f.entries[..1].to_vec();
        assert_eq!(confirm(&mut k, &yes, 10).await, Ok(json!({})));
        assert!(k.entries.last().unwrap().2);
    }

    #[tokio::test]
    async fn a_reader_removed_or_another_member_is_not_offered_anything() {
        let mut f = Fake::default();
        let mut s = waiting();
        // A permission change: this member no longer reads the answer.
        s.record.answer_readers = vec!["0000000000000000000000000000bb02".into()];
        f.seed(vec![s]);
        let listed = list(
            &mut f,
            r#"{"groupId":"g","channelId":"0000000000000000000000000000cc01"}"#,
            10,
        )
        .await
        .unwrap();
        assert_eq!(listed["requests"], json!([]));
        assert_eq!(cancel(&mut f, CANCEL, 10).await, Err(NOT_AVAILABLE));
        // A reader who is not the asker may not cancel.
        let mut g = Fake {
            actor: Some(Actor {
                member_id: "0000000000000000000000000000aa02".into(),
                stay: "0000000000000000000000000000bb02".into(),
            }),
            ..Fake::default()
        };
        g.entries = f.entries.clone();
        assert_eq!(cancel(&mut g, CANCEL, 10).await, Err(NOT_AVAILABLE));
        assert_eq!(g.writes(), 0);
        // The snapshot leaves the record out for the removed reader.
        let out = owner_requests(&mut f, r#"{"groupId":"g"}"#).await.unwrap();
        assert_eq!(out["records"], json!([]));
    }

    const JID: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    #[tokio::test]
    async fn a_journal_append_on_a_moved_head_is_not_accepted() {
        let mut f = Fake::default();
        let first =
            format!(r#"{{"groupId":"g","id":"{JID}","next":{{"digest":"d","attempt":"a"}}}}"#);
        assert_eq!(
            journal_append(&mut f, &first).await,
            Ok(json!({"accepted": true}))
        );
        // The same call again after a lost answer: accepted, nothing added.
        assert_eq!(
            journal_append(&mut f, &first).await,
            Ok(json!({"accepted": true}))
        );
        assert_eq!(f.journal.len(), 1);
        // Expecting an empty journal when it is not: refused.
        let late =
            format!(r#"{{"groupId":"g","id":"{JID}","next":{{"digest":"d","attempt":"z"}}}}"#);
        assert_eq!(
            journal_append(&mut f, &late).await,
            Ok(json!({"accepted": false}))
        );
        // Another device appends between our read and our append.
        f.race = true;
        let next = format!(
            r#"{{"groupId":"g","id":"{JID}","expected":{{"digest":"d","attempt":"a"}},"next":{{"digest":"d","attempt":"a","eventId":"e1"}}}}"#
        );
        assert_eq!(
            journal_append(&mut f, &next).await,
            Ok(json!({"accepted": false}))
        );
        assert_eq!(f.journal.len(), 2);
        let read = journal_read(&mut f, &format!(r#"{{"groupId":"g","id":"{JID}"}}"#))
            .await
            .unwrap();
        assert_eq!(read["record"]["attempt"], "b");
    }
}

#[cfg(test)]
mod shape_tests {
    use super::*;

    fn f(label: &str, value: &str) -> ExactField {
        ExactField {
            label: label.into(),
            value: value.into(),
        }
    }

    const S: &str = "2026-12-28T10:00:00.000Z";
    const E: &str = "2026-12-28T11:00:00.000Z";

    #[test]
    fn only_the_desktop_calendar_fields_in_their_order() {
        let busy = [f("Calendar", "work"), f("Start", S), f("End", E)];
        assert!(canonical_input("free_busy", &busy));
        let event = [
            f("Calendar", "work"),
            f("Start", S),
            f("End", E),
            f("Title", "Launch"),
            f("Invite", "a@b.c"),
            f("Invite", "d@e.f"),
        ];
        assert!(canonical_input("create_event", &event));
        // Out of order, renamed, extra, or free text in a field: refused.
        assert!(!canonical_input(
            "free_busy",
            &[f("Start", S), f("Calendar", "work"), f("End", E)]
        ));
        assert!(!canonical_input(
            "free_busy",
            &[f("calendar", "work"), f("Start", S), f("End", E)]
        ));
        assert!(!canonical_input("free_busy", &event));
        assert!(!canonical_input("create_event", &event[..3]));
        let mut note = event.to_vec();
        note.push(f("Note", "call me"));
        assert!(!canonical_input("create_event", &note));
        let mut bad = event.to_vec();
        bad[4] = f("Invite", "not an address");
        assert!(!canonical_input("create_event", &bad));
        let mut hidden = event.to_vec();
        hidden[3] = f("Title", "Launch\u{202e}");
        assert!(!canonical_input("create_event", &hidden));
        let mut lines = event.to_vec();
        lines[3] = f("Title", "Launch\nand more");
        assert!(!canonical_input("create_event", &lines));
        // Start must be an exact ISO time before End.
        assert!(!canonical_input(
            "free_busy",
            &[f("Calendar", "w"), f("Start", E), f("End", S)]
        ));
        assert!(!canonical_input(
            "free_busy",
            &[f("Calendar", "w"), f("Start", "today"), f("End", E)]
        ));
        assert!(!canonical_input("unknown", &busy));
    }

    #[test]
    fn records_with_private_or_malformed_ids_are_refused() {
        assert!(public_id("0000000000000000000000000000aa01"));
        assert!(!public_id("m1"));
        assert!(!public_id("0000000000000000000000000000AA01"));
        let a = Actor {
            member_id: "0000000000000000000000000000aa01".into(),
            stay: "s1".into(),
        };
        assert!(!actor_ok(&a));
    }
}

#[cfg(test)]
mod chain_tests {
    use super::*;
    use mousse_net_core::identity::SoftwareKey;
    use requests::{link, resource, Move, Slip, Step, Values};

    const G: Id = [1; 16];
    const R: Id = [2; 16];
    const ME: Id = [3; 16];
    const OTHER: Id = [4; 16];

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }
    fn bot(n: u8) -> Id {
        [0x40 + n; 16]
    }

    fn keys() -> LocalKeys {
        LocalKeys {
            me: ME,
            devices: vec![key(1).public_key()],
            bots: (1..=3)
                .map(|n| (bot(n), key(10 + n).public_key()))
                .collect(),
        }
    }

    fn slip() -> Vec<u8> {
        Slip {
            group: G,
            request: R,
            asker: ME,
            bot: bot(1),
            place: [5; 16],
            question: [6; 16],
            at: 1,
        }
        .signed_with(&key(1))
        .unwrap()
    }

    fn pass(prev: &[u8], from: u8, to: u8) -> Vec<u8> {
        let res = resource("work");
        Step {
            group: G,
            request: R,
            previous: link(prev),
            action: Move::Pass {
                from: bot(from),
                to: bot(to),
                ability: "free_busy".into(),
                resource: res,
                input: Values::default().digest(G, R, "free_busy", &res),
            },
        }
        .signed_with(&key(10 + from))
        .unwrap()
    }

    fn stored(slip: &[u8], steps: &[Vec<u8>]) -> Stored {
        Stored {
            record: RequestRecord {
                group_id: "g".into(),
                channel_id: "0000000000000000000000000000cc01".into(),
                conversation_id: None,
                request_id: "r".into(),
                version: 1,
                message_id: "0000000000000000000000000000dd01".into(),
                bot_id: "0000000000000000000000000000ee01".into(),
                asker: Actor {
                    member_id: hex::encode(ME),
                    stay: hex::encode(ME),
                },
                answer_readers: vec![hex::encode(ME)],
                status: Status::Plain(Plain {
                    state: StateKind::Waiting,
                }),
            },
            step: None,
            slip: Some(hex::encode(slip)),
            steps: steps.iter().map(hex::encode).collect(),
        }
    }

    fn verified(devices: Vec<(Id, spaces_core::PublicKey)>) -> VerifiedKeys {
        VerifiedKeys {
            devices,
            bots: vec![(bot(1), key(11).public_key())],
        }
    }

    #[test]
    fn another_members_device_verifies_their_slip_in_local_mode() {
        let s = slip();
        let rec = stored(&s, &[]);
        // The asker's device, as the server's live read gives it.
        assert!(stored_chain(&rec, &verified(vec![(ME, key(1).public_key())])).is_ok());
        // The same key under another member, or no key for the asker.
        assert_eq!(
            stored_chain(&rec, &verified(vec![(OTHER, key(1).public_key())])).err(),
            Some(CANNOT_CHECK)
        );
        assert_eq!(
            stored_chain(&rec, &verified(vec![])).err(),
            Some(CANNOT_CHECK)
        );
        // A device removed since: its key is gone from the next read.
        assert_eq!(
            stored_chain(&rec, &verified(vec![(ME, key(9).public_key())])).err(),
            Some(CANNOT_CHECK)
        );
    }

    #[test]
    fn a_pass_by_someone_elses_bot_has_no_key_in_local_mode() {
        let s = slip();
        // Bot 1 is this profile's: its pass verifies.
        let p1 = pass(&s, 1, 2);
        let keys = verified(vec![(ME, key(1).public_key())]);
        assert!(stored_chain(&stored(&s, std::slice::from_ref(&p1)), &keys).is_ok());
        // Bot 2 is someone else's: no key source, so its pass doesn't.
        let p2 = pass(&p1, 2, 3);
        assert_eq!(
            stored_chain(&stored(&s, &[p1, p2]), &keys).err(),
            Some(CANNOT_CHECK)
        );
    }

    #[test]
    fn a_stored_chain_verifies_from_its_own_slip_and_steps() {
        let s = slip();
        let p1 = pass(&s, 1, 2);
        let rec = stored(&s, std::slice::from_ref(&p1));
        assert_eq!(request_of(&rec), Some(R));
        let chain = stored_chain(&rec, &keys()).unwrap();
        assert_eq!(addressed(&chain), bot(2));
        // One more verified step is kept.
        let p2 = pass(&p1, 2, 3);
        let next = with_step(&rec, &p2, &keys()).unwrap();
        assert_eq!(next.steps.len(), 2);
        assert_eq!(addressed(&stored_chain(&next, &keys()).unwrap()), bot(3));
    }

    #[test]
    fn a_broken_link_is_cannot_check_and_is_never_kept() {
        let s = slip();
        let p1 = pass(&s, 1, 2);
        // Names the slip, not the step before it.
        let skipped = pass(&s, 2, 3);
        let broken = stored(&s, &[p1.clone(), skipped.clone()]);
        assert_eq!(stored_chain(&broken, &keys()).unwrap_err(), CANNOT_CHECK);
        let rec = stored(&s, &[p1]);
        assert_eq!(
            with_step(&rec, &skipped, &keys()).unwrap_err(),
            CANNOT_CHECK
        );
        // No slip at all, or a step that is not hex.
        let mut bare = rec.clone();
        bare.slip = None;
        assert_eq!(stored_chain(&bare, &keys()).unwrap_err(), CANNOT_CHECK);
        let mut garbled = rec;
        garbled.steps.push("zz".into());
        assert_eq!(stored_chain(&garbled, &keys()).unwrap_err(), CANNOT_CHECK);
    }

    #[test]
    fn a_signer_this_profile_cannot_check_is_cannot_check() {
        // Another member steers: their device keys are not served to us.
        let s = slip();
        let steer = Step {
            group: G,
            request: R,
            previous: link(&s),
            action: Move::Steer { by: OTHER },
        }
        .signed_with(&key(2))
        .unwrap();
        assert_eq!(
            stored_chain(&stored(&s, &[steer]), &keys()).unwrap_err(),
            CANNOT_CHECK
        );
        // A bot this profile does not run.
        let foreign = pass(&s, 1, 9);
        let rec = stored(&s, std::slice::from_ref(&foreign));
        assert!(
            stored_chain(&rec, &keys()).is_ok(),
            "passing to it is signed by bot 1"
        );
        let onward = pass(&foreign, 9, 2);
        assert_eq!(with_step(&rec, &onward, &keys()).unwrap_err(), CANNOT_CHECK);
    }
}
