//! `groups.approvals.*`: the approval card, for the bot's owner alone
//! (permissions plan §3 "The approval card", §7), matching desktop
//! `src/shared/groupPermissions.ts` and `src/mms/groups/approvals` at 2742782c.
//!
//! Profile-routed: no `groupId`. Every card lives in the owner's own sealed
//! stream ([`Ports::load`]/[`Ports::append`] over `owner.*`), one record per
//! request, appended only after the head it was read at. Apps get cards and
//! agreements, never a record.
//!
//! A card is void, and a new one is drawn, when a reader is added, the
//! question is edited or removed, the asker leaves, a right or source changes
//! (a paused bot is a rights change), or a day passed since the question.
//! "Once" and "Today" record the owner's consent, then the bot publishes the
//! exact reply under one ID ([`Ports::prepare`], [`Ports::publish`]) after an
//! owner-stream entry with an approval effect, confirmed by the keeper, allowed
//! exactly those bytes. A lost answer is looked up by that ID
//! ([`Ports::lookup`]) and never sent twice. "Today" lets the bot repeat the
//! same words and files, in the same conversation to the same readers, until
//! local midnight fixed at the tap and never longer than a day.
//!
//! Each change tells the owner's own windows `groups.changed` with
//! `reason: "permissions"`, `what: "approvals"` and the Group: no words.
#![allow(dead_code)] // parts are wired once single-server (local) mode lands
use crate::{Failure, Result, INVALID};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub(crate) const METHODS: [&str; 4] = [
    "groups.approvals.list",
    "groups.approvals.decide",
    "groups.approvals.revise",
    "groups.approvals.end",
];

pub(crate) const DAY: u64 = 86_400_000;
/// What older desktops read of a card: words and files past these go only
/// where every device of the owner announced `approvals-uncapped`.
const MAX_CHARS: usize = 4000;
const MAX_FILES: usize = 10;

const CHECK: Failure = Failure("cannot_check");
const VOID: Failure = Failure("approval_void");
const STALE: Failure = Failure("stale_revision");
const EXPIRED: Failure = Failure("expired");
const CONFLICT: Failure = Failure("id_conflict");
const NOT_AVAILABLE: Failure = Failure("not_available");
/// Past one owner entry or one message: refused before anything is stored
/// or sent.
const LIMIT: Failure = Failure("limit");

// ——— Records: the sealed plaintext of owner-stream entries (desktop `OwnerRecord`) ———

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Reader {
    pub member_id: String,
    pub name: String,
    pub why: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BotRef {
    pub bot_id: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Audience {
    pub version: u64,
    pub everyone: bool,
    pub readers: Vec<Reader>,
    pub bots: Vec<BotRef>,
    pub later_read_earlier: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unconfirmed: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Release {
    Approval,
    OwnerOnly,
    OthersSource,
}

/// Where and what was asked, as the profile's policy checked it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Context {
    pub group_id: String,
    pub channel_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    pub bot_id: String,
    pub asker_id: String,
    pub asker_name: String,
    pub message_id: String,
    pub question: String,
    pub audience: Audience,
    pub can_today: bool,
    pub owner_id: String,
    pub request_id: String,
    pub started: u64,
    pub question_version: String,
    pub rights_version: String,
    pub source_version: String,
    /// One membership per reader, in reader order.
    pub stays: Vec<String>,
    pub last_addition: u64,
    pub release: Release,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Selection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_ids: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub without_others_source: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct File {
    pub name: String,
    pub base64: String,
    pub photo: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Nothing {
    NotFound,
    Failed,
    TooLong,
    OthersSource,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Answer {
    pub text: String,
    pub files: Vec<File>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nothing: Option<Nothing>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum State {
    Open,
    Nothing,
    Void,
    Sending,
    Sent,
    Rejected,
    Today,
    Ended,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Change {
    Readers,
    Question,
    Text,
    Rights,
    Source,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Pending {
    /// The publication's one ID.
    pub id: String,
    /// A Today repeat: the new request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat: Option<String>,
    /// The encoded publication, once allowed in the stream: always resent
    /// byte for byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum JobState {
    /// Waiting for the owner's desktop to supply the words.
    Pending,
    Supplied,
    Failed,
}

/// The bot's draft, asked of the owner's desktop (`groups.approvals.draft.*`).
/// While it is pending the card is not shown and nothing can be decided.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DraftJob {
    pub job: String,
    pub issued: u64,
    pub state: JobState,
    /// Digest of the words supplied or refused: a retry with the same words
    /// gets the same answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub words: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Operation {
    pub id: String,
    pub intent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat_sent_as: Option<String>,
    /// For a revise: the card it produced, answered again on a replay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card: Option<Value>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Record {
    pub revision: u64,
    pub at: u64,
    pub context: Context,
    pub selection: Selection,
    pub answer: Answer,
    pub approval_id: String,
    pub state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<Vec<Change>>,
    /// The commitment recorded at the press.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_as: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Pending>,
    pub operations: Vec<Operation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<DraftJob>,
}

/// What Mousse, never the bot, says of a published reply.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Mark {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ok_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub earlier_to: Option<String>,
}

/// One reply to publish, exactly as the owner allowed it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Delivery {
    pub id: String,
    pub revision: u64,
    pub context: Context,
    pub digest: String,
    pub issued: u64,
    pub expires: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repeat: Option<String>,
    pub text: String,
    pub files: Vec<File>,
    pub mark: Mark,
}

pub(crate) enum Looked {
    Sent(String),
    Absent,
}

pub(crate) enum Delivered {
    Sent(String),
    /// Readers or epoch moved on: nothing went out.
    Stale,
}

/// What the engine needs of the profile. Bound to one signed-in owner; no
/// fallback to a Group log, a local cache or an unconfirmed clock.
pub(crate) trait Ports {
    /// The owner's member ID.
    fn owner(&self) -> &str;
    /// Confirmed Unix milliseconds.
    fn now(&self) -> Result<u64>;
    /// The next local midnight after `at`, on this device.
    fn next_midnight(&self, at: u64) -> Result<u64>;
    /// Every record, at the verified heads of the owner's streams.
    async fn load(&mut self) -> Result<Vec<Record>>;
    /// Seal `row` to the owner's devices and append it after the head it was
    /// read at; false when that head moved. `effect`: the encoded
    /// publication it allows, which the keeper must confirm first.
    async fn append(&mut self, row: &Record, effect: Option<&[u8]>) -> Result<bool>;
    /// Waiting for this owner, outside any card (desktop `PendingAgreement`).
    async fn agreements(&mut self) -> Result<Vec<Value>>;
    /// Check the request and its whole read set again. `None`: denied
    /// (asker left, question removed). For a repeat, the new request's right
    /// and place are checked and the original binding returned.
    async fn current(
        &mut self,
        request: &str,
        selection: &Selection,
        repeat: Option<&str>,
    ) -> Result<Option<Context>>;
    /// The owner's personal bot `bot` as this device runs it, for a draft:
    /// its Mousse bot, key and runner. `None`: not run here for this owner.
    async fn runner(&mut self, bot: &str) -> Result<Option<Value>>;
    /// Whether every device of this owner enrolled now announced
    /// `approvals-uncapped` (`abilities`): only then may a card pass the old
    /// caps. Any doubt: no.
    async fn uncapped(&mut self) -> bool;
    /// Seal the reply under the conversation's epoch key and sign it with the
    /// bot's key: the encoded `wire::approvals::Publication`.
    async fn prepare(&mut self, delivery: &Delivery) -> Result<Vec<u8>>;
    async fn lookup(&mut self, id: &str) -> Result<Looked>;
    async fn publish(&mut self, publication: &[u8]) -> Result<Delivered>;
}

// ——— Digests: SHA-256 hex of canonical JSON (sorted keys, no spaces) ———

fn canonical(v: &Value, out: &mut String) {
    match v {
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(k.clone()).to_string());
                out.push(':');
                canonical(&map[k], out);
            }
            out.push('}');
        }
        scalar => out.push_str(&scalar.to_string()),
    }
}

pub(crate) fn digest(v: &impl Serialize) -> Result<String> {
    let value = serde_json::to_value(v).map_err(|_| CHECK)?;
    let mut text = String::new();
    canonical(&value, &mut text);
    Ok(hex::encode(Sha256::digest(text.as_bytes())))
}

fn random_id() -> Result<String> {
    Ok(hex::encode(
        spaces_client::random::<16>().map_err(|_| CHECK)?,
    ))
}

// ——— Plain text only ———

fn hidden(c: char) -> bool {
    let n = c as u32;
    c.is_control()
        || matches!(n,
            0xAD | 0x34F | 0x61C | 0x115F | 0x1160 | 0x17B4 | 0x17B5 | 0x180E | 0x3164
            | 0xFEFF | 0xFFA0 | 0x600..=0x605 | 0x6DD | 0x70F | 0x180B..=0x180F
            | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F | 0xFE00..=0xFE0F
            | 0xFFF0..=0xFFFB | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0000..=0xE0FFF)
}

/// Plain text: only LF among control and invisible characters.
pub(crate) fn visible(text: &str) -> bool {
    text.chars().all(|c| c == '\n' || !hidden(c))
}

/// An answer may also hold tabs, and joiners and variation selectors inside
/// emoji (approximated: after a character outside ASCII, or a keycap base).
pub(crate) fn visible_answer(text: &str) -> bool {
    let mut prev: Option<char> = None;
    for c in text.chars() {
        let ok = match c {
            '\n' | '\t' => true,
            '\u{200D}' | '\u{FE0F}' | '\u{20E3}' => {
                prev.is_some_and(|p| !p.is_ascii() || p.is_ascii_digit() || p == '#' || p == '*')
            }
            c => !hidden(c),
        };
        if !ok {
            return false;
        }
        prev = Some(c);
    }
    true
}

fn empty(nothing: Nothing) -> Answer {
    Answer {
        text: String::new(),
        files: Vec::new(),
        nothing: Some(nothing),
    }
}

/// Past the old caps unless `uncapped`: "too long".
fn over_caps(text: &str, files: &[File]) -> bool {
    files.len() > MAX_FILES || text.chars().count() > MAX_CHARS
}

fn answer_of(text: String, files: Vec<File>, uncapped: bool) -> Answer {
    if !uncapped && over_caps(&text, &files) {
        return empty(Nothing::TooLong);
    }
    let named = |f: &File| {
        !f.name.trim().is_empty()
            && visible(&f.name)
            && !f.name.contains(['\\', '/', '\n'])
            && !f.base64.is_empty()
    };
    if !visible_answer(&text)
        || (text.trim().is_empty() && files.is_empty())
        || !files.iter().all(named)
    {
        return empty(Nothing::Failed);
    }
    Answer {
        text,
        files,
        nothing: None,
    }
}

// ——— Checks ———

/// Every reader bound to exactly one membership; the asker, the owner and
/// the bot among them.
fn check_readers(c: &Context) -> Result<()> {
    let a = &c.audience;
    let readers: BTreeSet<&str> = a.readers.iter().map(|r| r.member_id.as_str()).collect();
    let bots: BTreeSet<&str> = a.bots.iter().map(|b| b.bot_id.as_str()).collect();
    let stays: BTreeSet<&str> = c.stays.iter().map(String::as_str).collect();
    let blank = readers
        .iter()
        .chain(&bots)
        .chain(&stays)
        .any(|s| s.trim().is_empty());
    let ok = a.unconfirmed.is_none()
        && c.last_addition <= a.version
        && a.readers.len() == c.stays.len()
        && readers.len() == c.stays.len()
        && stays.len() == c.stays.len()
        && bots.len() == a.bots.len()
        && !blank
        && readers.contains(c.asker_id.as_str())
        && readers.contains(c.owner_id.as_str())
        && bots.contains(c.bot_id.as_str());
    let owner_only = c.release != Release::OwnerOnly
        || (c.conversation_id.is_some()
            && !a.everyone
            && !a.later_read_earlier
            && readers.len() == 1
            && bots.len() == 1);
    if ok && owner_only {
        Ok(())
    } else {
        Err(CHECK)
    }
}

fn card_digest(row: &Record) -> Result<String> {
    digest(&json!({
        "approvalId": row.approval_id,
        "context": row.context,
        "answer": row.answer,
        "selection": row.selection,
        "expires": row.context.started + DAY,
    }))
}

fn consent_digest(row: &Record) -> Result<String> {
    let mut m = Map::new();
    m.insert("card".into(), json!(card_digest(row)?));
    if let Some(i) = row.issued {
        m.insert("issued".into(), json!(i));
    }
    if let Some(u) = row.until {
        m.insert("until".into(), json!(u));
    }
    digest(&Value::Object(m))
}

fn stay_of<'c>(c: &'c Context, member: &str) -> Option<&'c str> {
    let i = c
        .audience
        .readers
        .iter()
        .position(|r| r.member_id == member)?;
    c.stays.get(i).map(String::as_str)
}

/// Nothing in a record that records a press was replaced since.
fn check_consent(row: &Record) -> Result<()> {
    let pending = row.pending.as_ref();
    if pending.is_none() && !matches!(row.state, State::Today | State::Sending) {
        return Ok(());
    }
    let c = &row.context;
    let day = c.started + DAY;
    let Some(issued) = row.issued else {
        return Err(CHECK);
    };
    let bad = row.consent.as_deref() != Some(consent_digest(row)?.as_str())
        || row.answer.nothing.is_some()
        || c.release == Release::OthersSource
        || issued < c.started
        || issued > row.at
        || issued >= day
        || row
            .until
            .is_some_and(|u| !c.can_today || u <= issued || u > day)
        || (row.state == State::Sending
            && (pending.is_none_or(|p| p.id.is_empty() || p.repeat.is_some())
                || row.sent_as.is_some()))
        || (matches!(row.state, State::Today | State::Ended)
            && (row.sent_as.is_none()
                || row.until.is_none()
                || pending.is_some_and(|p| p.id.is_empty() || p.repeat.is_none())))
        || (pending.is_some()
            && !matches!(row.state, State::Sending | State::Today | State::Ended));
    if bad {
        return Err(CHECK);
    }
    if let Some(request) = pending.and_then(|p| p.repeat.as_ref()) {
        let id = digest(&json!(["repeat", request]))?;
        let op = row.operations.iter().find(|o| o.id == id);
        if op.map(|o| o.intent.clone()) != Some(digest(&json!([row.approval_id, request]))?)
            || op.is_some_and(|o| o.repeat_sent_as.is_some())
        {
            return Err(CHECK);
        }
    }
    Ok(())
}

/// What changed between the card's context and the current one. Fails when
/// the two cannot both be true (a reader's membership moved, a version went
/// back).
pub(crate) fn changes(before: &Context, after: &Context, once: bool) -> Result<Vec<Change>> {
    for (i, stay) in after.stays.iter().enumerate() {
        if let Some(p) = before.stays.iter().position(|s| s == stay) {
            if before.audience.readers[p].member_id != after.audience.readers[i].member_id {
                return Err(CHECK);
            }
        }
    }
    let (b, a) = (&before.audience, &after.audience);
    let new_stay = after.stays.iter().any(|s| !before.stays.contains(s));
    // A subset alone cannot prove a departure; versions are local to a place.
    if before.conversation_id == after.conversation_id {
        if a.version < b.version || after.last_addition < before.last_addition {
            return Err(CHECK);
        }
        if a.version == b.version && (after.stays.len() != before.stays.len() || new_stay) {
            return Err(CHECK);
        }
    }
    let mut out = Vec::new();
    if before.question_version != after.question_version || before.question != after.question {
        out.push(Change::Question);
    }
    if before.rights_version != after.rights_version || before.can_today != after.can_today {
        out.push(Change::Rights);
    }
    if before.source_version != after.source_version || before.release != after.release {
        out.push(Change::Source);
    }
    let fewer = after.stays.len() < before.stays.len();
    if before.conversation_id != after.conversation_id
        || before.last_addition != after.last_addition
        || digest(&b.bots)? != digest(&a.bots)?
        || b.later_read_earlier != a.later_read_earlier
        || b.everyone != a.everyone
        || new_stay
        || (!(once && fewer) && b.version != a.version)
        || (!once && before.stays.len() != after.stays.len())
    {
        out.push(Change::Readers);
    }
    Ok(out)
}

fn same_request(a: &Context, b: &Context) -> bool {
    a.request_id == b.request_id
        && a.owner_id == b.owner_id
        && a.group_id == b.group_id
        && a.channel_id == b.channel_id
        && a.bot_id == b.bot_id
        && a.message_id == b.message_id
        && a.asker_id == b.asker_id
        && a.started == b.started
        && stay_of(a, &a.owner_id) == stay_of(b, &b.owner_id)
        && stay_of(a, &a.asker_id) == stay_of(b, &b.asker_id)
}

fn describe(f: &File) -> Value {
    let pad = f.base64.bytes().rev().take_while(|b| *b == b'=').count();
    let bytes = (f.base64.len() / 4 * 3).saturating_sub(pad);
    if f.photo {
        json!({"name": f.name, "bytes": bytes, "preview": format!("data:image/png;base64,{}", f.base64)})
    } else {
        json!({"name": f.name, "bytes": bytes, "hiddenDetails": true})
    }
}

/// A public 16-byte ID as lowercase hex. Internal stays never take this shape
/// in a card or an agreement: they are never put there at all.
fn public(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The card a window draws. Never the record.
fn card(row: &Record) -> Result<Value> {
    let c = &row.context;
    let a = &c.audience;
    let ids = [
        &c.group_id,
        &c.channel_id,
        &c.bot_id,
        &c.asker_id,
        &c.message_id,
        &row.approval_id,
    ];
    let named = a
        .readers
        .iter()
        .flat_map(|r| std::iter::once(&r.member_id).chain(r.bot_id.as_ref()));
    let ok = ids.into_iter().all(|i| public(i))
        && c.conversation_id.as_deref().is_none_or(public)
        && row.sent_as.as_deref().is_none_or(public)
        && named.into_iter().all(|i| public(i))
        && a.bots.iter().all(|b| public(&b.bot_id));
    if !ok {
        return Err(CHECK);
    }
    let mut v = json!({
        "groupId": c.group_id, "channelId": c.channel_id, "botId": c.bot_id,
        "askerId": c.asker_id, "askerName": c.asker_name, "messageId": c.message_id,
        "question": c.question, "audience": c.audience, "approvalId": row.approval_id,
        "state": row.state, "expires": c.started + DAY,
        "canToday": c.can_today && row.state == State::Open,
        "text": row.answer.text, "files": row.answer.files.iter().map(describe).collect::<Vec<_>>(),
        "digest": card_digest(row)?,
    });
    let set = |v: &mut Value, k: &str, x: Value| {
        v[k] = x;
    };
    if let Some(conv) = &c.conversation_id {
        set(&mut v, "conversationId", json!(conv));
    }
    if let Some(bot) = c.audience.bots.iter().find(|b| b.bot_id == c.bot_id) {
        if !bot.name.trim().is_empty() {
            set(&mut v, "botName", json!(bot.name));
        }
    }
    if let Some(changed) = &row.changed {
        set(&mut v, "changed", json!(changed));
    }
    if let Some(s) = &row.sent_as {
        set(&mut v, "sentAs", json!(s));
    }
    // A void card has no time left; its stored end stays for a queued send.
    if let Some(u) = row.until.filter(|_| row.state != State::Void) {
        set(&mut v, "until", json!(u));
    }
    if let Some(n) = row.answer.nothing {
        set(&mut v, "nothing", json!(n));
    }
    Ok(v)
}

/// Exactly a desktop `PendingAgreement`, and nothing else of what the
/// profile holds.
fn agreement(raw: &Value) -> Result<Value> {
    let text = |k: &str| raw.get(k).and_then(Value::as_str).filter(|s| !s.is_empty());
    let kind = text("kind").filter(|k| matches!(*k, "joined_role" | "new_group_owner"));
    let abilities = raw.get("abilityIds").and_then(Value::as_array);
    let version = raw.get("expectedVersion").and_then(Value::as_u64);
    let (
        Some(group),
        Some(id),
        Some(kind),
        Some(member),
        Some(bot),
        Some(abilities),
        Some(version),
    ) = (
        text("groupId"),
        text("agreementId"),
        kind,
        text("memberId"),
        text("botId"),
        abilities,
        version,
    )
    else {
        return Err(CHECK);
    };
    if abilities.is_empty()
        || !abilities
            .iter()
            .all(|a| a.as_str().is_some_and(|s| !s.is_empty()))
        || ![group, id, member, bot].into_iter().all(public)
    {
        return Err(CHECK);
    }
    // A role is named exactly when someone came in through one.
    let role = match (kind, raw.get("roleId")) {
        ("joined_role", Some(Value::String(role))) if public(role) => Some(role),
        ("new_group_owner", None) => None,
        _ => return Err(CHECK),
    };
    let mut v = json!({
        "groupId": group, "agreementId": id, "kind": kind, "memberId": member,
        "abilityIds": abilities, "botId": bot, "expectedVersion": version,
    });
    if let Some(role) = role {
        v["roleId"] = json!(role);
    }
    Ok(v)
}

// ——— The engine ———

pub(crate) struct Approvals<'p, P: Ports> {
    ports: &'p mut P,
    /// Groups whose cards changed, for `groups.changed`.
    touched: BTreeSet<String>,
    /// Draft jobs written as pending, for `groups.approvals.draft.needed`:
    /// (Group, job).
    needed: BTreeSet<(String, String)>,
}

/// A verified owner-only card: the bot's current owner asked it, alone with
/// it in a private conversation (no everyone, no later readers), holding its
/// `private_answers` (`can_today`; the release itself also needs `answer`
/// and an explicit grant, `approval_source::release_now`). Only such a card
/// goes out with no decision, once its draft is supplied.
fn owner_alone(c: &Context) -> bool {
    let a = &c.audience;
    c.release == Release::OwnerOnly
        && c.asker_id == c.owner_id
        && c.conversation_id.is_some()
        && c.can_today
        && !a.everyone
        && !a.later_read_earlier
        && a.readers.len() == 1
        && a.readers[0].member_id == c.owner_id
        && a.bots.len() == 1
        && a.bots[0].bot_id == c.bot_id
}

/// A draft job waits on the owner's desktop: the card is not shown yet.
fn drafting(row: &Record) -> bool {
    row.state == State::Nothing
        && row
            .draft
            .as_ref()
            .is_some_and(|d| d.state == JobState::Pending)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct JobInput {
    job_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Supply {
    job_id: String,
    text: String,
    #[serde(default)]
    files: Vec<File>,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Why {
    NotFound,
    Failed,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Fail {
    job_id: String,
    reason: Why,
}

fn words_digest(text: &str, files: &[File]) -> Result<String> {
    digest(&json!({"text": text, "files": files}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nil {}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Decision {
    Once,
    Today,
    Reject,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Decide {
    approval_id: String,
    op_id: String,
    digest: String,
    decision: Decision,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Revise {
    approval_id: String,
    op_id: String,
    digest: String,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    member_ids: Option<Vec<String>>,
    #[serde(default)]
    without_others_source: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct End {
    approval_id: String,
    op_id: String,
}

fn proposal(row: &mut Record, context: Context, answer: Answer) -> Result<()> {
    row.state = if answer.nothing.is_some() {
        State::Nothing
    } else {
        State::Open
    };
    row.context = context;
    row.answer = answer;
    row.approval_id = random_id()?;
    Ok(())
}

impl<'p, P: Ports> Approvals<'p, P> {
    pub(crate) fn new(ports: &'p mut P) -> Self {
        Self {
            ports,
            touched: BTreeSet::new(),
            needed: BTreeSet::new(),
        }
    }

    /// `groups.changed` for each Group whose cards changed, and
    /// `groups.approvals.draft.needed` for each pending draft job, already
    /// stored: IDs only, never words.
    pub(crate) fn events(&self) -> Vec<Value> {
        let changed = self.touched.iter().map(
            |g| json!({"ev": "groups.changed", "groupId": g, "reason": "permissions", "what": "approvals"}),
        );
        let needed = self.needed.iter().map(
            |(g, job)| json!({"ev": "groups.approvals.draft.needed", "groupId": g, "jobId": job}),
        );
        changed.chain(needed).collect()
    }

    fn time(&self, row: Option<&Record>) -> Result<u64> {
        let now = self.ports.now()?;
        if now < row.map_or(0, |r| r.at) {
            return Err(CHECK);
        }
        Ok(now)
    }

    async fn read(&mut self) -> Result<Vec<Record>> {
        let rows = self.ports.load().await?;
        let mut seen = BTreeSet::new();
        for row in &rows {
            if row.context.owner_id != self.ports.owner()
                || !seen.insert(row.context.request_id.clone())
            {
                return Err(CHECK);
            }
            check_readers(&row.context)?;
            check_consent(row)?;
            self.time(Some(row))?;
        }
        Ok(rows)
    }

    async fn write(&mut self, row: Record, effect: Option<&[u8]>) -> Result<Record> {
        let mut next = row;
        next.at = self.time(Some(&next))?;
        next.revision += 1;
        if next.context.owner_id != self.ports.owner() {
            return Err(CHECK);
        }
        check_consent(&next)?;
        if !self.ports.append(&next, effect).await? {
            return Err(STALE);
        }
        self.touched.insert(next.context.group_id.clone());
        // Announced only once stored: a restart finds it again.
        if let Some(d) = next.draft.as_ref().filter(|_| drafting(&next)) {
            self.needed
                .insert((next.context.group_id.clone(), d.job.clone()));
        }
        Ok(next)
    }

    async fn current(
        &mut self,
        id: &str,
        selection: &Selection,
        repeat: Option<&str>,
    ) -> Result<Option<Context>> {
        let Some(c) = self.ports.current(id, selection, repeat).await? else {
            return Ok(None);
        };
        check_readers(&c)?;
        if id.is_empty()
            || c.request_id != id
            || c.owner_id != self.ports.owner()
            || c.started > self.time(None)?
            || c.question_version.is_empty()
            || c.rights_version.is_empty()
            || c.source_version.is_empty()
            || !visible(&c.question)
        {
            return Err(CHECK);
        }
        Ok(Some(c))
    }

    /// Ask for the bot's draft: a new pending job, stored with the card and
    /// announced after. Only for an asker the verified state lets have this
    /// bot's private answers (`can_today`); otherwise nothing is offered and
    /// no private memory is read. The card holds no words until supplied.
    fn begin(&self, c: &Context) -> Result<(Answer, Option<DraftJob>)> {
        if c.release == Release::OthersSource {
            return Ok((empty(Nothing::OthersSource), None));
        }
        if !c.can_today {
            return Ok((empty(Nothing::Failed), None));
        }
        let job = DraftJob {
            job: random_id()?,
            issued: self.time(None)?,
            state: JobState::Pending,
            words: None,
        };
        Ok((empty(Nothing::Failed), Some(job)))
    }

    /// Internal: a card for a request that needs its owner. Never offered to
    /// the asker, who sees only whether it waits.
    pub(crate) async fn propose(&mut self, request: &str) -> Result<Value> {
        if let Some(row) = self
            .read()
            .await?
            .into_iter()
            .find(|r| r.context.request_id == request)
        {
            let row = self.refresh(row, false).await?;
            return card(&row);
        }
        let c = self
            .current(request, &Selection::default(), None)
            .await?
            .ok_or(VOID)?;
        if self.time(None)? >= c.started + DAY {
            return Err(EXPIRED);
        }
        let (answer, draft) = self.begin(&c)?;
        let mut row = Record {
            revision: 0,
            at: c.started,
            context: c.clone(),
            selection: Selection::default(),
            answer: answer.clone(),
            approval_id: String::new(),
            state: State::Open,
            changed: None,
            consent: None,
            issued: None,
            until: None,
            sent_as: None,
            pending: None,
            operations: Vec::new(),
            draft,
        };
        proposal(&mut row, c, answer)?;
        let row = self.write(row, None).await?;
        let row = self.refresh(row, false).await?;
        card(&row)
    }

    /// `groups.approvals.list`: what waits for this owner.
    pub(crate) async fn list(&mut self) -> Result<Value> {
        // Owner-only replies waiting to go out go first; one that can't now
        // is tried again at the next list or scan, never in a loop.
        let _ = self.release().await;
        let mut cards = Vec::new();
        for row in self.read().await? {
            // A card that can't be checked now (its asker left, its readers
            // can't be compared) is not shown, and never costs the others
            // their place: deciding on it refreshes it again and fails.
            let Ok(row) = self.refresh(row, false).await else {
                continue;
            };
            // A job still waiting is announced again, once per list: a
            // context that could not be checked is asked again then, never
            // in a loop of its own.
            if let Some(d) = row.draft.as_ref().filter(|_| drafting(&row)) {
                self.needed
                    .insert((row.context.group_id.clone(), d.job.clone()));
            }
            let shown = matches!(
                row.state,
                State::Open | State::Nothing | State::Sending | State::Today
            ) && !drafting(&row);
            if shown && row.context.release != Release::OwnerOnly {
                cards.push(card(&row)?);
            }
        }
        let agreements = self
            .ports
            .agreements()
            .await?
            .iter()
            .map(agreement)
            .collect::<Result<Vec<_>>>()?;
        Ok(json!({"cards": cards, "agreements": agreements}))
    }

    /// The asker's view: whether it waits, went out, or has no answer.
    pub(crate) async fn status(&mut self, request: &str) -> Result<&'static str> {
        let rows = self.read().await?;
        let Some(row) = rows.iter().find(|r| r.context.request_id == request) else {
            return Ok("waiting_for_owner");
        };
        if row.sent_as.is_some() {
            return Ok("done");
        }
        if row.state == State::Rejected || self.time(Some(row))? >= row.context.started + DAY {
            return Ok("no_answer");
        }
        Ok("waiting_for_owner")
    }

    /// The record an operation is for, whether it is a retry, and the
    /// operations with this one added.
    async fn operation(
        &mut self,
        action: &str,
        input: &Value,
        approval: &str,
        op_id: &str,
        expected: Option<&str>,
    ) -> Result<(Record, bool, Vec<Operation>)> {
        if !super::commands::token(op_id) {
            return Err(STALE);
        }
        let rows = self.read().await?;
        let intent = digest(&json!({"action": action, "input": input}))?;
        for row in &rows {
            if let Some(op) = row.operations.iter().find(|o| o.id == op_id) {
                if op.intent != intent {
                    return Err(CONFLICT);
                }
                return Ok((row.clone(), true, row.operations.clone()));
            }
        }
        let row = rows
            .into_iter()
            .find(|r| r.approval_id == approval)
            .ok_or(VOID)?;
        // No words yet: nothing to decide on, and never seen by the owner.
        if drafting(&row) {
            return Err(VOID);
        }
        if action != "end" && expected != Some(card_digest(&row)?.as_str()) {
            return Err(VOID);
        }
        let mut operations = row.operations.clone();
        operations.push(Operation {
            id: op_id.into(),
            intent,
            repeat_sent_as: None,
            card: None,
        });
        Ok((row, false, operations))
    }

    /// `groups.approvals.decide`
    pub(crate) async fn decide(&mut self, input: &Value) -> Result<Value> {
        let d: Decide = serde_json::from_value(input.clone()).map_err(|_| INVALID)?;
        let (row, retry, operations) = self
            .operation("decide", input, &d.approval_id, &d.op_id, Some(&d.digest))
            .await?;
        if retry {
            if row.approval_id != d.approval_id {
                return Err(VOID);
            }
            let repeat = row.pending.as_ref().is_some_and(|p| p.repeat.is_some());
            let row = if repeat {
                row
            } else {
                self.deliver(row).await?
            };
            let row = self.refresh(row, false).await?;
            return card(&row);
        }
        if !matches!(row.state, State::Open | State::Nothing) {
            return Err(VOID);
        }
        if self.time(Some(&row))? >= row.context.started + DAY {
            return Err(EXPIRED);
        }
        if d.decision == Decision::Reject {
            let mut next = row;
            next.operations = operations;
            next.state = State::Rejected;
            let next = self.write(next, None).await?;
            return card(&next);
        }
        if row.state != State::Open {
            return Err(VOID);
        }
        let refreshed = self
            .refresh(row.clone(), d.decision == Decision::Once)
            .await?;
        if refreshed.approval_id != d.approval_id || refreshed.state != State::Open {
            return Err(VOID);
        }
        let mut next = row;
        next.operations = operations;
        let next = self.queue(next, d.decision == Decision::Today).await?;
        card(&next)
    }

    /// `groups.approvals.revise`: other words or fewer readers. The card
    /// before it is void; this one has a digest of its own.
    pub(crate) async fn revise(&mut self, input: &Value) -> Result<Value> {
        let r: Revise = serde_json::from_value(input.clone()).map_err(|_| INVALID)?;
        let (row, retry, operations) = self
            .operation("revise", input, &r.approval_id, &r.op_id, Some(&r.digest))
            .await?;
        if retry {
            // A replay answers what this revise produced, never the newest
            // card, and changes nothing.
            return row
                .operations
                .iter()
                .find(|o| o.id == r.op_id)
                .and_then(|o| o.card.clone())
                .ok_or(CHECK);
        }
        let without = r.without_others_source == Some(true);
        let others =
            row.answer.nothing == Some(Nothing::OthersSource) && row.state == State::Nothing;
        if row.state != State::Open && !(others && without) {
            return Err(VOID);
        }
        if self.time(Some(&row))? >= row.context.started + DAY {
            return Err(EXPIRED);
        }
        let mut selection = row.selection.clone();
        if let Some(m) = &r.member_ids {
            selection.member_ids = Some(m.clone());
        }
        if without {
            selection.without_others_source = Some(true);
        }
        let c = self
            .current(&row.context.request_id, &selection, None)
            .await?
            .ok_or(VOID)?;
        let moved = c.stays.iter().enumerate().any(|(i, stay)| {
            let before = row.context.stays.iter().position(|s| s == stay);
            before
                .and_then(|p| row.context.audience.readers.get(p))
                .map(|r| &r.member_id)
                != Some(&c.audience.readers[i].member_id)
        });
        if !same_request(&row.context, &c) || moved {
            return Err(VOID);
        }
        if let Some(members) = &r.member_ids {
            let chosen: BTreeSet<&String> = members.iter().collect();
            let bad = c.conversation_id.is_none()
                || c.audience.everyone
                || c.audience.later_read_earlier
                || chosen.len() != members.len()
                || chosen.len() >= row.context.stays.len()
                || chosen.len() != c.stays.len()
                || c.audience
                    .readers
                    .iter()
                    .any(|x| !chosen.contains(&x.member_id))
                || c.audience.bots.iter().any(|b| {
                    !row.context
                        .audience
                        .bots
                        .iter()
                        .any(|p| p.bot_id == b.bot_id)
                });
            if bad {
                return Err(VOID);
            }
        }
        let mut changed = changes(&row.context, &c, false)?;
        if !without && changed.iter().any(|x| *x != Change::Readers) {
            return Err(VOID);
        }
        let (mut answer, draft) = if without {
            self.begin(&c)?
        } else {
            (row.answer.clone(), row.draft.clone())
        };
        if let Some(text) = r.text {
            let over = text.chars().count() > MAX_CHARS;
            if answer.nothing.is_some()
                || !visible_answer(&text)
                || (over && !self.ports.uncapped().await)
                || (text.trim().is_empty() && answer.files.is_empty())
            {
                return Err(VOID);
            }
            answer.text = text;
            changed.push(Change::Text);
        }
        let mut next = row;
        next.operations = operations;
        proposal(&mut next, c, answer)?;
        next.draft = draft;
        next.changed = Some(changed);
        next.selection = selection;
        // The card's digest does not cover operations: it is the card stored.
        let produced = card(&next)?;
        if let Some(op) = next.operations.iter_mut().find(|o| o.id == r.op_id) {
            op.card = Some(produced.clone());
        }
        self.write(next, None).await?;
        Ok(produced)
    }

    /// What the owner chose cannot go out: it does not fit one message, or
    /// the entry that allows it does not fit one owner entry. Nothing was
    /// stored or sent, so the card closes at "too long" (a Today repeat is
    /// dropped and the allowance stays), never retried as it is.
    async fn too_long(&mut self, row: Record, p: &Pending) -> Result<Record> {
        let mut next = row;
        next.pending = None;
        if p.repeat.is_some() {
            self.write(next, None).await?;
            return Err(LIMIT);
        }
        next.state = State::Nothing;
        next.answer = empty(Nothing::TooLong);
        next.issued = None;
        next.until = None;
        next.consent = None;
        if let Some(d) = next.draft.as_mut() {
            d.state = JobState::Failed;
        }
        self.write(next, None).await
    }

    /// `groups.approvals.end`: stop a Today allowance.
    pub(crate) async fn end(&mut self, input: &Value) -> Result<Value> {
        let e: End = serde_json::from_value(input.clone()).map_err(|_| INVALID)?;
        let (row, retry, operations) = self
            .operation("end", input, &e.approval_id, &e.op_id, None)
            .await?;
        if retry {
            return card(&row);
        }
        if row.state != State::Today {
            return Err(VOID);
        }
        let mut next = row;
        next.operations = operations;
        next.state = State::Ended;
        let next = self.write(next, None).await?;
        card(&next)
    }

    /// Bring a card up to date: void after a change that matters, and a new
    /// card in its place when it was not sent yet.
    async fn refresh(&mut self, row: Record, once: bool) -> Result<Record> {
        if !matches!(
            row.state,
            State::Open | State::Nothing | State::Today | State::Sending
        ) {
            return Ok(row);
        }
        // The first send needs its receipt before anything can be said of it.
        if row.state == State::Sending && !once {
            return Ok(row);
        }
        let limit = (row.context.started + DAY).min(row.until.unwrap_or(u64::MAX));
        let c = if self.time(Some(&row))? >= limit {
            None
        } else {
            self.current(&row.context.request_id, &row.selection, None)
                .await?
        };
        let mut ended = row.clone();
        ended.pending = row.pending.clone().filter(|p| p.repeat.is_some());
        ended.state = if row.sent_as.is_some() {
            State::Ended
        } else {
            State::Void
        };
        let Some(c) = c.filter(|c| same_request(&row.context, c)) else {
            return self.write(ended, None).await;
        };
        let changed = changes(&row.context, &c, once && row.until.is_none())?;
        if changed.is_empty() {
            return Ok(row);
        }
        if row.sent_as.is_some() {
            return self.write(ended, None).await;
        }
        // A new question or source needs a new draft, and so does any
        // change while one was asked for (that job ends unanswered); never
        // one while a queued OK is being sent.
        let (answer, draft) = if changed.iter().any(|x| *x != Change::Readers) || drafting(&row) {
            // An owner-only reply queued with no decision: anything changed
            // means no automatic release, and the card is drawn again for
            // the owner to decide.
            if row.pending.is_some() && row.context.release != Release::OwnerOnly {
                (empty(Nothing::Failed), None)
            } else {
                self.begin(&c)?
            }
        } else {
            (row.answer.clone(), row.draft.clone())
        };
        let mut next = ended;
        proposal(&mut next, c, answer)?;
        next.draft = draft;
        next.changed = Some(changed);
        next.issued = None;
        next.until = None;
        next.consent = None;
        self.write(next, None).await
    }

    /// Record the owner's press, then deliver.
    async fn queue(&mut self, row: Record, today: bool) -> Result<Record> {
        let issued = self.time(Some(&row))?;
        let day = row.context.started + DAY;
        if issued >= day {
            return Err(EXPIRED);
        }
        if today && !row.context.can_today {
            return Err(VOID);
        }
        let until = if today {
            Some(self.ports.next_midnight(issued)?.min(issued + DAY).min(day))
        } else {
            None
        };
        let mut next = row;
        next.issued = Some(issued);
        next.until = until;
        next.consent = Some(consent_digest(&next)?);
        next.state = State::Sending;
        next.pending = Some(Pending {
            id: random_id()?,
            repeat: None,
            publication: None,
        });
        let next = self.write(next, None).await?;
        self.deliver(next).await
    }

    /// Publish what is pending, once: look the ID up first, and send only
    /// the bytes the stream allowed.
    async fn deliver(&mut self, row: Record) -> Result<Record> {
        let Some(p) = row.pending.clone() else {
            return Ok(row);
        };
        let mut row = row;
        if p.repeat.is_some()
            && row.state == State::Today
            && self.time(Some(&row))? >= row.until.ok_or(CHECK)?
        {
            row = self.refresh(row, false).await?;
        }
        let sent_as = match self.ports.lookup(&p.id).await.map_err(|_| CHECK)? {
            Looked::Sent(s) => s,
            Looked::Absent => {
                let current = self.refresh(row.clone(), true).await?;
                if current.pending.is_none() {
                    return Ok(current);
                }
                if current.state == State::Ended {
                    let mut done = current;
                    done.pending = None;
                    return self.write(done, None).await;
                }
                // Owner-only, released with no decision: checked again now,
                // with the bot's current owner, device and runner. Otherwise
                // nothing goes out, ever.
                if current.context.release == Release::OwnerOnly
                    && (!owner_alone(&current.context)
                        || self.ports.runner(&current.context.bot_id).await?.is_none())
                {
                    let mut withheld = current;
                    withheld.pending = None;
                    withheld.state = State::Void;
                    self.write(withheld, None).await?;
                    return Err(VOID);
                }
                let request = row.context.request_id.clone();
                let selection = row.selection.clone();
                let Some(context) = self
                    .current(&request, &selection, p.repeat.as_deref())
                    .await?
                else {
                    if p.repeat.is_some() {
                        let mut dropped = row;
                        dropped.pending = None;
                        self.write(dropped, None).await?;
                        return Err(VOID);
                    }
                    return Err(CHECK);
                };
                if !same_request(&row.context, &context)
                    || !changes(&row.context, &context, row.until.is_none())?.is_empty()
                {
                    return Err(CHECK);
                }
                let expires = row.until.unwrap_or(row.context.started + DAY);
                if self.time(Some(&row))? >= expires {
                    return Err(EXPIRED);
                }
                let publication = match &p.publication {
                    Some(stored) => hex::decode(stored).map_err(|_| CHECK)?,
                    None => {
                        let approval = context.release == Release::Approval;
                        let delivery = Delivery {
                            id: p.id.clone(),
                            revision: row.revision,
                            digest: card_digest(&row)?,
                            issued: row.issued.ok_or(CHECK)?,
                            expires,
                            repeat: p.repeat.clone(),
                            // Word for word what the owner saw: never new words.
                            text: row.answer.text.clone(),
                            files: row.answer.files.clone(),
                            mark: Mark {
                                ok_by: approval.then(|| context.owner_id.clone()),
                                earlier_to: p.repeat.as_ref().map(|_| row.context.question.clone()),
                            },
                            context,
                        };
                        let bytes = match self.ports.prepare(&delivery).await {
                            Err(LIMIT) => return self.too_long(row, &p).await,
                            r => r?,
                        };
                        let mut allowed = row.clone();
                        allowed.pending = Some(Pending {
                            publication: Some(hex::encode(&bytes)),
                            ..p.clone()
                        });
                        row = match self.write(allowed, Some(&bytes)).await {
                            Err(LIMIT) => return self.too_long(row, &p).await,
                            r => r?,
                        };
                        bytes
                    }
                };
                match self.ports.publish(&publication).await.map_err(|_| CHECK)? {
                    Delivered::Sent(s) => s,
                    Delivered::Stale => return Err(CHECK),
                }
            }
        };
        if sent_as.is_empty() {
            return Err(CHECK);
        }
        let repeat_id = match &p.repeat {
            Some(r) => Some(digest(&json!(["repeat", r]))?),
            None => None,
        };
        let now = self.time(Some(&row))?;
        let ended = row.state == State::Ended || row.until.is_some_and(|u| now >= u);
        let mut done = row;
        done.pending = None;
        if done.sent_as.is_none() {
            done.sent_as = Some(sent_as.clone());
        }
        done.state = if ended {
            State::Ended
        } else if done.until.is_some() {
            State::Today
        } else {
            State::Sent
        };
        for op in &mut done.operations {
            if Some(&op.id) == repeat_id.as_ref() {
                op.repeat_sent_as = Some(sent_as.clone());
            }
        }
        // It went out. A lost append leaves only bookkeeping uncertain: the
        // next look finds the same ID first.
        self.write(done, None).await.map_err(|_| CHECK)
    }

    /// Internal: the bot answers a new request with a reply allowed for
    /// today. No new words, files or place; the new request must qualify
    /// for this exact place on its own. Returns the repeat's message.
    pub(crate) async fn repeat(&mut self, approval: &str, request: &str) -> Result<String> {
        let rows = self.read().await?;
        let original = rows
            .iter()
            .find(|r| r.approval_id == approval)
            .cloned()
            .ok_or(VOID)?;
        if request.is_empty() || rows.iter().any(|r| r.context.request_id == request) {
            return Err(VOID);
        }
        let id = digest(&json!(["repeat", request]))?;
        let intent = digest(&json!([approval, request]))?;
        let sent = |row: &Record| {
            row.operations
                .iter()
                .find(|o| o.id == id)
                .and_then(|o| o.repeat_sent_as.clone())
                .ok_or(VOID)
        };
        if let Some(previous) = rows.iter().flat_map(|r| &r.operations).find(|o| o.id == id) {
            if previous.intent != intent {
                return Err(CONFLICT);
            }
            let ours = original
                .pending
                .as_ref()
                .is_some_and(|p| p.repeat.as_deref() == Some(request));
            let result = if ours {
                self.deliver(original).await?
            } else {
                original
            };
            return sent(&result);
        }
        let row = self.refresh(original, false).await?;
        if row.state != State::Today
            || row.until.is_none()
            || row.sent_as.is_none()
            || !row.context.can_today
        {
            return Err(VOID);
        }
        if row.pending.is_some() {
            return Err(CHECK);
        }
        let c = self
            .current(&row.context.request_id, &row.selection, Some(request))
            .await?;
        match &c {
            Some(c)
                if same_request(&row.context, c) && changes(&row.context, c, false)?.is_empty() => {
            }
            _ => return Err(VOID),
        }
        let mut next = row;
        next.pending = Some(Pending {
            id: random_id()?,
            repeat: Some(request.into()),
            publication: None,
        });
        next.operations.push(Operation {
            id: id.clone(),
            intent,
            repeat_sent_as: None,
            card: None,
        });
        let next = self.write(next, None).await?;
        let result = self.deliver(next).await?;
        sent(&result)
    }

    /// The record holding draft job `job`: `not_available` when no card
    /// holds it (never one, or redrawn since), `approval_void` when its card
    /// was void, `expired` once its day is over.
    async fn job_row(&mut self, job: &str) -> Result<Record> {
        if !public(job) {
            return Err(INVALID);
        }
        let row = self
            .read()
            .await?
            .into_iter()
            .find(|r| r.draft.as_ref().is_some_and(|d| d.job == job))
            .ok_or(NOT_AVAILABLE)?;
        if self.time(Some(&row))? >= row.context.started + DAY {
            return Err(EXPIRED);
        }
        if row.state == State::Void {
            return Err(VOID);
        }
        Ok(row)
    }

    /// A pending job checked again now: the signed request, its exact
    /// question and version, the asker's rights (`answer` and
    /// `private_answers`), the sources, the readers and the day. Anything
    /// changed ends this job (the card is void, or redrawn with a new job);
    /// what cannot be checked now leaves it pending.
    /// Returns the record and the bot as this device runs it.
    async fn live(&mut self, row: Record) -> Result<(Record, Value)> {
        let job = row.draft.as_ref().map(|d| d.job.clone()).ok_or(CHECK)?;
        let fresh = self.refresh(row, false).await?;
        let same = fresh.draft.as_ref().is_some_and(|d| d.job == job);
        if !same || !drafting(&fresh) || !fresh.context.can_today {
            return Err(VOID);
        }
        // The bot must still be run here, for this owner.
        let bot = self
            .ports
            .runner(&fresh.context.bot_id)
            .await?
            .ok_or(NOT_AVAILABLE)?;
        Ok((fresh, bot))
    }

    /// `groups.approvals.draft.context`: what the bot drafts from, for the
    /// owner's desktop only. Checked again now; never for an asker without
    /// this bot's private answers.
    pub(crate) async fn draft_context(&mut self, input: &Value) -> Result<Value> {
        let j: JobInput = serde_json::from_value(input.clone()).map_err(|_| INVALID)?;
        let row = self.job_row(&j.job_id).await?;
        if !drafting(&row) {
            return Err(NOT_AVAILABLE);
        }
        let (row, bot) = self.live(row).await?;
        let d = row.draft.as_ref().ok_or(CHECK)?;
        let c = &row.context;
        let mut v = json!({
            "jobId": d.job, "groupId": c.group_id, "bot": bot, "ownerId": c.owner_id,
            "requestId": c.request_id, "messageId": c.message_id,
            "question": c.question, "questionVersion": c.question_version,
            "channelId": c.channel_id, "askerId": c.asker_id, "askerName": c.asker_name,
            "audience": c.audience, "selection": row.selection,
            "rightsVersion": c.rights_version, "sourceVersion": c.source_version,
            "issued": d.issued, "expires": c.started + DAY,
        });
        if let Some(conv) = &c.conversation_id {
            v["conversationId"] = json!(conv);
        }
        Ok(v)
    }

    /// `groups.approvals.draft.supply`: the bot's words for a pending job.
    /// Checked again first. It only opens the card with these words: it
    /// never sends anything, and the owner still decides. The same words
    /// again answer `{}`; other words for a supplied job, `id_conflict`.
    /// Words that cannot be offered (too long, hidden characters, or a card
    /// past one owner entry) leave the card at nothing.
    pub(crate) async fn supply(&mut self, input: &Value) -> Result<Value> {
        let s: Supply = serde_json::from_value(input.clone()).map_err(|_| INVALID)?;
        let words = words_digest(&s.text, &s.files)?;
        let row = self.job_row(&s.job_id).await?;
        let d = row.draft.clone().ok_or(CHECK)?;
        match d.state {
            JobState::Pending if row.state == State::Nothing => {}
            JobState::Supplied | JobState::Failed if d.words.as_deref() == Some(words.as_str()) => {
                return Ok(json!({}));
            }
            JobState::Supplied => return Err(CONFLICT),
            _ => return Err(NOT_AVAILABLE),
        }
        let (row, _) = self.live(row).await?;
        // Asked only past the old caps: within them, nothing to check.
        let uncapped = over_caps(&s.text, &s.files) && self.ports.uncapped().await;
        let answer = answer_of(s.text, s.files, uncapped);
        let failed = answer.nothing.is_some();
        let mut next = row.clone();
        next.state = if failed { State::Nothing } else { State::Open };
        next.answer = answer;
        next.draft = Some(DraftJob {
            state: if failed {
                JobState::Failed
            } else {
                JobState::Supplied
            },
            words: Some(words.clone()),
            ..d.clone()
        });
        let written = match self.write(next, None).await {
            // The card would not fit one owner entry: it stays at nothing,
            // and the same words again answer `{}`.
            Err(LIMIT) => {
                let mut short = row;
                short.state = State::Nothing;
                short.answer = empty(Nothing::TooLong);
                short.draft = Some(DraftJob {
                    state: JobState::Failed,
                    words: Some(words),
                    ..d
                });
                self.write(short, None).await?;
                return Ok(json!({}));
            }
            r => r?,
        };
        // A verified owner-only card goes out once, under the owner-only
        // rule: supply itself grants nothing, and everything is checked
        // again first. One that can't go now is tried again at the next
        // list or scan.
        if !failed && written.context.release == Release::OwnerOnly {
            let _ = self.release_one(written).await;
        }
        Ok(json!({}))
    }

    /// Owner-only cards whose reply is due: a supplied draft not queued yet,
    /// or a queued one not published (after a restart, say). Each is
    /// published at most once (its one ID is looked up first).
    pub(crate) async fn release(&mut self) -> Result<()> {
        let mut held = false;
        for row in self.read().await? {
            let supplied = row.state == State::Open
                && row
                    .draft
                    .as_ref()
                    .is_some_and(|d| d.state == JobState::Supplied);
            let queued = row.state == State::Sending
                && row.pending.as_ref().is_some_and(|p| p.repeat.is_none());
            if row.context.release != Release::OwnerOnly || !(supplied || queued) {
                continue;
            }
            held |= self.release_one(row).await.is_err();
        }
        if held {
            Err(CHECK)
        } else {
            Ok(())
        }
    }

    /// Release one owner-only card: checked again now (the request, the
    /// owner and bot alone, both grants, the owner's device and runner),
    /// then queued once and delivered. Anything changed: it is drawn again
    /// for the owner's decision, or void, and nothing goes out.
    async fn release_one(&mut self, row: Record) -> Result<Record> {
        if row.state != State::Open {
            return self.deliver(row).await;
        }
        let fresh = self.refresh(row, false).await?;
        if fresh.state != State::Open || fresh.context.release != Release::OwnerOnly {
            return Ok(fresh);
        }
        if !owner_alone(&fresh.context) || self.ports.runner(&fresh.context.bot_id).await?.is_none()
        {
            let mut withheld = fresh;
            withheld.state = State::Void;
            self.write(withheld, None).await?;
            return Err(VOID);
        }
        self.queue(fresh, false).await
    }

    /// `groups.approvals.draft.fail`: the bot has nothing to offer. The card
    /// stays at nothing, silent and closeable; never retried.
    pub(crate) async fn fail(&mut self, input: &Value) -> Result<Value> {
        let f: Fail = serde_json::from_value(input.clone()).map_err(|_| INVALID)?;
        let row = self.job_row(&f.job_id).await?;
        let d = row.draft.clone().ok_or(CHECK)?;
        match d.state {
            JobState::Pending if row.state == State::Nothing => {}
            JobState::Failed => return Ok(json!({})),
            JobState::Supplied => return Err(CONFLICT),
            JobState::Pending => return Err(NOT_AVAILABLE),
        }
        let mut next = row;
        next.answer = empty(match f.reason {
            Why::NotFound => Nothing::NotFound,
            Why::Failed => Nothing::Failed,
        });
        next.draft = Some(DraftJob {
            state: JobState::Failed,
            ..d
        });
        self.write(next, None).await?;
        Ok(json!({}))
    }

    /// After a restart: announce every draft job still pending, again.
    pub(crate) async fn announce(&mut self) -> Result<()> {
        let now = self.time(None)?;
        for row in self.read().await? {
            if let Some(d) = row.draft.as_ref().filter(|_| drafting(&row)) {
                if now < row.context.started + DAY {
                    self.needed
                        .insert((row.context.group_id.clone(), d.job.clone()));
                }
            }
        }
        Ok(())
    }

    /// After a restart: finish what was pending, and bring every card up to date.
    pub(crate) async fn recover(&mut self) -> Result<()> {
        let mut held = false;
        for row in self.read().await? {
            let done = if row.state == State::Open && row.context.release == Release::OwnerOnly {
                self.release_one(row).await.map(|_| ())
            } else {
                match self.deliver(row).await {
                    Ok(r) => self.refresh(r, false).await.map(|_| ()),
                    Err(e) => Err(e),
                }
            };
            // One disconnected Group must not strand another's receipt.
            held |= done.is_err();
        }
        if held {
            Err(CHECK)
        } else {
            Ok(())
        }
    }
}

/// Run one `groups.approvals.*` method for the profile's owner. Returns the
/// result and the `groups.changed` events for the owner's own windows.
pub(crate) async fn call<P: Ports>(
    ports: &mut P,
    method: &str,
    input: &str,
) -> Result<(Value, Vec<Value>)> {
    let input: Value = crate::object(input)?;
    let mut engine = Approvals::new(ports);
    let out = match method {
        "groups.approvals.list" => {
            serde_json::from_value::<Nil>(input).map_err(|_| INVALID)?;
            engine.list().await
        }
        "groups.approvals.decide" => engine.decide(&input).await,
        "groups.approvals.revise" => engine.revise(&input).await,
        "groups.approvals.end" => engine.end(&input).await,
        "groups.approvals.draft.context" => engine.draft_context(&input).await,
        "groups.approvals.draft.supply" => engine.supply(&input).await,
        "groups.approvals.draft.fail" => engine.fail(&input).await,
        _ => Err(INVALID),
    };
    // Tell the owner's windows even when a refresh changed cards and the
    // call itself was then refused.
    let events = engine.events();
    out.map(|v| (v, events))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const QUESTION: &str = "When is the launch?";
    const WORDS: &str = "Thursday at nine.";

    /// A public ID: 16 bytes of `n`, as hex.
    fn h(n: u8) -> String {
        hex::encode([n; 16])
    }

    fn reader(id: &str) -> Reader {
        Reader {
            member_id: id.into(),
            name: id.to_uppercase(),
            why: "member".into(),
            bot_id: None,
        }
    }

    fn context(request: &str) -> Context {
        Context {
            group_id: h(1),
            channel_id: h(2),
            conversation_id: Some(h(3)),
            bot_id: h(4),
            asker_id: h(5),
            asker_name: "Ada".into(),
            message_id: h(6),
            question: QUESTION.into(),
            audience: Audience {
                version: 1,
                everyone: false,
                readers: vec![reader(&h(7)), reader(&h(5))],
                bots: vec![BotRef {
                    bot_id: h(4),
                    name: "Helper".into(),
                }],
                later_read_earlier: false,
                unconfirmed: None,
            },
            can_today: true,
            owner_id: h(7),
            request_id: request.into(),
            started: 1_000,
            question_version: "q1".into(),
            rights_version: "r1".into(),
            source_version: "s1".into(),
            stays: vec!["st-own".into(), "st-ada".into()],
            last_addition: 1,
            release: Release::Approval,
        }
    }

    #[derive(Default)]
    struct Fake {
        owner: String,
        now: u64,
        midnight: u64,
        rows: HashMap<String, Record>,
        contexts: HashMap<String, Context>,
        prepared: Vec<Delivery>,
        effects: Vec<Vec<u8>>,
        published: HashMap<String, String>,
        publishes: usize,
        /// The append after a send is lost once.
        lose_sent_write: bool,
        /// What the profile holds as waiting agreements, if not the default.
        agreements: Option<Vec<Value>>,
        /// Whether this device runs the bot for this owner.
        runs: bool,
        /// The next publication fails before it is sent (a crash, say).
        fail_publish: bool,
        /// The owner entry bound: a larger record is refused, `limit`.
        entry: Option<usize>,
        /// The message bound: longer words are refused, `limit`.
        message: Option<usize>,
        /// Files are not carried (as `approval.publish` today): `limit`.
        no_files: bool,
        /// Every device of the owner announced `approvals-uncapped`.
        uncapped: bool,
    }

    fn fake() -> Fake {
        let mut f = Fake {
            owner: h(7),
            now: 2_000,
            midnight: 50_000,
            runs: true,
            ..Fake::default()
        };
        f.contexts.insert("r1".into(), context("r1"));
        f
    }

    impl Ports for Fake {
        fn owner(&self) -> &str {
            &self.owner
        }
        fn now(&self) -> Result<u64> {
            Ok(self.now)
        }
        fn next_midnight(&self, _: u64) -> Result<u64> {
            Ok(self.midnight)
        }
        async fn load(&mut self) -> Result<Vec<Record>> {
            let mut rows: Vec<Record> = self.rows.values().cloned().collect();
            rows.sort_by(|a, b| a.context.request_id.cmp(&b.context.request_id));
            Ok(rows)
        }
        async fn append(&mut self, row: &Record, effect: Option<&[u8]>) -> Result<bool> {
            if self.lose_sent_write && row.sent_as.is_some() {
                self.lose_sent_write = false;
                return Err(Failure("storage_unavailable"));
            }
            if self
                .entry
                .is_some_and(|max| serde_json::to_vec(row).unwrap().len() > max)
            {
                return Err(LIMIT);
            }
            let head = self
                .rows
                .get(&row.context.request_id)
                .map_or(0, |r| r.revision);
            if row.revision != head + 1 {
                return Ok(false);
            }
            if let Some(e) = effect {
                self.effects.push(e.to_vec());
            }
            self.rows
                .insert(row.context.request_id.clone(), row.clone());
            Ok(true)
        }
        async fn agreements(&mut self) -> Result<Vec<Value>> {
            if let Some(a) = &self.agreements {
                return Ok(a.clone());
            }
            Ok(vec![json!({
                "groupId": h(1), "agreementId": h(8), "kind": "joined_role", "memberId": h(5),
                "roleId": h(9), "abilityIds": ["answer"], "botId": h(4), "expectedVersion": 3,
                "stays": ["st-ada"], "note": "never shown"
            })])
        }
        async fn current(
            &mut self,
            request: &str,
            _: &Selection,
            repeat: Option<&str>,
        ) -> Result<Option<Context>> {
            // A repeat is checked as its own request, bound to the original.
            if let Some(r) = repeat {
                if !self.contexts.contains_key(r) {
                    return Ok(None);
                }
            }
            Ok(self.contexts.get(request).cloned())
        }
        async fn uncapped(&mut self) -> bool {
            self.uncapped
        }
        async fn runner(&mut self, bot: &str) -> Result<Option<Value>> {
            Ok(self
                .runs
                .then(|| json!({"botId": bot, "mousseBotId": "mb-helper"})))
        }
        async fn prepare(&mut self, d: &Delivery) -> Result<Vec<u8>> {
            self.prepared.push(d.clone());
            if self.message.is_some_and(|max| d.text.len() > max)
                || (self.no_files && !d.files.is_empty())
            {
                return Err(LIMIT);
            }
            Ok(serde_json::to_vec(&json!({"id": d.id, "text": d.text, "files": d.files})).unwrap())
        }
        async fn lookup(&mut self, id: &str) -> Result<Looked> {
            Ok(match self.published.get(id) {
                Some(s) => Looked::Sent(s.clone()),
                None => Looked::Absent,
            })
        }
        async fn publish(&mut self, publication: &[u8]) -> Result<Delivered> {
            // Only bytes the owner's stream allowed go out.
            assert!(self.effects.iter().any(|e| e == publication));
            if self.fail_publish {
                self.fail_publish = false;
                return Err(Failure("storage_unavailable"));
            }
            let v: Value = serde_json::from_slice(publication).unwrap();
            let id = v["id"].as_str().unwrap().to_owned();
            if !self.published.contains_key(&id) {
                self.publishes += 1;
                self.published.insert(id.clone(), id.clone());
            }
            Ok(Delivered::Sent(self.published[&id].clone()))
        }
    }

    fn plan() -> Value {
        json!([{"name": "plan.txt", "base64": "cGxhbg==", "photo": false}])
    }

    /// The pending draft job of `request`'s card.
    fn job(f: &Fake, request: &str) -> String {
        let row = &f.rows[request];
        assert!(drafting(row), "no pending draft for {request}");
        row.draft.as_ref().unwrap().job.clone()
    }

    fn needed(events: &[Value]) -> Vec<String> {
        events
            .iter()
            .filter(|e| e["ev"] == "groups.approvals.draft.needed")
            .map(|e| e["jobId"].as_str().unwrap().to_owned())
            .collect()
    }

    /// What the owner's desktop does: hear the event, read the context,
    /// supply the words, through the engine's own calls.
    async fn desktop_supplies(f: &mut Fake, request: &str, text: &str) -> Result<Value> {
        let job = job(f, request);
        let input = json!({"jobId": job}).to_string();
        let (context, events) = call(&mut *f, "groups.approvals.draft.context", &input).await?;
        assert!(events.is_empty());
        assert_eq!(context["requestId"], request);
        let input = json!({"jobId": job, "text": text, "files": plan()});
        call(&mut *f, "groups.approvals.draft.supply", &input.to_string())
            .await
            .map(|(v, _)| v)
    }

    async fn open(f: &mut Fake, request: &str) -> Value {
        let mut engine = Approvals::new(&mut *f);
        let drawn = engine.propose(request).await.unwrap();
        let events = engine.events();
        assert_eq!(drawn["state"], "nothing");
        assert_eq!(needed(&events).len(), 1);
        desktop_supplies(f, request, WORDS).await.unwrap();
        card(&f.rows[request]).unwrap()
    }

    async fn open_card(f: &mut Fake) -> Value {
        open(f, "r1").await
    }

    fn decide(card: &Value, op: &str, decision: &str) -> String {
        json!({"approvalId": card["approvalId"], "opId": op, "digest": card["digest"], "decision": decision})
            .to_string()
    }

    fn run<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn a_reader_added_voids_the_card_and_draws_a_new_one() {
        run(async {
            let mut f = fake();
            let first = open_card(&mut f).await;
            assert_eq!(first["state"], "open");
            // Someone joins the conversation.
            let c = f.contexts.get_mut("r1").unwrap();
            c.audience.readers.push(reader(&h(10)));
            c.stays.push("st-bob".into());
            c.audience.version = 2;
            c.last_addition = 2;
            let (list, events) = call(&mut f, "groups.approvals.list", "{}").await.unwrap();
            let cards = list["cards"].as_array().unwrap();
            assert_eq!(cards.len(), 1);
            assert_ne!(cards[0]["approvalId"], first["approvalId"]);
            assert_eq!(cards[0]["changed"], json!(["readers"]));
            assert_eq!(cards[0]["audience"]["readers"].as_array().unwrap().len(), 3);
            assert_eq!(
                events,
                vec![
                    json!({"ev": "groups.changed", "groupId": h(1), "reason": "permissions", "what": "approvals"})
                ]
            );
            // The OK on the old card is refused; nothing went out.
            let old = call(
                &mut f,
                "groups.approvals.decide",
                &decide(&first, "op1", "once"),
            )
            .await;
            assert_eq!(old.unwrap_err(), VOID);
            assert_eq!(f.publishes, 0);
            // Apps get cards and agreements, never a record.
            for field in [
                "context",
                "answer",
                "operations",
                "selection",
                "pending",
                "consent",
                "stays",
            ] {
                assert!(cards[0].get(field).is_none(), "{field}");
            }
            assert_eq!(
                list["agreements"],
                json!([{"groupId": h(1), "agreementId": h(8), "kind": "joined_role", "memberId": h(5),
                    "roleId": h(9), "abilityIds": ["answer"], "botId": h(4), "expectedVersion": 3}])
            );
        });
    }

    #[test]
    fn today_repeats_word_for_word_in_the_same_place_only() {
        run(async {
            let mut f = fake();
            let card = open_card(&mut f).await;
            let (today, _) = call(
                &mut f,
                "groups.approvals.decide",
                &decide(&card, "op1", "today"),
            )
            .await
            .unwrap();
            assert_eq!(today["state"], "today");
            assert_eq!(today["until"], json!(50_000));
            assert_eq!(f.publishes, 1);
            // A new question asks the same: the same words and files go out,
            // marked with the first question.
            f.contexts.insert("r2".into(), context("r1"));
            let approval = today["approvalId"].as_str().unwrap().to_owned();
            Approvals::new(&mut f)
                .repeat(&approval, "r2")
                .await
                .unwrap();
            assert_eq!(f.publishes, 2);
            let (a, b) = (&f.prepared[0], &f.prepared[1]);
            assert_eq!((&a.text, &a.files), (&b.text, &b.files));
            assert_eq!(b.text, WORDS);
            assert_eq!(b.mark.earlier_to.as_deref(), Some(QUESTION));
            assert_eq!(a.context.conversation_id, b.context.conversation_id);
            // Another reader now: no repeat, and the allowance has ended.
            f.contexts.insert("r3".into(), context("r1"));
            let c = f.contexts.get_mut("r1").unwrap();
            c.audience.readers.push(reader(&h(10)));
            c.stays.push("st-bob".into());
            c.audience.version = 2;
            c.last_addition = 2;
            let refused = Approvals::new(&mut f).repeat(&approval, "r3").await;
            assert_eq!(refused.unwrap_err(), VOID);
            assert_eq!(f.publishes, 2);
            assert_eq!(f.rows["r1"].state, State::Ended);
        });
    }

    #[test]
    fn today_ends_at_the_midnight_fixed_at_the_tap() {
        run(async {
            let mut f = fake();
            let card = open_card(&mut f).await;
            call(
                &mut f,
                "groups.approvals.decide",
                &decide(&card, "op1", "today"),
            )
            .await
            .unwrap();
            let approval = f.rows["r1"].approval_id.clone();
            // The device's midnight moving later changes nothing.
            f.midnight = 80_000;
            f.now = 50_000;
            f.contexts.insert("r2".into(), context("r1"));
            let late = Approvals::new(&mut f).repeat(&approval, "r2").await;
            assert_eq!(late.unwrap_err(), VOID);
            assert_eq!(f.publishes, 1);
        });
    }

    #[test]
    fn a_retry_after_a_lost_answer_never_publishes_twice() {
        run(async {
            let mut f = fake();
            let card = open_card(&mut f).await;
            let input = decide(&card, "op1", "once");
            f.lose_sent_write = true;
            let lost = call(&mut f, "groups.approvals.decide", &input).await;
            assert_eq!(lost.unwrap_err(), CHECK);
            assert_eq!(f.publishes, 1);
            // The same press again: looked up by its ID, not sent again.
            let (sent, _) = call(&mut f, "groups.approvals.decide", &input)
                .await
                .unwrap();
            assert_eq!(sent["state"], "sent");
            assert_eq!(f.publishes, 1);
            assert_eq!(f.effects.len(), 1);
            // The same opId for something else conflicts.
            let other = decide(&card, "op1", "reject");
            let conflict = call(&mut f, "groups.approvals.decide", &other).await;
            assert_eq!(conflict.unwrap_err(), CONFLICT);
        });
    }

    #[test]
    fn records_of_another_owner_are_refused() {
        run(async {
            let mut f = fake();
            open_card(&mut f).await;
            // A record not of this owner in the stream: nothing is shown.
            let mut foreign = f.rows["r1"].clone();
            foreign.context.owner_id = h(11);
            foreign.context.request_id = "r9".into();
            f.rows.insert("r9".into(), foreign);
            assert_eq!(
                call(&mut f, "groups.approvals.list", "{}")
                    .await
                    .unwrap_err(),
                CHECK
            );
            // A request whose owner is someone else gets no card.
            let mut f = fake();
            f.contexts.get_mut("r1").unwrap().owner_id = h(11);
            assert_eq!(
                Approvals::new(&mut f).propose("r1").await.unwrap_err(),
                CHECK
            );
            // A group ID is not an input: approvals are profile-routed.
            let routed = call(&mut f, "groups.approvals.list", r#"{"groupId":"g1"}"#).await;
            assert_eq!(routed.unwrap_err(), INVALID);
        });
    }

    fn revise(card: &Value, op: &str, text: &str) -> String {
        json!({"approvalId": card["approvalId"], "opId": op, "digest": card["digest"], "text": text})
            .to_string()
    }

    #[test]
    fn a_revise_replay_answers_its_own_card_after_later_revisions() {
        run(async {
            let mut f = fake();
            let first = open_card(&mut f).await;
            let one = revise(&first, "rv1", "Thursday.");
            let (a, _) = call(&mut f, "groups.approvals.revise", &one).await.unwrap();
            assert_ne!(a["approvalId"], first["approvalId"]);
            assert_eq!(a["text"], "Thursday.");
            let (b, _) = call(
                &mut f,
                "groups.approvals.revise",
                &revise(&a, "rv2", "Friday."),
            )
            .await
            .unwrap();
            assert_eq!(b["text"], "Friday.");
            let revision = f.rows["r1"].revision;
            // The first revise again: its own card, not the newest, and
            // nothing is applied again.
            let (again, _) = call(&mut f, "groups.approvals.revise", &one).await.unwrap();
            assert_eq!(again, a);
            assert_eq!(f.rows["r1"].revision, revision);
            assert_eq!(f.rows["r1"].answer.text, "Friday.");
            // The same opId for other words conflicts.
            let other = revise(&first, "rv1", "Saturday.");
            let conflict = call(&mut f, "groups.approvals.revise", &other).await;
            assert_eq!(conflict.unwrap_err(), CONFLICT);
        });
    }

    #[test]
    fn malformed_agreements_are_refused() {
        run(async {
            let good = json!({
                "groupId": h(1), "agreementId": h(8), "kind": "joined_role", "memberId": h(5),
                "roleId": h(9), "abilityIds": ["answer"], "botId": h(4), "expectedVersion": 3
            });
            let owner = json!({
                "groupId": h(1), "agreementId": h(8), "kind": "new_group_owner", "memberId": h(5),
                "abilityIds": ["answer"], "botId": h(4), "expectedVersion": 3
            });
            let mut f = fake();
            f.agreements = Some(vec![good.clone(), owner.clone()]);
            let (list, _) = call(&mut f, "groups.approvals.list", "{}").await.unwrap();
            assert_eq!(list["agreements"], json!([good, owner]));
            let broken = |change: fn(&mut Value)| {
                let mut v = good.clone();
                change(&mut v);
                v
            };
            let malformed = [
                broken(|v| v["abilityIds"] = json!([])),
                broken(|v| {
                    v.as_object_mut().unwrap().remove("roleId");
                }),
                broken(|v| v["kind"] = json!("new_group_owner")),
                broken(|v| v["memberId"] = json!("st-ada")),
                broken(|v| v["roleId"] = json!("role1")),
            ];
            for bad in malformed {
                let mut f = fake();
                f.agreements = Some(vec![bad.clone()]);
                let refused = call(&mut f, "groups.approvals.list", "{}").await;
                assert_eq!(refused.unwrap_err(), CHECK, "{bad}");
            }
        });
    }

    #[test]
    fn a_card_that_cannot_be_checked_is_left_out_not_the_whole_list() {
        run(async {
            let mut f = fake();
            f.contexts.insert("r2".into(), context("r2"));
            let first = open_card(&mut f).await;
            let second = open(&mut f, "r2").await;
            // r1's readers shrink with no new audience version: it can't be
            // compared (an asker who left, say).
            let c = f.contexts.get_mut("r1").unwrap();
            c.stays.pop();
            c.audience.readers.pop();
            let (list, _) = call(&mut f, "groups.approvals.list", "{}").await.unwrap();
            let cards = list["cards"].as_array().unwrap();
            assert_eq!(cards.len(), 1, "{list}");
            assert_eq!(cards[0]["approvalId"], second["approvalId"], "{list}");
            assert_ne!(cards[0]["approvalId"], first["approvalId"]);
            // Deciding the one left out still refuses.
            let old = call(
                &mut f,
                "groups.approvals.decide",
                &decide(&first, "op1", "once"),
            )
            .await;
            assert!(old.is_err());
            assert_eq!(f.publishes, 0);
        });
    }

    #[test]
    fn the_asker_is_checked_by_their_current_membership() {
        run(async {
            let mut f = fake();
            let first = open_card(&mut f).await;
            // Ada left and came back: the same member ID, another membership.
            f.contexts.get_mut("r1").unwrap().stays[1] = "st-ada-again".into();
            let (list, _) = call(&mut f, "groups.approvals.list", "{}").await.unwrap();
            assert!(list["cards"].as_array().unwrap().is_empty());
            assert_eq!(f.rows["r1"].state, State::Void);
            let old = call(
                &mut f,
                "groups.approvals.decide",
                &decide(&first, "op1", "once"),
            )
            .await;
            assert_eq!(old.unwrap_err(), VOID);
            assert_eq!(f.publishes, 0);
        });
    }

    #[test]
    fn cards_carry_public_ids_only() {
        run(async {
            let mut f = fake();
            let card = open_card(&mut f).await;
            for id in [
                &card["groupId"],
                &card["botId"],
                &card["askerId"],
                &card["approvalId"],
            ] {
                assert!(public(id.as_str().unwrap()));
            }
            assert!(!card.to_string().contains("st-"));
            // An internal or malformed ID never reaches a window.
            let mut f = fake();
            f.contexts.get_mut("r1").unwrap().bot_id = "st-own".into();
            f.contexts.get_mut("r1").unwrap().audience.bots[0].bot_id = "st-own".into();
            assert_eq!(
                Approvals::new(&mut f).propose("r1").await.unwrap_err(),
                CHECK
            );
        });
    }
    #[test]
    fn a_card_waits_unseen_for_its_draft_and_the_event_has_no_words() {
        run(async {
            let mut f = fake();
            let mut engine = Approvals::new(&mut f);
            engine.propose("r1").await.unwrap();
            let events = engine.events();
            let jobs = needed(&events);
            assert_eq!(jobs.len(), 1);
            for e in &events {
                let text = e.to_string();
                assert!(
                    !text.contains(QUESTION) && !text.contains("launch"),
                    "{text}"
                );
                if e["ev"] == "groups.approvals.draft.needed" {
                    let keys: BTreeSet<&str> =
                        e.as_object().unwrap().keys().map(String::as_str).collect();
                    assert_eq!(keys, BTreeSet::from(["ev", "groupId", "jobId"]));
                    assert_eq!(e["groupId"], h(1));
                }
            }
            // Stored before it was announced; not shown, nothing to decide.
            assert_eq!(job(&f, "r1"), jobs[0]);
            let (list, _) = call(&mut f, "groups.approvals.list", "{}").await.unwrap();
            assert!(list["cards"].as_array().unwrap().is_empty());
            let approval = f.rows["r1"].approval_id.clone();
            let digest = card_digest(&f.rows["r1"]).unwrap();
            let reject = json!({"approvalId": approval, "opId": "op1", "digest": digest, "decision": "reject"});
            assert_eq!(
                call(&mut f, "groups.approvals.decide", &reject.to_string())
                    .await
                    .unwrap_err(),
                VOID
            );
        });
    }

    #[test]
    fn a_supplied_draft_opens_the_card_and_sends_nothing() {
        run(async {
            let mut f = fake();
            let card = open_card(&mut f).await;
            assert_eq!(card["state"], "open");
            assert_eq!(card["text"], WORDS);
            assert_eq!(f.publishes, 0);
            assert!(f.prepared.is_empty() && f.effects.is_empty());
            let (list, _) = call(&mut f, "groups.approvals.list", "{}").await.unwrap();
            assert_eq!(list["cards"][0]["approvalId"], card["approvalId"]);
        });
    }

    #[test]
    fn a_pending_draft_is_announced_again_after_a_restart() {
        run(async {
            let mut f = fake();
            Approvals::new(&mut f).propose("r1").await.unwrap();
            let pending = job(&f, "r1");
            // A new process: nothing in memory, only the stored card.
            let mut engine = Approvals::new(&mut f);
            engine.announce().await.unwrap();
            assert_eq!(needed(&engine.events()), vec![pending.clone()]);
            drop(engine);
            desktop_supplies(&mut f, "r1", WORDS).await.unwrap();
            assert_eq!(f.rows["r1"].state, State::Open);
            // Settled jobs are never announced again.
            let mut engine = Approvals::new(&mut f);
            engine.announce().await.unwrap();
            assert!(needed(&engine.events()).is_empty());
        });
    }

    #[test]
    fn the_context_is_refused_once_the_asker_loses_private_answers() {
        run(async {
            let mut f = fake();
            Approvals::new(&mut f).propose("r1").await.unwrap();
            let old = job(&f, "r1");
            let c = f.contexts.get_mut("r1").unwrap();
            c.can_today = false;
            c.rights_version = "r2".into();
            let input = json!({"jobId": old}).to_string();
            assert_eq!(
                call(&mut f, "groups.approvals.draft.context", &input)
                    .await
                    .unwrap_err(),
                VOID
            );
            // Redrawn with no draft asked: no private memory for this asker.
            let row = &f.rows["r1"];
            assert!(row.draft.is_none());
            assert_eq!(row.state, State::Nothing);
            assert_eq!(row.changed, Some(vec![Change::Rights]));
            let supply = json!({"jobId": old, "text": WORDS}).to_string();
            assert!(call(&mut f, "groups.approvals.draft.supply", &supply)
                .await
                .is_err());
            assert_eq!(f.rows["r1"].answer.text, "");
        });
    }

    #[test]
    fn no_draft_is_asked_for_an_asker_without_private_answers() {
        run(async {
            let mut f = fake();
            f.contexts.get_mut("r1").unwrap().can_today = false;
            let mut engine = Approvals::new(&mut f);
            let card = engine.propose("r1").await.unwrap();
            assert!(needed(&engine.events()).is_empty());
            assert_eq!(card["state"], "nothing");
            assert!(f.rows["r1"].draft.is_none());
        });
    }

    #[test]
    fn the_context_is_refused_after_the_day_and_after_a_new_question() {
        run(async {
            let mut f = fake();
            Approvals::new(&mut f).propose("r1").await.unwrap();
            let first = job(&f, "r1");
            f.contexts.get_mut("r1").unwrap().question_version = "q2".into();
            assert_eq!(
                call(
                    &mut f,
                    "groups.approvals.draft.context",
                    &json!({"jobId": first}).to_string()
                )
                .await
                .unwrap_err(),
                VOID
            );
            // The card was redrawn with a new job; the old one is gone.
            let second = job(&f, "r1");
            assert_ne!(second, first);
            assert_eq!(f.rows["r1"].changed, Some(vec![Change::Question]));
            assert_eq!(
                call(
                    &mut f,
                    "groups.approvals.draft.context",
                    &json!({"jobId": first}).to_string()
                )
                .await
                .unwrap_err(),
                NOT_AVAILABLE
            );
            // A day after the question: expired, and never opened.
            f.now = 1_000 + DAY;
            assert_eq!(
                call(
                    &mut f,
                    "groups.approvals.draft.context",
                    &json!({"jobId": second}).to_string()
                )
                .await
                .unwrap_err(),
                EXPIRED
            );
            let late = json!({"jobId": second, "text": WORDS}).to_string();
            assert_eq!(
                call(&mut f, "groups.approvals.draft.supply", &late)
                    .await
                    .unwrap_err(),
                EXPIRED
            );
            assert_ne!(f.rows["r1"].state, State::Open);
        });
    }

    #[test]
    fn a_stale_supply_is_refused_and_opens_nothing() {
        run(async {
            let mut f = fake();
            Approvals::new(&mut f).propose("r1").await.unwrap();
            let old = job(&f, "r1");
            // The question changed after the context was read.
            let c = f.contexts.get_mut("r1").unwrap();
            c.question = "Is the launch off?".into();
            c.question_version = "q2".into();
            let supply = json!({"jobId": old, "text": WORDS}).to_string();
            assert_eq!(
                call(&mut f, "groups.approvals.draft.supply", &supply)
                    .await
                    .unwrap_err(),
                VOID
            );
            assert!(drafting(&f.rows["r1"]));
            assert_eq!(f.rows["r1"].answer.text, "");
            let (list, _) = call(&mut f, "groups.approvals.list", "{}").await.unwrap();
            assert!(list["cards"].as_array().unwrap().is_empty());
            // A bot this device no longer runs: no context, no words.
            f.runs = false;
            let new = job(&f, "r1");
            assert_eq!(
                call(
                    &mut f,
                    "groups.approvals.draft.context",
                    &json!({"jobId": new}).to_string()
                )
                .await
                .unwrap_err(),
                NOT_AVAILABLE
            );
        });
    }

    #[test]
    fn a_supply_is_idempotent_by_job() {
        run(async {
            let mut f = fake();
            Approvals::new(&mut f).propose("r1").await.unwrap();
            let pending = job(&f, "r1");
            desktop_supplies(&mut f, "r1", WORDS).await.unwrap();
            let revision = f.rows["r1"].revision;
            let again = json!({"jobId": pending, "text": WORDS, "files": plan()}).to_string();
            let (out, events) = call(&mut f, "groups.approvals.draft.supply", &again)
                .await
                .unwrap();
            assert_eq!(out, json!({}));
            assert!(events.is_empty());
            assert_eq!(f.rows["r1"].revision, revision);
            let other = json!({"jobId": pending, "text": "Friday.", "files": plan()}).to_string();
            assert_eq!(
                call(&mut f, "groups.approvals.draft.supply", &other)
                    .await
                    .unwrap_err(),
                CONFLICT
            );
            assert_eq!(f.rows["r1"].answer.text, WORDS);
            let fail = json!({"jobId": pending, "reason": "failed"}).to_string();
            assert_eq!(
                call(&mut f, "groups.approvals.draft.fail", &fail)
                    .await
                    .unwrap_err(),
                CONFLICT
            );
        });
    }

    #[test]
    fn a_failed_draft_stays_nothing_and_closeable() {
        run(async {
            let mut f = fake();
            Approvals::new(&mut f).propose("r1").await.unwrap();
            let pending = job(&f, "r1");
            let fail = json!({"jobId": pending, "reason": "failed"}).to_string();
            assert_eq!(
                call(&mut f, "groups.approvals.draft.fail", &fail)
                    .await
                    .unwrap()
                    .0,
                json!({})
            );
            assert_eq!(
                call(&mut f, "groups.approvals.draft.fail", &fail)
                    .await
                    .unwrap()
                    .0,
                json!({})
            );
            let (list, _) = call(&mut f, "groups.approvals.list", "{}").await.unwrap();
            let card = list["cards"][0].clone();
            assert_eq!(card["state"], "nothing");
            assert_eq!(card["nothing"], "failed");
            // No late words, and no revise on nothing.
            let late = json!({"jobId": pending, "text": WORDS}).to_string();
            assert_eq!(
                call(&mut f, "groups.approvals.draft.supply", &late)
                    .await
                    .unwrap_err(),
                NOT_AVAILABLE
            );
            let revise = json!({"approvalId": card["approvalId"], "opId": "op1", "digest": card["digest"], "text": WORDS});
            assert_eq!(
                call(&mut f, "groups.approvals.revise", &revise.to_string())
                    .await
                    .unwrap_err(),
                VOID
            );
            // Words that can't be offered fail the same way.
            let mut g = fake();
            Approvals::new(&mut g).propose("r1").await.unwrap();
            let hidden = json!({"jobId": job(&g, "r1"), "text": "a\u{202E}b"}).to_string();
            call(&mut g, "groups.approvals.draft.supply", &hidden)
                .await
                .unwrap();
            assert_eq!(g.rows["r1"].state, State::Nothing);
            assert_eq!(g.rows["r1"].answer.nothing, Some(Nothing::Failed));
            // Closing it is the owner's choice alone.
            let (out, _) = call(
                &mut f,
                "groups.approvals.decide",
                &decide(&card, "op2", "reject"),
            )
            .await
            .unwrap();
            assert_eq!(out["state"], "rejected");
            assert_eq!(f.publishes, 0);
        });
    }
    #[test]
    fn a_grant_removed_between_context_and_supply_opens_nothing() {
        run(async {
            let mut f = fake();
            Approvals::new(&mut f).propose("r1").await.unwrap();
            let pending = job(&f, "r1");
            let input = json!({"jobId": pending}).to_string();
            call(&mut f, "groups.approvals.draft.context", &input)
                .await
                .unwrap();
            // The owner takes Ada's private_answers away while the bot drafts.
            let c = f.contexts.get_mut("r1").unwrap();
            c.can_today = false;
            c.rights_version = "r2".into();
            let supply = json!({"jobId": pending, "text": WORDS}).to_string();
            assert_eq!(
                call(&mut f, "groups.approvals.draft.supply", &supply)
                    .await
                    .unwrap_err(),
                VOID
            );
            let row = &f.rows["r1"];
            assert_ne!(row.state, State::Open);
            assert_eq!(row.answer.text, "");
            assert!(row.draft.is_none());
            assert_eq!(f.publishes, 0);
        });
    }

    #[test]
    fn the_context_can_be_read_again_without_changing_the_job() {
        run(async {
            let mut f = fake();
            Approvals::new(&mut f).propose("r1").await.unwrap();
            let pending = job(&f, "r1");
            let revision = f.rows["r1"].revision;
            let input = json!({"jobId": pending}).to_string();
            let (before, _) = call(&mut f, "groups.approvals.draft.context", &input)
                .await
                .unwrap();
            let (after, events) = call(&mut f, "groups.approvals.draft.context", &input)
                .await
                .unwrap();
            assert_eq!(before, after);
            assert!(events.is_empty());
            assert_eq!(f.rows["r1"].revision, revision);
            assert_eq!(job(&f, "r1"), pending);
            for k in [
                "questionVersion",
                "rightsVersion",
                "sourceVersion",
                "expires",
                "issued",
            ] {
                assert!(after.get(k).is_some(), "{k}");
            }
            assert_eq!(after["expires"], 1_000 + DAY);
        });
    }

    #[test]
    fn a_failed_draft_is_never_asked_again_until_the_request_changes() {
        run(async {
            let mut f = fake();
            Approvals::new(&mut f).propose("r1").await.unwrap();
            let pending = job(&f, "r1");
            let fail = json!({"jobId": pending, "reason": "not_found"}).to_string();
            call(&mut f, "groups.approvals.draft.fail", &fail)
                .await
                .unwrap();
            for _ in 0..2 {
                let (list, events) = call(&mut f, "groups.approvals.list", "{}").await.unwrap();
                assert!(needed(&events).is_empty(), "{events:?}");
                assert_eq!(list["cards"][0]["nothing"], "not_found");
            }
            let mut engine = Approvals::new(&mut f);
            engine.announce().await.unwrap();
            assert!(needed(&engine.events()).is_empty());
            // A pending job, by contrast, is announced once per list.
            let mut g = fake();
            Approvals::new(&mut g).propose("r1").await.unwrap();
            let (_, events) = call(&mut g, "groups.approvals.list", "{}").await.unwrap();
            assert_eq!(needed(&events), vec![job(&g, "r1")]);
            // The question changes: a new draft is asked for once.
            f.contexts.get_mut("r1").unwrap().question_version = "q2".into();
            let (_, events) = call(&mut f, "groups.approvals.list", "{}").await.unwrap();
            assert_eq!(needed(&events), vec![job(&f, "r1")]);
            assert_ne!(job(&f, "r1"), pending);
        });
    }
    /// Ada is gone: the owner asks their own bot, alone with it.
    fn own(f: &mut Fake) {
        let c = f.contexts.get_mut("r1").unwrap();
        c.asker_id = h(7);
        c.audience.readers = vec![reader(&h(7))];
        c.stays = vec!["st-own".into()];
        c.release = Release::OwnerOnly;
    }

    #[test]
    fn an_owner_only_draft_goes_out_once_and_a_duplicate_supply_changes_nothing() {
        run(async {
            let mut f = fake();
            own(&mut f);
            Approvals::new(&mut f).propose("r1").await.unwrap();
            let pending = job(&f, "r1");
            desktop_supplies(&mut f, "r1", WORDS).await.unwrap();
            assert_eq!(f.publishes, 1);
            assert_eq!(f.rows["r1"].state, State::Sent);
            assert_eq!(f.prepared[0].text, WORDS);
            assert_eq!(f.prepared[0].mark, Mark::default());
            let again = json!({"jobId": pending, "text": WORDS, "files": plan()}).to_string();
            assert_eq!(
                call(&mut f, "groups.approvals.draft.supply", &again)
                    .await
                    .unwrap()
                    .0,
                json!({})
            );
            call(&mut f, "groups.approvals.list", "{}").await.unwrap();
            assert_eq!(f.publishes, 1);
            assert_eq!(f.prepared.len(), 1);
        });
    }

    #[test]
    fn an_owner_only_reply_lost_before_a_restart_is_published_once_after() {
        run(async {
            let mut f = fake();
            own(&mut f);
            Approvals::new(&mut f).propose("r1").await.unwrap();
            f.fail_publish = true;
            desktop_supplies(&mut f, "r1", WORDS).await.unwrap();
            assert_eq!(f.publishes, 0);
            assert_eq!(f.rows["r1"].state, State::Sending);
            // A new process lists: the same bytes go out, once.
            call(&mut f, "groups.approvals.list", "{}").await.unwrap();
            assert_eq!(f.publishes, 1);
            assert_eq!(f.rows["r1"].state, State::Sent);
            call(&mut f, "groups.approvals.list", "{}").await.unwrap();
            assert_eq!(f.publishes, 1);
            assert_eq!(f.prepared.len(), 1);
        });
    }

    #[test]
    fn a_reader_added_before_publication_means_the_owner_decides() {
        run(async {
            let mut f = fake();
            own(&mut f);
            Approvals::new(&mut f).propose("r1").await.unwrap();
            f.fail_publish = true;
            desktop_supplies(&mut f, "r1", WORDS).await.unwrap();
            // Ada joins the conversation before the reply went out.
            let c = f.contexts.get_mut("r1").unwrap();
            c.audience.readers.push(reader(&h(5)));
            c.stays.push("st-ada".into());
            c.audience.version = 2;
            c.last_addition = 2;
            c.release = Release::Approval;
            call(&mut f, "groups.approvals.list", "{}").await.unwrap();
            assert_eq!(f.publishes, 0);
            // Drawn again as an ordinary card, waiting for its draft.
            assert_eq!(f.rows["r1"].context.release, Release::Approval);
            assert!(f.rows["r1"].pending.is_none());
            desktop_supplies(&mut f, "r1", WORDS).await.unwrap();
            call(&mut f, "groups.approvals.list", "{}").await.unwrap();
            assert_eq!(f.publishes, 0, "an ordinary card waits for the owner");
            let card = card(&f.rows["r1"]).unwrap();
            assert_eq!(card["state"], "open");
            call(
                &mut f,
                "groups.approvals.decide",
                &decide(&card, "op1", "once"),
            )
            .await
            .unwrap();
            assert_eq!(f.publishes, 1);
        });
    }

    #[test]
    fn a_revocation_before_publication_publishes_nothing() {
        run(async {
            // The owner's private_answers grant is withdrawn.
            let mut f = fake();
            own(&mut f);
            Approvals::new(&mut f).propose("r1").await.unwrap();
            f.fail_publish = true;
            desktop_supplies(&mut f, "r1", WORDS).await.unwrap();
            let c = f.contexts.get_mut("r1").unwrap();
            c.can_today = false;
            c.rights_version = "r2".into();
            c.release = Release::Approval;
            call(&mut f, "groups.approvals.list", "{}").await.unwrap();
            call(&mut f, "groups.approvals.list", "{}").await.unwrap();
            assert_eq!(f.publishes, 0);
            assert!(f.rows["r1"].pending.is_none());
            assert!(f.rows["r1"].draft.is_none());
            // The runner device is revoked: void, and never later.
            let mut g = fake();
            own(&mut g);
            Approvals::new(&mut g).propose("r1").await.unwrap();
            g.fail_publish = true;
            desktop_supplies(&mut g, "r1", WORDS).await.unwrap();
            g.runs = false;
            call(&mut g, "groups.approvals.list", "{}").await.unwrap();
            assert_eq!(g.rows["r1"].state, State::Void);
            g.runs = true;
            call(&mut g, "groups.approvals.list", "{}").await.unwrap();
            assert_eq!(g.publishes, 0);
        });
    }

    #[test]
    fn an_ordinary_card_still_needs_the_owners_decision() {
        run(async {
            let mut f = fake();
            open_card(&mut f).await;
            for _ in 0..2 {
                call(&mut f, "groups.approvals.list", "{}").await.unwrap();
            }
            assert_eq!(f.publishes, 0);
            assert_eq!(f.rows["r1"].state, State::Open);
        });
    }

    /// Supply `text` and `files` for `request`'s pending draft.
    async fn supply(f: &mut Fake, request: &str, text: &str, files: &Value) -> Result<Value> {
        let input = json!({"jobId": job(f, request), "text": text, "files": files});
        call(&mut *f, "groups.approvals.draft.supply", &input.to_string())
            .await
            .map(|(v, _)| v)
    }

    async fn drawn(f: &mut Fake, request: &str) {
        Approvals::new(&mut *f).propose(request).await.unwrap();
    }

    fn size(row: &Record) -> usize {
        serde_json::to_vec(row).unwrap().len()
    }

    #[test]
    fn a_card_past_one_owner_entry_stays_at_nothing() {
        run(async {
            let mut f = fake();
            drawn(&mut f, "r1").await;
            // Words within the old caps whose card still would not fit.
            f.entry = Some(size(&f.rows["r1"]) + 1_000);
            let text = "a".repeat(3_000);
            supply(&mut f, "r1", &text, &json!([])).await.unwrap();
            let row = f.rows["r1"].clone();
            assert_eq!(row.state, State::Nothing);
            assert_eq!(row.answer.nothing, Some(Nothing::TooLong));
            assert_eq!(row.draft.as_ref().unwrap().state, JobState::Failed);
            // The same words again answer `{}` and store nothing new.
            assert_eq!(supply_again(&mut f, &row, &text).await.unwrap(), json!({}));
            assert_eq!(f.rows["r1"].revision, row.revision);
            assert_eq!(f.publishes, 0);
        });
    }

    async fn supply_again(f: &mut Fake, row: &Record, text: &str) -> Result<Value> {
        let input = json!({"jobId": row.draft.as_ref().unwrap().job, "text": text, "files": []});
        call(&mut *f, "groups.approvals.draft.supply", &input.to_string())
            .await
            .map(|(v, _)| v)
    }

    /// Decide "once" on `request`'s open card: the card answered.
    async fn once(f: &mut Fake, request: &str) -> Value {
        let card = card(&f.rows[request]).unwrap();
        assert_eq!(card["state"], "open");
        call(
            &mut *f,
            "groups.approvals.decide",
            &decide(&card, "op1", "once"),
        )
        .await
        .unwrap()
        .0
    }

    /// Closed at too long with no consent left; nothing allowed or sent,
    /// and never tried again.
    async fn closed_too_long(f: &mut Fake, answered: &Value) {
        assert_eq!(answered["state"], "nothing");
        let row = f.rows["r1"].clone();
        assert_eq!(row.answer.nothing, Some(Nothing::TooLong));
        assert!(row.pending.is_none() && row.consent.is_none() && row.issued.is_none());
        assert!(f.effects.is_empty());
        assert_eq!(f.publishes, 0);
        let prepared = f.prepared.len();
        call(&mut *f, "groups.approvals.list", "{}").await.unwrap();
        assert_eq!(f.prepared.len(), prepared);
        assert_eq!(f.publishes, 0);
    }

    #[test]
    fn words_past_one_message_close_at_too_long_and_nothing_goes_out() {
        run(async {
            let mut f = fake();
            f.message = Some(1_000);
            drawn(&mut f, "r1").await;
            supply(&mut f, "r1", &"a".repeat(2_000), &json!([]))
                .await
                .unwrap();
            let answered = once(&mut f, "r1").await;
            closed_too_long(&mut f, &answered).await;
        });
    }

    #[test]
    fn files_that_cannot_go_out_close_at_too_long_instead_of_waiting() {
        run(async {
            let mut f = fake();
            f.no_files = true;
            open_card(&mut f).await;
            let answered = once(&mut f, "r1").await;
            closed_too_long(&mut f, &answered).await;
        });
    }

    #[test]
    fn an_allowing_entry_past_one_owner_entry_closes_at_too_long() {
        run(async {
            let mut f = fake();
            drawn(&mut f, "r1").await;
            supply(&mut f, "r1", &"a".repeat(1_500), &json!([]))
                .await
                .unwrap();
            // The card and its consent fit; with the publication it allows,
            // the entry does not.
            f.entry = Some(size(&f.rows["r1"]) + 1_000);
            let answered = once(&mut f, "r1").await;
            assert_eq!(f.prepared.len(), 1);
            closed_too_long(&mut f, &answered).await;
        });
    }

    #[test]
    fn a_today_repeat_that_cannot_go_out_is_dropped_and_the_allowance_stays() {
        run(async {
            let mut f = fake();
            let card = open_card(&mut f).await;
            let (today, _) = call(
                &mut f,
                "groups.approvals.decide",
                &decide(&card, "op1", "today"),
            )
            .await
            .unwrap();
            assert_eq!(f.publishes, 1);
            f.contexts.insert("r2".into(), context("r1"));
            f.message = Some(1);
            let approval = today["approvalId"].as_str().unwrap().to_owned();
            let refused = Approvals::new(&mut f).repeat(&approval, "r2").await;
            assert_eq!(refused.unwrap_err(), LIMIT);
            let row = &f.rows["r1"];
            assert_eq!(row.state, State::Today);
            assert!(row.pending.is_none());
            assert_eq!(f.publishes, 1);
            // It fits again: the next repeat goes out.
            f.message = None;
            f.contexts.insert("r3".into(), context("r1"));
            Approvals::new(&mut f)
                .repeat(&approval, "r3")
                .await
                .unwrap();
            assert_eq!(f.publishes, 2);
        });
    }

    fn files(n: usize) -> Value {
        Value::Array(
            (0..n)
                .map(|i| json!({"name": format!("f{i}.txt"), "base64": "cGxhbg==", "photo": false}))
                .collect(),
        )
    }

    #[test]
    fn past_the_old_caps_only_when_every_device_announced() {
        run(async {
            // Past 4,000 characters and 10 files, and ten times that.
            for (chars, count) in [(4_001, 11), (40_000, 110)] {
                let text = "é".repeat(chars);
                // A device without the ability: the old caps hold.
                let mut held = fake();
                drawn(&mut held, "r1").await;
                supply(&mut held, "r1", &text, &files(count)).await.unwrap();
                assert_eq!(held.rows["r1"].state, State::Nothing);
                assert_eq!(held.rows["r1"].answer.nothing, Some(Nothing::TooLong));
                // Every device announced it: the words open and go out whole.
                let mut f = fake();
                f.uncapped = true;
                drawn(&mut f, "r1").await;
                supply(&mut f, "r1", &text, &files(count)).await.unwrap();
                assert_eq!(f.rows["r1"].state, State::Open, "{chars}");
                once(&mut f, "r1").await;
                assert_eq!(f.publishes, 1);
                let sent = f.prepared.last().unwrap();
                assert_eq!(
                    (sent.text.as_str(), sent.files.len()),
                    (text.as_str(), count)
                );
            }
        });
    }

    #[test]
    fn a_revise_past_the_old_caps_follows_the_gate_and_the_checks_still_refuse() {
        run(async {
            let long = "a".repeat(4_001);
            let mut held = fake();
            let card = open_card(&mut held).await;
            let refused = call(
                &mut held,
                "groups.approvals.revise",
                &revise(&card, "rv1", &long),
            )
            .await;
            assert_eq!(refused.unwrap_err(), VOID);
            let mut f = fake();
            f.uncapped = true;
            let card = open_card(&mut f).await;
            let (a, _) = call(
                &mut f,
                "groups.approvals.revise",
                &revise(&card, "rv1", &long),
            )
            .await
            .unwrap();
            assert_eq!(a["text"], long.as_str());
            // Hidden characters, at any length, still refused.
            let hidden = format!("{}\u{202E}", "a".repeat(40_000));
            let bad = call(
                &mut f,
                "groups.approvals.revise",
                &revise(&a, "rv2", &hidden),
            )
            .await;
            assert_eq!(bad.unwrap_err(), VOID);
            // And bad answers stay failed, not too long.
            let mut g = fake();
            g.uncapped = true;
            drawn(&mut g, "r1").await;
            let named = json!([{"name": "../x", "base64": "eA==", "photo": false}]);
            supply(&mut g, "r1", &"a".repeat(40_000), &named)
                .await
                .unwrap();
            assert_eq!(g.rows["r1"].answer.nothing, Some(Nothing::Failed));
        });
    }

    #[test]
    fn uncapped_words_still_close_at_too_long_past_one_message() {
        run(async {
            let mut f = fake();
            f.uncapped = true;
            f.message = Some(16 * 1024);
            drawn(&mut f, "r1").await;
            supply(&mut f, "r1", &"a".repeat(20_000), &json!([]))
                .await
                .unwrap();
            let answered = once(&mut f, "r1").await;
            closed_too_long(&mut f, &answered).await;
        });
    }
}
