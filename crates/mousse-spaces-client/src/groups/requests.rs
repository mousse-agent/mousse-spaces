//! Where this person's own requests stand (permissions plan §5, §6, §8):
//! `groups.requests.list|cancel|confirm|mine`, as desktop
//! `src/shared/groupPermissions.ts` (`GroupRequest`). Draft, not activated.
//!
//! Requests are kept only in the asker's own owner stream, sealed to their
//! devices: the named stream [`STREAM`], one [`Record`] per change, the
//! latest per request wins. Each change is appended under an intent made of
//! the request, the kind of change and its `opId`, so a lost answer sent
//! again is the same change (and `owner.lookup` finds it). A yes to a
//! confirmation gives authority, so it is appended as an effect entry and
//! stored only with the keeper's receipt; anything else is not.
//!
//! A record holds IDs, states, fixed notices and structured values, never
//! words. The only event is `groups.changed {reason:"permissions",
//! what:"requests", groupId}`, to this person's own windows.
//!
//! The transport (owner stream frames and sealing) is [`Stream`]; this file
//! decides what to append and never pretends a confirmation happened.
use crate::{Failure, Result, INVALID};
use serde::Deserialize;
use serde_json::{json, Value as Json};
use spaces_core::{
    wire::{
        bytes, count, ensure, flag, pack, requests, requests::Confirmation, requests::Datum,
        requests::Values, Fields, Hash, Invalid, Value,
    },
    Id,
};
use Value::*;

/// The owner stream's name for requests: `wire::owner::named_stream(group, STREAM)`.
pub const STREAM: &str = "requests";
const VOID: Failure = Failure("approval_void");
const EXPIRED: Failure = Failure("expired");
const NOT_CONFIRMED: Failure = Failure("not_confirmed");
const CANNOT_CHECK: Failure = Failure("cannot_check");
/// Records read from one stream.
const MAX_RECORDS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Waiting,
    Working,
    Done,
    Cancelled,
    Notice,
}

const STATES: [(State, &str); 5] = [
    (State::Waiting, "waiting"),
    (State::Working, "working"),
    (State::Done, "done"),
    (State::Cancelled, "cancelled"),
    (State::Notice, "notice"),
];

/// The fixed lines of plan §9, in the desktop's order. Index = wire number.
const NOTICES: [&str; 12] = [
    "refused",
    "other_reader_not_allowed",
    "answered_privately",
    "confirm_passing_on",
    "confirm_action",
    "waiting_for_owner",
    "no_answer",
    "cannot_check",
    "bot_away",
    "too_many",
    "steered_without_right",
    "may_have_run",
];
const CONFIRM_PASSING_ON: u8 = 3;
const CONFIRM_ACTION: u8 = 4;

/// What waits for this person's yes or no: the exact pass and its input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    pub confirmation: Confirmation,
    pub input: Values,
    /// The bot it goes to, for a pass; absent for an action.
    pub to: Option<Id>,
    /// 0: as the asker, 1: as the owner of what it acts on.
    pub resource_owner: bool,
}

/// One change of one request, as sealed in the owner stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub request: Id,
    pub version: u64,
    pub channel: Id,
    pub conversation: Option<Id>,
    pub message: Id,
    pub bot: Id,
    pub asker: Id,
    pub state: State,
    pub notice: Option<u8>,
    /// `answered_privately`: the conversation it opened.
    pub opens: Option<Id>,
    /// The bot's owner, for a personal bot.
    pub owner: Option<Id>,
    pub pending: Option<Pending>,
    /// The signed slip that started it.
    pub slip: Vec<u8>,
    /// The asker's signed yes, once given.
    pub confirmed: Option<Vec<u8>>,
}

fn id_value(id: &Id) -> Value {
    bytes(id)
}

fn optional<T>(
    f: &mut Fields,
    n: u64,
    read: impl FnOnce(Value) -> Result2<T>,
) -> Result2<Option<T>> {
    f.optional(n).map(read).transpose()
}

type Result2<T> = spaces_core::wire::Result<T>;

fn fixed_id(v: Value) -> Result2<Id> {
    match v {
        Bytes(b) => b.try_into().map_err(|_| Invalid),
        _ => Err(Invalid),
    }
}

impl Pending {
    fn value(&self) -> Value {
        let mut fields = vec![
            (1, bytes(&self.confirmation_bytes())),
            (2, Bytes(self.input.encode())),
            (4, Uint(u64::from(self.resource_owner))),
        ];
        if let Some(to) = &self.to {
            fields.push((3, id_value(to)));
        }
        fields.sort_unstable_by_key(|p| p.0);
        Map(fields)
    }
    /// The unsigned confirmation, as fields (it is signed only on a yes).
    fn confirmation_bytes(&self) -> Vec<u8> {
        let c = &self.confirmation;
        pack(vec![
            (1, bytes(&c.group)),
            (2, bytes(&c.request)),
            (3, bytes(&c.step)),
            (4, bytes(&c.bot)),
            (5, Text(c.ability.clone())),
            (6, bytes(&c.resource)),
            (7, bytes(&c.input)),
            (8, Array(c.receivers.iter().map(id_value).collect())),
            (9, Uint(c.expires)),
        ])
    }
    fn from_value(v: Value) -> Result2<Self> {
        let mut f = Fields::from_value(v)?;
        let mut c = Fields::decode(&f.bytes(1)?)?;
        let receivers = c
            .array(8)?
            .into_iter()
            .map(fixed_id)
            .collect::<Result2<Vec<_>>>()?;
        ensure(receivers.len() <= requests::MAX_RECEIVERS && receivers.is_sorted())?;
        let confirmation = Confirmation {
            group: c.fixed(1)?,
            request: c.fixed(2)?,
            step: c.fixed(3)?,
            bot: c.fixed(4)?,
            ability: c.text(5)?,
            resource: c.fixed(6)?,
            input: c.fixed(7)?,
            receivers,
            expires: count(&mut c, 9)?,
        };
        c.finish()?;
        ensure(requests::valid_ability(&confirmation.ability))?;
        let p = Self {
            confirmation,
            input: Values::decode(&f.bytes(2)?)?,
            to: optional(&mut f, 3, fixed_id)?,
            resource_owner: flag(&mut f, 4)?,
        };
        f.finish()?;
        // The values shown are the ones confirmed, exactly.
        let c = &p.confirmation;
        ensure(p.input.digest(c.group, c.request, &c.ability, &c.resource) == c.input)?;
        Ok(p)
    }
}

impl Record {
    pub fn encode(&self) -> Vec<u8> {
        let state = STATES
            .iter()
            .position(|(s, _)| *s == self.state)
            .unwrap_or(0);
        let mut fields = vec![
            (1, bytes(&self.request)),
            (2, Uint(self.version)),
            (3, bytes(&self.channel)),
            (5, bytes(&self.message)),
            (6, bytes(&self.bot)),
            (7, bytes(&self.asker)),
            (8, Uint(state as u64)),
            (13, bytes(&self.slip)),
        ];
        if let Some(c) = &self.conversation {
            fields.push((4, bytes(c)));
        }
        if let Some(n) = self.notice {
            fields.push((9, Uint(u64::from(n))));
        }
        if let Some(o) = &self.opens {
            fields.push((10, bytes(o)));
        }
        if let Some(o) = &self.owner {
            fields.push((11, bytes(o)));
        }
        if let Some(p) = &self.pending {
            fields.push((12, p.value()));
        }
        if let Some(c) = &self.confirmed {
            fields.push((14, bytes(c)));
        }
        pack(fields)
    }
    pub fn decode(raw: &[u8]) -> Result2<Self> {
        let mut f = Fields::decode(raw)?;
        let r = Self {
            request: f.fixed(1)?,
            version: count(&mut f, 2)?,
            channel: f.fixed(3)?,
            conversation: optional(&mut f, 4, fixed_id)?,
            message: f.fixed(5)?,
            bot: f.fixed(6)?,
            asker: f.fixed(7)?,
            state: STATES
                .get(usize::try_from(f.uint(8)?).map_err(|_| Invalid)?)
                .ok_or(Invalid)?
                .0,
            notice: optional(&mut f, 9, |v| match v {
                Uint(n) if (n as usize) < NOTICES.len() => Ok(n as u8),
                _ => Err(Invalid),
            })?,
            opens: optional(&mut f, 10, fixed_id)?,
            owner: optional(&mut f, 11, fixed_id)?,
            pending: optional(&mut f, 12, Pending::from_value)?,
            slip: f.bytes(13)?,
            confirmed: optional(&mut f, 14, |v| match v {
                Bytes(b) if !b.is_empty() => Ok(b),
                _ => Err(Invalid),
            })?,
        };
        f.finish()?;
        // A notice only with the notice state; a pending confirmation only
        // with a confirm notice.
        ensure((r.state == State::Notice) == r.notice.is_some())?;
        ensure(
            r.pending.is_none()
                || matches!(r.notice, Some(CONFIRM_PASSING_ON) | Some(CONFIRM_ACTION)),
        )?;
        Ok(r)
    }
    fn terminal(&self) -> bool {
        matches!(self.state, State::Done | State::Cancelled)
    }
    fn awaiting_yes(&self) -> bool {
        self.pending.is_some() && self.confirmed.is_none()
    }
}

/// The latest record of every request, oldest request first.
pub fn latest(records: Vec<Record>) -> Vec<Record> {
    let mut out: Vec<Record> = Vec::new();
    for r in records {
        match out.iter_mut().find(|o| o.request == r.request) {
            Some(o) if r.version > o.version => *o = r,
            Some(_) => {}
            None => out.push(r),
        }
    }
    out
}

fn hex_id(id: &Id) -> String {
    hex::encode(id)
}

fn parse_id(s: &str) -> Result<Id> {
    let raw = hex::decode(s).map_err(|_| INVALID)?;
    raw.try_into().map_err(|_| INVALID)
}

fn parse_hash(s: &str) -> Result<Hash> {
    let raw = hex::decode(s).map_err(|_| INVALID)?;
    raw.try_into().map_err(|_| INVALID)
}

fn datum(d: &Datum) -> String {
    match d {
        Datum::Time(t) => t.to_string(),
        Datum::Number(n) => n.to_string(),
        Datum::State(s) => s.to_string(),
        Datum::Id(id) => hex_id(id),
    }
}

/// `GroupRequest`. `names`: member ID → shown name, for receivers.
pub fn request_json(group: &str, r: &Record, me: Id, names: &dyn Fn(Id) -> Option<String>) -> Json {
    let state = STATES
        .iter()
        .find(|(s, _)| *s == r.state)
        .map_or("notice", |(_, n)| n);
    let mut can: Vec<&str> = Vec::new();
    if !r.terminal() && r.asker == me {
        can.push("cancel");
    }
    if r.awaiting_yes() {
        can.push("confirm");
    }
    if r.notice == Some(2) && r.opens.is_some() {
        can.push("open_place");
    }
    let mut out = json!({
        "groupId": group,
        "channelId": hex_id(&r.channel),
        "requestId": hex_id(&r.request),
        "version": r.version,
        "messageId": hex_id(&r.message),
        "botId": hex_id(&r.bot),
        "askerId": hex_id(&r.asker),
        "state": state,
        "can": can,
    });
    if let Some(c) = &r.conversation {
        out["conversationId"] = json!(hex_id(c));
    }
    if let Some(n) = r.notice {
        if let Some(line) = NOTICES.get(usize::from(n)) {
            out["notice"] = json!(line);
        }
    }
    if let Some(o) = &r.opens {
        out["opens"] = json!(hex_id(o));
    }
    if let Some(o) = &r.owner {
        out["owner"] = json!(hex_id(o));
    }
    if let (Some(p), true) = (&r.pending, r.awaiting_yes()) {
        let c = &p.confirmation;
        let input: Vec<Json> = p
            .input
            .0
            .iter()
            .map(|f| json!({"label": f.slot.to_string(), "value": datum(&f.datum)}))
            .collect();
        let receivers: Vec<Json> = c
            .receivers
            .iter()
            .map(|m| {
                json!({"memberId": hex_id(m), "name": names(*m).unwrap_or_default(),
                    "why": "bot_owner", "botId": hex_id(&c.bot)})
            })
            .collect();
        let mut confirm = json!({
            "digest": hex::encode(c.digest()),
            "ability": c.ability,
            "input": input,
            "receivers": receivers,
            "expires": c.expires,
            "as": if p.resource_owner { "resource_owner" } else { "asker" },
        });
        if let Some(to) = &p.to {
            confirm["toBotId"] = json!(hex_id(to));
        }
        out["confirm"] = confirm;
    }
    out
}

/// The one event, with no words.
pub fn changed(group: &str) -> Json {
    json!({"ev":"groups.changed","groupId":group,"reason":"permissions","what":"requests"})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ListInput {
    pub group_id: String,
    pub channel_id: Option<String>,
    pub conversation_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CancelInput {
    pub group_id: String,
    pub request_id: String,
    pub op_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ConfirmInput {
    pub group_id: String,
    pub request_id: String,
    pub op_id: String,
    pub digest: String,
    pub yes: bool,
}

pub type MineInput = CancelInput;

/// One change to append: the record, under `intent`, as an effect or not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub intent: Hash,
    pub record: Record,
    pub effect: bool,
}

fn op(s: &str) -> Result<&str> {
    if s.is_empty() || s.len() > 128 || s.chars().any(char::is_control) {
        return Err(INVALID);
    }
    Ok(s)
}

fn find<'a>(records: &'a [Record], request: Id) -> Result<&'a Record> {
    records
        .iter()
        .find(|r| r.request == request)
        .ok_or(crate::DENIED)
}

/// `groups.requests.list`: requests in a channel or conversation, as they stand.
pub fn plan_list(records: Vec<Record>, input: &ListInput) -> Result<Vec<Record>> {
    let channel = input.channel_id.as_deref().map(parse_id).transpose()?;
    let conversation = input.conversation_id.as_deref().map(parse_id).transpose()?;
    Ok(latest(records)
        .into_iter()
        .filter(|r| channel.is_none_or(|c| c == r.channel))
        .filter(|r| conversation.is_none_or(|c| Some(c) == r.conversation))
        .collect())
}

/// `groups.requests.cancel`: only the asker, and only before it is over.
pub fn plan_cancel(group: Id, records: Vec<Record>, me: Id, input: &CancelInput) -> Result<Change> {
    let request = parse_id(&input.request_id)?;
    let records = latest(records);
    let r = find(&records, request)?;
    if r.asker != me || r.terminal() {
        return Err(crate::DENIED);
    }
    let mut next = r.clone();
    next.version += 1;
    next.state = State::Cancelled;
    next.notice = None;
    next.pending = None;
    Ok(Change {
        intent: requests::intent(group, request, "cancel", op(&input.op_id)?),
        record: next,
        effect: false,
    })
}

/// `groups.requests.confirm`: the yes or no to the exact confirmation shown.
/// `sign` signs the confirmation with this device, only on a yes.
pub fn plan_confirm(
    group: Id,
    records: Vec<Record>,
    me: Id,
    input: &ConfirmInput,
    now: u64,
    sign: &mut dyn FnMut(&Confirmation) -> Result<Vec<u8>>,
) -> Result<Change> {
    let request = parse_id(&input.request_id)?;
    let digest = parse_hash(&input.digest)?;
    let records = latest(records);
    let r = find(&records, request)?;
    let Some(p) = r.pending.as_ref().filter(|_| r.awaiting_yes()) else {
        return Err(VOID);
    };
    let c = &p.confirmation;
    // Only the asker answers as the asker; the confirmation names this
    // Group and request; the digest is the one shown.
    if (!p.resource_owner && r.asker != me) || c.group != group || c.request != request {
        return Err(crate::DENIED);
    }
    if c.digest() != digest {
        return Err(VOID);
    }
    if now >= c.expires {
        return Err(EXPIRED);
    }
    let mut next = r.clone();
    next.version += 1;
    let op = op(&input.op_id)?;
    if input.yes {
        next.confirmed = Some(sign(c)?);
        next.state = State::Working;
        next.notice = None;
    } else {
        next.pending = None;
        next.state = State::Notice;
        next.notice = Some(0);
    }
    Ok(Change {
        intent: requests::intent(group, request, if input.yes { "yes" } else { "no" }, op),
        record: next,
        // A yes gives authority: stored only with the keeper's receipt.
        effect: input.yes,
    })
}

/// `groups.requests.mine`: a new request in this person's own name for the
/// exact action shown. Its ID depends only on the opId, so a retry is the
/// same request. `sign_slip` signs the new slip with this device.
pub fn plan_mine(
    group: Id,
    records: Vec<Record>,
    me: Id,
    input: &MineInput,
    now: u64,
    sign_slip: &mut dyn FnMut(&requests::Slip) -> Result<Vec<u8>>,
) -> Result<Change> {
    let from = parse_id(&input.request_id)?;
    let op = op(&input.op_id)?;
    let records = latest(records);
    let r = find(&records, from)?;
    if r.notice.is_none() || r.terminal() {
        return Err(crate::DENIED);
    }
    let digest = requests::intent(group, from, "mine-id", op);
    let mut request = [0; 16];
    request.copy_from_slice(&digest[..16]);
    let slip = requests::Slip {
        group,
        request,
        asker: me,
        bot: r.bot,
        place: r.conversation.unwrap_or(r.channel),
        question: r.message,
        at: now,
    };
    let record = Record {
        request,
        version: 1,
        channel: r.channel,
        conversation: r.conversation,
        message: r.message,
        bot: r.bot,
        asker: me,
        state: State::Waiting,
        notice: None,
        opens: None,
        owner: r.owner,
        pending: None,
        slip: sign_slip(&slip)?,
        confirmed: None,
    };
    Ok(Change {
        intent: requests::intent(group, from, "mine", op),
        record,
        effect: false,
    })
}

/// What an append in the owner stream came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Stored (or stored before under this intent).
    Recorded,
    /// The keeper did not confirm an effect: nothing stored.
    Unconfirmed,
    /// The stream could not be read or written.
    Unavailable,
}

/// The owner stream for this person in one Group, sealed to their devices.
#[allow(async_fn_in_trait)]
pub trait Stream {
    /// This member and the Group's ID.
    async fn me(&mut self, group: &str) -> Result<(Id, Id)>;
    /// Every record of [`STREAM`], opened and checked against its chain.
    async fn records(&mut self, group: &str) -> Result<Vec<Record>>;
    /// Seal and append under `intent` at the current head, loading and
    /// retrying on `stale`.
    async fn append(&mut self, group: &str, change: &Change) -> Outcome;
    async fn sign_confirmation(&mut self, group: &str, c: &Confirmation) -> Result<Vec<u8>>;
    async fn sign_slip(&mut self, group: &str, s: &requests::Slip) -> Result<Vec<u8>>;
    fn name(&self, member: Id) -> Option<String>;
    /// To this person's own windows only.
    fn emit(&mut self, event: Json);
}

fn bounded(records: Vec<Record>) -> Result<Vec<Record>> {
    if records.len() > MAX_RECORDS {
        return Err(crate::Failure("limit"));
    }
    Ok(records)
}

async fn commit<S: Stream>(s: &mut S, group: &str, change: Change) -> Result<Json> {
    match s.append(group, &change).await {
        Outcome::Recorded => {
            s.emit(changed(group));
            Ok(json!({}))
        }
        Outcome::Unconfirmed => Err(NOT_CONFIRMED),
        Outcome::Unavailable => Err(CANNOT_CHECK),
    }
}

pub async fn list<S: Stream>(s: &mut S, input: &str) -> Result<Json> {
    let input: ListInput = crate::object(input)?;
    let (me, _) = s.me(&input.group_id).await?;
    let records = bounded(s.records(&input.group_id).await?)?;
    let list = plan_list(records, &input)?;
    let requests: Vec<Json> = list
        .iter()
        .map(|r| request_json(&input.group_id, r, me, &|m| s.name(m)))
        .collect();
    Ok(json!({ "requests": requests }))
}

pub async fn cancel<S: Stream>(s: &mut S, input: &str) -> Result<Json> {
    let input: CancelInput = crate::object(input)?;
    let (me, group) = s.me(&input.group_id).await?;
    let records = bounded(s.records(&input.group_id).await?)?;
    let change = plan_cancel(group, records, me, &input)?;
    commit(s, &input.group_id, change).await
}

pub async fn confirm<S: Stream>(s: &mut S, input: &str, now: u64) -> Result<Json> {
    let input: ConfirmInput = crate::object(input)?;
    let (me, group) = s.me(&input.group_id).await?;
    let records = bounded(s.records(&input.group_id).await?)?;
    // Sign only after every check passed, and only on a yes.
    let mut wanted: Option<Confirmation> = None;
    let probe = plan_confirm(group, records, me, &input, now, &mut |c| {
        wanted = Some(c.clone());
        Ok(Vec::new())
    })?;
    let change = match wanted {
        Some(c) => {
            let signed = s.sign_confirmation(&input.group_id, &c).await?;
            let mut record = probe.record;
            record.confirmed = Some(signed);
            Change { record, ..probe }
        }
        None => probe,
    };
    commit(s, &input.group_id, change).await
}

pub async fn mine<S: Stream>(s: &mut S, input: &str, now: u64) -> Result<Json> {
    let input: MineInput = crate::object(input)?;
    let (me, group) = s.me(&input.group_id).await?;
    let records = bounded(s.records(&input.group_id).await?)?;
    let mut wanted: Option<requests::Slip> = None;
    let probe = plan_mine(group, records, me, &input, now, &mut |slip| {
        wanted = Some(slip.clone());
        Ok(Vec::new())
    })?;
    let slip = wanted.ok_or(INVALID)?;
    let mut record = probe.record;
    record.slip = s.sign_slip(&input.group_id, &slip).await?;
    commit(s, &input.group_id, Change { record, ..probe }).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use spaces_core::wire::requests::{resource, Field};

    const G: Id = [1; 16];
    const ME: Id = [2; 16];
    const R: Id = [3; 16];

    fn input() -> Values {
        Values(vec![Field {
            slot: 1,
            datum: Datum::Time(7),
        }])
    }

    fn pending(values: &Values, expires: u64) -> Pending {
        let res = resource("cal");
        Pending {
            confirmation: Confirmation {
                group: G,
                request: R,
                step: [4; 32],
                bot: [5; 16],
                ability: "free_busy".into(),
                resource: res,
                input: values.digest(G, R, "free_busy", &res),
                receivers: vec![ME],
                expires,
            },
            input: values.clone(),
            to: Some([5; 16]),
            resource_owner: false,
        }
    }

    fn record(version: u64) -> Record {
        Record {
            request: R,
            version,
            channel: [6; 16],
            conversation: None,
            message: [7; 16],
            bot: [8; 16],
            asker: ME,
            state: State::Notice,
            notice: Some(CONFIRM_PASSING_ON),
            opens: None,
            owner: None,
            pending: Some(pending(&input(), 100)),
            slip: vec![1],
            confirmed: None,
        }
    }

    fn confirm_input(digest: Hash, yes: bool) -> ConfirmInput {
        ConfirmInput {
            group_id: "g".into(),
            request_id: hex::encode(R),
            op_id: "op1".into(),
            digest: hex::encode(digest),
            yes,
        }
    }

    #[test]
    fn records_read_back_and_shown_values_match_the_digest() {
        let r = record(1);
        assert_eq!(Record::decode(&r.encode()).unwrap(), r);
        // Shown values that differ from the confirmed digest are refused.
        let mut lying = r.clone();
        lying.pending.as_mut().unwrap().input = Values(vec![]);
        assert!(Record::decode(&lying.encode()).is_err());
    }

    #[test]
    fn a_yes_is_an_effect_for_the_exact_digest_only() {
        let r = record(1);
        let digest = r.pending.as_ref().unwrap().confirmation.digest();
        let mut signed = 0;
        let mut sign = |_: &Confirmation| -> Result<Vec<u8>> {
            signed += 1;
            Ok(vec![9])
        };
        let yes = plan_confirm(
            G,
            vec![r.clone()],
            ME,
            &confirm_input(digest, true),
            50,
            &mut sign,
        )
        .unwrap();
        assert!(yes.effect);
        assert_eq!(yes.record.confirmed, Some(vec![9]));
        assert_eq!(yes.record.version, 2);
        // A confirmation for a different input is void.
        let other = pending(
            &Values(vec![Field {
                slot: 1,
                datum: Datum::Time(8),
            }]),
            100,
        )
        .confirmation
        .digest();
        assert_eq!(
            plan_confirm(
                G,
                vec![r.clone()],
                ME,
                &confirm_input(other, true),
                50,
                &mut sign
            ),
            Err(VOID)
        );
        // Expired, or someone else's request.
        assert_eq!(
            plan_confirm(
                G,
                vec![r.clone()],
                ME,
                &confirm_input(digest, true),
                100,
                &mut sign
            ),
            Err(EXPIRED)
        );
        assert_eq!(
            plan_confirm(
                G,
                vec![r.clone()],
                [9; 16],
                &confirm_input(digest, true),
                50,
                &mut sign
            ),
            Err(crate::DENIED)
        );
        assert_eq!(signed, 1);
        // A no is not an effect and signs nothing.
        let no = plan_confirm(
            G,
            vec![r],
            ME,
            &confirm_input(digest, false),
            50,
            &mut |_| panic!("a no signs nothing"),
        )
        .unwrap();
        assert!(!no.effect);
        assert_eq!(no.record.notice, Some(0));
    }

    #[test]
    fn a_confirmed_request_cannot_be_confirmed_again() {
        let mut r = record(2);
        r.confirmed = Some(vec![9]);
        r.state = State::Notice;
        let digest = r.pending.as_ref().unwrap().confirmation.digest();
        assert_eq!(
            plan_confirm(
                G,
                vec![record(1), r],
                ME,
                &confirm_input(digest, true),
                50,
                &mut |_| { Ok(vec![]) }
            ),
            Err(VOID)
        );
    }

    #[test]
    fn cancel_and_list_use_the_latest_record() {
        let mut done = record(3);
        done.state = State::Done;
        done.notice = None;
        done.pending = None;
        let input = CancelInput {
            group_id: "g".into(),
            request_id: hex::encode(R),
            op_id: "op".into(),
        };
        assert_eq!(
            plan_cancel(G, vec![record(1), done.clone()], ME, &input),
            Err(crate::DENIED)
        );
        let c = plan_cancel(G, vec![record(1)], ME, &input).unwrap();
        assert_eq!(c.record.state, State::Cancelled);
        assert!(!c.effect);
        // The same opId is the same intent.
        assert_eq!(
            plan_cancel(G, vec![record(1)], ME, &input).unwrap().intent,
            c.intent
        );
        let listed = plan_list(
            vec![record(1), done],
            &ListInput {
                group_id: "g".into(),
                channel_id: Some(hex::encode([6; 16])),
                conversation_id: None,
            },
        )
        .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].version, 3);
        let json = request_json("g", &listed[0], ME, &|_| None);
        assert_eq!(json["state"], "done");
        assert!(json.get("confirm").is_none());
        assert_eq!(changed("g")["what"], "requests");
    }
}
