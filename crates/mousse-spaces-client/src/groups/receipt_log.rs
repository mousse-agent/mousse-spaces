//! What a bot did, as content-free receipts (desktop `AbilityReceipt`,
//! `GroupReceiptLine`, mousse #4325 "A receipt for restricted work").
//!
//! - **Writer**, `groups.owner.receipt` (desktop only): the trusted runtime
//!   on the bot owner's computer records one receipt per restricted read,
//!   action or refusal. Each is one sealed entry in the owner's own stream
//!   [`STREAM`], signed by this device's enrolled seal key and sealed to
//!   the owner's devices. A receipt grants nothing, so it is not an effect
//!   entry and needs no server receipt. Its intent is the Group, request
//!   and step: the same receipt again replays, and another outcome for the
//!   same step is `id_conflict` (it needs reconciliation, never a second
//!   row). No message, draft, tool input or output, title or account label
//!   has a field to go in.
//! - **Read**, `groups.receipts.list`: the bot's owner reads their own
//!   stream. They get only the public lines, newest first, at most
//!   [`PAGE`]. A cursor is bound to the reader, the Group, the bot and this
//!   process, so a restart needs a fresh first page.
//! - **Full**: either owner-stream cap (4,096 per stream, 16,384 per owner)
//!   is `limit`, and the runtime must then deny new protected work
//!   (#4325 "Durability").
//!
//! Not here, flagged for decisions:
//! - The Group owner's office copy. An owner stream has one reader and one
//!   writer, so a runner can't write into the Group owner's stream. The
//!   Group owner gets `not_available` unless they own the bot.
//! - Expiry. Rows older than 90 days by this device's clock are not shown.
//!   They are not erased (an owner stream can't be), and without trusted
//!   time the clock is this device's own.
//! - A receipt is written with up to [`READERS`] readers and [`BOTS`] bot
//!   IDs; more is `limit`. Older devices refuse more, so the write caps stay
//!   until every device of this owner announces `receipts-uncapped`
//!   (`abilities`, 8.1a), and then a receipt is bounded only by the owner
//!   entry size. Reading accepts any number of either.
use super::policy::{PlaceKind, PolicyState};
use super::requests::Appended;
use crate::{Failure, Result, INVALID};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spaces_core::wire::Hash;
use std::sync::OnceLock;

pub(crate) const STREAM: &str = "receipts";
const INTENT: &[u8] = b"mousse-groups-receipt-v0";
const KIND: &str = "receipt";
pub(crate) const PAGE: usize = 50;
pub(crate) const READERS: usize = 256;
pub(crate) const BOTS: usize = 3;
const LIFETIME: u64 = 90 * 86_400_000;

const ID_CONFLICT: Failure = Failure("id_conflict");
const CANNOT_CHECK: Failure = Failure("cannot_check");
const NOT_AVAILABLE: Failure = Failure("not_available");
const LIMIT: Failure = Failure("limit");

const ABILITIES: [&str; 8] = [
    "answer",
    "free_busy",
    "calendar_details",
    "create_event",
    "files",
    "project_status",
    "deploy",
    "private_answers",
];
const RESULTS: [&str; 5] = ["read", "done", "refused", "unknown", "sent_with_ok"];

/// One receipt as the runtime gives it and as it is sealed.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Receipt {
    pub group_id: String,
    pub request_id: String,
    pub step: String,
    /// The asker's stay at the time, and their public member ID.
    pub asker: String,
    pub asker_id: String,
    pub bot_ids: Vec<String>,
    pub ability: String,
    pub result: String,
    pub audience_version: u64,
    pub rights_version: String,
    pub source_version: String,
    pub place: String,
    pub readers: Vec<String>,
    pub visibility: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Row {
    pub kind: String,
    pub version: u8,
    /// This device's clock when it was recorded.
    pub at: u64,
    pub receipt: Receipt,
}

fn hex32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn token(s: &str) -> bool {
    (1..=256).contains(&s.len()) && !s.trim().is_empty()
}

/// Exactly the receipt shapes the desktop reader accepts, and nothing else.
/// Any number of readers and bot IDs: the write caps are [`within_old_caps`].
fn valid(r: &Receipt) -> Result<()> {
    let unique = |v: &[String]| {
        let mut s = v.to_vec();
        s.sort();
        s.dedup();
        s.len() == v.len()
    };
    let ok = [
        &r.group_id,
        &r.request_id,
        &r.step,
        &r.asker,
        &r.rights_version,
        &r.source_version,
        &r.place,
    ]
    .iter()
    .all(|s| token(s))
        && hex32(&r.asker_id)
        && !r.bot_ids.is_empty()
        && r.bot_ids.iter().all(|b| hex32(b))
        && unique(&r.bot_ids)
        && ABILITIES.contains(&r.ability.as_str())
        && RESULTS.contains(&r.result.as_str())
        && (r.result != "sent_with_ok" || r.ability == "private_answers")
        && r.audience_version < (1 << 53)
        && matches!(r.visibility.as_str(), "conversation" | "owner_only")
        && r.readers.iter().all(|s| token(s))
        && unique(&r.readers)
        && (r.visibility != "conversation" || r.readers.contains(&r.asker));
    if !ok {
        return Err(INVALID);
    }
    Ok(())
}

/// Whether a receipt passes the caps older devices read: at most
/// [`READERS`] readers and [`BOTS`] bot IDs.
fn within_old_caps(r: &Receipt) -> bool {
    r.readers.len() <= READERS && r.bot_ids.len() <= BOTS
}

pub(crate) fn intent(group: &str, request: &str, step: &str) -> Hash {
    let mut h = Sha256::new().chain_update(INTENT);
    for part in [group, request, step] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    h.finalize().into()
}

#[allow(async_fn_in_trait)]
pub(crate) trait Ports {
    /// Every committed row of [`STREAM`], oldest first, with its position,
    /// handed to `f` as it is read; the head once all of it was checked.
    async fn fold(&mut self, f: &mut (dyn FnMut(u64, Row) -> Result<()> + Send)) -> Result<Hash>;
    async fn find(&mut self, intent: &Hash) -> Result<Option<Row>>;
    async fn append(&mut self, expected: &Hash, intent: &Hash, row: &Row) -> Appended;
    /// Whether this profile runs `bot` in this Group.
    fn runs(&self, bot: &str) -> Result<bool>;
    /// The verified current policy state for this reader, or `cannot_check`.
    async fn current(&mut self) -> Result<PolicyState>;
    fn now(&self) -> Result<u64>;
    /// Whether every device of this owner announces `receipts-uncapped`.
    async fn uncapped(&mut self) -> bool;
}

/// `groups.owner.receipt`: record one receipt. Answers `{}`.
pub(crate) async fn record<P: Ports>(p: &mut P, input: &str) -> Result<Value> {
    let r: Receipt = crate::object(input)?;
    valid(&r)?;
    // Only a bot this profile runs leaves a receipt in its owner's stream.
    if !r.bot_ids.iter().any(|b| p.runs(b).unwrap_or(false)) {
        return Err(NOT_AVAILABLE);
    }
    // Past the old caps only when every device of this owner reads it.
    if !within_old_caps(&r) && !p.uncapped().await {
        return Err(LIMIT);
    }
    let key = intent(&r.group_id, &r.request_id, &r.step);
    let want = r.clone();
    let same = |row: &Row| row.receipt == want;
    if let Some(row) = p.find(&key).await? {
        return if same(&row) {
            Ok(json!({}))
        } else {
            Err(ID_CONFLICT)
        };
    }
    let row = Row {
        kind: KIND.into(),
        version: 0,
        at: p.now()?,
        receipt: r,
    };
    for _ in 0..3 {
        let head = p.fold(&mut |_, _| Ok(())).await?;
        match p.append(&head, &key, &row).await {
            Appended::Recorded => return Ok(json!({})),
            Appended::Stale => continue,
            Appended::Conflict => {
                return match p.find(&key).await? {
                    Some(first) if same(&first) => Ok(json!({})),
                    Some(_) => Err(ID_CONFLICT),
                    None => Err(CANNOT_CHECK),
                }
            }
            Appended::Limit => return Err(LIMIT),
            Appended::Unconfirmed | Appended::Unknown => return Err(CANNOT_CHECK),
        }
    }
    Err(CANNOT_CHECK)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ListInput {
    group_id: String,
    bot_id: String,
    #[serde(default)]
    cursor: Option<String>,
}

/// Whether `viewer` reads place `place` now. The full audience also counts
/// every bot's operators, which native state doesn't know; but it always
/// contains the place's people, the Group owner and each bot's owner, so
/// finding the viewer among those proves they read it. Anyone else, or a
/// place that's gone, is not shown.
fn reads_now(state: &PolicyState, place: &str, viewer: &str) -> bool {
    let Some(p) = state.places.iter().find(|p| p.id == place) else {
        return false;
    };
    let member = state.members.iter().find(|m| m.stay == viewer);
    let Some(member) = member else {
        return false;
    };
    let people = match p.kind {
        PlaceKind::Open => member.guest != Some(true),
        PlaceKind::Channel | PlaceKind::Private => p.members.iter().any(|m| m == viewer),
    };
    people
        || state.group_owner == viewer
        || p.bots.iter().any(|b| {
            state
                .bots
                .iter()
                .any(|x| &x.id == b && x.owner.as_deref() == Some(viewer))
        })
}

/// Changes on every start of this process, so an old cursor is refused.
fn process() -> &'static [u8; 16] {
    static EPOCH: OnceLock<[u8; 16]> = OnceLock::new();
    EPOCH.get_or_init(|| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let mut h = Sha256::new()
            .chain_update(b"mousse receipts process v0")
            .chain_update(nanos.to_be_bytes())
            .chain_update(std::process::id().to_be_bytes());
        h.update(format!("{:p}", &nanos).as_bytes());
        h.finalize()[..16].try_into().unwrap_or_default()
    })
}

fn cursor(binding: &[u8; 32], seq: u64) -> String {
    let mac = Sha256::new()
        .chain_update(binding)
        .chain_update(seq.to_be_bytes())
        .finalize();
    format!("{seq:016x}{}", hex::encode(&mac[..16]))
}

/// `groups.receipts.list` for the reader whose member ID is `me`. `owner`
/// is the bot's owner by the Group's directory; anyone else is
/// `not_available`.
pub(crate) async fn list<P: Ports>(
    p: &mut P,
    me: &str,
    owner: Option<&str>,
    input: &str,
) -> Result<Value> {
    let i: ListInput = crate::object(input)?;
    if !token(&i.group_id) || !hex32(&i.bot_id) {
        return Err(INVALID);
    }
    if owner != Some(me) || !p.runs(&i.bot_id)? {
        return Err(NOT_AVAILABLE);
    }
    let binding: [u8; 32] = Sha256::new()
        .chain_update(b"mousse receipts cursor v0")
        .chain_update(i.group_id.as_bytes())
        .chain_update([0])
        .chain_update(me.as_bytes())
        .chain_update([0])
        .chain_update(i.bot_id.as_bytes())
        .chain_update(process())
        .finalize()
        .into();
    let before = match &i.cursor {
        None => u64::MAX,
        Some(c) => {
            let seq = c
                .get(..16)
                .and_then(|s| u64::from_str_radix(s, 16).ok())
                .ok_or(NOT_AVAILABLE)?;
            if *c != cursor(&binding, seq) {
                return Err(NOT_AVAILABLE);
            }
            seq
        }
    };
    let now = p.now()?;
    let state = p.current().await?;
    // Still the bot's owner, in the verified state too.
    let owned = state
        .bots
        .iter()
        .any(|b| b.id == i.bot_id && b.owner.as_deref() == Some(me));
    if !state.current || !owned {
        return Err(NOT_AVAILABLE);
    }
    // Read oldest first as the stream is folded, keeping only the newest
    // page and one more matching row: never the whole log. A row this
    // reader would have reached newest first (anything newer than the row
    // after the page) is checked as before.
    let mut kept: std::collections::VecDeque<(u64, Row)> = std::collections::VecDeque::new();
    let mut bad: Option<u64> = None;
    let mut previous = 0u64;
    let mut order = true;
    let mut shown = |seq: u64, row: Row| -> Result<()> {
        if seq <= previous {
            order = false;
        }
        previous = seq;
        if row.kind != KIND
            || row.version != 0
            || row.receipt.group_id != i.group_id
            || valid(&row.receipt).is_err()
        {
            bad = Some(seq);
            return Ok(());
        }
        if seq >= before
            || !row.receipt.bot_ids.contains(&i.bot_id)
            || row.at > now
            || row.at + LIFETIME <= now
            // In the original audience, and still reading the place now.
            || !row.receipt.readers.iter().any(|r| r == me)
            || !reads_now(&state, &row.receipt.place, me)
        {
            return Ok(());
        }
        kept.push_back((seq, row));
        if kept.len() > PAGE + 1 {
            kept.pop_front();
        }
        Ok(())
    };
    p.fold(&mut shown).await?;
    let more = kept.len() > PAGE;
    // The newest-first read stopped at the row after the page.
    let reached = if more {
        kept.front().map_or(0, |(s, _)| *s)
    } else {
        0
    };
    if !order || bad.is_some_and(|b| b > reached || !more) {
        return Err(CANNOT_CHECK);
    }
    if more {
        kept.pop_front();
    }
    let mut lines = Vec::with_capacity(kept.len());
    for (seq, row) in kept.iter().rev() {
        let r = &row.receipt;
        let id = Sha256::new()
            .chain_update(b"mousse receipt line v0")
            .chain_update(binding)
            .chain_update(seq.to_be_bytes())
            .finalize();
        lines.push(
            json!({"id": hex::encode(&id[..16]), "at": row.at, "askerId": r.asker_id,
            "botIds": r.bot_ids, "ability": r.ability, "result": r.result}),
        );
    }
    match (more, kept.front()) {
        (true, Some((last, _))) => Ok(json!({"receipts": lines, "next": cursor(&binding, *last)})),
        _ => Ok(json!({ "receipts": lines })),
    }
}

/// Which verified authority this Group's genesis names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verified {
    Local,
    Keepers,
}

/// The Group's verified authority now: a stored genesis for this Group,
/// its owner unchanged, naming Local or Keepers. Anything else is `None`.
pub(crate) async fn authority(
    client: &mut spaces_client::Client<'_, crate::profile::Binding>,
) -> Option<Verified> {
    use spaces_core::wire::genesis::Authority;
    match client.genesis_status().await {
        Ok(Some(g)) if super::authority::owner_verified(&g) => match g.record.authority() {
            Authority::Local => Some(Verified::Local),
            Authority::Keepers(_) => Some(Verified::Keepers),
            Authority::Unspecified => None,
        },
        _ => None,
    }
}

// ——— The native ports ———

pub(crate) struct Native<'p> {
    pub profile: &'p mut crate::Profile,
    pub handle: String,
}

macro_rules! with_io {
    ($n:expr, $io:ident => $body:expr) => {{
        let seal = super::private::seal_key(&$n.profile.db, &$n.handle)?;
        let mut client = super::connect(&$n.profile.groups, &$n.handle).await?;
        if !client.supports_private() {
            return Err(CANNOT_CHECK);
        }
        let place = super::owner_ops::general(&mut client).await?;
        let authority = super::authority::Authority::of_session(&mut client).await;
        let mut $io = super::owner_stream::OwnerIo::new(
            &mut client,
            $n.handle.clone(),
            seal,
            place,
            authority,
        );
        $body
    }};
}

fn decode(plain: &[u8]) -> Result<Row> {
    serde_json::from_slice(plain).map_err(|_| CANNOT_CHECK)
}

impl Ports for Native<'_> {
    async fn fold(&mut self, f: &mut (dyn FnMut(u64, Row) -> Result<()> + Send)) -> Result<Hash> {
        let stream = spaces_core::wire::owner::named_stream(self.group()?, STREAM);
        Ok(with_io!(self, io => io.fold_stream(stream, |seq, p| f(seq, decode(&p)?)).await?))
    }
    async fn find(&mut self, intent: &Hash) -> Result<Option<Row>> {
        let found = with_io!(self, io => io.find(intent).await?);
        found.as_deref().map(decode).transpose()
    }
    async fn append(&mut self, expected: &Hash, intent: &Hash, row: &Row) -> Appended {
        let Ok(plain) = serde_json::to_vec(row) else {
            return Appended::Unknown;
        };
        // Through a method, not an async block: a block would capture
        // `self.profile.db` by shared reference and stop being Send.
        self.write_plain(expected, intent, &plain)
            .await
            .unwrap_or(Appended::Unknown)
    }
    fn runs(&self, bot: &str) -> Result<bool> {
        super::tools::runs_bot(&self.profile.db, &self.handle, &super::fixed::<16>(bot)?)
    }
    fn now(&self) -> Result<u64> {
        Ok(spaces_client::now()?)
    }
    async fn current(&mut self) -> Result<PolicyState> {
        let now = spaces_client::now()?;
        let mut source = super::policy_local::GroupSource {
            profile: &mut *self.profile,
            now,
            found: None,
        };
        Ok(super::policy::state(&mut source, &self.handle).await?.0)
    }
    async fn uncapped(&mut self) -> bool {
        // Any doubt (no seal key, no connection, a stream that can't be
        // read) keeps the old caps.
        let ability = super::abilities::RECEIPTS_UNCAPPED;
        super::abilities::uncapped_in(&mut *self.profile, &self.handle, ability).await
    }
}

impl Native<'_> {
    async fn write_plain(
        &mut self,
        expected: &Hash,
        intent: &Hash,
        plain: &[u8],
    ) -> Result<Appended> {
        Ok(with_io!(self, io => io.write(STREAM, expected, intent, plain, false).await))
    }

    /// The Group ID behind this handle, as the owner stream names it.
    fn group(&self) -> Result<spaces_core::Id> {
        self.profile
            .groups
            .iter()
            .find(|g| g.handle == self.handle)
            .map(|g| g.group)
            .ok_or(crate::DENIED)
    }
}

fn handle_of(input: &str) -> Result<String> {
    let raw: Value = serde_json::from_str(input).map_err(|_| INVALID)?;
    Ok(raw["groupId"].as_str().ok_or(INVALID)?.to_owned())
}

/// `groups.owner.receipt` on this device.
pub(crate) async fn run_record(profile: &mut crate::Profile, input: &str) -> Result<Value> {
    let handle = handle_of(input)?;
    record(&mut Native { profile, handle }, input).await
}

/// `groups.receipts.list` on this device.
pub(crate) async fn run_list(profile: &mut crate::Profile, input: &str) -> Result<Value> {
    let handle = handle_of(input)?;
    let raw: Value = serde_json::from_str(input).map_err(|_| INVALID)?;
    let bot = raw["botId"].as_str().ok_or(INVALID)?.to_owned();
    let (me, owner) = {
        let mut client = super::connect(&profile.groups, &handle).await?;
        let d = client.group_directory().await?;
        let id = super::fixed::<16>(&bot)?;
        let owner = d
            .bots
            .iter()
            .find(|b| b.id == id)
            .map(|b| hex::encode(b.owner_member_id));
        (hex::encode(d.my_member_id), owner)
    };
    list(
        &mut Native { profile, handle },
        &me,
        owner.as_deref(),
        input,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOT: &str = "b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0";
    const ME: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const KIM: &str = "cccccccccccccccccccccccccccccccc";
    const OWNER: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    const DAY: u64 = 86_400_000;

    #[derive(Default)]
    struct Fake {
        entries: Vec<(Hash, Vec<u8>)>,
        now: u64,
        refuse: Option<Appended>,
        lose: bool,
        not_mine: bool,
        policy: Option<PolicyState>,
        uncapped: bool,
    }

    fn policy() -> PolicyState {
        use super::super::policy::{Bot, Member, Place};
        let m = |s: &str| Member {
            member_id: s.into(),
            stay: s.into(),
            guest: None,
            admin: None,
        };
        PolicyState {
            current: true,
            group: "g".into(),
            group_owner: OWNER.into(),
            group_owner_term: Some(0),
            members: vec![m(ME), m(KIM), m(OWNER)],
            roles: vec![],
            places: vec![
                Place {
                    id: "p1".into(),
                    kind: PlaceKind::Channel,
                    version: 3,
                    members: vec![ME.into(), KIM.into()],
                    bots: vec![BOT.into()],
                },
                Place {
                    id: "dm".into(),
                    kind: PlaceKind::Private,
                    version: 1,
                    members: vec![KIM.into()],
                    bots: vec![],
                },
            ],
            bots: vec![Bot {
                id: BOT.into(),
                owner: Some(ME.into()),
                operators: None,
                paused: false,
            }],
            abilities: vec![],
            rights: vec![],
            rights_version: "1".into(),
            source_version: "1".into(),
            now: 1,
        }
    }

    fn head(n: usize) -> Hash {
        let mut h = [0u8; 32];
        h[..8].copy_from_slice(&(n as u64).to_be_bytes());
        h
    }

    impl Ports for Fake {
        async fn fold(
            &mut self,
            f: &mut (dyn FnMut(u64, Row) -> Result<()> + Send),
        ) -> Result<Hash> {
            for (i, (_, p)) in self.entries.iter().enumerate() {
                f(i as u64 + 1, serde_json::from_slice(p).unwrap())?;
            }
            Ok(head(self.entries.len()))
        }
        async fn find(&mut self, intent: &Hash) -> Result<Option<Row>> {
            Ok(self
                .entries
                .iter()
                .find(|(i, _)| i == intent)
                .map(|(_, p)| serde_json::from_slice(p).unwrap()))
        }
        async fn append(&mut self, expected: &Hash, intent: &Hash, row: &Row) -> Appended {
            if let Some(a) = self.refuse.take() {
                return a;
            }
            let plain = serde_json::to_vec(row).unwrap();
            if let Some((_, p)) = self.entries.iter().find(|(i, _)| i == intent) {
                return if *p == plain {
                    Appended::Recorded
                } else {
                    Appended::Conflict
                };
            }
            if *expected != head(self.entries.len()) {
                return Appended::Stale;
            }
            self.entries.push((*intent, plain));
            if std::mem::take(&mut self.lose) {
                return Appended::Unknown;
            }
            Appended::Recorded
        }
        fn runs(&self, bot: &str) -> Result<bool> {
            Ok(!self.not_mine && bot == BOT)
        }
        fn now(&self) -> Result<u64> {
            Ok(self.now)
        }
        async fn uncapped(&mut self) -> bool {
            self.uncapped
        }
        async fn current(&mut self) -> Result<PolicyState> {
            Ok(self.policy.clone().unwrap_or_else(policy))
        }
    }

    fn receipt(step: &str, result: &str) -> Value {
        json!({"groupId": "g", "requestId": "r1", "step": step, "asker": KIM, "askerId": KIM,
            "botIds": [BOT], "ability": "free_busy", "result": result, "audienceVersion": 3,
            "rightsVersion": "4:ab", "sourceVersion": "5", "place": "p1",
            "readers": [KIM, ME], "visibility": "conversation"})
    }

    fn page(f: &mut Fake, cursor: Option<&str>) -> Result<Value> {
        let mut i = json!({"groupId": "g", "botId": BOT});
        if let Some(c) = cursor {
            i["cursor"] = json!(c);
        }
        futures_lite(list(f, ME, Some(ME), &i.to_string()))
    }

    fn futures_lite<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[tokio::test]
    async fn a_receipt_is_kept_once_and_another_outcome_conflicts() {
        let mut f = Fake {
            now: 10 * DAY,
            ..Fake::default()
        };
        let r = receipt("s1", "read").to_string();
        assert_eq!(record(&mut f, &r).await, Ok(json!({})));
        assert_eq!(record(&mut f, &r).await, Ok(json!({})));
        assert_eq!(f.entries.len(), 1);
        let other = receipt("s1", "refused").to_string();
        assert_eq!(record(&mut f, &other).await, Err(ID_CONFLICT));
        assert_eq!(f.entries.len(), 1);
    }

    #[tokio::test]
    async fn content_fields_and_bad_shapes_are_refused() {
        let mut f = Fake::default();
        let mut with_text = receipt("s1", "read");
        with_text["text"] = json!("hello");
        let mut sent = receipt("s1", "sent_with_ok");
        sent["ability"] = json!("free_busy");
        let mut hidden_asker = receipt("s1", "read");
        hidden_asker["readers"] = json!([ME]);
        let mut many = receipt("s1", "read");
        many["botIds"] = json!([BOT, KIM, ME, "dddddddddddddddddddddddddddddddd"]);
        // Malformed bot IDs stay `invalid_request`, past the caps or not.
        let with_bots = |ids: Value| {
            let mut r = receipt("s1", "read");
            r["botIds"] = ids;
            r
        };
        let repeated = with_bots(json!([BOT, BOT]));
        let repeated_many = with_bots(json!([BOT, KIM, ME, BOT]));
        let short = with_bots(json!([BOT, "b0b0"]));
        let upper = with_bots(json!([BOT.to_uppercase()]));
        let none = with_bots(json!([]));
        for bad in [
            with_text,
            sent,
            hidden_asker,
            repeated,
            repeated_many,
            short,
            upper,
            none,
        ] {
            assert_eq!(
                record(&mut f, &bad.to_string()).await,
                Err(INVALID),
                "{bad}"
            );
        }
        // More than 3 bots before every device announces `receipts-uncapped`.
        assert_eq!(record(&mut f, &many.to_string()).await, Err(LIMIT));
        assert!(f.entries.is_empty());
    }

    #[tokio::test]
    async fn only_a_bot_this_profile_runs_records() {
        let mut f = Fake {
            not_mine: true,
            ..Fake::default()
        };
        assert_eq!(
            record(&mut f, &receipt("s1", "read").to_string()).await,
            Err(NOT_AVAILABLE)
        );
    }

    #[tokio::test]
    async fn a_full_stream_is_limit_and_a_lost_answer_replays() {
        let mut f = Fake {
            refuse: Some(Appended::Limit),
            ..Fake::default()
        };
        assert_eq!(
            record(&mut f, &receipt("s1", "read").to_string()).await,
            Err(LIMIT)
        );
        assert!(f.entries.is_empty());
        f.lose = true;
        assert_eq!(
            record(&mut f, &receipt("s1", "read").to_string()).await,
            Err(CANNOT_CHECK)
        );
        assert_eq!(
            record(&mut f, &receipt("s1", "read").to_string()).await,
            Ok(json!({}))
        );
        assert_eq!(f.entries.len(), 1);
        let mut wide = receipt("s2", "read");
        let readers: Vec<String> = (0..=READERS).map(|n| format!("{n:032x}")).collect();
        wide["readers"] = json!(readers);
        wide["visibility"] = json!("owner_only");
        assert_eq!(record(&mut f, &wide.to_string()).await, Err(LIMIT));
    }

    #[test]
    fn the_owner_pages_newest_first_and_cursors_bind() {
        let mut f = Fake {
            now: 100 * DAY,
            ..Fake::default()
        };
        for n in 0..(PAGE + 3) {
            f.now = 100 * DAY + n as u64;
            futures_lite(record(
                &mut f,
                &receipt(&format!("s{n}"), "done").to_string(),
            ))
            .unwrap();
        }
        let first = page(&mut f, None).unwrap();
        let lines = first["receipts"].as_array().unwrap();
        assert_eq!(lines.len(), PAGE);
        assert!(lines[0]["at"].as_u64() > lines[1]["at"].as_u64());
        assert_eq!(
            lines[0]
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>(),
            ["ability", "askerId", "at", "botIds", "id", "result"]
                .map(String::from)
                .into()
        );
        let next = first["next"].as_str().unwrap().to_owned();
        let second = page(&mut f, Some(&next)).unwrap();
        assert_eq!(second["receipts"].as_array().unwrap().len(), 3);
        assert!(second.get("next").is_none());
        // A forged cursor, or one for another bot, is refused.
        let mut forged = next.clone();
        forged.replace_range(16.., &"0".repeat(32));
        assert_eq!(page(&mut f, Some(&forged)), Err(NOT_AVAILABLE));
    }

    #[test]
    fn a_receipt_with_more_readers_than_this_device_writes_is_still_read() {
        let mut f = Fake {
            now: 10 * DAY,
            ..Fake::default()
        };
        // This device still writes at most 256 readers.
        let wide = |step: &str, n: usize, me: bool| {
            let mut r = receipt(step, "read");
            let mut readers: Vec<String> = (0..n).map(|n| format!("{n:032x}")).collect();
            if me {
                readers[0] = ME.into();
            }
            r["readers"] = json!(readers);
            r["visibility"] = json!("owner_only");
            r
        };
        let at_cap = wide("s1", READERS, true).to_string();
        assert_eq!(futures_lite(record(&mut f, &at_cap)), Ok(json!({})));
        let over = wide("s2", READERS + 1, true).to_string();
        assert_eq!(futures_lite(record(&mut f, &over)), Err(LIMIT));
        // A newer device wrote rows with 300 and 1,000 readers: both are read.
        for (step, n, me) in [("s3", 300, true), ("s4", 1_000, true), ("s5", 300, false)] {
            let row = json!({"kind": "receipt", "version": 0, "at": 10 * DAY,
                "receipt": wide(step, n, me)});
            let intent = intent("g", "r1", step);
            f.entries.push((intent, serde_json::to_vec(&row).unwrap()));
        }
        let read = page(&mut f, None).unwrap();
        let ids: Vec<&str> = read["receipts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["id"].as_str().unwrap())
            .collect();
        // Not among a wide row's readers: still not shown.
        assert_eq!(ids.len(), 3, "{read}");
    }

    /// `bots` bot IDs (this profile's first) and `readers` readers (the
    /// asker and this reader first).
    fn big(step: &str, bots: usize, readers: usize) -> Value {
        let mut r = receipt(step, "read");
        let mut ids = vec![BOT.to_owned()];
        ids.extend((1..bots).map(|n| format!("{n:032x}")));
        let mut people = vec![KIM.to_owned(), ME.to_owned()];
        people.extend((2..readers).map(|n| format!("{n:032x}")));
        r["botIds"] = json!(ids);
        r["readers"] = json!(people);
        r
    }

    #[test]
    fn past_the_old_caps_waits_for_every_device_and_commits_once() {
        let mut f = Fake {
            now: 10 * DAY,
            ..Fake::default()
        };
        let at_caps = big("s0", BOTS, READERS).to_string();
        assert_eq!(futures_lite(record(&mut f, &at_caps)), Ok(json!({})));
        // Until every device announces `receipts-uncapped`: `limit`, unwritten.
        for (step, bots, readers) in [("s1", BOTS + 1, 2), ("s2", 1, READERS + 1)] {
            let r = big(step, bots, readers).to_string();
            assert_eq!(futures_lite(record(&mut f, &r)), Err(LIMIT));
        }
        assert_eq!(f.entries.len(), 1);
        // Once they do, a stale head retries and the receipt goes in once.
        f.uncapped = true;
        f.refuse = Some(Appended::Stale);
        for (step, bots, readers) in [("s1", BOTS + 1, 2), ("s3", 40, 10 * READERS + 2)] {
            let r = big(step, bots, readers).to_string();
            assert_eq!(futures_lite(record(&mut f, &r)), Ok(json!({})));
            assert_eq!(futures_lite(record(&mut f, &r)), Ok(json!({})));
        }
        assert_eq!(f.entries.len(), 3);
        // A device withdraws it, or one is added without it: the next
        // receipt past the caps is `limit` again, and nothing is written.
        f.uncapped = false;
        let lost = big("s7", BOTS + 1, 2).to_string();
        assert_eq!(futures_lite(record(&mut f, &lost)), Err(LIMIT));
        assert_eq!(f.entries.len(), 3);
        f.uncapped = true;
        // Another outcome for the same step still conflicts.
        let mut other = big("s3", 40, 10 * READERS + 2);
        other["result"] = json!("done");
        assert_eq!(
            futures_lite(record(&mut f, &other.to_string())),
            Err(ID_CONFLICT)
        );
        // The ability grants no permission: a bot this profile doesn't run
        // is refused, and a receipt with no bot is invalid.
        f.not_mine = true;
        let r = big("s4", 40, 2).to_string();
        assert_eq!(futures_lite(record(&mut f, &r)), Err(NOT_AVAILABLE));
        f.not_mine = false;
        let mut none = big("s5", 1, 2);
        none["botIds"] = json!([]);
        assert_eq!(
            futures_lite(record(&mut f, &none.to_string())),
            Err(INVALID)
        );
        // A full owner stream is still `limit`.
        f.refuse = Some(Appended::Limit);
        let r = big("s6", 40, 2).to_string();
        assert_eq!(futures_lite(record(&mut f, &r)), Err(LIMIT));
        assert_eq!(f.entries.len(), 3);
        // The owner reads all three, wide rows included.
        let read = page(&mut f, None).unwrap();
        let lines = read["receipts"].as_array().unwrap();
        assert_eq!(lines.len(), 3, "{read}");
        assert_eq!(lines[0]["botIds"].as_array().unwrap().len(), 40);
        assert_eq!(lines[1]["botIds"].as_array().unwrap().len(), BOTS + 1);
    }

    #[test]
    fn a_long_log_pages_to_its_end_and_a_bad_row_fails_only_once_reached() {
        let mut f = Fake {
            now: 100 * DAY,
            ..Fake::default()
        };
        // A row no reader accepts, oldest in the log.
        let bad = json!({"kind": "other", "version": 0, "at": 100 * DAY,
            "receipt": receipt("s-bad", "read")});
        f.entries
            .push(([0xbb; 32], serde_json::to_vec(&bad).unwrap()));
        for n in 0..(3 * PAGE + 7) {
            f.now = 100 * DAY + n as u64;
            futures_lite(record(
                &mut f,
                &receipt(&format!("s{n}"), "done").to_string(),
            ))
            .unwrap();
        }
        let (mut seen, mut cursor) = (0, None::<String>);
        for _ in 0..3 {
            let got = page(&mut f, cursor.as_deref()).unwrap();
            seen += got["receipts"].as_array().unwrap().len();
            cursor = got["next"].as_str().map(str::to_owned);
        }
        assert_eq!(seen, 3 * PAGE);
        // The last page reaches the bad row: never a short answer.
        assert_eq!(page(&mut f, cursor.as_deref()), Err(CANNOT_CHECK));
    }

    #[test]
    fn nobody_but_the_bots_owner_reads_and_old_rows_are_gone() {
        let mut f = Fake {
            now: 10 * DAY,
            ..Fake::default()
        };
        futures_lite(record(&mut f, &receipt("s1", "read").to_string())).unwrap();
        let i = json!({"groupId": "g", "botId": BOT}).to_string();
        // The Group owner, an admin or the asker: not the bot's owner.
        assert_eq!(
            futures_lite(list(&mut f, ME, Some(KIM), &i)),
            Err(NOT_AVAILABLE)
        );
        assert_eq!(futures_lite(list(&mut f, ME, None, &i)), Err(NOT_AVAILABLE));
        // Day 100: older than 90 days, not shown.
        f.now = 100 * DAY + 1;
        assert_eq!(page(&mut f, None).unwrap()["receipts"], json!([]));
    }

    #[test]
    fn a_receipt_needs_the_reader_in_the_original_and_the_current_audience() {
        let mut f = Fake {
            now: 10 * DAY,
            ..Fake::default()
        };
        futures_lite(record(&mut f, &receipt("s1", "read").to_string())).unwrap();
        // Not among the original readers (owner-only rows still name them).
        let mut not_original = receipt("s2", "read");
        not_original["readers"] = json!([KIM]);
        futures_lite(record(&mut f, &not_original.to_string())).unwrap();
        // A private conversation the reader is not in now.
        let mut private = receipt("s3", "read");
        private["place"] = json!("dm");
        futures_lite(record(&mut f, &private.to_string())).unwrap();
        let lines = page(&mut f, None).unwrap()["receipts"]
            .as_array()
            .unwrap()
            .len();
        assert_eq!(lines, 1);
        // Removed from the channel since: the first one goes too.
        let mut moved = policy();
        moved.places[0].members.retain(|m| m != ME);
        moved.places[0].bots.clear();
        f.policy = Some(moved);
        assert_eq!(page(&mut f, None).unwrap()["receipts"], json!([]));
    }

    #[test]
    fn a_bot_that_changed_hands_or_unknown_state_shows_nothing() {
        let mut f = Fake {
            now: 10 * DAY,
            ..Fake::default()
        };
        futures_lite(record(&mut f, &receipt("s1", "read").to_string())).unwrap();
        let mut other = policy();
        other.bots[0].owner = Some(KIM.into());
        f.policy = Some(other);
        assert_eq!(page(&mut f, None), Err(NOT_AVAILABLE));
        let mut old = policy();
        old.current = false;
        f.policy = Some(old);
        assert_eq!(page(&mut f, None), Err(NOT_AVAILABLE));
    }
}
