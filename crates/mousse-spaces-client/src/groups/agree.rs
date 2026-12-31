//! `groups.rights.agree`: a personal bot owner's yes or no to one waiting
//! agreement (desktop `GroupPermissionCalls['groups.rights.agree']`,
//! answering `BotRights`). Semantics are `agreements.rs`; this keeps the
//! decisions.
//!
//! Storage: one sealed effect entry per decision in the owner's own stream
//! [`STREAM`] (`spaces_core::wire::owner`), signed by this device's
//! enrolled seal key and sealed to the owner's devices only. An effect
//! counts only with the server's receipt for exactly that entry: the
//! keeper's, or in local mode the server's local receipt. That check is
//! `OwnerIo::confirmed`; without a verifiable receipt nothing counts and
//! this answers `cannot_check`.
//!
//! - **Bound exactly.** The record keeps the agreement as it waited:
//!   person, role and join ID, or the Group owner's term, and the ability
//!   IDs. Its agreement ID is recomputed from them on every read.
//! - **Stale.** The decision is checked against the live state after every
//!   committed decision is applied: a moved rights version, a changed join
//!   or term, or an agreement already answered is `stale_revision`.
//! - **Once.** Each decision is appended at exactly the stream head it was
//!   read at, so of two decisions on one agreement (yes and no, or from two
//!   devices) only the first commits: the second rereads and finds it
//!   answered (`stale_revision`). A no is consumed the same way.
//! - **Retry.** The intent is the owner, Group, bot and opId. The same
//!   opId and input again returns the first result (a fresh view); other
//!   input under it is `id_conflict`.
//! - **Grant.** A yes for the `answer` ability of a role join makes sure the
//!   server's answer right lets that person ask, after the decision is
//!   committed. It is idempotent and a retry of the same opId finishes it.
//!   The server's right is enforcement only, never the confirmation.
//! - **Full.** A full stream is `limit`, and nothing is decided.
use super::agreements::{self, Decision, Settled};
use super::policy::PolicyState;
use super::requests::Appended;
use crate::{Failure, Result, INVALID};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use spaces_core::wire::Hash;

/// The owner stream decisions live in: `named_stream(group, STREAM)`.
pub(crate) const STREAM: &str = "agreements";
const INTENT: &[u8] = b"mousse-groups-agree-v0";
const KIND: &str = "agreement.decide";

const STALE: Failure = Failure("stale_revision");
const ID_CONFLICT: Failure = Failure("id_conflict");
const CANNOT_CHECK: Failure = Failure("cannot_check");
const LIMIT: Failure = Failure("limit");
/// Heads that moved under unrelated decisions before this one gives up.
const ATTEMPTS: usize = 3;

/// One decision, as sealed.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Record {
    pub kind: String,
    pub version: u8,
    pub group_id: String,
    pub op_id: String,
    /// `Decision::digest`, hex: what an identical retry must repeat.
    pub digest: String,
    pub expected_version: u64,
    pub agreement_id: String,
    pub settled: Settled,
}

/// The verified live state for one decision.
pub(crate) struct Live {
    /// With `group_owner_term` set; `None` there is refused.
    pub state: PolicyState,
    /// The owner's stay.
    pub owner: String,
    /// The bot's current rights version.
    pub version: u64,
}

#[allow(async_fn_in_trait)]
pub(crate) trait Ports {
    /// The verified current state, or `cannot_check`.
    async fn live(&mut self, group: &str, bot: &str) -> Result<Live>;
    /// Every committed decision in [`STREAM`], oldest first, and its head.
    async fn load(&mut self) -> Result<(Hash, Vec<Record>)>;
    /// The committed decision under `intent`, in any of the owner's streams.
    async fn find(&mut self, intent: &Hash) -> Result<Option<Record>>;
    /// Append one effect entry at exactly `expected`.
    async fn append(&mut self, expected: &Hash, intent: &Hash, record: &Record) -> Appended;
    /// After a committed yes: let the server enforce what it allows.
    async fn grant(&mut self, record: &Record) -> Result<()>;
    /// The bot's `BotRights` now, as `groups.rights.read` answers it.
    async fn view(&mut self, group: &str, bot: &str) -> Result<Value>;
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Input {
    group_id: String,
    op_id: String,
    expected_version: u64,
    bot_id: String,
    agreement_id: String,
    yes: bool,
}

fn id(s: &str) -> bool {
    (1..=256).contains(&s.len()) && !s.trim().is_empty()
}

/// The intent of one decision: scoped to the owner, Group and bot.
pub(crate) fn intent(group: &str, owner: &str, bot: &str, op: &str) -> Hash {
    let mut h = Sha256::new().chain_update(INTENT);
    for part in [group, owner, bot, op] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    h.finalize().into()
}

/// The committed records, each checked: this Group, this format, and an
/// agreement ID that matches what it names.
fn checked(group: &str, records: Vec<Record>) -> Result<Vec<Record>> {
    for r in &records {
        if r.kind != KIND
            || r.version != 0
            || r.group_id != group
            || r.settled.agreement_id(group)? != r.agreement_id
        {
            return Err(CANNOT_CHECK);
        }
    }
    Ok(records)
}

/// Every committed decision's `Settled`, for `agreements::settle`.
pub(crate) fn settled(group: &str, records: Vec<Record>) -> Result<Vec<Settled>> {
    Ok(checked(group, records)?
        .into_iter()
        .map(|r| r.settled)
        .collect())
}

async fn finish<P: Ports>(p: &mut P, r: Record, digest: &str, d: &Decision) -> Result<Value> {
    if r.digest != digest || r.group_id != d.group_id || r.settled.bot_id != d.bot_id {
        return Err(ID_CONFLICT);
    }
    let r = checked(&d.group_id, vec![r])?.remove(0);
    if r.settled.yes {
        p.grant(&r).await?;
    }
    p.view(&d.group_id, &d.bot_id).await
}

/// `groups.rights.agree` for the owner whose member ID is `me`.
pub(crate) async fn agree<P: Ports>(p: &mut P, me: &str, input: &str) -> Result<Value> {
    let i: Input = crate::object(input)?;
    if !super::commands::token(&i.op_id)
        || ![&i.group_id, &i.bot_id, &i.agreement_id]
            .iter()
            .all(|s| id(s))
        || i.expected_version > (1 << 53) - 1
    {
        return Err(INVALID);
    }
    let d = Decision {
        group_id: i.group_id.clone(),
        op_id: i.op_id.clone(),
        expected_version: i.expected_version,
        bot_id: i.bot_id.clone(),
        agreement_id: i.agreement_id.clone(),
        yes: i.yes,
    };
    let digest = hex::encode(d.digest());
    let key = intent(&i.group_id, me, &i.bot_id, &i.op_id);
    if let Some(r) = p.find(&key).await? {
        return finish(p, r, &digest, &d).await;
    }
    for _ in 0..ATTEMPTS {
        let (head, records) = p.load().await?;
        let decided = settled(&i.group_id, records)?;
        let mut live = p.live(&i.group_id, &i.bot_id).await?;
        let answered = agreements::settle(&mut live.state, &live.owner, &decided)?;
        if answered.contains(&i.agreement_id) {
            return Err(STALE);
        }
        agreements::decide(&live.state, &live.owner, live.version, &d, None)?;
        let mut settled = agreements::chosen(&live.state, &live.owner, &i.bot_id, &i.agreement_id)?;
        settled.yes = i.yes;
        let record = Record {
            kind: KIND.into(),
            version: 0,
            group_id: i.group_id.clone(),
            op_id: i.op_id.clone(),
            digest: digest.clone(),
            expected_version: i.expected_version,
            agreement_id: i.agreement_id.clone(),
            settled,
        };
        match p.append(&head, &key, &record).await {
            Appended::Recorded => return finish(p, record, &digest, &d).await,
            // Another decision moved the head: decide again on top of it.
            Appended::Stale => continue,
            // Other bytes under this intent: a retry sealed anew. The first wins.
            Appended::Conflict => {
                return match p.find(&key).await? {
                    Some(r) => finish(p, r, &digest, &d).await,
                    None => Err(CANNOT_CHECK),
                }
            }
            Appended::Limit => return Err(LIMIT),
            Appended::Unconfirmed | Appended::Unknown => return Err(CANNOT_CHECK),
        }
    }
    Err(CANNOT_CHECK)
}

// ——— The native ports ———

/// The Group owner's current term of office: the store revision of the
/// last owner change (0 for the creating owner), from `group.info` field 7.
/// A server that doesn't send it can't have an office judged
/// (`cannot_check`).
pub(crate) async fn term(groups: &[crate::profile::Binding], handle: &str) -> Result<u64> {
    let mut client = super::connect(groups, handle).await?;
    client.owner_term().await?.ok_or(CANNOT_CHECK)
}

/// Judge `state` in the Group owner's current term (`term`, read around the
/// policy read). The policy source gives a state only for the creating
/// owner's term (0) or, under signed Local authority, a term reached
/// through the store's authenticated transfers
/// (`authority::owner_verified`). No grant records its own term yet: only
/// in term 0 are the grants naming the owner marked as made in it; in any
/// later term nothing is marked, so each grant needs the new owner's
/// agreement. Shared by agree and the approvals' agreements list.
pub(crate) fn in_term(state: &mut super::policy::PolicyState, term: u64) {
    state.group_owner_term = Some(term);
    if term == 0 {
        let owner = state.group_owner.clone();
        for r in &mut state.rights {
            if r.group_owner.as_deref() == Some(owner.as_str()) {
                r.group_owner_term = Some(0);
            }
        }
    }
}

/// After an ownership transfer (owner term above 0): apply this owner's
/// committed yes and no answers to the new owner's term (`new_group_owner`)
/// to `state`, as agree and its list do, so an agreed term counts wherever
/// the state is used (approval cards) and an unagreed one holds nothing.
/// Only office decisions: role joins of a personal bot live in its sealed
/// record already. In the original term nothing changes. An owner stream
/// that can't be read leaves the state unknown.
pub(crate) async fn settle_terms(
    profile: &mut crate::Profile,
    handle: &str,
    state: &mut PolicyState,
    owner: &str,
) -> Result<()> {
    if state.group_owner_term.unwrap_or(0) == 0 {
        return Ok(());
    }
    let mut ports = Native {
        profile,
        handle: handle.to_owned(),
    };
    let (_, records) = ports.load().await?;
    let decided: Vec<Settled> = settled(handle, records)?
        .into_iter()
        .filter(|d| d.kind == agreements::Kind::NewGroupOwner)
        .collect();
    agreements::settle(state, owner, &decided)?;
    Ok(())
}

/// Whether `ability` of this owner's `bot` still waits on the new Group
/// owner's term (`new_group_owner`): after a transfer, until its owner
/// agrees, a grant of the earlier term holds nothing. Anything unverifiable
/// is an error, never "nothing waits".
pub(crate) async fn term_waits(
    profile: &mut crate::Profile,
    handle: &str,
    bot: &str,
    ability: &str,
) -> Result<bool> {
    let mut ports = Native {
        profile,
        handle: handle.to_owned(),
    };
    let waiting = ports.waiting(handle, bot, None).await?;
    Ok(waiting.iter().any(|a| {
        a["kind"] == "new_group_owner"
            && a["abilityIds"]
                .as_array()
                .is_some_and(|ids| ids.iter().any(|x| x == ability))
    }))
}

/// The ports on this device for Group `handle`. Every call opens its own
/// session, so the policy read and the owner stream never share a borrow.
pub(crate) struct Native<'p> {
    pub profile: &'p mut crate::Profile,
    pub handle: String,
}

/// Open this owner's stream I/O for `$n` and run `$body` with it as `$io`.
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

fn decode(plain: &[u8]) -> Result<Record> {
    serde_json::from_slice(plain).map_err(|_| CANNOT_CHECK)
}

impl Native<'_> {
    async fn write_plain(
        &mut self,
        expected: &Hash,
        intent: &Hash,
        plain: &[u8],
    ) -> Result<Appended> {
        Ok(with_io!(self, io => io.write(STREAM, expected, intent, plain, true).await))
    }
}

impl Native<'_> {
    /// The verified policy state in the Group owner's current term, and the
    /// owner's stay: [`Ports::live`] without the bot's rights version.
    async fn live_state(&mut self, group: &str) -> Result<(PolicyState, String)> {
        if group != self.handle {
            return Err(CANNOT_CHECK);
        }
        let now = spaces_client::now()?;
        // The term is read on both sides of the policy read: one that moved
        // in between is not the live term.
        let before = term(&self.profile.groups, group).await?;
        let (mut state, access) = {
            let mut source = super::policy_local::GroupSource {
                profile: &mut *self.profile,
                now,
                found: None,
                seen: Default::default(),
            };
            super::policy::state(&mut source, group).await?
        };
        // A personal bot's rights in this state are its owner's sealed grants,
        // merged by the policy source (`policy_local`, one shared reader).
        if term(&self.profile.groups, group).await? != before {
            return Err(CANNOT_CHECK);
        }
        in_term(&mut state, before);
        Ok((state, access.reader.stay))
    }
}

impl Ports for Native<'_> {
    async fn live(&mut self, group: &str, bot: &str) -> Result<Live> {
        let (state, owner) = self.live_state(group).await?;
        // A decision is checked against a version read now, never one kept.
        let read = serde_json::json!({"groupId": group, "botId": bot}).to_string();
        let rights = super::roles::read(self.profile, &read).await?;
        let version = rights["version"].as_u64().ok_or(CANNOT_CHECK)?;
        Ok(Live {
            state,
            owner,
            version,
        })
    }
    async fn load(&mut self) -> Result<(Hash, Vec<Record>)> {
        let (head, plains) = with_io!(self, io => io.read(STREAM).await?);
        let rows = plains.iter().map(|p| decode(p)).collect::<Result<_>>()?;
        Ok((head, rows))
    }
    async fn find(&mut self, intent: &Hash) -> Result<Option<Record>> {
        let found = with_io!(self, io => io.find(intent).await?);
        found.as_deref().map(decode).transpose()
    }
    async fn append(&mut self, expected: &Hash, intent: &Hash, record: &Record) -> Appended {
        let Ok(plain) = serde_json::to_vec(record) else {
            return Appended::Unknown;
        };
        // Through a method, not an async block: a block would capture
        // `self.profile.db` by shared reference and stop being Send.
        self.write_plain(expected, intent, &plain)
            .await
            .unwrap_or(Appended::Unknown)
    }
    async fn grant(&mut self, record: &Record) -> Result<()> {
        let s = &record.settled;
        let (Some(_), true) = (&s.role_id, s.ability_ids.iter().any(|a| a == "answer")) else {
            // Nothing the server enforces: an office, or abilities the runner checks.
            return Ok(());
        };
        let bot = super::fixed::<16>(&s.bot_id)?;
        // A personal bot: the yes goes into its sealed record, at the next
        // rights version. The server keeps no holders for it.
        if super::personal::admitted(&self.profile.db, &self.handle, &bot)? {
            let (Some(role), Some(join)) = (&s.role_id, &s.join_id) else {
                return Err(CANNOT_CHECK);
            };
            return super::personal_io::agree_join(
                self.profile,
                &self.handle,
                bot,
                role,
                &s.stay,
                join,
            )
            .await;
        }
        let person = super::fixed::<16>(&s.member_id)?;
        let role = super::fixed::<16>(s.role_id.as_deref().unwrap_or_default())?;
        let mut client = super::connect(&self.profile.groups, &self.handle).await?;
        let read = client.answer_right(bot).await?;
        drop(client);
        let mut right = read.right.unwrap_or_default();
        if right.everyone || right.people.contains(&person) || right.roles.contains(&role) {
            return Ok(());
        }
        right.people.push(person);
        right.people.sort_unstable();
        // One op per revision: a lost answer is found by rereading the right.
        let op = format!(
            "ag-{}-{}",
            &record.digest[..32.min(record.digest.len())],
            read.revision
        );
        let request = serde_json::json!({"kind": "rights.agree", "botId": s.bot_id,
            "memberId": s.member_id, "agreementId": record.agreement_id})
        .to_string();
        super::commands::execute(
            &mut self.profile.db,
            &self.profile.groups,
            &self.handle,
            &op,
            &request,
            read.revision,
            Some(spaces_core::wire::Action::SetAnswerRight { bot, right }),
        )
        .await?;
        Ok(())
    }
    async fn view(&mut self, group: &str, bot: &str) -> Result<Value> {
        let read = serde_json::json!({"groupId": group, "botId": bot}).to_string();
        let rights = super::tools::read(self.profile, &read).await?;
        Ok(self.with_agreements(group, bot, rights).await)
    }
}

impl Native<'_> {
    /// `rights` as read, with this owner's waiting agreements added for a
    /// personal bot. Nothing else of the read changes (an owner-only
    /// `runner`, for one, stays).
    async fn with_agreements(&mut self, group: &str, bot: &str, mut rights: Value) -> Value {
        if rights["personal"] == true {
            let waiting = if rights["canEdit"] == true {
                // Shown only when it can be checked: an agreement not shown
                // gives nobody anything. Judged at the version this read
                // shows, not one read again.
                let version = rights["version"].as_u64();
                self.waiting(group, bot, version).await.unwrap_or_default()
            } else {
                Vec::new()
            };
            rights["agreements"] = Value::Array(waiting);
        }
        rights
    }

    /// What still waits on this owner for `bot`, after every committed
    /// decision: desktop `RightAgreement`s. `version` is the bot's rights
    /// version from a read made in this same operation; `None` reads it.
    async fn waiting(
        &mut self,
        group: &str,
        bot: &str,
        version: Option<u64>,
    ) -> Result<Vec<Value>> {
        let (_, records) = self.load().await?;
        let decided = settled(group, records)?;
        let (mut state, owner, version) = match version {
            Some(v) => {
                let (state, owner) = self.live_state(group).await?;
                (state, owner, v)
            }
            None => {
                let live = self.live(group, bot).await?;
                (live.state, live.owner, live.version)
            }
        };
        let answered = agreements::settle(&mut state, &owner, &decided)?;
        let versions = [(bot.to_owned(), version)].into();
        let pending = agreements::pending(&state, &owner, &versions, &answered)?;
        Ok(pending
            .into_iter()
            .filter(|p| p.bot_id == bot)
            .map(|p| {
                let mut a = serde_json::json!({"agreementId": p.agreement_id, "kind": p.kind,
                    "memberId": p.member_id, "abilityIds": p.ability_ids});
                if let Some(role) = p.role_id {
                    a["roleId"] = serde_json::json!(role);
                }
                a
            })
            .collect())
    }
}

/// `groups.rights.read`, with this owner's waiting agreements for a
/// personal bot.
pub(crate) async fn read(profile: &mut crate::Profile, input: &str) -> Result<Value> {
    let raw: Value = serde_json::from_str(input).map_err(|_| INVALID)?;
    let handle = raw["groupId"].as_str().ok_or(INVALID)?.to_owned();
    let bot = raw["botId"].as_str().ok_or(INVALID)?.to_owned();
    let rights = super::tools::read(profile, input).await?;
    if rights["personal"] != true {
        return Ok(rights);
    }
    // Add to the read already made: reading again would rebuild the input
    // and drop what it asked for (`includeRunner`).
    Ok(Native {
        profile,
        handle: handle.clone(),
    }
    .with_agreements(&handle, &bot, rights)
    .await)
}

/// `groups.rights.agree` on this device.
pub(crate) async fn run(profile: &mut crate::Profile, input: &str) -> Result<Value> {
    let raw: Value = serde_json::from_str(input).map_err(|_| INVALID)?;
    let handle = raw["groupId"].as_str().ok_or(INVALID)?.to_owned();
    let me = {
        let client = super::connect(&profile.groups, &handle).await?;
        hex::encode(client.member())
    };
    let mut ports = Native { profile, handle };
    agree(&mut ports, &me, input).await
}

#[cfg(test)]
mod tests {
    use super::super::agreements::Kind;
    use super::super::policy::{Bot, Member, Right, RoleMembership, Subject};
    use super::*;
    use serde_json::json;

    const G: &str = "g1";
    const OWNER: &str = "s-owner";

    fn member(stay: &str) -> Member {
        Member {
            member_id: format!("m-{stay}"),
            stay: stay.into(),
            guest: None,
            admin: None,
        }
    }

    fn join(stay: &str, id: &str) -> RoleMembership {
        RoleMembership {
            role: "design".into(),
            stay: stay.into(),
            join_id: id.into(),
        }
    }

    fn state() -> PolicyState {
        PolicyState {
            current: true,
            group: G.into(),
            group_owner: OWNER.into(),
            group_owner_term: Some(1),
            members: vec![member(OWNER), member("s-ada")],
            roles: vec![join("s-ada", "j1")],
            places: vec![],
            bots: vec![Bot {
                id: "b1".into(),
                owner: Some(OWNER.into()),
                operators: None,
                paused: false,
            }],
            abilities: vec![],
            rights: vec![Right {
                id: "r1".into(),
                version: 1,
                bot: "b1".into(),
                ability: "answer".into(),
                ability_version: 1,
                scope: vec![],
                to: vec![Subject::Role {
                    role: "design".into(),
                }],
                agreed: None,
                group_owner: Some(OWNER.into()),
                group_owner_term: Some(1),
                alone: None,
            }],
            rights_version: "1".into(),
            source_version: "1".into(),
            now: 1,
        }
    }

    /// An owner stream with the server's compare-and-swap and intent rules.
    #[derive(Default)]
    struct Fake {
        state: Option<PolicyState>,
        version: u64,
        entries: Vec<(Hash, Vec<u8>)>,
        /// The next append's answer instead of storing.
        refuse: Option<Appended>,
        /// Store, then lose the answer.
        lose: bool,
        /// Before the next append, another device commits this record.
        race: Option<Record>,
        grants: Vec<String>,
        live_fails: bool,
    }

    fn head(entries: &[(Hash, Vec<u8>)]) -> Hash {
        let mut h = [0u8; 32];
        h[..8].copy_from_slice(&(entries.len() as u64).to_be_bytes());
        h
    }

    impl Ports for Fake {
        async fn live(&mut self, _: &str, _: &str) -> Result<Live> {
            if self.live_fails {
                return Err(CANNOT_CHECK);
            }
            Ok(Live {
                state: self.state.clone().unwrap_or_else(state),
                owner: OWNER.into(),
                version: self.version,
            })
        }
        async fn load(&mut self) -> Result<(Hash, Vec<Record>)> {
            let rows = self
                .entries
                .iter()
                .map(|(_, p)| serde_json::from_slice(p).unwrap())
                .collect();
            Ok((head(&self.entries), rows))
        }
        async fn find(&mut self, intent: &Hash) -> Result<Option<Record>> {
            Ok(self
                .entries
                .iter()
                .find(|(i, _)| i == intent)
                .map(|(_, p)| serde_json::from_slice(p).unwrap()))
        }
        async fn append(&mut self, expected: &Hash, intent: &Hash, record: &Record) -> Appended {
            if let Some(r) = self.race.take() {
                let k = super::intent(G, "m-other-device", &r.settled.bot_id, &r.op_id);
                self.entries.push((k, serde_json::to_vec(&r).unwrap()));
            }
            if let Some(a) = self.refuse.take() {
                return a;
            }
            let plain = serde_json::to_vec(record).unwrap();
            if let Some((_, p)) = self.entries.iter().find(|(i, _)| i == intent) {
                return if *p == plain {
                    Appended::Recorded
                } else {
                    Appended::Conflict
                };
            }
            if *expected != head(&self.entries) {
                return Appended::Stale;
            }
            self.entries.push((*intent, plain));
            if std::mem::take(&mut self.lose) {
                return Appended::Unknown;
            }
            Appended::Recorded
        }
        async fn grant(&mut self, record: &Record) -> Result<()> {
            self.grants.push(record.settled.member_id.clone());
            Ok(())
        }
        async fn view(&mut self, group: &str, bot: &str) -> Result<Value> {
            Ok(json!({"groupId": group, "botId": bot}))
        }
    }

    fn fake() -> Fake {
        Fake {
            version: 7,
            ..Fake::default()
        }
    }

    fn waiting(f: &Fake) -> String {
        let s = f.state.clone().unwrap_or_else(state);
        agreements::pending(&s, OWNER, &[("b1".to_string(), 7)].into(), &[])
            .unwrap()
            .remove(0)
            .agreement_id
    }

    fn input(agreement: &str, op: &str, yes: bool, version: u64) -> String {
        json!({"groupId": G, "opId": op, "expectedVersion": version, "botId": "b1",
            "agreementId": agreement, "yes": yes})
        .to_string()
    }

    #[tokio::test]
    async fn a_yes_is_kept_once_and_granted_and_a_retry_returns_the_first_result() {
        let mut f = fake();
        let a = waiting(&f);
        let out = agree(&mut f, "m-s-owner", &input(&a, "op1", true, 7)).await;
        assert_eq!(out, Ok(json!({"groupId": G, "botId": "b1"})));
        assert_eq!(f.entries.len(), 1);
        assert_eq!(f.grants, vec!["m-s-ada".to_string()]);
        let r: Record = serde_json::from_slice(&f.entries[0].1).unwrap();
        assert_eq!(
            (r.settled.kind, r.settled.join_id.as_deref(), r.settled.yes),
            (Kind::JoinedRole, Some("j1"), true)
        );
        // The same opId again: the first result, nothing new stored.
        f.version = 8;
        assert!(agree(&mut f, "m-s-owner", &input(&a, "op1", true, 7))
            .await
            .is_ok());
        assert_eq!(f.entries.len(), 1);
        // The same opId, other input.
        assert_eq!(
            agree(&mut f, "m-s-owner", &input(&a, "op1", false, 7)).await,
            Err(ID_CONFLICT)
        );
    }

    /// The Group passed to Kim (term 2): the bot's grant, agreed under the
    /// earlier owner, waits for its owner's agreement to the new one.
    fn handed_over(term: u64) -> PolicyState {
        let mut s = state();
        s.members.push(member("s-kim"));
        s.group_owner = "s-kim".into();
        s.group_owner_term = Some(term);
        s
    }

    fn owner_agreement(s: &PolicyState) -> String {
        agreements::pending(s, OWNER, &[("b1".to_string(), 7)].into(), &[])
            .unwrap()
            .into_iter()
            .find(|p| p.kind == Kind::NewGroupOwner)
            .expect("a new Group owner agreement waits")
            .agreement_id
    }

    #[tokio::test]
    async fn a_yes_to_a_new_group_owner_is_kept_across_a_restart_and_an_earlier_term_is_refused() {
        let mut f = fake();
        f.state = Some(handed_over(2));
        let a = owner_agreement(f.state.as_ref().unwrap());
        assert!(agree(&mut f, "m-s-owner", &input(&a, "op1", true, 7))
            .await
            .is_ok());
        assert_eq!(f.entries.len(), 1);
        let r: Record = serde_json::from_slice(&f.entries[0].1).unwrap();
        assert_eq!(
            (
                r.settled.kind,
                r.settled.stay.as_str(),
                r.settled.term,
                r.settled.yes
            ),
            (Kind::NewGroupOwner, "s-kim", Some(2), true)
        );

        // A restart: only the owner stream survives. Its decision still
        // settles the agreement, which waits no more.
        let mut after = fake();
        after.entries = f.entries.clone();
        after.state = Some(handed_over(2));
        let (_, records) = after.load().await.unwrap();
        let decided = settled(G, records).unwrap();
        let mut live = handed_over(2);
        let answered = agreements::settle(&mut live, OWNER, &decided).unwrap();
        assert!(answered.contains(&a));
        let still =
            agreements::pending(&live, OWNER, &[("b1".to_string(), 7)].into(), &answered).unwrap();
        assert!(
            still.iter().all(|p| p.kind != Kind::NewGroupOwner),
            "{still:?}"
        );
        assert!(live
            .rights
            .iter()
            .all(|r| r.group_owner.as_deref() == Some("s-kim")));
        // The same opId again returns the first result, nothing new stored.
        assert!(agree(&mut after, "m-s-owner", &input(&a, "op1", true, 7))
            .await
            .is_ok());
        assert_eq!(after.entries.len(), 1);

        // Another owner since (term 3): the term-2 agreement decides nothing.
        let mut later = fake();
        let shown = handed_over(2);
        let earlier = owner_agreement(&shown);
        later.state = Some(handed_over(3));
        assert_eq!(
            agree(&mut later, "m-s-owner", &input(&earlier, "op2", true, 7)).await,
            Err(STALE)
        );
        assert!(later.entries.is_empty());
    }

    #[tokio::test]
    async fn a_no_is_consumed_once_and_a_later_yes_is_stale() {
        let mut f = fake();
        let a = waiting(&f);
        assert!(agree(&mut f, "m-s-owner", &input(&a, "op1", false, 7))
            .await
            .is_ok());
        assert!(f.grants.is_empty());
        assert_eq!(
            agree(&mut f, "m-s-owner", &input(&a, "op2", true, 7)).await,
            Err(STALE)
        );
        assert_eq!(f.entries.len(), 1);
    }

    #[tokio::test]
    async fn racing_devices_leave_only_the_first_decision() {
        let mut f = fake();
        let a = waiting(&f);
        // The other device's no commits between this device's read and append.
        let mut no = agreements::chosen(&state(), OWNER, "b1", &a).unwrap();
        no.yes = false;
        let d = Decision {
            group_id: G.into(),
            op_id: "theirs".into(),
            expected_version: 7,
            bot_id: "b1".into(),
            agreement_id: a.clone(),
            yes: false,
        };
        f.race = Some(Record {
            kind: KIND.into(),
            version: 0,
            group_id: G.into(),
            op_id: "theirs".into(),
            digest: hex::encode(d.digest()),
            expected_version: 7,
            agreement_id: a.clone(),
            settled: no,
        });
        assert_eq!(
            agree(&mut f, "m-s-owner", &input(&a, "mine", true, 7)).await,
            Err(STALE)
        );
        assert_eq!(f.entries.len(), 1);
        assert!(f.grants.is_empty());
    }

    #[tokio::test]
    async fn stale_version_changed_join_or_new_term_is_stale_revision() {
        let mut f = fake();
        let a = waiting(&f);
        assert_eq!(
            agree(&mut f, "m-s-owner", &input(&a, "op1", true, 6)).await,
            Err(STALE)
        );
        let mut rejoined = state();
        rejoined.roles[0].join_id = "j2".into();
        f.state = Some(rejoined);
        assert_eq!(
            agree(&mut f, "m-s-owner", &input(&a, "op2", true, 7)).await,
            Err(STALE)
        );
        assert!(f.entries.is_empty());
    }

    #[tokio::test]
    async fn an_unconfirmed_or_lost_append_is_cannot_check_and_a_retry_finds_it() {
        let mut f = fake();
        let a = waiting(&f);
        f.refuse = Some(Appended::Unconfirmed);
        assert_eq!(
            agree(&mut f, "m-s-owner", &input(&a, "op1", true, 7)).await,
            Err(CANNOT_CHECK)
        );
        assert!(f.entries.is_empty() && f.grants.is_empty());
        f.lose = true;
        assert_eq!(
            agree(&mut f, "m-s-owner", &input(&a, "op1", true, 7)).await,
            Err(CANNOT_CHECK)
        );
        assert_eq!(f.entries.len(), 1);
        // The retry finds the committed decision and finishes the grant.
        assert!(agree(&mut f, "m-s-owner", &input(&a, "op1", true, 7))
            .await
            .is_ok());
        assert_eq!((f.entries.len(), f.grants.len()), (1, 1));
    }

    #[tokio::test]
    async fn a_full_stream_is_limit_and_unknown_state_is_cannot_check() {
        let mut f = fake();
        let a = waiting(&f);
        f.refuse = Some(Appended::Limit);
        assert_eq!(
            agree(&mut f, "m-s-owner", &input(&a, "op1", true, 7)).await,
            Err(LIMIT)
        );
        f.live_fails = true;
        assert_eq!(
            agree(&mut f, "m-s-owner", &input(&a, "op2", true, 7)).await,
            Err(CANNOT_CHECK)
        );
        let mut s = state();
        s.group_owner_term = None;
        f = fake();
        f.state = Some(s);
        assert_eq!(
            agree(&mut f, "m-s-owner", &input(&a, "op3", true, 7)).await,
            Err(CANNOT_CHECK)
        );
        assert!(f.entries.is_empty());
    }

    #[tokio::test]
    async fn a_record_that_names_another_agreement_makes_the_stream_unknown() {
        let mut f = fake();
        let a = waiting(&f);
        assert!(agree(&mut f, "m-s-owner", &input(&a, "op1", false, 7))
            .await
            .is_ok());
        let mut r: Record = serde_json::from_slice(&f.entries[0].1).unwrap();
        r.agreement_id = "forged".into();
        f.entries[0].1 = serde_json::to_vec(&r).unwrap();
        assert_eq!(
            agree(&mut f, "m-s-owner", &input(&a, "op2", true, 7)).await,
            Err(CANNOT_CHECK)
        );
    }

    #[tokio::test]
    async fn malformed_input_is_invalid() {
        let mut f = fake();
        for bad in [
            r#"{"groupId":"g1"}"#.to_string(),
            input("a", "bad op id!", true, 7),
            input("", "op", true, 7),
            json!({"groupId": G, "opId": "op", "expectedVersion": 7, "botId": "b1",
                "agreementId": "a", "yes": true, "extra": 1})
            .to_string(),
        ] {
            assert_eq!(agree(&mut f, "m-s-owner", &bad).await, Err(INVALID));
        }
    }
}
