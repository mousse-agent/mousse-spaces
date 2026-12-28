//! The owner's verified policy view (permissions plan §5, §8). Draft, not
//! activated: desktop only (a version 2 `hello`), never hosted
//! `plus_request`, never the phone's `PERMISSION_METHODS`.
//!
//! `groups.owner.current {groupId}` answers desktop
//! `permissions/policyTypes.ts` `PolicyState`, field for field.
//! `groups.owner.verified {groupId, requestId, step?}` answers the verified
//! signed chain behind `runtime/delegation.ts` `DelegationSource.verified`
//! and the `PolicyState` it was checked against.
//!
//! Every value comes from verified native state behind [`PolicySource`]:
//! the keeper-confirmed rights log (members by stay, roles, rights, its
//! position and head) and the Group view at one server revision (places,
//! bots, abilities). The caller supplies only IDs: never readers, status,
//! state or versions. Anything missing, unconfirmed or inconsistent is
//! `cannot_check`; there is no partial state and no `current: false`.
//!
//! A reader who is neither the owner nor an admin gets what the server
//! gives them: whether they themselves may use a right, never its holders.
//!
//! Request status is derived here ([`derive_status`]) from the verified
//! chain, the pending prompt, decisions, publication and effect receipts
//! and terminal outcomes, never taken from a caller. The owner stream's
//! compare-and-set in `requests.rs` stores what this derives.
#![allow(dead_code)] // parts are wired once single-server (local) mode lands
use super::requests::{
    Bare, BareNotice, Confirm, ConfirmNotice, EndNotice, Ended, MayHaveRun, Plain, Private,
    PrivateNotice, Prompt, RunNotice, StateKind, Status,
};
use crate::{Failure, Result, INVALID};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{json, Value as Json};
use sha2::{Digest, Sha256};
use spaces_core::wire::requests::{Chain, Move};
use std::collections::{BTreeMap, BTreeSet};

const CANNOT_CHECK: Failure = Failure("cannot_check");
const NOT_AVAILABLE: Failure = Failure("not_available");
const MAX_TOKEN: usize = 256;

pub(super) fn token(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= MAX_TOKEN
}

fn ensure(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(CANNOT_CHECK)
    }
}

// ——— Desktop `PolicyState` ———

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subject {
    Everyone,
    Role { role: String },
    Person { person: String, stay: String },
}

impl Serialize for Subject {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Everyone => s.serialize_str("everyone"),
            Self::Role { role } => json!({ "role": role }).serialize(s),
            Self::Person { person, stay } => json!({ "person": person, "stay": stay }).serialize(s),
        }
    }
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Member {
    pub member_id: String,
    pub stay: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guest: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin: Option<bool>,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub struct RoleMembership {
    pub role: String,
    pub stay: String,
    pub join_id: String,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Right {
    pub id: String,
    pub version: u64,
    pub bot: String,
    pub ability: String,
    pub ability_version: u64,
    pub scope: Vec<String>,
    pub to: Vec<Subject>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agreed: Option<Vec<RoleMembership>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_owner: Option<String>,
    /// The Group owner's term this grant was agreed under. Native only,
    /// never sent: `agreements.rs` compares it with the live term.
    #[serde(skip)]
    pub group_owner_term: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alone: Option<bool>,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Bot {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Omitted while the computer's operators are unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operators: Option<Vec<String>>,
    pub paused: bool,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AbilityKind {
    Answer,
    Read,
    Act,
    PrivateAnswers,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum External {
    Web,
    Send,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Ability {
    pub bot: String,
    pub id: String,
    pub version: u64,
    pub kind: AbilityKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirm_with: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external: Option<External>,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PlaceKind {
    Open,
    Channel,
    Private,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Place {
    pub id: String,
    pub kind: PlaceKind,
    pub version: u64,
    /// Explicit members by stay, excluding automatic readers.
    pub members: Vec<String>,
    pub bots: Vec<String>,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PolicyState {
    pub current: bool,
    pub group: String,
    pub group_owner: String,
    /// The Group owner's current term of office: in local mode the server
    /// revision of the last owner change. Native only, never sent. `None`:
    /// unknown, and nothing that depends on the office is decided.
    #[serde(skip)]
    pub group_owner_term: Option<u64>,
    pub members: Vec<Member>,
    pub roles: Vec<RoleMembership>,
    pub places: Vec<Place>,
    pub bots: Vec<Bot>,
    pub abilities: Vec<Ability>,
    pub rights: Vec<Right>,
    pub rights_version: String,
    pub source_version: String,
    pub now: u64,
}

// ——— Verified native inputs ———

/// Where a Group's access state is verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authority {
    /// The keeper-confirmed log, with both named authorities' proofs.
    Keeper,
    /// A Group whose verified genesis names no keepers: the server's own
    /// reads at one store revision. Never a keeper receipt.
    Server,
}

/// A Group's verified access state, as this reader may hold it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Access {
    pub authority: Authority,
    pub group: String,
    /// The Group owner's stay.
    pub group_owner: String,
    /// The authenticated reader, pinned at profile resolution.
    pub reader: super::requests::Actor,
    /// Owner or admin: may see who holds a right.
    pub editor: bool,
    /// Bots whose rights are this reader's own sealed grants (their
    /// personal bots): theirs to see whole, editor or not, so they are never
    /// projected. After a transfer the former owner is an ordinary member
    /// and still answers for their own bot's grants.
    pub own: Vec<String>,
    pub members: Vec<Member>,
    pub roles: Vec<RoleMembership>,
    pub rights: Vec<Right>,
    /// Confirmed entries and the hash chain head over them (hex).
    pub position: u64,
    pub head: String,
    /// The keeper's receipt for the last confirmed entry: the same position and head.
    pub receipt: Option<(u64, String)>,
    /// The fingerprint (hex) of the device this reader authenticated with.
    pub device: String,
    /// Each present member's current membership: the confirmed position it
    /// started at (stay -> position). Missing: unknown, never "always".
    pub since: BTreeMap<String, u64>,
}

/// The Group view at one server revision, its signatures checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    pub group: String,
    pub revision: u64,
    pub places: Vec<Place>,
    pub bots: Vec<Bot>,
    /// The local catalogue of each bot's abilities.
    pub abilities: Vec<Ability>,
}

/// What `requests::verified_step` returns (assumed; owned by the requests worker).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedStep {
    pub chain: Chain,
    /// The index into `chain.links` of the requested step (0 = the slip).
    pub at: usize,
    /// The commitments every signature, schedule and replay index was checked against.
    pub rights_version: String,
    pub source_version: String,
    pub audience_version: u64,
}

/// Verified native state only. Nothing here is ever read from IPC input.
#[allow(async_fn_in_trait)]
pub trait PolicySource {
    /// `Err` when the log is unavailable or not confirmed by the keeper.
    async fn access(&mut self, group: &str) -> Result<Access>;
    async fn view(&mut self, group: &str) -> Result<View>;
    /// `requests::verified_step`: the chain up to `step` (hex link), or its head.
    async fn verified_step(
        &mut self,
        group: &str,
        request: &str,
        step: Option<&str>,
    ) -> Result<VerifiedStep>;
    fn now(&self) -> u64;
}

// ——— Building ———

fn unique<'a>(ids: impl IntoIterator<Item = &'a str>) -> Result<BTreeSet<&'a str>> {
    let mut out = BTreeSet::new();
    for id in ids {
        ensure(token(id) && out.insert(id))?;
    }
    Ok(out)
}

/// What a reader who may not edit gets: whether they may use each right
/// themselves, as the server tells them, never its other holders.
fn projected(right: &Right, access: &Access) -> Option<Right> {
    let me = &access.reader;
    let mine: BTreeSet<&str> = access
        .roles
        .iter()
        .filter(|r| r.stay == me.stay)
        .map(|r| r.role.as_str())
        .collect();
    let allowed = right.to.iter().any(|s| match s {
        Subject::Everyone => true,
        Subject::Role { role } => mine.contains(role.as_str()),
        Subject::Person { person, stay } => *person == me.member_id && *stay == me.stay,
    });
    allowed.then(|| Right {
        to: vec![Subject::Person {
            person: me.member_id.clone(),
            stay: me.stay.clone(),
        }],
        agreed: right
            .agreed
            .as_ref()
            .map(|a| a.iter().filter(|m| m.stay == me.stay).cloned().collect()),
        ..right.clone()
    })
}

fn commitment(label: &[u8], value: &Json) -> String {
    let body = serde_json::to_vec(value).unwrap_or_default();
    hex::encode(
        Sha256::new()
            .chain_update(label)
            .chain_update(&body)
            .finalize(),
    )
}

/// Map verified inputs to a `PolicyState`, or `cannot_check`.
pub fn build(group: &str, access: &Access, view: &View, now: u64) -> Result<PolicyState> {
    ensure(token(group) && access.group == group && view.group == group)?;
    ensure(token(&access.head))?;
    // A keeper receipt pins the log's head; server reads never carry one.
    ensure(match access.authority {
        Authority::Keeper => access.receipt == Some((access.position, access.head.clone())),
        Authority::Server => access.receipt.is_none(),
    })?;
    ensure(token(&access.reader.member_id) && token(&access.reader.stay))?;

    let stays = unique(access.members.iter().map(|m| m.stay.as_str()))?;
    unique(access.members.iter().map(|m| m.member_id.as_str()))?;
    ensure(stays.contains(access.group_owner.as_str()))?;
    // The reader's stay is current, under their own member ID.
    ensure(
        access
            .members
            .iter()
            .any(|m| m.stay == access.reader.stay && m.member_id == access.reader.member_id),
    )?;

    let mut roles = access.roles.clone();
    roles.sort();
    ensure(roles.windows(2).all(|w| w[0] != w[1]))?;
    ensure(
        roles
            .iter()
            .all(|r| token(&r.role) && token(&r.join_id) && stays.contains(r.stay.as_str())),
    )?;

    let bots = unique(view.bots.iter().map(|b| b.id.as_str()))?;
    ensure(view.bots.iter().all(|b| {
        b.owner.as_deref().is_none_or(|o| stays.contains(o))
            && b.operators
                .as_ref()
                .is_none_or(|ops| ops.iter().all(|o| stays.contains(o.as_str())))
    }))?;

    let mut catalogue = BTreeMap::new();
    for a in &view.abilities {
        ensure(bots.contains(a.bot.as_str()) && token(&a.id))?;
        ensure(
            catalogue
                .insert((a.bot.as_str(), a.id.as_str()), a.version)
                .is_none(),
        )?;
    }

    unique(view.places.iter().map(|p| p.id.as_str()))?;
    ensure(view.places.iter().all(|p| {
        p.members.iter().all(|m| stays.contains(m.as_str()))
            && p.bots.iter().all(|b| bots.contains(b.as_str()))
    }))?;

    unique(access.rights.iter().map(|r| r.id.as_str()))?;
    for r in &access.rights {
        ensure(catalogue.get(&(r.bot.as_str(), r.ability.as_str())) == Some(&r.ability_version))?;
        ensure(r.to.iter().all(|s| {
            match s {
                Subject::Everyone => true,
                // A role's existence is the source's check (local reads:
                // every role the server lists, empty ones too). `roles`
                // holds memberships only, so a right naming a role nobody
                // holds yet, such as one narrowed to nobody, is valid and
                // covers nobody.
                Subject::Role { role } => token(role),
                Subject::Person { person, stay } => access
                    .members
                    .iter()
                    .any(|m| m.member_id == *person && m.stay == *stay),
            }
        }))?;
        // A grant may name an earlier Group owner: one saved before an
        // ownership transfer. That is no reason to leave the Group
        // unchecked; it simply isn't in the current owner's term, so
        // `agree::in_term` never marks it and it waits for the new owner's
        // agreement (`new_group_owner`).
        ensure(r.group_owner.as_deref().is_none_or(token))?;
    }
    let rights: Vec<Right> = access
        .rights
        .iter()
        .filter_map(|r| {
            if access.editor || access.own.contains(&r.bot) {
                Some(r.clone())
            } else {
                projected(r, access)
            }
        })
        .collect();

    let rights_version = match access.authority {
        Authority::Keeper => format!("{}:{}", access.position, access.head),
        Authority::Server => format!("server:{}:{}", access.position, access.head),
    };
    let source = json!({"group":group,"revision":view.revision,"members":access.members,
        "places":view.places,"bots":view.bots,"abilities":view.abilities,"roles":roles});
    let source_version = format!(
        "{}:{}",
        view.revision,
        commitment(b"mousse policy source v1", &source)
    );
    Ok(PolicyState {
        current: true,
        group: group.to_owned(),
        group_owner: access.group_owner.clone(),
        group_owner_term: None,
        members: access.members.clone(),
        roles,
        places: view.places.clone(),
        bots: view.bots.clone(),
        abilities: view.abilities.clone(),
        rights,
        rights_version,
        source_version,
        now,
    })
}

pub(super) async fn state<S: PolicySource>(
    s: &mut S,
    group: &str,
) -> Result<(PolicyState, Access)> {
    let access = s.access(group).await?;
    let view = s.view(group).await?;
    let state = build(group, &access, &view, s.now())?;
    Ok((state, access))
}

/// Errors a reader may see; anything else is `cannot_check`. A hosted
/// Group's member challenge stays explicit: `pass_required` (raised with
/// `pass.needed` before anything is read) passes through, so the desktop
/// supplies the pass and retries instead of seeing an unknown state.
pub(super) fn outward<T>(r: Result<T>) -> Result<T> {
    r.map_err(|e| {
        if e == INVALID || e == NOT_AVAILABLE || e == crate::profile::PASS_REQUIRED {
            e
        } else {
            CANNOT_CHECK
        }
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CurrentInput {
    group_id: String,
}

/// `groups.owner.current`
pub async fn current<S: PolicySource>(s: &mut S, input: &str) -> Result<Json> {
    let input: CurrentInput = crate::object(input)?;
    if !token(&input.group_id) {
        return Err(INVALID);
    }
    outward(async { Ok(json!(state(s, &input.group_id).await?.0)) }.await)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct VerifiedInput {
    group_id: String,
    request_id: String,
    #[serde(default)]
    step: Option<String>,
}

fn stay_of(access: &Access, member: &[u8; 16]) -> Result<String> {
    let id = hex::encode(member);
    access
        .members
        .iter()
        .find(|m| m.member_id == id)
        .map(|m| m.stay.clone())
        .ok_or(CANNOT_CHECK)
}

/// The desktop `PolicyRequest` slip and steps of a verified chain up to `at`.
fn request_json(v: &VerifiedStep, access: &Access) -> Result<Json> {
    let c = &v.chain;
    ensure(c.links.len() == c.steps.len() + 1 && v.at < c.links.len())?;
    let slip = json!({"id":hex::encode(c.slip.request),"group":hex::encode(c.slip.group),
        "asker":stay_of(access, &c.slip.asker)?,"bot":hex::encode(c.slip.bot),
        "place":hex::encode(c.slip.place),"question":hex::encode(c.slip.question)});
    let mut steps = Vec::with_capacity(v.at);
    for (i, step) in c.steps.iter().take(v.at).enumerate() {
        // Desktop step IDs: the first step's previous is `slip.id`.
        let id = hex::encode(c.links[i + 1]);
        let previous = if i == 0 {
            hex::encode(c.slip.request)
        } else {
            hex::encode(c.links[i])
        };
        ensure(step.previous == c.links[i])?;
        steps.push(match &step.action {
            Move::Steer { by } => json!({"id":id,"previous":previous,"kind":"steer",
                "by":stay_of(access, by)?}),
            Move::Pass {
                to,
                ability,
                resource,
                input,
                ..
            } => json!({"id":id,"previous":previous,"kind":"pass","to":hex::encode(to),
                "ability":ability,"resource":hex::encode(resource),"input":hex::encode(input)}),
        });
    }
    Ok(json!({"verified":true,"slip":slip,"steps":steps,"audienceVersion":v.audience_version}))
}

/// `groups.owner.verified`: the verified chain and the state it was
/// checked against. A chain checked against other versions is stale and
/// `cannot_check`. No `response`: the sealed bot-to-bot return transport
/// does not exist natively, so a returned answer is never offered here.
pub async fn verified<S: PolicySource>(s: &mut S, input: &str) -> Result<Json> {
    let input: VerifiedInput = crate::object(input)?;
    if !token(&input.group_id)
        || !token(&input.request_id)
        || input.step.as_deref().is_some_and(|t| !token(t))
    {
        return Err(INVALID);
    }
    outward(
        async {
            let (state, access) = state(s, &input.group_id).await?;
            let v = s
                .verified_step(&input.group_id, &input.request_id, input.step.as_deref())
                .await?;
            ensure(hex::encode(v.chain.slip.group) == input.group_id)?;
            ensure(hex::encode(v.chain.slip.request) == input.request_id)?;
            ensure(
                v.rights_version == state.rights_version
                    && v.source_version == state.source_version,
            )?;
            let step = hex::encode(v.chain.links.get(v.at).ok_or(CANNOT_CHECK)?);
            ensure(input.step.as_deref().is_none_or(|t| t == step))?;
            // The state after the request's own versions are re-read: one
            // that moved while the chain was checked is stale.
            let (again, _) = self::state(s, &input.group_id).await?;
            ensure(
                again.rights_version == state.rights_version
                    && again.source_version == state.source_version,
            )?;
            Ok(
                json!({"groupId":input.group_id,"requestId":input.request_id,"step":step,
                "request":request_json(&v, &access)?,"state":state}),
            )
        }
        .await,
    )
}

// ——— Status derivation ———

/// The prompt now waiting, bound to the step link it answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    pub step: String,
    pub notice: ConfirmNotice,
    /// The approver's stay.
    pub approver: String,
    pub prompt: Prompt,
}

/// A committed yes or no, with the keeper's receipt for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decided {
    pub digest: String,
    pub approver: String,
    pub expires: u64,
    pub yes: bool,
    pub at: u64,
    pub receipt: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Published {
    Done,
    Private { opens: Option<String> },
}

/// A publication receipt for the answer to one step link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Publication {
    pub step: String,
    pub result: Published,
    pub receipt: String,
}

/// An action's journal outcome. `certain: false` may have run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Effect {
    pub step: String,
    pub resource_owner: String,
    pub certain: bool,
    pub opens: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terminal {
    pub notice: EndNotice,
    pub owner: Option<String>,
}

/// Verified local records only; never from a caller.
#[derive(Clone, Debug, Default)]
pub struct Evidence<'a> {
    pub pending: Option<&'a Pending>,
    pub decisions: &'a [Decided],
    pub publications: &'a [Publication],
    pub effects: &'a [Effect],
    pub terminal: Option<&'a Terminal>,
}

/// Derive a request's status from its verified chain and evidence. Every
/// record must name a link in the chain. A no cancels only the exact
/// pending prompt (digest, approver, expiry), decided in time; an earlier
/// uncertain effect stays `may_have_run`, never cancelled.
pub fn derive_status(chain: &Chain, ev: &Evidence, now: u64) -> Result<Status> {
    let links: BTreeSet<String> = chain.links.iter().map(hex::encode).collect();
    let head = hex::encode(chain.head());
    ensure(ev.pending.is_none_or(|p| links.contains(&p.step)))?;
    ensure(ev.publications.iter().all(|p| links.contains(&p.step)))?;
    ensure(ev.effects.iter().all(|e| links.contains(&e.step)))?;
    for d in ev.decisions {
        // Every decision answers the prompt now pending, exactly and in time.
        let p = ev.pending.ok_or(CANNOT_CHECK)?;
        ensure(
            d.digest == p.prompt.digest
                && d.approver == p.approver
                && d.expires == p.prompt.expires
                && d.at <= d.expires
                && token(&d.receipt),
        )?;
    }
    ensure(ev.decisions.len() <= 1)?;
    if let Some(t) = ev.terminal {
        return Ok(Status::Ended(Ended {
            notice: t.notice,
            owner: t.owner.clone(),
        }));
    }
    if let Some(e) = ev.effects.iter().find(|e| !e.certain) {
        return Ok(Status::MayHaveRun(MayHaveRun {
            notice: RunNotice::MayHaveRun,
            resource_owner: e.resource_owner.clone(),
            opens: e.opens.clone(),
        }));
    }
    if let Some(p) = ev.publications.iter().find(|p| p.step == head) {
        return Ok(match &p.result {
            Published::Done => Status::Plain(Plain {
                state: StateKind::Done,
            }),
            Published::Private { opens } => Status::Private(Private {
                notice: PrivateNotice::AnsweredPrivately,
                opens: opens.clone(),
            }),
        });
    }
    ensure(ev.publications.is_empty())?;
    if let Some(p) = ev.pending {
        ensure(p.step == head)?;
        return Ok(match ev.decisions.first() {
            Some(d) if !d.yes => Status::Plain(Plain {
                state: StateKind::Cancelled,
            }),
            Some(_) => Status::Plain(Plain {
                state: StateKind::Working,
            }),
            None if now < p.prompt.expires => Status::Confirm(Confirm {
                notice: p.notice,
                approver: p.approver.clone(),
                prompt: p.prompt.clone(),
            }),
            None => Status::Ended(Ended {
                notice: EndNotice::NoAnswer,
                owner: None,
            }),
        });
    }
    if chain.steps.is_empty() && ev.effects.is_empty() {
        return Ok(Status::Plain(Plain {
            state: StateKind::Waiting,
        }));
    }
    Ok(Status::Plain(Plain {
        state: StateKind::Working,
    }))
}

/// For a record whose evidence cannot be checked at all.
pub fn unchecked() -> Status {
    Status::Bare(Bare {
        notice: BareNotice::CannotCheck,
    })
}

#[cfg(test)]
mod outward_tests {
    use super::*;

    #[test]
    fn a_reader_sees_invalid_not_available_and_a_pass_challenge_and_nothing_else() {
        for kept in [INVALID, NOT_AVAILABLE, crate::profile::PASS_REQUIRED] {
            assert_eq!(outward::<()>(Err(kept)), Err(kept), "{}", kept.code());
        }
        for closed in ["unavailable", "access_denied", "stale_revision", "busy"] {
            assert_eq!(
                outward::<()>(Err(Failure(closed))),
                Err(CANNOT_CHECK),
                "{closed}"
            );
        }
        assert_eq!(outward(Ok(1)), Ok(1));
    }
}
