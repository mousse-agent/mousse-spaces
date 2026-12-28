//! A personal bot owner's yes or no to somebody who would come in through a
//! role or an office (desktop `RightAgreement`, `PendingAgreement`,
//! `groups.rights.agree`). Draft, not registered, not in
//! `PERMISSION_METHODS`.
//!
//! Semantics follow desktop `permissions/provenance.ts`: a personal bot's
//! role grant counts for a stay only when the right's `agreed` names that
//! exact role membership (`role`, `stay`, `joinId`), and a grant not to
//! everyone is void while `right.groupOwner` is not the Group's current
//! owner. [`pending`] lists what waits; [`decide`] checks one decision
//! against the live state and returns the rights it would write.
//!
//! Not here (open for architecture review): where the decided `agreed`
//! lists and the declined agreement IDs are kept (the owner's sealed
//! stream, beside the personal rights record), and the signed entry that
//! carries a decision. Nothing here writes.
use super::policy::{Member, PolicyState, Right, RoleMembership, Subject};
use crate::{Failure, Result, INVALID};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const STALE: Failure = Failure("stale_revision");
/// As `requests.rs` and `personal.rs`: a changed intent under one opId.
const CONFLICT: Failure = Failure("id_conflict");
const NOT_AVAILABLE: Failure = Failure("not_available");
const CANNOT_CHECK: Failure = Failure("cannot_check");

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    JoinedRole,
    NewGroupOwner,
}

/// Exactly a desktop `PendingAgreement`.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Pending {
    pub group_id: String,
    pub bot_id: String,
    pub expected_version: u64,
    pub agreement_id: String,
    pub kind: Kind,
    pub member_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_id: Option<String>,
    pub ability_ids: Vec<String>,
}

/// What one agreement is about, before it gets its ID.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct About {
    kind: Kind,
    stay: String,
    role: Option<String>,
    /// The role membership's join ID, or the Group owner's stay.
    binding: String,
}

/// The agreement ID binds the Group, bot, kind, person, role, the exact
/// role membership (or office holder) and the abilities, so any change to
/// one of them is a different agreement and an old answer lapses.
fn agreement_id(group: &str, bot: &str, about: &About, abilities: &[String]) -> String {
    let mut h = Sha256::new().chain_update(b"mousse agreement v1");
    for part in [
        group,
        bot,
        &about.stay,
        about.role.as_deref().unwrap_or(""),
        &about.binding,
    ] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    h.update([about.kind as u8]);
    for a in abilities {
        h.update((a.len() as u64).to_be_bytes());
        h.update(a.as_bytes());
    }
    hex::encode(&h.finalize()[..16])
}

fn member<'a>(state: &'a PolicyState, stay: &str) -> Option<&'a Member> {
    let mut found = state.members.iter().filter(|m| m.stay == stay);
    let one = found.next()?;
    found.next().is_none().then_some(one)
}

fn everyone(right: &Right) -> bool {
    right.to.contains(&Subject::Everyone)
}

/// The rights of one personal bot of `owner`, or `None` when the bot is not
/// theirs or not personal.
fn owned<'a>(state: &'a PolicyState, owner: &str, bot: &str) -> Option<Vec<&'a Right>> {
    let b = state.bots.iter().find(|b| b.id == bot)?;
    (b.owner.as_deref() == Some(owner))
        .then(|| state.rights.iter().filter(|r| r.bot == bot).collect())
}

/// What waits on `owner` for one bot, by agreement, with the abilities each
/// covers.
fn waiting(state: &PolicyState, owner: &str, rights: &[&Right]) -> BTreeMap<About, Vec<String>> {
    let mut out: BTreeMap<About, Vec<String>> = BTreeMap::new();
    for r in rights {
        if !everyone(r) && r.group_owner.as_deref() != Some(state.group_owner.as_str()) {
            let about = About {
                kind: Kind::NewGroupOwner,
                stay: state.group_owner.clone(),
                role: None,
                binding: state.group_owner.clone(),
            };
            out.entry(about).or_default().push(r.ability.clone());
        }
        for s in &r.to {
            let Subject::Role { role } = s else { continue };
            for m in state
                .roles
                .iter()
                .filter(|m| &m.role == role && m.stay != owner)
            {
                let agreed = r.agreed.iter().flatten().any(|a| a == m);
                if agreed {
                    continue;
                }
                let about = About {
                    kind: Kind::JoinedRole,
                    stay: m.stay.clone(),
                    role: Some(role.clone()),
                    binding: m.join_id.clone(),
                };
                out.entry(about).or_default().push(r.ability.clone());
            }
        }
    }
    for abilities in out.values_mut() {
        abilities.sort();
        abilities.dedup();
    }
    out
}

/// Every agreement waiting on `owner`, for the personal bots they own.
/// `versions` gives each bot's current rights version; `declined` holds
/// agreement IDs already answered no. Unknown people make the list unknown.
pub fn pending(
    state: &PolicyState,
    owner: &str,
    versions: &BTreeMap<String, u64>,
    declined: &[String],
) -> Result<Vec<Pending>> {
    if !state.current || member(state, owner).is_none() {
        return Err(CANNOT_CHECK);
    }
    let mut out = Vec::new();
    for bot in state
        .bots
        .iter()
        .filter(|b| b.owner.as_deref() == Some(owner))
    {
        let rights = owned(state, owner, &bot.id).ok_or(CANNOT_CHECK)?;
        let waits = waiting(state, owner, &rights);
        if waits.is_empty() {
            continue;
        }
        let version = *versions.get(&bot.id).ok_or(CANNOT_CHECK)?;
        for (about, abilities) in waits {
            let id = agreement_id(&state.group, &bot.id, &about, &abilities);
            if declined.contains(&id) {
                continue;
            }
            out.push(Pending {
                group_id: state.group.clone(),
                bot_id: bot.id.clone(),
                expected_version: version,
                agreement_id: id,
                kind: about.kind,
                member_id: member(state, &about.stay)
                    .ok_or(CANNOT_CHECK)?
                    .member_id
                    .clone(),
                role_id: about.role,
                ability_ids: abilities,
            });
        }
    }
    Ok(out)
}

/// `groups.rights.agree` input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub group_id: String,
    pub op_id: String,
    pub expected_version: u64,
    pub bot_id: String,
    pub agreement_id: String,
    pub yes: bool,
}

impl Decision {
    /// What an identical retry must repeat exactly.
    pub fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new().chain_update(b"mousse agree v1");
        for part in [
            &self.group_id,
            &self.op_id,
            &self.bot_id,
            &self.agreement_id,
        ] {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part.as_bytes());
        }
        h.update(self.expected_version.to_be_bytes());
        h.update([u8::from(self.yes)]);
        h.finalize().into()
    }
}

/// What a decision writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The bot's rights with the agreement added, each at its next version.
    Agreed(Vec<Right>),
    /// Nobody comes in; the agreement ID is kept as answered.
    Declined(String),
}

/// A decision already kept under its opId.
pub struct Decided<'a> {
    pub digest: [u8; 32],
    pub outcome: &'a Outcome,
}

/// Check one decision by `owner` against the live state and the bot's
/// current rights `version`.
///
/// - An opId already decided with the same digest returns that first
///   outcome, whatever changed since; with another digest, `id_conflict`.
/// - A version other than `expected_version` is `stale_revision`.
/// - The agreement must be waiting now, exactly: its ID binds the person,
///   role, membership and abilities, so a changed one is `stale_revision`.
pub fn decide(
    state: &PolicyState,
    owner: &str,
    version: u64,
    input: &Decision,
    prior: Option<Decided<'_>>,
) -> Result<Outcome> {
    if let Some(p) = prior {
        return if p.digest == input.digest() {
            Ok(p.outcome.clone())
        } else {
            Err(CONFLICT)
        };
    }
    if input.group_id != state.group || input.op_id.is_empty() || input.agreement_id.is_empty() {
        return Err(INVALID);
    }
    if !state.current || member(state, owner).is_none() {
        return Err(CANNOT_CHECK);
    }
    let rights = owned(state, owner, &input.bot_id).ok_or(NOT_AVAILABLE)?;
    if version != input.expected_version {
        return Err(STALE);
    }
    let (about, _) = waiting(state, owner, &rights)
        .into_iter()
        .find(|(about, abilities)| {
            agreement_id(&state.group, &input.bot_id, about, abilities) == input.agreement_id
        })
        .ok_or(STALE)?;
    if !input.yes {
        return Ok(Outcome::Declined(input.agreement_id.clone()));
    }
    let mut out = Vec::new();
    for r in rights {
        let mut next = r.clone();
        match about.kind {
            Kind::NewGroupOwner
                if !everyone(r) && r.group_owner.as_deref() != Some(&about.binding) =>
            {
                next.group_owner = Some(about.binding.clone());
            }
            Kind::JoinedRole
                if about
                    .role
                    .as_ref()
                    .is_some_and(|role| r.to.contains(&Subject::Role { role: role.clone() })) =>
            {
                let m = RoleMembership {
                    role: about.role.clone().unwrap_or_default(),
                    stay: about.stay.clone(),
                    join_id: about.binding.clone(),
                };
                let agreed = next.agreed.get_or_insert_with(Vec::new);
                if agreed.contains(&m) {
                    continue;
                }
                agreed.push(m);
                agreed.sort();
            }
            _ => continue,
        }
        next.version = r.version.checked_add(1).ok_or(INVALID)?;
        out.push(next);
    }
    Ok(Outcome::Agreed(out))
}

#[cfg(test)]
mod tests {
    use super::super::policy::Bot;
    use super::*;

    const G: &str = "g1";
    const OWNER: &str = "s-owner";

    fn m(stay: &str) -> Member {
        Member {
            member_id: format!("m-{stay}"),
            stay: stay.into(),
            guest: None,
            admin: None,
        }
    }

    fn right(ability: &str, to: Vec<Subject>, agreed: Option<Vec<RoleMembership>>) -> Right {
        Right {
            id: format!("r-{ability}"),
            version: 3,
            bot: "b1".into(),
            ability: ability.into(),
            ability_version: 1,
            scope: vec![],
            to,
            agreed,
            group_owner: Some(OWNER.into()),
            alone: None,
        }
    }

    fn join(role: &str, stay: &str, id: &str) -> RoleMembership {
        RoleMembership {
            role: role.into(),
            stay: stay.into(),
            join_id: id.into(),
        }
    }

    fn state() -> PolicyState {
        let design = Subject::Role {
            role: "design".into(),
        };
        PolicyState {
            current: true,
            group: G.into(),
            group_owner: OWNER.into(),
            members: vec![m(OWNER), m("s-sam"), m("s-ada")],
            roles: vec![join("design", "s-sam", "j1"), join("design", "s-ada", "j2")],
            places: vec![],
            bots: vec![Bot {
                id: "b1".into(),
                owner: Some(OWNER.into()),
                operators: None,
                paused: false,
            }],
            abilities: vec![],
            rights: vec![
                right(
                    "answer",
                    vec![design.clone()],
                    Some(vec![join("design", "s-sam", "j1")]),
                ),
                right("free_busy", vec![design], None),
            ],
            rights_version: "1".into(),
            source_version: "1".into(),
            now: 1,
        }
    }

    fn versions() -> BTreeMap<String, u64> {
        BTreeMap::from([("b1".into(), 7)])
    }

    fn decision(p: &Pending, yes: bool) -> Decision {
        Decision {
            group_id: G.into(),
            op_id: "op1".into(),
            expected_version: p.expected_version,
            bot_id: p.bot_id.clone(),
            agreement_id: p.agreement_id.clone(),
            yes,
        }
    }

    #[test]
    fn lists_each_unagreed_role_membership_with_its_abilities() {
        let list = pending(&state(), OWNER, &versions(), &[]).unwrap();
        let shape: Vec<_> = list
            .iter()
            .map(|p| {
                (
                    p.kind,
                    p.member_id.as_str(),
                    p.role_id.as_deref(),
                    p.ability_ids.clone(),
                    p.expected_version,
                )
            })
            .collect();
        assert_eq!(
            shape,
            vec![
                (
                    Kind::JoinedRole,
                    "m-s-ada",
                    Some("design"),
                    vec!["answer".into(), "free_busy".into()],
                    7
                ),
                (
                    Kind::JoinedRole,
                    "m-s-sam",
                    Some("design"),
                    vec!["free_busy".into()],
                    7
                ),
            ]
        );
        // Only the bot's owner is asked.
        assert!(pending(&state(), "s-sam", &versions(), &[])
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_new_group_owner_waits_once_for_every_grant_not_to_everyone() {
        let mut s = state();
        s.group_owner = "s-ada".into();
        s.rights.push(right("files", vec![Subject::Everyone], None));
        let list = pending(&s, OWNER, &versions(), &[]).unwrap();
        let office: Vec<_> = list
            .iter()
            .filter(|p| p.kind == Kind::NewGroupOwner)
            .collect();
        assert_eq!(office.len(), 1);
        assert_eq!(office[0].member_id, "m-s-ada");
        assert_eq!(
            office[0].ability_ids,
            vec!["answer".to_string(), "free_busy".into()]
        );
        let Outcome::Agreed(rights) =
            decide(&s, OWNER, 7, &decision(office[0], true), None).unwrap()
        else {
            panic!()
        };
        assert_eq!(rights.len(), 2);
        assert!(rights
            .iter()
            .all(|r| r.group_owner.as_deref() == Some("s-ada") && r.version == 4));
    }

    #[test]
    fn yes_adds_exactly_that_membership_to_each_covered_right() {
        let s = state();
        let ada = pending(&s, OWNER, &versions(), &[]).unwrap().remove(0);
        let Outcome::Agreed(rights) = decide(&s, OWNER, 7, &decision(&ada, true), None).unwrap()
        else {
            panic!()
        };
        assert_eq!(rights.len(), 2);
        for r in &rights {
            assert!(r
                .agreed
                .as_ref()
                .unwrap()
                .contains(&join("design", "s-ada", "j2")));
            assert_eq!(r.version, 4);
        }
        // Applied, nothing waits for Ada any more.
        let mut after = s.clone();
        after.rights = rights;
        let left = pending(&after, OWNER, &versions(), &[]).unwrap();
        assert!(left.iter().all(|p| p.member_id != "m-s-ada"));
    }

    #[test]
    fn no_grants_nothing_and_is_kept_as_answered() {
        let s = state();
        let ada = pending(&s, OWNER, &versions(), &[]).unwrap().remove(0);
        let out = decide(&s, OWNER, 7, &decision(&ada, false), None).unwrap();
        assert_eq!(out, Outcome::Declined(ada.agreement_id.clone()));
        let left = pending(&s, OWNER, &versions(), &[ada.agreement_id]).unwrap();
        assert!(left.iter().all(|p| p.member_id != "m-s-ada"));
    }

    #[test]
    fn stale_version_or_changed_membership_is_stale_revision() {
        let s = state();
        let ada = pending(&s, OWNER, &versions(), &[]).unwrap().remove(0);
        assert_eq!(
            decide(&s, OWNER, 8, &decision(&ada, true), None),
            Err(STALE)
        );
        // Ada left the role and rejoined: a new join ID, so the old answer lapses.
        let mut rejoined = s.clone();
        rejoined.roles[1].join_id = "j3".into();
        assert_eq!(
            decide(&rejoined, OWNER, 7, &decision(&ada, true), None),
            Err(STALE)
        );
        // The role lost an ability: the agreement no longer names exactly what it grants.
        let mut narrowed = s.clone();
        narrowed.rights.retain(|r| r.ability != "free_busy");
        assert_eq!(
            decide(&narrowed, OWNER, 7, &decision(&ada, true), None),
            Err(STALE)
        );
        // Removed from the role.
        let mut gone = s;
        gone.roles.retain(|r| r.stay != "s-ada");
        assert_eq!(
            decide(&gone, OWNER, 7, &decision(&ada, true), None),
            Err(STALE)
        );
    }

    #[test]
    fn only_the_bots_owner_may_decide_and_unchecked_state_holds() {
        let s = state();
        let ada = pending(&s, OWNER, &versions(), &[]).unwrap().remove(0);
        assert_eq!(
            decide(&s, "s-sam", 7, &decision(&ada, true), None),
            Err(NOT_AVAILABLE)
        );
        let mut departed = s.clone();
        departed.members.retain(|m| m.stay != OWNER);
        assert_eq!(
            decide(&departed, OWNER, 7, &decision(&ada, true), None),
            Err(CANNOT_CHECK)
        );
        let mut old = s;
        old.current = false;
        assert_eq!(
            decide(&old, OWNER, 7, &decision(&ada, true), None),
            Err(CANNOT_CHECK)
        );
        assert_eq!(pending(&old, OWNER, &versions(), &[]), Err(CANNOT_CHECK));
    }

    #[test]
    fn an_exact_retry_returns_the_first_outcome_and_a_changed_one_conflicts() {
        let s = state();
        let ada = pending(&s, OWNER, &versions(), &[]).unwrap().remove(0);
        let input = decision(&ada, true);
        let first = decide(&s, OWNER, 7, &input, None).unwrap();
        // After it was applied the version moved and nothing waits: the retry still answers the same.
        let prior = || {
            Some(Decided {
                digest: input.digest(),
                outcome: &first,
            })
        };
        assert_eq!(decide(&s, OWNER, 8, &input, prior()).unwrap(), first);
        let changed = Decision {
            yes: false,
            ..input.clone()
        };
        assert_eq!(
            decide(&s, OWNER, 7, &changed, prior()),
            Err(Failure("id_conflict"))
        );
    }
}
