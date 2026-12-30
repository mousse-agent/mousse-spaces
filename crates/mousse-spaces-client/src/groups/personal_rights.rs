//! D2/D3: a personal bot's choices live only in its owner's sealed record.
//! PENDING review.
//!
//! The owner stream "personal" holds, per bot, the admission
//! (`personal.admit`, rights version 1) and every later save
//! (`personal.rights` at the next rights version). The record with the
//! highest version is the bot's rights: holders with their exact agreed
//! joins, skills with their text, about, private-answer holders, and each
//! calendar ability's scope, tool approvals and `alone`. The Group server
//! keeps only the rights version (`personal.rights.version`) and never a
//! holder of a personal bot.
//!
//! A save that names anything this record can't keep (a skill whose text
//! the owner never chose here, an unknown ability) is refused, never
//! dropped. Non-owners never see holders.
use super::personal::{check, Admission, Grant, Join, Skill, Snapshot, Tool, CANNOT_CHECK, STALE};
use crate::{Result, INVALID};
use serde::Deserialize;
use serde_json::{json, Value};

pub(super) const RIGHTS: &str = "personal.rights";
const ADMIT: &str = "personal.admit";

/// The bot's rights: the record at the highest version in `plains` (the
/// verified plaintexts of the owner stream "personal"). Two records at one
/// version that differ: `cannot_check`.
pub(super) fn latest(plains: &[Vec<u8>], bot: &str) -> Result<Option<(u64, Admission)>> {
    let mut best: Option<(u64, Admission, Value)> = None;
    for p in plains {
        let v: Value = serde_json::from_slice(p).map_err(|_| CANNOT_CHECK)?;
        if v["botId"] != bot {
            continue;
        }
        let version = match v["kind"].as_str() {
            Some(ADMIT) => 1,
            Some(RIGHTS) => v["rightsVersion"].as_u64().ok_or(CANNOT_CHECK)?,
            _ => continue,
        };
        let body = v["admission"].clone();
        let admission: Admission =
            serde_json::from_value(body.clone()).map_err(|_| CANNOT_CHECK)?;
        match &best {
            Some((at, _, seen)) if *at == version && *seen != body => return Err(CANNOT_CHECK),
            Some((at, ..)) if *at >= version => {}
            _ => best = Some((version, admission, body)),
        }
    }
    Ok(best.map(|(v, a, _)| (v, a)))
}

/// One save's sealed plaintext.
pub(super) fn record(group: &str, bot: &str, op: &str, version: u64, body: &Admission) -> Vec<u8> {
    json!({"kind": RIGHTS, "version": 0, "groupId": group, "botId": bot, "opId": op,
        "rightsVersion": version, "admission": body})
    .to_string()
    .into_bytes()
}

fn holder(subject: &Value) -> Result<Value> {
    Ok(match subject {
        Value::String(s) if s == "everyone" => json!({"kind": "everyone"}),
        Value::Object(m) if m.contains_key("role") => json!({"kind": "role", "roleId": m["role"]}),
        Value::Object(m) if m.contains_key("person") => {
            json!({"kind": "person", "memberId": m["person"]})
        }
        _ => return Err(CANNOT_CHECK),
    })
}

fn kind(ability: &str) -> &'static str {
    match ability {
        "free_busy" => "read",
        "create_event" => "act",
        _ => "answer",
    }
}

/// `groups.rights.read` for the bot's owner, from the sealed record. Names
/// and descriptions of skills, calendars and tools are the desktop's own.
/// `group_owner`: the current Group owner's member ID, from the live roster.
pub(super) fn project(
    group: &str,
    bot: &str,
    version: u64,
    a: &Admission,
    group_owner: &str,
) -> Result<Value> {
    let mut abilities = Vec::new();
    let mut private = None;
    for g in &a.grants {
        let to = g.to.iter().map(holder).collect::<Result<Vec<_>>>()?;
        if g.ability == "private_answers" {
            private = Some(to);
            continue;
        }
        let mut ability = json!({"abilityId": g.ability, "kind": kind(&g.ability),
            "version": g.ability_version, "to": to});
        if !g.scope.is_empty() {
            ability["scope"] = json!(g
                .scope
                .iter()
                .map(|id| json!({"id": id, "on": !g.off.contains(id)}))
                .collect::<Vec<_>>());
        }
        if let Some(tools) = &g.tools {
            ability["tools"] = json!(tools
                .iter()
                .map(|t| json!({"id": t.id, "digest": t.digest}))
                .collect::<Vec<_>>());
        }
        if g.alone {
            ability["alone"] = json!(true);
        }
        abilities.push(ability);
    }
    let mut out = json!({"groupId": group, "botId": bot, "version": version, "personal": true,
        "set": true, "about": a.about,
        "skills": a.skills.iter().map(|s| json!({"id": s.id, "on": s.on})).collect::<Vec<_>>(),
        "abilities": abilities, "groupOwner": group_owner,
        "agreements": [], "canEdit": true});
    if let Some(p) = private {
        out["privateAnswers"] = json!(p);
    }
    Ok(out)
}

/// One ability of the contract's `BotRightsChange`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Ability {
    pub ability_id: String,
    pub version: u64,
    pub to: Vec<Value>,
    #[serde(default)]
    pub scope: Option<Vec<String>>,
    #[serde(default)]
    pub tools: Option<Vec<Tool>>,
    #[serde(default)]
    pub alone: Option<bool>,
}

/// What a personal save may change, all of it kept in the sealed record.
#[derive(Clone, Copy)]
pub(super) struct Change<'a> {
    pub about: &'a str,
    pub skills: &'a [String],
    pub abilities: &'a [Ability],
    pub private_answers: Option<&'a [Value]>,
}

/// A contract holder (`{kind: everyone|role|person}`) as a sealed subject,
/// with the exact joins it agrees to when it is a role.
fn subject(h: &Value, live: &Snapshot, agreed: &mut Vec<Join>) -> Result<Value> {
    match h["kind"].as_str() {
        Some("everyone") => Ok(json!("everyone")),
        Some("role") => {
            let id = h["roleId"].as_str().ok_or(INVALID)?;
            let role = live.roles.iter().find(|r| r.id == id).ok_or(STALE)?;
            agreed.extend(role.joins.iter().cloned());
            Ok(json!({"role": id}))
        }
        Some("person") => {
            let id = h["memberId"].as_str().ok_or(INVALID)?;
            if !live.members.iter().any(|m| m.member_id == id) {
                return Err(STALE);
            }
            Ok(json!({"person": id, "stay": id}))
        }
        _ => Err(INVALID),
    }
}

fn grant(ability: &str, to: &[Value], live: &Snapshot) -> Result<Grant> {
    let mut agreed = Vec::new();
    let to = to
        .iter()
        .map(|h| subject(h, live, &mut agreed))
        .collect::<Result<Vec<_>>>()?;
    Ok(Grant {
        ability: ability.into(),
        ability_version: 1,
        scope: Vec::new(),
        to,
        agreed,
        group_owner: live.group_owner.clone(),
        alone: false,
        tools: None,
        off: Vec::new(),
    })
}

/// The next sealed body: `prev` changed as asked, against the live roster
/// at exactly the roles version shown. Refused, never dropped: a skill
/// whose text was never chosen here, an ability outside the catalogue, a
/// calendar scope without each tool approval.
pub(super) fn next(prev: &Admission, c: &Change, live: &Snapshot) -> Result<Admission> {
    // The owner's whole chosen set stays, ticked or not, with its text: an
    // unticked skill can be ticked again. One never chosen here: refused.
    if c.skills
        .iter()
        .any(|id| !prev.skills.iter().any(|s| &s.id == id))
    {
        return Err(INVALID);
    }
    let skills = prev
        .skills
        .iter()
        .map(|s| Skill {
            on: c.skills.contains(&s.id),
            ..s.clone()
        })
        .collect();
    let mut grants = Vec::new();
    for a in c.abilities {
        if a.version != 1
            || !matches!(
                a.ability_id.as_str(),
                "answer" | "free_busy" | "create_event"
            )
        {
            return Err(INVALID);
        }
        let mut g = grant(&a.ability_id, &a.to, live)?;
        let scope = a.scope.clone().unwrap_or_default();
        if a.ability_id == "answer" {
            if !scope.is_empty() || a.tools.is_some() || a.alone == Some(true) {
                return Err(INVALID);
            }
        } else {
            // A newly supplied digest is the desktop's live check. A scope
            // entry without one is kept from before, OFF, never refused, so
            // removing someone's rights never waits on a missing tool. One
            // never chosen before has nothing to keep: refused.
            let supplied = a.tools.clone().unwrap_or_default();
            if supplied.iter().any(|t| !scope.contains(&t.id)) {
                return Err(INVALID);
            }
            let before = prev.grants.iter().find(|p| p.ability == a.ability_id);
            let mut tools = Vec::with_capacity(scope.len());
            for id in &scope {
                if let Some(t) = supplied.iter().find(|t| &t.id == id) {
                    tools.push(t.clone());
                    continue;
                }
                let kept = before
                    .and_then(|p| p.tools.as_ref())
                    .and_then(|ts| ts.iter().find(|t| &t.id == id))
                    .ok_or(INVALID)?;
                tools.push(kept.clone());
                g.off.push(id.clone());
            }
            g.scope = scope;
            g.tools = Some(tools);
            g.alone = a.alone.unwrap_or(false);
        }
        grants.push(g);
    }
    if let Some(p) = c.private_answers {
        grants.push(grant("private_answers", p, live)?);
    }
    let body = Admission {
        owner: live.owner.clone(),
        name: prev.name.clone(),
        about: c.about.into(),
        skills,
        grants,
    };
    check(&body, live)?;
    Ok(body)
}

/// Whether `asker` may ask the bot for an answer now, by the sealed record:
/// its owner while the bot is not `paused` and an `answer` grant exists
/// ("Only me" is `to: []`), as `approval_source::may_ask`; everyone; by
/// name; or through a role only on a join the owner agreed to that still
/// holds now (leaving and coming back is a new join, and somebody added
/// later has none).
pub(super) fn may_answer(a: &Admission, live: &Snapshot, asker: &str, paused: bool) -> bool {
    let Some(g) = a.grants.iter().find(|g| g.ability == "answer") else {
        return false;
    };
    if asker == a.owner {
        return !paused;
    }
    if !live.members.iter().any(|m| m.member_id == asker) {
        return false;
    }
    g.to.iter().any(|s| match s {
        Value::String(e) => e == "everyone",
        Value::Object(m) => {
            if let Some(p) = m.get("person").and_then(Value::as_str) {
                return p == asker;
            }
            let Some(role) = m.get("role").and_then(Value::as_str) else {
                return false;
            };
            g.agreed.iter().any(|j| {
                j.role == role
                    && j.stay == asker
                    && live
                        .roles
                        .iter()
                        .any(|r| r.id == role && r.joins.contains(j))
            })
        }
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::super::personal::{join_id, Member, Role};
    use super::*;

    fn h(n: u8) -> String {
        hex::encode([n; 16])
    }

    fn live(design: &[(u8, u64)]) -> Snapshot {
        Snapshot {
            group_id: "g1".into(),
            roles_version: 5,
            owner: h(1),
            group_owner: h(2),
            members: [1, 2, 3, 4]
                .iter()
                .map(|n| Member {
                    member_id: h(*n),
                    admin: false,
                })
                .collect(),
            roles: vec![Role {
                id: h(7),
                joins: design
                    .iter()
                    .map(|(m, at)| Join {
                        role: h(7),
                        stay: h(*m),
                        join_id: join_id(&[9; 16], &[7; 16], &[*m; 16], *at),
                    })
                    .collect(),
            }],
        }
    }

    fn admitted() -> Admission {
        Admission {
            owner: h(1),
            name: "Notes".into(),
            about: "".into(),
            skills: vec![
                Skill {
                    id: "s1".into(),
                    text: "Be brief".into(),
                    on: true,
                },
                Skill {
                    id: "s2".into(),
                    text: "Cite notes".into(),
                    on: true,
                },
            ],
            grants: vec![],
        }
    }

    fn design() -> Vec<Ability> {
        vec![Ability {
            ability_id: "answer".into(),
            version: 1,
            to: vec![json!({"kind": "role", "roleId": h(7)})],
            scope: None,
            tools: None,
            alone: None,
        }]
    }

    #[test]
    fn a_save_keeps_a_stored_name_of_any_length() {
        let now = live(&[(3, 2)]);
        let abilities = design();
        let change = Change {
            about: "",
            skills: &[],
            abilities: &abilities,
            private_answers: None,
        };
        // Past the 64 new admissions keep to, and ten times that.
        for n in [65, 650] {
            let mut prev = admitted();
            prev.name = "n".repeat(n);
            let body = next(&prev, &change, &now).unwrap();
            assert_eq!(body.name, prev.name);
        }
        // Still checked: a blank name.
        let mut blank = admitted();
        blank.name = "  ".into();
        assert!(next(&blank, &change, &now).is_err());
    }

    #[test]
    fn a_save_keeps_every_choice_and_refuses_what_it_cannot_keep() {
        let now = live(&[(3, 2)]);
        let abilities = design();
        let skills = ["s1".to_string()];
        let change = Change {
            about: "Ask me about notes",
            skills: &skills,
            abilities: &abilities,
            private_answers: Some(&[]),
        };
        let body = next(&admitted(), &change, &now).unwrap();
        assert_eq!(body.skills[0].text, "Be brief");
        assert_eq!(body.about, "Ask me about notes");
        assert_eq!(body.grants[0].agreed, now.roles[0].joins);
        let read = project("g1", "b", 2, &body, &h(2)).unwrap();
        assert_eq!(
            read["abilities"][0]["to"],
            json!([{"kind": "role", "roleId": h(7)}])
        );
        assert_eq!(read["privateAnswers"], json!([]));
        assert_eq!(
            (read["personal"].clone(), read["set"].clone()),
            (json!(true), json!(true))
        );
        // A skill whose text was never chosen here, or an unknown ability.
        let unknown = ["s9".to_string()];
        let bad = Change {
            skills: &unknown,
            ..change
        };
        assert_eq!(next(&admitted(), &bad, &now).err(), Some(INVALID));
        let mut odd = design();
        odd[0].ability_id = "deploy".into();
        let bad = Change {
            abilities: &odd,
            skills: &skills,
            ..change
        };
        assert_eq!(next(&admitted(), &bad, &now).err(), Some(INVALID));
        // A calendar scope without its tool approval.
        let cal = vec![Ability {
            ability_id: "free_busy".into(),
            version: 1,
            to: vec![],
            scope: Some(vec!["c1".into()]),
            tools: None,
            alone: None,
        }];
        let bad = Change {
            abilities: &cal,
            skills: &skills,
            ..change
        };
        assert_eq!(next(&admitted(), &bad, &now).err(), Some(INVALID));
    }

    #[test]
    fn only_the_highest_version_counts_and_a_fork_cannot_be_checked() {
        let a = record("g1", "b", "op1", 2, &admitted());
        let mut changed = admitted();
        changed.about = "other".into();
        let b = record("g1", "b", "op2", 3, &changed);
        let (v, got) = latest(&[a.clone(), b.clone()], "b").unwrap().unwrap();
        assert_eq!((v, got.about.as_str()), (3, "other"));
        let fork = record("g1", "b", "op3", 3, &admitted());
        assert_eq!(latest(&[a, b, fork], "b").err(), Some(CANNOT_CHECK));
        assert!(latest(&[], "b").unwrap().is_none());
    }

    #[test]
    fn only_an_empty_initial_grants_list_gets_answer_at_only_me() {
        use super::super::personal::only_me;
        let shown = live(&[]);
        // No grants at all: ordinary `answer` v1 at Only me, nothing else.
        let mut fresh = admitted();
        only_me(&mut fresh, &shown);
        assert_eq!(fresh.grants.len(), 1, "{:?}", fresh.grants);
        let g = &fresh.grants[0];
        assert_eq!((g.ability.as_str(), g.ability_version), ("answer", 1));
        assert!(g.to.is_empty() && g.agreed.is_empty() && g.scope.is_empty());
        assert_eq!(g.group_owner, shown.group_owner);
        assert!(!g.alone && g.tools.is_none() && g.off.is_empty());
        assert!(!fresh.grants.iter().any(|g| g.ability == "private_answers"));
        // Applied again (a replay): unchanged.
        let again = fresh.clone();
        only_me(&mut fresh, &shown);
        assert_eq!(
            serde_json::to_value(&fresh.grants).unwrap(),
            serde_json::to_value(&again.grants).unwrap()
        );
        // Any other initial list is kept exactly as given, even without
        // `answer`: nothing is made up for it.
        let mut other = admitted();
        other.grants = vec![Grant {
            ability: "free_busy".into(),
            ability_version: 1,
            scope: vec![],
            to: vec![],
            agreed: vec![],
            group_owner: h(2),
            alone: false,
            tools: None,
            off: vec![],
        }];
        let given = serde_json::to_value(&other.grants).unwrap();
        only_me(&mut other, &shown);
        assert_eq!(serde_json::to_value(&other.grants).unwrap(), given);
    }

    #[test]
    fn the_owner_is_answered_only_by_an_unpaused_bot_with_an_answer_right() {
        let shown = live(&[]);
        // "Only me": an answer ability given to nobody else.
        let mut only_me = admitted();
        only_me.grants = vec![Grant {
            ability: "answer".into(),
            ability_version: 1,
            scope: vec![],
            to: vec![],
            agreed: vec![],
            group_owner: h(2),
            alone: false,
            tools: None,
            off: vec![],
        }];
        assert!(may_answer(&only_me, &shown, &h(1), false));
        // Nobody else, member or not.
        assert!(!may_answer(&only_me, &shown, &h(3), false));
        // Paused: not even its owner.
        assert!(!may_answer(&only_me, &shown, &h(1), true));
        // No answer right at all: nobody, its owner included.
        let none = admitted();
        assert!(none.grants.is_empty());
        assert!(!may_answer(&none, &shown, &h(1), false));
        assert!(!may_answer(&none, &shown, &h(3), false));
    }

    #[test]
    fn a_reply_is_authorized_only_on_an_agreed_join_that_still_holds() {
        let shown = live(&[(3, 2)]);
        let abilities = design();
        let change = Change {
            about: "",
            skills: &[],
            abilities: &abilities,
            private_answers: None,
        };
        let body = next(&admitted(), &change, &shown).unwrap();
        assert!(may_answer(&body, &shown, &h(1), false));
        assert!(may_answer(&body, &shown, &h(3), false));
        // Kim added to Design afterwards: no agreed join.
        let later = live(&[(3, 2), (4, 6)]);
        assert!(!may_answer(&body, &later, &h(4), false));
        // Ana left Design and came back: a new join, not the agreed one.
        let rejoined = live(&[(3, 8)]);
        assert!(!may_answer(&body, &rejoined, &h(3), false));
        // Not in the Group any more.
        let mut gone = shown.clone();
        gone.members.retain(|m| m.member_id != h(3));
        assert!(!may_answer(&body, &gone, &h(3), false));
    }

    #[test]
    fn unticked_skills_stay_and_the_group_owner_is_always_named() {
        let now = live(&[]);
        let one = ["s1".to_string()];
        let change = Change {
            about: "",
            skills: &one,
            abilities: &[],
            private_answers: None,
        };
        let body = next(&admitted(), &change, &now).unwrap();
        assert_eq!(body.skills.len(), 2);
        assert!(body.skills[0].on && !body.skills[1].on);
        assert_eq!(body.skills[1].text, "Cite notes");
        // Ticked again later, from the kept text.
        let both = ["s1".to_string(), "s2".to_string()];
        let again = next(
            &body,
            &Change {
                skills: &both,
                ..change
            },
            &now,
        )
        .unwrap();
        assert!(again.skills.iter().all(|s| s.on));
        // No grants at all: the Group owner still comes from the live roster.
        let read = project("g1", "b", 2, &body, &now.group_owner).unwrap();
        assert_eq!(read["groupOwner"], json!(h(2)));
        assert_eq!(
            read["skills"],
            json!([{"id": "s1", "on": true}, {"id": "s2", "on": false}])
        );
    }

    #[test]
    fn a_calendar_whose_tool_is_gone_is_kept_off_and_never_blocks_a_removal() {
        let now = live(&[(3, 2)]);
        let digest = |n: u8| hex::encode([n; 32]);
        let first = vec![Ability {
            ability_id: "free_busy".into(),
            version: 1,
            to: vec![json!({"kind": "person", "memberId": h(3)})],
            scope: Some(vec!["c1".into()]),
            tools: Some(vec![Tool {
                id: "c1".into(),
                digest: digest(1),
            }]),
            alone: None,
        }];
        let change = Change {
            about: "",
            skills: &[],
            abilities: &first,
            private_answers: None,
        };
        let body = next(&admitted(), &change, &now).unwrap();
        // The tool is gone now: no digest supplied, and Ana is removed.
        let removal = vec![Ability {
            ability_id: "free_busy".into(),
            version: 1,
            to: vec![],
            scope: Some(vec!["c1".into()]),
            tools: None,
            alone: None,
        }];
        let kept = next(
            &body,
            &Change {
                abilities: &removal,
                ..change
            },
            &now,
        )
        .unwrap();
        let g = &kept.grants[0];
        assert!(g.to.is_empty());
        assert_eq!(g.off, ["c1"]);
        assert_eq!(g.tools.as_ref().unwrap()[0].digest, digest(1));
        let read = project("g1", "b", 3, &kept, &now.group_owner).unwrap();
        assert_eq!(
            read["abilities"][0]["scope"],
            json!([{"id": "c1", "on": false}])
        );
        // A calendar never chosen before has nothing to keep: refused.
        let mut new = removal;
        new[0].scope = Some(vec!["c9".into()]);
        assert_eq!(
            next(
                &body,
                &Change {
                    abilities: &new,
                    ..change
                },
                &now
            )
            .err(),
            Some(INVALID)
        );
    }
}
