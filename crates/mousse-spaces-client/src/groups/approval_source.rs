//! What an approval card is about, from verified native reads: the
//! approvals engine's `Ports::current` and `Ports::agreements` (desktop
//! `approvals/ownerStream.ts` `DraftContext`, `checkReaders`,
//! `PendingAgreement`).
//!
//! A request is one reply in a private conversation that asks this owner's
//! personal bot; its ID is that reply's message ID (hex). Everything in the
//! context comes from reads checked here, never from the caller:
//! - the reply: located with `private.find`, opened under a verified key
//!   record (`private_open`), its signed message naming its author;
//! - the place: the conversation as the server lists it to this reader
//!   (readers, bots, audience version), shaped as `GroupAudience` exactly
//!   as `groups.private.*` shape it, one stay per reader;
//! - the rights: the Group's verified policy state (`GroupSource`: the
//!   keeper log, or live server reads for a local-authority Group), which
//!   gives the rights and source versions and whether the asker may have
//!   private answers repeated today.
//!
//! A request asked in a channel is not offered a card here: a card's reply
//! is published into a private conversation only.
use super::approvals::{Audience, Context, Release};
use super::policy::{PolicyState, Subject};
use crate::{Failure, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use spaces_client::GroupDirectory;
use spaces_core::Id;
use std::collections::BTreeMap;

const CHECK: Failure = Failure("cannot_check");

fn id16(s: &str) -> Result<Id> {
    hex::decode(s)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(CHECK)
}

/// Whether `asker` may have this bot's private answers repeated today.
pub(crate) fn can_today(state: &PolicyState, bot: &str, asker: &str) -> bool {
    holds(state, bot, "private_answers", asker)
}

/// Whether `asker` may ask this bot at all now (its `answer` right). A
/// request whose asker lost it gets no card, however it arrived.
///
/// The bot's owner is never a literal holder of its `answer` right ("Only
/// me" is `to: []`): they may ask while the verified state names them as
/// its owner, it is not paused, and an `answer` right exists. Everyone else
/// must hold it (named, an agreed role membership, or everyone).
pub(crate) fn may_ask(state: &PolicyState, bot: &str, asker: &str) -> bool {
    let owner = state
        .bots
        .iter()
        .any(|b| b.id == bot && b.owner.as_deref() == Some(asker) && !b.paused);
    let answer = state
        .rights
        .iter()
        .any(|r| r.bot == bot && r.ability == "answer");
    (owner && answer) || holds(state, bot, "answer", asker)
}

/// Whether `asker` holds `ability` of this bot: a right naming them
/// directly, everyone, or a role whose membership the right's owner agreed
/// to (a personal bot's role grant counts only when agreed).
fn holds(state: &PolicyState, bot: &str, ability: &str, asker: &str) -> bool {
    state
        .rights
        .iter()
        .filter(|r| r.bot == bot && r.ability == ability && in_term(state, r))
        .any(|r| {
            r.to.iter().any(|s| match s {
                Subject::Everyone => true,
                Subject::Person { stay, .. } => stay == asker,
                Subject::Role { role } => r.agreed.as_ref().is_some_and(|agreed| {
                    agreed.iter().any(|m| m.role == *role && m.stay == asker)
                }),
            })
        })
}

/// Whether a right counts in the owner term the state is judged in
/// (`agree::in_term`): open to everyone, or agreed in exactly this term for
/// exactly this Group owner. A grant from an earlier term holds nothing
/// until the bot's owner agrees to the new owner's term (`new_group_owner`);
/// it is never silently reused. A state judged in no term (`None`) has no
/// owner term to hold a grant to.
pub(crate) fn in_term(state: &PolicyState, r: &super::policy::Right) -> bool {
    let Some(term) = state.group_owner_term else {
        return true;
    };
    r.to.contains(&Subject::Everyone)
        || (r.group_owner.as_deref() == Some(state.group_owner.as_str())
            && r.group_owner_term == Some(term))
}

/// Whether a right of `ability` names `asker` directly (not everyone, not a
/// role): an explicit grant, in the owner term the state is judged in
/// ([`in_term`]), as for [`holds`]. After a transfer the new Group owner
/// reads every private conversation, so an earlier term's grant never
/// releases a reply without a decision.
fn named(state: &PolicyState, bot: &str, ability: &str, asker: &str) -> bool {
    state
        .rights
        .iter()
        .filter(|r| r.bot == bot && r.ability == ability && in_term(state, r))
        .any(|r| {
            r.to.iter()
                .any(|s| matches!(s, Subject::Person { stay, .. } if stay == asker))
        })
}

/// `owner_only`: a conversation of the owner and their bot alone, so the
/// answer reaches nobody else. Otherwise an approval is needed. (The read
/// set of another person's sources is not seen here, so `others_source` is
/// never claimed.)
pub(crate) fn release(audience: &Audience, owner: &str, bot: &str) -> Release {
    let only_owner = audience.readers.len() == 1 && audience.readers[0].member_id == owner;
    let only_bot = audience.bots.len() == 1 && audience.bots[0].bot_id == bot;
    if !audience.everyone && !audience.later_read_earlier && only_owner && only_bot {
        Release::OwnerOnly
    } else {
        Release::Approval
    }
}

/// The release a card gets from the verified state now. `owner_only` (the
/// reply goes out once drafted, with no decision) only when the asker is the
/// bot's current owner, the conversation holds that owner and that bot
/// alone (no everyone, no later readers), the state names this owner as the
/// bot's, unpaused, and the owner holds both its `answer` and an explicit
/// `private_answers` grant. Anything else needs the owner's decision.
pub(crate) fn release_now(
    state: &PolicyState,
    audience: &Audience,
    owner: &str,
    bot: &str,
    asker: &str,
) -> Release {
    let owned = state
        .bots
        .iter()
        .any(|b| b.id == bot && b.owner.as_deref() == Some(owner) && !b.paused);
    let alone = release(audience, owner, bot) == Release::OwnerOnly;
    if alone
        && owned
        && asker == owner
        && may_ask(state, bot, asker)
        && named(state, bot, "private_answers", asker)
    {
        Release::OwnerOnly
    } else {
        Release::Approval
    }
}

/// Every agreement waiting on `owner` (their stay) for their personal bots,
/// as desktop `PendingAgreement`s; `[]` when none waits. Each bot's
/// expected version is the newest version of its rights.
pub(crate) fn agreements(state: &PolicyState, owner: &str) -> Result<Vec<Value>> {
    let mut versions: BTreeMap<String, u64> = BTreeMap::new();
    for bot in state
        .bots
        .iter()
        .filter(|b| b.owner.as_deref() == Some(owner))
    {
        let newest = state
            .rights
            .iter()
            .filter(|r| r.bot == bot.id)
            .map(|r| r.version)
            .max()
            .unwrap_or(0);
        versions.insert(bot.id.clone(), newest);
    }
    // Declined agreements have no store yet: nothing is skipped.
    let pending = super::agreements::pending(state, owner, &versions, &[])?;
    pending
        .into_iter()
        .map(|p| serde_json::to_value(p).map_err(|_| CHECK))
        .collect()
}

/// The question's version: its message ID and exact words. A reply cannot
/// be edited, so this changes only if the reply is another one.
fn question_version(message: &Id, text: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"mousse approval question v1");
    h.update(message);
    h.update((text.len() as u64).to_be_bytes());
    h.update(text.as_bytes());
    hex::encode(h.finalize())
}

/// This member's personal bot the request asks: among the conversation's
/// bots, one the directory records as this member's personal bot, the one
/// the reply mentions when more than one is there.
fn asked_bot(d: &GroupDirectory, bots: &[Id], mentions: &[Id]) -> Option<Id> {
    let mine: Vec<Id> = bots
        .iter()
        .copied()
        .filter(|b| {
            d.bots
                .iter()
                .any(|x| x.id == *b && x.personal && x.owner_member_id == d.my_member_id)
        })
        .collect();
    match mine.as_slice() {
        [one] => Some(*one),
        _ => mine.into_iter().find(|b| mentions.contains(b)),
    }
}

/// The context of request `request` (a reply's message ID), or `None` when
/// it is not one this owner decides (gone, not a person's reply, not
/// asking their personal bot, or the asker left).
pub(crate) async fn context(
    client: &mut spaces_client::Client<'_, crate::profile::Binding>,
    seal: &mousse_net_core::identity::SoftwareKey,
    handle: &str,
    state: &PolicyState,
    request: &str,
) -> Result<Option<Context>> {
    let message = id16(request)?;
    let Some((conversation, seq)) = client.private_find(message).await? else {
        return Ok(None);
    };
    let opened = client
        .private_open(conversation, seq.saturating_sub(1), seal)
        .await?;
    let Some(reply) = opened.replies.iter().find(|r| r.message.id == message) else {
        return Ok(None);
    };
    // A person asks; a bot's own reply is never a request.
    if reply.bot.is_some() {
        return Ok(None);
    }
    let d = client.group_directory().await?;
    let c = super::private::find(client, &d, conversation).await?;
    let me = d.my_member_id;
    let Some(bot) = asked_bot(&d, &c.bots, &reply.mentions) else {
        return Ok(None);
    };
    let asker = reply.message.member;
    let Some(asker_row) = d.members.iter().find(|m| m.id == asker) else {
        // The asker left: the card is void.
        return Ok(None);
    };
    if !state.current {
        return Err(CHECK);
    }
    let (owner, bot_hex, asker_hex) = (hex::encode(me), hex::encode(bot), hex::encode(asker));
    // The asker must still be allowed to ask this bot, as the verified
    // policy state says now: a permission change since the reply means no
    // card.
    if !may_ask(state, &bot_hex, &asker_hex) {
        return Ok(None);
    }
    let shaped = super::private::audience(&d, c.audience_version, c.starter, &c.readers, &c.bots)?;
    let audience: Audience = serde_json::from_value(shaped).map_err(|_| CHECK)?;
    let release = release_now(state, &audience, &owner, &bot_hex, &asker_hex);
    // On this server a membership's stay is its member ID.
    let stays = audience
        .readers
        .iter()
        .map(|r| r.member_id.clone())
        .collect();
    Ok(Some(Context {
        group_id: handle.to_owned(),
        channel_id: hex::encode(c.channel),
        conversation_id: Some(hex::encode(c.id)),
        bot_id: bot_hex.clone(),
        asker_id: asker_hex.clone(),
        asker_name: asker_row.name.clone(),
        message_id: request.to_owned(),
        question: reply.text.clone(),
        last_addition: audience.version,
        audience,
        can_today: can_today(state, &bot_hex, &asker_hex),
        owner_id: owner,
        request_id: request.to_owned(),
        started: reply.message.created,
        question_version: question_version(&message, &reply.text),
        rights_version: state.rights_version.clone(),
        source_version: state.source_version.clone(),
        stays,
        release,
    }))
}

#[cfg(test)]
mod tests {
    use super::super::approvals::{BotRef, Reader};
    use super::super::policy::{Right, RoleMembership};
    use super::*;

    fn reader(id: &str) -> Reader {
        Reader {
            member_id: id.into(),
            name: "x".into(),
            why: "member".into(),
            bot_id: None,
        }
    }

    fn audience(readers: &[&str], bots: &[&str]) -> Audience {
        Audience {
            version: 3,
            everyone: false,
            readers: readers.iter().map(|r| reader(r)).collect(),
            bots: bots
                .iter()
                .map(|b| BotRef {
                    bot_id: (*b).into(),
                    name: "b".into(),
                })
                .collect(),
            later_read_earlier: false,
            unconfirmed: None,
        }
    }

    #[test]
    fn owner_only_is_the_owner_and_their_bot_alone() {
        assert_eq!(
            release(&audience(&["o"], &["b"]), "o", "b"),
            Release::OwnerOnly
        );
        assert_eq!(
            release(&audience(&["o", "a"], &["b"]), "o", "b"),
            Release::Approval
        );
        assert_eq!(
            release(&audience(&["o"], &["b", "c"]), "o", "b"),
            Release::Approval
        );
        let mut open = audience(&["o"], &["b"]);
        open.later_read_earlier = true;
        assert_eq!(release(&open, "o", "b"), Release::Approval);
    }

    fn right(to: Vec<Subject>, agreed: Option<Vec<RoleMembership>>) -> Right {
        Right {
            id: "r".into(),
            version: 1,
            bot: "b".into(),
            ability: "private_answers".into(),
            ability_version: 1,
            scope: vec![],
            to,
            agreed,
            group_owner: None,
            group_owner_term: None,
            alone: None,
        }
    }

    /// Mina's bot `b`, its answer right naming Jo, saved in Mina's term;
    /// the Group owned by `owner` and judged in `term` (`agree::in_term`),
    /// with the bot owner's committed term answers `decided` applied.
    fn owned_state(
        owner: &str,
        term: u64,
        decided: &[super::super::agreements::Settled],
    ) -> PolicyState {
        use super::super::policy::{Bot, Member};
        let member = |stay: &str| Member {
            member_id: format!("m-{stay}"),
            stay: stay.into(),
            guest: None,
            admin: None,
        };
        let mut answer = right(
            vec![Subject::Person {
                person: "m-jo".into(),
                stay: "jo".into(),
            }],
            None,
        );
        answer.ability = "answer".into();
        answer.group_owner = Some("mina".into());
        let mut s = PolicyState {
            current: true,
            group: "g".into(),
            group_owner: owner.into(),
            group_owner_term: None,
            members: vec![member("mina"), member("kim"), member("jo")],
            roles: vec![],
            places: vec![],
            bots: vec![Bot {
                id: "b".into(),
                owner: Some("mina".into()),
                operators: None,
                paused: false,
            }],
            abilities: vec![],
            rights: vec![answer],
            rights_version: "rv".into(),
            source_version: "sv".into(),
            now: 1,
        };
        super::super::agree::in_term(&mut s, term);
        super::super::agreements::settle(&mut s, "mina", decided).unwrap();
        s
    }

    /// The bot owner's answer to the one term agreement waiting in `s`.
    fn term_answer(s: &PolicyState, yes: bool) -> (String, super::super::agreements::Settled) {
        use super::super::agreements::{decide, pending, Decision, Kind, Outcome, Settled};
        let versions = [("b".to_owned(), 1)].into();
        let waiting = pending(s, "mina", &versions, &[]).unwrap();
        assert_eq!(waiting.len(), 1, "{waiting:?}");
        let p = &waiting[0];
        assert_eq!(p.kind, Kind::NewGroupOwner);
        assert_eq!(p.member_id, format!("m-{}", s.group_owner));
        let d = Decision {
            group_id: "g".into(),
            op_id: "op".into(),
            expected_version: 1,
            bot_id: "b".into(),
            agreement_id: p.agreement_id.clone(),
            yes,
        };
        let out = decide(s, "mina", 1, &d, None).unwrap();
        assert_eq!(matches!(out, Outcome::Agreed(_)), yes, "{out:?}");
        let settled = Settled {
            bot_id: "b".into(),
            kind: Kind::NewGroupOwner,
            stay: s.group_owner.clone(),
            member_id: p.member_id.clone(),
            role_id: None,
            join_id: None,
            term: s.group_owner_term,
            ability_ids: p.ability_ids.clone(),
            yes,
        };
        (p.agreement_id.clone(), settled)
    }

    #[test]
    fn each_new_owner_term_needs_a_fresh_agreement_and_an_earlier_one_holds_nothing() {
        use super::super::agreements::{decide, pending, Decision};
        let versions = [("b".to_owned(), 1)].into();
        // The original term: Mina's grant holds, nothing waits.
        let first = owned_state("mina", 0, &[]);
        assert!(may_ask(&first, "b", "jo"));
        assert!(pending(&first, "mina", &versions, &[]).unwrap().is_empty());

        // (b) Handed to Kim (term 1): the earlier grant holds nothing yet.
        let handed = owned_state("kim", 1, &[]);
        assert!(!may_ask(&handed, "b", "jo"));
        // (a) Kim's term is listed for Mina and decided yes.
        let (kim_term, yes_kim) = term_answer(&handed, true);
        // Committed, then read back on a fresh state: the grant applies.
        let agreed = owned_state("kim", 1, std::slice::from_ref(&yes_kim));
        assert!(may_ask(&agreed, "b", "jo"));
        assert!(
            pending(&agreed, "mina", &versions, std::slice::from_ref(&kim_term))
                .unwrap()
                .is_empty()
        );
        // A no leaves it holding nothing, and it never waits again.
        let (_, no_kim) = term_answer(&handed, false);
        let declined = owned_state("kim", 1, &[no_kim]);
        assert!(!may_ask(&declined, "b", "jo"));
        assert!(pending(
            &declined,
            "mina",
            &versions,
            std::slice::from_ref(&kim_term)
        )
        .unwrap()
        .is_empty());

        // (c) Back to Mina (term 2): Kim's yes is not reused.
        let returned = owned_state("mina", 2, std::slice::from_ref(&yes_kim));
        assert!(!may_ask(&returned, "b", "jo"));
        // The term-1 agreement decides nothing in term 2.
        let late = Decision {
            group_id: "g".into(),
            op_id: "late".into(),
            expected_version: 1,
            bot_id: "b".into(),
            agreement_id: kim_term.clone(),
            yes: true,
        };
        assert!(decide(&returned, "mina", 1, &late, None).is_err());
        // Mina's own new term is a fresh agreement, with its own ID.
        let (mina_term, yes_mina) = term_answer(&returned, true);
        assert_ne!(mina_term, kim_term);
        let back = owned_state("mina", 2, &[yes_kim, yes_mina]);
        assert!(may_ask(&back, "b", "jo"));
    }

    #[test]
    fn asking_needs_the_bots_answer_right_now() {
        let state = |rights: Vec<Right>| PolicyState {
            current: true,
            group: "g".into(),
            group_owner: "o".into(),
            group_owner_term: None,
            members: vec![],
            roles: vec![],
            places: vec![],
            bots: vec![],
            abilities: vec![],
            rights,
            rights_version: "rv".into(),
            source_version: "sv".into(),
            now: 1,
        };
        let mut answer = right(
            vec![Subject::Person {
                person: "m".into(),
                stay: "a".into(),
            }],
            None,
        );
        answer.ability = "answer".into();
        assert!(may_ask(&state(vec![answer.clone()]), "b", "a"));
        // The right changed since the reply: no longer named, or gone.
        assert!(!may_ask(&state(vec![answer.clone()]), "b", "z"));
        assert!(!may_ask(&state(vec![]), "b", "a"));
        // Private answers alone never let anyone ask.
        let only_private = right(vec![Subject::Everyone], None);
        assert!(!may_ask(&state(vec![only_private]), "b", "a"));
        // A personal bot's role grant counts only for an agreed membership.
        let mut by_role = answer;
        by_role.to = vec![Subject::Role { role: "r1".into() }];
        assert!(!may_ask(&state(vec![by_role]), "b", "a"));
    }

    #[test]
    fn today_needs_a_private_answers_right_for_the_asker() {
        let state = |rights: Vec<Right>| PolicyState {
            current: true,
            group: "g".into(),
            group_owner: "o".into(),
            group_owner_term: None,
            members: vec![],
            roles: vec![],
            places: vec![],
            bots: vec![],
            abilities: vec![],
            rights,
            rights_version: "rv".into(),
            source_version: "sv".into(),
            now: 1,
        };
        let direct = right(
            vec![Subject::Person {
                person: "m".into(),
                stay: "a".into(),
            }],
            None,
        );
        assert!(can_today(&state(vec![direct.clone()]), "b", "a"));
        assert!(!can_today(&state(vec![direct.clone()]), "b", "z"));
        assert!(!can_today(&state(vec![direct]), "other-bot", "a"));
        assert!(can_today(
            &state(vec![right(vec![Subject::Everyone], None)]),
            "b",
            "z"
        ));
        // A role grant counts only for an agreed membership.
        let role = vec![Subject::Role { role: "r1".into() }];
        let agreed = Some(vec![RoleMembership {
            role: "r1".into(),
            stay: "a".into(),
            join_id: "j".into(),
        }]);
        assert!(can_today(
            &state(vec![right(role.clone(), agreed)]),
            "b",
            "a"
        ));
        assert!(!can_today(&state(vec![right(role, None)]), "b", "a"));
        // Another ability never counts.
        let mut answer = right(vec![Subject::Everyone], None);
        answer.ability = "answer".into();
        assert!(!can_today(&state(vec![answer]), "b", "a"));
    }

    #[test]
    fn only_the_current_owner_alone_with_both_grants_is_released_without_a_decision() {
        let person = |ability: &str, stay: &str| {
            let mut r = right(
                vec![Subject::Person {
                    person: "m".into(),
                    stay: stay.into(),
                }],
                None,
            );
            r.ability = ability.into();
            r
        };
        let bot = |owner: &str, paused: bool| super::super::policy::Bot {
            id: "b".into(),
            owner: Some(owner.into()),
            operators: None,
            paused,
        };
        let state = |rights: Vec<Right>, bots| PolicyState {
            current: true,
            group: "g".into(),
            group_owner: "o".into(),
            group_owner_term: None,
            members: vec![],
            roles: vec![],
            places: vec![],
            bots,
            abilities: vec![],
            rights,
            rights_version: "rv".into(),
            source_version: "sv".into(),
            now: 1,
        };
        let both = || vec![person("answer", "o"), person("private_answers", "o")];
        let alone = audience(&["o"], &["b"]);
        let ok = state(both(), vec![bot("o", false)]);
        assert_eq!(release_now(&ok, &alone, "o", "b", "o"), Release::OwnerOnly);
        // Anyone else asking, or another reader or bot: a decision.
        assert_eq!(release_now(&ok, &alone, "o", "b", "a"), Release::Approval);
        let wider = audience(&["o", "a"], &["b"]);
        assert_eq!(release_now(&ok, &wider, "o", "b", "o"), Release::Approval);
        let bots = audience(&["o"], &["b", "c"]);
        assert_eq!(release_now(&ok, &bots, "o", "b", "o"), Release::Approval);
        let mut later = alone.clone();
        later.later_read_earlier = true;
        assert_eq!(release_now(&ok, &later, "o", "b", "o"), Release::Approval);
        let mut everyone = alone.clone();
        everyone.everyone = true;
        assert_eq!(
            release_now(&ok, &everyone, "o", "b", "o"),
            Release::Approval
        );
        // Not this owner's bot now, or paused (its runner revoked).
        let theirs = state(both(), vec![bot("x", false)]);
        assert_eq!(
            release_now(&theirs, &alone, "o", "b", "o"),
            Release::Approval
        );
        let paused = state(both(), vec![bot("o", true)]);
        assert_eq!(
            release_now(&paused, &alone, "o", "b", "o"),
            Release::Approval
        );
        // Both grants, and private answers named explicitly.
        let no_private = state(vec![person("answer", "o")], vec![bot("o", false)]);
        assert_eq!(
            release_now(&no_private, &alone, "o", "b", "o"),
            Release::Approval
        );
        let no_answer = state(vec![person("private_answers", "o")], vec![bot("o", false)]);
        assert_eq!(
            release_now(&no_answer, &alone, "o", "b", "o"),
            Release::Approval
        );
        let mut to_all = person("answer", "o");
        to_all.to = vec![Subject::Everyone];
        let mut private_all = person("private_answers", "o");
        private_all.to = vec![Subject::Everyone];
        let implicit = state(vec![to_all, private_all], vec![bot("o", false)]);
        assert_eq!(
            release_now(&implicit, &alone, "o", "b", "o"),
            Release::Approval
        );
        // Handed to Kim (term 1): the owner's grants are of the earlier
        // term, so the reply needs a decision until the owner agrees to
        // Kim's term; once agreed, it is released as before.
        let mut handed = state(both(), vec![bot("o", false)]);
        handed.group_owner = "k".into();
        handed.group_owner_term = Some(1);
        for r in &mut handed.rights {
            r.group_owner = Some("o".into());
        }
        assert_eq!(
            release_now(&handed, &alone, "o", "b", "o"),
            Release::Approval
        );
        for r in &mut handed.rights {
            r.group_owner = Some("k".into());
            r.group_owner_term = Some(1);
        }
        assert_eq!(
            release_now(&handed, &alone, "o", "b", "o"),
            Release::OwnerOnly
        );
    }

    #[test]
    fn the_owner_asks_under_an_only_me_answer_right_and_others_must_hold_it() {
        let only_me = |ability: &str, to: Vec<Subject>| {
            let mut r = right(to, None);
            r.ability = ability.into();
            r
        };
        let bot = |paused: bool| super::super::policy::Bot {
            id: "b".into(),
            owner: Some("o".into()),
            operators: None,
            paused,
        };
        let state = |rights: Vec<Right>, bots| PolicyState {
            current: true,
            group: "g".into(),
            group_owner: "g-owner".into(),
            group_owner_term: None,
            members: vec![],
            roles: vec![],
            places: vec![],
            bots,
            abilities: vec![],
            rights,
            rights_version: "rv".into(),
            source_version: "sv".into(),
            now: 1,
        };
        let me = || Subject::Person {
            person: "m".into(),
            stay: "o".into(),
        };
        let alone = audience(&["o"], &["b"]);
        // "Only me": answer to nobody, private answers to the owner by name.
        let ok = state(
            vec![
                only_me("answer", vec![]),
                only_me("private_answers", vec![me()]),
            ],
            vec![bot(false)],
        );
        assert!(may_ask(&ok, "b", "o"));
        assert_eq!(release_now(&ok, &alone, "o", "b", "o"), Release::OwnerOnly);
        // A member is no holder of an empty right.
        assert!(!may_ask(&ok, "b", "a"));
        // Private answers to nobody: she may ask, but no release.
        let none = state(
            vec![
                only_me("answer", vec![]),
                only_me("private_answers", vec![]),
            ],
            vec![bot(false)],
        );
        assert!(may_ask(&none, "b", "o"));
        assert!(!can_today(&none, "b", "o"));
        assert_eq!(release_now(&none, &alone, "o", "b", "o"), Release::Approval);
        // Paused, or no answer right at all: nothing.
        let paused = state(
            vec![
                only_me("answer", vec![]),
                only_me("private_answers", vec![me()]),
            ],
            vec![bot(true)],
        );
        assert!(!may_ask(&paused, "b", "o"));
        assert_eq!(
            release_now(&paused, &alone, "o", "b", "o"),
            Release::Approval
        );
        let no_answer = state(
            vec![only_me("private_answers", vec![me()])],
            vec![bot(false)],
        );
        assert!(!may_ask(&no_answer, "b", "o"));
        assert_eq!(
            release_now(&no_answer, &alone, "o", "b", "o"),
            Release::Approval
        );
        // Not the owner per the state (none recorded): must hold it.
        let unowned = state(vec![only_me("answer", vec![])], vec![]);
        assert!(!may_ask(&unowned, "b", "o"));
        // "Only me" with another reader present: an ordinary approval.
        let wider = audience(&["o", "a"], &["b"]);
        assert_eq!(release_now(&ok, &wider, "o", "b", "o"), Release::Approval);
        // Private answers stay explicit: never implied by ownership.
        assert!(can_today(&ok, "b", "o"));
        let plain = state(vec![only_me("answer", vec![])], vec![bot(false)]);
        assert!(may_ask(&plain, "b", "o"));
        assert!(!can_today(&plain, "b", "o"));
        // A former owner after a transfer: neither.
        let moved = super::super::policy::Bot {
            owner: Some("x".into()),
            ..bot(false)
        };
        let transferred = state(
            vec![
                only_me("answer", vec![]),
                only_me("private_answers", vec![]),
            ],
            vec![moved],
        );
        assert!(!may_ask(&transferred, "b", "o"));
        assert!(!can_today(&transferred, "b", "o"));
        assert_eq!(
            release_now(&transferred, &alone, "o", "b", "o"),
            Release::Approval
        );
        // Someone else under "Only me": neither.
        assert!(!may_ask(&plain, "b", "a"));
        assert!(!can_today(&plain, "b", "a"));
    }

    #[test]
    fn a_question_version_changes_with_its_words() {
        let m = [1; 16];
        assert_eq!(question_version(&m, "hi"), question_version(&m, "hi"));
        assert_ne!(question_version(&m, "hi"), question_version(&m, "ho"));
        assert_ne!(question_version(&m, "hi"), question_version(&[2; 16], "hi"));
    }
}
