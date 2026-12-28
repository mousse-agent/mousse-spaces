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
pub(crate) fn may_ask(state: &PolicyState, bot: &str, asker: &str) -> bool {
    holds(state, bot, "answer", asker)
}

/// Whether `asker` holds `ability` of this bot: a right naming them
/// directly, everyone, or a role whose membership the right's owner agreed
/// to (a personal bot's role grant counts only when agreed).
fn holds(state: &PolicyState, bot: &str, ability: &str, asker: &str) -> bool {
    state
        .rights
        .iter()
        .filter(|r| r.bot == bot && r.ability == ability)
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
    let release = release(&audience, &owner, &bot_hex);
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
    fn a_question_version_changes_with_its_words() {
        let m = [1; 16];
        assert_eq!(question_version(&m, "hi"), question_version(&m, "hi"));
        assert_ne!(question_version(&m, "hi"), question_version(&m, "ho"));
        assert_ne!(question_version(&m, "hi"), question_version(&[2; 16], "hi"));
    }
}
