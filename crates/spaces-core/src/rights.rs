//! Roles and who may ask a Group bot (permissions plan, stage 3).
//!
//! A role is a named set of members. A bot's `answer` right lists who may
//! ask it: Everyone, roles (as they are now) and single members. A bot with
//! no right saved is not restricted by the server; one with a right saved
//! and nobody in it answers nobody.

use crate::{Error, Id};

/// The most roles a Group holds, and members a role or right names.
pub const MAX_ROLES: usize = 64;
pub const MAX_NAMED: usize = 1024;
/// The longest role name a writer without `long-names-v1` may send, and the
/// length a reader without it is sent role names shortened to. With
/// `long-names-v1` a role name is any label ([`crate::read_label`]), as
/// every other name is.
pub const MAX_ROLE_NAME: usize = 64;

/// Who may ask one bot for an answer. Lists are sorted and without repeats.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnswerRight {
    pub everyone: bool,
    pub roles: Vec<Id>,
    pub people: Vec<Id>,
}

impl AnswerRight {
    /// Sort both lists; a repeat or an oversized list is refused.
    pub fn normalize(&mut self) -> Result<(), Error> {
        normalize_ids(&mut self.roles, MAX_ROLES)?;
        normalize_ids(&mut self.people, MAX_NAMED)
    }
}

/// Sort `ids`, refusing repeats and more than `limit`.
pub fn normalize_ids(ids: &mut [Id], limit: usize) -> Result<(), Error> {
    if ids.len() > limit {
        return Err(Error::Limit);
    }
    ids.sort_unstable();
    if ids.windows(2).any(|w| w[0] == w[1]) {
        return Err(Error::Denied);
    }
    Ok(())
}

/// A role as stored and read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Role {
    pub id: Id,
    pub name: String,
    pub members: Vec<Id>,
    /// PENDING architecture review (D7). For each of `members`, in order,
    /// the Group revision at which that member was last added to this role:
    /// a later removal and re-addition gets a new one. Empty when not sent
    /// (`role.list` key 4, only to sessions that declared `personal-v0`).
    pub joined: Vec<u64>,
}

/// The most bots one `bot.limits.set` names, and the most bots one limit
/// lists.
pub const MAX_LIMITS: usize = 64;

/// Which bots `bot` may start by mentioning them in its replies. Kept by
/// the server per calling bot and set only by the bot's owner: it can only
/// take away. An empty `may_ask` starts no bot; no limit at all leaves the
/// bot as it was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BotLimit {
    pub bot: Id,
    pub may_ask: Vec<Id>,
}

/// Sort `limits` by bot and each `may_ask`, fold repeats in `may_ask` and
/// drop the bot itself from its own. A bot named twice is refused
/// (`Denied`, as [`normalize_ids`] does), and more than [`MAX_LIMITS`]
/// limits or listed bots is `Limit`.
pub fn normalize_limits(limits: &mut [BotLimit]) -> Result<(), Error> {
    if limits.len() > MAX_LIMITS {
        return Err(Error::Limit);
    }
    limits.sort_unstable_by_key(|l| l.bot);
    if limits.windows(2).any(|w| w[0].bot == w[1].bot) {
        return Err(Error::Denied);
    }
    for limit in limits {
        let bot = limit.bot;
        limit.may_ask.retain(|id| *id != bot);
        limit.may_ask.sort_unstable();
        limit.may_ask.dedup();
        if limit.may_ask.len() > MAX_LIMITS {
            return Err(Error::Limit);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limit(bot: u8, may_ask: &[u8]) -> BotLimit {
        BotLimit {
            bot: [bot; 16],
            may_ask: may_ask.iter().map(|n| [*n; 16]).collect(),
        }
    }

    #[test]
    fn limits_sort_fold_and_drop_the_bot_itself() {
        let mut limits = vec![limit(3, &[5, 3, 4, 5]), limit(1, &[])];
        normalize_limits(&mut limits).unwrap();
        assert_eq!(limits, vec![limit(1, &[]), limit(3, &[4, 5])]);
    }

    #[test]
    fn limits_refuse_a_repeated_bot_and_too_many() {
        assert_eq!(
            normalize_limits(&mut [limit(1, &[]), limit(1, &[2])]),
            Err(Error::Denied)
        );
        let many: Vec<u8> = (0..=64).collect();
        assert_eq!(
            normalize_limits(&mut [limit(200, &many)]),
            Err(Error::Limit)
        );
        // 65 named, one of them the bot itself: 64 remain.
        let mut fits = [limit(0, &many)];
        normalize_limits(&mut fits).unwrap();
        assert_eq!(fits[0].may_ask.len(), 64);
        let mut over: Vec<BotLimit> = (0..=64).map(|n| limit(n, &[])).collect();
        assert_eq!(normalize_limits(&mut over), Err(Error::Limit));
    }
}
