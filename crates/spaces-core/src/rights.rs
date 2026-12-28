//! Roles and who may ask a Group bot (permissions plan, stage 3).
//!
//! A role is a named set of members. A bot's `answer` right lists who may
//! ask it: Everyone, roles (as they are now) and single members. A bot with
//! no right saved is not restricted by the server; one with a right saved
//! and nobody in it answers nobody.

use crate::{label, Error, Id};

/// The most roles a Group holds, and members a role or right names.
pub const MAX_ROLES: usize = 64;
pub const MAX_NAMED: usize = 1024;
/// Role names are shorter than other labels.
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

/// A role's normalized name: a label of at most [`MAX_ROLE_NAME`] characters.
pub fn role_name(raw: &str) -> Result<String, Error> {
    let name = label(raw)?;
    if name.chars().count() > MAX_ROLE_NAME {
        return Err(Error::InvalidName);
    }
    Ok(name)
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
