//! Group policy and local operation intents. No transport or persistent state.
pub mod creator_pairing;
pub mod locator;
pub mod pass;
pub mod rights;
pub mod wire;
use mousse_net_core::cbor::{
    encode,
    Value::{self, Array, Bytes, Text, Uint},
};
pub use mousse_net_core::identity::PublicKey;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

pub type Id = [u8; 16];
pub const MAX_LABEL_BYTES: usize = 4096;
pub const BOT_LOOK_MAX: usize = 64;

/// A bot's shared appearance token (`v1|<colour>|<accessory>|<kind>|<eyes>|<eyeColour>`).
/// Bounded to 64 ASCII bytes so 24 worst-case bot rows still fit one 16 KiB control frame.
pub fn valid_bot_look(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > BOT_LOOK_MAX {
        return false;
    }
    let mut parts = raw.split('|');
    if parts.next() != Some("v1") {
        return false;
    }
    let mut count = 0;
    for part in parts {
        count += 1;
        if !(1..=16).contains(&part.len())
            || !part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return false;
        }
    }
    count == 5
}

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum Error {
    #[error("access_denied")]
    Denied,
    #[error("invalid_name")]
    InvalidName,
    #[error("name_unavailable")]
    NameUnavailable,
    #[error("limit")]
    Limit,
    #[error("stale_revision")]
    Stale,
    #[error("id_conflict")]
    Conflict,
}

/// The most characters a name may have when written. Readers accept any
/// [`read_label`]; writers keep this until every reader announces long names.
pub const MAX_LABEL_CHARS: usize = 120;

/// A name as written: a [`read_label`] of at most [`MAX_LABEL_CHARS`] characters.
pub fn label(raw: &str) -> Result<String, Error> {
    let name = read_label(raw)?;
    if name.chars().count() > MAX_LABEL_CHARS {
        return Err(Error::InvalidName);
    }
    Ok(name)
}

/// A name as read: trimmed, NFC, not empty, without control characters and
/// at most [`MAX_LABEL_BYTES`], which keeps a row inside its frame. No
/// character count: a longer name from a newer writer is still read.
pub fn read_label(raw: &str) -> Result<String, Error> {
    if raw.len() > MAX_LABEL_BYTES || raw.chars().any(char::is_control) {
        return Err(Error::InvalidName);
    }
    let name: String = raw.trim().nfc().collect();
    if name.is_empty() {
        return Err(Error::InvalidName);
    }
    Ok(name)
}

/// `name` as a reader that takes at most `limit` characters is sent it: the
/// name itself when it fits, otherwise its first characters and `…`, at
/// most `limit` in all and still a valid [`read_label`] (trimmed and NFC).
pub fn shortened(name: &str, limit: usize) -> String {
    if name.chars().count() <= limit {
        return name.to_owned();
    }
    let mut keep = limit.saturating_sub(1);
    loop {
        let head: String = name.chars().take(keep).collect();
        let short: String = format!("{}\u{2026}", head.trim_end()).nfc().collect();
        if keep == 0
            || (short.chars().count() <= limit && read_label(&short).as_ref() == Ok(&short))
        {
            return short;
        }
        keep -= 1;
    }
}

#[derive(Clone, Debug)]
pub struct Selection {
    pub name: String,
    pub members: Vec<Id>,
    pub bots: Vec<Id>,
}

impl Selection {
    fn normalize(&mut self) -> Result<(), Error> {
        self.name = read_label(&self.name)?;
        if self.name.eq_ignore_ascii_case("general") {
            return Err(Error::NameUnavailable);
        }
        self.normalize_roster()
    }

    /// Order both lists without deduplicating or adding principals.
    pub fn normalize_roster(&mut self) -> Result<(), Error> {
        for ids in [&mut self.members, &mut self.bots] {
            ids.sort_unstable();
            if ids.windows(2).any(|w| w[0] == w[1]) {
                return Err(Error::Denied);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub enum Command {
    /// Local owner approval binds a fresh device to a new member.
    Admit {
        display: String,
        key: PublicKey,
        admin: bool,
    },
    RegisterBot {
        name: String,
        key: PublicKey,
    },
    /// A remote registration naming the bot's owner member (`bot.register`).
    /// The owner's active device becomes the runner.
    RegisterBotFor {
        name: String,
        key: PublicKey,
        owner: Id,
    },
    /// PENDING architecture review (D7): the signer's own personal bot
    /// (`bot.register` key 4). Its kind is recorded once and never changes.
    RegisterPersonalBot {
        name: String,
        key: PublicKey,
    },
    /// PENDING architecture review (D7): retire the signer's own personal
    /// bot while it still waits for approval (`bot.withdraw`).
    WithdrawPersonalBot(Id),
    /// The bot's owner consents to a bot registered for them by a moderator.
    ApproveBot(Id),
    ApproveBotWithKey {
        bot: Id,
        key: PublicKey,
    },
    RemoveMember(Id),
    RemoveBot(Id),
    /// The bot's owner updates its shared appearance token (`bot.look`).
    SetBotLook {
        bot: Id,
        look: String,
    },
    RevokeDevice(Id),
    /// Another active device of the same member approves a new device key.
    ApproveDevice {
        id: Id,
        applicant: PublicKey,
        now: u64,
    },
    RevokeBound {
        member: Id,
        device: Id,
    },
    Issue {
        expires: u64,
        now: u64,
    },
    Withdraw(Id),
    Decide {
        id: Id,
        applicant: PublicKey,
        approve: bool,
        expires: u64,
        now: u64,
    },
    SetAdmin {
        member: Id,
        admin: bool,
    },
    Rename(String),
    AllowChannelCreation(bool),
    Permissions {
        members_can_add_channels: bool,
        members_can_invite: bool,
    },
    Create(Selection),
    Update(Id, Selection),
    /// The owner hands ownership to an active member who signed an acceptance.
    TransferOwner {
        successor: Id,
        acceptance: Vec<u8>,
        now: u64,
    },
    /// The owner closes the Group for everyone.
    DeleteGroup,
    /// Keep messages for this many days; zero keeps them indefinitely.
    SetRetention {
        days: u64,
        now: u64,
    },
    /// Only owners and admins may post in the channel.
    SetPosting {
        channel: Id,
        admins_only: bool,
    },
    /// A member's personal alert preference for one channel.
    Mute {
        channel: Id,
        muted: bool,
    },
    /// Create or replace a role: its name and members (`role.save`).
    SaveRole {
        role: Id,
        name: String,
        members: Vec<Id>,
    },
    /// Remove a role. Rights that named it no longer count through it.
    RemoveRole(Id),
    /// Who may ask a bot for an answer (`bot.right`, ability `answer`).
    SetAnswerRight {
        bot: Id,
        right: rights::AnswerRight,
    },
    /// The owner raises their personal bot's rights version
    /// (`personal.rights.version`). PENDING REVIEW (D2/D3).
    PersonalRightsVersion {
        bot: Id,
        version: u64,
    },
    /// The caller's own bots' limits (`bot.limits.set`), replacing those it
    /// names at the owner's limits version `expected`. Personal: it never
    /// changes the Group revision.
    SetBotLimits {
        expected: u64,
        limits: Vec<rights::BotLimit>,
    },
}

fn bytes(data: &[u8]) -> Value {
    Bytes(data.to_vec())
}
fn ids(list: &[Id]) -> Value {
    Array(list.iter().map(|id| bytes(id)).collect())
}

pub fn bootstrap_hash(name: &str, display: &str) -> [u8; 32] {
    Sha256::digest(encode(&Array(vec![
        Text("create".into()),
        Text(name.into()),
        Text(display.into()),
    ])))
    .into()
}

/// Separate catalog intent for a host-provisioned Group. Bind the original
/// policy so a retry cannot substitute ordinary, unrestricted creation.
pub fn limited_bootstrap_hash(
    name: &str,
    display: &str,
    version: u64,
    people: u64,
    storage: u64,
    read_only: bool,
) -> [u8; 32] {
    Sha256::digest(encode(&Array(vec![
        Text("create-limited-v1".into()),
        Text(name.into()),
        Text(display.into()),
        Uint(version),
        Uint(people),
        Uint(storage),
        Uint(read_only.into()),
    ])))
    .into()
}

impl Command {
    /// Mark receipts committed under ordinary invitation rights. Once an
    /// invitation is pruned, its row cannot prove ownership on a retry.
    pub fn member_invite_intent(&self, intent: [u8; 32]) -> Option<[u8; 32]> {
        matches!(self, Self::Issue { .. } | Self::Withdraw(_)).then(|| {
            Sha256::digest(encode(&Array(vec![
                Text("member-invite".into()),
                bytes(&intent),
            ])))
            .into()
        })
    }

    /// Refuse a name past the writer limits: [`MAX_LABEL_CHARS`], or
    /// [`rights::MAX_ROLE_NAME`] for a role. [`Self::intent`] checks only
    /// what every reader needs ([`read_label`]).
    pub fn within_name_limits(&self) -> Result<(), Error> {
        let (name, limit) = match self {
            Self::Admit { display: name, .. }
            | Self::RegisterBot { name, .. }
            | Self::RegisterBotFor { name, .. }
            | Self::RegisterPersonalBot { name, .. }
            | Self::Rename(name) => (name, MAX_LABEL_CHARS),
            Self::Create(selection) | Self::Update(_, selection) => {
                (&selection.name, MAX_LABEL_CHARS)
            }
            Self::SaveRole { name, .. } => (name, rights::MAX_ROLE_NAME),
            _ => return Ok(()),
        };
        match read_label(name) {
            Ok(name) if name.chars().count() > limit => Err(Error::InvalidName),
            _ => Ok(()),
        }
    }

    /// Canonicalize before hashing. Receipts are already scoped by Group, key and operation ID.
    pub fn intent(&mut self, expected: u64) -> Result<[u8; 32], Error> {
        if expected > i64::MAX as u64 {
            return Err(Error::Limit);
        }
        let payload = match self {
            Self::Admit {
                display,
                key,
                admin,
            } => {
                *display = read_label(display)?;
                vec![
                    Text("admit".into()),
                    Text(display.clone()),
                    bytes(key.as_bytes()),
                    Uint(*admin as u64),
                ]
            }
            Self::RegisterBot { name, key } => {
                *name = read_label(name)?;
                vec![
                    Text("bot".into()),
                    Text(name.clone()),
                    bytes(key.as_bytes()),
                ]
            }
            Self::RegisterBotFor { name, key, owner } => {
                *name = read_label(name)?;
                vec![
                    Text("bot.register".into()),
                    Text(name.clone()),
                    bytes(key.as_bytes()),
                    bytes(owner),
                ]
            }
            Self::RegisterPersonalBot { name, key } => {
                *name = read_label(name)?;
                vec![
                    Text("bot.personal".into()),
                    Text(name.clone()),
                    bytes(key.as_bytes()),
                ]
            }
            Self::ApproveBot(id) => vec![Text("bot.approve".into()), bytes(id)],
            Self::WithdrawPersonalBot(id) => vec![Text("bot.withdraw".into()), bytes(id)],
            Self::ApproveBotWithKey { bot, key } => vec![
                Text("bot.approve".into()),
                bytes(bot),
                bytes(key.as_bytes()),
            ],
            Self::RemoveMember(id) => vec![Text("remove".into()), bytes(id)],
            Self::RemoveBot(id) => vec![Text("disable".into()), bytes(id)],
            Self::SetBotLook { bot, look } => {
                if !valid_bot_look(look) {
                    return Err(Error::InvalidName);
                }
                vec![Text("bot.look".into()), bytes(bot), Text(look.clone())]
            }
            Self::RevokeDevice(id) => vec![Text("revoke".into()), bytes(id)],
            Self::ApproveDevice { id, applicant, .. } => vec![
                Text("device.approve".into()),
                bytes(id),
                bytes(applicant.as_bytes()),
            ],
            Self::RevokeBound { member, device } => {
                vec![Text("device.revoke".into()), bytes(member), bytes(device)]
            }
            Self::Issue { expires, .. } => vec![Text("invite.issue".into()), Uint(*expires)],
            Self::Withdraw(id) => vec![Text("invite.revoke".into()), bytes(id)],
            Self::Decide {
                id,
                applicant,
                approve,
                expires,
                ..
            } => vec![
                Text("pending.decide".into()),
                bytes(id),
                bytes(applicant.as_bytes()),
                Uint(u64::from(*approve)),
                Uint(*expires),
            ],
            Self::SetAdmin { member, admin } => {
                vec![Text("admin".into()), bytes(member), Uint(*admin as u64)]
            }
            Self::Rename(name) => {
                *name = read_label(name)?;
                vec![Text("rename".into()), Text(name.clone())]
            }
            Self::AllowChannelCreation(value) => vec![Text("channels".into()), Uint(*value as u64)],
            Self::Permissions {
                members_can_add_channels,
                members_can_invite,
            } => vec![
                Text("group.permissions".into()),
                Uint(u64::from(*members_can_add_channels)),
                Uint(u64::from(*members_can_invite)),
            ],
            // The acceptance carries its own freshness and is not part of the intent.
            Self::TransferOwner { successor, .. } => {
                vec![Text("owner.transfer".into()), bytes(successor)]
            }
            Self::DeleteGroup => vec![Text("group.delete".into())],
            Self::SetRetention { days, .. } => vec![Text("policy.set".into()), Uint(*days)],
            Self::SetPosting {
                channel,
                admins_only,
            } => vec![
                Text("channel.posting".into()),
                bytes(channel),
                Uint(u64::from(*admins_only)),
            ],
            Self::Mute { channel, muted } => vec![
                Text("channel.mute".into()),
                bytes(channel),
                Uint(u64::from(*muted)),
            ],
            Self::SetBotLimits { expected, limits } => {
                rights::normalize_limits(limits)?;
                vec![
                    Text("bot.limits.set".into()),
                    Uint(*expected),
                    Array(
                        limits
                            .iter()
                            .map(|l| Array(vec![bytes(&l.bot), ids(&l.may_ask)]))
                            .collect(),
                    ),
                ]
            }
            Self::SaveRole {
                role,
                name,
                members,
            } => {
                *name = read_label(name)?;
                rights::normalize_ids(members, rights::MAX_NAMED)?;
                vec![
                    Text("role.save".into()),
                    bytes(role),
                    Text(name.clone()),
                    ids(members),
                ]
            }
            Self::RemoveRole(role) => vec![Text("role.remove".into()), bytes(role)],
            Self::PersonalRightsVersion { bot, version } => vec![
                Text("personal.rights.version".into()),
                bytes(bot),
                Uint(*version),
            ],
            Self::SetAnswerRight { bot, right } => {
                right.normalize()?;
                vec![
                    Text("bot.right".into()),
                    bytes(bot),
                    Text("answer".into()),
                    Uint(u64::from(right.everyone)),
                    ids(&right.roles),
                    ids(&right.people),
                ]
            }
            Self::Create(selection) | Self::Update(_, selection) => {
                selection.normalize()?;
                let mut values = vec![
                    Text(selection.name.clone()),
                    ids(&selection.members),
                    ids(&selection.bots),
                ];
                if let Self::Update(id, _) = self {
                    values.push(bytes(id));
                }
                values
            }
        };
        Ok(Sha256::digest(encode(&Array(vec![Uint(expected), Array(payload)]))).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_rosters() {
        assert_eq!(label("  Cafe\u{301} "), Ok("Café".into()));
        assert!(label(&"🦀".repeat(120)).is_ok());
        for bad in [" ", "a\nb", &"a".repeat(121)] {
            assert_eq!(label(bad), Err(Error::InvalidName));
        }
        // Old readers get at most their limit, still a valid name.
        assert_eq!(shortened("Design", 120), "Design");
        let long = "a".repeat(121);
        let short = shortened(&long, 120);
        assert_eq!(short, format!("{}\u{2026}", "a".repeat(119)));
        assert_eq!(label(&short), Ok(short.clone()));
        // A cut before a space trims it; a cut inside a combining sequence stays NFC.
        let spaced = format!("{} {}", "b".repeat(118), "c".repeat(10));
        assert_eq!(
            shortened(&spaced, 120),
            format!("{}\u{2026}", "b".repeat(118))
        );
        let marks = format!("{}x\u{301}\u{302}{}", "d".repeat(118), "e".repeat(5));
        let cut = shortened(&marks, 120);
        assert!(
            cut.chars().count() <= 120 && label(&cut) == Ok(cut.clone()),
            "{cut:?}"
        );
        let save = |name: String| Command::SaveRole {
            role: [1; 16],
            name,
            members: vec![],
        };
        let role = shortened(&"r".repeat(65), rights::MAX_ROLE_NAME);
        assert_eq!(label(&role), Ok(role.clone()));
        assert!(save(role).within_name_limits().is_ok());
        assert!(
            !shortened(&format!("general{}", "x".repeat(200)), 120).eq_ignore_ascii_case("general")
        );
        // Readers take any length that fits the byte bound, nothing else more.
        assert_eq!(read_label(&"a".repeat(121)), Ok("a".repeat(121)));
        assert!(read_label(&"🦀".repeat(MAX_LABEL_BYTES / 4)).is_ok());
        for bad in [" ", "\t", "a\u{7f}b", &"a".repeat(MAX_LABEL_BYTES + 1)] {
            assert_eq!(read_label(bad), Err(Error::InvalidName));
        }
        let mut spec = Selection {
            name: "GENERAL".into(),
            members: vec![[2; 16], [1; 16]],
            bots: vec![],
        };
        assert_eq!(spec.normalize(), Err(Error::NameUnavailable));
        spec.name = "design".into();
        spec.normalize().unwrap();
        assert_eq!(spec.members[0], [1; 16]);
        spec.members.push([2; 16]);
        assert_eq!(spec.normalize(), Err(Error::Denied));
    }
}
