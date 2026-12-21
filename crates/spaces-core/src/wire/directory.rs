//! Member-facing reads. Requests are closed maps, responses allow extensions.
use super::{
    bytes, count, ensure, flag, name, optional_id, pack, read_ids, text, Fields, Invalid, Result,
    Value, Value::*,
};
use crate::{ids, Id, MAX_BOTS, MAX_PEOPLE};

// 24 rows including 120 four-byte characters and metadata fit a 16 KiB control frame.
pub const PAGE_LIMIT: u64 = 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum List {
    Channels,
    Members,
    Bots,
}

impl List {
    pub fn verb(self) -> &'static str {
        match self {
            Self::Channels => "channel.list",
            Self::Members | Self::Bots => "group.roster",
        }
    }

    pub fn request(self, after: Option<Id>, limit: u64) -> Vec<u8> {
        let mut fields = vec![(2, Uint(limit))];
        if let Some(id) = after {
            fields.push((1, bytes(&id)));
        }
        match self {
            Self::Channels => {}
            Self::Members => fields.push((3, text("members"))),
            Self::Bots => fields.push((3, text("bots"))),
        }
        pack(fields)
    }

    pub fn parse(verb: &str, body: &[u8]) -> Result<(Self, Option<Id>, u64)> {
        let mut f = Fields::decode(body)?;
        let list = match verb {
            "channel.list" => Self::Channels,
            "group.roster" => match f.text(3)?.as_str() {
                "members" => Self::Members,
                "bots" => Self::Bots,
                _ => return Err(Invalid),
            },
            _ => return Err(Invalid),
        };
        let after = optional_id(&mut f, 1)?;
        let limit = count(&mut f, 2)?;
        f.finish()?;
        Ok((list, after, limit))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next: Option<Id>,
    pub revision: u64,
}

pub trait Item: Sized {
    const LIST: List;
    fn id(&self) -> Id;
    fn encode(self) -> Value;
    fn decode(fields: Fields) -> Result<Self>;
}

impl<T: Item> Page<T> {
    pub fn encode(self) -> Vec<u8> {
        let mut fields = vec![
            (1, Array(self.items.into_iter().map(T::encode).collect())),
            (3, Uint(self.revision)),
        ];
        if let Some(id) = self.next {
            fields.push((2, bytes(&id)));
        }
        pack(fields)
    }

    pub fn decode(mut f: Fields, after: Option<Id>, limit: u64) -> Result<Self> {
        let rows = f.array(1)?;
        ensure((1..=PAGE_LIMIT).contains(&limit) && rows.len() as u64 <= limit)?;
        let next = optional_id(&mut f, 2)?;
        let revision = count(&mut f, 3)?;
        ensure(revision > 0)?;
        let mut items: Vec<T> = Vec::with_capacity(rows.len());
        for row in rows {
            let item = T::decode(Fields::from_value(row)?)?;
            ensure(Some(item.id()) != after && !items.iter().any(|r| r.id() == item.id()))?;
            if T::LIST != List::Channels {
                ensure(Some(item.id()) > items.last().map(T::id).or(after))?;
            }
            items.push(item);
        }
        if let Some(id) = next {
            ensure(items.len() as u64 == limit && items.last().map(T::id) == Some(id))?;
        }
        Ok(Self {
            items,
            next,
            revision,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ChannelSummary {
    pub id: Id,
    pub name: String,
    pub is_general: bool,
    pub head: u64,
    /// Sequences up to this one are purged by retention; omitted when zero.
    pub floor: u64,
    /// Highest sequence read by this member across devices; omitted when unset
    /// or when read sync was not negotiated.
    pub max_read: Option<u64>,
}

impl Item for ChannelSummary {
    const LIST: List = List::Channels;
    fn id(&self) -> Id {
        self.id
    }
    fn encode(self) -> Value {
        let mut fields = vec![
            (1, bytes(&self.id)),
            (2, Text(self.name)),
            (3, Uint(self.is_general.into())),
            (4, Uint(self.head)),
        ];
        if self.floor > 0 {
            fields.push((5, Uint(self.floor)));
        }
        if let Some(read) = self.max_read {
            fields.push((6, Uint(read)));
        }
        Map(fields)
    }
    fn decode(mut f: Fields) -> Result<Self> {
        let name = name(&mut f, 2)?;
        let is_general = flag(&mut f, 3)?;
        ensure(is_general == name.eq_ignore_ascii_case("general"))?;
        Ok(Self {
            id: f.fixed(1)?,
            name,
            is_general,
            head: count(&mut f, 4)?,
            floor: match f.optional(5) {
                None => 0,
                Some(Uint(n)) if n <= crate::wire::MAX => n,
                _ => return Err(Invalid),
            },
            max_read: match f.optional(6) {
                None => None,
                Some(Uint(n)) if n <= crate::wire::MAX => Some(n),
                _ => return Err(Invalid),
            },
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Member {
    pub id: Id,
    pub name: String,
    pub role: String,
}
impl Item for Member {
    const LIST: List = List::Members;
    fn id(&self) -> Id {
        self.id
    }
    fn encode(self) -> Value {
        Map(vec![
            (1, bytes(&self.id)),
            (2, Text(self.name)),
            (3, Text(self.role)),
        ])
    }
    fn decode(mut f: Fields) -> Result<Self> {
        let role = f.text(3)?;
        ensure(matches!(role.as_str(), "owner" | "admin" | "member"))?;
        Ok(Self {
            id: f.fixed(1)?,
            name: name(&mut f, 2)?,
            role,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Bot {
    pub id: Id,
    pub name: String,
    pub owner_member_id: Id,
    pub online: bool,
    /// Shared appearance token (`v1|...`), omitted when unset.
    pub look: Option<String>,
    /// True when the bot is disabled or its runner device is revoked while the
    /// owner member remains active. Omitted on the wire when false.
    pub inactive: bool,
}
impl Item for Bot {
    const LIST: List = List::Bots;
    fn id(&self) -> Id {
        self.id
    }
    fn encode(self) -> Value {
        let mut fields = vec![
            (1, bytes(&self.id)),
            (2, Text(self.name)),
            (3, bytes(&self.owner_member_id)),
            (4, Uint(self.online.into())),
        ];
        if let Some(look) = self.look {
            fields.push((5, Text(look)));
        }
        if self.inactive {
            fields.push((6, Uint(1)));
        }
        Map(fields)
    }
    fn decode(mut f: Fields) -> Result<Self> {
        let online = flag(&mut f, 4)?;
        let look = match f.optional(5) {
            None => None,
            Some(Text(value)) if crate::valid_bot_look(&value) => Some(value),
            Some(_) => return Err(Invalid),
        };
        let inactive = match f.optional(6) {
            None | Some(Uint(0)) => false,
            Some(Uint(1)) => true,
            Some(_) => return Err(Invalid),
        };
        ensure(!inactive || !online)?;
        Ok(Self {
            id: f.fixed(1)?,
            name: name(&mut f, 2)?,
            owner_member_id: f.fixed(3)?,
            online,
            look,
            inactive,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ChannelInfo {
    pub summary: ChannelSummary,
    pub member_ids: Vec<Id>,
    pub bot_ids: Vec<Id>,
    pub revision: u64,
    pub can_manage: bool,
    pub admins_only: bool,
    pub muted: bool,
}

impl ChannelInfo {
    pub fn target(body: &[u8]) -> Result<Id> {
        let mut f = Fields::decode(body)?;
        let id = f.fixed(1)?;
        f.finish()?;
        Ok(id)
    }

    pub fn encode(self) -> Vec<u8> {
        pack(vec![
            (1, self.summary.encode()),
            (2, ids(&self.member_ids)),
            (3, ids(&self.bot_ids)),
            (4, Uint(self.revision)),
            (5, Uint(self.can_manage.into())),
            (6, Uint(self.admins_only.into())),
            (7, Uint(self.muted.into())),
        ])
    }

    pub fn decode(mut f: Fields, channel: Id, caller: Id) -> Result<Self> {
        let summary = ChannelSummary::decode(Fields::from_value(f.optional(1).ok_or(Invalid)?)?)?;
        let member_ids = read_ids(&mut f, 2, MAX_PEOPLE)?;
        let can_manage = flag(&mut f, 5)?;
        let revision = count(&mut f, 4)?;
        ensure(
            revision > 0
                && summary.id == channel
                && member_ids.contains(&caller)
                && !(summary.is_general && can_manage),
        )?;
        Ok(Self {
            summary,
            member_ids,
            bot_ids: read_ids(&mut f, 3, MAX_BOTS)?,
            revision,
            can_manage,
            admins_only: flag(&mut f, 6)?,
            muted: flag(&mut f, 7)?,
        })
    }
}

#[cfg(test)]
mod tests;
