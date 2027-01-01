//! Member-facing reads. Requests are closed maps, responses allow extensions.
use super::{
    bytes, count, ensure, flag, optional_count, optional_id, pack, pictures::Picture, read_ids,
    shown, text, Fields, Invalid, Result, Value, Value::*,
};
use crate::{ids, Id};

// 24 rows including 120 four-byte characters and metadata fit a 16 KiB control frame.
pub const PAGE_LIMIT: u64 = 24;
/// The most people or bots in one page from a server with
/// `FEATURE_LARGE_ROSTERS`. 256 of the longest rows fit a 256 KiB reply.
pub const ROSTER_PAGE: u64 = 256;
/// The most IDs in one `channel.roster` page. They fit a 16 KiB reply.
pub const ID_PAGE: u64 = 512;
/// The longest ID list an older client reads from `channel.info`, and the
/// most rows it reads from `bot.pending`.
pub const LISTED: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum List {
    Channels,
    Members,
    Bots,
}

impl List {
    /// The most rows a server gives in one page of this list.
    pub fn page_limit(self) -> u64 {
        match self {
            Self::Channels => PAGE_LIMIT,
            Self::Members | Self::Bots => ROSTER_PAGE,
        }
    }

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

/// What a page's fields besides its rows take at most, encoded: the map,
/// the array header, the revision and the cursor.
const PAGE_FIELDS: usize = 64;

impl<T: Item + Clone> Page<T> {
    /// Keep only as many rows as fit `budget` bytes encoded (at least one).
    /// When rows are left out the page ends at its last row, which a
    /// reader with `long-names-v1` takes as a short page with a cursor.
    pub fn fit(&mut self, budget: usize) {
        let sizes: Vec<usize> = self
            .items
            .iter()
            .map(|item| mousse_net_core::cbor::encode(&item.clone().encode()).len())
            .collect();
        let mut keep = sizes.len();
        let mut total = PAGE_FIELDS + sizes.iter().sum::<usize>();
        while keep > 1 && total > budget {
            keep -= 1;
            total -= sizes[keep];
        }
        if keep < self.items.len() {
            self.items.truncate(keep);
            self.next = self.items.last().map(T::id);
        }
    }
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
        ensure((1..=T::LIST.page_limit()).contains(&limit) && rows.len() as u64 <= limit)?;
        let next = optional_id(&mut f, 2)?;
        let revision = count(&mut f, 3)?;
        ensure(revision > 0)?;
        let mut items: Vec<T> = Vec::with_capacity(rows.len());
        for row in rows {
            let item = T::decode(Fields::from_value(row)?)?;
            if T::LIST == List::Channels {
                ensure(Some(item.id()) != after && !items.iter().any(|r| r.id() == item.id()))?;
            } else {
                ensure(Some(item.id()) > items.last().map(T::id).or(after))?;
            }
            items.push(item);
        }
        // A page with more after it ends at its cursor. It may hold fewer than
        // `limit` rows: a server fills a page only as far as its frame allows.
        if let Some(id) = next {
            ensure(items.last().map(T::id) == Some(id))?;
        }
        Ok(Self {
            items,
            next,
            revision,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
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
    /// Unread for this member among the replies they follow; omitted when zero.
    pub unread_replies: u64,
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
        if self.unread_replies > 0 {
            fields.push((7, Uint(self.unread_replies)));
        }
        Map(fields)
    }
    fn decode(mut f: Fields) -> Result<Self> {
        let name = shown(&mut f, 2)?;
        let is_general = flag(&mut f, 3)?;
        ensure(is_general == name.eq_ignore_ascii_case("general"))?;
        Ok(Self {
            id: f.fixed(1)?,
            name,
            is_general,
            head: count(&mut f, 4)?,
            floor: optional_count(&mut f, 5)?.unwrap_or(0),
            max_read: optional_count(&mut f, 6)?,
            unread_replies: optional_count(&mut f, 7)?.unwrap_or(0),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub id: Id,
    pub name: String,
    pub role: String,
    /// Their picture in this Group. Only their own devices hear what it
    /// follows.
    pub picture: Option<Picture>,
}
impl Item for Member {
    const LIST: List = List::Members;
    fn id(&self) -> Id {
        self.id
    }
    fn encode(self) -> Value {
        let mut fields = vec![
            (1, bytes(&self.id)),
            (2, Text(self.name)),
            (3, Text(self.role)),
        ];
        fields.extend(Picture::fields(self.picture, 4));
        Map(fields)
    }
    fn decode(mut f: Fields) -> Result<Self> {
        let role = f.text(3)?;
        ensure(matches!(role.as_str(), "owner" | "admin" | "member"))?;
        Ok(Self {
            id: f.fixed(1)?,
            name: shown(&mut f, 2)?,
            role,
            picture: Picture::read(&mut f, 4)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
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
    /// PENDING architecture review (D7): the bot's signed, immutable kind
    /// from `bot.register` key 4. Key 7, sent only as 1 and only to clients
    /// that negotiated `personal-v0`; absent is a Group bot.
    pub personal: bool,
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
        if self.personal {
            fields.push((7, Uint(1)));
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
        // Only 1 is a kind; 0 or anything else is an ambiguous record.
        let personal = match f.optional(7) {
            None => false,
            Some(Uint(1)) => true,
            Some(_) => return Err(Invalid),
        };
        Ok(Self {
            id: f.fixed(1)?,
            name: shown(&mut f, 2)?,
            owner_member_id: f.fixed(3)?,
            online,
            look,
            inactive,
            personal,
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
    /// The `channel.info` request. Without `lists` the reply leaves out who
    /// has access, which `ChannelRoster` pages give.
    pub fn request(channel: Id, lists: bool) -> Vec<u8> {
        let mut fields = vec![(1, bytes(&channel))];
        if !lists {
            fields.push((2, Uint(1)));
        }
        pack(fields)
    }

    /// The channel asked for, and whether its ID lists are wanted.
    pub fn target(body: &[u8]) -> Result<(Id, bool)> {
        let mut f = Fields::decode(body)?;
        let id = f.fixed(1)?;
        let lists = match f.optional(2) {
            None => true,
            Some(Uint(1)) => false,
            Some(_) => return Err(Invalid),
        };
        f.finish()?;
        Ok((id, lists))
    }

    pub fn encode(self, lists: bool) -> Vec<u8> {
        let mut fields = vec![
            (1, self.summary.encode()),
            (4, Uint(self.revision)),
            (5, Uint(self.can_manage.into())),
            (6, Uint(self.admins_only.into())),
            (7, Uint(self.muted.into())),
        ];
        if lists {
            fields.push((2, ids(&self.member_ids)));
            fields.push((3, ids(&self.bot_ids)));
        }
        pack(fields)
    }

    pub fn decode(mut f: Fields, channel: Id, caller: Id, lists: bool) -> Result<Self> {
        let summary = ChannelSummary::decode(Fields::from_value(f.optional(1).ok_or(Invalid)?)?)?;
        let (member_ids, bot_ids) = if lists {
            let members = read_ids(&mut f, 2, LISTED)?;
            ensure(members.contains(&caller))?;
            (members, read_ids(&mut f, 3, LISTED)?)
        } else {
            Default::default()
        };
        let can_manage = flag(&mut f, 5)?;
        let revision = count(&mut f, 4)?;
        ensure(revision > 0 && summary.id == channel && !(summary.is_general && can_manage))?;
        Ok(Self {
            summary,
            member_ids,
            bot_ids,
            revision,
            can_manage,
            admins_only: flag(&mut f, 6)?,
            muted: flag(&mut f, 7)?,
        })
    }
}

/// One page of who has access to a channel, in ID order.
#[derive(Debug, PartialEq, Eq)]
pub struct ChannelRoster {
    pub ids: Vec<Id>,
    pub next: Option<Id>,
    pub revision: u64,
}

impl ChannelRoster {
    /// `list` is `List::Members` or `List::Bots`.
    pub fn request(channel: Id, list: List, after: Option<Id>) -> Vec<u8> {
        let kind = if list == List::Bots {
            "bots"
        } else {
            "members"
        };
        let mut fields = vec![(1, bytes(&channel)), (3, Uint(ID_PAGE)), (4, text(kind))];
        if let Some(id) = after {
            fields.push((2, bytes(&id)));
        }
        pack(fields)
    }

    pub fn parse(body: &[u8]) -> Result<(Id, List, Option<Id>, u64)> {
        let mut f = Fields::decode(body)?;
        let channel = f.fixed(1)?;
        let after = optional_id(&mut f, 2)?;
        let limit = count(&mut f, 3)?;
        let list = match f.text(4)?.as_str() {
            "members" => List::Members,
            "bots" => List::Bots,
            _ => return Err(Invalid),
        };
        f.finish()?;
        Ok((channel, list, after, limit))
    }

    pub fn encode(self) -> Vec<u8> {
        let mut fields = vec![(1, ids(&self.ids)), (3, Uint(self.revision))];
        if let Some(id) = self.next {
            fields.push((2, bytes(&id)));
        }
        pack(fields)
    }

    pub fn decode(mut f: Fields, after: Option<Id>) -> Result<Self> {
        let ids = read_ids(&mut f, 1, ID_PAGE as usize)?;
        let next = optional_id(&mut f, 2)?;
        let revision = count(&mut f, 3)?;
        ensure(
            revision > 0
                && ids.first().is_none_or(|first| Some(*first) > after)
                && next.is_none_or(|n| ids.last() == Some(&n)),
        )?;
        Ok(Self {
            ids,
            next,
            revision,
        })
    }
}

#[cfg(test)]
mod tests;
