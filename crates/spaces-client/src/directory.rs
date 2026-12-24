use crate::{Client, Error, GroupInfo, Id, Result};
pub use spaces_core::wire::directory::{
    Bot, ChannelInfo, ChannelSummary, Member, Page, PAGE_LIMIT, ROSTER_PAGE,
};
use spaces_core::wire::directory::{ChannelRoster, Item, List};
use std::collections::HashSet;

/// A complete, authorized view at `settings.revision`. Message heads can
/// advance independently of Group settings and membership.
#[derive(Debug, PartialEq)]
pub struct GroupDirectory {
    pub group_id: Id,
    pub my_member_id: Id,
    pub role: String,
    pub settings: GroupInfo,
    pub channels: Vec<ChannelSummary>,
    pub members: Vec<Member>,
    pub bots: Vec<Bot>,
}

impl<K: crate::SpaceSigner + ?Sized> Client<'_, K> {
    pub fn group_id(&self) -> Id {
        self.group
    }

    fn check_revision(&self, revision: u64) -> Result<()> {
        if revision != self.revision {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// The most rows of `list` this server gives at once.
    fn page_limit(&self, list: List) -> u64 {
        if self.transport.large_rosters {
            list.page_limit()
        } else {
            PAGE_LIMIT
        }
    }

    async fn page<T: Item>(&mut self, after: Option<Id>, limit: u64) -> Result<Page<T>> {
        if !(1..=self.page_limit(T::LIST)).contains(&limit) {
            return Err(Error::Limit);
        }
        let fields = self
            .ready()
            .await?
            .exchange(T::LIST.verb(), T::LIST.request(after, limit), "ok")
            .await?;
        let page = Page::decode(fields, after, limit)?;
        self.check_revision(page.revision)?;
        Ok(page)
    }

    /// Start with None and pass back next only within this Group and revision.
    pub async fn channel_list(
        &mut self,
        after: Option<Id>,
        limit: u64,
    ) -> Result<Page<ChannelSummary>> {
        self.page(after, limit).await
    }

    pub async fn members(&mut self, after: Option<Id>, limit: u64) -> Result<Page<Member>> {
        self.page(after, limit).await
    }

    pub async fn bots(&mut self, after: Option<Id>, limit: u64) -> Result<Page<Bot>> {
        self.page(after, limit).await
    }

    /// A channel with everyone who has access to it.
    pub async fn channel_info(&mut self, channel: Id) -> Result<ChannelInfo> {
        let mut info = self.channel_state(channel).await?;
        if self.transport.large_rosters {
            info.member_ids = self.channel_roster(channel, List::Members).await?;
            info.bot_ids = self.channel_roster(channel, List::Bots).await?;
            if info.member_ids.binary_search(&self.member).is_err() {
                return Err(Error::Invalid);
            }
        }
        Ok(info)
    }

    /// `channel_info` in one small read, whatever the size of the channel.
    /// Its ID lists are empty when the server can leave them out.
    pub async fn channel_state(&mut self, channel: Id) -> Result<ChannelInfo> {
        let lists = !self.transport.large_rosters;
        let fields = self
            .ready()
            .await?
            .exchange("channel.info", ChannelInfo::request(channel, lists), "ok")
            .await?;
        let info = ChannelInfo::decode(fields, channel, self.member, lists)?;
        self.check_revision(info.revision)?;
        Ok(info)
    }

    /// Whether this member may read the receipt of a channel it created, or
    /// else changed, as the server decides for `command_status`: for a caller
    /// that keeps the receipt without the command. Denied when it may not.
    pub async fn may_read_receipt(&mut self, channel: Id, created: bool) -> Result<()> {
        let read = match self.receipt_access(channel, created).await {
            Err(Error::Stale) => self.receipt_access(channel, created).await,
            result => result,
        };
        // Stale would say the command itself never ran.
        read.map_err(|e| if e == Error::Stale { Error::Busy } else { e })
    }

    async fn receipt_access(&mut self, channel: Id, created: bool) -> Result<()> {
        let anyone_adds = self.group_info().await?.members_can_add_channels;
        let can_manage = self.channel_state(channel).await?.can_manage;
        let allowed = if !created {
            can_manage
        } else {
            anyone_adds || {
                // This member's own row: the first after the ID before it.
                let before = u128::from_be_bytes(self.member).checked_sub(1);
                let page = self.members(before.map(u128::to_be_bytes), 1).await?;
                let me = page.items.first().filter(|m| m.id == self.member);
                matches!(me.ok_or(Error::Invalid)?.role.as_str(), "owner" | "admin")
            }
        };
        allowed.then_some(()).ok_or(Error::Denied)
    }

    async fn channel_roster(&mut self, channel: Id, list: List) -> Result<Vec<Id>> {
        let mut ids = Vec::new();
        let mut after = None;
        loop {
            let body = ChannelRoster::request(channel, list, after);
            let fields = self
                .ready()
                .await?
                .exchange("channel.roster", body, "ok")
                .await?;
            let page = ChannelRoster::decode(fields, after)?;
            self.check_revision(page.revision)?;
            ids.extend(page.ids);
            after = page.next;
            if after.is_none() {
                return Ok(ids);
            }
        }
    }

    pub(crate) async fn collect_pages<T: Item>(&mut self) -> Result<Vec<T>> {
        let mut after = None;
        let mut items: Vec<T> = Vec::new();
        let mut seen = HashSet::new();
        loop {
            let page = self.page::<T>(after, self.page_limit(T::LIST)).await?;
            // A page that repeats a row could go on for ever.
            if !page.items.iter().all(|row| seen.insert(row.id())) {
                return Err(Error::Invalid);
            }
            items.extend(page.items);
            after = page.next;
            if after.is_none() {
                return Ok(items);
            }
        }
    }

    /// Discard partial results on a concurrent edit. Retry the whole read once,
    /// then surface Stale so the caller can refresh later under sustained writes.
    pub async fn group_directory(&mut self) -> Result<GroupDirectory> {
        match self.read_directory().await {
            Err(Error::Stale) => self.read_directory().await,
            result => result,
        }
    }

    async fn read_directory(&mut self) -> Result<GroupDirectory> {
        let settings = self.group_info().await?;
        let channels = self.collect_pages::<ChannelSummary>().await?;
        let members = self.collect_pages::<Member>().await?;
        let bots = self.collect_pages::<Bot>().await?;
        let me = members
            .iter()
            .find(|m| m.id == self.member)
            .ok_or(Error::Invalid)?;
        let people: HashSet<Id> = members.iter().map(|m| m.id).collect();
        if !channels.first().is_some_and(|c| c.is_general)
            || channels.iter().skip(1).any(|c| c.is_general)
            || bots.iter().any(|b| !people.contains(&b.owner_member_id))
        {
            return Err(Error::Invalid);
        }
        Ok(GroupDirectory {
            group_id: self.group,
            my_member_id: self.member,
            role: me.role.clone(),
            settings,
            channels,
            members,
            bots,
        })
    }
}
