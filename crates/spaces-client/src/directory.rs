use crate::{bytes, pack, Client, Error, GroupInfo, Id, Result};
pub use spaces_core::wire::directory::{
    Bot, ChannelInfo, ChannelSummary, Member, Page, PAGE_LIMIT,
};
use spaces_core::{wire::directory::Item, MAX_BOTS, MAX_CHANNELS, MAX_PEOPLE};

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

    async fn page<T: Item>(&mut self, after: Option<Id>, limit: u64) -> Result<Page<T>> {
        if !(1..=PAGE_LIMIT).contains(&limit) {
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

    pub async fn channel_info(&mut self, channel: Id) -> Result<ChannelInfo> {
        let fields = self
            .ready()
            .await?
            .exchange("channel.info", pack(vec![(1, bytes(&channel))]), "ok")
            .await?;
        let info = ChannelInfo::decode(fields, channel, self.member)?;
        self.check_revision(info.revision)?;
        Ok(info)
    }

    pub(crate) async fn collect_pages<T: Item>(&mut self, max: usize) -> Result<Vec<T>> {
        let mut after = None;
        let mut items: Vec<T> = Vec::new();
        loop {
            let page = self.page::<T>(after, PAGE_LIMIT).await?;
            if items.len() + page.items.len() > max
                || page
                    .items
                    .iter()
                    .any(|row| items.iter().any(|seen| seen.id() == row.id()))
            {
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
        let channels = self.collect_pages::<ChannelSummary>(MAX_CHANNELS).await?;
        let members = self.collect_pages::<Member>(MAX_PEOPLE).await?;
        let bots = self.collect_pages::<Bot>(MAX_BOTS).await?;
        let me = members
            .iter()
            .find(|m| m.id == self.member)
            .ok_or(Error::Invalid)?;
        if !channels.first().is_some_and(|c| c.is_general)
            || channels.iter().skip(1).any(|c| c.is_general)
            || bots
                .iter()
                .any(|b| !members.iter().any(|m| m.id == b.owner_member_id))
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
