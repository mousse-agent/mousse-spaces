use super::{revision, rows, selection, Channel, Connection, Id, Principal, Result, Session};
use crate::exchange::supports_enrollment;
use rusqlite::{params, TransactionBehavior::Deferred};
use spaces_core::{
    wire::directory::{
        Bot, ChannelInfo, ChannelRoster, ChannelSummary, Item, List, Member, Page, ID_PAGE,
    },
    Error::{Denied, Limit},
};

fn summary(db: &Connection, actor: &Principal, channel: Channel) -> Result<ChannelSummary> {
    let head = u64::try_from(crate::retention::head(db, channel.id)?)
        .map_err(|_| crate::Error::Invalid)?;
    let floor = crate::retention::floor(db, channel.id, crate::retention::now())?;
    let (mut max_read, mut unread_replies) = (None, 0);
    if let Principal::Person { id, .. } = actor {
        max_read = crate::read_state::place(db, *id, channel.id, None)?.map(|(seq, _)| seq);
        unread_replies = crate::unread::all_replies(db, *id, channel.id, floor)?;
    }
    Ok(ChannelSummary {
        id: channel.id,
        name: channel.name,
        is_general: channel.general,
        floor,
        head,
        max_read,
        unread_replies,
    })
}

impl Session<'_> {
    fn read_page<T: Item>(
        &self,
        limit: u64,
        expected_revision: Option<u64>,
        fetch: impl FnOnce(&Connection, Principal, usize) -> Result<Vec<T>>,
    ) -> Result<Page<T>> {
        self.transaction(Deferred, |db, actor| {
            if !supports_enrollment(db)? {
                return Err(Denied.into());
            }
            if !(1..=T::LIST.page_limit()).contains(&limit) {
                return Err(Limit.into());
            }
            // The transaction has already established current Group membership.
            // Compare the revision before resolving a previously issued cursor.
            let revision = revision(db)?;
            if expected_revision.is_some_and(|expected| expected != revision) {
                return Err(spaces_core::Error::Stale.into());
            }
            let limit = limit as usize;
            let mut items = fetch(db, actor, limit + 1)?;
            let next = if items.len() > limit {
                items.truncate(limit);
                Some(items[limit - 1].id())
            } else {
                None
            };
            Ok(Page {
                items,
                next,
                revision,
            })
        })
    }

    pub fn channel_list(&self, after: Option<Id>, limit: u64) -> Result<Page<ChannelSummary>> {
        self.channel_list_at(after, limit, None)
    }

    /// The channel IDs currently visible to this session, sorted, or `None`
    /// when there are more than `most`. Reads at most `most + 1` of them.
    pub fn visible_channel_ids(&self, most: usize) -> Result<Option<Vec<Id>>> {
        self.transaction(Deferred, |db, actor| {
            let mut ids: Vec<Id> = actor
                .channels_after(db, None, most.saturating_add(1))?
                .into_iter()
                .map(|c| c.id)
                .collect();
            if ids.len() > most {
                return Ok(None);
            }
            ids.sort_unstable();
            Ok(Some(ids))
        })
    }

    pub(crate) fn channel_list_at(
        &self,
        after: Option<Id>,
        limit: u64,
        expected_revision: Option<u64>,
    ) -> Result<Page<ChannelSummary>> {
        self.read_page(limit, expected_revision, |db, actor, take| {
            // A cursor the session can no longer see is refused, as before.
            let after = after.map(|id| actor.channel(db, id)).transpose()?;
            actor
                .channels_after(db, after.as_ref(), take)?
                .into_iter()
                .map(|c| summary(db, &actor, c))
                .collect()
        })
    }

    pub fn channel_info(&self, id: Id) -> Result<ChannelInfo> {
        self.channel_info_with(id, true)
    }

    /// `channel_info`, with empty ID lists unless `lists` is set.
    pub(crate) fn channel_info_with(&self, id: Id, lists: bool) -> Result<ChannelInfo> {
        self.transaction(Deferred, |db, actor| {
            if !supports_enrollment(db)? {
                return Err(Denied.into());
            }
            let channel = actor.channel(db, id)?;
            let (member_ids, bot_ids) = if lists {
                selection(db, &actor, &channel)?
            } else if matches!(actor, Principal::Person { .. }) {
                Default::default()
            } else {
                return Err(Denied.into());
            };
            let admins_only = crate::channel_prefs::admins_only(db, id)?;
            let muted = crate::channel_prefs::muted(db, &actor, id)?;
            Ok(ChannelInfo {
                can_manage: channel.can_manage,
                summary: summary(db, &actor, channel)?,
                member_ids,
                bot_ids,
                revision: revision(db)?,
                admins_only,
                muted,
            })
        })
    }

    /// One page of the people or bots with access to a channel. Like every page
    /// here it starts at its cursor (`id>ifnull(?,x'')`: every ID is larger than
    /// no bytes): with an `OR` SQLite reads all the pages before it again.
    pub fn channel_roster(
        &self,
        id: Id,
        list: List,
        after: Option<Id>,
        limit: u64,
    ) -> Result<ChannelRoster> {
        self.transaction(Deferred, |db, actor| {
            if !supports_enrollment(db)? || !matches!(actor, Principal::Person { .. }) {
                return Err(Denied.into());
            }
            if !(1..=ID_PAGE).contains(&limit) {
                return Err(Limit.into());
            }
            let channel = actor.channel(db, id)?;
            let sql = match list {
                List::Members => {
                    "SELECT id FROM members WHERE active AND
                    (?1 OR EXISTS(SELECT 1 FROM channel_members
                        WHERE channel_id=?2 AND member_id=members.id))
                    AND id>ifnull(?3,x'') ORDER BY id LIMIT ?4"
                }
                List::Bots => {
                    "SELECT id FROM active_bots WHERE
                    (?1 OR EXISTS(SELECT 1 FROM channel_bots
                        WHERE channel_id=?2 AND bot_id=active_bots.id))
                    AND id>ifnull(?3,x'') ORDER BY id LIMIT ?4"
                }
                List::Channels => return Err(Denied.into()),
            };
            let take = limit as usize;
            let mut ids: Vec<Id> = rows(
                db,
                sql,
                params![channel.general, channel.id, after, limit as i64 + 1],
                |r| r.get(0),
            )?;
            let next = (ids.len() > take).then(|| {
                ids.truncate(take);
                ids[take - 1]
            });
            Ok(ChannelRoster {
                ids,
                next,
                revision: revision(db)?,
            })
        })
    }

    pub fn members(&self, after: Option<Id>, limit: u64) -> Result<Page<Member>> {
        self.read_page(limit, None, |db, actor, take| {
            if !matches!(actor, Principal::Person { .. }) {
                return Err(Denied.into());
            }
            rows(
                db,
                "SELECT id,display,role FROM members WHERE active
                AND id>ifnull(?1,x'') ORDER BY id LIMIT ?2",
                params![after, take as i64],
                |r| {
                    Ok(Member {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        role: r.get(2)?,
                    })
                },
            )
        })
    }

    pub fn bots(&self, after: Option<Id>, limit: u64) -> Result<Page<Bot>> {
        self.bots_with_inactive(after, limit, false)
    }

    /// List bots visible in the Group directory. When `include_inactive` is
    /// true, bots that are disabled or whose runner device is revoked (while
    /// the owner member remains active) are included with `inactive: true` and
    /// `online: false`. Removed-owner bots stay hidden.
    pub fn bots_with_inactive(
        &self,
        after: Option<Id>,
        limit: u64,
        include_inactive: bool,
    ) -> Result<Page<Bot>> {
        self.read_page(limit, None, |db, actor, take| {
            if !matches!(actor, Principal::Person { .. }) {
                return Err(Denied.into());
            }
            let has_looks = crate::bots::has_table(db, "bot_looks")?;
            let has_pending = include_inactive && crate::bots::has_table(db, "pending_bots")?;
            let sql = match (include_inactive, has_looks, has_pending) {
                (false, true, _) => {
                    "SELECT b.id,b.name,b.owner,l.look,0 FROM active_bots b
                    LEFT JOIN bot_looks l ON l.bot=b.id
                    WHERE b.id>ifnull(?1,x'') ORDER BY b.id LIMIT ?2"
                }
                (false, false, _) => {
                    "SELECT id,name,owner,NULL,0 FROM active_bots
                    WHERE id>ifnull(?1,x'') ORDER BY id LIMIT ?2"
                }
                (true, true, true) => {
                    "SELECT b.id,b.name,b.owner,l.look,(NOT b.enabled OR d.revoked)
                    FROM bots b
                    JOIN devices d ON d.id=b.runner
                    JOIN members m ON m.id=b.owner
                    LEFT JOIN bot_looks l ON l.bot=b.id
                    WHERE m.active AND (b.enabled OR d.revoked)
                      AND b.id NOT IN (SELECT bot FROM pending_bots)
                      AND b.id>ifnull(?1,x'') ORDER BY b.id LIMIT ?2"
                }
                (true, true, false) => {
                    "SELECT b.id,b.name,b.owner,l.look,(NOT b.enabled OR d.revoked)
                    FROM bots b
                    JOIN devices d ON d.id=b.runner
                    JOIN members m ON m.id=b.owner
                    LEFT JOIN bot_looks l ON l.bot=b.id
                    WHERE m.active AND (b.enabled OR d.revoked)
                      AND b.id>ifnull(?1,x'') ORDER BY b.id LIMIT ?2"
                }
                (true, false, true) => {
                    "SELECT b.id,b.name,b.owner,NULL,(NOT b.enabled OR d.revoked)
                    FROM bots b
                    JOIN devices d ON d.id=b.runner
                    JOIN members m ON m.id=b.owner
                    WHERE m.active AND (b.enabled OR d.revoked)
                      AND b.id NOT IN (SELECT bot FROM pending_bots)
                      AND b.id>ifnull(?1,x'') ORDER BY b.id LIMIT ?2"
                }
                (true, false, false) => {
                    "SELECT b.id,b.name,b.owner,NULL,(NOT b.enabled OR d.revoked)
                    FROM bots b
                    JOIN devices d ON d.id=b.runner
                    JOIN members m ON m.id=b.owner
                    WHERE m.active AND (b.enabled OR d.revoked)
                      AND b.id>ifnull(?1,x'') ORDER BY b.id LIMIT ?2"
                }
            };
            let mut page = rows(db, sql, params![after, take as i64], |r| {
                Ok(Bot {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    owner_member_id: r.get(2)?,
                    online: false, // No standalone runner connections yet.
                    look: r.get(3)?,
                    inactive: r.get(4)?,
                    personal: false,
                })
            })?;
            for bot in &mut page {
                bot.personal = crate::rights::personal(db, bot.id)?;
            }
            Ok(page)
        })
    }
}
