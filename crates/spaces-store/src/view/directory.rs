use super::{revision, rows, selection, Channel, Connection, Id, Principal, Result, Session};
use crate::exchange::supports_enrollment;
use rusqlite::{params, TransactionBehavior::Deferred};
use spaces_core::{
    wire::directory::{Bot, ChannelInfo, ChannelSummary, Item, Member, Page, PAGE_LIMIT},
    Error::{Denied, Limit},
};

fn summary(db: &Connection, actor: &Principal, channel: Channel) -> Result<ChannelSummary> {
    let head = u64::try_from(crate::retention::head(db, channel.id)?)
        .map_err(|_| crate::Error::Invalid)?;
    let max_read = match actor {
        Principal::Person { id, .. } => crate::read_state::read_seq(db, *id, channel.id)?,
        Principal::Bot(_) => None,
    };
    Ok(ChannelSummary {
        id: channel.id,
        name: channel.name,
        is_general: channel.general,
        floor: crate::retention::floor(db, channel.id, crate::retention::now())?,
        head,
        max_read,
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
            if !(1..=PAGE_LIMIT).contains(&limit) {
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

    /// Every channel ID currently visible to this session, sorted.
    pub fn visible_channel_ids(&self) -> Result<Vec<Id>> {
        self.transaction(Deferred, |db, actor| {
            let mut ids: Vec<Id> = actor.channels(db)?.into_iter().map(|c| c.id).collect();
            ids.sort_unstable();
            ids.dedup();
            Ok(ids)
        })
    }

    pub(crate) fn channel_list_at(
        &self,
        after: Option<Id>,
        limit: u64,
        expected_revision: Option<u64>,
    ) -> Result<Page<ChannelSummary>> {
        self.read_page(limit, expected_revision, |db, actor, take| {
            // Resolve the cursor in the same bounded, visible ordering used for local reads.
            let mut visible = actor.channels(db)?.into_iter();
            if let Some(id) = after {
                visible.find(|c| c.id == id).ok_or(Denied)?;
            }
            visible.take(take).map(|c| summary(db, &actor, c)).collect()
        })
    }

    pub fn channel_info(&self, id: Id) -> Result<ChannelInfo> {
        self.transaction(Deferred, |db, actor| {
            if !supports_enrollment(db)? {
                return Err(Denied.into());
            }
            let channel = actor.channel(db, id)?;
            let (member_ids, bot_ids) = selection(db, &actor, &channel)?;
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

    pub fn members(&self, after: Option<Id>, limit: u64) -> Result<Page<Member>> {
        self.read_page(limit, None, |db, actor, take| {
            if !matches!(actor, Principal::Person { .. }) {
                return Err(Denied.into());
            }
            rows(
                db,
                "SELECT id,display,role FROM members WHERE active
                AND (?1 IS NULL OR id>?1) ORDER BY id LIMIT ?2",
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
                    WHERE ?1 IS NULL OR b.id>?1 ORDER BY b.id LIMIT ?2"
                }
                (false, false, _) => {
                    "SELECT id,name,owner,NULL,0 FROM active_bots
                    WHERE ?1 IS NULL OR id>?1 ORDER BY id LIMIT ?2"
                }
                (true, true, true) => {
                    "SELECT b.id,b.name,b.owner,l.look,(NOT b.enabled OR d.revoked)
                    FROM bots b
                    JOIN devices d ON d.id=b.runner
                    JOIN members m ON m.id=b.owner
                    LEFT JOIN bot_looks l ON l.bot=b.id
                    WHERE m.active AND (b.enabled OR d.revoked)
                      AND b.id NOT IN (SELECT bot FROM pending_bots)
                      AND (?1 IS NULL OR b.id>?1) ORDER BY b.id LIMIT ?2"
                }
                (true, true, false) => {
                    "SELECT b.id,b.name,b.owner,l.look,(NOT b.enabled OR d.revoked)
                    FROM bots b
                    JOIN devices d ON d.id=b.runner
                    JOIN members m ON m.id=b.owner
                    LEFT JOIN bot_looks l ON l.bot=b.id
                    WHERE m.active AND (b.enabled OR d.revoked)
                      AND (?1 IS NULL OR b.id>?1) ORDER BY b.id LIMIT ?2"
                }
                (true, false, true) => {
                    "SELECT b.id,b.name,b.owner,NULL,(NOT b.enabled OR d.revoked)
                    FROM bots b
                    JOIN devices d ON d.id=b.runner
                    JOIN members m ON m.id=b.owner
                    WHERE m.active AND (b.enabled OR d.revoked)
                      AND b.id NOT IN (SELECT bot FROM pending_bots)
                      AND (?1 IS NULL OR b.id>?1) ORDER BY b.id LIMIT ?2"
                }
                (true, false, false) => {
                    "SELECT b.id,b.name,b.owner,NULL,(NOT b.enabled OR d.revoked)
                    FROM bots b
                    JOIN devices d ON d.id=b.runner
                    JOIN members m ON m.id=b.owner
                    WHERE m.active AND (b.enabled OR d.revoked)
                      AND (?1 IS NULL OR b.id>?1) ORDER BY b.id LIMIT ?2"
                }
            };
            rows(db, sql, params![after, take as i64], |r| {
                Ok(Bot {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    owner_member_id: r.get(2)?,
                    online: false, // No standalone runner connections yet.
                    look: r.get(3)?,
                    inactive: r.get(4)?,
                })
            })
        })
    }
}
