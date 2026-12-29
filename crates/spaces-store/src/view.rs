mod directory;

use crate::{Connection, Id, Principal, Result, Session};
use rusqlite::{params, OptionalExtension, Params, Row, TransactionBehavior};
use spaces_core::{Error::Denied, Selection};

pub struct Person {
    pub id: Id,
    pub name: String,
    pub role: String,
}

pub struct Bot {
    pub id: Id,
    pub name: String,
    pub owner: Id,
    pub inactive: bool,
}

pub struct Roster {
    pub name: String,
    pub me: Id,
    pub device: Id,
    pub members_can_add_channels: bool,
    pub members_can_invite: bool,
    pub members: Vec<Person>,
    pub bots: Vec<Bot>,
}

pub struct Channel {
    pub id: Id,
    pub name: String,
    pub general: bool,
    pub can_manage: bool,
}

pub struct View {
    pub group: Id,
    pub revision: u64,
    pub channels: Vec<Channel>,
    /// Bot sessions get only visible channel summaries.
    pub people: Option<Roster>,
}

pub struct Info {
    pub group: Id,
    pub revision: u64,
    pub selection: Selection,
    pub can_manage: bool,
}

fn rows<T>(
    db: &Connection,
    sql: &str,
    args: impl Params,
    parse: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>> {
    Ok(db
        .prepare(sql)?
        .query_map(args, parse)?
        .collect::<rusqlite::Result<_>>()?)
}

pub(super) fn read_revision(row: &Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
}

pub(super) fn revision(db: &Connection) -> Result<u64> {
    Ok(db.query_row("SELECT revision FROM space", [], |r| read_revision(r, 0))?)
}

/// Channels a person or bot can see: `general`, and those they are in.
/// Both membership tables are keyed by channel first, so this is a lookup
/// per channel.
const VISIBLE: &str = "(c.is_general
    OR EXISTS(SELECT 1 FROM channel_members WHERE channel_id=c.id AND member_id=?1)
    OR EXISTS(SELECT 1 FROM channel_bots WHERE channel_id=c.id AND bot_id=?2))";

/// A page of channels other than `general`, by name. The first page and
/// the next ones are separate statements: a cursor that may be NULL would
/// make SQLite read the name index from its start on every page.
fn page_sql(continued: bool) -> String {
    let from = if continued { "AND c.name>?3" } else { "" };
    format!(
        "SELECT c.id,c.name,c.is_general,c.creator FROM channels c
         WHERE NOT c.is_general {from} AND {VISIBLE}
         ORDER BY c.name LIMIT ?4"
    )
}

fn one_sql() -> String {
    format!(
        "SELECT c.id,c.name,c.is_general,c.creator FROM channels c
         WHERE c.id=?3 AND {VISIBLE}"
    )
}

impl Principal {
    fn ids(&self) -> (Option<Id>, Option<Id>, bool) {
        match self {
            Self::Person { id, role, .. } => (Some(*id), None, role == "owner" || role == "admin"),
            Self::Bot(id) => (None, Some(*id), false),
        }
    }

    fn row(&self, r: &Row<'_>) -> rusqlite::Result<Channel> {
        let (member, _, moderator) = self.ids();
        let general: bool = r.get(2)?;
        let creator: Option<Id> = r.get(3)?;
        Ok(Channel {
            id: r.get(0)?,
            name: r.get(1)?,
            general,
            can_manage: !general && (moderator || (member.is_some() && member == creator)),
        })
    }

    /// Every visible channel, `general` first and then by name.
    pub(super) fn channels(&self, db: &Connection) -> Result<Vec<Channel>> {
        let (member, bot, _) = self.ids();
        rows(
            db,
            &format!(
                "SELECT c.id,c.name,c.is_general,c.creator FROM channels c WHERE {VISIBLE}
                 ORDER BY c.is_general DESC,c.name"
            ),
            params![member, bot],
            |r| self.row(r),
        )
    }

    /// Up to `take` visible channels after `after`, in the order of
    /// [`Self::channels`]. It reads on from the cursor's name in the name
    /// index, so paging to the end reads each channel once.
    pub(super) fn channels_after(
        &self,
        db: &Connection,
        after: Option<&Channel>,
        take: usize,
    ) -> Result<Vec<Channel>> {
        let (member, bot, _) = self.ids();
        let take = i64::try_from(take).map_err(|_| crate::Error::Invalid)?;
        let mut out = Vec::new();
        if after.is_none() {
            out.extend(rows(
                db,
                "SELECT c.id,c.name,c.is_general,c.creator FROM channels c WHERE c.is_general",
                [],
                |r| self.row(r),
            )?);
        }
        let left = take - out.len() as i64;
        out.extend(match after.filter(|c| !c.general) {
            Some(c) => rows(
                db,
                &page_sql(true),
                params![member, bot, c.name, left],
                |r| self.row(r),
            )?,
            None => rows(
                db,
                &page_sql(false).replace("?4", "?3"),
                params![member, bot, left],
                |r| self.row(r),
            )?,
        });
        Ok(out)
    }

    /// One channel, if this principal can see it.
    pub(super) fn channel(&self, db: &Connection, id: Id) -> Result<Channel> {
        let (member, bot, _) = self.ids();
        db.query_row(&one_sql(), params![member, bot, id], |r| self.row(r))
            .optional()?
            .ok_or(Denied.into())
    }
}

impl Session<'_> {
    pub(super) fn transaction<T>(
        &self,
        mode: TransactionBehavior,
        f: impl FnOnce(&Connection, Principal) -> Result<T>,
    ) -> Result<T> {
        let run = |db: &mut Connection| {
            let tx = db.transaction_with_behavior(mode)?;
            let principal = self.principal(&tx)?;
            let value = f(&tx, principal)?;
            if let crate::Source::Managed(_, grant) = &self.source {
                grant.current()?;
            }
            tx.commit()?;
            Ok(value)
        };
        match &self.source {
            crate::Source::Local(service) => service.with(self.group, run),
            crate::Source::Managed(store, grant) => store.assigned(*grant, run),
        }
    }

    pub fn view(&self) -> Result<View> {
        self.transaction(TransactionBehavior::Deferred, |db, actor| {
            let channels = actor.channels(db)?;
            let people = if let Principal::Person { id, device, .. } = actor {
                let (name, members_can_add_channels) =
                    db.query_row("SELECT name,members_can_add_channels FROM space", [], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })?;
                let members = rows(
                    db,
                    "SELECT id,display,role FROM members WHERE active ORDER BY id",
                    [],
                    |r| {
                        Ok(Person {
                            id: r.get(0)?,
                            name: r.get(1)?,
                            role: r.get(2)?,
                        })
                    },
                )?;
                let has_pending = crate::bots::has_table(db, "pending_bots")?;
                let bots_sql = if has_pending {
                    "SELECT b.id,b.name,b.owner,(NOT b.enabled OR d.revoked)
                     FROM bots b
                     JOIN devices d ON d.id=b.runner
                     JOIN members m ON m.id=b.owner
                     WHERE m.active AND (b.enabled OR d.revoked)
                       AND b.id NOT IN (SELECT bot FROM pending_bots)
                     ORDER BY b.id"
                } else {
                    "SELECT b.id,b.name,b.owner,(NOT b.enabled OR d.revoked)
                     FROM bots b
                     JOIN devices d ON d.id=b.runner
                     JOIN members m ON m.id=b.owner
                     WHERE m.active AND (b.enabled OR d.revoked)
                     ORDER BY b.id"
                };
                let bots = rows(db, bots_sql, [], |r| {
                    Ok(Bot {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        owner: r.get(2)?,
                        inactive: r.get(3)?,
                    })
                })?;
                Some(Roster {
                    name,
                    me: id,
                    device,
                    members_can_add_channels,
                    members_can_invite: crate::exchange::members_can_invite(db)?,
                    members,
                    bots,
                })
            } else {
                None
            };
            Ok(View {
                group: self.group,
                revision: revision(db)?,
                channels,
                people,
            })
        })
    }

    /// Owner-only lookup of the current device and revision for a revocation.
    pub fn member_device(&self, member: Id) -> Result<(Id, u64)> {
        self.transaction(TransactionBehavior::Deferred, |db, actor| {
            if !matches!(actor, Principal::Person { role, .. } if role == "owner") {
                return Err(Denied.into());
            }
            let device = db
                .query_row(
                    "SELECT d.id FROM devices d JOIN members m ON d.member_id=m.id
                 WHERE m.id=? AND m.active AND NOT d.revoked",
                    [member],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(Denied)?;
            Ok((device, revision(db)?))
        })
    }

    pub fn info(&self, id: Id) -> Result<Info> {
        self.transaction(TransactionBehavior::Deferred, |db, actor| {
            let channel = actor.channel(db, id)?;
            let (members, bots) = selection(db, &actor, &channel)?;
            Ok(Info {
                group: self.group,
                revision: revision(db)?,
                can_manage: channel.can_manage,
                selection: Selection {
                    name: channel.name,
                    members,
                    bots,
                },
            })
        })
    }
}

pub(super) fn selection(
    db: &Connection,
    actor: &Principal,
    channel: &Channel,
) -> Result<(Vec<Id>, Vec<Id>)> {
    if matches!(actor, Principal::Bot(_)) {
        return Err(Denied.into());
    }
    let members = rows(
        db,
        "SELECT id FROM members WHERE active AND
                (? OR id IN (SELECT member_id FROM channel_members WHERE channel_id=?))
                 ORDER BY id",
        params![channel.general, channel.id],
        |r| r.get(0),
    )?;
    let bots = rows(
        db,
        "SELECT id FROM active_bots WHERE
                ? OR id IN (SELECT bot_id FROM channel_bots WHERE channel_id=?)
                 ORDER BY id",
        params![channel.general, channel.id],
        |r| r.get(0),
    )?;
    Ok((members, bots))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Service, SoftwareKey};

    /// A page reads on from its cursor in the name index, and one channel is
    /// found by its key: neither reads every channel or sorts them.
    #[test]
    fn a_page_and_one_channel_use_indexes() {
        let root = tempfile::tempdir().unwrap();
        let mut store = Service::open(root.path()).unwrap();
        let key = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let g = store.create(&key, [1; 16], "Atlas", "Mina").unwrap();
        let plan = |sql: &str| {
            store
                .with(g.group, |db| {
                    let mut q = db.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
                    let rows = q.query_map(params![g.owner, None::<Id>, "m", 24], |r| {
                        r.get::<_, String>(3)
                    })?;
                    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
                })
                .unwrap()
        };
        // A next page starts at its cursor: a range search, never a scan.
        let next = plan(&page_sql(true));
        assert!(
            next.iter()
                .any(|p| p.starts_with("SEARCH c USING INDEX") && p.contains("name>?")),
            "{next:?}"
        );
        assert!(!next.iter().any(|p| p.starts_with("SCAN c")), "{next:?}");
        assert!(!next.iter().any(|p| p.contains("TEMP B-TREE")), "{next:?}");
        // The first page reads the index from its start, without sorting.
        let first = plan(&page_sql(false));
        assert!(first.iter().any(|p| p.contains("INDEX")), "{first:?}");
        assert!(
            !first.iter().any(|p| p.contains("TEMP B-TREE")),
            "{first:?}"
        );
        let one = plan(&one_sql().replace("?3", "?4"));
        assert!(one.iter().any(|p| p.starts_with("SEARCH c")), "{one:?}");
    }
}
