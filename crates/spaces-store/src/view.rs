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

impl Principal {
    pub(super) fn channels(&self, db: &Connection) -> Result<Vec<Channel>> {
        let (member, bot, moderator) = match self {
            Self::Person { id, role, .. } => (Some(*id), None, role == "owner" || role == "admin"),
            Self::Bot(id) => (None, Some(*id), false),
        };
        rows(
            db,
            "SELECT id,name,is_general,creator FROM channels
             WHERE is_general OR id IN (SELECT channel_id FROM channel_members WHERE member_id=?)
                              OR id IN (SELECT channel_id FROM channel_bots WHERE bot_id=?)
             ORDER BY is_general DESC,name",
            params![member, bot],
            |r| {
                let general: bool = r.get(2)?;
                let creator: Option<Id> = r.get(3)?;
                Ok(Channel {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    general,
                    can_manage: !general && (moderator || (member.is_some() && member == creator)),
                })
            },
        )
    }

    pub(super) fn channel(&self, db: &Connection, id: Id) -> Result<Channel> {
        self.channels(db)?
            .into_iter()
            .find(|c| c.id == id)
            .ok_or(Denied.into())
    }
}

impl Session<'_> {
    pub(super) fn transaction<T>(
        &self,
        mode: TransactionBehavior,
        f: impl FnOnce(&Connection, Principal) -> Result<T>,
    ) -> Result<T> {
        let kept = self.live.then_some(match &self.source {
            crate::Source::Local(service) => &service.opened,
            crate::Source::Managed(store, _) => &store.opened,
        });
        let mut db = match (&self.source, kept.and_then(|k| k.take(self.group))) {
            (crate::Source::Local(_), Some(db)) => db,
            (crate::Source::Managed(store, grant), Some(db)) => {
                store.bound(grant)?;
                db
            }
            (crate::Source::Local(service), None) => service.database(self.group)?,
            (crate::Source::Managed(store, grant), None) => store.assigned(*grant)?,
        };
        let tx = db.transaction_with_behavior(mode)?;
        let principal = self.principal(&tx)?;
        let value = f(&tx, principal)?;
        if let crate::Source::Managed(_, grant) = &self.source {
            grant.current()?;
        }
        tx.commit()?;
        if let Some(kept) = kept {
            kept.keep(self.group, db);
        }
        Ok(value)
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
