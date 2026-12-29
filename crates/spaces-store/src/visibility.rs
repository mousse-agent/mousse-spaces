//! A log of who gained or lost sight of which channel, and at which Group
//! revision, so a watch can be told what changed for it without keeping
//! every channel it sees.
//!
//! Triggers on `channel_members` and `channel_bots` write it in the same
//! transaction as the change, whoever makes it, also an older server that
//! opens the file. A row's `rev` is the revision the change happened at:
//! the command that made it moves the Group to `rev + 1`. Rows older than
//! [`RETAINED`] revisions are pruned, and `visibility_floor` names the
//! oldest revision the log can still answer from.
use crate::{bots::has_table, Connection, Id, Principal, Result, Session};
use rusqlite::{params, TransactionBehavior::Immediate};

/// Revisions of changes kept. A watch further behind is reset.
pub const RETAINED: u64 = 4096;
/// Channels one page of changes names.
pub const PAGE: usize = 512;

pub(crate) fn ensure(db: &Connection) -> Result<()> {
    if has_table(db, "visibility_log")? {
        return Ok(());
    }
    let row = |table: &str, who: &str, column: &str, event: &str, visible: u8| {
        let rec = if event == "INSERT" { "NEW" } else { "OLD" };
        // A disabled bot can never sign in or watch again: the grants taken
        // from it then (by a revocation, which may not move the revision)
        // are told to nobody.
        let when = if table == "channel_bots" && event == "DELETE" {
            " WHEN EXISTS(SELECT 1 FROM bots WHERE id=OLD.bot_id AND enabled)"
        } else {
            ""
        };
        format!(
            "CREATE TRIGGER visibility_{table}_{e} AFTER {event} ON {table}{when} BEGIN
             INSERT INTO visibility_log(rev,{who},channel,visible)
             VALUES((SELECT revision FROM space),{rec}.{column},{rec}.channel_id,{visible});
             END;",
            e = event.to_lowercase()
        )
    };
    db.execute_batch(&format!(
        "CREATE TABLE visibility_log (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            rev INTEGER NOT NULL,
            member BLOB,
            bot BLOB,
            channel BLOB NOT NULL,
            visible INTEGER NOT NULL CHECK(visible IN (0,1)),
            CHECK((member IS NULL)!=(bot IS NULL))
         ) STRICT;
         CREATE INDEX visibility_by_member ON visibility_log(member,channel,seq) WHERE member IS NOT NULL;
         CREATE INDEX visibility_by_bot ON visibility_log(bot,channel,seq) WHERE bot IS NOT NULL;
         CREATE INDEX visibility_by_rev ON visibility_log(rev);
         CREATE TABLE visibility_floor (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            rev INTEGER NOT NULL
         ) STRICT;
         INSERT INTO visibility_floor SELECT 1,revision FROM space;
         {}{}{}{}",
        row("channel_members", "member", "member_id", "INSERT", 1),
        row("channel_members", "member", "member_id", "DELETE", 0),
        row("channel_bots", "bot", "bot_id", "INSERT", 1),
        row("channel_bots", "bot", "bot_id", "DELETE", 0),
    ))?;
    Ok(())
}

/// After a command moved the Group to `revision`: drop what no watch may
/// still ask for. It costs what it removes.
pub(crate) fn prune(db: &Connection, revision: u64) -> Result<()> {
    if !has_table(db, "visibility_log")? {
        return Ok(());
    }
    let floor =
        i64::try_from(revision.saturating_sub(RETAINED)).map_err(|_| crate::Error::Invalid)?;
    db.execute("DELETE FROM visibility_log WHERE rev<?", [floor])?;
    db.execute("UPDATE visibility_floor SET rev=?1 WHERE rev<?1", [floor])?;
    Ok(())
}

/// One page of the channels whose visibility for this session changed
/// between two revisions: each with whether it is visible now.
#[derive(Debug, PartialEq, Eq)]
pub struct Changes {
    /// The Group revision the changes run up to.
    pub revision: u64,
    pub channels: Vec<(Id, bool)>,
    /// Pass as `after`, with the same `since` and `upto`, for the next page.
    pub next: Option<Id>,
}

impl Session<'_> {
    /// Start the log if this Group has none yet. Returns the oldest revision
    /// it can answer from.
    pub fn visibility_floor(&self) -> Result<u64> {
        self.transaction(Immediate, |db, _| {
            ensure(db)?;
            let floor: i64 = db.query_row("SELECT rev FROM visibility_floor", [], |r| r.get(0))?;
            u64::try_from(floor).map_err(|_| crate::Error::Invalid)
        })
    }

    /// Channels whose visibility changed for this session from revision
    /// `since` up to `upto` (the current revision when `None`), after the
    /// channel `after`. Only the net change: a channel added and removed
    /// again is not named. `None` when `since` is older than the log.
    pub fn visibility_changes(
        &self,
        since: u64,
        upto: Option<u64>,
        after: Option<Id>,
    ) -> Result<Option<Changes>> {
        self.transaction(rusqlite::TransactionBehavior::Deferred, |db, actor| {
            if !has_table(db, "visibility_log")? {
                return Ok(None);
            }
            let floor: i64 = db.query_row("SELECT rev FROM visibility_floor", [], |r| r.get(0))?;
            let current = crate::view::revision(db)?;
            let upto = upto.unwrap_or(current);
            let int = |v: u64| i64::try_from(v).map_err(|_| crate::Error::Invalid);
            if int(since)? < floor || since > upto || upto > current {
                return Ok(None);
            }
            let (column, who) = match actor {
                Principal::Person { id, .. } => ("member", id),
                Principal::Bot(id) => ("bot", id),
            };
            // The first change in the range says what was before it: a row
            // that gave sight means there was none. The last says what is.
            let range = format!("{column}=?1 AND rev>=?2 AND rev<?3");
            let from = if after.is_some() { "AND l.channel>?5" } else { "" };
            let sql = format!(
                "SELECT l.channel,
                    (SELECT visible FROM visibility_log WHERE {range} AND channel=l.channel ORDER BY seq LIMIT 1),
                    (SELECT visible FROM visibility_log WHERE {range} AND channel=l.channel ORDER BY seq DESC LIMIT 1)
                 FROM visibility_log l WHERE l.{column}=?1 AND l.rev>=?2 AND l.rev<?3 {from}
                 GROUP BY l.channel ORDER BY l.channel LIMIT ?4"
            );
            let mut query = db.prepare(&sql)?;
            let take = i64::try_from(PAGE + 1).map_err(|_| crate::Error::Invalid)?;
            let parse = |r: &rusqlite::Row<'_>| -> rusqlite::Result<(Id, bool, bool)> {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            };
            let rows: Vec<(Id, bool, bool)> = match after {
                Some(after) => query
                    .query_map(params![who, int(since)?, int(upto)?, take, after], parse)?
                    .collect::<rusqlite::Result<_>>()?,
                None => query
                    .query_map(params![who, int(since)?, int(upto)?, take], parse)?
                    .collect::<rusqlite::Result<_>>()?,
            };
            let full = rows.len() > PAGE;
            let mut channels = Vec::new();
            let mut last = None;
            for (channel, first, now) in rows.into_iter().take(PAGE) {
                last = Some(channel);
                // A first row that gave sight means there was none before.
                let before = !first;
                if before != now {
                    channels.push((channel, now));
                }
            }
            Ok(Some(Changes {
                revision: upto,
                channels,
                next: if full { last } else { None },
            }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Service, SoftwareKey};
    use spaces_core::{Command::*, Selection};

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    #[test]
    fn the_log_names_net_changes_for_one_principal_in_pages() {
        let root = tempfile::tempdir().unwrap();
        let mut store = Service::open(root.path()).unwrap();
        let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
        let owner = store.session(g.group, &key(1)).unwrap();
        let jo = owner
            .apply(
                [2; 16],
                1,
                Admit {
                    display: "Jo".into(),
                    key: key(2).public_key(),
                    admin: false,
                },
            )
            .unwrap()
            .id;
        let member = store.session(g.group, &key(2)).unwrap();
        assert_eq!(member.visibility_changes(2, None, None).unwrap(), None);
        assert_eq!(member.visibility_floor().unwrap(), 2);
        let room = |name: String, members| {
            Create(Selection {
                name,
                members,
                bots: vec![],
            })
        };
        // A room for Jo, one Jo is not in, and one Jo leaves again.
        let mut revision = 2;
        let apply = |revision: &mut u64, op: u8, command| {
            let done = owner.apply([op; 16], *revision, command).unwrap();
            *revision = done.revision;
            done.id
        };
        let mine = apply(&mut revision, 3, room("Mine".into(), vec![g.owner, jo]));
        apply(&mut revision, 4, room("Theirs".into(), vec![g.owner]));
        let brief = apply(&mut revision, 5, room("Brief".into(), vec![g.owner, jo]));
        apply(
            &mut revision,
            6,
            Update(
                brief,
                Selection {
                    name: "Brief".into(),
                    members: vec![g.owner],
                    bots: vec![],
                },
            ),
        );
        // Renaming re-inserts every member: that is no change for Jo.
        apply(
            &mut revision,
            7,
            Update(
                mine,
                Selection {
                    name: "Mine too".into(),
                    members: vec![g.owner, jo],
                    bots: vec![],
                },
            ),
        );
        let all = member.visibility_changes(2, None, None).unwrap().unwrap();
        assert_eq!(all.revision, revision);
        assert_eq!(all.channels, vec![(mine, true)]);
        assert_eq!(all.next, None);
        // From after the room was made: only the brief room came and went.
        let later = member.visibility_changes(4, None, None).unwrap().unwrap();
        assert!(later.channels.is_empty(), "{later:?}");
        // Jo leaves Mine: a removal.
        apply(
            &mut revision,
            8,
            Update(
                mine,
                Selection {
                    name: "Mine too".into(),
                    members: vec![g.owner],
                    bots: vec![],
                },
            ),
        );
        let left = member
            .visibility_changes(revision - 1, None, None)
            .unwrap()
            .unwrap();
        assert_eq!(left.channels, vec![(mine, false)]);

        // More channels than a page: paged by channel to the end.
        let start = revision;
        for n in 0..(PAGE as u16 + 40) {
            let name = format!("Many {n}");
            let done = owner
                .apply(
                    crate::random_id().unwrap(),
                    revision,
                    room(name, vec![g.owner, jo]),
                )
                .unwrap();
            revision = done.revision;
        }
        let mut seen = 0;
        let mut after = None;
        loop {
            let page = member
                .visibility_changes(start, Some(revision), after)
                .unwrap()
                .unwrap();
            assert!(page.channels.len() <= PAGE);
            assert!(page.channels.iter().all(|(_, v)| *v));
            seen += page.channels.len();
            match page.next {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        assert_eq!(seen, PAGE + 40);
        // The owner sees its own changes, never Jo's.
        let owner_view = owner
            .visibility_changes(start, None, None)
            .unwrap()
            .unwrap();
        assert_eq!(owner_view.channels.len(), PAGE.min(PAGE + 40));

        // Past the retained revisions the log no longer answers.
        store
            .with(g.group, |db| prune(db, start + RETAINED + 1))
            .unwrap();
        assert_eq!(member.visibility_changes(start, None, None).unwrap(), None);
        assert_eq!(member.visibility_floor().unwrap(), start + 1);
        // A range past the floor is still answered.
        let tail = member.visibility_changes(start + 1, None, None).unwrap();
        assert!(tail.is_some());
    }

    /// Grants taken from a bot that was just disabled, as a revocation does
    /// without moving the revision, are told to nobody: it can never watch.
    /// Taken from an enabled bot, they are logged.
    #[test]
    fn a_disabled_bots_lost_grants_are_not_logged() {
        let root = tempfile::tempdir().unwrap();
        let mut store = Service::open(root.path()).unwrap();
        let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
        let owner = store.session(g.group, &key(1)).unwrap();
        owner.visibility_floor().unwrap();
        let bots = [[0xb1u8; 16], [0xb2; 16]];
        store
            .with(g.group, |db| {
                let runner: Id =
                    db.query_row("SELECT id FROM devices LIMIT 1", [], |r| r.get(0))?;
                for (n, bot) in bots.iter().enumerate() {
                    db.execute(
                        "INSERT INTO bots(id,name,pub,owner,runner) VALUES(?,?,?,?,?)",
                        params![
                            bot,
                            format!("Bot {n}"),
                            key(40 + n as u8).public_key().as_bytes().as_slice(),
                            g.owner,
                            runner
                        ],
                    )?;
                    db.execute(
                        "INSERT INTO channel_bots VALUES(?,?)",
                        params![g.general, bot],
                    )?;
                }
                // The first is disabled, then loses its grant; the second
                // loses it while enabled.
                db.execute("UPDATE bots SET enabled=0 WHERE id=?", [bots[0]])?;
                db.execute("DELETE FROM channel_bots WHERE bot_id=?", [bots[0]])?;
                db.execute("DELETE FROM channel_bots WHERE bot_id=?", [bots[1]])?;
                let lost = |bot: Id| -> Result<i64> {
                    Ok(db.query_row(
                        "SELECT count(*) FROM visibility_log WHERE bot=? AND visible=0",
                        [bot],
                        |r| r.get(0),
                    )?)
                };
                assert_eq!(lost(bots[0])?, 0);
                assert_eq!(lost(bots[1])?, 1);
                Ok(())
            })
            .unwrap();
    }
}
