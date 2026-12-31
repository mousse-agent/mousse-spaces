//! What is unread: messages that others wrote and that are not removed. A
//! bot's message is never its owner's own.
//!
//! A reply that stands in the main list too is one message with one number.
//! It counts there, until it is read in either list. The others count for
//! those who follow them (`read_state.rs`).
use crate::{
    current::{counter, integer},
    retention, Connection, Id, Principal, RemoteSession, Result, Session,
};
use rusqlite::{params, OptionalExtension, TransactionBehavior::Deferred};
use spaces_core::{
    wire::directory::ID_PAGE,
    Error::{Denied, Limit},
};
use std::collections::HashSet;

/// Whether a message named `m` can be unread for the member `?1`.
const OTHERS: &str = "NOT m.removed AND (m.member!=?1 OR EXISTS(
    SELECT 1 FROM message_meta a WHERE a.message=m.id AND a.bot IS NOT NULL))";

/// Unread for `member` in the main list of `channel` after the number `after`.
pub(crate) fn main(db: &Connection, member: Id, channel: Id, after: u64) -> Result<u64> {
    let n = db
        .prepare_cached(&format!(
            "SELECT count(*) FROM messages m WHERE m.channel=?2 AND m.seq>?3 AND {OTHERS}
             AND (m.parent IS NULL OR (m.also AND m.seq>coalesce((SELECT r.seq FROM read_places r
                WHERE r.channel=m.channel AND r.parent=m.parent AND r.member=?1),0)))"
        ))?
        .query_row(params![member, channel, integer(after)?], |r| r.get(0))?;
    counter(n)
}

/// `what` of the replies (`m`) that are unread under a followed message
/// (`r`), above the number `?3`.
fn under(what: &str) -> String {
    format!(
        "(SELECT {what} FROM messages m WHERE m.parent=r.parent
            AND m.seq>max(r.seq,r.follows,?3) AND NOT m.also AND {OTHERS})"
    )
}

/// Unread for `member` among the replies to `parent`. `None` if they don't
/// follow them.
pub(crate) fn replies(
    db: &Connection,
    member: Id,
    channel: Id,
    parent: Id,
    floor: u64,
) -> Result<Option<u64>> {
    db.prepare_cached(&format!(
        "SELECT {} FROM read_places r
         WHERE r.member=?1 AND r.channel=?2 AND r.parent=?4 AND r.follows IS NOT NULL",
        under("count(*)")
    ))?
    .query_row(params![member, channel, integer(floor)?, parent], |r| {
        r.get(0)
    })
    .optional()?
    .map(counter)
    .transpose()
}

/// Unread for `member` among all replies in `channel` that they follow.
pub(crate) fn all_replies(db: &Connection, member: Id, channel: Id, floor: u64) -> Result<u64> {
    let n = db
        .prepare_cached(&format!(
            "SELECT coalesce(sum({}),0) FROM read_places r
             WHERE r.member=?1 AND r.channel=?2 AND r.follows IS NOT NULL",
            under("count(*)")
        ))?
        .query_row(params![member, channel, integer(floor)?], |r| r.get(0))?;
    counter(n)
}

/// The messages in `channel` under which replies are unread for `member`: the
/// one with the newest of them first, at most `limit`.
pub(crate) fn with_unread_replies(
    db: &Connection,
    member: Id,
    channel: Id,
    floor: u64,
    limit: usize,
) -> Result<Vec<Id>> {
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let ids = db
        .prepare_cached(&format!(
            "SELECT parent FROM (SELECT r.parent,{} newest FROM read_places r
                WHERE r.member=?1 AND r.channel=?2 AND r.follows IS NOT NULL)
             WHERE newest IS NOT NULL ORDER BY newest DESC LIMIT ?4",
            under("max(m.seq)")
        ))?
        .query_map(params![member, channel, integer(floor)?, limit], |r| {
            r.get(0)
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(ids)
}

impl Session<'_> {
    /// For each `(channel, after)`: what is unread for the caller in the main
    /// list above that number. A channel the caller cannot see counts 0, so it
    /// reveals nothing and never fails the rest. Bots are refused.
    pub fn unread_counts(&self, asked: &[(Id, u64)]) -> Result<Vec<u64>> {
        if asked.is_empty() || asked.len() > ID_PAGE as usize {
            return Err(Limit.into());
        }
        self.transaction(Deferred, |db, actor| {
            let member = match &actor {
                Principal::Person { id, .. } => *id,
                Principal::Bot(_) => return Err(Denied.into()),
            };
            let visible: HashSet<Id> = actor.channels(db)?.into_iter().map(|c| c.id).collect();
            let now = retention::now();
            asked
                .iter()
                .map(|&(channel, after)| {
                    if !visible.contains(&channel) || i64::try_from(after).is_err() {
                        return Ok(0);
                    }
                    let floor = retention::floor(db, channel, now)?;
                    main(db, member, channel, after.max(floor))
                })
                .collect()
        })
    }
}

impl RemoteSession<'_> {
    /// See [`Session::unread_counts`].
    pub fn unread_counts(&self, asked: &[(Id, u64)]) -> Result<Vec<u64>> {
        self.0.unread_counts(asked)
    }
}

#[cfg(test)]
mod tests {
    use crate::{Error, Service, SoftwareKey};
    use spaces_core::{wire::Message, Command, Selection};

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    const MINA: u8 = 1;
    const JO: u8 = 2;
    const MINA_BOT: u8 = 10;
    const JO_BOT: u8 = 11;

    struct Atlas {
        _root: tempfile::TempDir,
        store: Service,
        group: spaces_core::Id,
        general: spaces_core::Id,
        owner: spaces_core::Id,
        jo: spaces_core::Id,
    }

    fn atlas() -> Atlas {
        let root = tempfile::tempdir().unwrap();
        let mut store = Service::open(root.path()).unwrap();
        let g = store.create(&key(MINA), [1; 16], "Atlas", "Mina").unwrap();
        let jo = store
            .session(g.group, &key(MINA))
            .unwrap()
            .apply(
                [2; 16],
                1,
                Command::Admit {
                    display: "Jo".into(),
                    key: key(JO).public_key(),
                    admin: false,
                },
            )
            .unwrap()
            .id;
        Atlas {
            _root: root,
            store,
            group: g.group,
            general: g.general,
            owner: g.owner,
            jo,
        }
    }

    impl Atlas {
        fn member(&self, n: u8) -> spaces_core::Id {
            if n == MINA {
                self.owner
            } else {
                self.jo
            }
        }
        /// Command `op` by `n` at revision `rev`, returning the new ID.
        fn apply(&self, n: u8, op: u8, rev: u64, command: Command) -> spaces_core::Id {
            let session = self.store.session(self.group, &key(n)).unwrap();
            session.apply([op; 16], rev, command).unwrap().id
        }
        /// A message by person `n` in `channel`, created and sent at `at`.
        fn say_at(&self, n: u8, channel: spaces_core::Id, id: u8, at: u64) -> u64 {
            let m = Message {
                group: self.group,
                channel,
                id: [id; 16],
                member: self.member(n),
                author: key(n).public_key(),
                created: at,
                text: format!("Message {id}"),
            };
            let session = self.store.session(self.group, &key(n)).unwrap();
            session.send(&m.signed(&key(n)).unwrap(), at).unwrap().seq
        }
        fn say(&self, n: u8, channel: spaces_core::Id, id: u8) -> u64 {
            self.say_at(n, channel, id, crate::retention::now())
        }
        /// Mark message `id` as annotated, as a bot's reply (`bot`) or a
        /// person's mentions (`None`) are stored.
        fn annotate(&self, id: u8, bot: Option<spaces_core::Id>) {
            self.store
                .with(self.group, |db| {
                    db.execute(
                        "INSERT INTO message_meta VALUES(?,?,x'00')",
                        rusqlite::params![[id; 16], bot],
                    )?;
                    Ok(())
                })
                .unwrap();
        }
        fn unread(&self, n: u8, asked: &[(spaces_core::Id, u64)]) -> crate::Result<Vec<u64>> {
            let session = self.store.session(self.group, &key(n)).unwrap();
            session.unread_counts(asked)
        }
    }

    #[test]
    fn only_the_callers_own_person_messages_are_left_out() {
        let a = atlas();
        let g = a.general;
        // Before any annotation exists.
        a.say(JO, g, 1);
        a.say(MINA, g, 2);
        assert_eq!(a.unread(MINA, &[(g, 0)]).unwrap(), vec![1]);
        let mina_bot = a.apply(
            MINA,
            3,
            2,
            Command::RegisterBot {
                name: "Build".into(),
                key: key(MINA_BOT).public_key(),
            },
        );
        let jo_bot = a.apply(
            JO,
            4,
            3,
            Command::RegisterBot {
                name: "Notes".into(),
                key: key(JO_BOT).public_key(),
            },
        );
        // Bots' replies are written under their owner's member ID.
        a.say(JO, g, 3);
        a.annotate(3, Some(jo_bot));
        a.say(MINA, g, 4);
        a.annotate(4, Some(mina_bot));
        // A person's message with mentions is annotated but has no bot.
        a.say(MINA, g, 5);
        a.annotate(5, None);
        a.say(JO, g, 6);
        // Mina: 1, Jo's bot 3, her own bot 4 and 6. Jo: 2, 4, 5 and his own bot 3.
        assert_eq!(
            a.unread(MINA, &[(g, 0), (g, 3), (g, 6), (g, 100)]).unwrap(),
            vec![4, 2, 0, 0]
        );
        assert_eq!(a.unread(JO, &[(g, 0), (g, 2)]).unwrap(), vec![4, 3]);
        // A bot gets nothing.
        assert!(matches!(
            a.unread(JO_BOT, &[(g, 0)]),
            Err(Error::Policy(spaces_core::Error::Denied))
        ));
    }

    #[test]
    fn a_channel_out_of_sight_counts_zero_and_never_fails_the_rest() {
        let a = atlas();
        let g = a.general;
        let selection = |members| Selection {
            name: "Team".into(),
            members,
            bots: vec![],
        };
        let team = a.apply(MINA, 3, 2, Command::Create(selection(vec![a.owner, a.jo])));
        a.say(MINA, team, 1);
        a.say(MINA, g, 2);
        let asked = [(team, 0), ([9; 16], 0), (g, 0)];
        assert_eq!(a.unread(JO, &asked).unwrap(), vec![1, 0, 1]);
        // Jo loses the channel: it counts 0, the rest still count.
        a.apply(MINA, 4, 3, Command::Update(team, selection(vec![a.owner])));
        assert_eq!(a.unread(JO, &asked).unwrap(), vec![0, 0, 1]);
        assert_eq!(a.unread(MINA, &asked).unwrap(), vec![0, 0, 0]);
        // Empty and oversized requests are refused.
        assert!(a.unread(JO, &[]).is_err());
        let over = [(g, 0); spaces_core::wire::directory::ID_PAGE as usize + 1];
        assert!(a.unread(JO, &over).is_err());
    }

    #[test]
    fn messages_at_or_below_the_retention_floor_never_count() {
        let a = atlas();
        let g = a.general;
        let now = crate::retention::now();
        let old = now - 3 * 86_400_000;
        a.say_at(JO, g, 1, old);
        a.say_at(JO, g, 2, old);
        a.apply(MINA, 3, 2, Command::SetRetention { days: 1, now });
        a.say(JO, g, 3);
        assert_eq!(a.unread(MINA, &[(g, 0), (g, 1)]).unwrap(), vec![1, 1]);
    }
}
