//! One reaction per person per message, a version that only grows, and
//! reactions that go with the message or with the person's access.
use super::Reactions;
use crate::{Error::Policy, Service, Session, SoftwareKey};
use spaces_core::{
    wire::Message,
    Command::{self, *},
    Error::Denied,
    Id, Selection,
};

const DAY: u64 = 86_400_000;

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

/// Mina (key 1) owns the Group; Jo (key 2) is a member.
struct Atlas {
    _root: tempfile::TempDir,
    store: Service,
    group: Id,
    general: Id,
    owner: Id,
    jo: Id,
}

fn atlas() -> Atlas {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let mut a = Atlas {
        _root: root,
        store,
        group: g.group,
        general: g.general,
        owner: g.owner,
        jo: [0; 16],
    };
    a.jo = a.apply(Admit {
        display: "Jo".into(),
        key: key(2).public_key(),
        admin: false,
    });
    a
}

impl Atlas {
    fn person(&self, n: u8) -> Session<'_> {
        self.store.session(self.group, &key(n)).unwrap()
    }
    fn apply(&self, command: Command) -> Id {
        let mina = self.person(1);
        let revision = mina.view().unwrap().revision;
        mina.apply(crate::random_id().unwrap(), revision, command)
            .unwrap()
            .id
    }
    /// Mina's message `id` in `channel`, committed at `at`.
    fn post(&self, channel: Id, id: u8, at: u64) -> Id {
        let raw = Message {
            group: self.group,
            channel,
            member: self.owner,
            author: key(1).public_key(),
            id: [id; 16],
            created: at,
            text: "Hej".into(),
        }
        .signed(&key(1))
        .unwrap();
        self.person(1).send(&raw, at).unwrap();
        [id; 16]
    }
    fn room(&self, members: Vec<Id>) -> Selection {
        Selection {
            name: "plans".into(),
            members,
            bots: vec![],
        }
    }
    fn rows(&self, member: Id) -> i64 {
        self.store
            .with(self.group, |db| {
                Ok(db.query_row(
                    "SELECT count(*) FROM reactions WHERE member_id=?",
                    [member],
                    |r| r.get(0),
                )?)
            })
            .unwrap()
    }
}

fn now() -> u64 {
    crate::retention::now()
}

fn one(r: Option<Reactions>) -> Reactions {
    r.expect("message still readable")
}

#[test]
fn a_write_sets_the_state_and_only_a_change_raises_the_version() {
    let a = atlas();
    let t = now();
    let m = a.post(a.general, 10, t);
    let (mina, jo) = (a.person(1), a.person(2));

    // Never reacted: returned with version 0 and nothing in it.
    let none = mina.reactions(a.general, &[m], t).unwrap();
    assert_eq!(
        none,
        vec![Reactions {
            message: m,
            version: 0,
            reactions: vec![]
        }]
    );
    // Removing a reaction that is not there changes nothing either.
    assert_eq!(one(jo.react(a.general, m, None, t).unwrap()).version, 0);
    assert!(!crate::bots::has_table(&a.store.database(a.group).unwrap(), "reactions").unwrap());

    let r = one(jo.react(a.general, m, Some("👍"), t).unwrap());
    assert_eq!(
        (r.version, r.reactions.clone()),
        (1, vec![("👍".into(), vec![a.jo])])
    );
    // The same write again keeps the version.
    assert_eq!(one(jo.react(a.general, m, Some("👍"), t).unwrap()), r);

    // Mina joins the same emoji after Jo, then adds a second one first seen later.
    let r = one(mina.react(a.general, m, Some("👍"), t).unwrap());
    assert_eq!(r.version, 2);
    assert_eq!(r.reactions, vec![("👍".into(), vec![a.jo, a.owner])]);

    // Jo changes: one emoji per person, the new one counts from now.
    let r = one(jo.react(a.general, m, Some("🎉"), t).unwrap());
    assert_eq!(r.version, 3);
    assert_eq!(
        r.reactions,
        vec![("👍".into(), vec![a.owner]), ("🎉".into(), vec![a.jo])]
    );
    assert_eq!(mina.reactions(a.general, &[m], t).unwrap(), vec![r]);

    // Removing raises the version, and so does every later change.
    let r = one(jo.react(a.general, m, None, t).unwrap());
    assert_eq!(
        (r.version, r.reactions),
        (4, vec![("👍".into(), vec![a.owner])])
    );
    let r = one(mina.react(a.general, m, None, t).unwrap());
    assert_eq!((r.version, r.reactions), (5, vec![]));
}

#[test]
fn reads_leave_out_what_is_gone_or_in_another_channel() {
    let a = atlas();
    let t = now();
    let m = a.post(a.general, 10, t);
    let plans = a.apply(Create(a.room(vec![a.owner])));
    let elsewhere = a.post(plans, 11, t);
    let mina = a.person(1);
    let asked = [[9; 16], elsewhere, m];
    let got = mina.reactions(a.general, &asked, t).unwrap();
    assert_eq!(got.iter().map(|r| r.message).collect::<Vec<_>>(), vec![m]);
    // Reacting to a missing message or one from another channel is gone.
    assert_eq!(mina.react(a.general, [9; 16], Some("👍"), t).unwrap(), None);
    assert_eq!(
        mina.react(a.general, elsewhere, Some("👍"), t).unwrap(),
        None
    );
}

#[test]
fn people_who_cannot_read_the_channel_neither_read_nor_react() {
    let a = atlas();
    let t = now();
    let plans = a.apply(Create(a.room(vec![a.owner])));
    let m = a.post(plans, 10, t);
    let jo = a.person(2);
    assert!(matches!(jo.reactions(plans, &[m], t), Err(Policy(Denied))));
    assert!(matches!(
        jo.react(plans, m, Some("👍"), t),
        Err(Policy(Denied))
    ));
}

#[test]
fn members_react_in_channels_where_only_admins_post() {
    let a = atlas();
    let t = now();
    let m = a.post(a.general, 10, t);
    a.apply(SetPosting {
        channel: a.general,
        admins_only: true,
    });
    let r = one(a.person(2).react(a.general, m, Some("👀"), t).unwrap());
    assert_eq!(r.reactions, vec![("👀".into(), vec![a.jo])]);
}

#[test]
fn losing_the_channel_between_read_and_write_takes_the_reactions_too() {
    let a = atlas();
    let t = now();
    let plans = a.apply(Create(a.room(vec![a.owner, a.jo])));
    let m = a.post(plans, 10, t);
    let jo = a.person(2);
    assert_eq!(one(jo.react(plans, m, Some("👍"), t).unwrap()).version, 1);
    // Jo read the message, then lost the channel before writing again.
    let seen = jo.reactions(plans, &[m], t).unwrap();
    assert_eq!(seen[0].version, 1);
    a.apply(Update(plans, a.room(vec![a.owner])));
    assert!(matches!(
        jo.react(plans, m, Some("🎉"), t),
        Err(Policy(Denied))
    ));
    assert_eq!(a.rows(a.jo), 0);
    let now_seen = a.person(1).reactions(plans, &[m], t).unwrap();
    assert_eq!((now_seen[0].version, now_seen[0].reactions.len()), (2, 0));
}

#[test]
fn keeping_the_channel_keeps_the_reactions_and_the_version() {
    let a = atlas();
    let t = now();
    let plans = a.apply(Create(a.room(vec![a.owner, a.jo])));
    let m = a.post(plans, 10, t);
    one(a.person(2).react(plans, m, Some("👍"), t).unwrap());
    // Saving the channel with the same people rewrites its member rows.
    a.apply(Update(plans, a.room(vec![a.owner, a.jo])));
    let r = a.person(1).reactions(plans, &[m], t).unwrap();
    assert_eq!((r[0].version, r[0].reactions.len()), (1, 1));
}

#[test]
fn a_removed_member_takes_their_reactions_and_raises_the_version() {
    let a = atlas();
    let t = now();
    let m = a.post(a.general, 10, t);
    one(a.person(2).react(a.general, m, Some("👍"), t).unwrap());
    one(a.person(1).react(a.general, m, Some("👍"), t).unwrap());
    a.apply(RemoveMember(a.jo));
    assert_eq!(a.rows(a.jo), 0);
    let r = a.person(1).reactions(a.general, &[m], t).unwrap();
    assert_eq!(r[0].version, 3);
    assert_eq!(r[0].reactions, vec![("👍".into(), vec![a.owner])]);
}

#[test]
fn an_expired_message_is_gone_with_its_reactions() {
    let a = atlas();
    let t = now();
    let old = a.post(a.general, 10, t - 3 * DAY);
    let fresh = a.post(a.general, 11, t);
    let jo = a.person(2);
    one(jo.react(a.general, old, Some("👍"), t).unwrap());
    one(jo.react(a.general, fresh, Some("👍"), t).unwrap());

    // Hidden by retention before the purge reached it: already gone. Set at
    // a time the old message was not yet expired, so nothing is purged.
    a.apply(SetRetention {
        days: 1,
        now: t - 3 * DAY,
    });
    assert_eq!(jo.react(a.general, old, None, t).unwrap(), None);
    let got = jo.reactions(a.general, &[old, fresh], t).unwrap();
    assert_eq!(
        got.iter().map(|r| r.message).collect::<Vec<_>>(),
        vec![fresh]
    );

    // The purge deletes its rows and version with it.
    a.apply(SetRetention { days: 1, now: t });
    let left: (i64, i64) = a
        .store
        .with(a.group, |db| {
            Ok(db.query_row(
                "SELECT (SELECT count(*) FROM reactions WHERE message_id=?1),
                        (SELECT count(*) FROM reaction_versions WHERE message_id=?1)",
                [old],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    assert_eq!(left, (0, 0));
    assert_eq!(a.rows(a.jo), 1);
}

#[test]
fn a_full_or_read_only_group_still_takes_reactions() {
    let a = atlas();
    let t = now();
    let m = a.post(a.general, 10, t);
    let jo = a.person(2);
    one(jo.react(a.general, m, Some("👍"), t).unwrap());
    let used = a.store.usage(a.group).unwrap().logical_bytes;
    let limits = crate::GroupLimits {
        version: 1,
        max_people: 10,
        max_bytes: used,
        read_only: false,
    };
    a.store.set_limits(a.group, limits).unwrap();
    // Usage is reported, never enforced on reactions.
    assert_eq!(
        one(a.person(1).react(a.general, m, Some("🎉"), t).unwrap()).version,
        2
    );
    let frozen = crate::GroupLimits {
        version: 2,
        max_people: 10,
        max_bytes: 0,
        read_only: true,
    };
    a.store.set_limits(a.group, frozen).unwrap();
    assert_eq!(one(jo.react(a.general, m, None, t).unwrap()).version, 3);
    assert_eq!(
        one(jo.react(a.general, m, Some("👀"), t).unwrap()).version,
        4
    );
}

#[test]
fn the_version_stays_after_the_last_reaction_goes_and_after_reopening() {
    let root = tempfile::tempdir().unwrap();
    let t = now();
    let (group, general, m) = {
        let mut store = Service::open(root.path()).unwrap();
        let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
        let raw = Message {
            group: g.group,
            channel: g.general,
            member: g.owner,
            author: key(1).public_key(),
            id: [10; 16],
            created: t,
            text: "Hej".into(),
        }
        .signed(&key(1))
        .unwrap();
        let mina = store.session(g.group, &key(1)).unwrap();
        mina.send(&raw, t).unwrap();
        let m = [10; 16];
        one(mina.react(g.general, m, Some("👍"), t).unwrap());
        let r = one(mina.react(g.general, m, None, t).unwrap());
        assert_eq!((r.version, r.reactions.len()), (2, 0));
        let read = mina.reactions(g.general, &[m], t).unwrap();
        assert_eq!((read[0].version, read[0].reactions.len()), (2, 0));
        (g.group, g.general, m)
    };
    let store = Service::open(root.path()).unwrap();
    let read = store
        .session(group, &key(1))
        .unwrap()
        .reactions(general, &[m], t)
        .unwrap();
    assert_eq!(
        read,
        vec![Reactions {
            message: m,
            version: 2,
            reactions: vec![]
        }]
    );
}

#[test]
fn every_change_gets_a_later_sequence_for_live_delivery() {
    let a = atlas();
    let t = now();
    let plans = a.apply(Create(a.room(vec![a.owner, a.jo])));
    let m = a.post(a.general, 10, t);
    let p = a.post(plans, 11, t);
    let (mina, jo) = (a.person(1), a.person(2));
    assert_eq!(mina.reaction_head().unwrap(), 0);
    let start = mina.reaction_head().unwrap();
    one(jo.react(a.general, m, Some("👍"), t).unwrap());
    one(jo.react(plans, p, Some("👍"), t).unwrap());
    // A repeated write is no change.
    one(jo.react(a.general, m, Some("👍"), t).unwrap());
    let both = [a.general, plans];
    let seen = mina.reaction_changes(&both, start, 10).unwrap();
    assert_eq!(seen, vec![(a.general, m, 1, 1), (plans, p, 1, 2)]);
    // Only the asked channels, only after the cursor, at most `limit`.
    assert_eq!(mina.reaction_changes(&[plans], start, 10).unwrap().len(), 1);
    assert_eq!(
        mina.reaction_changes(&both, 1, 10).unwrap(),
        vec![(plans, p, 1, 2)]
    );
    assert_eq!(mina.reaction_changes(&both, start, 1).unwrap().len(), 1);

    // Jo leaves the channel: the removal is a change too.
    a.apply(Update(plans, a.room(vec![a.owner])));
    assert_eq!(
        mina.reaction_changes(&both, 2, 10).unwrap(),
        vec![(plans, p, 2, 3)]
    );
    // And Jo can no longer ask about it.
    assert!(matches!(
        jo.reaction_changes(&both, 0, 10),
        Err(Policy(Denied))
    ));

    // A purged message takes its row, but the sequence never goes back.
    a.apply(SetRetention {
        days: 1,
        now: t + 3 * DAY,
    });
    assert_eq!(mina.reaction_head().unwrap(), 3);
    let fresh = a.post(a.general, 12, t + 3 * DAY);
    one(mina
        .react(a.general, fresh, Some("🎉"), t + 3 * DAY)
        .unwrap());
    assert_eq!(
        mina.reaction_changes(&both, 3, 10).unwrap(),
        vec![(a.general, fresh, 1, 4)]
    );
}

fn cleanups() -> u32 {
    super::CLEANUPS.with(|c| c.get())
}

#[test]
fn cleanup_runs_only_where_access_changes() {
    let a = atlas();
    let t = now();
    let plans = a.apply(Create(a.room(vec![a.owner, a.jo])));
    let m = a.post(plans, 10, t);
    let g = a.post(a.general, 11, t);
    one(a.person(2).react(plans, m, Some("👍"), t).unwrap());
    one(a.person(2).react(a.general, g, Some("👍"), t).unwrap());

    // Commands that change no one's access leave the reaction tables alone.
    let start = cleanups();
    a.apply(Rename("Atlas 2".into()));
    a.apply(SetPosting {
        channel: plans,
        admins_only: true,
    });
    a.apply(Update(plans, a.room(vec![a.owner, a.jo])));
    assert_eq!(cleanups(), start);

    // Jo taken out of the channel: only that channel's reactions go.
    a.apply(Update(plans, a.room(vec![a.owner])));
    assert_eq!(cleanups(), start + 1);
    let mina = a.person(1);
    let r = mina.reactions(plans, &[m], t).unwrap();
    assert_eq!((r[0].version, r[0].reactions.len()), (2, 0));
    assert_eq!(a.rows(a.jo), 1);

    // Jo removed: the rest goes too.
    a.apply(RemoveMember(a.jo));
    assert_eq!(cleanups(), start + 2);
    let r = mina.reactions(a.general, &[g], t).unwrap();
    assert_eq!((r[0].version, r[0].reactions.len()), (2, 0));
    assert_eq!(a.rows(a.jo), 0);
}

#[test]
fn cleanup_looks_reactions_up_by_member_never_scans_them() {
    let a = atlas();
    let t = now();
    let m = a.post(a.general, 10, t);
    one(a.person(2).react(a.general, m, Some("👍"), t).unwrap());
    let plans: Vec<String> = a
        .store
        .with(a.group, |db| {
            let mut out = Vec::new();
            let jo: &dyn rusqlite::ToSql = &a.jo;
            let general: &dyn rusqlite::ToSql = &a.general;
            let asked: [(&str, Vec<&dyn rusqlite::ToSql>); 2] = [
                (super::MEMBER_ROWS, vec![jo]),
                (super::MEMBER_CHANNEL_ROWS, vec![jo, general]),
            ];
            for (sql, args) in asked {
                let mut q = db.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
                let rows = q.query_map(args.as_slice(), |r| r.get::<_, String>(3))?;
                out.extend(rows.collect::<rusqlite::Result<Vec<_>>>()?);
            }
            Ok(out)
        })
        .unwrap();
    assert!(
        plans.iter().any(|p| p.contains("reactions_by_member")),
        "{plans:?}"
    );
    assert!(
        !plans
            .iter()
            .any(|p| p.starts_with("SCAN r") || p.starts_with("SCAN reactions")),
        "{plans:?}"
    );
}

#[test]
fn rows_page_in_the_same_order_as_a_whole_read() {
    let a = atlas();
    let t = now();
    let m = a.post(a.general, 10, t);
    one(a.person(2).react(a.general, m, Some("👍"), t).unwrap());
    one(a.person(1).react(a.general, m, Some("🎉"), t).unwrap());
    let mina = a.person(1);
    let first = mina.reaction_rows(a.general, m, 0, 1, t).unwrap().unwrap();
    assert_eq!((first.version, first.rows.len(), first.more), (2, 1, true));
    let rest = mina.reaction_rows(a.general, m, 1, 5, t).unwrap().unwrap();
    assert_eq!((rest.rows.len(), rest.more), (1, false));
    let mut rows = first.rows;
    rows.extend(rest.rows);
    let whole = mina.reactions(a.general, &[m], t).unwrap();
    assert_eq!(super::group_rows(rows), whole[0].reactions);
    assert_eq!(
        mina.reaction_rows(a.general, [9; 16], 0, 5, t).unwrap(),
        None
    );
}
