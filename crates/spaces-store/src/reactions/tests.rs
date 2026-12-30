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

/// What the store must return, kept the simple way: live rows in the order
/// they were made. A change is a new row; a removal takes the row away.
#[derive(Default)]
struct Model(Vec<(Id, String)>);

impl Model {
    fn set(&mut self, member: Id, emoji: Option<&str>) {
        let current = self
            .0
            .iter()
            .find(|(m, _)| *m == member)
            .map(|(_, e)| e.as_str());
        if current == emoji {
            return;
        }
        self.0.retain(|(m, _)| *m != member);
        if let Some(emoji) = emoji {
            self.0.push((member, emoji.to_owned()));
        }
    }

    /// Emojis by first reaction, people by reaction time.
    fn expected(&self) -> Vec<(String, Vec<Id>)> {
        let mut out: Vec<(String, Vec<Id>)> = Vec::new();
        for (member, emoji) in &self.0 {
            match out.iter_mut().find(|(e, _)| e == emoji) {
                Some((_, people)) => people.push(*member),
                None => out.push((emoji.clone(), vec![*member])),
            }
        }
        out
    }
}

/// The whole read and the paged rows of `m` both equal `expected`, and
/// nobody is under two emojis.
fn agrees(s: &Session<'_>, channel: Id, m: Id, t: u64, page: u64, expected: &[(String, Vec<Id>)]) {
    let whole = s.reactions(channel, &[m], t).unwrap().remove(0);
    assert_eq!(whole.reactions, expected);
    let mut seen = std::collections::HashSet::new();
    assert!(whole
        .reactions
        .iter()
        .flat_map(|(_, people)| people)
        .all(|p| seen.insert(*p)));
    let (mut rows, mut skip) = (Vec::new(), 0);
    loop {
        let part = s.reaction_rows(channel, m, skip, page, t).unwrap().unwrap();
        assert_eq!(part.version, whole.version);
        skip += part.rows.len() as u64;
        rows.extend(part.rows);
        if !part.more {
            break;
        }
    }
    assert_eq!(super::group_rows(rows), expected);
}

#[test]
fn removals_and_re_reactions_reorder_emojis_by_first_reaction() {
    let a = atlas();
    let t = now();
    let m = a.post(a.general, 10, t);
    let mut people = vec![(1u8, a.owner), (2, a.jo)];
    for n in 3..=9u8 {
        let id = a.apply(Admit {
            display: format!("P{n}"),
            key: key(n).public_key(),
            admin: false,
        });
        people.push((n, id));
    }
    let emojis = ["👍", "🎉", "❤️", "👀"];
    let mut model = Model::default();
    let step = |model: &mut Model, who: usize, emoji: Option<&str>| {
        let (n, id) = people[who];
        one(a.person(n).react(a.general, m, emoji, t).unwrap());
        model.set(id, emoji);
        agrees(&a.person(1), a.general, m, t, 3, &model.expected());
    };
    // 👍 first, then 🎉; the only early 👍 goes, so 🎉 leads, and coming
    // back puts that person last under 👍.
    step(&mut model, 0, Some("👍"));
    step(&mut model, 1, Some("🎉"));
    step(&mut model, 2, Some("👍"));
    step(&mut model, 0, None);
    step(&mut model, 2, None);
    assert_eq!(model.expected()[0].0, "🎉");
    step(&mut model, 0, Some("👍"));
    // Switching emoji moves a person, and can empty and reorder groups.
    step(&mut model, 1, Some("👍"));
    assert_eq!(model.expected()[0].0, "👍");
    // Then a long mixed run of sets, switches, repeats and removals.
    let mut seed = 7u32;
    for _ in 0..80 {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        let who = (seed >> 16) as usize % people.len();
        let pick = (seed >> 8) as usize % (emojis.len() + 1);
        step(&mut model, who, emojis.get(pick).copied());
    }
}

#[test]
fn many_reactors_read_in_one_pass_and_in_order() {
    const ROWS: u32 = 6_000;
    let a = atlas();
    let t = now();
    let m = a.post(a.general, 10, t);
    // The first reaction creates the tables; the rest are written directly.
    one(a.person(1).react(a.general, m, Some("👀"), t).unwrap());
    let mut model = Model::default();
    model.set(a.owner, Some("👀"));
    let emojis = ["👍", "🎉", "❤️", "👀", "🙏"];
    let people: Vec<(Id, &str)> = (0..ROWS)
        .map(|n| {
            let mut id = [0xbb; 16];
            id[..4].copy_from_slice(&n.to_be_bytes());
            // Runs of one emoji, interleaved, so groups are not contiguous
            // in row order.
            (id, emojis[(n as usize / 7 + n as usize % 3) % emojis.len()])
        })
        .collect();
    a.store
        .with(a.group, |db| {
            let tx = db.transaction()?;
            for (id, emoji) in &people {
                tx.execute(
                    "INSERT INTO members(id,display,role,active) VALUES(?,'P','member',1)",
                    [id],
                )?;
                tx.execute(
                    "INSERT INTO reactions VALUES(?,?,?,1)",
                    rusqlite::params![m, id, emoji],
                )?;
            }
            // A few leave and come back, which moves them to the end.
            for (id, emoji) in people.iter().step_by(997) {
                tx.execute(
                    "DELETE FROM reactions WHERE message_id=? AND member_id=?",
                    rusqlite::params![m, id],
                )?;
                tx.execute(
                    "INSERT INTO reactions VALUES(?,?,?,1)",
                    rusqlite::params![m, id, emoji],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
        .unwrap();
    for (id, emoji) in &people {
        model.set(*id, Some(emoji));
    }
    for (id, emoji) in people.iter().step_by(997) {
        model.set(*id, None);
        model.set(*id, Some(emoji));
    }
    agrees(&a.person(1), a.general, m, t, 1_000, &model.expected());

    // One search by key, one grouping, one sort: no scan and no subquery
    // run once per row.
    let plan: Vec<String> = a
        .store
        .with(a.group, |db| {
            let mut q = db.prepare(&format!("EXPLAIN QUERY PLAN {}", super::ROWS_IN_ORDER))?;
            let rows = q.query_map(rusqlite::params![m, 0, -1], |r| r.get::<_, String>(3))?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .unwrap();
    assert!(
        plan.iter()
            .all(|p| !p.contains("CORRELATED") && !p.starts_with("SCAN")),
        "{plan:?}"
    );
    assert!(
        plan.iter().any(|p| p.starts_with("SEARCH r USING")),
        "{plan:?}"
    );
}
