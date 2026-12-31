//! A row for each emoji of each person, changes that everybody hears of, and
//! reactions that go with the message or with the person's access.
use crate::{Error::Policy, Service, Session, SoftwareKey};
use spaces_core::{
    wire::{
        messages::{Current, Outcome, Reacted, Reactions, ROOM},
        Message,
    },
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

/// The message as it stands after a write.
fn one(outcome: Outcome) -> Current {
    match outcome {
        Outcome::Saved(m) => *m,
        other => panic!("{other:?}"),
    }
}

fn read(s: &Session<'_>, channel: Id, m: Id, t: u64) -> Current {
    let got = s.messages(channel, &[m], usize::MAX, t).unwrap();
    got.messages.into_iter().next().expect("it is still kept")
}

#[test]
fn a_person_has_several_emojis_and_each_goes_on_and_off_by_itself() {
    let a = atlas();
    let t = now();
    let m = a.post(a.general, 10, t);
    let (mina, jo) = (a.person(1), a.person(2));
    let react = |who: &Session<'_>, emoji, on| one(who.react(a.general, m, emoji, on, t).unwrap());
    let mut clock = read(&mina, a.general, m, t).clock;
    // Each write names its emoji, so one from another device of Jo's that
    // knows nothing of the others takes none of them away.
    let writes = [(&jo, "👍"), (&jo, "🎉"), (&jo, "👀"), (&mina, "🎉")];
    for (who, emoji) in writes {
        let r = react(who, emoji, true);
        assert!(r.clock > clock, "everybody hears of it");
        clock = r.clock;
    }
    let r = read(&mina, a.general, m, t);
    let all: Reactions = vec![
        ("👍".into(), vec![a.jo]),
        ("🎉".into(), vec![a.jo, a.owner]),
        ("👀".into(), vec![a.jo]),
    ];
    assert_eq!(r.reactions, all);

    // On twice, or off for one that is not there: nothing changed.
    assert_eq!(react(&jo, "🎉", true), r);
    assert_eq!(react(&mina, "👍", false), r);
    assert_eq!(read(&jo, a.general, m, t), r);

    let off = react(&jo, "🎉", false);
    assert!(off.clock > r.clock);
    let left: Reactions = vec![
        ("👍".into(), vec![a.jo]),
        ("👀".into(), vec![a.jo]),
        ("🎉".into(), vec![a.owner]),
    ];
    assert_eq!(off.reactions, left);
}

#[test]
fn nobody_reacts_to_what_is_gone_or_in_a_channel_they_cannot_read() {
    let a = atlas();
    let t = now();
    let plans = a.apply(Create(a.room(vec![a.owner])));
    let elsewhere = a.post(plans, 11, t);
    let (mina, jo) = (a.person(1), a.person(2));
    for message in [[9; 16], elsewhere] {
        assert_eq!(
            mina.react(a.general, message, "👍", true, t).unwrap(),
            Outcome::Gone {
                message,
                removed: false
            }
        );
        let none = mina.reactions(a.general, message, 0, ROOM, t).unwrap();
        assert_eq!(none, Reacted::default());
    }
    let denied = jo.react(plans, elsewhere, "👍", true, t);
    assert!(matches!(denied, Err(Policy(Denied))));
    let denied = jo.reactions(plans, elsewhere, 0, ROOM, t);
    assert!(matches!(denied, Err(Policy(Denied))));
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
    let r = one(a.person(2).react(a.general, m, "👀", true, t).unwrap());
    assert_eq!(r.reactions, vec![("👀".into(), vec![a.jo])]);
}

#[test]
fn losing_the_channel_between_read_and_write_takes_the_reactions_too() {
    let a = atlas();
    let t = now();
    let plans = a.apply(Create(a.room(vec![a.owner, a.jo])));
    let m = a.post(plans, 10, t);
    let jo = a.person(2);
    // Jo reacts twice, then loses the channel before writing again.
    one(jo.react(plans, m, "👍", true, t).unwrap());
    let seen = one(jo.react(plans, m, "👀", true, t).unwrap());
    a.apply(Update(plans, a.room(vec![a.owner])));
    assert!(matches!(
        jo.react(plans, m, "🎉", true, t),
        Err(Policy(Denied))
    ));
    assert_eq!(a.rows(a.jo), 0);
    let left = read(&a.person(1), plans, m, t);
    assert!(left.reactions.is_empty());
    assert_eq!(left.clock, seen.clock + 1, "both go in one change");
}

#[test]
fn keeping_the_channel_keeps_the_reactions_and_the_clock() {
    let a = atlas();
    let t = now();
    let plans = a.apply(Create(a.room(vec![a.owner, a.jo])));
    let m = a.post(plans, 10, t);
    let seen = one(a.person(2).react(plans, m, "👍", true, t).unwrap());
    // Saving the channel with the same people rewrites its member rows.
    a.apply(Update(plans, a.room(vec![a.owner, a.jo])));
    assert_eq!(read(&a.person(1), plans, m, t), seen);
}

#[test]
fn a_removed_member_takes_all_their_reactions_in_one_change() {
    let a = atlas();
    let t = now();
    let m = a.post(a.general, 10, t);
    one(a.person(2).react(a.general, m, "👍", true, t).unwrap());
    one(a.person(2).react(a.general, m, "🎉", true, t).unwrap());
    let seen = one(a.person(1).react(a.general, m, "👍", true, t).unwrap());
    a.apply(RemoveMember(a.jo));
    assert_eq!(a.rows(a.jo), 0);
    let left = read(&a.person(1), a.general, m, t);
    assert_eq!(left.clock, seen.clock + 1, "both go in one change");
    assert_eq!(left.reactions, vec![("👍".into(), vec![a.owner])]);
}

#[test]
fn an_expired_message_is_gone_with_its_reactions() {
    let a = atlas();
    let t = now();
    let old = a.post(a.general, 10, t - 3 * DAY);
    let fresh = a.post(a.general, 11, t);
    let jo = a.person(2);
    one(jo.react(a.general, old, "👍", true, t).unwrap());
    one(jo.react(a.general, fresh, "👍", true, t).unwrap());

    // Hidden by retention before the purge reached it: already gone. Set at
    // a time the old message was not yet expired, so nothing is purged.
    a.apply(SetRetention {
        days: 1,
        now: t - 3 * DAY,
    });
    assert_eq!(
        jo.react(a.general, old, "👍", false, t).unwrap(),
        Outcome::Gone {
            message: old,
            removed: false
        }
    );

    // The purge deletes its rows with it.
    a.apply(SetRetention { days: 1, now: t });
    assert_eq!(a.rows(a.jo), 1);
}

#[test]
fn a_full_or_read_only_group_still_takes_reactions() {
    let a = atlas();
    let t = now();
    let m = a.post(a.general, 10, t);
    let jo = a.person(2);
    one(jo.react(a.general, m, "👍", true, t).unwrap());
    let used = a.store.usage(a.group).unwrap().logical_bytes;
    let limits = crate::GroupLimits {
        version: 1,
        max_people: 10,
        max_bytes: used,
        read_only: false,
    };
    a.store.set_limits(a.group, limits).unwrap();
    // Usage is reported, never enforced on reactions.
    one(a.person(1).react(a.general, m, "🎉", true, t).unwrap());
    let frozen = crate::GroupLimits {
        version: 2,
        max_people: 10,
        max_bytes: 0,
        read_only: true,
    };
    a.store.set_limits(a.group, frozen).unwrap();
    one(jo.react(a.general, m, "👍", false, t).unwrap());
    let r = one(jo.react(a.general, m, "👀", true, t).unwrap());
    assert_eq!(r.reactions.len(), 2);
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
    one(a.person(2).react(plans, m, "👍", true, t).unwrap());
    one(a.person(2).react(a.general, g, "👍", true, t).unwrap());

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
    assert!(read(&mina, plans, m, t).reactions.is_empty());
    assert_eq!(a.rows(a.jo), 1);

    // Jo removed: the rest goes too.
    a.apply(RemoveMember(a.jo));
    assert_eq!(cleanups(), start + 2);
    assert!(read(&mina, a.general, g, t).reactions.is_empty());
    assert_eq!(a.rows(a.jo), 0);
}

#[test]
fn cleanup_looks_reactions_up_by_member_never_scans_them() {
    let a = atlas();
    let t = now();
    let m = a.post(a.general, 10, t);
    one(a.person(2).react(a.general, m, "👍", true, t).unwrap());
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

/// What the store must return, kept the simple way: live rows in the order
/// they were made. One put on again after it was off counts from then.
#[derive(Default)]
struct Model(Vec<(Id, String)>);

impl Model {
    fn set(&mut self, member: Id, emoji: &str, on: bool) {
        let row = (member, emoji.to_owned());
        if !on {
            self.0.retain(|r| *r != row);
        } else if !self.0.contains(&row) {
            self.0.push(row);
        }
    }

    /// Emojis by first reaction, people by reaction time.
    fn expected(&self) -> Reactions {
        let mut out: Reactions = Vec::new();
        for (member, emoji) in &self.0 {
            match out.iter_mut().find(|(e, _)| e == emoji) {
                Some((_, people)) => people.push(*member),
                None => out.push((emoji.clone(), vec![*member])),
            }
        }
        out
    }
}

/// The whole message has `expected`, and so have its parts with about `page`
/// people each.
fn agrees(s: &Session<'_>, channel: Id, m: Id, t: u64, page: u64, expected: &Reactions) {
    assert_eq!(read(s, channel, m, t).reactions, *expected);
    let (mut all, mut skip) = (Reactions::new(), 0);
    loop {
        let room = 32 + 17 * usize::try_from(page).unwrap();
        let part = s.reactions(channel, m, skip, room, t).unwrap();
        for (emoji, who) in part.reactions {
            skip += who.len() as u64;
            match all.last_mut() {
                Some((last, people)) if *last == emoji => people.extend(who),
                _ => all.push((emoji, who)),
            }
        }
        if !part.more {
            break;
        }
    }
    assert_eq!(all, *expected);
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
    let step = |model: &mut Model, who: usize, emoji: &str, on: bool| {
        let (n, id) = people[who];
        one(a.person(n).react(a.general, m, emoji, on, t).unwrap());
        model.set(id, emoji, on);
        agrees(&a.person(1), a.general, m, t, 3, &model.expected());
    };
    // 👍 first, then 🎉; every early 👍 goes, so 🎉 leads, and coming back
    // puts that person last under 👍.
    step(&mut model, 0, "👍", true);
    step(&mut model, 1, "🎉", true);
    step(&mut model, 2, "👍", true);
    step(&mut model, 0, "👍", false);
    step(&mut model, 2, "👍", false);
    assert_eq!(model.expected()[0].0, "🎉");
    step(&mut model, 0, "👍", true);
    // Then a long mixed run of both, repeats too.
    let mut seed = 7u32;
    for _ in 0..80 {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        let who = (seed >> 16) as usize % people.len();
        let emoji = emojis[(seed >> 8) as usize % emojis.len()];
        step(&mut model, who, emoji, (seed >> 24) & 3 != 0);
    }
}

#[test]
fn many_reactors_read_in_one_pass_and_in_order() {
    const ROWS: u32 = 6_000;
    let a = atlas();
    let t = now();
    let m = a.post(a.general, 10, t);
    // The rest are written directly.
    one(a.person(1).react(a.general, m, "👀", true, t).unwrap());
    let mut model = Model::default();
    model.set(a.owner, "👀", true);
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
        model.set(*id, emoji, true);
    }
    for (id, emoji) in people.iter().step_by(997) {
        model.set(*id, emoji, false);
        model.set(*id, emoji, true);
    }
    agrees(&a.person(1), a.general, m, t, 1_000, &model.expected());

    // One search by key, one grouping, one sort: no scan and no subquery
    // run once per row.
    let plan: Vec<String> = a
        .store
        .with(a.group, |db| {
            let mut q = db.prepare(&format!("EXPLAIN QUERY PLAN {}", super::ROWS_IN_ORDER))?;
            let rows = q.query_map([m], |r| r.get::<_, String>(3))?;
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
