//! A Group takes any number of people, bots and invitations.
use rusqlite::Connection;
use spaces_core::{Command, Command::*, Error::*, Selection};
use spaces_store::{Error::Policy, GroupLimits, Service, SoftwareKey};
use std::path::Path;

/// Above each number a Group used to stop at.
const MANY: usize = 300;

fn key(n: usize) -> SoftwareKey {
    let mut secret = [7; 32];
    secret[..8].copy_from_slice(&(n as u64 + 1).to_be_bytes());
    SoftwareKey::from_secret_bytes(&secret).unwrap()
}
fn op(n: u64) -> [u8; 16] {
    let mut op = [9; 16];
    op[..8].copy_from_slice(&n.to_be_bytes());
    op
}
fn admit(n: usize) -> Command {
    Admit {
        display: format!("Person {n}"),
        key: key(n).public_key(),
        admin: false,
    }
}
fn count(root: &Path, group: [u8; 16], sql: &str) -> i64 {
    let file = root.join("spaces").join(hex::encode(group));
    let db = Connection::open(file.join("space.sqlite")).unwrap();
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

/// `policy` is what a hosted Group of the Free plan is created with today.
fn fills_far_past_the_old_limits(policy: Option<GroupLimits>) {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(0), [1; 16], "Atlas", "Mina").unwrap();
    if let Some(policy) = policy {
        store.set_limits(g.group, policy).unwrap();
    }
    let owner = store.session(g.group, &key(0)).unwrap();
    let mut revision = 1;
    let mut run = |command| {
        let done = owner.apply(op(revision), revision, command).unwrap();
        revision = done.revision;
        done.id
    };
    let people: Vec<_> = (1..=MANY).map(|n| run(admit(n))).collect();
    let bots: Vec<_> = (0..MANY)
        .map(|n| {
            run(RegisterBot {
                name: format!("Bot {n}"),
                key: key(1_000 + n).public_key(),
            })
        })
        .collect();
    // As many again wait for their owner, who can still approve one.
    let waiting: Vec<_> = (0..MANY)
        .map(|n| {
            run(RegisterBotFor {
                name: format!("Waiting {n}"),
                key: key(2_000 + n).public_key(),
                owner: people[0],
            })
        })
        .collect();
    let mut members = people.clone();
    members.push(g.owner);
    let room = run(Create(Selection {
        name: "Everyone".into(),
        members,
        bots,
    }));
    drop(store);

    // The same file, opened again, keeps growing.
    let store = Service::open(root.path()).unwrap();
    let owner = store.session(g.group, &key(0)).unwrap();
    let first = store.session(g.group, &key(1)).unwrap();
    let approved = first
        .apply([3; 16], revision, ApproveBot(waiting[0]))
        .unwrap();
    let late = owner
        .apply([4; 16], approved.revision, admit(MANY + 1))
        .unwrap();
    let info = owner.channel_info(room).unwrap();
    assert_eq!(
        (info.member_ids.len(), info.bot_ids.len()),
        (MANY + 1, MANY)
    );
    let general = owner.channel_info(g.general).unwrap();
    assert_eq!(general.member_ids.len(), MANY + 2);
    assert_eq!(general.bot_ids.len(), MANY + 1);
    assert_eq!(store.usage(g.group).unwrap().active_people, MANY as u64 + 2);

    // Removal and revoked access work as before.
    owner
        .apply([5; 16], late.revision, RemoveMember(people[0]))
        .unwrap();
    assert!(matches!(first.view(), Err(Policy(Denied))));
    let general = owner.channel_info(g.general).unwrap();
    assert_eq!(general.member_ids.len(), MANY + 1);
    assert_eq!(general.bot_ids.len(), MANY);
}

#[test]
fn a_private_server_group_has_no_people_or_bot_limit() {
    fills_far_past_the_old_limits(None);
}

#[test]
fn a_hosted_group_made_under_a_three_person_plan_has_none_either() {
    fills_far_past_the_old_limits(Some(GroupLimits {
        version: 1,
        max_people: 3,
        max_bytes: 100_000_000,
        read_only: false,
    }));
}

#[test]
fn more_than_1024_invitations_can_wait_at_once() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(0), [1; 16], "Atlas", "Mina").unwrap();
    let owner = store.session(g.group, &key(0)).unwrap();
    for n in 1..=1_100 {
        let issue = Issue {
            expires: 1_000,
            now: 1,
        };
        owner.apply(op(n), n, issue).unwrap();
    }
    assert_eq!(
        count(root.path(), g.group, "SELECT count(*) FROM live_invites"),
        1_100
    );
}
