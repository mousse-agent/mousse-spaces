//! A writer without `long-names-v1` reads names shortened. Sending one back
//! unchanged while editing something else keeps the whole name; anything
//! else it sends is taken as sent, within the old writer limits. A writer
//! with `long-names-v1` (and the local operator) has no such limits.
use crate::{NameRule, Service, Session, SoftwareKey};
use spaces_core::{
    rights::MAX_ROLE_NAME, shortened, Command, Error as Policy, Id, Selection, MAX_LABEL_CHARS,
};

const ROLE: Id = [70; 16];

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

struct Fixture {
    dir: tempfile::TempDir,
    group: Id,
    owner: Id,
    channel: Id,
    names: [String; 3],
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Service::open(dir.path()).unwrap();
    let created = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let mina = store.session(created.group, &key(1)).unwrap();
    let rev = mina.view().unwrap().revision;
    let selection = Selection {
        name: "Design".into(),
        members: vec![created.owner],
        bots: vec![],
    };
    let channel = mina
        .apply([2; 16], rev, Command::Create(selection))
        .unwrap()
        .id;
    let rev = mina.view().unwrap().revision;
    let role = Command::SaveRole {
        role: ROLE,
        name: "Ops".into(),
        members: vec![created.owner],
    };
    mina.apply([3; 16], rev, role).unwrap();
    drop(store);
    let names = [
        format!("Atlas {}", "a".repeat(200)),
        format!("Design {}", "d".repeat(300)),
        format!("Ops {}", "o".repeat(80)),
    ];
    let path = dir
        .path()
        .join("spaces")
        .join(hex::encode(created.group))
        .join("space.sqlite");
    let db = rusqlite::Connection::open(path).unwrap();
    db.execute("UPDATE space SET name=?", [&names[0]]).unwrap();
    db.execute(
        "UPDATE channels SET name=? WHERE id=?",
        rusqlite::params![names[1], channel],
    )
    .unwrap();
    db.execute("UPDATE roles SET name=?", [&names[2]]).unwrap();
    Fixture {
        dir,
        group: created.group,
        owner: created.owner,
        channel,
        names,
    }
}

impl Fixture {
    fn store(&self) -> Service {
        Service::open(self.dir.path()).unwrap()
    }
}

/// Apply `command` as op `op` from a writer that reads names shortened
/// when `legacy`.
fn apply(s: &Session, op: u8, command: Command, legacy: bool) -> crate::Result<crate::Receipt> {
    let rev = s.view().unwrap().revision;
    s.apply_named([op; 16], rev, command, rule(legacy))
}

fn rule(legacy: bool) -> NameRule {
    if legacy {
        NameRule::Shortened
    } else {
        NameRule::Whole
    }
}

/// Group, channel and role names as stored.
fn names(s: &Session, channel: Id) -> [String; 3] {
    let view = s.view().unwrap();
    let channel = view
        .channels
        .into_iter()
        .find(|c| c.id == channel)
        .unwrap()
        .name;
    [
        view.people.unwrap().name,
        channel,
        s.roles().unwrap().roles[0].name.clone(),
    ]
}

fn edits(f: &Fixture, group: &str, channel: &str, role: &str) -> [Command; 3] {
    [
        Command::Rename(group.into()),
        Command::Update(
            f.channel,
            Selection {
                name: channel.into(),
                members: vec![f.owner],
                bots: vec![],
            },
        ),
        Command::SaveRole {
            role: ROLE,
            name: role.into(),
            members: vec![],
        },
    ]
}

#[test]
fn a_shortened_name_sent_back_keeps_the_whole_name() {
    let f = fixture();
    let store = f.store();
    let s = store.session(f.group, &key(1)).unwrap();
    let short = [
        shortened(&f.names[0], MAX_LABEL_CHARS),
        shortened(&f.names[1], MAX_LABEL_CHARS),
        shortened(&f.names[2], MAX_ROLE_NAME),
    ];
    for (n, command) in edits(&f, &short[0], &short[1], &short[2])
        .into_iter()
        .enumerate()
    {
        let op = 10 + n as u8;
        let first = apply(&s, op, command.clone(), true).unwrap();
        assert_eq!(names(&s, f.channel), f.names);
        // A retry of the same operation finds the same receipt.
        let rev = first.revision - 1;
        assert_eq!(
            s.apply_named([op; 16], rev, command, NameRule::Shortened)
                .unwrap(),
            first
        );
    }
    // The role edit still changed who is in it.
    assert!(s.roles().unwrap().roles[0].members.is_empty());
}

#[test]
fn any_other_name_is_taken_as_sent() {
    let f = fixture();
    let store = f.store();
    let s = store.session(f.group, &key(1)).unwrap();
    // A new reader sending the shortened form means it.
    let short = [
        shortened(&f.names[0], MAX_LABEL_CHARS),
        shortened(&f.names[1], MAX_LABEL_CHARS),
        shortened(&f.names[2], MAX_ROLE_NAME),
    ];
    for (n, command) in edits(&f, &short[0], &short[1], &short[2])
        .into_iter()
        .enumerate()
    {
        apply(&s, 20 + n as u8, command, false).unwrap();
    }
    assert_eq!(names(&s, f.channel), short);
    // An old writer's new name is taken too.
    for (n, command) in edits(&f, "Atlas 2", "Design 2", "Ops 2")
        .into_iter()
        .enumerate()
    {
        apply(&s, 30 + n as u8, command, true).unwrap();
    }
    assert_eq!(names(&s, f.channel), ["Atlas 2", "Design 2", "Ops 2"]);
}

#[test]
fn only_a_shortened_writer_keeps_the_limits_and_every_writer_the_name_rules() {
    let f = fixture();
    let store = f.store();
    let s = store.session(f.group, &key(1)).unwrap();
    let long = "n".repeat(MAX_LABEL_CHARS + 1);
    let role = "r".repeat(MAX_ROLE_NAME + 1);
    for (n, command) in edits(&f, &long, &long, &role).into_iter().enumerate() {
        let err = apply(&s, 40 + n as u8, command, true).unwrap_err();
        assert!(
            matches!(err, crate::Error::Policy(Policy::InvalidName)),
            "{err:?}"
        );
    }
    assert_eq!(names(&s, f.channel), f.names);
    for legacy in [true, false] {
        for bad in ["", "  ", "a\nb", "a\u{7f}"] {
            for (n, command) in edits(&f, bad, bad, bad).into_iter().enumerate() {
                let err = apply(&s, 50 + n as u8, command, legacy).unwrap_err();
                assert!(
                    matches!(err, crate::Error::Policy(Policy::InvalidName)),
                    "{bad:?} {err:?}"
                );
            }
        }
    }
    for (n, command) in edits(&f, &long, &long, &role).into_iter().enumerate() {
        apply(&s, 60 + n as u8, command, false).unwrap();
    }
    assert_eq!(names(&s, f.channel), [long.clone(), long, role]);
}
