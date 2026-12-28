//! D7: a bot's kind is signed at `bot.register` (key 4), recorded once, and
//! a personal bot's rights belong to its owner alone.
use spaces_core::{
    rights::AnswerRight,
    wire::{Action, Mutation},
    Command::{Admit, Rename, SaveRole, SetAnswerRight},
    Error::*,
    Id,
};
use spaces_store::{Error::Policy, Service, SoftwareKey};

fn key(b: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[b; 32]).unwrap()
}

struct Fixture {
    _root: tempfile::TempDir,
    store: Service,
    group: Id,
    owner: Id,
    admin: Id,
    jo: Id,
}

fn fixture() -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    let admit = |n, admin| Admit {
        display: format!("Person {n}"),
        key: key(n).public_key(),
        admin,
    };
    let admin = owner.apply([2; 16], 1, admit(2, true)).unwrap().id;
    let jo = owner.apply([3; 16], 2, admit(3, false)).unwrap().id;
    Fixture {
        _root: root,
        store,
        group: g.group,
        owner: g.owner,
        admin,
        jo,
    }
}

impl Fixture {
    fn revision(&self) -> u64 {
        let s = self.store.session(self.group, &key(1)).unwrap();
        s.view().unwrap().revision
    }
    /// Sign as device `n` claiming member `actor`, at the current revision.
    fn run(&self, n: u8, actor: Id, op: u8, action: Action) -> spaces_store::Result<Id> {
        let raw = Mutation {
            op: [op; 16],
            revision: Some(self.revision()),
            action,
        }
        .signed(&key(n), Some(self.group), Some(actor), 100);
        let s = self.store.session(self.group, &key(n)).unwrap();
        s.apply_signed(&raw, 1).map(|(r, _)| r.id)
    }
    /// The directory's bots as person `n` reads them: (id, owner, personal).
    fn directory(&self, n: u8) -> Vec<(Id, Id, bool)> {
        let s = self.store.session(self.group, &key(n)).unwrap();
        let page = s.bots_with_inactive(None, 50, true).unwrap();
        page.items
            .iter()
            .map(|b| (b.id, b.owner_member_id, b.personal))
            .collect()
    }
    fn right(&self, n: u8, op: u8, bot: Id, people: Vec<Id>) -> spaces_store::Result<Id> {
        let s = self.store.session(self.group, &key(n)).unwrap();
        s.apply(
            [op; 16],
            self.revision(),
            SetAnswerRight {
                bot,
                right: AnswerRight {
                    everyone: false,
                    roles: vec![],
                    people,
                },
            },
        )
        .map(|r| r.id)
    }
}

impl Fixture {
    /// Register Jo's personal bot and turn it on with Jo's own approval.
    fn admitted(&self, n: u8, op: u8) -> Id {
        let bot = self.run(3, self.jo, op, personal(n)).unwrap();
        self.run(3, self.jo, op + 1, Action::ApproveBot(bot))
            .unwrap();
        bot
    }
}

fn personal(n: u8) -> Action {
    Action::RegisterPersonalBot {
        name: format!("Mine {n}"),
        key: key(n).public_key(),
    }
}

#[test]
fn a_personal_kind_is_signed_by_its_owner_and_read_back_by_everyone() {
    let f = fixture();
    let group_bot = f
        .run(
            3,
            f.jo,
            10,
            Action::RegisterBot {
                name: "Shared".into(),
                key: key(20).public_key(),
                owner: f.jo,
            },
        )
        .unwrap();
    let raw = Mutation {
        op: [11; 16],
        revision: Some(f.revision()),
        action: personal(21),
    }
    .signed(&key(3), Some(f.group), Some(f.jo), 100);
    let jo = f.store.session(f.group, &key(3)).unwrap();
    let mine = jo.apply_signed(&raw, 1).unwrap().0.id;
    // Registered, it is hidden from everyone until its owner turns it on.
    for reader in [1, 2, 3] {
        assert_eq!(f.directory(reader), [(group_bot, f.jo, false)]);
    }
    let pending = f.store.session(f.group, &key(1)).unwrap();
    assert!(pending.pending_bots().unwrap().is_empty());
    assert!(f.run(1, f.owner, 12, Action::ApproveBot(mine)).is_err());
    f.run(3, f.jo, 13, Action::ApproveBot(mine)).unwrap();
    let mut expected = vec![(group_bot, f.jo, false), (mine, f.jo, true)];
    expected.sort();
    // Every member reads the same kind: it is server state, not local inference.
    for reader in [1, 2, 3] {
        assert_eq!(f.directory(reader), expected);
    }
    // An identical retry under the same operation returns the same bot.
    assert_eq!(jo.apply_signed(&raw, 1).unwrap().0.id, mine);
    assert_eq!(f.directory(3).len(), 2);
}

#[test]
fn a_moderator_cannot_register_a_personal_bot_for_someone_else() {
    let f = fixture();
    // The admin's device signs a personal registration naming Jo as owner:
    // key 3 must be the signer's own member, so verification refuses it.
    assert!(f.run(2, f.jo, 10, personal(20)).is_err());
    assert!(f.run(1, f.jo, 11, personal(21)).is_err());
    assert!(f.directory(1).is_empty());
}

#[test]
fn the_kind_column_is_set_once_and_never_changes() {
    let f = fixture();
    let mine = f.run(3, f.jo, 10, personal(20)).unwrap();
    let path = f
        ._root
        .path()
        .read_dir()
        .unwrap()
        .flat_map(|e| walk(e.unwrap().path()))
        .find(|p| {
            p.file_name().is_some_and(|x| x == "space.sqlite")
                && rusqlite::Connection::open(p)
                    .and_then(|db| {
                        db.query_row("SELECT count(*) FROM bots", [], |r| r.get::<_, i64>(0))
                    })
                    .is_ok()
        })
        .expect("the Group's file");
    f.store.close(f.group);
    let db = rusqlite::Connection::open(&path).unwrap();
    assert!(db
        .execute("UPDATE bots SET personal=0 WHERE id=?", [mine])
        .is_err());
    assert!(db.execute("UPDATE bots SET personal=2", []).is_err());
    let kind: i64 = db
        .query_row("SELECT personal FROM bots WHERE id=?", [mine], |r| r.get(0))
        .unwrap();
    assert_eq!(kind, 1);
}

fn walk(p: std::path::PathBuf) -> Vec<std::path::PathBuf> {
    if p.is_dir() {
        p.read_dir()
            .unwrap()
            .flat_map(|e| walk(e.unwrap().path()))
            .collect()
    } else {
        vec![p]
    }
}

#[test]
fn only_its_owner_reads_and_edits_a_personal_bots_holders() {
    let f = fixture();
    let mine = f.admitted(20, 10);
    // The Group owner and admins edit Group bots, never someone's personal bot.
    assert!(matches!(
        f.right(1, 12, mine, vec![f.owner]),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        f.right(2, 13, mine, vec![f.admin]),
        Err(Policy(Denied))
    ));
    f.right(3, 14, mine, vec![f.jo]).unwrap();

    let read = |n| {
        f.store
            .session(f.group, &key(n))
            .unwrap()
            .answer_right(mine)
            .unwrap()
    };
    let own = read(3);
    assert!(own.personal && own.allowed.is_none());
    assert_eq!(own.right.unwrap().people, [f.jo]);
    // Editors of the Group learn only whether they may ask.
    for n in [1, 2] {
        let other = read(n);
        assert!(other.personal);
        assert_eq!(other.allowed, Some(false));
        assert_eq!(other.right, Some(AnswerRight::default()));
    }
}

#[test]
fn a_group_bot_keeps_editor_rights() {
    let f = fixture();
    let bot = f
        .run(
            3,
            f.jo,
            10,
            Action::RegisterBot {
                name: "Shared".into(),
                key: key(20).public_key(),
                owner: f.jo,
            },
        )
        .unwrap();
    f.right(2, 11, bot, vec![f.jo]).unwrap();
    assert!(matches!(f.right(3, 12, bot, vec![]), Err(Policy(Denied))));
    let read = f
        .store
        .session(f.group, &key(1))
        .unwrap()
        .answer_right(bot)
        .unwrap();
    assert!(!read.personal && read.allowed.is_none());
}

#[test]
fn a_role_join_is_a_new_one_after_leaving_and_coming_back() {
    let f = fixture();
    let design = [7; 16];
    let save = |op: u8, members: Vec<Id>| {
        let s = f.store.session(f.group, &key(1)).unwrap();
        s.apply(
            [op; 16],
            f.revision(),
            SaveRole {
                role: design,
                name: "Design".into(),
                members,
            },
        )
        .unwrap();
    };
    let joined = |member: Id| {
        let s = f.store.session(f.group, &key(1)).unwrap();
        let list = s.roles().unwrap();
        let role = list.roles.iter().find(|r| r.id == design).unwrap();
        let at = role.members.iter().position(|m| *m == member)?;
        Some(role.joined[at])
    };
    let mut members = vec![f.admin, f.jo];
    members.sort();
    save(10, members.clone());
    let first = joined(f.jo).unwrap();
    assert_eq!(Some(first), joined(f.admin));
    // An unrelated edit, and a save that keeps Jo, keep Jo's join.
    let s = f.store.session(f.group, &key(1)).unwrap();
    s.apply([11; 16], f.revision(), Rename("Atlas 2".into()))
        .unwrap();
    save(12, members.clone());
    assert_eq!(joined(f.jo), Some(first));
    // Jo leaves Design and comes back: a different join.
    save(13, vec![f.admin]);
    assert_eq!(joined(f.jo), None);
    save(14, members);
    let again = joined(f.jo).unwrap();
    assert_ne!(again, first);
    assert_eq!(joined(f.admin), Some(first));
    // The file closed and opened again reports the same joins.
    f.store.close(f.group);
    assert_eq!(joined(f.jo), Some(again));
}

#[test]
fn a_withdrawn_registration_can_never_be_approved() {
    let f = fixture();
    let waiting = f.run(3, f.jo, 10, personal(20)).unwrap();
    // Nobody else withdraws it; the owner does, once.
    assert!(f
        .run(1, f.owner, 11, Action::WithdrawPersonalBot(waiting))
        .is_err());
    f.run(3, f.jo, 12, Action::WithdrawPersonalBot(waiting))
        .unwrap();
    assert!(f.run(3, f.jo, 13, Action::ApproveBot(waiting)).is_err());
    assert!(f
        .run(3, f.jo, 14, Action::WithdrawPersonalBot(waiting))
        .is_err());
    assert!(f.directory(3).is_empty());
    // A bot already turned on cannot be withdrawn: that receipt would lie.
    let on = f.admitted(21, 15);
    assert!(f.run(3, f.jo, 17, Action::WithdrawPersonalBot(on)).is_err());
    // Nor can a Group bot.
    let group_bot = f
        .run(
            3,
            f.jo,
            18,
            Action::RegisterBot {
                name: "Shared".into(),
                key: key(22).public_key(),
                owner: f.jo,
            },
        )
        .unwrap();
    assert!(f
        .run(3, f.jo, 19, Action::WithdrawPersonalBot(group_bot))
        .is_err());
}
