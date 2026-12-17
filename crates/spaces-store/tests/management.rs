//! Signed Group-management commands follow the store's owner and admin rules.
use spaces_core::{
    wire::{Action, Mutation},
    Command::Admit,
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
    sam: Id,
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
    let sam = owner.apply([4; 16], 3, admit(4, false)).unwrap().id;
    Fixture {
        _root: root,
        store,
        group: g.group,
        owner: g.owner,
        admin,
        jo,
        sam,
    }
}

impl Fixture {
    /// Revision after the fixture's three admissions.
    const REV: u64 = 4;
    fn signed(&self, n: u8, actor: Id, op: u8, expected: u64, action: Action) -> Vec<u8> {
        Mutation {
            op: [op; 16],
            revision: Some(expected),
            action,
        }
        .signed(&key(n), Some(self.group), Some(actor), 100)
    }
    fn run(&self, n: u8, actor: Id, op: u8, action: Action) -> spaces_store::Result<u64> {
        let s = self.store.session(self.group, &key(n)).unwrap();
        let raw = self.signed(n, actor, op, Self::REV, action);
        s.apply_signed(&raw, 1).map(|(r, _)| r.revision)
    }
    fn revision(&self) -> u64 {
        self.store
            .session(self.group, &key(1))
            .unwrap()
            .view()
            .unwrap()
            .revision
    }
}

fn denied(r: spaces_store::Result<u64>) -> bool {
    matches!(r, Err(Policy(Denied)))
}

#[test]
fn set_admin_is_owner_only() {
    let f = fixture();
    let promote = || Action::SetAdmin {
        member: f.jo,
        admin: true,
    };
    assert!(denied(f.run(2, f.admin, 9, promote())));
    assert!(denied(f.run(3, f.jo, 9, promote())));
    assert_eq!(f.revision(), Fixture::REV);
    // The owner's own role cannot change through member.role.
    let demote_owner = Action::SetAdmin {
        member: f.owner,
        admin: false,
    };
    assert!(f.run(1, f.owner, 8, demote_owner).is_err());
    assert_eq!(f.revision(), Fixture::REV);
    assert_eq!(f.run(1, f.owner, 9, promote()).unwrap(), Fixture::REV + 1);
}

#[test]
fn remove_member_allows_moderators_and_self_only() {
    let f = fixture();
    assert!(denied(f.run(3, f.jo, 9, Action::RemoveMember(f.sam))));
    // An admin cannot remove the owner.
    let other = fixture();
    assert!(other
        .run(2, other.admin, 9, Action::RemoveMember(other.owner))
        .is_err());
    assert_eq!(other.revision(), Fixture::REV);
    // An admin cannot remove another admin.
    let peers = fixture();
    let owner = peers.store.session(peers.group, &key(1)).unwrap();
    let promote = Action::SetAdmin {
        member: peers.sam,
        admin: true,
    };
    let raw = peers.signed(1, peers.owner, 8, Fixture::REV, promote);
    owner.apply_signed(&raw, 1).unwrap();
    let remove = Action::RemoveMember(peers.sam);
    let raw = peers.signed(2, peers.admin, 9, Fixture::REV + 1, remove);
    let admin = peers.store.session(peers.group, &key(2)).unwrap();
    assert!(admin.apply_signed(&raw, 1).is_err());
    assert_eq!(peers.revision(), Fixture::REV + 1);
    assert_eq!(f.revision(), Fixture::REV);
    assert_eq!(
        f.run(2, f.admin, 9, Action::RemoveMember(f.sam)).unwrap(),
        Fixture::REV + 1
    );
    let me = fixture();
    assert_eq!(
        me.run(3, me.jo, 9, Action::RemoveMember(me.jo)).unwrap(),
        Fixture::REV + 1
    );
}

#[test]
fn rename_and_channel_creation_are_moderator_only() {
    let f = fixture();
    assert!(denied(f.run(3, f.jo, 9, Action::Rename("Other".into()))));
    assert!(denied(f.run(
        3,
        f.jo,
        9,
        Action::AllowChannelCreation(false)
    )));
    assert_eq!(f.revision(), Fixture::REV);
    assert_eq!(
        f.run(2, f.admin, 9, Action::Rename(" Orbit ".into()))
            .unwrap(),
        Fixture::REV + 1
    );
    let view = f.store.session(f.group, &key(1)).unwrap().view().unwrap();
    assert_eq!(view.people.unwrap().name, "Orbit");
    let raw = f.signed(
        1,
        f.owner,
        10,
        Fixture::REV + 1,
        Action::AllowChannelCreation(false),
    );
    let owner = f.store.session(f.group, &key(1)).unwrap();
    owner.apply_signed(&raw, 1).unwrap();
    assert!(
        !owner
            .view()
            .unwrap()
            .people
            .unwrap()
            .members_can_add_channels
    );
}

#[test]
fn stale_revision_is_rejected_and_retry_returns_the_same_receipt() {
    let f = fixture();
    let owner = f.store.session(f.group, &key(1)).unwrap();
    let stale = f.signed(
        1,
        f.owner,
        9,
        Fixture::REV - 1,
        Action::Rename("Old".into()),
    );
    assert!(matches!(owner.apply_signed(&stale, 1), Err(Policy(Stale))));
    assert_eq!(f.revision(), Fixture::REV);

    let set = Action::SetAdmin {
        member: f.jo,
        admin: true,
    };
    let raw = f.signed(1, f.owner, 10, Fixture::REV, set);
    let (sent, _) = owner.apply_signed(&raw, 1).unwrap();
    assert_eq!(owner.apply_signed(&raw, 2).unwrap().0, sent);
    assert_eq!(f.revision(), Fixture::REV + 1);
}
