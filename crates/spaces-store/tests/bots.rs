//! Signed `bot.register` and `bot.remove` follow the store's owner and admin rules.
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
    /// Run a signed command as device `n` (member `actor`) at the current revision.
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
    fn bots(&self) -> Vec<(Id, Id)> {
        let s = self.store.session(self.group, &key(1)).unwrap();
        let view = s.view().unwrap().people.unwrap();
        view.bots.iter().map(|b| (b.id, b.owner)).collect()
    }
}

fn register(n: u8, owner: Id) -> Action {
    Action::RegisterBot {
        name: format!("Bot {n}"),
        key: key(n).public_key(),
        owner,
    }
}

fn denied<T>(r: spaces_store::Result<T>) -> bool {
    matches!(r, Err(Policy(Denied)))
}

#[test]
fn moderators_register_bots_for_members_and_members_only_for_themselves() {
    let f = fixture();
    assert!(denied(f.run(3, f.jo, 10, register(20, f.admin))));
    assert!(f.bots().is_empty());

    let owned = f.run(1, f.owner, 11, register(21, f.jo)).unwrap();
    let admins = f.run(2, f.admin, 12, register(22, f.jo)).unwrap();
    let own = f.run(3, f.jo, 13, register(23, f.jo)).unwrap();
    // A bot registered for someone else waits for that member's consent.
    assert_eq!(f.bots(), [(own, f.jo)]);
    assert!(denied(f.run(2, f.admin, 30, Action::ApproveBot(admins))));
    assert!(denied(f.run(1, f.owner, 31, Action::ApproveBot(owned))));
    assert!(denied(f.run(3, f.jo, 32, Action::ApproveBot(own))));
    f.run(3, f.jo, 33, Action::ApproveBot(owned)).unwrap();
    f.run(3, f.jo, 34, Action::ApproveBot(admins)).unwrap();
    let mut expected = vec![(owned, f.jo), (admins, f.jo), (own, f.jo)];
    expected.sort();
    assert_eq!(f.bots(), expected);

    // A key is never shared with a device or another bot, and names are labels.
    assert!(denied(f.run(1, f.owner, 14, register(3, f.jo))));
    assert!(denied(f.run(1, f.owner, 15, register(21, f.jo))));
    let bad = Action::RegisterBot {
        name: " ".into(),
        key: key(24).public_key(),
        owner: f.jo,
    };
    assert!(matches!(
        f.run(1, f.owner, 16, bad),
        Err(Policy(InvalidName))
    ));
    // An unknown owner has no device to run the bot.
    assert!(denied(f.run(1, f.owner, 17, register(25, [9; 16]))));
}

#[test]
fn only_the_bot_owner_or_a_moderator_removes_a_bot() {
    let f = fixture();
    let bot = f.run(2, f.admin, 10, register(20, f.admin)).unwrap();
    assert!(denied(f.run(3, f.jo, 11, Action::RemoveBot(bot))));
    assert_eq!(f.bots().len(), 1);
    f.run(1, f.owner, 12, Action::RemoveBot(bot)).unwrap();
    assert!(f.bots().is_empty());
    // Removal is final; a second removal changes nothing.
    assert!(denied(f.run(1, f.owner, 13, Action::RemoveBot(bot))));

    let own = f.run(3, f.jo, 14, register(21, f.jo)).unwrap();
    f.run(3, f.jo, 15, Action::RemoveBot(own)).unwrap();
    assert!(f.bots().is_empty());
}

#[test]
fn a_pending_bot_can_be_withdrawn_and_then_never_approved() {
    let f = fixture();
    let bot = f.run(1, f.owner, 10, register(20, f.jo)).unwrap();
    // A pending bot cannot be granted a channel.
    let design = Action::CreateChannel(spaces_core::Selection {
        name: "Design".into(),
        members: vec![f.owner],
        bots: vec![bot],
    });
    assert!(denied(f.run(1, f.owner, 11, design)));
    f.run(1, f.owner, 12, Action::RemoveBot(bot)).unwrap();
    assert!(denied(f.run(3, f.jo, 13, Action::ApproveBot(bot))));
    assert!(f.bots().is_empty());
}

#[test]
fn moderators_list_pending_bots_and_removing_a_member_withdraws_theirs() {
    let f = fixture();
    let jos = f.run(1, f.owner, 10, register(20, f.jo)).unwrap();
    let admins = f.run(1, f.owner, 11, register(21, f.admin)).unwrap();
    let owner = f.store.session(f.group, &key(1)).unwrap();
    let mut listed: Vec<(Id, Id)> = owner
        .pending_bots()
        .unwrap()
        .iter()
        .map(|b| (b.id, b.owner))
        .collect();
    listed.sort();
    let mut expected = vec![(jos, f.jo), (admins, f.admin)];
    expected.sort();
    assert_eq!(listed, expected);
    let as_jo = f.store.session(f.group, &key(3)).unwrap();
    assert!(denied(as_jo.pending_bots()));

    f.run(1, f.owner, 12, Action::RemoveMember(f.jo)).unwrap();
    let left: Vec<Id> = owner.pending_bots().unwrap().iter().map(|b| b.id).collect();
    assert_eq!(left, [admins]);
}

#[test]
fn approval_never_exceeds_the_active_bot_limit() {
    let f = fixture();
    let pending = f.run(1, f.owner, 10, register(20, f.jo)).unwrap();
    let owner = f.store.session(f.group, &key(1)).unwrap();
    let local = |n: usize| spaces_core::Command::RegisterBot {
        name: format!("Local {n}"),
        key: SoftwareKey::from_secret_bytes(&{
            let mut s = [7u8; 32];
            s[..8].copy_from_slice(&(n as u64 + 1).to_be_bytes());
            s
        })
        .unwrap()
        .public_key(),
    };
    for n in 0..spaces_core::MAX_BOTS - 1 {
        let rev = f.revision();
        let mut op = [0xa0; 16];
        op[15] = n as u8;
        owner.apply(op, rev, local(n)).unwrap();
    }
    assert_eq!(f.bots().len(), spaces_core::MAX_BOTS - 1);
    // The pending bot holds the last place, so no further bot fits.
    let rev = f.revision();
    assert!(matches!(
        owner.apply([0xee; 16], rev, local(999)),
        Err(Policy(Limit))
    ));
    f.run(3, f.jo, 11, Action::ApproveBot(pending)).unwrap();
    assert_eq!(f.bots().len(), spaces_core::MAX_BOTS);
}

#[test]
fn only_a_bots_owner_can_set_or_update_its_look() {
    let f = fixture();
    let bot = f.run(3, f.jo, 10, register(20, f.jo)).unwrap();
    // Before any look is set (and before bot_looks table exists), look is None.
    let before = f
        .store
        .session(f.group, &key(1))
        .unwrap()
        .bots(None, 24)
        .unwrap();
    assert_eq!(
        before.items.iter().find(|b| b.id == bot).unwrap().look,
        None
    );
    // Owner and admin cannot change someone else's bot look.
    assert!(denied(f.run(
        1,
        f.owner,
        11,
        Action::SetBotLook {
            bot,
            look: "v1|teal|glasses|mouse|round|black".into(),
        }
    )));
    assert!(denied(f.run(
        2,
        f.admin,
        12,
        Action::SetBotLook {
            bot,
            look: "v1|teal|glasses|mouse|round|black".into(),
        }
    )));
    // The bot's owner sets and updates its look; everyone sees it in the directory.
    f.run(
        3,
        f.jo,
        13,
        Action::SetBotLook {
            bot,
            look: "v1|coral|headphones|mousse|pill|white".into(),
        },
    )
    .unwrap();
    let after = f
        .store
        .session(f.group, &key(1))
        .unwrap()
        .bots(None, 24)
        .unwrap();
    assert_eq!(
        after
            .items
            .iter()
            .find(|b| b.id == bot)
            .unwrap()
            .look
            .as_deref(),
        Some("v1|coral|headphones|mousse|pill|white")
    );
    f.run(
        3,
        f.jo,
        14,
        Action::SetBotLook {
            bot,
            look: "v1|blue|none|mouse|star|black".into(),
        },
    )
    .unwrap();
    let updated = f
        .store
        .session(f.group, &key(1))
        .unwrap()
        .bots(None, 24)
        .unwrap();
    assert_eq!(
        updated
            .items
            .iter()
            .find(|b| b.id == bot)
            .unwrap()
            .look
            .as_deref(),
        Some("v1|blue|none|mouse|star|black")
    );
    // After removal, the owner cannot change its look.
    f.run(3, f.jo, 15, Action::RemoveBot(bot)).unwrap();
    assert!(denied(f.run(
        3,
        f.jo,
        16,
        Action::SetBotLook {
            bot,
            look: "v1|pink|none|mouse|pill|black".into(),
        }
    )));
}
