use spaces_core::{
    wire::directory::{PAGE_LIMIT, ROSTER_PAGE},
    Command::*,
    Error::*,
    Selection,
};
use spaces_store::{Error::Policy, Service, SoftwareKey};

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

#[test]
fn visible_cursors_and_selections_follow_current_grants() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let other = store.create(&key(5), [1; 16], "Atlas", "Mina").unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    let admit = |n, admin| Admit {
        key: key(n).public_key(),
        display: format!("Person {n}"),
        admin,
    };
    let jo = owner.apply([2; 16], 1, admit(2, false)).unwrap().id;
    let admin = owner.apply([3; 16], 2, admit(3, true)).unwrap().id;
    let notes = owner
        .apply(
            [4; 16],
            3,
            RegisterBot {
                key: key(4).public_key(),
                name: "Notes".into(),
            },
        )
        .unwrap()
        .id;
    let creator = store.session(g.group, &key(2)).unwrap();
    let moderator = store.session(g.group, &key(3)).unwrap();
    let bot = store.session(g.group, &key(4)).unwrap();
    let choice = |name: &str, members, bots| Selection {
        name: name.into(),
        members,
        bots,
    };
    let private = creator
        .apply(
            [5; 16],
            4,
            Create(choice("Zebra", vec![jo, admin], vec![notes])),
        )
        .unwrap()
        .id;
    let second = creator
        .apply([6; 16], 5, Create(choice("alpha", vec![jo], vec![])))
        .unwrap()
        .id;

    let first = creator.channel_list(None, 2).unwrap();
    assert_eq!(first.revision, 6);
    assert_eq!(first.items[0].id, g.general);
    assert_eq!(first.next, Some(second));
    let last = creator.channel_list(first.next, 1).unwrap();
    assert_eq!(last.items[0].id, private);
    assert_eq!(last.next, None);
    for id in [private, other.general] {
        assert!(matches!(owner.channel_info(id), Err(Policy(Denied))));
        assert!(matches!(
            owner.channel_list(Some(id), 1),
            Err(Policy(Denied))
        ));
    }
    assert_eq!(owner.channel_list(None, 1).unwrap().next, None);
    assert!(creator.channel_info(private).unwrap().can_manage);
    assert!(moderator.channel_info(private).unwrap().can_manage);
    assert!(!moderator.channel_info(g.general).unwrap().can_manage);
    assert_eq!(
        bot.channel_list(Some(g.general), 1).unwrap().items[0].id,
        private
    );
    assert!(matches!(bot.channel_info(private), Err(Policy(Denied))));
    assert!(matches!(bot.members(None, 1), Err(Policy(Denied))));
    assert!(matches!(bot.bots(None, 1), Err(Policy(Denied))));

    let general = creator.channel_info(g.general).unwrap();
    assert_eq!(general.member_ids.len(), 3);
    assert_eq!(general.bot_ids, vec![notes]);
    let people = creator.members(None, 2).unwrap();
    assert_eq!(people.next, Some(general.member_ids[1]));
    let tail = creator.members(people.next, 2).unwrap();
    assert_eq!(tail.items[0].id, general.member_ids[2]);
    assert_eq!(tail.next, None);
    for limit in [0, ROSTER_PAGE + 1, u64::MAX] {
        assert!(matches!(creator.members(None, limit), Err(Policy(Limit))));
        assert!(matches!(creator.bots(None, limit), Err(Policy(Limit))));
        assert!(matches!(
            creator.channel_list(None, limit),
            Err(Policy(Limit))
        ));
    }

    creator
        .apply(
            [7; 16],
            6,
            Update(private, choice("Zebra", vec![jo], vec![notes])),
        )
        .unwrap();
    assert!(matches!(
        moderator.channel_info(private),
        Err(Policy(Denied))
    ));
    assert_eq!(moderator.channel_list(None, 1).unwrap().next, None);
    owner.apply([8; 16], 7, RemoveBot(notes)).unwrap();
    assert!(creator.bots(None, 1).unwrap().items.is_empty());
    assert!(creator.channel_info(private).unwrap().bot_ids.is_empty());
    assert!(matches!(bot.channel_list(None, 1), Err(Policy(Denied))));
    owner.apply([9; 16], 8, RemoveMember(admin)).unwrap();
    assert!(matches!(moderator.members(None, 1), Err(Policy(Denied))));
    let current = creator.channel_info(g.general).unwrap();
    assert_eq!(current.revision, 9);
    assert_eq!(current.member_ids.len(), 2);
    assert!(current.bot_ids.is_empty());
}

#[test]
fn inactive_bots_visible_only_when_requested_and_stay_unauthorized() {
    use spaces_core::wire::{Message, Meta};

    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    let jo = owner
        .apply(
            [2; 16],
            1,
            Admit {
                key: key(2).public_key(),
                display: "Jo".into(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    let jo_runner = store.session(g.group, &key(2)).unwrap();
    let helper = jo_runner
        .apply(
            [3; 16],
            2,
            RegisterBot {
                key: key(4).public_key(),
                name: "Helper".into(),
            },
        )
        .unwrap()
        .id;
    // Add a second non-runner device for Jo via direct proof/approval.
    let challenge = spaces_core::wire::Challenge {
        client: [1; 32],
        nonce: [2; 32],
        expires: 60_000,
    };
    let login = spaces_core::wire::Login::AddDevice { member: jo };
    let frame = spaces_core::wire::Frame {
        kind: login.request_kind().into(),
        id: [9; 16],
        group: Some(g.group),
        body: login.body(&challenge, Some(g.group), [9; 16], &key(3)),
    };
    let proof = spaces_core::wire::Proof::verify(&frame, challenge, 10).unwrap();
    let req = store.request_device(&proof, 10).unwrap();
    let extra_device = jo_runner
        .apply(
            [4; 16],
            3,
            ApproveDevice {
                id: req.id,
                applicant: key(3).public_key(),
                now: 10,
            },
        )
        .unwrap()
        .id;
    let runner_device = jo_runner.view().unwrap().people.unwrap().device;

    // Revoking the non-runner device leaves the bot active.
    owner.apply([5; 16], 4, RevokeDevice(extra_device)).unwrap();
    let active_only = owner.bots(None, PAGE_LIMIT).unwrap().items;
    assert_eq!(active_only.len(), 1);
    assert_eq!(active_only[0].id, helper);
    assert!(!active_only[0].inactive);
    assert!(!active_only[0].online);
    assert!(!owner.view().unwrap().people.unwrap().bots[0].inactive);

    // Revoking the runner device marks the bot inactive while keeping Jo active.
    owner
        .apply([6; 16], 5, RevokeDevice(runner_device))
        .unwrap();
    assert!(owner.bots(None, PAGE_LIMIT).unwrap().items.is_empty());
    assert!(owner
        .bots_with_inactive(None, PAGE_LIMIT, false)
        .unwrap()
        .items
        .is_empty());
    let with_inactive = owner
        .bots_with_inactive(None, PAGE_LIMIT, true)
        .unwrap()
        .items;
    assert_eq!(with_inactive.len(), 1);
    assert_eq!(with_inactive[0].id, helper);
    assert!(with_inactive[0].inactive);
    assert!(!with_inactive[0].online);
    let view_bots = owner.view().unwrap().people.unwrap().bots;
    assert_eq!(view_bots.len(), 1);
    assert_eq!(view_bots[0].id, helper);
    assert!(view_bots[0].inactive);

    // Inactive bot remains unavailable for channel membership and mentions.
    assert!(matches!(
        owner.apply(
            [7; 16],
            6,
            Create(Selection {
                name: "Ops".into(),
                members: vec![g.owner],
                bots: vec![helper],
            }),
        ),
        Err(Policy(Denied))
    ));
    let msg = Message {
        group: g.group,
        channel: g.general,
        id: [0x21; 16],
        member: g.owner,
        author: key(1).public_key(),
        created: 100,
        text: "Hey @Helper".into(),
    }
    .signed(&key(1))
    .unwrap();
    let meta = Meta::for_message(&msg, vec![helper], None)
        .unwrap()
        .signed_with(&key(1))
        .unwrap();
    assert!(matches!(
        owner.send_with(&msg, Some(&meta), 100),
        Err(Policy(Denied))
    ));

    // Removing the owner member hides the bot from both reads.
    owner.apply([8; 16], 6, RemoveMember(jo)).unwrap();
    assert!(owner
        .bots_with_inactive(None, PAGE_LIMIT, true)
        .unwrap()
        .items
        .is_empty());
    assert!(owner.view().unwrap().people.unwrap().bots.is_empty());
}
