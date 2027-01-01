//! D7: a bot's kind is signed at `bot.register` (key 4), recorded once, and
//! a personal bot's rights belong to its owner alone.
use spaces_core::{
    rights::AnswerRight,
    wire::{bots::Reply, messages::List, Action, Mutation, FRAME},
    Command::{Admit, Rename, SaveRole, SetAnswerRight},
    Error::*,
    Id,
};
use spaces_store::{Error::Policy, Extra, Service, SoftwareKey};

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
fn the_server_keeps_no_holder_list_for_a_personal_bot() {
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
    // D2/D3: not even its owner stores holders here; who may ask is the
    // owner's private grant, carried per answer.
    assert!(matches!(
        f.right(3, 14, mine, vec![f.jo]),
        Err(Policy(Denied))
    ));
    let everyone = f.store.session(f.group, &key(3)).unwrap().apply(
        [15; 16],
        f.revision(),
        SetAnswerRight {
            bot: mine,
            right: AnswerRight {
                everyone: true,
                roles: vec![],
                people: vec![],
            },
        },
    );
    assert!(matches!(everyone, Err(Policy(Denied))));
    // Saving no holders at all is allowed: nothing is listed.
    f.right(3, 16, mine, vec![]).unwrap();

    let read = |n| {
        f.store
            .session(f.group, &key(n))
            .unwrap()
            .answer_right(mine)
            .unwrap()
    };
    let own = read(3);
    assert!(own.personal && own.allowed.is_none());
    assert_eq!(own.right.unwrap(), AnswerRight::default());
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

// ---- D2/D3: answers on the owner's authorization, no server holder list ----

use spaces_core::wire::{answer::AnswerAuthorization, Message, Meta};

impl Fixture {
    /// The owner (device `n`) raises `bot`'s rights version.
    fn version(&self, n: u8, actor: Id, op: u8, bot: Id, version: u64) -> spaces_store::Result<Id> {
        self.run(n, actor, op, Action::PersonalRightsVersion { bot, version })
    }

    /// Device `n` (member `member`) mentions `bot` in `channel` as message `id`.
    fn mention(&self, n: u8, member: Id, channel: Id, id: u8, bot: Id) {
        let raw = Message {
            group: self.group,
            channel,
            id: [id; 16],
            member,
            author: key(n).public_key(),
            created: 1,
            text: format!("Message {id}"),
        }
        .signed(&key(n))
        .unwrap();
        let meta = Meta::for_message(&raw, vec![bot], None)
            .unwrap()
            .signed_with(&key(n))
            .unwrap();
        self.store
            .session(self.group, &key(n))
            .unwrap()
            .send_with(&raw, Some(&meta), 1)
            .unwrap();
    }

    /// Bot key `b` (Jo's bot `bot`) answers mention `to` in `channel` as
    /// message `id`, carrying `authorization`.
    #[allow(clippy::too_many_arguments)]
    fn answer(
        &self,
        b: u8,
        bot: Id,
        channel: Id,
        id: u8,
        to: u8,
        authorization: Option<&[u8]>,
        now: u64,
    ) -> spaces_store::Result<spaces_store::Ack> {
        let raw = Message {
            group: self.group,
            channel,
            id: [id; 16],
            member: self.jo,
            author: key(b).public_key(),
            created: 1,
            text: format!("Answer {id}"),
        }
        .signed(&key(b))
        .unwrap();
        let meta = Meta::for_message(&raw, vec![], Some(bot))
            .unwrap()
            .signed_with(&key(b))
            .unwrap();
        self.store.session(self.group, &key(b)).unwrap().send_reply(
            &raw,
            &meta,
            Extra::default(),
            &Reply {
                question: [to; 16],
                authorization: authorization.map(<[u8]>::to_vec),
                ..Reply::default()
            },
            None,
            now,
        )
    }

    fn general(&self) -> Id {
        let s = self.store.session(self.group, &key(1)).unwrap();
        s.view()
            .unwrap()
            .channels
            .iter()
            .find(|c| c.general)
            .unwrap()
            .id
    }
}

/// Jo's authorization of `bot`'s answer to Mina's mention `mention`.
fn grant(f: &Fixture, bot: Id, channel: Id, mention: u8, version: u64) -> AnswerAuthorization {
    AnswerAuthorization {
        group: f.group,
        bot,
        asker: f.owner,
        channel,
        mention: [mention; 16],
        rights_version: version,
        expires: 10_000,
        device: key(3).public_key(),
    }
}

#[test]
fn only_its_owner_raises_a_personal_bots_rights_version() {
    let f = fixture();
    let mine = f.admitted(20, 10);
    // Not the Group owner, not an admin: the bot's owner alone.
    assert!(matches!(
        f.version(1, f.owner, 12, mine, 1),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        f.version(2, f.admin, 13, mine, 1),
        Err(Policy(Denied))
    ));
    f.version(3, f.jo, 14, mine, 1).unwrap();
    // It only moves up.
    assert!(matches!(
        f.version(3, f.jo, 15, mine, 1),
        Err(Policy(Stale))
    ));
    f.version(3, f.jo, 16, mine, 5).unwrap();
    assert!(matches!(
        f.version(3, f.jo, 17, mine, 2),
        Err(Policy(Stale))
    ));
    // right.read gives the current version to every member who reads it.
    for n in [1, 3] {
        let read = f
            .store
            .session(f.group, &key(n))
            .unwrap()
            .answer_right(mine)
            .unwrap();
        assert_eq!(read.personal_version, Some(5));
    }
    // A Group bot has no such version.
    let shared = f
        .run(
            3,
            f.jo,
            18,
            Action::RegisterBot {
                name: "Shared".into(),
                key: key(21).public_key(),
                owner: f.jo,
            },
        )
        .unwrap();
    assert!(matches!(
        f.version(3, f.jo, 19, shared, 1),
        Err(Policy(Denied))
    ));
}

#[test]
fn a_personal_bot_answers_only_on_its_owners_current_authorization() {
    let f = fixture();
    let mine = f.admitted(20, 10);
    let general = f.general();
    f.version(3, f.jo, 12, mine, 1).unwrap();
    f.mention(1, f.owner, general, 30, mine);
    let denied = |r: spaces_store::Result<spaces_store::Ack>| matches!(r, Err(Policy(Denied)));
    let signed = |a: &AnswerAuthorization, k: u8| a.signed_with(&key(k)).unwrap();

    // No authorization, or one signed by another member's device.
    assert!(denied(f.answer(20, mine, general, 40, 30, None, 1)));
    let mut other = grant(&f, mine, general, 30, 1);
    other.device = key(2).public_key();
    assert!(denied(f.answer(
        20,
        mine,
        general,
        40,
        30,
        Some(&signed(&other, 2)),
        1
    )));
    // The wrong mention, asker or channel.
    let wrong_mention = grant(&f, mine, general, 31, 1);
    assert!(denied(f.answer(
        20,
        mine,
        general,
        40,
        30,
        Some(&signed(&wrong_mention, 3)),
        1
    )));
    let mut wrong_asker = grant(&f, mine, general, 30, 1);
    wrong_asker.asker = f.admin;
    assert!(denied(f.answer(
        20,
        mine,
        general,
        40,
        30,
        Some(&signed(&wrong_asker, 3)),
        1
    )));
    let mut wrong_channel = grant(&f, mine, general, 30, 1);
    wrong_channel.channel = [9; 16];
    assert!(denied(f.answer(
        20,
        mine,
        general,
        40,
        30,
        Some(&signed(&wrong_channel, 3)),
        1
    )));
    // Expired.
    let valid = signed(&grant(&f, mine, general, 30, 1), 3);
    assert!(denied(f.answer(
        20,
        mine,
        general,
        40,
        30,
        Some(&valid),
        10_000
    )));
    // Valid: Jo's own device, this mention by Mina, the current version.
    f.answer(20, mine, general, 40, 30, Some(&valid), 1)
        .unwrap();

    // Jo narrows the grant: every earlier authorization is dead at once.
    f.version(3, f.jo, 13, mine, 2).unwrap();
    f.mention(1, f.owner, general, 32, mine);
    let stale = signed(&grant(&f, mine, general, 32, 1), 3);
    assert!(denied(f.answer(20, mine, general, 41, 32, Some(&stale), 1)));
    let fresh = signed(&grant(&f, mine, general, 32, 2), 3);
    f.answer(20, mine, general, 41, 32, Some(&fresh), 1)
        .unwrap();
}

#[test]
fn an_asker_who_left_is_answered_no_more() {
    let f = fixture();
    let mine = f.admitted(20, 10);
    let general = f.general();
    f.version(3, f.jo, 12, mine, 1).unwrap();
    // The admin asks twice; Jo authorizes both. The first is answered.
    f.mention(2, f.admin, general, 29, mine);
    f.mention(2, f.admin, general, 30, mine);
    let mut first = grant(&f, mine, general, 29, 1);
    first.asker = f.admin;
    let first = first.signed_with(&key(3)).unwrap();
    f.answer(20, mine, general, 39, 29, Some(&first), 1)
        .unwrap();
    let mut theirs = grant(&f, mine, general, 30, 1);
    theirs.asker = f.admin;
    let raw = theirs.signed_with(&key(3)).unwrap();
    // Then the admin leaves the Group: the second is refused.
    f.run(1, f.owner, 13, Action::RemoveMember(f.admin))
        .unwrap();
    assert!(matches!(
        f.answer(20, mine, general, 40, 30, Some(&raw), 1),
        Err(Policy(Denied))
    ));
}

#[test]
fn a_group_bot_still_answers_on_its_saved_right() {
    let f = fixture();
    let shared = f
        .run(
            1,
            f.owner,
            10,
            Action::RegisterBot {
                name: "Shared".into(),
                key: key(21).public_key(),
                owner: f.owner,
            },
        )
        .unwrap();
    let general = f.general();
    f.right(1, 11, shared, vec![f.owner]).unwrap();
    f.mention(1, f.owner, general, 30, shared);
    // Answered under its owner Mina, with no authorization needed.
    let raw = Message {
        group: f.group,
        channel: general,
        id: [40; 16],
        member: f.owner,
        author: key(21).public_key(),
        created: 1,
        text: "Answer".into(),
    }
    .signed(&key(21))
    .unwrap();
    let meta = Meta::for_message(&raw, vec![], Some(shared))
        .unwrap()
        .signed_with(&key(21))
        .unwrap();
    f.store
        .session(f.group, &key(21))
        .unwrap()
        .send_reply(
            &raw,
            &meta,
            Extra::default(),
            &Reply {
                question: [30; 16],
                ..Reply::default()
            },
            None,
            1,
        )
        .unwrap();
}

/// The server, not the client, decides: an authorization the owner's
/// client signed before a rights change is refused once the server's
/// version has moved, and so is every other mismatch. Each refusal stores
/// nothing, so the same message ID later commits once on the owner's
/// current authorization.
#[test]
fn a_refused_personal_answer_stores_nothing_and_an_old_version_never_commits() {
    let f = fixture();
    let mine = f.admitted(20, 10);
    let general = f.general();
    let head = || {
        f.store
            .session(f.group, &key(1))
            .unwrap()
            .listing(&List::newest(general, 1), FRAME, 1)
            .unwrap()
            .head
    };
    let denied = |r: spaces_store::Result<spaces_store::Ack>| matches!(r, Err(Policy(Denied)));
    let signed = |a: &AnswerAuthorization, k: u8| a.signed_with(&key(k)).unwrap();
    f.mention(1, f.owner, general, 30, mine);
    let before = head();
    let refused = |authorization: &[u8], now: u64| {
        assert!(denied(f.answer(
            20,
            mine,
            general,
            40,
            30,
            Some(authorization),
            now
        )));
        assert_eq!(head(), before, "a refused answer stores nothing");
    };

    // No rights version saved yet: nothing authorizes, not even version 0.
    refused(&signed(&grant(&f, mine, general, 30, 0), 3), 1);
    // Signed at version 1; the owner moves to 2 before it is sent.
    f.version(3, f.jo, 12, mine, 1).unwrap();
    let at_one = signed(&grant(&f, mine, general, 30, 1), 3);
    f.version(3, f.jo, 13, mine, 2).unwrap();
    refused(&at_one, 1);
    // A version the server has not reached is no better.
    refused(&signed(&grant(&f, mine, general, 30, 3), 3), 1);

    // At the current version, every other mismatch.
    let current = grant(&f, mine, general, 30, 2);
    refused(&signed(&current, 3), current.expires);
    let mut asker = current.clone();
    asker.asker = f.admin;
    refused(&signed(&asker, 3), 1);
    let mut channel = current.clone();
    channel.channel = [9; 16];
    refused(&signed(&channel, 3), 1);
    let mut mention = current.clone();
    mention.mention = [31; 16];
    refused(&signed(&mention, 3), 1);
    // Another member's device, by its own signature: refused by the server.
    let mut device = current.clone();
    device.device = key(2).public_key();
    refused(&signed(&device, 2), 1);
    // Naming Jo's device under another device's signature can't even be
    // made: the signer must be the device it names.
    assert!(current.signed_with(&key(2)).is_err());

    // The ID is still free: Jo's current authorization commits it once.
    let valid = signed(&current, 3);
    f.answer(20, mine, general, 40, 30, Some(&valid), 1)
        .unwrap();
    assert_eq!(head(), before + 1);
}

impl Fixture {
    /// A further device `n` for Jo, approved from Jo's first device (key 3).
    fn jo_device(&self, n: u8, op: u8) -> Id {
        use spaces_core::wire::{Challenge, Frame, Login, Proof};
        let challenge = Challenge {
            client: [1; 32],
            nonce: [2; 32],
            expires: 60_000,
        };
        let login = Login::AddDevice { member: self.jo };
        let frame = Frame {
            kind: login.request_kind().into(),
            id: [n; 16],
            group: Some(self.group),
            body: login.body(&challenge, Some(self.group), [n; 16], &key(n)),
        };
        let proof = Proof::verify(&frame, challenge, 10).unwrap();
        let request = self.store.request_device(&proof, 10).unwrap();
        self.store
            .session(self.group, &key(3))
            .unwrap()
            .apply(
                [op; 16],
                self.revision(),
                spaces_core::Command::ApproveDevice {
                    id: request.id,
                    applicant: key(n).public_key(),
                    now: 10,
                },
            )
            .unwrap()
            .id
    }
}

/// An authorization from one of the owner's devices counts only while that
/// device is active: once Jo revokes it, what it signs is refused and stores
/// nothing, while Jo's remaining device still authorizes.
#[test]
fn a_revoked_owner_device_authorizes_no_more_answers() {
    let f = fixture();
    let mine = f.admitted(20, 10);
    let general = f.general();
    f.version(3, f.jo, 12, mine, 1).unwrap();
    let laptop = f.jo_device(5, 13);
    let head = || {
        f.store
            .session(f.group, &key(1))
            .unwrap()
            .listing(&List::newest(general, 1), FRAME, 1)
            .unwrap()
            .head
    };
    let from = |device: u8, mention: u8| {
        let mut a = grant(&f, mine, general, mention, 1);
        a.device = key(device).public_key();
        a.signed_with(&key(device)).unwrap()
    };

    // While active, the second device authorizes like the first.
    f.mention(1, f.owner, general, 30, mine);
    f.answer(20, mine, general, 40, 30, Some(&from(5, 30)), 1)
        .unwrap();

    // Jo revokes it: what it signs is refused, and nothing is stored.
    f.store
        .session(f.group, &key(3))
        .unwrap()
        .apply(
            [14; 16],
            f.revision(),
            spaces_core::Command::RevokeDevice(laptop),
        )
        .unwrap();
    f.mention(1, f.owner, general, 31, mine);
    let before = head();
    assert!(matches!(
        f.answer(20, mine, general, 41, 31, Some(&from(5, 31)), 1),
        Err(Policy(Denied))
    ));
    assert_eq!(head(), before, "a refused answer stores nothing");

    // Jo's remaining active device authorizes the same answer, once.
    f.answer(20, mine, general, 41, 31, Some(&from(3, 31)), 1)
        .unwrap();
    assert_eq!(head(), before + 1);
}

#[test]
fn a_personal_bot_asked_by_another_bot_is_authorized_for_the_roots_author() {
    let f = fixture();
    let mine = f.admitted(20, 10);
    let general = f.general();
    f.version(3, f.jo, 12, mine, 1).unwrap();
    // Mina's Group bot Shared, which the admin may ask.
    let shared = f
        .run(
            1,
            f.owner,
            13,
            Action::RegisterBot {
                name: "Shared".into(),
                key: key(21).public_key(),
                owner: f.owner,
            },
        )
        .unwrap();
    f.right(1, 14, shared, vec![f.admin]).unwrap();
    // The admin asks Shared; Shared, under Mina, asks Jo's personal bot.
    f.mention(2, f.admin, general, 30, shared);
    let raw = Message {
        group: f.group,
        channel: general,
        id: [31; 16],
        member: f.owner,
        author: key(21).public_key(),
        created: 1,
        text: "Asking".into(),
    }
    .signed(&key(21))
    .unwrap();
    let meta = Meta::for_message(&raw, vec![mine], Some(shared))
        .unwrap()
        .signed_with(&key(21))
        .unwrap();
    f.store
        .session(f.group, &key(21))
        .unwrap()
        .send_reply(
            &raw,
            &meta,
            Extra::default(),
            &Reply {
                question: [30; 16],
                ..Reply::default()
            },
            None,
            1,
        )
        .unwrap();
    let denied = |r: spaces_store::Result<spaces_store::Ack>| matches!(r, Err(Policy(Denied)));
    let signed = |a: &AnswerAuthorization| a.signed_with(&key(3)).unwrap();
    // Jo's authorization must name the root's author, the admin: not Mina,
    // whose bot wrote the mention.
    let calling_owner = grant(&f, mine, general, 31, 1);
    assert!(denied(f.answer(
        20,
        mine,
        general,
        40,
        31,
        Some(&signed(&calling_owner)),
        1
    )));
    let mut root_author = grant(&f, mine, general, 31, 1);
    root_author.asker = f.admin;
    f.answer(20, mine, general, 40, 31, Some(&signed(&root_author)), 1)
        .unwrap();
}
