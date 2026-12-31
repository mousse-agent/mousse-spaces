use rusqlite::{params, Connection};
use spaces_core::{
    wire::{Action, Challenge, Frame, Login, Mutation, Pending, PendingState, Proof},
    Command,
    Error::Denied,
    Id,
};
use spaces_store::{Error::Policy, Lookup, Service, SoftwareKey};
use std::path::Path;

#[path = "enrollment/limits.rs"]
mod limits;
#[path = "enrollment/live.rs"]
mod live;
#[path = "enrollment/retirement.rs"]
mod retirement;

fn key(byte: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[byte; 32]).unwrap()
}

fn proof(group: Id, device: &SoftwareKey, login: Login) -> Proof {
    let challenge = Challenge {
        client: [1; 32],
        nonce: [2; 32],
        expires: 60_000,
    };
    let id = [3; 16];
    let frame = Frame {
        kind: login.request_kind().into(),
        id,
        group: Some(group),
        body: login.body(&challenge, Some(group), id, device),
    };
    Proof::verify(&frame, challenge, 1).unwrap()
}

fn join(group: Id, device: &SoftwareKey, invite: Id) -> Proof {
    proof(
        group,
        device,
        Login::Join {
            invite,
            display: "Jo".into(),
        },
    )
}

fn offline(root: &Path, group: Id) -> Connection {
    Connection::open(
        root.join("spaces")
            .join(hex::encode(group))
            .join("space.sqlite"),
    )
    .unwrap()
}

fn issue(expires: u64) -> Command {
    Command::Issue { expires, now: 1 }
}

fn permissions(channels: bool, invites: bool) -> Command {
    Command::Permissions {
        members_can_add_channels: channels,
        members_can_invite: invites,
    }
}

#[test]
fn legacy_v2_extends_only_on_a_committed_settings_edit() {
    let root = tempfile::tempdir().unwrap();
    let mut service = Service::open(root.path()).unwrap();
    let group = service
        .create(&key(1), [1; 16], "Atlas", "Owner")
        .unwrap()
        .group;
    let owner = service.session(group, &key(1)).unwrap();
    let invite = owner.apply([2; 16], 1, issue(100)).unwrap();
    let pending = service
        .request_join(&join(group, &key(2), invite.id), 2)
        .unwrap();
    owner
        .apply([3; 16], 2, Command::AllowChannelCreation(false))
        .unwrap();
    drop(service);
    let db = offline(root.path(), group);
    db.execute_batch(
        "DROP TRIGGER retire_demoted_invites;
         DROP VIEW live_invites;
         ALTER TABLE invites DROP COLUMN member_issued;
         ALTER TABLE space DROP COLUMN members_can_invite;
         CREATE VIEW live_invites AS
         SELECT i.* FROM invites i JOIN devices d ON d.id=i.issuer
         JOIN members m ON m.id=d.member_id
         WHERE NOT i.closed AND NOT d.revoked AND m.active AND m.role IN ('owner','admin');",
    )
    .unwrap();
    drop(db);

    let service = Service::open(root.path()).unwrap();
    let owner = service.session(group, &key(1)).unwrap();
    let roster = owner.view().unwrap().people.unwrap();
    assert!(!roster.members_can_add_channels && !roster.members_can_invite);
    assert!(matches!(
        owner.apply([4; 16], 2, permissions(true, true)),
        Err(Policy(spaces_core::Error::Stale))
    ));
    drop(service);
    let columns: i64 = offline(root.path(), group)
        .query_row(
            "SELECT count(*) FROM pragma_table_info('space') WHERE name='members_can_invite'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(columns, 0);
    assert!(!retirement::installed(&offline(root.path(), group)));

    let service = Service::open(root.path()).unwrap();
    let owner = service.session(group, &key(1)).unwrap();
    owner.apply([4; 16], 3, permissions(true, true)).unwrap();
    owner
        .apply([5; 16], 4, Command::AllowChannelCreation(false))
        .unwrap();
    drop(service);
    assert!(retirement::installed(&offline(root.path(), group)));
    let service = Service::open(root.path()).unwrap();
    let owner = service.session(group, &key(1)).unwrap();
    let roster = owner.view().unwrap().people.unwrap();
    assert!(!roster.members_can_add_channels && roster.members_can_invite);
    owner.apply([6; 16], 5, permissions(false, false)).unwrap();
    owner.apply([7; 16], 6, approve(&pending, 3)).unwrap();
}

fn approve(p: &Pending, now: u64) -> Command {
    Command::Decide {
        id: p.id,
        applicant: p.applicant,
        expires: p.expires,
        approve: true,
        now,
    }
}

#[test]
fn member_authority_never_inherits_moderator_receipts_or_queue_access() {
    let root = tempfile::tempdir().unwrap();
    let mut service = Service::open(root.path()).unwrap();
    let group = service
        .create(&key(1), [1; 16], "Atlas", "Owner")
        .unwrap()
        .group;
    let owner = service.session(group, &key(1)).unwrap();
    let admit = |n, admin| Command::Admit {
        display: "Guest".into(),
        key: key(n).public_key(),
        admin,
    };
    let member = owner.apply([2; 16], 1, admit(2, false)).unwrap().id;
    let moderator = owner.apply([3; 16], 2, admit(3, true)).unwrap().id;
    let guest = service.session(group, &key(2)).unwrap();
    let admin = service.session(group, &key(3)).unwrap();
    assert!(matches!(
        guest.apply([4; 16], 3, issue(100)),
        Err(Policy(Denied))
    ));
    admin.apply([4; 16], 3, permissions(false, true)).unwrap();
    assert!(matches!(
        guest.apply([5; 16], 4, permissions(true, true)),
        Err(Policy(Denied))
    ));
    let mine = guest.apply([5; 16], 4, issue(100)).unwrap();
    let theirs = admin.apply([6; 16], 5, issue(100)).unwrap();
    let pending = service
        .request_join(&join(group, &key(4), mine.id), 2)
        .unwrap();
    assert!(matches!(guest.pending(2, None, 1), Err(Policy(Denied))));
    assert!(matches!(
        guest.apply([7; 16], 6, approve(&pending, 2)),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        guest.apply([7; 16], 6, Command::Withdraw(theirs.id)),
        Err(Policy(Denied))
    ));
    let withdraw = Command::Withdraw(mine.id);
    let saved = guest.apply([7; 16], 6, withdraw.clone()).unwrap();
    assert_eq!(guest.apply([7; 16], 6, withdraw.clone()).unwrap(), saved);
    assert!(admin.pending(2, None, 1).unwrap().is_empty());
    let next = guest.apply([8; 16], 7, issue(100)).unwrap();
    let revoke_other = Command::Withdraw(next.id);
    admin.apply([9; 16], 8, revoke_other.clone()).unwrap();
    let request = join(group, &key(4), theirs.id);
    let pending = service.request_join(&request, 2).unwrap();
    owner
        .apply(
            [10; 16],
            9,
            Command::SetAdmin {
                member: moderator,
                admin: false,
            },
        )
        .unwrap();
    assert!(matches!(
        admin.apply([4; 16], 3, permissions(false, true)),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        admin.apply([6; 16], 5, issue(100)),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        admin.apply([9; 16], 8, revoke_other),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        service.request_join(&request, 3),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        owner.apply([11; 16], 10, approve(&pending, 3)),
        Err(Policy(Denied))
    ));
    let fresh = admin.apply([11; 16], 10, issue(100)).unwrap();
    assert!(matches!(
        guest.apply([12; 16], 11, Command::Withdraw(fresh.id)),
        Err(Policy(Denied))
    ));
    let pending = service
        .request_join(&join(group, &key(4), fresh.id), 3)
        .unwrap();
    owner.apply([12; 16], 11, approve(&pending, 4)).unwrap();
    assert!(service.session(group, &key(4)).is_ok());
    let last = guest.apply([13; 16], 12, issue(100)).unwrap();
    let lost = join(group, &key(5), last.id);
    service.request_join(&lost, 5).unwrap();
    let (device, revision) = owner.member_device(member).unwrap();
    owner
        .apply([14; 16], revision, Command::RevokeDevice(device))
        .unwrap();
    let has_log: bool = offline(root.path(), group)
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='enrollment_log')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!has_log);
    assert!(matches!(
        service.request_join(&lost, 6),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        guest.apply([7; 16], 6, withdraw),
        Err(Policy(Denied))
    ));
    assert!(matches!(guest.view(), Err(Policy(Denied))));
    assert!(owner.pending(6, None, 16).unwrap().is_empty());
}

fn enrollment_rows(root: &Path, group: Id) -> (i64, i64) {
    offline(root, group)
        .query_row(
            "SELECT (SELECT count(*) FROM invites), (SELECT count(*) FROM pending)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

#[test]
fn permission_receipts_bind_both_flags_and_cannot_restore_member_invites() {
    let root = tempfile::tempdir().unwrap();
    let mut service = Service::open(root.path()).unwrap();
    let owner = key(1);
    let guest = key(2);
    let g = service.create(&owner, [1; 16], "Atlas", "Owner").unwrap();
    let local = service.session(g.group, &owner).unwrap();
    let member = local
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Jo".into(),
                key: guest.public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    let remote = service
        .remote(&proof(g.group, &owner, Login::Open))
        .unwrap();
    let edit = |revision, channels, invites| {
        Mutation {
            op: [3; 16],
            revision: Some(revision),
            action: Action::Permissions {
                members_can_add_channels: channels,
                members_can_invite: invites,
            },
        }
        .signed(&owner, Some(g.group), Some(g.owner), 100)
    };
    let enable = edit(2, true, true);
    assert!(matches!(
        remote.command_status(&enable),
        Err(Policy(Denied))
    ));
    let saved = remote.apply_signed(&enable, 1).unwrap().0;
    assert_eq!(saved.revision, 3);
    for changed in [
        edit(2, false, true),
        edit(2, true, false),
        edit(3, true, true),
    ] {
        assert!(matches!(
            remote.apply_signed(&changed, 2),
            Err(Policy(spaces_core::Error::Conflict))
        ));
    }

    let issue = Mutation {
        op: [4; 16],
        revision: Some(3),
        action: Action::Invite(90),
    }
    .signed(&guest, Some(g.group), Some(member), 100);
    let inviter = service
        .remote(&proof(g.group, &guest, Login::Open))
        .unwrap();
    let receipt = inviter.apply_signed(&issue, 3).unwrap().0;
    let request = join(g.group, &key(3), receipt.id);
    let pending = service.request_join(&request, 4).unwrap();
    local.apply([5; 16], 4, permissions(false, false)).unwrap();
    assert!(matches!(
        inviter.apply_signed(&issue, 5),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        inviter.command_status(&issue),
        Err(Policy(Denied))
    ));
    assert_eq!(remote.apply_signed(&enable, 5).unwrap().0, saved);
    assert_eq!(remote.command_status(&enable).unwrap().0, saved);
    let roster = remote.view().unwrap().people.unwrap();
    assert!(!roster.members_can_invite && !roster.members_can_add_channels);
    // Do not run any intervening cleanup that might mask an incomplete edit.
    local.apply([6; 16], 5, permissions(true, true)).unwrap();
    drop(service);
    assert_eq!(enrollment_rows(root.path(), g.group), (0, 0));
    let service = Service::open(root.path()).unwrap();
    let inviter = service
        .remote(&proof(g.group, &guest, Login::Open))
        .unwrap();
    assert_eq!(inviter.apply_signed(&issue, 6).unwrap().0, receipt);
    assert!(matches!(
        service.request_join(&request, 6),
        Err(Policy(Denied))
    ));
    let local = service.session(g.group, &owner).unwrap();
    assert!(matches!(
        local.apply([7; 16], 6, approve(&pending, 6)),
        Err(Policy(Denied))
    ));
    assert_eq!(local.view().unwrap().revision, 6);
}

// 5,120 open requests and 4,095 denials over 1,024 invites, in ten statements.
fn fill(db: &mut Connection, keep: Id) {
    let tx = db.transaction().unwrap();
    tx.execute_batch(
        "WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<1023)
         INSERT INTO invites(id,issuer,expires)
         SELECT randomblob(16),(SELECT issuer FROM invites LIMIT 1),80 FROM seq;",
    )
    .unwrap();
    for byte in 40..=48 {
        let denied = byte >= 45;
        tx.execute(
            "INSERT INTO pending(id,invite,applicant,display,denied)
             SELECT randomblob(16),id,?1,'Jo',?2 FROM invites WHERE ?3 OR id<>?4",
            params![
                key(byte).public_key().as_bytes().as_slice(),
                denied,
                byte != 48,
                keep
            ],
        )
        .unwrap();
    }
    tx.commit().unwrap();
}

#[test]
fn any_number_of_requests_wait_and_go_with_their_invites() {
    let root = tempfile::tempdir().unwrap();
    let mut service = Service::open(root.path()).unwrap();
    let owner = key(1);
    let g = service.create(&owner, [99; 16], "Atlas", "Owner").unwrap();
    let group = g.group;
    let sign = |n: u8, action| {
        Mutation {
            op: [n; 16],
            revision: Some(u64::from(n)),
            action,
        }
        .signed(&owner, Some(group), Some(g.owner), 500)
    };
    let open = || proof(group, &owner, Login::Open);
    let decision = |n, pending, approve| sign(n, Action::Decide { pending, approve });
    let first = sign(1, Action::Invite(100));
    let issued = service
        .remote(&open())
        .unwrap()
        .apply_signed(&first, 1)
        .unwrap()
        .0;
    let invite = issued.id;
    drop(service);
    fill(&mut offline(root.path(), group), invite);
    // Past the old limits of 4,096 open and 8,192 in all.
    assert_eq!(enrollment_rows(root.path(), group), (1024, 9215));

    let service = Service::open(root.path()).unwrap();
    let remote = service.remote(&open()).unwrap();
    assert_eq!(remote.apply_signed(&first, 2).unwrap().0, issued);
    let next = join(group, &key(10), invite);
    let accepted = service.request_join(&next, 2).unwrap();
    let jo = join(group, &key(2), invite);
    let pending = service.request_join(&jo, 2).unwrap();
    assert_eq!(service.request_join(&jo, 3).unwrap().id, pending.id);
    let deny = decision(2, pending.clone(), false);
    let denied = remote.apply_signed(&deny, 3).unwrap().0;
    assert!(matches!(
        remote.apply_signed(&decision(3, pending, true), 3),
        Err(Policy(Denied))
    ));
    assert_eq!(service.request_join(&next, 3).unwrap().id, accepted.id);
    let second = service
        .request_join(&join(group, &key(3), invite), 3)
        .unwrap();
    remote.apply_signed(&decision(3, second, false), 3).unwrap();
    // 5,121 open and 4,097 denied, and a new key still asks.
    let other = join(group, &key(11), invite);
    let asked = service.request_join(&other, 4).unwrap();
    // An invite nobody issued is still refused.
    let stranger = join(group, &key(12), [9; 16]);
    assert!(matches!(
        service.request_join(&stranger, 4),
        Err(Policy(Denied))
    ));
    drop(service);

    let service = Service::open(root.path()).unwrap();
    let remote = service.remote(&open()).unwrap();
    assert!(matches!(service.request_join(&jo, 5), Err(Policy(Denied))));
    assert_eq!(service.request_join(&next, 5).unwrap().id, accepted.id);
    // The other 1,023 invites expire exactly at 80, and their requests and
    // denials with them.
    remote
        .apply_signed(&sign(4, Action::Invite(120)), 80)
        .unwrap();
    let sibling = service.request_join(&other, 80).unwrap();
    assert_eq!(sibling.id, asked.id);
    let decide = decision(5, accepted, true);
    let approved = remote.apply_signed(&decide, 80).unwrap().0;
    drop(service);
    // Only the replacement invite survives, even before another cleanup pass.
    assert_eq!(enrollment_rows(root.path(), group), (1, 0));

    let service = Service::open(root.path()).unwrap();
    let remote = service.remote(&open()).unwrap();
    for (raw, receipt) in [(first, issued), (deny, denied), (decide, approved)] {
        assert_eq!(remote.apply_signed(&raw, 101).unwrap().0, receipt);
    }
    assert!(matches!(
        service.request_join(&other, 4),
        Err(Policy(Denied))
    ));
    let again = decision(6, sibling, true);
    assert!(matches!(
        remote.apply_signed(&again, 4),
        Err(Policy(Denied))
    ));
    assert_eq!(remote.view().unwrap().revision, 6);
    assert!(remote.pending(4, None, 16).unwrap().is_empty());
}

#[test]
fn observed_expiry_survives_rejected_requests_restart_and_clock_rollback() {
    let root = tempfile::tempdir().unwrap();
    let mut service = Service::open(root.path()).unwrap();
    let group = service
        .create(&key(1), [1; 16], "Atlas", "Owner")
        .unwrap()
        .group;
    let owner = service.session(group, &key(1)).unwrap();
    let a = owner.apply([2; 16], 1, issue(10)).unwrap();
    let b = owner.apply([3; 16], 2, issue(20)).unwrap();
    let c = owner.apply([4; 16], 3, issue(30)).unwrap();
    let first = join(group, &key(2), a.id);
    let second = join(group, &key(2), b.id);
    let third = join(group, &key(2), c.id);
    let pending = service.request_join(&second, 2).unwrap();
    service.request_join(&third, 2).unwrap();
    assert!(matches!(
        service.request_join(&first, 10),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        service.request_join(&first, 9),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        owner.apply([5; 16], 4, approve(&pending, 20)),
        Err(Policy(Denied))
    ));
    drop(service);

    let service = Service::open(root.path()).unwrap();
    let owner = service.session(group, &key(1)).unwrap();
    assert!(matches!(
        owner.apply([5; 16], 4, approve(&pending, 19)),
        Err(Policy(Denied))
    ));
    assert_eq!(owner.apply([3; 16], 2, issue(20)).unwrap(), b);
    assert!(matches!(
        service.request_join(&second, 2),
        Err(Policy(Denied))
    ));
    assert_eq!(owner.pending(29, None, 16).unwrap().len(), 1);
    assert!(owner.pending(30, None, 16).unwrap().is_empty());
    assert!(matches!(
        service.request_join(&third, 2),
        Err(Policy(Denied))
    ));
    assert_eq!(owner.view().unwrap().revision, 4);
}

#[test]
fn issuer_authority_loss_and_withdrawal_retire_applications_permanently() {
    let root = tempfile::tempdir().unwrap();
    let mut service = Service::open(root.path()).unwrap();
    let group = service
        .create(&key(1), [1; 16], "Atlas", "Owner")
        .unwrap()
        .group;
    let owner = service.session(group, &key(1)).unwrap();
    let member = owner
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Moderator".into(),
                key: key(2).public_key(),
                admin: true,
            },
        )
        .unwrap()
        .id;
    let admin = service.session(group, &key(2)).unwrap();
    let a = admin.apply([3; 16], 2, issue(100)).unwrap();
    let first = join(group, &key(3), a.id);
    let pending = service.request_join(&first, 2).unwrap();
    owner
        .apply(
            [4; 16],
            3,
            Command::SetAdmin {
                member,
                admin: false,
            },
        )
        .unwrap();
    assert!(matches!(
        admin.apply([3; 16], 2, issue(100)),
        Err(Policy(Denied))
    ));
    owner
        .apply(
            [5; 16],
            4,
            Command::SetAdmin {
                member,
                admin: true,
            },
        )
        .unwrap();
    assert_eq!(admin.apply([3; 16], 2, issue(100)).unwrap(), a);
    assert!(matches!(
        service.request_join(&first, 2),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        owner.apply([6; 16], 5, approve(&pending, 2)),
        Err(Policy(Denied))
    ));

    let b = admin.apply([7; 16], 5, issue(100)).unwrap();
    let second = join(group, &key(3), b.id);
    service.request_join(&second, 2).unwrap();
    let withdrawal = Command::Withdraw(b.id);
    let receipt = owner.apply([8; 16], 6, withdrawal.clone()).unwrap();
    assert_eq!(owner.apply([8; 16], 6, withdrawal).unwrap(), receipt);
    assert!(matches!(
        service.request_join(&second, 2),
        Err(Policy(Denied))
    ));
    let c = admin.apply([9; 16], 7, issue(100)).unwrap();
    let third = join(group, &key(3), c.id);
    service.request_join(&third, 2).unwrap();
    let (device, revision) = owner.member_device(member).unwrap();
    owner
        .apply([10; 16], revision, Command::RevokeBound { member, device })
        .unwrap();
    assert!(matches!(
        admin.apply([9; 16], 7, issue(100)),
        Err(Policy(Denied))
    ));
    drop(service);
    assert_eq!(enrollment_rows(root.path(), group), (0, 0));
}

#[test]
fn receipt_lookup_checks_authority_without_executing_an_expired_command() {
    let root = tempfile::tempdir().unwrap();
    let mut service = Service::open(root.path()).unwrap();
    let group = service
        .create(&key(1), [1; 16], "Atlas", "Owner")
        .unwrap()
        .group;
    let owner = service.session(group, &key(1)).unwrap();
    let admin = key(2);
    let member = owner
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Admin".into(),
                key: admin.public_key(),
                admin: true,
            },
        )
        .unwrap()
        .id;
    let remote = service.remote(&proof(group, &admin, Login::Open)).unwrap();
    let signed = Mutation {
        op: [3; 16],
        revision: Some(2),
        action: Action::Invite(100),
    }
    .signed(&admin, Some(group), Some(member), 10);
    assert!(matches!(
        remote.command_status(&signed),
        Err(Policy(Denied))
    ));
    assert_eq!(remote.view().unwrap().revision, 2);
    let receipt = remote.apply_signed(&signed, 9).unwrap().0;
    assert!(matches!(
        remote.apply_signed(&signed, 10),
        Err(Policy(Denied))
    ));
    assert_eq!(remote.command_status(&signed).unwrap().0, receipt);
    owner
        .apply(
            [4; 16],
            3,
            Command::SetAdmin {
                member,
                admin: false,
            },
        )
        .unwrap();
    assert!(matches!(
        remote.command_status(&signed),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        remote.apply_signed(&signed, 9),
        Err(Policy(Denied))
    ));
}

#[test]
fn pending_status_requires_the_exact_live_binding_after_restart() {
    let root = tempfile::tempdir().unwrap();
    let mut service = Service::open(root.path()).unwrap();
    let group = service
        .create(&key(1), [1; 16], "Atlas", "Owner")
        .unwrap()
        .group;
    let owner = service.session(group, &key(1)).unwrap();
    let applicant = key(2);
    let status = |id| proof(group, &applicant, Login::PendingStatus(id));
    let a = owner.apply([2; 16], 1, issue(10)).unwrap();
    let early = service
        .request_join(&join(group, &applicant, a.id), 2)
        .unwrap();
    assert!(matches!(
        service.pending_request(&status(early.id), 10),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        service.pending_request(&status(early.id), 2),
        Err(Policy(Denied))
    ));
    let b = owner.apply([3; 16], 2, issue(30)).unwrap();
    let current = service
        .request_join(&join(group, &applicant, b.id), 12)
        .unwrap();
    let member = owner.apply([4; 16], 3, approve(&current, 13)).unwrap().id;
    drop(service);

    let service = Service::open(root.path()).unwrap();
    let owner = service.session(group, &key(1)).unwrap();
    assert_eq!(
        service.pending_request(&status(current.id), 31).unwrap(),
        PendingState::Approved
    );
    assert!(matches!(
        service.pending_request(&status(early.id), 31),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        service.remote(&status(current.id)),
        Err(Policy(Denied))
    ));
    let (device, revision) = owner.member_device(member).unwrap();
    owner
        .apply([5; 16], revision, Command::RevokeDevice(device))
        .unwrap();
    assert!(matches!(
        service.pending_request(&status(current.id), 32),
        Err(Policy(Denied))
    ));
}

#[test]
fn version_one_rejects_open_and_join_before_querying_enrollment_tables() {
    let root = tempfile::tempdir().unwrap();
    let mut service = Service::open(root.path()).unwrap();
    let group = service
        .create(&key(1), [1; 16], "Atlas", "Owner")
        .unwrap()
        .group;
    drop(service);
    let db = offline(root.path(), group);
    db.execute_batch(
        "DROP TRIGGER retire_demoted_invites;
         DROP VIEW live_invites;
         DROP TABLE pending;
         DROP TABLE invites;
         DROP TABLE message_changes;
         DROP TABLE member_pictures;
         DROP TABLE message_contexts;
         DROP TABLE message_questions;
         DROP TABLE mentions;
         DROP TABLE channel_clock;
         DROP TABLE channel_runs;
         DROP TABLE mention_runs;
         DROP TABLE read_places;
         DROP TABLE messages;
         ALTER TABLE space DROP COLUMN members_can_invite;
         PRAGMA user_version=1;",
    )
    .unwrap();
    drop(db);

    let service = Service::open(root.path()).unwrap();
    let local = service.session(group, &key(1)).unwrap();
    assert!(matches!(service.usage(group), Err(Policy(Denied))));
    assert!(matches!(
        service.set_limits(
            group,
            spaces_store::GroupLimits {
                version: 1,
                max_people: 2,
                max_bytes: 1000,
                read_only: false,
            }
        ),
        Err(Policy(Denied))
    ));
    assert!(!local.view().unwrap().people.unwrap().members_can_invite);
    assert!(matches!(
        local.apply([2; 16], 1, permissions(true, true)),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        service.remote(&proof(group, &key(1), Login::Open)),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        service.request_join(&join(group, &key(2), [5; 16]), 1),
        Err(Policy(Denied))
    ));
    assert_eq!(
        service
            .session(group, &key(1))
            .unwrap()
            .view()
            .unwrap()
            .revision,
        1
    );
}

#[test]
fn an_applicant_finds_only_its_own_request_for_one_invitation() {
    let root = tempfile::tempdir().unwrap();
    let mut service = Service::open(root.path()).unwrap();
    let group = service
        .create(&key(1), [1; 16], "Atlas", "Owner")
        .unwrap()
        .group;
    let owner = service.session(group, &key(1)).unwrap();
    let a = owner.apply([2; 16], 1, issue(30)).unwrap();
    let b = owner.apply([3; 16], 2, issue(30)).unwrap();
    let applicant = key(2);
    let find = |k: &SoftwareKey, invite| proof(group, k, Login::PendingFind(invite));
    assert_eq!(
        service.find_pending(&find(&applicant, a.id), 2).unwrap(),
        Lookup::None
    );
    let pending = service
        .request_join(&join(group, &applicant, a.id), 2)
        .unwrap();
    assert_eq!(
        service.find_pending(&find(&applicant, a.id), 3).unwrap(),
        Lookup::Request(pending.id, PendingState::Pending, Some(pending.expires))
    );
    // Another key or another invitation sees nothing.
    for wrong in [find(&key(3), a.id), find(&applicant, b.id)] {
        assert_eq!(service.find_pending(&wrong, 3).unwrap(), Lookup::None);
    }
    // Other logins cannot use it.
    assert!(service
        .find_pending(&join(group, &applicant, a.id), 3)
        .is_err());
    let member = owner.apply([4; 16], 3, approve(&pending, 4)).unwrap().id;
    assert!(member != [0; 16]);
    assert_eq!(
        service.find_pending(&find(&applicant, a.id), 5).unwrap(),
        Lookup::Request(pending.id, PendingState::Approved, None)
    );
    // The approval is scoped to the invitation it used.
    assert_eq!(
        service.find_pending(&find(&applicant, b.id), 5).unwrap(),
        Lookup::None
    );

    // A withdrawn request is found as closed.
    let other = key(5);
    let second = service.request_join(&join(group, &other, b.id), 6).unwrap();
    service
        .pending_request(&proof(group, &other, Login::PendingCancel(second.id)), 7)
        .unwrap();
    assert_eq!(
        service.find_pending(&find(&other, b.id), 8).unwrap(),
        Lookup::Request(second.id, PendingState::Closed, None)
    );
}

#[test]
fn a_lookup_never_reveals_whether_a_group_exists() {
    let root = tempfile::tempdir().unwrap();
    let mut service = Service::open(root.path()).unwrap();
    let group = service
        .create(&key(1), [1; 16], "Atlas", "Owner")
        .unwrap()
        .group;
    let stranger = key(7);
    for g in [group, [0x5a; 16]] {
        let find = proof(g, &stranger, Login::PendingFind([3; 16]));
        assert_eq!(service.find_pending(&find, 2).unwrap(), Lookup::None);
    }
}

#[test]
fn an_approval_from_before_invitation_tracking_is_not_final() {
    let root = tempfile::tempdir().unwrap();
    let mut service = Service::open(root.path()).unwrap();
    let group = service
        .create(&key(1), [1; 16], "Atlas", "Owner")
        .unwrap()
        .group;
    let owner = service.session(group, &key(1)).unwrap();
    let a = owner.apply([2; 16], 1, issue(30)).unwrap();
    let applicant = key(2);
    let pending = service
        .request_join(&join(group, &applicant, a.id), 2)
        .unwrap();
    owner.apply([4; 16], 2, approve(&pending, 3)).unwrap();
    drop(service);
    // A store that approved this key before it recorded invitations.
    offline(root.path(), group)
        .execute_batch("DROP TABLE approved_invites")
        .unwrap();
    let service = Service::open(root.path()).unwrap();
    let find = proof(group, &applicant, Login::PendingFind(a.id));
    assert_eq!(service.find_pending(&find, 4).unwrap(), Lookup::Unknown);
    // A key that never joined still gets an explicit none.
    let stranger = proof(group, &key(7), Login::PendingFind(a.id));
    assert_eq!(service.find_pending(&stranger, 4).unwrap(), Lookup::None);
}
