//! Revoke statements and the two-phase sign-out on the server (§3, §5).
use super::testing::{binding, fresh_envelope, Double};
use super::tests::*;
use super::*;
use crate::SoftwareKey;
use spaces_core::{
    wire::{
        account::{ticket_hash, Issue, Plan, Redeem, Revocation, RevokeStatement},
        Acceptance, Challenge, Frame, Login, Proof,
    },
    Command,
};

fn proof(group: Id, k: &SoftwareKey, login: Login) -> Proof {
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
        body: login.body(&challenge, Some(group), id, k),
    };
    Proof::verify(&frame, challenge, 1).unwrap()
}

/// A key that is not any device's: the outbox signs its login with it once
/// the device's own key is deleted.
fn ephemeral() -> SoftwareKey {
    key(200)
}

const TAG_R: [u8; 16] = [20; 16];

impl Fixture {
    fn statement(&self, k: &SoftwareKey) -> Vec<u8> {
        let (member, device) = self.device_of(k);
        RevokeStatement {
            group: self.group,
            member,
            device,
        }
        .signed(k)
    }

    fn revoke(
        &self,
        statement: Vec<u8>,
        handoff: bool,
        check: bool,
        plan: Plan,
    ) -> Result<Revoked> {
        let p = proof(
            self.group,
            &ephemeral(),
            Login::RevokeStatement(Revocation {
                statement,
                handoff,
                check,
                plan,
            }),
        );
        self.service.revoke_statement(&p, T0)
    }

    /// A fresh registered account device of the owner.
    fn account_device(&self, k: &SoftwareKey, tag: [u8; 16]) -> Id {
        let device = self.add_device(self.owner, k);
        self.register(k, tag, [7; 16]).unwrap();
        self.refresh(
            k,
            &list(2, T0 + 20 * HOUR, &[&key(1), &key(2), &key(3), &key(50)]),
            T0,
        )
        .unwrap();
        device
    }

    fn issue_for_r(&self, issuer: &SoftwareKey, id: Id) {
        self.session(issuer)
            .issue_device_ticket(
                &Issue {
                    tag: TAG_R,
                    id,
                    hash: ticket_hash(&[id[0]; 32]),
                },
                T0,
            )
            .unwrap();
    }

    /// Everything a check must leave as it was.
    fn state(&self) -> (i64, i64, i64, u64) {
        (
            self.count("SELECT count(*) FROM devices WHERE revoked"),
            self.count("SELECT count(*) FROM device_tickets WHERE state='open'"),
            self.count("SELECT count(*) FROM members WHERE role='owner' AND active"),
            self.session(&key(1)).view().unwrap().revision,
        )
    }

    /// R joins with ticket `id` after the others signed out.
    fn r_joins(&self, id: Id) -> Result<Redemption> {
        let r = key(50);
        let p = proof(
            self.group,
            &r,
            Login::TicketChallenge {
                member: self.owner,
                ticket: id,
            },
        );
        let c = self.service.ticket_challenge(&p, T0)?.challenge;
        let l = list(2, T0 + 20 * HOUR, &[&key(1), &key(2), &key(3), &key(50)]);
        let body = Redeem {
            member: self.owner,
            ticket: id,
            secret: [id[0]; 32],
            list: l.clone(),
            chain: chain(),
            list_digest: None,
            binding: binding(endpoint_of(&r), self.group, r.public_key()),
            fresh: Some(fresh_envelope(&chain()[0], &c, &l, endpoint_of(&r))),
        };
        let p = proof(self.group, &r, Login::DeviceTicket(body));
        self.service.redeem_ticket(&Double, &p, T0)
    }
}

/// Revoke statement: accepted with no session after the device's keys are
/// deleted, again on repeat, and the device's tickets go void.
#[test]
fn a_statement_revokes_without_a_session_and_repeats() {
    let f = Fixture::new();
    f.register(&key(1), [10; 16], [7; 16]).unwrap();
    let w2 = key(2);
    let d2 = f.account_device(&w2, [11; 16]);
    f.issue_for_r(&w2, [30; 16]);
    let statement = f.statement(&w2);
    // The device's key is gone; only the statement and an unrelated key.
    let first = f
        .revoke(statement.clone(), false, false, Plan::None)
        .unwrap();
    assert_eq!(
        first,
        Revoked::Revoked {
            member: f.owner,
            device: d2,
            key: w2.public_key()
        }
    );
    assert!(f.revoked(d2));
    assert!(f.service.session(f.group, &w2).is_err());
    assert_eq!(
        f.count("SELECT count(*) FROM device_tickets WHERE state='open'"),
        0
    );
    assert_eq!(f.revoke(statement, true, false, Plan::None).unwrap(), first);
}

#[test]
fn a_statement_revokes_only_its_own_device() {
    let f = Fixture::new();
    let w2 = key(2);
    let w3 = key(3);
    f.add_device(f.owner, &w2);
    let (_, d3) = {
        f.add_device(f.owner, &w3);
        f.device_of(&w3)
    };
    // Signed by W2, naming W3.
    let forged = RevokeStatement {
        group: f.group,
        member: f.owner,
        device: d3,
    }
    .signed(&w2);
    assert!(f.revoke(forged, false, false, Plan::None).is_err());
    assert!(!f.revoked(d3));
    // Another Group's statement.
    let foreign = RevokeStatement {
        group: [0; 16],
        member: f.owner,
        device: d3,
    }
    .signed(&w3);
    assert!(f.revoke(foreign, false, false, Plan::None).is_err());
    assert!(!f.revoked(d3));
}

/// Refused for the owner's last device, and accepted once another owner
/// device exists.
#[test]
fn the_owners_last_device_needs_another_first() {
    let f = Fixture::new();
    let statement = f.statement(&key(1));
    assert!(f
        .revoke(statement.clone(), false, false, Plan::None)
        .is_err());
    assert_eq!(
        f.revoke(statement.clone(), true, true, Plan::None).unwrap(),
        Revoked::HandoffNeeded(vec![])
    );
    // Without handoff too: the commit would be refused, so it is not ready.
    assert_eq!(
        f.revoke(statement.clone(), false, true, Plan::None)
            .unwrap(),
        Revoked::HandoffNeeded(vec![])
    );
    f.add_device(f.owner, &key(2));
    assert!(matches!(
        f.revoke(statement, true, false, Plan::None).unwrap(),
        Revoked::Revoked { .. }
    ));
}

/// Handoff: refused while the caller holds the only open ticket for a
/// pending tag; accepted once another active device issues one.
#[test]
fn the_handoff_waits_for_another_ticket() {
    let f = Fixture::new();
    f.register(&key(1), [10; 16], [7; 16]).unwrap();
    f.refresh(
        &key(1),
        &list(2, T0 + 20 * HOUR, &[&key(1), &key(2), &key(3), &key(50)]),
        T0,
    )
    .unwrap();
    let w2 = key(2);
    let d2 = f.account_device(&w2, [11; 16]);
    f.issue_for_r(&w2, [30; 16]);
    let before = f.state();
    assert_eq!(
        f.revoke(f.statement(&w2), true, false, Plan::None).unwrap(),
        Revoked::HandoffNeeded(vec![TAG_R])
    );
    assert_eq!(f.state(), before);
    f.issue_for_r(&key(1), [31; 16]);
    assert!(matches!(
        f.revoke(f.statement(&w2), true, false, Plan::None).unwrap(),
        Revoked::Revoked { device, .. } if device == d2
    ));
}

/// Two devices that each hold one of the two open tickets for an offline
/// computer's tag sign out in both orders: exactly one succeeds, and the
/// computer later joins with the other's ticket.
#[test]
fn concurrent_handoffs_strand_no_one_in_either_order() {
    for first_w2 in [true, false] {
        let f = Fixture::new();
        let w2 = key(2);
        let w3 = key(3);
        f.account_device(&w2, [11; 16]);
        f.account_device(&w3, [12; 16]);
        f.issue_for_r(&w2, [30; 16]);
        f.issue_for_r(&w3, [31; 16]);
        let (a, b, left) = if first_w2 {
            (&w2, &w3, [31; 16])
        } else {
            (&w3, &w2, [30; 16])
        };
        assert!(matches!(
            f.revoke(f.statement(a), true, false, Plan::None).unwrap(),
            Revoked::Revoked { .. }
        ));
        assert_eq!(
            f.revoke(f.statement(b), true, false, Plan::None).unwrap(),
            Revoked::HandoffNeeded(vec![TAG_R])
        );
        assert_eq!(f.r_joins(left).unwrap().state, Linked::Active);
    }
}

/// `check: true` never changes server state, for any plan.
#[test]
fn a_check_changes_nothing() {
    let f = Fixture::new();
    let w2 = key(2);
    f.account_device(&w2, [11; 16]);
    f.issue_for_r(&w2, [30; 16]);
    let bob = key(4);
    let bob_member = f.admit(&bob, "Bob");
    let acceptance = Acceptance {
        group: f.group,
        op: [70; 16],
        successor: bob_member,
        revision: f.session(&key(1)).view().unwrap().revision,
        expires: T0 + 60_000,
    }
    .signed(&bob);
    let before = f.state();
    for (k, plan) in [
        (&w2, Plan::None),
        (&key(1), Plan::None),
        (&key(1), Plan::Delete),
        (
            &key(1),
            Plan::Transfer {
                successor: bob_member,
                acceptance: acceptance.clone(),
            },
        ),
    ] {
        let _ = f.revoke(f.statement(k), true, true, plan.clone());
        let _ = f.revoke(f.statement(k), false, true, plan);
        assert_eq!(f.state(), before);
    }
}

/// Sole owner, transfer: the check answers ready with a current acceptance;
/// at commit the transfer runs as its own command, then the revocation
/// succeeds. An expired acceptance is not ready.
#[test]
fn a_sole_owner_transfers_then_revokes() {
    let f = Fixture::new();
    let bob = key(4);
    let bob_member = f.admit(&bob, "Bob");
    let owner = f.session(&key(1));
    let revision = owner.view().unwrap().revision;
    let acceptance = |expires: u64| {
        Acceptance {
            group: f.group,
            op: [70; 16],
            successor: bob_member,
            revision,
            expires,
        }
        .signed(&bob)
    };
    let statement = f.statement(&key(1));
    let transfer = |a: Vec<u8>| Plan::Transfer {
        successor: bob_member,
        acceptance: a,
    };
    assert!(f
        .revoke(statement.clone(), true, true, transfer(acceptance(T0)))
        .is_err());
    assert_eq!(
        f.revoke(
            statement.clone(),
            true,
            true,
            transfer(acceptance(T0 + 60_000))
        )
        .unwrap(),
        Revoked::Ready
    );
    // The plan never runs inside the revocation itself.
    assert!(f
        .revoke(
            statement.clone(),
            true,
            false,
            transfer(acceptance(T0 + 60_000))
        )
        .is_err());
    // A plain revocation is still refused: the owner's last device.
    assert_eq!(
        f.revoke(statement.clone(), true, false, Plan::None)
            .unwrap(),
        Revoked::HandoffNeeded(vec![])
    );
    owner
        .apply(
            [70; 16],
            revision,
            Command::TransferOwner {
                successor: bob_member,
                acceptance: acceptance(T0 + 60_000),
                now: T0,
            },
        )
        .unwrap();
    assert!(matches!(
        f.revoke(statement.clone(), true, false, Plan::None)
            .unwrap(),
        Revoked::Revoked { .. }
    ));
    // A crash and repeat answers revoked again; the transfer ran once.
    assert!(matches!(
        f.revoke(statement, true, false, Plan::None).unwrap(),
        Revoked::Revoked { .. }
    ));
    assert_eq!(
        f.count("SELECT count(*) FROM members WHERE role='owner' AND active"),
        1
    );
}

/// Sole owner, deletion: ready only for the owner; another member's device
/// cannot plan a deletion.
#[test]
fn only_the_owner_plans_a_deletion() {
    let f = Fixture::new();
    assert_eq!(
        f.revoke(f.statement(&key(1)), true, true, Plan::Delete)
            .unwrap(),
        Revoked::Ready
    );
    let bob = key(4);
    f.admit(&bob, "Bob");
    assert!(f
        .revoke(f.statement(&bob), true, true, Plan::Delete)
        .is_err());
}

/// Race: W2's check is ready, W3 signs out first, and W2's commit is refused
/// with nothing changed; once a remaining device issues a ticket, it
/// completes.
#[test]
fn a_sign_out_between_prepare_and_commit_makes_the_other_wait() {
    let f = Fixture::new();
    f.register(&key(1), [10; 16], [7; 16]).unwrap();
    f.refresh(
        &key(1),
        &list(2, T0 + 20 * HOUR, &[&key(1), &key(2), &key(3), &key(50)]),
        T0,
    )
    .unwrap();
    let w2 = key(2);
    let w3 = key(3);
    f.account_device(&w2, [11; 16]);
    f.account_device(&w3, [12; 16]);
    f.issue_for_r(&w2, [30; 16]);
    f.issue_for_r(&w3, [31; 16]);
    assert_eq!(
        f.revoke(f.statement(&w2), true, true, Plan::None).unwrap(),
        Revoked::Ready
    );
    assert_eq!(
        f.revoke(f.statement(&w3), true, true, Plan::None).unwrap(),
        Revoked::Ready
    );
    assert!(matches!(
        f.revoke(f.statement(&w3), true, false, Plan::None).unwrap(),
        Revoked::Revoked { .. }
    ));
    let before = f.state();
    assert_eq!(
        f.revoke(f.statement(&w2), true, false, Plan::None).unwrap(),
        Revoked::HandoffNeeded(vec![TAG_R])
    );
    assert_eq!(f.state(), before);
    f.issue_for_r(&key(1), [32; 16]);
    assert!(matches!(
        f.revoke(f.statement(&w2), true, false, Plan::None).unwrap(),
        Revoked::Revoked { .. }
    ));
    assert_eq!(f.r_joins([32; 16]).unwrap().state, Linked::Active);
}

/// An account device revoked by its statement can never sign again: its
/// mute receipts and tombstones go, and another device keeps its own.
#[test]
fn a_revoked_account_device_forgets_its_mute_operations() {
    let f = Fixture::new();
    f.register(&key(1), [10; 16], [7; 16]).unwrap();
    let w2 = key(2);
    f.account_device(&w2, [11; 16]);
    let db = f.db();
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS mute_receipts (
            actor BLOB NOT NULL, op BLOB NOT NULL, intent BLOB NOT NULL,
            at INTEGER NOT NULL, PRIMARY KEY(actor,op)) STRICT;
         CREATE TABLE IF NOT EXISTS retired_ops (
            actor BLOB NOT NULL, op BLOB NOT NULL, kind TEXT NOT NULL,
            PRIMARY KEY(actor,op)) STRICT;",
    )
    .unwrap();
    for (k, op) in [(&w2, 1u8), (&key(1), 2)] {
        let actor = k.public_key();
        let actor = actor.as_bytes().as_slice();
        db.execute(
            "INSERT INTO mute_receipts VALUES(?,?,zeroblob(32),1)",
            rusqlite::params![actor, [op; 16]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO retired_ops VALUES(?,?,'channel.mute')",
            rusqlite::params![actor, [op + 10; 16]],
        )
        .unwrap();
    }
    drop(db);
    let rows = |k: &SoftwareKey| {
        let actor = k.public_key();
        f.db()
            .query_row(
                "SELECT (SELECT count(*) FROM mute_receipts WHERE actor=?1)
                      + (SELECT count(*) FROM retired_ops WHERE actor=?1)",
                [actor.as_bytes().as_slice()],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
    };
    assert_eq!((rows(&w2), rows(&key(1))), (2, 2));
    f.revoke(f.statement(&w2), false, false, Plan::None)
        .unwrap();
    assert_eq!((rows(&w2), rows(&key(1))), (0, 2));
}
