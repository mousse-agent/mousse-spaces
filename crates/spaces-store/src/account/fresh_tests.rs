//! F3 refresh: the order rule, the pinned chain and the account (§4).
use super::testing::{Double, TestList};
use super::tests::*;
use super::*;

fn policy(e: Error) -> spaces_core::Error {
    match e {
        Error::Policy(p) => p,
        other => panic!("expected a policy refusal, got {other:?}"),
    }
}

/// The owner's device, registered and fresh under a list at sequence 2.
fn fresh_owner() -> Fixture {
    let f = Fixture::new();
    f.register(&key(1), [10; 16], [7; 16]).unwrap();
    f.refresh(&key(1), &list(2, T0 + 20 * HOUR, &[&key(1)]), T0)
        .unwrap();
    f
}

#[test]
fn a_refresh_keeps_the_list_and_sets_fresh_until_not_after_plus_grace() {
    let f = fresh_owner();
    assert_eq!(
        f.fresh_until(&key(1)),
        Some((T0 + 20 * HOUR + GRACE) as i64)
    );
    assert_eq!(f.count("SELECT list_sequence FROM member_account"), 2);
}

#[test]
fn only_a_registered_device_refreshes() {
    let f = Fixture::new();
    let l = list(1, T0 + HOUR, &[&key(1)]);
    assert_eq!(policy(f.refresh(&key(1), &l, T0).unwrap_err()), Denied);
}

/// F3 and rule 4: an older list, a stale same-order list, an inconsistent
/// list, a list for another account, one not naming the device, one under
/// an unpinned key and an expired list each change nothing.
#[test]
fn refused_lists_change_nothing() {
    let f = fresh_owner();
    let before = (
        f.fresh_until(&key(1)),
        f.count("SELECT list_not_after FROM member_account"),
    );
    let me = [&key(1)];
    let refused = [
        ("older order", list(1, T0 + 23 * HOUR, &me)),
        (
            "same order, earlier not after",
            list(2, T0 + 19 * HOUR, &me),
        ),
        (
            "same order, other members",
            list(2, T0 + 21 * HOUR, &[&key(1), &key(9)]),
        ),
        (
            "another account",
            TestList {
                signer: chain()[0].clone(),
                account: [0xBB; 16],
                epoch: 1,
                sequence: 3,
                not_after: T0 + 22 * HOUR,
                endpoints: vec![(endpoint_of(&key(1)), COMPUTER)],
            }
            .encode(),
        ),
        ("not naming the device", list(3, T0 + 22 * HOUR, &[&key(9)])),
        (
            "named as a phone",
            TestList {
                signer: chain()[0].clone(),
                account: ACCOUNT,
                epoch: 1,
                sequence: 3,
                not_after: T0 + 22 * HOUR,
                endpoints: vec![(endpoint_of(&key(1)), 0)],
            }
            .encode(),
        ),
        (
            "unpinned key",
            TestList {
                signer: b"someone else".to_vec(),
                account: ACCOUNT,
                epoch: 1,
                sequence: 3,
                not_after: T0 + 22 * HOUR,
                endpoints: vec![(endpoint_of(&key(1)), COMPUTER)],
            }
            .encode(),
        ),
        ("past not after", list(3, T0 + HOUR, &me)),
    ];
    for (why, l) in refused {
        let now = T0 + 2 * HOUR;
        assert_eq!(
            policy(f.refresh(&key(1), &l, now).unwrap_err()),
            Denied,
            "{why}"
        );
        let after = (
            f.fresh_until(&key(1)),
            f.count("SELECT list_not_after FROM member_account"),
        );
        assert_eq!(after, before, "{why}");
    }
    // A new chain (key_changed) is refused too.
    let s = f.session(&key(1));
    let l = list(3, T0 + 22 * HOUR, &me);
    assert!(s
        .refresh_account_device(&Double, &l, &[b"another chain".to_vec()], T0)
        .is_err());
}

#[test]
fn the_same_list_is_a_no_op_and_a_later_not_after_renews() {
    let f = fresh_owner();
    let me = [&key(1)];
    f.refresh(&key(1), &list(2, T0 + 20 * HOUR, &me), T0 + HOUR)
        .unwrap();
    assert_eq!(
        f.fresh_until(&key(1)),
        Some((T0 + 20 * HOUR + GRACE) as i64)
    );
    // Plus re-signs the same members at the same order the next day.
    f.refresh(&key(1), &list(2, T0 + 44 * HOUR, &me), T0 + 21 * HOUR)
        .unwrap();
    assert_eq!(
        f.fresh_until(&key(1)),
        Some((T0 + 44 * HOUR + GRACE) as i64)
    );
}

/// Rule 4, existing access: a list issued 20 hours earlier, still within
/// its lifetime, renews with no freshness envelope (Plus unreachable now).
#[test]
fn rule_4_existing_access_needs_only_a_list_within_its_lifetime() {
    let f = fresh_owner();
    let issued_20h_ago = list(3, T0 + 24 * HOUR, &[&key(1)]);
    f.refresh(&key(1), &issued_20h_ago, T0 + 20 * HOUR).unwrap();
    assert_eq!(
        f.fresh_until(&key(1)),
        Some((T0 + 24 * HOUR + GRACE) as i64)
    );
}

#[test]
fn a_chained_rotation_is_followed() {
    let f = fresh_owner();
    let rotated = vec![chain()[0].clone(), b"generation 2".to_vec()];
    let l = TestList {
        signer: rotated[1].clone(),
        account: ACCOUNT,
        epoch: 1,
        sequence: 3,
        not_after: T0 + 30 * HOUR,
        endpoints: vec![(endpoint_of(&key(1)), COMPUTER)],
    }
    .encode();
    f.session(&key(1))
        .refresh_account_device(&Double, &l, &rotated, T0 + HOUR)
        .unwrap();
    assert_eq!(
        f.fresh_until(&key(1)),
        Some((T0 + 30 * HOUR + GRACE) as i64)
    );
}

/// On a member's first list the server takes the account of the device's
/// signed binding, verifies the list for that account and the binding
/// against the list, and only then pins it; every later list must be for
/// that account. A list for another account, even newer and naming the
/// device, is refused and changes nothing, including the pinned account.
#[test]
fn the_first_list_pins_the_members_account() {
    let f = Fixture::new();
    f.register(&key(1), [10; 16], [7; 16]).unwrap();
    let pinned = |f: &Fixture| -> [u8; 16] {
        f.db()
            .query_row("SELECT account FROM member_account", [], |r| r.get(0))
            .unwrap()
    };
    // The first list names account A: it is pinned.
    f.refresh(&key(1), &list(2, T0 + 20 * HOUR, &[&key(1)]), T0)
        .unwrap();
    assert_eq!(pinned(&f), ACCOUNT);
    let before = (
        f.fresh_until(&key(1)),
        f.count("SELECT list_sequence FROM member_account"),
    );
    let other = TestList {
        signer: chain()[0].clone(),
        account: [0xBB; 16],
        epoch: 2,
        sequence: 1,
        not_after: T0 + 30 * HOUR,
        endpoints: vec![(endpoint_of(&key(1)), COMPUTER)],
    }
    .encode();
    assert_eq!(policy(f.refresh(&key(1), &other, T0).unwrap_err()), Denied);
    assert_eq!(pinned(&f), ACCOUNT);
    assert_eq!(
        (
            f.fresh_until(&key(1)),
            f.count("SELECT list_sequence FROM member_account"),
        ),
        before
    );
    // A binding signed for account A with a first list for account B is
    // refused, and nothing is stored.
    let h = Fixture::new();
    h.register(&key(1), [10; 16], [7; 16]).unwrap();
    assert!(h.account_open(&key(1), &other, T0).is_err());
    assert_eq!(h.count("SELECT count(*) FROM member_account"), 0);
    assert_eq!(h.fresh_until(&key(1)), None);
    assert!(h.service.session(h.group, &key(1)).is_err());
    // A list the pin does not verify never pins anything on first use.
    let g = Fixture::new();
    g.register(&key(1), [10; 16], [7; 16]).unwrap();
    let forged = TestList {
        signer: b"forged".to_vec(),
        account: ACCOUNT,
        epoch: 1,
        sequence: 1,
        not_after: T0 + HOUR,
        endpoints: vec![(endpoint_of(&key(1)), COMPUTER)],
    }
    .encode();
    assert!(g.account_open(&key(1), &forged, T0).is_err());
    assert_eq!(g.count("SELECT count(*) FROM member_account"), 0);
}
