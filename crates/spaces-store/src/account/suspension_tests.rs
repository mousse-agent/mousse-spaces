//! F3 suspension and recovery (§4, rules 4 to 6).
use super::testing::Double;
use super::tests::*;
use super::*;
use crate::{clock, SoftwareKey};
use spaces_core::{
    wire::{account::Refresh, Challenge, Frame, Login, Proof},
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

/// The owner's key(1) is an ordinary device; W2 is an account device of the
/// owner, fresh until `T0 + 20 h + grace`.
fn setup() -> (Fixture, SoftwareKey, Id) {
    let f = Fixture::new();
    let w2 = key(2);
    let device = f.add_device(f.owner, &w2);
    f.register(&w2, [11; 16], [7; 16]).unwrap();
    f.refresh(&w2, &list(2, T0 + 20 * HOUR, &[&w2]), T0)
        .unwrap();
    (f, w2, device)
}

const SUSPENDED: u64 = T0 + 20 * HOUR + GRACE;

fn account_open(f: &Fixture, k: &SoftwareKey, list: Vec<u8>, now: u64) -> Result<()> {
    let p = proof(
        f.group,
        k,
        Login::AccountOpen(Refresh {
            list,
            chain: chain(),
            list_digest: None,
        }),
    );
    f.service.account_open(&Double, &p, now).map(|_| ())
}

#[test]
fn past_fresh_until_the_device_is_suspended_and_opens_no_session() {
    let (f, w2, _) = setup();
    clock::set(Some(SUSPENDED - 1));
    assert!(f.service.session(f.group, &w2).is_ok());
    clock::set(Some(SUSPENDED));
    assert!(f.service.session(f.group, &w2).is_err());
    // An ordinary device of the same member is not under F3.
    assert!(f.service.session(f.group, &key(1)).is_ok());
}

/// Existing sessions: a suspended device's next request stops.
#[test]
fn an_open_session_stops_at_suspension() {
    let (f, w2, _) = setup();
    let s = f.session(&w2);
    assert!(s.view().is_ok());
    clock::set(Some(SUSPENDED));
    assert!(s.view().is_err());
}

/// Rule 4: a Plus outage longer than the grace suspends the device; no other
/// path restores it (add-device, a sibling's session, matching attributes);
/// only `Login::AccountOpen` with a fresh list does, with no other device.
#[test]
fn rule_4_only_account_open_recovers_a_suspended_device() {
    let (f, w2, _) = setup();
    clock::set(Some(SUSPENDED + HOUR));
    let now = SUSPENDED + HOUR;
    // Add-device for the same key is refused: the key is bound.
    let p = proof(f.group, &w2, Login::AddDevice { member: f.owner });
    assert!(f.service.request_device(&p, now).is_err());
    // A sibling's session changes nothing for W2.
    assert!(f.session(&key(1)).view().is_ok());
    assert!(f.service.session(f.group, &w2).is_err());
    // A stale list at AccountOpen opens nothing and changes nothing.
    let before = f.fresh_until(&w2);
    assert!(account_open(&f, &w2, list(1, now + HOUR, &[&w2]), now).is_err());
    assert_eq!(f.fresh_until(&w2), before);
    assert!(f.service.session(f.group, &w2).is_err());
    // A fresh list once Plus answers recovers it.
    account_open(&f, &w2, list(3, now + 20 * HOUR, &[&w2]), now).unwrap();
    assert!(f.service.session(f.group, &w2).is_ok());
    assert_eq!(f.fresh_until(&w2), Some((now + 20 * HOUR + GRACE) as i64));
}

#[test]
fn a_revoked_device_cannot_recover_through_account_open() {
    let (f, w2, device) = setup();
    let s = f.session(&key(1));
    let revision = s.view().unwrap().revision;
    s.apply([60; 16], revision, Command::RevokeDevice(device))
        .unwrap();
    assert!(account_open(&f, &w2, list(3, T0 + 30 * HOUR, &[&w2]), T0).is_err());
    assert!(f.service.session(f.group, &w2).is_err());
}

/// After a helper restart with Plus unreachable there is no list: an
/// already-linked device still opens ordinary sessions until `fresh until`
/// and is suspended at `fresh until` as without the restart; an older list
/// after a newer one was accepted changes nothing.
#[test]
fn ordinary_opens_need_no_list_until_fresh_until() {
    let (f, w2, _) = setup();
    clock::set(Some(T0 + 40 * HOUR));
    assert!(f.service.session(f.group, &w2).is_ok());
    let s = f.session(&w2);
    assert!(s
        .refresh_account_device(
            &Double,
            &list(1, T0 + 41 * HOUR, &[&w2]),
            &chain(),
            T0 + 40 * HOUR
        )
        .is_err());
    clock::set(Some(SUSPENDED));
    assert!(f.service.session(f.group, &w2).is_err());
}

/// Rule 6: a device unlinked from the account list and kept away from the
/// member's other devices is suspended within 48 h of its list's issue, never
/// renews with its older list, and is revoked once another device sees it.
#[test]
fn rule_6_an_unlinked_device_loses_access_within_the_bound() {
    let f = Fixture::new();
    let w2 = key(2);
    let w3 = key(3);
    let d3 = f.add_device(f.owner, &w3);
    f.add_device(f.owner, &w2);
    f.register(&w2, [11; 16], [7; 16]).unwrap();
    f.register(&w3, [12; 16], [7; 16]).unwrap();
    // Issued at T0 - 4 h, lifetime 24 h.
    let both = list(2, T0 + 20 * HOUR, &[&w2, &w3]);
    f.refresh(&w2, &both, T0).unwrap();
    f.refresh(&w3, &both, T0).unwrap();
    // W3 is removed from the account; W2 sees the new list.
    f.refresh(&w2, &list(3, T0 + 22 * HOUR, &[&w2]), T0 + HOUR)
        .unwrap();
    assert!(f.refresh(&w3, &both, T0 + 2 * HOUR).is_err());
    clock::set(Some(T0 + 20 * HOUR + GRACE));
    assert!(f.service.session(f.group, &w3).is_err());
    // Once another device acts on the change, W3 is revoked.
    clock::set(Some(T0 + HOUR));
    assert_eq!(
        f.session(&w2).remove_account_device([12; 16]).unwrap(),
        Some(d3)
    );
    assert!(f.revoked(d3));
}

/// Rule 5: add-device still needs the member's own active device to approve;
/// no account state lets a request skip it.
#[test]
fn rule_5_add_device_still_needs_an_approval() {
    let (f, _, _) = setup();
    let newcomer = key(9);
    let p = proof(f.group, &newcomer, Login::AddDevice { member: f.owner });
    f.service.request_device(&p, T0).unwrap();
    assert!(f.service.session(f.group, &newcomer).is_err());
}

/// A suspended device gets no key record of a later private epoch: it is
/// left out of the devices a record must be sealed to, and back in once it
/// recovers.
#[test]
fn a_suspended_device_is_not_sealed_to() {
    let (f, w2, device) = setup();
    let db = f.db();
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS private_seal_keys (
            device BLOB PRIMARY KEY CHECK(length(device)=16),
            member BLOB NOT NULL CHECK(length(member)=16),
            seal_key BLOB NOT NULL,
            proof BLOB NOT NULL
         ) STRICT;",
    )
    .unwrap();
    db.execute(
        "INSERT INTO private_seal_keys VALUES(?,?,x'01',x'02')",
        params![device, f.owner],
    )
    .unwrap();
    drop(db);
    f.service.close(f.group);
    let sealed = |f: &Fixture| {
        f.session(&key(1))
            .private_devices(crate::PrivatePlace::Channel(f.general), &[f.owner])
            .unwrap()
            .iter()
            .any(|d| d.device == w2.public_key())
    };
    assert!(sealed(&f));
    clock::set(Some(SUSPENDED));
    assert!(!sealed(&f));
    account_open(&f, &w2, list(3, SUSPENDED + 20 * HOUR, &[&w2]), SUSPENDED).unwrap();
    assert!(sealed(&f));
}
