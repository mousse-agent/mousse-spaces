//! Devices in the confirmed log: who may add or remove one, and what the
//! fold keeps. Every refusal sits next to the allowed case it differs from.

use groups_log::entry::{Change, Entry};
use groups_log::fold::AccessState;
use groups_log::{DeviceId, Error, Stay};
use mousse_net_core::identity::SoftwareKey;

const G: [u8; 16] = [9; 16];
const ANA: Stay = [1; 16];
const PRIYA: Stay = [2; 16];
const SERVER: DeviceId = [60; 32];

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

fn id(n: u8) -> DeviceId {
    key(n).public_key().fingerprint()
}

fn apply(state: &AccessState, by: u8, op: u8, change: Change) -> Result<AccessState, Error> {
    let entry = Entry::sign(&key(by), G, [op; 16], state.seen(), change);
    // Every entry also crosses the wire: what is read back must be the same.
    assert_eq!(Entry::decode(&entry.encode()).as_ref(), Ok(&entry));
    state.apply(&entry)
}

fn device(stay: Stay, n: u8, present: bool) -> Change {
    Change::Device {
        stay,
        device: id(n),
        present,
    }
}

/// Ana (owner, device 1) and Priya with device 2.
fn start() -> AccessState {
    let s = AccessState::genesis(G, &key(1).public_key(), ANA, SERVER);
    let s = apply(
        &s,
        1,
        1,
        Change::Member {
            stay: PRIYA,
            present: true,
        },
    )
    .unwrap();
    apply(&s, 1, 2, device(PRIYA, 2, true)).unwrap()
}

#[test]
fn the_owners_creating_device_is_their_first() {
    let s = AccessState::genesis(G, &key(1).public_key(), ANA, SERVER);
    assert!(s.device_present(&ANA, &id(1)));
    assert!(!s.device_present(&ANA, &id(2)));
}

#[test]
fn a_member_adds_and_removes_their_own_devices() {
    let s = start();
    // Priya's confirmed device adds her new one, then removes it.
    let s = apply(&s, 2, 3, device(PRIYA, 3, true)).unwrap();
    assert!(s.device_present(&PRIYA, &id(3)));
    let s = apply(&s, 2, 4, device(PRIYA, 3, false)).unwrap();
    assert!(!s.device_present(&PRIYA, &id(3)));
    // A device revokes itself.
    let s = apply(&s, 2, 5, device(PRIYA, 2, false)).unwrap();
    assert!(!s.device_present(&PRIYA, &id(2)));
}

#[test]
fn nobody_else_touches_a_members_devices() {
    let s = start();
    // An unconfirmed device, even one Priya holds, can't sign for her.
    assert_eq!(
        apply(&s, 4, 3, device(PRIYA, 4, true)),
        Err(Error::NotAllowed)
    );
    // Priya's device can't sign for Ana.
    assert_eq!(
        apply(&s, 2, 3, device(ANA, 3, true)),
        Err(Error::NotAllowed)
    );
    assert_eq!(
        apply(&s, 2, 3, device(ANA, 1, false)),
        Err(Error::NotAllowed)
    );
    // The owner can, for anyone.
    assert!(apply(&s, 1, 3, device(PRIYA, 3, true)).is_ok());
}

#[test]
fn an_admin_manages_devices_and_loses_admin_with_its_device() {
    let s = start();
    let s = apply(
        &s,
        1,
        3,
        Change::Admin {
            device: id(2),
            present: true,
        },
    )
    .unwrap();
    // Priya's device is an admin: it adds a device to Ana.
    let s = apply(&s, 2, 4, device(ANA, 5, true)).unwrap();
    assert!(s.device_present(&ANA, &id(5)));
    // Revoked, it administers nothing any more.
    let s = apply(&s, 1, 5, device(PRIYA, 2, false)).unwrap();
    assert!(!s.admins.contains(&id(2)));
    assert_eq!(
        apply(&s, 2, 6, device(ANA, 6, true)),
        Err(Error::NotAllowed)
    );
}

#[test]
fn devices_belong_to_present_members_once() {
    let s = start();
    // Not twice, not for two members, not for someone who isn't a member.
    assert_eq!(
        apply(&s, 1, 3, device(PRIYA, 2, true)),
        Err(Error::StaleVersion)
    );
    assert_eq!(apply(&s, 1, 3, device(ANA, 2, true)), Err(Error::Invalid));
    assert_eq!(
        apply(&s, 1, 3, device([7; 16], 3, true)),
        Err(Error::Invalid)
    );
    // Nor removed when it isn't there.
    assert_eq!(
        apply(&s, 1, 3, device(PRIYA, 3, false)),
        Err(Error::StaleVersion)
    );
    // The owner's device is never removed here.
    assert_eq!(
        apply(&s, 1, 3, device(ANA, 1, false)),
        Err(Error::NotAllowed)
    );
}

#[test]
fn leaving_ends_every_device() {
    let s = start();
    let s = apply(
        &s,
        1,
        3,
        Change::Member {
            stay: PRIYA,
            present: false,
        },
    )
    .unwrap();
    assert!(!s.device_present(&PRIYA, &id(2)));
    // Coming back brings no device with it.
    let s = apply(
        &s,
        1,
        4,
        Change::Member {
            stay: PRIYA,
            present: true,
        },
    )
    .unwrap();
    assert!(!s.device_present(&PRIYA, &id(2)));
}

#[test]
fn a_device_change_decodes_strictly() {
    use mousse_net_core::cbor::{decode, encode, Value};
    let s = start();
    let entry = Entry::sign(&key(1), G, [3; 16], s.seen(), device(PRIYA, 3, true));
    let Value::Map(mut map) = decode(&entry.encode()).unwrap() else {
        panic!("not a map")
    };
    // Field 5 is the change: give it an extra key.
    let (_, Value::Map(change)) = &mut map[4] else {
        panic!("no change")
    };
    change.push((9, Value::Uint(0)));
    assert_eq!(
        Entry::decode(&encode(&Value::Map(map))),
        Err(Error::Invalid)
    );
}
