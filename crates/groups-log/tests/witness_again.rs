//! A witness asked again for what it holds: the same entry and receipt is a
//! lost answer and succeeds; another entry at that position stays a
//! rollback. Both the memory double and the durable witness.

use groups_log::durable::SqliteWitness;
use groups_log::entry::{Change, Entry};
use groups_log::fold::AccessState;
use groups_log::keeper::{Keeper, KeeperError, MemoryKeeper, Receipt};
use groups_log::witness::{MemoryWitness, Witness};
use groups_log::{DeviceId, Stay};
use mousse_net_core::identity::SoftwareKey;

const G: [u8; 16] = [9; 16];
const ANA: Stay = [1; 16];
const PRIYA: Stay = [2; 16];
const SERVER: DeviceId = [60; 32];

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

fn genesis() -> AccessState {
    AccessState::genesis(G, &key(1).public_key(), ANA, SERVER)
}

/// Two keepers confirm two different first entries.
fn two_histories() -> ((Entry, Receipt), (Entry, Receipt)) {
    let mut ours = MemoryKeeper::new(key(99), genesis());
    let mut theirs = MemoryKeeper::new(key(99), genesis());
    let seen = genesis().seen();
    let a = Entry::sign(&key(1), G, [1; 16], seen, member(true));
    let b = Entry::sign(
        &key(1),
        G,
        [2; 16],
        seen,
        Change::Admin {
            device: [5; 32],
            present: true,
        },
    );
    let ra = ours.append(&a, 1).unwrap();
    let rb = theirs.append(&b, 1).unwrap();
    ((a, ra), (b, rb))
}

fn member(present: bool) -> Change {
    Change::Member {
        stay: PRIYA,
        present,
    }
}

fn again(witness: &mut dyn Witness) {
    let ((a, ra), (b, rb)) = two_histories();
    witness.acknowledge(&a, &ra).unwrap();
    // The answer was lost: the same entry and receipt again.
    assert_eq!(witness.acknowledge(&a, &ra), Ok(()));
    assert_eq!(witness.since(0).unwrap().len(), 1);
    // Another entry at the same position: a rollback, nothing stored.
    assert_eq!(witness.acknowledge(&b, &rb), Err(KeeperError::RolledBack));
    // The same entry under another receipt is no repeat either.
    let mut moved = ra.clone();
    moved.generation += 1;
    assert!(witness.acknowledge(&a, &moved).is_err());
    assert_eq!(witness.since(0).unwrap(), vec![(a, ra)]);
}

#[test]
fn the_memory_witness_acknowledges_a_repeat() {
    let mut w = MemoryWitness::new(key(97), key(99).public_key(), genesis());
    again(&mut w);
}

#[test]
fn the_durable_witness_acknowledges_a_repeat_also_after_reopening() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("witness.sqlite");
    let open = || {
        SqliteWitness::open(
            &path,
            key(97),
            &key(99).public_key(),
            &key(1).public_key(),
            G,
            ANA,
            SERVER,
        )
        .unwrap()
    };
    let mut w = open();
    again(&mut w);
    drop(w);
    // Reopened from its file, it still knows what it holds.
    let ((a, ra), (b, rb)) = two_histories();
    let mut w = open();
    assert_eq!(w.acknowledge(&a, &ra), Ok(()));
    assert_eq!(w.acknowledge(&b, &rb), Err(KeeperError::RolledBack));
}
