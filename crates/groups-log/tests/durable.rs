//! The SQLite keeper: answers only after a commit, recovers lost answers
//! after a restart, lets one of two writers win at a head, and a copy
//! restored behind what a device saw is not trusted.

use groups_log::durable::SqliteKeeper;
use groups_log::entry::{Change, Entry};
use groups_log::fold::{fold, AccessState};
use groups_log::gate::{authorize_send, fresh, Check, Witness};
use groups_log::keeper::{Keeper, KeeperError};
use groups_log::{Error, Stay};
use mousse_net_core::identity::SoftwareKey;
use std::path::Path;

const G: [u8; 16] = [9; 16];
const ANA: Stay = [1; 16];
const SERVER: [u8; 32] = [60; 32];
const PRIYA: Stay = [2; 16];
const KIM: Stay = [3; 16];

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

fn open(path: &Path) -> SqliteKeeper {
    SqliteKeeper::open(path, key(99), &key(1).public_key(), G, ANA, SERVER).unwrap()
}

fn genesis() -> AccessState {
    AccessState::genesis(G, &key(1).public_key(), ANA, SERVER)
}

fn state(k: &SqliteKeeper) -> AccessState {
    fold(&genesis(), &k.since(0).unwrap(), &k.public_key()).unwrap()
}

fn member(k: &SqliteKeeper, op: u8, stay: Stay, present: bool) -> Entry {
    Entry::sign(
        &key(1),
        G,
        [op; 16],
        state(k).seen(),
        Change::Member { stay, present },
    )
}

#[test]
fn a_restart_keeps_every_receipt_and_a_lost_answer_is_found_by_its_op() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keeper.sqlite");
    let mut k = open(&path);
    let e = member(&k, 1, PRIYA, true);
    let first = k.append(&e, 1).unwrap();
    drop(k);
    // The answer was lost and the keeper restarted.
    let mut k = open(&path);
    assert_eq!(k.receipt(&e.op), Ok(Some(first.clone())));
    assert_eq!(k.append(&e, 1), Ok(first));
    assert_eq!(state(&k).position, 1);
    // A reused op with another change conflicts, also after the restart.
    let other = member(&k, 1, KIM, true);
    assert_eq!(k.append(&other, 1), Err(KeeperError::Conflict));
}

#[test]
fn of_two_handles_appending_at_one_head_one_wins() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keeper.sqlite");
    let mut a = open(&path);
    let mut b = open(&path);
    let from_a = member(&a, 1, PRIYA, true);
    let from_b = member(&b, 2, KIM, true);
    assert_eq!(from_a.seen, from_b.seen);
    a.append(&from_a, 1).unwrap();
    assert!(matches!(
        b.append(&from_b, 1),
        Err(KeeperError::Stale { .. })
    ));
    // b caught up: its head proof is the one a gave, and a fresh entry lands.
    assert_eq!(b.head([1; 32]).unwrap().head, a.head([1; 32]).unwrap().head);
    let again = member(&b, 2, KIM, true);
    b.append(&again, 1).unwrap();
    assert_eq!(state(&a).position, 2);
}

#[test]
fn a_send_committed_by_one_handle_is_ordered_against_a_removal_by_another() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keeper.sqlite");
    let mut a = open(&path);
    let mut b = open(&path);
    let e = member(&a, 1, PRIYA, true);
    a.append(&e, 1).unwrap();
    let e = member(&a, 2, KIM, true);
    a.append(&e, 1).unwrap();
    let s = state(&b);
    let proof = b.head([1; 32]).unwrap();
    let check = Check {
        proof: &proof,
        nonce: &[1; 32],
        keeper: &b.public_key(),
        witness: &Witness::default(),
    };
    let intent = authorize_send(&s, &check, [70; 16], [71; 32], &[PRIYA, KIM]).unwrap();
    // Kim is removed through the other handle while the send uploads.
    let removal = member(&a, 3, KIM, false);
    a.append(&removal, 1).unwrap();
    assert!(matches!(
        b.commit_send(&intent),
        Err(KeeperError::Stale { .. })
    ));
    // The same message, checked again without Kim, is committed once.
    let s = state(&b);
    let proof = b.head([2; 32]).unwrap();
    let check = Check {
        proof: &proof,
        nonce: &[2; 32],
        keeper: &b.public_key(),
        witness: &Witness::default(),
    };
    let intent = authorize_send(&s, &check, [70; 16], [72; 32], &[PRIYA]).unwrap();
    let first = b.commit_send(&intent).unwrap();
    assert_eq!(a.commit_send(&intent), Ok(first.clone()));
    let mut other = intent.clone();
    other.content = [73; 32];
    assert_eq!(a.commit_send(&other), Err(KeeperError::Conflict));
    drop((a, b));
    assert_eq!(open(&path).sent(&intent.message), Ok(Some(first)));
}

#[test]
fn a_keeper_restored_from_an_older_copy_is_caught_by_a_device_witness() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keeper.sqlite");
    let old = dir.path().join("old.sqlite");
    let mut k = open(&path);
    let e = member(&k, 1, PRIYA, true);
    k.append(&e, 1).unwrap();
    drop(k);
    std::fs::copy(&path, &old).unwrap();
    let mut k = open(&path);
    let e = member(&k, 2, KIM, true);
    k.append(&e, 1).unwrap();
    let mut witness = Witness::default();
    witness.saw(state(&k).position);
    drop(k);
    // The keeper comes back from the older copy, with genuine signatures.
    let restored = open(&old);
    let s = state(&restored);
    let proof = restored.head([5; 32]).unwrap();
    let check = Check {
        proof: &proof,
        nonce: &[5; 32],
        keeper: &restored.public_key(),
        witness: &witness,
    };
    assert_eq!(fresh(&s, &check), Err(Error::Unconfirmed));
    // A device that never saw the later change can't tell: this is why the
    // plan needs an independent current copy (base plan 11.3, step 4).
    let blind = Check {
        witness: &Witness::default(),
        ..check
    };
    assert_eq!(fresh(&s, &blind), Ok(()));
}

#[test]
fn a_damaged_or_foreign_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keeper.sqlite");
    let mut k = open(&path);
    let e = member(&k, 1, PRIYA, true);
    k.append(&e, 1).unwrap();
    drop(k);
    // Another Group's keeper can't open this file.
    assert!(matches!(
        SqliteKeeper::open(&path, key(99), &key(1).public_key(), [8; 16], ANA, SERVER),
        Err(KeeperError::Refused(Error::Invalid))
    ));
    // A changed byte in a stored entry stops the keeper from opening.
    let db = rusqlite_free_patch(&path);
    assert!(db);
    assert!(matches!(
        SqliteKeeper::open(&path, key(99), &key(1).public_key(), G, ANA, SERVER),
        Err(KeeperError::Refused(_))
    ));
}

/// Flip one byte of the stored entry without a SQLite dependency in the test:
/// the keeper's own file format is plain SQLite, so find the entry bytes and
/// change them in place.
fn rusqlite_free_patch(path: &Path) -> bool {
    let mut bytes = std::fs::read(path).unwrap();
    // The stay of Priya, as stored inside the encoded entry.
    let needle = [2u8; 16];
    let Some(at) = bytes.windows(16).position(|w| w == needle) else {
        return false;
    };
    bytes[at] ^= 1;
    std::fs::write(path, bytes).unwrap();
    true
}
