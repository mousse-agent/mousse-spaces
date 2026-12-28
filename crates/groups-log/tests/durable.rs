//! The SQLite keeper: answers only after a commit, recovers lost answers
//! after a restart, lets one of two writers win at a head, and a copy
//! restored behind what a device saw is not trusted. With a SQLite witness
//! (W1), nothing commits before the witness durably holds it, and a keeper or
//! witness that comes back behind the other holds until it catches up.

use groups_log::durable::{SqliteKeeper, SqliteWitness};
use groups_log::entry::{Change, Entry};
use groups_log::fold::{fold, AccessState};
use groups_log::gate::{authorize_send, fresh, Check, Witness};
use groups_log::keeper::{
    HeadProof, Keeper, KeeperError, MemoryKeeper, Receipt, SendIntent, SendReceipt,
};
use groups_log::witness::{MemoryWitness, Witness as _};
use groups_log::{Error, Stay};
use mousse_net_core::identity::{PublicKey, SoftwareKey};
use std::cell::Cell;
use std::path::Path;
use std::rc::Rc;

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

fn open_witness(path: &Path) -> SqliteWitness {
    SqliteWitness::open(
        path,
        key(97),
        &key(99).public_key(),
        &key(1).public_key(),
        G,
        ANA,
        SERVER,
    )
    .unwrap()
}

/// A SQLite witness that can be stopped, or made to fail the keeper right
/// after it acknowledged, and that records what the keeper's file held at
/// the moment it acknowledged.
struct Probe {
    witness: SqliteWitness,
    down: Rc<Cell<bool>>,
    /// Fail the keeper after the witness's ack, as a crash before its commit.
    crash: Rc<Cell<bool>>,
    /// A second handle on the keeper's file: it sees only committed entries.
    keeper_file: Option<SqliteKeeper>,
    committed_at_ack: Rc<Cell<Option<usize>>>,
}

impl Probe {
    fn new(path: &Path) -> Self {
        Self {
            witness: open_witness(path),
            down: Rc::default(),
            crash: Rc::default(),
            keeper_file: None,
            committed_at_ack: Rc::default(),
        }
    }
}

impl groups_log::witness::Witness for Probe {
    fn acknowledge(&mut self, entry: &Entry, receipt: &Receipt) -> Result<(), KeeperError> {
        if self.down.get() {
            return Err(KeeperError::Unavailable);
        }
        self.witness.acknowledge(entry, receipt)?;
        if let Some(k) = &self.keeper_file {
            self.committed_at_ack.set(Some(k.since(0).unwrap().len()));
        }
        if self.crash.get() {
            return Err(KeeperError::Unavailable);
        }
        Ok(())
    }
    fn acknowledge_send(&mut self, receipt: &SendReceipt) -> Result<(), KeeperError> {
        if self.down.get() {
            return Err(KeeperError::Unavailable);
        }
        self.witness.acknowledge_send(receipt)
    }
    fn head(&self, nonce: [u8; 32]) -> Result<HeadProof, KeeperError> {
        self.witness.head(nonce)
    }
    fn public_key(&self) -> PublicKey {
        self.witness.public_key()
    }
    fn since(&self, position: u64) -> Result<Vec<(Entry, Receipt)>, KeeperError> {
        self.witness.since(position)
    }
}

#[test]
fn the_witness_holds_an_entry_durably_before_the_keeper_commits_it() {
    let dir = tempfile::tempdir().unwrap();
    let kpath = dir.path().join("keeper.sqlite");
    let wpath = dir.path().join("witness.sqlite");
    let mut probe = Probe::new(&wpath);
    probe.keeper_file = Some(open(&kpath));
    let at_ack = probe.committed_at_ack.clone();
    let mut k = open(&kpath).with_witness(Box::new(probe));
    let e = member(&k, 1, PRIYA, true);
    let receipt = k.append(&e, 1).unwrap();
    // When the witness answered, the keeper had committed nothing yet.
    assert_eq!(at_ack.get(), Some(0));
    assert_eq!(k.since(0).unwrap().len(), 1);
    // The witness's copy is on disk: a new handle holds the same entry.
    let w = open_witness(&wpath);
    assert_eq!(w.since(0), Ok(vec![(e, receipt)]));
    assert_eq!(w.state().head, state(&k).head);
}

#[test]
fn with_the_witness_down_nothing_is_committed() {
    let dir = tempfile::tempdir().unwrap();
    let kpath = dir.path().join("keeper.sqlite");
    let wpath = dir.path().join("witness.sqlite");
    let probe = Probe::new(&wpath);
    let down = probe.down.clone();
    down.set(true);
    let mut k = open(&kpath).with_witness(Box::new(probe));
    let e = member(&k, 1, PRIYA, true);
    assert_eq!(k.append(&e, 1), Err(KeeperError::Unavailable));
    assert_eq!(k.receipt(&e.op), Ok(None));
    drop(k);
    // Neither file holds it, also after a restart.
    assert!(open(&kpath).since(0).unwrap().is_empty());
    assert_eq!(open_witness(&wpath).state().position, 0);
    // Once the witness answers, the same entry is confirmed at position 1.
    let mut k = open(&kpath).with_witness(Box::new(Probe::new(&wpath)));
    assert_eq!(k.append(&e, 1).unwrap().position, 1);
}

#[test]
fn a_keeper_restarted_after_the_witness_ack_but_before_its_commit_recovers_from_the_witness() {
    let dir = tempfile::tempdir().unwrap();
    let kpath = dir.path().join("keeper.sqlite");
    let wpath = dir.path().join("witness.sqlite");
    let probe = Probe::new(&wpath);
    probe.crash.set(true);
    let mut k = open(&kpath).with_witness(Box::new(probe));
    let lost = member(&k, 1, PRIYA, true);
    assert!(k.append(&lost, 1).is_err());
    drop(k);
    // The keeper restarts without the entry; the witness holds it.
    let mut k = open(&kpath).with_witness(Box::new(Probe::new(&wpath)));
    assert!(k.since(0).unwrap().is_empty());
    assert_eq!(open_witness(&wpath).state().position, 1);
    // Its next entry, made on its old head, is refused and not committed.
    let next = member(&k, 2, KIM, true);
    assert_eq!(k.append(&next, 1), Err(KeeperError::RolledBack));
    // A retry of the lost op: the witness already holds exactly this entry
    // under this receipt, so it acknowledges again and the keeper commits
    // it, with the receipt it signed before the crash.
    let held = open_witness(&wpath).since(0).unwrap();
    assert_eq!(k.append(&lost, 1), Ok(held[0].1.clone()));
    assert_eq!(k.since(0).unwrap(), held);
    // Catching up from the witness then has nothing more to take, and the
    // lost answer is found by its op.
    k.catch_up_from(&open_witness(&wpath)).unwrap();
    assert_eq!(k.receipt(&lost.op), Ok(Some(held[0].1.clone())));
    assert_eq!(k.append(&lost, 1), Ok(held[0].1.clone()));
    let next = member(&k, 2, KIM, true);
    assert_eq!(k.append(&next, 1).unwrap().position, 2);
    // The catch-up was committed: a restart keeps it.
    drop(k);
    assert_eq!(state(&open(&kpath)).position, 2);
    assert_eq!(open_witness(&wpath).state().position, 2);
}

#[test]
fn a_witness_restored_from_an_older_file_holds_and_is_caught_by_a_device() {
    let dir = tempfile::tempdir().unwrap();
    let kpath = dir.path().join("keeper.sqlite");
    let wpath = dir.path().join("witness.sqlite");
    let old = dir.path().join("witness-old.sqlite");
    let mut k = open(&kpath).with_witness(Box::new(Probe::new(&wpath)));
    let e = member(&k, 1, PRIYA, true);
    k.append(&e, 1).unwrap();
    drop(k);
    std::fs::copy(&wpath, &old).unwrap();
    let mut k = open(&kpath).with_witness(Box::new(Probe::new(&wpath)));
    let e = member(&k, 2, KIM, true);
    k.append(&e, 1).unwrap();
    let mut seen = Witness::default();
    seen.saw(state(&k).position);
    drop(k);
    // The witness comes back from the older copy, with genuine signatures.
    let mut k = open(&kpath).with_witness(Box::new(Probe::new(&old)));
    // It is behind the keeper: it confirms nothing until it catches up.
    let e = member(&k, 3, [4; 16], true);
    assert_eq!(k.append(&e, 1), Err(KeeperError::Unavailable));
    assert_eq!(state(&k).position, 2);
    // A device that saw position 2 does not take its head proof as current.
    let mut restored = open_witness(&old);
    let s = fold(
        &genesis(),
        &restored.since(0).unwrap(),
        &key(99).public_key(),
    )
    .unwrap();
    let proof = restored.head([5; 32]).unwrap();
    let check = Check {
        proof: &proof,
        nonce: &[5; 32],
        keeper: &restored.public_key(),
        witness: &seen,
    };
    assert_eq!(fresh(&s, &check), Err(Error::Unconfirmed));
    // A genuine receipt for another entry at a position it already holds is
    // divergence (a keeper restored and writing anew): refused.
    let mut other_keeper = MemoryKeeper::new(key(99), genesis());
    let other = Entry::sign(
        &key(1),
        G,
        [9; 16],
        genesis().seen(),
        Change::Member {
            stay: KIM,
            present: true,
        },
    );
    let receipt = other_keeper.append(&other, 1).unwrap();
    assert_eq!(
        restored.acknowledge(&other, &receipt),
        Err(KeeperError::RolledBack)
    );
    assert_eq!(restored.state().position, 1);
    let first = open(&kpath).since(0).unwrap();
    // It catches up from the keeper's confirmed log, then confirms again.
    restored.catch_up(&first[1..]).unwrap();
    drop(restored);
    let e = member(&k, 3, [4; 16], true);
    assert_eq!(k.append(&e, 1).unwrap().position, 3);
}

#[test]
fn a_reopened_witness_keeps_its_head_and_refuses_another_keepers_file() {
    let dir = tempfile::tempdir().unwrap();
    let kpath = dir.path().join("keeper.sqlite");
    let wpath = dir.path().join("witness.sqlite");
    let mut k = open(&kpath).with_witness(Box::new(Probe::new(&wpath)));
    for (op, stay) in [(1, PRIYA), (2, KIM)] {
        let e = member(&k, op, stay, true);
        k.append(&e, 1).unwrap();
    }
    let keeper_proof = k.head([7; 32]).unwrap();
    drop(k);
    let w = open_witness(&wpath);
    let proof = w.head([7; 32]).unwrap();
    proof.verify(&key(97).public_key()).unwrap();
    assert_eq!(
        (proof.position, proof.head, proof.generation),
        (
            keeper_proof.position,
            keeper_proof.head,
            keeper_proof.generation
        )
    );
    drop(w);
    // A witness file bound to one keeper is refused for another.
    assert!(matches!(
        SqliteWitness::open(
            &wpath,
            key(97),
            &key(98).public_key(),
            &key(1).public_key(),
            G,
            ANA,
            SERVER,
        ),
        Err(KeeperError::Refused(Error::Invalid))
    ));
}

/// A send to `readers`, checked at the keeper's current head.
fn intent(
    state: &AccessState,
    proof: &HeadProof,
    nonce: u8,
    content: u8,
    readers: &[Stay],
) -> SendIntent {
    let check = Check {
        proof,
        nonce: &[nonce; 32],
        keeper: &key(99).public_key(),
        witness: &Witness::default(),
    };
    authorize_send(state, &check, [70; 16], [content; 32], readers).unwrap()
}

#[test]
fn with_the_witness_down_a_send_is_not_committed() {
    let dir = tempfile::tempdir().unwrap();
    let kpath = dir.path().join("keeper.sqlite");
    let wpath = dir.path().join("witness.sqlite");
    let probe = Probe::new(&wpath);
    let down = probe.down.clone();
    let mut k = open(&kpath).with_witness(Box::new(probe));
    let e = member(&k, 1, PRIYA, true);
    k.append(&e, 1).unwrap();
    let send = intent(&state(&k), &k.head([1; 32]).unwrap(), 1, 71, &[PRIYA]);
    down.set(true);
    assert_eq!(k.commit_send(&send), Err(KeeperError::Unavailable));
    assert_eq!(k.sent(&send.message), Ok(None));
    drop(k);
    // Neither file holds it, also after a restart.
    assert_eq!(open(&kpath).sent(&send.message), Ok(None));
    assert_eq!(open_witness(&wpath).sent(&send.message), Ok(None));
    // Once the witness answers, the same send is committed and held by both.
    let mut k = open(&kpath).with_witness(Box::new(Probe::new(&wpath)));
    let first = k.commit_send(&send).unwrap();
    assert_eq!(open_witness(&wpath).sent(&send.message), Ok(Some(first)));
}

#[test]
fn the_witness_holds_a_committed_send_after_the_keeper_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let kpath = dir.path().join("keeper.sqlite");
    let wpath = dir.path().join("witness.sqlite");
    let mut k = open(&kpath).with_witness(Box::new(Probe::new(&wpath)));
    let e = member(&k, 1, PRIYA, true);
    k.append(&e, 1).unwrap();
    let send = intent(&state(&k), &k.head([1; 32]).unwrap(), 1, 71, &[PRIYA]);
    let first = k.commit_send(&send).unwrap();
    drop(k);
    let w = open_witness(&wpath);
    assert_eq!(w.sent(&send.message), Ok(Some(first.clone())));
    drop(w);
    // After the restart, the same send is the first receipt, with the witness
    // down: a replay needs no new acknowledgement.
    let probe = Probe::new(&wpath);
    probe.down.set(true);
    let mut k = open(&kpath).with_witness(Box::new(probe));
    assert_eq!(k.commit_send(&send), Ok(first.clone()));
    // Another send under the same message ID conflicts, at both.
    let mut other = send.clone();
    other.content = [72; 32];
    assert_eq!(k.commit_send(&other), Err(KeeperError::Conflict));
    let mut w = open_witness(&wpath);
    assert_eq!(w.acknowledge_send(&first), Ok(()));
    drop(k);
    assert_eq!(open_witness(&wpath).sent(&send.message), Ok(Some(first)));
}

#[test]
fn a_memory_keeper_commits_a_send_only_once_its_witness_holds_it() {
    let mut w = MemoryWitness::new(key(97), key(99).public_key(), genesis());
    let mut k = MemoryKeeper::new(key(99), genesis());
    let e = Entry::sign(
        &key(1),
        G,
        [1; 16],
        genesis().seen(),
        Change::Member {
            stay: PRIYA,
            present: true,
        },
    );
    let receipt = k.append(&e, 1).unwrap();
    w.acknowledge(&e, &receipt).unwrap();
    w.down = true;
    let mut k = MemoryKeeper::new(key(99), genesis()).with_witness(Box::new(w));
    k.catch_up(vec![(e, receipt)]).unwrap();
    let send = intent(k.state(), &k.head([1; 32]).unwrap(), 1, 71, &[PRIYA]);
    assert_eq!(k.commit_send(&send), Err(KeeperError::Unavailable));
    assert_eq!(k.sent(&send.message), Ok(None));
}
