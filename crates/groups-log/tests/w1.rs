//! W1 and the review's narrow fixes, against in-memory doubles. These prove
//! ordering and refusals in one process; they are not two-machine evidence.

use groups_log::entry::{Change, Entry};
use groups_log::fold::{fold, AccessState};
use groups_log::gate::{Answer, Check, ServerGate, Witness as Seen};
use groups_log::keeper::{Keeper, KeeperError, MemoryKeeper, Receipt};
use groups_log::witness::{MemoryWitness, Witness};
use groups_log::{DeviceId, Error, Stay};
use mousse_net_core::identity::SoftwareKey;

const G: [u8; 16] = [9; 16];
const ANA: Stay = [1; 16];
const PRIYA: Stay = [2; 16];
const KIM: Stay = [3; 16];
const SERVER: DeviceId = [60; 32];

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

fn genesis() -> AccessState {
    AccessState::genesis(G, &key(1).public_key(), ANA, SERVER)
}

fn witness() -> MemoryWitness {
    MemoryWitness::new(key(97), key(99).public_key(), genesis())
}

fn keeper() -> MemoryKeeper {
    MemoryKeeper::new(key(99), genesis())
}

fn member(state: &AccessState, op: u8, stay: Stay, present: bool) -> Entry {
    Entry::sign(
        &key(1),
        G,
        [op; 16],
        state.seen(),
        Change::Member { stay, present },
    )
}

fn add(k: &mut MemoryKeeper, op: u8, stay: Stay) -> Result<Receipt, KeeperError> {
    let e = member(k.state(), op, stay, true);
    let generation = k.state().generation;
    k.append(&e, generation)
}

#[test]
fn nothing_is_confirmed_before_the_witness_holds_it() {
    let mut w = witness();
    w.down = true;
    let mut k = keeper().with_witness(Box::new(w));
    assert_eq!(add(&mut k, 1, PRIYA), Err(KeeperError::Unavailable));
    assert_eq!(k.state().position, 0);
    assert!(k.since(0).unwrap().is_empty());
    // With a witness that answers, the same entry is confirmed at position 1:
    // the refused attempt left nothing behind.
    let e = member(k.state(), 1, PRIYA, true);
    let mut k = keeper().with_witness(Box::new(witness()));
    assert_eq!(k.append(&e, 1).unwrap().position, 1);
}

#[test]
fn a_keeper_that_lost_a_write_the_witness_holds_stops_and_recovers_from_it() {
    // The keeper confirmed two entries and the witness holds both; then the
    // keeper restarts having lost the second (a crash after the witness's ack).
    let mut first = keeper();
    let mut w = witness();
    for (op, stay) in [(1, PRIYA), (2, KIM)] {
        let e = member(first.state(), op, stay, true);
        let receipt = first.append(&e, 1).unwrap();
        w.acknowledge(&e, &receipt).unwrap();
    }
    let lost = first.since(0).unwrap();
    let mut restarted = keeper();
    restarted.catch_up(lost[..1].to_vec()).unwrap();
    let mut k = restarted.with_witness(Box::new(w));
    // Its next entry, made on its old head, is refused: nothing confirmed.
    let e = member(k.state(), 3, [4; 16], true);
    assert_eq!(k.append(&e, 1), Err(KeeperError::RolledBack));
    assert_eq!(k.state().position, 1);
    // It catches up from the witness, then confirms anew.
    let missing = k.witness_mut().unwrap().since(1).unwrap();
    k.catch_up(missing).unwrap();
    assert_eq!(k.state().position, 2);
    let e = member(k.state(), 3, [4; 16], true);
    assert_eq!(k.append(&e, 1).unwrap().position, 3);
}

#[test]
fn a_server_and_keeper_rolled_back_together_before_the_witness_ack_stay_closed() {
    let mut first = keeper();
    let mut w = witness();
    let old = first.state().clone();
    let e = member(first.state(), 1, KIM, true);
    let receipt = first.append(&e, 1).unwrap();
    w.acknowledge(&e, &receipt).unwrap();
    // Both restored from before that entry; the witness kept it.
    let restored = keeper();
    let mut server = ServerGate::new(restored.public_key(), Some(w.public_key()), SERVER, old);
    server.ask([5; 32]);
    let kp = restored.head([5; 32]).unwrap();
    let wp = w.head([5; 32]).unwrap();
    let result = server.start(
        Answer {
            proof: &kp,
            nonce: &[5; 32],
        },
        Some(Answer {
            proof: &wp,
            nonce: &[5; 32],
        }),
    );
    assert_eq!(result, Err(groups_log::gate::Closed::Behind));
    // And the restored keeper can't confirm anything over the witness's head.
    let mut k = restored.with_witness(Box::new(w));
    let e = member(k.state(), 2, PRIYA, true);
    assert_eq!(k.append(&e, 1), Err(KeeperError::RolledBack));
}

#[test]
fn a_lagging_witness_holds_until_it_catches_up() {
    let mut k = keeper();
    add(&mut k, 1, PRIYA).unwrap();
    let confirmed = k.since(0).unwrap();
    // A witness that missed the first entry.
    let mut k = {
        let mut fresh = keeper();
        fresh.catch_up(confirmed.clone()).unwrap();
        fresh.with_witness(Box::new(witness()))
    };
    assert_eq!(add(&mut k, 2, KIM), Err(KeeperError::Unavailable));
    let mut w = witness();
    w.catch_up(&confirmed).unwrap();
    let mut fresh = keeper();
    fresh.catch_up(confirmed).unwrap();
    let mut k = fresh.with_witness(Box::new(w));
    assert_eq!(add(&mut k, 2, KIM).unwrap().position, 2);
}

#[test]
fn a_fenced_writer_cannot_append_or_commit() {
    let mut k = keeper();
    let fence = Entry::sign(
        &key(1),
        G,
        [1; 16],
        k.state().seen(),
        Change::Fence {
            generation: 2,
            writer: [61; 32],
        },
    );
    k.append(&fence, 1).unwrap();
    // The old writer, still at generation 1.
    let e = member(k.state(), 2, PRIYA, true);
    assert_eq!(k.append(&e, 1), Err(KeeperError::Fenced { generation: 2 }));
    // Its own fence's receipt is still readable by op.
    assert_eq!(k.append(&fence, 1).unwrap().position, 1);
    assert_eq!(k.append(&e, 2).unwrap().position, 2);
}

#[test]
fn a_member_whose_removal_is_pending_gets_nothing_before_it_is_confirmed() {
    let mut k = keeper();
    add(&mut k, 1, PRIYA).unwrap();
    add(&mut k, 2, KIM).unwrap();
    let state = fold(&genesis(), &k.since(0).unwrap(), &k.public_key()).unwrap();
    let proof = k.head([1; 32]).unwrap();
    let check = Check {
        proof: &proof,
        nonce: &[1; 32],
        keeper: &k.public_key(),
        witness: &Seen::default(),
    };
    let intent =
        groups_log::gate::authorize_send(&state, &check, [70; 16], [71; 32], &[PRIYA, KIM])
            .unwrap();
    let receipt = k.commit_send(&intent).unwrap();
    // The server's witness here is a second keeper fed the same entries.
    let mut second = MemoryKeeper::new(key(97), genesis());
    for (e, _) in k.since(0).unwrap() {
        second.append(&e, 1).unwrap();
    }
    let mut server = ServerGate::new(k.public_key(), Some(second.public_key()), SERVER, state);
    let open = |server: &mut ServerGate, n: u8| {
        server.ask([n; 32]);
        let kp = k.head([n; 32]).unwrap();
        let wp = second.head([n; 32]).unwrap();
        server
            .start(
                Answer {
                    proof: &kp,
                    nonce: &[n; 32],
                },
                Some(Answer {
                    proof: &wp,
                    nonce: &[n; 32],
                }),
            )
            .unwrap();
    };
    open(&mut server, 2);
    let release = |server: &mut ServerGate, reader: &Stay, n: u8| {
        server.ask([n; 32]);
        let kp = k.head([n; 32]).unwrap();
        server.release(
            &receipt,
            &[71; 32],
            reader,
            Answer {
                proof: &kp,
                nonce: &[n; 32],
            },
        )
    };
    assert_eq!(release(&mut server, &KIM, 3), Ok(()));
    // The server recorded Kim's removal; the keeper hasn't confirmed it.
    server.removal_pending(KIM);
    assert_eq!(release(&mut server, &KIM, 4), Err(Error::NotAllowed));
    assert_eq!(release(&mut server, &PRIYA, 5), Ok(()));
    // The keeper refused the removal: Kim is served again.
    server.removal_refused(KIM);
    assert_eq!(release(&mut server, &KIM, 6), Ok(()));
}

#[test]
fn an_entrys_identity_is_its_signed_bytes_not_its_signature() {
    let s = genesis();
    let e = member(&s, 1, PRIYA, true);
    let mut other = e.clone();
    other.signature = key(5).sign_raw(b"another signature");
    // Same identity, but only the genuine one verifies.
    assert_eq!(other.hash(), e.hash());
    assert!(e.verify().is_ok());
    assert_eq!(other.verify(), Err(Error::Invalid));
}
