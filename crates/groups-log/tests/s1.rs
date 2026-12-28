//! Candidate S1 against the in-memory keeper: every refusal sits next to the
//! allowed case it differs from.

use groups_log::entry::{Change, Entry, Right, Subject};
use groups_log::fold::{fold, AccessState};
use groups_log::gate::{authorize_send, fresh, Answer, Check, Closed, ServerGate, Witness};
use groups_log::keeper::{Keeper, KeeperError, MemoryKeeper};
use groups_log::{DeviceId, Error, Stay};
use mousse_net_core::identity::SoftwareKey;

const G: [u8; 16] = [9; 16];
const ANA: Stay = [1; 16];
const PRIYA: Stay = [2; 16];
const KIM: Stay = [3; 16];
const FINANCE: [u8; 16] = [40; 16];
const PRICES: [u8; 16] = [50; 16];

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

/// The first writer's device and its successor.
const SERVER: DeviceId = [60; 32];
const NEXT_SERVER: DeviceId = [61; 32];

struct World {
    keeper: MemoryKeeper,
    /// A second keeper with its own key, given every confirmed entry. A test
    /// double for an independent copy: it proves the gate's logic, not that a
    /// real second copy is independent.
    witness: MemoryKeeper,
    genesis: AccessState,
    next_op: u8,
}

impl World {
    fn new() -> Self {
        let owner = key(1);
        let genesis = AccessState::genesis(G, &owner.public_key(), ANA, SERVER);
        let keeper = MemoryKeeper::new(key(99), genesis.clone());
        let witness = MemoryKeeper::new(key(97), genesis.clone());
        let mut w = Self {
            keeper,
            witness,
            genesis,
            next_op: 0,
        };
        w.change(Change::Member {
            stay: PRIYA,
            present: true,
        })
        .unwrap();
        w.change(Change::Member {
            stay: KIM,
            present: true,
        })
        .unwrap();
        w
    }

    fn state(&self) -> AccessState {
        let all = self.keeper.since(0).unwrap();
        fold(&self.genesis, &all, &self.keeper.public_key()).unwrap()
    }

    fn entry(&mut self, by: &SoftwareKey, change: Change) -> Entry {
        self.next_op += 1;
        Entry::sign(by, G, [self.next_op; 16], self.state().seen(), change)
    }

    fn change(&mut self, change: Change) -> Result<groups_log::keeper::Receipt, KeeperError> {
        let owner = key(1);
        let e = self.entry(&owner, change);
        let generation = self.keeper.state().generation;
        let receipt = self.keeper.append(&e, generation)?;
        self.sync_witness();
        Ok(receipt)
    }

    /// Give the witness every entry the keeper confirmed, also ones a test
    /// appended to the keeper directly.
    fn sync_witness(&mut self) {
        let from = self.witness.state().position;
        for (e, _) in self.keeper.since(from).unwrap() {
            let generation = self.witness.state().generation;
            self.witness.append(&e, generation).unwrap();
        }
    }

    fn proof(&self, nonce: u8) -> groups_log::keeper::HeadProof {
        self.keeper.head([nonce; 32]).unwrap()
    }
}

fn finance_prices(w: &mut World) {
    w.change(Change::Role {
        role: FINANCE,
        version: 1,
        members: vec![PRIYA],
    })
    .unwrap();
    w.change(Change::Right(Right {
        id: PRICES,
        version: 1,
        bot: [7; 16],
        ability: "supplier-prices".into(),
        to: vec![Subject::Role(FINANCE)],
    }))
    .unwrap();
}

// ---- The fold ------------------------------------------------------------

#[test]
fn a_right_follows_its_role_and_ends_when_the_person_leaves() {
    let mut w = World::new();
    finance_prices(&mut w);
    let s = w.state();
    assert!(s.holds(&PRICES, &PRIYA));
    assert!(!s.holds(&PRICES, &KIM));
    // Group bots follow roles: Kim added to Finance holds it at once.
    w.change(Change::Role {
        role: FINANCE,
        version: 2,
        members: vec![PRIYA, KIM],
    })
    .unwrap();
    assert!(w.state().holds(&PRICES, &KIM));
    // Leaving the Group ends the role and every right by name.
    w.change(Change::Member {
        stay: KIM,
        present: false,
    })
    .unwrap();
    let s = w.state();
    assert!(!s.holds(&PRICES, &KIM));
    assert!(!s.roles[&FINANCE].1.contains(&KIM));
    // Coming back starts with nothing.
    w.change(Change::Member {
        stay: KIM,
        present: true,
    })
    .unwrap();
    assert!(!w.state().holds(&PRICES, &KIM));
}

#[test]
fn a_revoked_right_stops_counting_and_an_old_version_cannot_return() {
    let mut w = World::new();
    finance_prices(&mut w);
    let before = w.state();
    w.change(Change::RightRevoked {
        right: PRICES,
        version: 2,
    })
    .unwrap();
    // Work that checks again after the change is refused.
    assert!(before.holds(&PRICES, &PRIYA));
    assert!(!w.state().holds(&PRICES, &PRIYA));
    let replay = Change::Right(Right {
        id: PRICES,
        version: 1,
        bot: [7; 16],
        ability: "supplier-prices".into(),
        to: vec![Subject::Role(FINANCE)],
    });
    assert_eq!(
        w.change(replay),
        Err(KeeperError::Refused(Error::StaleVersion))
    );
}

#[test]
fn only_the_owner_and_admins_change_access() {
    let mut w = World::new();
    let stranger = key(5);
    let e = w.entry(
        &stranger,
        Change::Member {
            stay: [8; 16],
            present: true,
        },
    );
    assert_eq!(
        w.keeper.append(&e, w.keeper.state().generation),
        Err(KeeperError::Refused(Error::NotAllowed))
    );
    // Made admin by the owner, the same device may.
    w.change(Change::Admin {
        device: stranger.public_key().fingerprint(),
        present: true,
    })
    .unwrap();
    let e = w.entry(
        &stranger,
        Change::Member {
            stay: [8; 16],
            present: true,
        },
    );
    w.keeper.append(&e, w.keeper.state().generation).unwrap();
    // But an admin can't make admins.
    let e = w.entry(
        &stranger,
        Change::Admin {
            device: [6; 32],
            present: true,
        },
    );
    assert_eq!(
        w.keeper.append(&e, w.keeper.state().generation),
        Err(KeeperError::Refused(Error::NotAllowed))
    );
}

#[test]
fn a_grant_made_before_a_removal_cannot_put_anyone_back() {
    let mut w = World::new();
    let owner = key(1);
    // Made at the head before Kim was removed.
    let old_head = w.state().seen();
    w.change(Change::Member {
        stay: KIM,
        present: false,
    })
    .unwrap();
    let late = Entry::sign(
        &owner,
        G,
        [200; 16],
        old_head,
        Change::Role {
            role: FINANCE,
            version: 1,
            members: vec![KIM],
        },
    );
    assert!(matches!(
        w.keeper.append(&late, w.keeper.state().generation),
        Err(KeeperError::Stale { .. })
    ));
    // Signed again against the new head it is checked as new, and Kim is not a member.
    let fresh = w.entry(
        &owner,
        Change::Role {
            role: FINANCE,
            version: 1,
            members: vec![KIM],
        },
    );
    assert_eq!(
        w.keeper.append(&fresh, w.keeper.state().generation),
        Err(KeeperError::Refused(Error::Invalid))
    );
}

#[test]
fn unconfirmed_or_reordered_entries_stop_the_fold() {
    let mut w = World::new();
    finance_prices(&mut w);
    let all = w.keeper.since(0).unwrap();
    let k = w.keeper.public_key();
    assert!(fold(&w.genesis, &all, &k).is_ok());
    // A receipt from another keeper.
    let mut forged = all.clone();
    forged[0].1.signature = key(98).sign_raw(b"x");
    assert_eq!(fold(&w.genesis, &forged, &k), Err(Error::Invalid));
    // Skipped or swapped entries.
    assert_eq!(fold(&w.genesis, &all[1..], &k), Err(Error::OutOfOrder));
    let mut swapped = all.clone();
    swapped.swap(0, 1);
    assert_eq!(fold(&w.genesis, &swapped, &k), Err(Error::OutOfOrder));
    // An entry swapped under a genuine receipt.
    let mut other = all.clone();
    other[0].0 = all[1].0.clone();
    assert_eq!(fold(&w.genesis, &other, &k), Err(Error::OutOfOrder));
}

// ---- Appending and retrying -----------------------------------------------

#[test]
fn a_lost_answer_is_recovered_by_the_same_op_and_a_reused_op_conflicts() {
    let mut w = World::new();
    let owner = key(1);
    let e = w.entry(
        &owner,
        Change::Role {
            role: FINANCE,
            version: 1,
            members: vec![PRIYA],
        },
    );
    let first = w.keeper.append(&e, w.keeper.state().generation).unwrap();
    // The head moved on meanwhile; the retry still gets the first receipt.
    w.change(Change::Member {
        stay: [8; 16],
        present: true,
    })
    .unwrap();
    assert_eq!(
        w.keeper.append(&e, w.keeper.state().generation),
        Ok(first.clone())
    );
    assert_eq!(w.keeper.receipt(&e.op), Ok(Some(first)));
    let reused = Entry::sign(
        &owner,
        G,
        e.op,
        w.state().seen(),
        Change::RoleRemoved {
            role: FINANCE,
            version: 2,
        },
    );
    assert_eq!(
        w.keeper.append(&reused, w.keeper.state().generation),
        Err(KeeperError::Conflict)
    );
}

// ---- S1: sends ordered against changes --------------------------------------

#[test]
fn a_removal_during_upload_refuses_the_send_and_a_fresh_check_leaves_them_out() {
    let mut w = World::new();
    let k = w.keeper.public_key();
    let witness = Witness::default();
    let state = w.state();
    let proof = w.proof(1);
    let intent = authorize_send(
        &state,
        &Check {
            proof: &proof,
            nonce: &[1; 32],
            keeper: &k,
            witness: &witness,
        },
        [70; 16],
        [71; 32],
        &[PRIYA, KIM],
    )
    .unwrap();
    // Sealed to Priya and Kim and uploading, when Kim is removed.
    w.change(Change::Member {
        stay: KIM,
        present: false,
    })
    .unwrap();
    assert!(matches!(
        w.keeper.commit_send(&intent),
        Err(KeeperError::Stale { .. })
    ));
    // The sender folds, checks again and seals anew. Kim is no reader now.
    let state = w.state();
    let proof = w.proof(2);
    assert_eq!(
        authorize_send(
            &state,
            &Check {
                proof: &proof,
                nonce: &[2; 32],
                keeper: &k,
                witness: &witness
            },
            [70; 16],
            [72; 32],
            &[PRIYA, KIM]
        ),
        Err(Error::NotAllowed)
    );
    let intent = authorize_send(
        &state,
        &Check {
            proof: &proof,
            nonce: &[2; 32],
            keeper: &k,
            witness: &witness,
        },
        [70; 16],
        [72; 32],
        &[PRIYA],
    )
    .unwrap();
    let receipt = w.keeper.commit_send(&intent).unwrap();
    assert_eq!(receipt.intent.readers, vec![PRIYA]);
}

#[test]
fn a_send_committed_before_a_removal_stays_committed_and_its_retry_returns_it() {
    let mut w = World::new();
    let k = w.keeper.public_key();
    let state = w.state();
    let proof = w.proof(1);
    let intent = authorize_send(
        &state,
        &Check {
            proof: &proof,
            nonce: &[1; 32],
            keeper: &k,
            witness: &Witness::default(),
        },
        [70; 16],
        [71; 32],
        &[PRIYA, KIM],
    )
    .unwrap();
    let first = w.keeper.commit_send(&intent).unwrap();
    w.change(Change::Member {
        stay: KIM,
        present: false,
    })
    .unwrap();
    // The answer was lost: the same send returns the same receipt.
    assert_eq!(w.keeper.commit_send(&intent), Ok(first.clone()));
    // A resealed copy under the same ID conflicts; the original is looked up.
    let mut resealed = intent.clone();
    resealed.readers = vec![PRIYA];
    resealed.content = [72; 32];
    assert_eq!(w.keeper.commit_send(&resealed), Err(KeeperError::Conflict));
    assert_eq!(w.keeper.sent(&intent.message), Ok(Some(first)));
}

#[test]
fn without_a_fresh_proof_nothing_restricted_is_authorized() {
    let mut w = World::new();
    let k = w.keeper.public_key();
    let state = w.state();
    let send = |proof, nonce: &[u8; 32], witness: &Witness| {
        authorize_send(
            &state,
            &Check {
                proof,
                nonce,
                keeper: &k,
                witness,
            },
            [70; 16],
            [71; 32],
            &[PRIYA],
        )
    };
    let proof = w.proof(1);
    assert!(send(&proof, &[1; 32], &Witness::default()).is_ok());
    // Someone else's nonce: a replayed proof.
    assert_eq!(
        send(&proof, &[2; 32], &Witness::default()),
        Err(Error::Unconfirmed)
    );
    // A proof from another keeper.
    let mut forged = proof.clone();
    forged.signature = key(98).sign_raw(b"x");
    assert_eq!(
        send(&forged, &[1; 32], &Witness::default()),
        Err(Error::Unconfirmed)
    );
    // The keeper is ahead of this device's state.
    w.change(Change::Member {
        stay: [8; 16],
        present: true,
    })
    .unwrap();
    assert_eq!(
        send(&w.proof(3), &[3; 32], &Witness::default()),
        Err(Error::Unconfirmed)
    );
    // The keeper does not answer.
    w.keeper.down = true;
    assert_eq!(w.keeper.head([4; 32]), Err(KeeperError::Unavailable));
}

#[test]
fn a_keeper_rolled_back_behind_what_a_device_saw_is_not_trusted() {
    let w = World::new();
    let k = w.keeper.public_key();
    let state = w.state();
    let mut witness = Witness::default();
    witness.saw(state.position);
    let proof = w.proof(1);
    assert!(fresh(
        &state,
        &Check {
            proof: &proof,
            nonce: &[1; 32],
            keeper: &k,
            witness: &witness
        }
    )
    .is_ok());
    // This device saw a later confirmed change than the keeper now reports.
    witness.saw(state.position + 1);
    assert_eq!(
        fresh(
            &state,
            &Check {
                proof: &proof,
                nonce: &[1; 32],
                keeper: &k,
                witness: &witness
            }
        ),
        Err(Error::Unconfirmed)
    );
}

// ---- The server --------------------------------------------------------------

struct Asked {
    keeper: groups_log::keeper::HeadProof,
    witness: groups_log::keeper::HeadProof,
    nonce: [u8; 32],
}

impl Asked {
    /// Ask the keeper and witness now, with a nonce the gate records.
    fn now(w: &World, server: &mut ServerGate, n: u8) -> Self {
        server.ask([n; 32]);
        Self::unrecorded(w, n)
    }
    /// Proofs the gate never asked for.
    fn unrecorded(w: &World, n: u8) -> Self {
        Self {
            keeper: w.keeper.head([n; 32]).unwrap(),
            witness: w.witness.head([n; 32]).unwrap(),
            nonce: [n; 32],
        }
    }
    fn keeper(&self) -> Answer<'_> {
        Answer {
            proof: &self.keeper,
            nonce: &self.nonce,
        }
    }
    fn witness(&self) -> Option<Answer<'_>> {
        Some(Answer {
            proof: &self.witness,
            nonce: &self.nonce,
        })
    }
}

fn gate(w: &World, me: DeviceId, stored: AccessState) -> ServerGate {
    ServerGate::new(
        w.keeper.public_key(),
        Some(w.witness.public_key()),
        me,
        stored,
    )
}

#[test]
fn a_restored_server_stays_closed_until_it_has_what_the_keeper_confirmed() {
    let mut w = World::new();
    let old = w.state();
    w.change(Change::Member {
        stay: KIM,
        present: false,
    })
    .unwrap();
    // Restored from the copy before Kim's removal.
    let mut server = gate(&w, SERVER, old.clone());
    let a = Asked::now(&w, &mut server, 1);
    assert_eq!(server.start(a.keeper(), a.witness()), Err(Closed::Behind));
    assert!(!server.is_open());
    server
        .catch_up(&w.keeper.since(old.position).unwrap())
        .unwrap();
    let a = Asked::now(&w, &mut server, 2);
    assert_eq!(server.start(a.keeper(), a.witness()), Ok(()));
    assert!(!server.state().members.contains(&KIM));
}

#[test]
fn a_server_takes_each_answer_once_and_only_for_the_nonce_it_asked() {
    let w = World::new();
    let mut server = gate(&w, SERVER, w.state());
    // Genuine, current proofs the gate never asked for.
    let unasked = Asked::unrecorded(&w, 1);
    assert_eq!(
        server.start(unasked.keeper(), unasked.witness()),
        Err(Closed::Unconfirmed)
    );
    let a = Asked::now(&w, &mut server, 2);
    assert_eq!(server.start(a.keeper(), a.witness()), Ok(()));
    // The same answer again: refused.
    assert_eq!(
        server.start(a.keeper(), a.witness()),
        Err(Closed::Unconfirmed)
    );
    // A witness answer for another nonce.
    let b = Asked::now(&w, &mut server, 3);
    let other = Asked::unrecorded(&w, 4);
    assert_eq!(
        server.start(b.keeper(), other.witness()),
        Err(Closed::NoWitness)
    );
}

#[test]
fn without_an_independent_witness_a_server_never_opens() {
    let w = World::new();
    let mut server = gate(&w, SERVER, w.state());
    let a = Asked::now(&w, &mut server, 1);
    assert_eq!(server.start(a.keeper(), None), Err(Closed::NoWitness));
    // The keeper's own proof passed off as the witness's.
    let a = Asked::now(&w, &mut server, 2);
    let own = Some(Answer {
        proof: &a.keeper,
        nonce: &a.nonce,
    });
    assert_eq!(server.start(a.keeper(), own), Err(Closed::NoWitness));
    // No witness configured, or one with the keeper's own key.
    let mut alone = ServerGate::new(w.keeper.public_key(), None, SERVER, w.state());
    let a = Asked::now(&w, &mut alone, 3);
    assert_eq!(alone.start(a.keeper(), a.witness()), Err(Closed::NoWitness));
    let mut same = ServerGate::new(
        w.keeper.public_key(),
        Some(w.keeper.public_key()),
        SERVER,
        w.state(),
    );
    let a = Asked::now(&w, &mut same, 4);
    let own = Some(Answer {
        proof: &a.keeper,
        nonce: &a.nonce,
    });
    assert_eq!(same.start(a.keeper(), own), Err(Closed::NoWitness));
    // With the witness it opens.
    let a = Asked::now(&w, &mut server, 5);
    assert_eq!(server.start(a.keeper(), a.witness()), Ok(()));
}

#[test]
fn a_server_and_keeper_restored_together_are_caught_by_the_witness() {
    let mut w = World::new();
    let old_state = w.state();
    let old_entries = w.keeper.since(0).unwrap();
    w.change(Change::Member {
        stay: KIM,
        present: false,
    })
    .unwrap();
    // The server and the keeper both come back from the copy before Kim's
    // removal. The restored keeper has the real key, so its proofs are genuine
    // and agree with the server's old state.
    let mut restored = MemoryKeeper::new(key(99), w.genesis.clone());
    for (e, _) in &old_entries {
        restored.append(e, 1).unwrap();
    }
    let mut server = gate(&w, SERVER, old_state);
    let nonce = [2; 32];
    let keeper = restored.head(nonce).unwrap();
    let witness = w.witness.head(nonce).unwrap();
    let answers = || {
        (
            Answer {
                proof: &keeper,
                nonce: &nonce,
            },
            Some(Answer {
                proof: &witness,
                nonce: &nonce,
            }),
        )
    };
    // The witness is ahead of both, so the server stays closed.
    server.ask(nonce);
    let (k, wi) = answers();
    assert_eq!(server.start(k, wi), Err(Closed::Behind));
    // Catching up from the restored keeper brings nothing new: still closed.
    server
        .catch_up(&restored.since(server.state().position).unwrap())
        .unwrap();
    server.ask(nonce);
    let (k, wi) = answers();
    assert_eq!(server.start(k, wi), Err(Closed::Behind));
}

#[test]
fn an_old_writer_after_a_fence_never_opens_and_the_named_successor_does() {
    let mut w = World::new();
    let before = w.state();
    let mut old = gate(&w, SERVER, before.clone());
    let a = Asked::now(&w, &mut old, 1);
    old.start(a.keeper(), a.witness()).unwrap();
    // A fence must name a different writer.
    assert_eq!(
        w.change(Change::Fence {
            generation: 2,
            writer: SERVER
        }),
        Err(KeeperError::Refused(Error::Invalid))
    );
    w.change(Change::Fence {
        generation: 2,
        writer: NEXT_SERVER,
    })
    .unwrap();
    let since = w.keeper.since(before.position).unwrap();
    old.catch_up(&since).unwrap();
    let a = Asked::now(&w, &mut old, 3);
    assert_eq!(old.start(a.keeper(), a.witness()), Err(Closed::Fenced));
    // A server not named by the fence stays fenced too, whatever it claims.
    let mut pretender = gate(&w, [62; 32], before.clone());
    pretender.catch_up(&since).unwrap();
    let a = Asked::now(&w, &mut pretender, 4);
    assert_eq!(
        pretender.start(a.keeper(), a.witness()),
        Err(Closed::Fenced)
    );
    let mut new = gate(&w, NEXT_SERVER, before);
    new.catch_up(&since).unwrap();
    let a = Asked::now(&w, &mut new, 5);
    assert_eq!(new.start(a.keeper(), a.witness()), Ok(()));
    assert_eq!(new.state().generation, 2);
    // A send authorized under generation 1 before the fence is refused now.
    let stale = groups_log::keeper::SendIntent {
        group: G,
        message: [70; 16],
        content: [71; 32],
        readers: vec![PRIYA],
        head: since[0].1.prev,
        generation: 1,
    };
    assert!(matches!(
        w.keeper.commit_send(&stale),
        Err(KeeperError::Fenced { generation: 2 })
    ));
}

#[test]
fn an_old_writer_not_yet_caught_up_releases_nothing_after_a_fence() {
    let mut w = World::new();
    let state = w.state();
    let proof = w.proof(1);
    let k = w.keeper.public_key();
    let check = Check {
        proof: &proof,
        nonce: &[1; 32],
        keeper: &k,
        witness: &Witness::default(),
    };
    let intent = authorize_send(&state, &check, [70; 16], [71; 32], &[PRIYA]).unwrap();
    let receipt = w.keeper.commit_send(&intent).unwrap();
    let mut old = gate(&w, SERVER, state);
    let a = Asked::now(&w, &mut old, 2);
    old.start(a.keeper(), a.witness()).unwrap();
    w.change(Change::Fence {
        generation: 2,
        writer: NEXT_SERVER,
    })
    .unwrap();
    // It hasn't seen the fence, but each release asks the keeper, which is ahead.
    let now = Asked::now(&w, &mut old, 3);
    assert_eq!(
        old.release(&receipt, &[71; 32], &PRIYA, now.keeper()),
        Err(Error::Unconfirmed)
    );
}

#[test]
fn every_release_needs_a_fresh_proof_so_a_change_meanwhile_stops_it() {
    let mut w = World::new();
    let k = w.keeper.public_key();
    let state = w.state();
    let proof = w.proof(1);
    let check = Check {
        proof: &proof,
        nonce: &[1; 32],
        keeper: &k,
        witness: &Witness::default(),
    };
    let intent = authorize_send(&state, &check, [70; 16], [71; 32], &[PRIYA, KIM]).unwrap();
    let receipt = w.keeper.commit_send(&intent).unwrap();
    let mut server = gate(&w, SERVER, state.clone());
    // Closed until a fresh start.
    let a = Asked::now(&w, &mut server, 2);
    assert_eq!(
        server.release(&receipt, &[71; 32], &PRIYA, a.keeper()),
        Err(Error::Unconfirmed)
    );
    let a = Asked::now(&w, &mut server, 3);
    server.start(a.keeper(), a.witness()).unwrap();
    let now = Asked::now(&w, &mut server, 4);
    assert_eq!(
        server.release(&receipt, &[71; 32], &PRIYA, now.keeper()),
        Ok(())
    );
    // The same proof again is a replay.
    assert_eq!(
        server.release(&receipt, &[71; 32], &PRIYA, now.keeper()),
        Err(Error::Unconfirmed)
    );
    // Other bytes, or someone who wasn't a reader.
    let now = Asked::now(&w, &mut server, 5);
    assert_eq!(
        server.release(&receipt, &[72; 32], &PRIYA, now.keeper()),
        Err(Error::Invalid)
    );
    let now = Asked::now(&w, &mut server, 6);
    assert_eq!(
        server.release(&receipt, &[71; 32], &ANA, now.keeper()),
        Err(Error::NotAllowed)
    );
    // Kim is removed. Before this server catches up, a fresh proof shows the
    // keeper is ahead, so nothing is released, to Kim or anyone.
    w.change(Change::Member {
        stay: KIM,
        present: false,
    })
    .unwrap();
    let ahead = Asked::now(&w, &mut server, 7);
    assert_eq!(
        server.release(&receipt, &[71; 32], &PRIYA, ahead.keeper()),
        Err(Error::Unconfirmed)
    );
    server
        .catch_up(&w.keeper.since(state.position).unwrap())
        .unwrap();
    let a = Asked::now(&w, &mut server, 8);
    server.start(a.keeper(), a.witness()).unwrap();
    let now = Asked::now(&w, &mut server, 9);
    assert_eq!(
        server.release(&receipt, &[71; 32], &KIM, now.keeper()),
        Err(Error::NotAllowed)
    );
    let now = Asked::now(&w, &mut server, 10);
    assert_eq!(
        server.release(&receipt, &[71; 32], &PRIYA, now.keeper()),
        Ok(())
    );
}

#[test]
fn an_entry_is_bound_to_the_position_it_was_made_at() {
    let mut w = World::new();
    let owner = key(1);
    let here = w.state().seen();
    // Right head, wrong position: refused, as is the reverse.
    let wrong_position = groups_log::entry::Seen {
        position: here.position + 1,
        head: here.head,
    };
    let e = Entry::sign(
        &owner,
        G,
        [201; 16],
        wrong_position,
        Change::Member {
            stay: [8; 16],
            present: true,
        },
    );
    assert!(matches!(
        w.keeper.append(&e, w.keeper.state().generation),
        Err(KeeperError::Stale { .. })
    ));
    // Devices check it too, when they fold what a keeper confirmed.
    assert_eq!(w.state().apply(&e), Err(Error::OutOfOrder));
    let wrong_head = groups_log::entry::Seen {
        position: here.position,
        head: [0; 32],
    };
    let e = Entry::sign(
        &owner,
        G,
        [202; 16],
        wrong_head,
        Change::Member {
            stay: [8; 16],
            present: true,
        },
    );
    assert!(matches!(
        w.keeper.append(&e, w.keeper.state().generation),
        Err(KeeperError::Stale { .. })
    ));
    let e = Entry::sign(
        &owner,
        G,
        [203; 16],
        here,
        Change::Member {
            stay: [8; 16],
            present: true,
        },
    );
    w.keeper.append(&e, w.keeper.state().generation).unwrap();
    // The position is signed: changing it breaks the signature.
    let mut moved = e.clone();
    moved.seen.position += 1;
    assert_eq!(moved.verify(), Err(Error::Invalid));
    assert_eq!(Entry::decode(&moved.encode()), Err(Error::Invalid));
    assert_eq!(Entry::decode(&e.encode()), Ok(e));
}
