//! A keeper and witness for integration tests, in this process (feature
//! `test-keeper`, enabled only by dev-dependencies: never in a release build).
//!
//! Each Group gets an in-memory keeper and witness on their own threads,
//! reached through `Send` handles, configured into the server's private gate
//! as the real `RemoteKeeper` and `RemoteWitness` would be. A test confirms
//! changes of access (members, answer rights) signed by the Group's owner,
//! exactly as devices do, and the gate folds them from the keeper.
use crate::gate;
use groups_log::entry::{Change, Entry, Right, Subject};
use groups_log::fold::AccessState;
use groups_log::keeper::{
    HeadProof, Keeper, KeeperError, MemoryKeeper, Receipt, SendIntent, SendReceipt,
};
use groups_log::witness::{MemoryWitness, Witness};
use groups_log::{DeviceId, MessageId, OpId};
use mousse_net_core::identity::{PublicKey, SoftwareKey};
use spaces_core::Id;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc;

/// The server's device in the confirmed log of every test Group: the gate's
/// own device and each test genesis's first writer.
pub const WRITER: DeviceId = [0x5e; 32];

type Job<T> = Box<dyn FnOnce(&mut T) + Send>;

/// A value that isn't `Send`, owned by its own thread and reached through
/// this handle.
struct Actor<T> {
    tx: mpsc::Sender<Job<T>>,
}

impl<T> Clone for Actor<T> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
        }
    }
}

impl<T: 'static> Actor<T> {
    fn spawn(make: impl FnOnce() -> T + Send + 'static) -> Self {
        let (tx, rx) = mpsc::channel::<Job<T>>();
        std::thread::spawn(move || {
            let mut value = make();
            for job in rx {
                job(&mut value);
            }
        });
        Self { tx }
    }

    fn call<R: Send + 'static>(&self, f: impl FnOnce(&mut T) -> R + Send + 'static) -> R {
        let (back, answer) = mpsc::channel();
        self.tx
            .send(Box::new(move |value| {
                let _ = back.send(f(value));
            }))
            .expect("test keeper thread");
        answer.recv().expect("test keeper thread")
    }
}

#[derive(Clone)]
struct TestKeeper(Actor<MemoryKeeper>);

impl Keeper for TestKeeper {
    fn append(&mut self, entry: &Entry, generation: u64) -> Result<Receipt, KeeperError> {
        let entry = entry.clone();
        self.0.call(move |k| k.append(&entry, generation))
    }
    fn receipt(&self, op: &OpId) -> Result<Option<Receipt>, KeeperError> {
        let op = *op;
        self.0.call(move |k| k.receipt(&op))
    }
    fn head(&self, nonce: [u8; 32]) -> Result<HeadProof, KeeperError> {
        self.0.call(move |k| k.head(nonce))
    }
    fn commit_send(&mut self, intent: &SendIntent) -> Result<SendReceipt, KeeperError> {
        let intent = intent.clone();
        self.0.call(move |k| k.commit_send(&intent))
    }
    fn sent(&self, message: &MessageId) -> Result<Option<SendReceipt>, KeeperError> {
        let message = *message;
        self.0.call(move |k| k.sent(&message))
    }
    fn since(&self, position: u64) -> Result<Vec<(Entry, Receipt)>, KeeperError> {
        self.0.call(move |k| k.since(position))
    }
}

#[derive(Clone)]
struct TestWitness(Actor<MemoryWitness>, PublicKey);

impl Witness for TestWitness {
    fn acknowledge(&mut self, entry: &Entry, receipt: &Receipt) -> Result<(), KeeperError> {
        let (entry, receipt) = (entry.clone(), receipt.clone());
        self.0.call(move |w| w.acknowledge(&entry, &receipt))
    }
    fn acknowledge_send(&mut self, receipt: &SendReceipt) -> Result<(), KeeperError> {
        let receipt = receipt.clone();
        self.0.call(move |w| w.acknowledge_send(&receipt))
    }
    fn head(&self, nonce: [u8; 32]) -> Result<HeadProof, KeeperError> {
        self.0.call(move |w| w.head(nonce))
    }
    fn public_key(&self) -> PublicKey {
        self.1
    }
    fn since(&self, position: u64) -> Result<Vec<(Entry, Receipt)>, KeeperError> {
        self.0.call(move |w| w.since(position))
    }
}

/// Turn the server's private gate on for this test process, once. Every
/// Group still needs its own [`Keepers`] before anything is confirmed there.
pub fn enable() {
    gate::enable_for_tests();
    let _ = gate::install(gate::PrivateGate::new(WRITER));
}

/// Configure and open `group`'s gate from its genesis when the test holds
/// only the owner device's public key (a client process created the Group
/// and keeps its private key). Nothing can be confirmed through it later;
/// use [`Keepers::start`] for that. [`enable`] first.
pub fn open(group: Id, owner_device: &PublicKey, owner_stay: Id) {
    let keeper_key = SoftwareKey::from_secret_bytes(&[0x6b; 32]).expect("test key");
    let witness_key = SoftwareKey::from_secret_bytes(&[0x6c; 32]).expect("test key");
    let (keeper_pub, witness_pub) = (keeper_key.public_key(), witness_key.public_key());
    let genesis = AccessState::genesis(group, owner_device, owner_stay, WRITER);
    let (g1, g2) = (genesis.clone(), genesis.clone());
    let keeper = TestKeeper(Actor::spawn(move || MemoryKeeper::new(keeper_key, g1)));
    let witness = TestWitness(
        Actor::spawn(move || MemoryWitness::new(witness_key, keeper_pub, g2)),
        witness_pub,
    );
    gate::configure(genesis, keeper_pub, Box::new(keeper), Box::new(witness))
        .expect("test gate enabled");
    gate::start(group).expect("test gate opens");
}

/// One Group's keeper and witness, configured into the server's gate.
pub struct Keepers {
    group: Id,
    owner: SoftwareKey,
    keeper: TestKeeper,
    witness: TestWitness,
    keeper_key: PublicKey,
    next_op: AtomicU8,
}

impl Keepers {
    /// Configure and open `group`'s gate from its genesis: `owner` (the
    /// creating device) and the owner's member ID. [`enable`] first.
    pub fn start(group: Id, owner: &SoftwareKey, owner_stay: Id) -> Self {
        let keeper_key = SoftwareKey::from_secret_bytes(&[0x6b; 32]).expect("test key");
        let witness_key = SoftwareKey::from_secret_bytes(&[0x6c; 32]).expect("test key");
        let (keeper_pub, witness_pub) = (keeper_key.public_key(), witness_key.public_key());
        let genesis = AccessState::genesis(group, &owner.public_key(), owner_stay, WRITER);
        let (g1, g2) = (genesis.clone(), genesis.clone());
        let keeper = TestKeeper(Actor::spawn(move || MemoryKeeper::new(keeper_key, g1)));
        let witness = TestWitness(
            Actor::spawn(move || MemoryWitness::new(witness_key, keeper_pub, g2)),
            witness_pub,
        );
        gate::configure(
            genesis,
            keeper_pub,
            Box::new(keeper.clone()),
            Box::new(witness.clone()),
        )
        .expect("test gate enabled");
        gate::start(group).expect("test gate opens");
        Self {
            group,
            owner: owner.clone(),
            keeper,
            witness,
            keeper_key: keeper_pub,
            next_op: AtomicU8::new(1),
        }
    }

    /// The keeper and witness keys, for the Group's signed genesis.
    pub fn keys(&self) -> (PublicKey, PublicKey) {
        (self.keeper_key, self.witness.1)
    }

    /// The owner confirms `change` at the keeper and witness; the gate
    /// folds it.
    fn confirm(&self, change: Change) {
        let mut op = [0; 16];
        op[0] = self.next_op.fetch_add(1, Ordering::SeqCst);
        op[1..].copy_from_slice(&self.group[1..]);
        let (owner, group) = (self.owner.clone(), self.group);
        let entry = self
            .keeper
            .0
            .call(move |k| Entry::sign(&owner, group, op, k.state().seen(), change));
        let generation = self.keeper.0.call(|k| k.state().generation);
        let mut keeper = self.keeper.clone();
        let receipt = keeper.append(&entry, generation).expect("keeper confirms");
        let mut witness = self.witness.clone();
        witness
            .acknowledge(&entry, &receipt)
            .expect("witness holds it");
        gate::start(self.group).expect("test gate catches up");
    }


    /// The server's gate as the store asks it when a bot reply commits.
    pub fn answers(&self) -> impl spaces_store::Answers {
        gate::GateAnswers { group: self.group }
    }

    /// `member` joins the confirmed log.
    pub fn member(&self, member: Id) {
        self.confirm(Change::Member {
            stay: member,
            present: true,
        });
    }

    /// Everyone may ask `bot` for an answer, confirmed.
    pub fn answer_everyone(&self, bot: Id) {
        self.confirm(Change::Right(Right {
            id: bot,
            version: 1,
            bot,
            ability: "answer".into(),
            to: vec![Subject::Everyone],
        }));
    }
}
