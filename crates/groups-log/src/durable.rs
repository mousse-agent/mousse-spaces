//! A keeper on SQLite, behind the same [`Keeper`] contract.
//!
//! Each write holds SQLite's write lock (`BEGIN IMMEDIATE`) from catching up
//! with the file to its commit, with `synchronous=FULL`. Memory changes only
//! after the commit, so a failed commit leaves nothing behind. Several handles
//! may share one file; two appends at one head can't both win. On open the
//! whole log is checked again from genesis.
//!
//! [`SqliteWitness`] keeps the witness's copy (W1) the same way, in its own
//! file. A keeper given one with [`SqliteKeeper::with_witness`] has it
//! acknowledge each entry inside the keeper's write lock, before the keeper
//! commits. Keeper and witness must not share a file: the witness takes its
//! own write lock while the keeper holds the keeper's.

use crate::entry::Entry;
use crate::fold::{fold, AccessState};
use crate::keeper::{
    same_send, sign_proof, HeadProof, Keeper, KeeperError, MemoryKeeper, Prepared, Receipt,
    SendIntent, SendReceipt,
};
use crate::witness::{check_send, Witness};
use crate::{Error, MessageId, OpId, Stay};
use mousse_net_core::identity::{PublicKey, RawSignature, SoftwareKey};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS genesis (
    one INTEGER PRIMARY KEY CHECK(one = 1),
    grp BLOB NOT NULL, owner BLOB NOT NULL, stay BLOB NOT NULL, writer BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS entries (
    position INTEGER PRIMARY KEY, op BLOB NOT NULL UNIQUE, entry BLOB NOT NULL,
    prev BLOB NOT NULL, head BLOB NOT NULL, generation INTEGER NOT NULL, sig BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS witnessed (
    one INTEGER PRIMARY KEY CHECK(one = 1), keeper BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS sends (
    message BLOB PRIMARY KEY, content BLOB NOT NULL, readers BLOB NOT NULL,
    head BLOB NOT NULL, generation INTEGER NOT NULL, position INTEGER NOT NULL, sig BLOB NOT NULL
);
";

const ROW: &str = "SELECT position, entry, prev, head, generation, sig FROM entries";

fn storage(_: rusqlite::Error) -> KeeperError {
    KeeperError::Unavailable
}

fn damaged() -> KeeperError {
    KeeperError::Refused(Error::Invalid)
}

fn fixed<const N: usize>(b: Vec<u8>) -> Result<[u8; N], KeeperError> {
    b.try_into().map_err(|_| damaged())
}

fn sig(b: &[u8]) -> Result<RawSignature, KeeperError> {
    RawSignature::from_slice(b).map_err(|_| damaged())
}

fn count(n: i64) -> Result<u64, KeeperError> {
    u64::try_from(n).map_err(|_| damaged())
}

fn int(n: u64) -> Result<i64, KeeperError> {
    i64::try_from(n).map_err(|_| damaged())
}

/// group, owner, owner stay, first writer
type GenesisRow = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);
type Row = (i64, Vec<u8>, Vec<u8>, Vec<u8>, i64, Vec<u8>);
/// content, readers, head, generation, position, signature
type SendRow = (Vec<u8>, Vec<u8>, Vec<u8>, i64, i64, Vec<u8>);

/// One log file: its genesis and its confirmed entries, as stored.
struct Store {
    db: Connection,
    genesis: AccessState,
}

/// What a keeper's or witness's file was made for: its Group, owner key,
/// owner membership and first writer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileGenesis {
    pub group: crate::GroupId,
    pub owner: PublicKey,
    pub owner_stay: Stay,
    pub writer: crate::DeviceId,
}

/// Read the genesis an existing keeper or witness file was made for, so an
/// operator tool can open it the way the service does. Writes nothing.
pub fn file_genesis(path: &Path) -> Result<FileGenesis, KeeperError> {
    if !path.is_file() {
        return Err(KeeperError::Unavailable);
    }
    let db = Connection::open(path).map_err(storage)?;
    let (g, o, s, w): GenesisRow = db
        .query_row("SELECT grp, owner, stay, writer FROM genesis", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .map_err(|_| damaged())?;
    Ok(FileGenesis {
        group: fixed(g)?,
        owner: PublicKey::from_sec1(&o).map_err(|_| damaged())?,
        owner_stay: fixed(s)?,
        writer: fixed(w)?,
    })
}

impl Store {
    /// Open or create the file of one Group. A file made for another Group
    /// or owner is refused.
    fn open(
        path: &Path,
        owner: &PublicKey,
        group: crate::GroupId,
        owner_stay: Stay,
        writer: crate::DeviceId,
    ) -> Result<Self, KeeperError> {
        let genesis = AccessState::genesis(group, owner, owner_stay, writer);
        let db = Connection::open(path).map_err(storage)?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;",
        )
        .map_err(storage)?;
        db.execute_batch(SCHEMA).map_err(storage)?;
        let row: Option<GenesisRow> = db
            .query_row("SELECT grp, owner, stay, writer FROM genesis", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()
            .map_err(storage)?;
        match row {
            None => {
                db.execute(
                    "INSERT INTO genesis VALUES(1,?,?,?,?)",
                    params![
                        group.as_slice(),
                        owner.as_bytes().as_slice(),
                        owner_stay.as_slice(),
                        writer.as_slice()
                    ],
                )
                .map_err(storage)?;
            }
            Some((g, o, s, w)) => {
                if g != group || o != owner.as_bytes() || s != owner_stay || w != writer {
                    return Err(damaged());
                }
            }
        }
        Ok(Self { db, genesis })
    }

    /// A witness's file names the keeper whose receipts it holds; one made
    /// for another keeper is refused.
    fn bind_keeper(&self, keeper: &PublicKey) -> Result<(), KeeperError> {
        let bound: Option<Vec<u8>> = self
            .db
            .query_row("SELECT keeper FROM witnessed", [], |r| r.get(0))
            .optional()
            .map_err(storage)?;
        match bound {
            None => {
                self.db
                    .execute(
                        "INSERT INTO witnessed VALUES(1,?)",
                        [keeper.as_bytes().as_slice()],
                    )
                    .map_err(storage)?;
                Ok(())
            }
            Some(k) if k == keeper.as_bytes().as_slice() => Ok(()),
            Some(_) => Err(damaged()),
        }
    }

    fn entry_row(
        &self,
        (position, bytes, prev, head, generation, s): Row,
    ) -> Result<(Entry, Receipt), KeeperError> {
        let entry = Entry::decode(&bytes).map_err(KeeperError::Refused)?;
        let receipt = Receipt {
            group: self.genesis.group,
            op: entry.op,
            position: count(position)?,
            prev: fixed(prev)?,
            entry: entry.hash(),
            head: fixed(head)?,
            generation: count(generation)?,
            signature: sig(&s)?,
        };
        Ok((entry, receipt))
    }

    fn rows(&self, sql: &str, arg: i64) -> Result<Vec<(Entry, Receipt)>, KeeperError> {
        let mut stmt = self.db.prepare(sql).map_err(storage)?;
        let rows = stmt
            .query_map([arg], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .map_err(storage)?
            .collect::<Result<Vec<Row>, _>>()
            .map_err(storage)?;
        rows.into_iter().map(|r| self.entry_row(r)).collect()
    }

    /// The stored entry at `position`, unchecked.
    fn at(&self, position: u64) -> Result<Option<(Entry, Receipt)>, KeeperError> {
        Ok(self
            .rows(&format!("{ROW} WHERE position = ?"), int(position)?)?
            .pop())
    }

    /// Stored entries after `position`, unchecked.
    fn after(&self, position: u64) -> Result<Vec<(Entry, Receipt)>, KeeperError> {
        self.rows(
            &format!("{ROW} WHERE position > ? ORDER BY position"),
            int(position)?,
        )
    }

    /// The file's entries after `state`, checked against `keeper`'s
    /// receipts, and the state after them.
    fn ahead(
        &self,
        state: &AccessState,
        keeper: &PublicKey,
    ) -> Result<(Vec<(Entry, Receipt)>, AccessState), KeeperError> {
        let delta = self.after(state.position)?;
        let next = fold(state, &delta, keeper).map_err(KeeperError::Refused)?;
        Ok((delta, next))
    }

    fn insert(&self, entry: &Entry, receipt: &Receipt) -> Result<(), KeeperError> {
        self.db
            .execute(
                "INSERT INTO entries VALUES(?,?,?,?,?,?,?)",
                params![
                    int(receipt.position)?,
                    entry.op.as_slice(),
                    entry.encode(),
                    receipt.prev.as_slice(),
                    receipt.head.as_slice(),
                    int(receipt.generation)?,
                    receipt.signature.as_bytes().as_slice()
                ],
            )
            .map_err(storage)?;
        Ok(())
    }

    /// The stored send of `message`, checked against `keeper`'s signature.
    fn send(
        &self,
        message: &MessageId,
        keeper: &PublicKey,
    ) -> Result<Option<SendReceipt>, KeeperError> {
        let row: Option<SendRow> = self
            .db
            .query_row(
                "SELECT content, readers, head, generation, position, sig FROM sends WHERE message=?",
                [message.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()
            .map_err(storage)?;
        let Some((content, readers, head, generation, position, s)) = row else {
            return Ok(None);
        };
        if readers.len() % 16 != 0 {
            return Err(damaged());
        }
        let readers = readers
            .chunks(16)
            .map(|c| fixed(c.to_vec()))
            .collect::<Result<Vec<Stay>, _>>()?;
        let receipt = SendReceipt {
            intent: SendIntent {
                group: self.genesis.group,
                message: *message,
                content: fixed(content)?,
                readers,
                head: fixed(head)?,
                generation: count(generation)?,
            },
            position: count(position)?,
            signature: sig(&s)?,
        };
        receipt.verify(keeper).map_err(KeeperError::Refused)?;
        Ok(Some(receipt))
    }

    fn insert_send(&self, receipt: &SendReceipt) -> Result<(), KeeperError> {
        let intent = &receipt.intent;
        let readers: Vec<u8> = intent.readers.concat();
        self.db
            .execute(
                "INSERT INTO sends VALUES(?,?,?,?,?,?,?)",
                params![
                    intent.message.as_slice(),
                    intent.content.as_slice(),
                    readers,
                    intent.head.as_slice(),
                    int(intent.generation)?,
                    int(receipt.position)?,
                    receipt.signature.as_bytes().as_slice()
                ],
            )
            .map_err(storage)?;
        Ok(())
    }

    fn begin(&self) -> Result<(), KeeperError> {
        self.db.execute_batch("BEGIN IMMEDIATE").map_err(storage)
    }

    /// Commit on success, roll back otherwise. A failed commit is a failure.
    fn finish<T>(&self, out: Result<T, KeeperError>) -> Result<T, KeeperError> {
        match out {
            Ok(v) => match self.db.execute_batch("COMMIT") {
                Ok(()) => Ok(v),
                Err(_) => {
                    let _ = self.db.execute_batch("ROLLBACK");
                    Err(KeeperError::Unavailable)
                }
            },
            Err(e) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }
}

pub struct SqliteKeeper {
    store: Store,
    /// What this handle has checked and folded. The file may be ahead.
    mem: MemoryKeeper,
    /// When set, an entry is committed only after the witness acknowledged it.
    witness: Option<Box<dyn Witness>>,
    /// The witness acknowledged an entry whose commit here then failed: this
    /// keeper is behind its witness until it catches up from it.
    behind: bool,
}

impl SqliteKeeper {
    /// Open or create the keeper of one Group. A file made for another Group
    /// or owner, or one whose log doesn't check out, is refused.
    pub fn open(
        path: &Path,
        key: SoftwareKey,
        owner: &PublicKey,
        group: crate::GroupId,
        owner_stay: Stay,
        writer: crate::DeviceId,
    ) -> Result<Self, KeeperError> {
        let store = Store::open(path, owner, group, owner_stay, writer)?;
        let mem = MemoryKeeper::new(key, store.genesis.clone());
        let mut keeper = Self {
            store,
            mem,
            witness: None,
            behind: false,
        };
        keeper.sync()?;
        Ok(keeper)
    }

    /// Commit nothing the witness has not durably acknowledged first (W1).
    /// A keeper restarted behind its witness learns it on its next append
    /// (`RolledBack`) and recovers with [`Self::catch_up`].
    pub fn with_witness(mut self, witness: Box<dyn Witness>) -> Self {
        self.witness = Some(witness);
        self
    }

    pub fn public_key(&self) -> PublicKey {
        self.mem.public_key()
    }

    /// Take the confirmed entries this keeper lost from `witness`, checked
    /// against this keeper's own receipts, and commit them here.
    pub fn catch_up_from(&mut self, witness: &dyn Witness) -> Result<(), KeeperError> {
        self.store.begin()?;
        let out = self.catch_up_locked(witness);
        let (confirmed, next) = self.store.finish(out)?;
        if !confirmed.is_empty() {
            self.mem.record(confirmed, next);
        }
        self.behind = false;
        Ok(())
    }

    /// [`Self::catch_up_from`] this keeper's own witness.
    pub fn catch_up(&mut self) -> Result<(), KeeperError> {
        let witness = self.witness.take().ok_or(KeeperError::Unavailable)?;
        let out = self.catch_up_from(witness.as_ref());
        self.witness = Some(witness);
        out
    }

    fn catch_up_locked(
        &mut self,
        witness: &dyn Witness,
    ) -> Result<(Vec<(Entry, Receipt)>, AccessState), KeeperError> {
        self.sync()?;
        let confirmed = witness.since(self.mem.state().position)?;
        let next = fold(self.mem.state(), &confirmed, &self.mem.public_key())
            .map_err(KeeperError::Refused)?;
        for (entry, receipt) in &confirmed {
            self.store.insert(entry, receipt)?;
        }
        Ok((confirmed, next))
    }

    /// The file's confirmed entries after this handle's position, checked,
    /// and the state after them.
    fn ahead(&self) -> Result<(Vec<(Entry, Receipt)>, AccessState), KeeperError> {
        self.store.ahead(self.mem.state(), &self.mem.public_key())
    }

    fn sync(&mut self) -> Result<(), KeeperError> {
        let (delta, state) = self.ahead()?;
        if !delta.is_empty() {
            self.mem.record(delta, state);
        }
        Ok(())
    }

    fn append_locked(
        &mut self,
        entry: &Entry,
        generation: u64,
    ) -> Result<(Receipt, Option<AccessState>), KeeperError> {
        self.sync()?;
        // A writer fenced off may still read the receipt of its own op.
        if generation != self.mem.state().generation && self.mem.receipt(&entry.op)?.is_none() {
            return Err(KeeperError::Fenced {
                generation: self.mem.state().generation,
            });
        }
        match self.mem.prepare_append(entry)? {
            Prepared::Replay((receipt, _)) => Ok((receipt, None)),
            Prepared::New((receipt, next)) => {
                self.store.insert(entry, &receipt)?;
                // W1: the witness holds the same prefix, durably, before this
                // commits. If it refuses, the caller rolls back.
                if let Some(w) = self.witness.as_mut() {
                    w.acknowledge(entry, &receipt)?;
                }
                Ok((receipt, Some(next)))
            }
        }
    }

    fn stored_send(&self, message: &MessageId) -> Result<Option<SendReceipt>, KeeperError> {
        self.store.send(message, &self.mem.public_key())
    }

    fn send_locked(&mut self, intent: &SendIntent) -> Result<(SendReceipt, bool), KeeperError> {
        self.sync()?;
        // Another handle may have committed this message: the file decides.
        if let Some(first) = self.stored_send(&intent.message)? {
            return if same_send(&first.intent, intent) {
                Ok((first, false))
            } else {
                Err(KeeperError::Conflict)
            };
        }
        match self.mem.prepare_send(intent)? {
            Prepared::Replay(first) => Ok((first, false)),
            Prepared::New(receipt) => {
                self.store.insert_send(&receipt)?;
                // The witness holds the send before this commits. If it
                // refuses, the caller rolls back.
                if let Some(w) = self.witness.as_mut() {
                    w.acknowledge_send(&receipt)?;
                }
                Ok((receipt, true))
            }
        }
    }
}

impl Keeper for SqliteKeeper {
    /// With a witness, it acknowledges before the commit here (W1).
    fn append(&mut self, entry: &Entry, generation: u64) -> Result<Receipt, KeeperError> {
        if self.behind {
            return Err(KeeperError::RolledBack);
        }
        self.store.begin()?;
        let out = self.append_locked(entry, generation);
        let acked = self.witness.is_some() && matches!(&out, Ok((_, Some(_))));
        let (receipt, next) = match self.store.finish(out) {
            Ok(done) => done,
            Err(e) => {
                // The witness holds an entry this commit lost.
                if acked {
                    self.behind = true;
                }
                return Err(e);
            }
        };
        if let Some(next) = next {
            self.mem
                .record(vec![(entry.clone(), receipt.clone())], next);
        }
        Ok(receipt)
    }

    fn receipt(&self, op: &OpId) -> Result<Option<Receipt>, KeeperError> {
        let position: Option<i64> = self
            .store
            .db
            .query_row(
                "SELECT position FROM entries WHERE op=?",
                [op.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage)?;
        let Some(position) = position else {
            return Ok(None);
        };
        let mut found = self
            .store
            .rows(&format!("{ROW} WHERE position = ?"), position)?;
        let (_, receipt) = found.pop().ok_or_else(damaged)?;
        receipt
            .verify(&self.mem.public_key())
            .map_err(KeeperError::Refused)?;
        Ok(Some(receipt))
    }

    /// Never answers from a stale handle: what the file holds is folded first.
    fn head(&self, nonce: [u8; 32]) -> Result<HeadProof, KeeperError> {
        let (_, state) = self.ahead()?;
        self.mem.proof(&state, nonce)
    }

    fn commit_send(&mut self, intent: &SendIntent) -> Result<SendReceipt, KeeperError> {
        // Its head may be older than what the witness holds.
        if self.behind {
            return Err(KeeperError::RolledBack);
        }
        self.store.begin()?;
        let out = self.send_locked(intent);
        let (receipt, new) = self.store.finish(out)?;
        if new {
            self.mem.record_send(receipt.clone());
        }
        Ok(receipt)
    }

    fn sent(&self, message: &MessageId) -> Result<Option<SendReceipt>, KeeperError> {
        self.stored_send(message)
    }

    fn since(&self, position: u64) -> Result<Vec<(Entry, Receipt)>, KeeperError> {
        self.store.after(position)
    }
}

/// The witness's copy of the confirmed log (W1) on SQLite, under its own key.
///
/// It follows the rules in [`crate::witness`]: it checks the keeper's receipt
/// on its own, acknowledges only the next position after its own head, and
/// answers only after its own commit is durable (`synchronous=FULL`). On open
/// the whole log is checked again from genesis, against the keeper's key the
/// file was made for.
pub struct SqliteWitness {
    store: Store,
    key: SoftwareKey,
    keeper: PublicKey,
    /// What this handle has checked and folded. The file may be ahead.
    state: AccessState,
}

impl SqliteWitness {
    /// Open or create the witness of one Group's keeper. A file made for
    /// another Group, owner or keeper, or one whose log doesn't check out, is
    /// refused.
    pub fn open(
        path: &Path,
        key: SoftwareKey,
        keeper: &PublicKey,
        owner: &PublicKey,
        group: crate::GroupId,
        owner_stay: Stay,
        writer: crate::DeviceId,
    ) -> Result<Self, KeeperError> {
        let store = Store::open(path, owner, group, owner_stay, writer)?;
        store.bind_keeper(keeper)?;
        let state = store.genesis.clone();
        let mut witness = Self {
            store,
            key,
            keeper: *keeper,
            state,
        };
        witness.sync()?;
        Ok(witness)
    }

    /// The state this handle has confirmed.
    pub fn state(&self) -> &AccessState {
        &self.state
    }

    /// The send it holds under `message`.
    pub fn sent(&self, message: &MessageId) -> Result<Option<SendReceipt>, KeeperError> {
        self.store.send(message, &self.keeper)
    }

    fn acknowledge_send_locked(&mut self, receipt: &SendReceipt) -> Result<(), KeeperError> {
        self.sync()?;
        if let Some(first) = self.store.send(&receipt.intent.message, &self.keeper)? {
            return if same_send(&first.intent, &receipt.intent) {
                Ok(())
            } else {
                Err(KeeperError::Conflict)
            };
        }
        check_send(&self.state, receipt)?;
        self.store.insert_send(receipt)
    }

    /// Take confirmed entries it missed, from the keeper, checked the same
    /// way, and commit them.
    pub fn catch_up(&mut self, confirmed: &[(Entry, Receipt)]) -> Result<(), KeeperError> {
        self.store.begin()?;
        let out = self.catch_up_locked(confirmed);
        self.state = self.store.finish(out)?;
        Ok(())
    }

    fn catch_up_locked(
        &mut self,
        confirmed: &[(Entry, Receipt)],
    ) -> Result<AccessState, KeeperError> {
        self.sync()?;
        let next = fold(&self.state, confirmed, &self.keeper).map_err(KeeperError::Refused)?;
        for (entry, receipt) in confirmed {
            self.store.insert(entry, receipt)?;
        }
        Ok(next)
    }

    fn sync(&mut self) -> Result<(), KeeperError> {
        let (_, next) = self.store.ahead(&self.state, &self.keeper)?;
        self.state = next;
        Ok(())
    }

    fn acknowledge_locked(
        &mut self,
        entry: &Entry,
        receipt: &Receipt,
    ) -> Result<AccessState, KeeperError> {
        self.sync()?;
        let expected = self.state.position + 1;
        // It missed entries: hold until it catches up from the keeper.
        if receipt.position > expected {
            return Err(KeeperError::Unavailable);
        }
        // Held already: the same entry again is a lost answer; another one
        // means the keeper lost writes or was restored.
        if receipt.position < expected {
            let held = self.store.at(receipt.position)?;
            crate::witness::held_again(held.as_ref(), entry, receipt)?;
            return Ok(self.state.clone());
        }
        if receipt.prev != self.state.head {
            return Err(KeeperError::RolledBack);
        }
        let next = fold(
            &self.state,
            &[(entry.clone(), receipt.clone())],
            &self.keeper,
        )
        .map_err(|e| match e {
            Error::OutOfOrder => KeeperError::RolledBack,
            other => KeeperError::Refused(other),
        })?;
        self.store.insert(entry, receipt)?;
        Ok(next)
    }
}

impl Witness for SqliteWitness {
    /// Answers only once its own commit is durable.
    fn acknowledge(&mut self, entry: &Entry, receipt: &Receipt) -> Result<(), KeeperError> {
        receipt.verify(&self.keeper).map_err(KeeperError::Refused)?;
        self.store.begin()?;
        let out = self.acknowledge_locked(entry, receipt);
        self.state = self.store.finish(out)?;
        Ok(())
    }

    /// Answers only once its own commit is durable.
    fn acknowledge_send(&mut self, receipt: &SendReceipt) -> Result<(), KeeperError> {
        receipt.verify(&self.keeper).map_err(KeeperError::Refused)?;
        self.store.begin()?;
        let out = self.acknowledge_send_locked(receipt);
        self.store.finish(out)
    }

    /// Never answers from a stale handle: what the file holds is folded first.
    fn head(&self, nonce: [u8; 32]) -> Result<HeadProof, KeeperError> {
        let (_, state) = self.store.ahead(&self.state, &self.keeper)?;
        Ok(sign_proof(&self.key, &state, nonce))
    }

    fn public_key(&self) -> PublicKey {
        self.key.public_key()
    }

    fn since(&self, position: u64) -> Result<Vec<(Entry, Receipt)>, KeeperError> {
        self.store.after(position)
    }
}
