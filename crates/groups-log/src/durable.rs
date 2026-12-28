//! A keeper on SQLite, behind the same [`Keeper`] contract.
//!
//! Each write holds SQLite's write lock (`BEGIN IMMEDIATE`) from catching up
//! with the file to its commit, with `synchronous=FULL`. Memory changes only
//! after the commit, so a failed commit leaves nothing behind. Several handles
//! may share one file; two appends at one head can't both win. On open the
//! whole log is checked again from genesis.

use crate::entry::Entry;
use crate::fold::{fold, AccessState};
use crate::keeper::{
    same_send, HeadProof, Keeper, KeeperError, MemoryKeeper, Prepared, Receipt, SendIntent,
    SendReceipt,
};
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

pub struct SqliteKeeper {
    db: Connection,
    genesis: AccessState,
    /// What this handle has checked and folded. The file may be ahead.
    mem: MemoryKeeper,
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
        let mem = MemoryKeeper::new(key, genesis.clone());
        let mut keeper = Self { db, genesis, mem };
        keeper.sync()?;
        Ok(keeper)
    }

    pub fn public_key(&self) -> PublicKey {
        self.mem.public_key()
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

    /// The file's confirmed entries after this handle's position, checked,
    /// and the state after them.
    fn ahead(&self) -> Result<(Vec<(Entry, Receipt)>, AccessState), KeeperError> {
        let from = int(self.mem.state().position)?;
        let delta = self.rows(&format!("{ROW} WHERE position > ? ORDER BY position"), from)?;
        let state =
            fold(self.mem.state(), &delta, &self.mem.public_key()).map_err(KeeperError::Refused)?;
        Ok((delta, state))
    }

    fn sync(&mut self) -> Result<(), KeeperError> {
        let (delta, state) = self.ahead()?;
        if !delta.is_empty() {
            self.mem.record(delta, state);
        }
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
                Ok((receipt, Some(next)))
            }
        }
    }

    fn stored_send(&self, message: &MessageId) -> Result<Option<SendReceipt>, KeeperError> {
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
        receipt
            .verify(&self.mem.public_key())
            .map_err(KeeperError::Refused)?;
        Ok(Some(receipt))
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
                let readers: Vec<u8> = receipt.intent.readers.concat();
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
                Ok((receipt, true))
            }
        }
    }
}

impl Keeper for SqliteKeeper {
    /// No witness yet: W1 on the SQLite keeper is still to come.
    fn append(&mut self, entry: &Entry, generation: u64) -> Result<Receipt, KeeperError> {
        self.begin()?;
        let out = self.append_locked(entry, generation);
        let (receipt, next) = self.finish(out)?;
        if let Some(next) = next {
            self.mem
                .record(vec![(entry.clone(), receipt.clone())], next);
        }
        Ok(receipt)
    }

    fn receipt(&self, op: &OpId) -> Result<Option<Receipt>, KeeperError> {
        let position: Option<i64> = self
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
        let mut found = self.rows(&format!("{ROW} WHERE position = ?"), position)?;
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
        self.begin()?;
        let out = self.send_locked(intent);
        let (receipt, new) = self.finish(out)?;
        if new {
            self.mem.record_send(receipt.clone());
        }
        Ok(receipt)
    }

    fn sent(&self, message: &MessageId) -> Result<Option<SendReceipt>, KeeperError> {
        self.stored_send(message)
    }

    fn since(&self, position: u64) -> Result<Vec<(Entry, Receipt)>, KeeperError> {
        self.rows(
            &format!("{ROW} WHERE position > ? ORDER BY position"),
            int(position)?,
        )
    }
}
