//! The owner stream (permissions plan, stages 6–9): each member's own sealed
//! record of approvals, agreements, requests and receipts. See
//! `spaces_core::wire::owner` for the format and the sealing convention.
//!
//! The server holds ciphertext only and never opens it. Per (owner, stream)
//! entries form a hash chain; an append names the head it was made at and is
//! refused as stale when the head moved on. An intent digest is recorded once
//! per owner: the same intent again returns the first result, other content
//! under it conflicts. Only the owner's own devices may read or append; anyone
//! else gets `access_denied` before anything is looked up, so they learn
//! nothing, not even whether a stream exists. Each Group has its own file, so
//! nothing crosses Groups.
//!
//! An entry with an approval effect is stored only after [`Confirm`] (the
//! keeper) confirmed it, inside the same transaction: without a confirmation
//! the answer is [`Appended::Unconfirmed`] and nothing is stored.
use crate::{Connection, Id, Principal, RemoteSession, Result, Session};
use rusqlite::{params, OptionalExtension, TransactionBehavior::*};
use spaces_core::{
    wire::{
        owner::{
            commit_content, entry_hash, entry_id, Append, Appended, Entry, Found, Head, Page,
            ENTRY, GENESIS, MAX_ENTRIES, PAGE, PAGE_BYTES,
        },
        Hash,
    },
    Error::*,
};

/// What the keeper is asked to confirm before an effect entry is stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commit {
    pub group: Id,
    pub owner: Id,
    pub stream: Id,
    pub intent: Hash,
    /// `wire::owner::entry_id`: the keeper's message ID.
    pub entry: Id,
    /// `wire::owner::commit_content`: what the keeper signs.
    pub content: Hash,
    /// The Group's store revision the confirmation was decided at.
    pub revision: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmError {
    /// No confirmation now (keeper down, head moved, rolled back): store nothing.
    Unavailable,
    /// The keeper holds other content under this entry's ID.
    Conflict,
}

/// Confirms an effect entry apart from this server, before it is stored. The
/// same commit again must return the first confirmation, also after the
/// keeper's head moved, so a retry after a lost store commit converges.
pub trait Confirm {
    /// The encoded `wire::owner::KeeperReceipt`, already checked against the
    /// keeper's key.
    fn confirm(&mut self, commit: &Commit) -> std::result::Result<Vec<u8>, ConfirmError>;
}

/// Entries one member keeps in one Group, over all their streams. Not yet
/// counted in a limited Group's usage.
const MAX_OWNER_ENTRIES: i64 = 16_384;

fn tables(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS owner_entries (
            owner BLOB NOT NULL CHECK(length(owner)=16),
            stream BLOB NOT NULL CHECK(length(stream)=16),
            seq INTEGER NOT NULL CHECK(seq>0),
            prev BLOB NOT NULL CHECK(length(prev)=32),
            intent BLOB NOT NULL CHECK(length(intent)=32),
            sealed BLOB NOT NULL CHECK(length(sealed) BETWEEN 1 AND 32768),
            hash BLOB NOT NULL CHECK(length(hash)=32),
            effect INTEGER NOT NULL CHECK(effect IN (0,1)),
            receipt BLOB CHECK((receipt IS NULL)=(effect=0)),
            PRIMARY KEY(owner,stream,seq),
            UNIQUE(owner,intent)
         ) STRICT;",
    )?;
    Ok(())
}

fn exists(db: &Connection) -> Result<bool> {
    crate::bots::has_table(db, "owner_entries")
}

fn counter(n: i64) -> Result<u64> {
    u64::try_from(n).map_err(|_| crate::Error::Invalid)
}

fn integer(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| Limit.into())
}

/// Only a person's own devices, for their own streams. A bot is not one of
/// its owner's devices.
fn own(actor: &Principal, owner: Id) -> Result<()> {
    match actor {
        Principal::Person { id, .. } if *id == owner => Ok(()),
        _ => Err(Denied.into()),
    }
}

fn head(db: &Connection, owner: Id, stream: Id) -> Result<Head> {
    if !exists(db)? {
        return Ok(Head {
            seq: 0,
            head: GENESIS,
        });
    }
    let last = db
        .query_row(
            "SELECT seq,hash FROM owner_entries WHERE owner=? AND stream=? ORDER BY seq DESC LIMIT 1",
            params![owner, stream],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Hash>(1)?)),
        )
        .optional()?;
    Ok(match last {
        Some((seq, hash)) => Head {
            seq: counter(seq)?,
            head: hash,
        },
        None => Head {
            seq: 0,
            head: GENESIS,
        },
    })
}

fn owned(db: &Connection, owner: Id) -> Result<i64> {
    if !exists(db)? {
        return Ok(0);
    }
    Ok(db.query_row(
        "SELECT count(*) FROM owner_entries WHERE owner=?",
        [owner],
        |r| r.get(0),
    )?)
}

fn found(db: &Connection, owner: Id, intent: &Hash) -> Result<Option<(Found, Vec<u8>)>> {
    if !exists(db)? {
        return Ok(None);
    }
    db.query_row(
        "SELECT stream,seq,hash,effect,receipt,sealed FROM owner_entries WHERE owner=? AND intent=?",
        params![owner, intent],
        |r| {
            Ok((
                r.get::<_, Id>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Hash>(2)?,
                r.get::<_, bool>(3)?,
                r.get::<_, Option<Vec<u8>>>(4)?,
                r.get::<_, Vec<u8>>(5)?,
            ))
        },
    )
    .optional()?
    .map(|(stream, seq, hash, effect, receipt, sealed)| {
        Ok((
            Found {
                stream,
                seq: counter(seq)?,
                hash,
                effect,
                receipt,
            },
            sealed,
        ))
    })
    .transpose()
}

impl Session<'_> {
    /// Append to the caller's own stream if `expected` is its head. An
    /// intent stored before answers with its first result, wherever the
    /// head is now. An effect entry needs `confirm`; without it, or when the
    /// keeper does not confirm, nothing is stored.
    pub fn owner_append(
        &self,
        req: &Append,
        confirm: Option<&mut dyn Confirm>,
    ) -> Result<Appended> {
        self.transaction(Immediate, |db, actor| {
            own(&actor, req.owner)?;
            if req.sealed.is_empty() || req.sealed.len() > ENTRY {
                return Err(Limit.into());
            }
            if let Some((first, sealed)) = found(db, req.owner, &req.intent)? {
                if first.stream != req.stream || first.effect != req.effect || sealed != req.sealed
                {
                    return Err(Conflict.into());
                }
                return Ok(Appended::Recorded {
                    seq: first.seq,
                    hash: first.hash,
                    receipt: first.receipt,
                    replay: true,
                });
            }
            let now = head(db, req.owner, req.stream)?;
            if now.head != req.expected {
                return Ok(Appended::Stale {
                    seq: now.seq,
                    head: now.head,
                });
            }
            let seq = now.seq + 1;
            if seq > MAX_ENTRIES || owned(db, req.owner)? >= MAX_OWNER_ENTRIES {
                return Err(Limit.into());
            }
            let group = self.group;
            let receipt = if req.effect {
                let Some(confirm) = confirm else {
                    return Ok(Appended::Unconfirmed);
                };
                let commit = Commit {
                    group,
                    owner: req.owner,
                    stream: req.stream,
                    intent: req.intent,
                    entry: entry_id(group, req.owner, req.stream, &req.intent),
                    content: commit_content(
                        group,
                        req.owner,
                        req.stream,
                        &req.intent,
                        &req.sealed,
                        req.effect,
                    ),
                    revision: crate::view::revision(db)?,
                };
                let receipt = match confirm.confirm(&commit) {
                    Ok(receipt) => receipt,
                    Err(ConfirmError::Unavailable) => return Ok(Appended::Unconfirmed),
                    Err(ConfirmError::Conflict) => return Err(Conflict.into()),
                };
                // Vouched for by the Group's own authority, for exactly this
                // owner: a keeper's receipt, or locally this server's.
                let ours = crate::genesis::vouches(
                    db,
                    group,
                    &receipt,
                    commit.entry,
                    Some(&commit.content),
                    &[req.owner],
                    &[],
                    0,
                )?;
                if !ours {
                    return Ok(Appended::Unconfirmed);
                }
                Some(receipt)
            } else {
                None
            };
            let hash = entry_hash(
                group,
                req.owner,
                req.stream,
                seq,
                &now.head,
                &req.intent,
                &req.sealed,
                req.effect,
            );
            tables(db)?;
            db.execute(
                "INSERT INTO owner_entries VALUES(?,?,?,?,?,?,?,?,?)",
                params![
                    req.owner,
                    req.stream,
                    integer(seq)?,
                    now.head,
                    req.intent,
                    req.sealed,
                    hash,
                    req.effect,
                    receipt
                ],
            )?;
            Ok(Appended::Recorded {
                seq,
                hash,
                receipt,
                replay: false,
            })
        })
    }

    /// Entries of the caller's own stream after `after`, oldest first, in
    /// pages bounded by count and bytes.
    pub fn owner_load(&self, owner: Id, stream: Id, after: u64) -> Result<Page> {
        self.transaction(Deferred, |db, actor| {
            own(&actor, owner)?;
            let now = head(db, owner, stream)?;
            let mut page = Page {
                seq: now.seq,
                head: now.head,
                entries: Vec::new(),
                more: false,
            };
            if !exists(db)? || after >= now.seq {
                return Ok(page);
            }
            let mut q = db.prepare(
                "SELECT seq,prev,intent,sealed,hash,effect,receipt FROM owner_entries
                 WHERE owner=? AND stream=? AND seq>? ORDER BY seq LIMIT ?",
            )?;
            let rows = q.query_map(
                params![owner, stream, integer(after)?, integer(PAGE as u64 + 1)?],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Hash>(1)?,
                        r.get::<_, Hash>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, Hash>(4)?,
                        r.get::<_, bool>(5)?,
                        r.get::<_, Option<Vec<u8>>>(6)?,
                    ))
                },
            )?;
            let mut used = 0usize;
            for row in rows {
                let (seq, prev, intent, sealed, hash, effect, receipt) = row?;
                let size = sealed.len() + receipt.as_ref().map_or(0, Vec::len);
                // Always at least one entry, so a page moves forward.
                if page.entries.len() == PAGE
                    || (!page.entries.is_empty() && used + size > PAGE_BYTES)
                {
                    page.more = true;
                    break;
                }
                used += size;
                page.entries.push(Entry {
                    seq: counter(seq)?,
                    prev,
                    intent,
                    sealed,
                    hash,
                    effect,
                    receipt,
                });
            }
            Ok(page)
        })
    }

    /// The head of the caller's own stream.
    pub fn owner_current(&self, owner: Id, stream: Id) -> Result<Head> {
        self.transaction(Deferred, |db, actor| {
            own(&actor, owner)?;
            head(db, owner, stream)
        })
    }

    /// The entry the caller recorded under `intent`, in any of their streams.
    pub fn owner_lookup(&self, owner: Id, intent: &Hash) -> Result<Option<Found>> {
        self.transaction(Deferred, |db, actor| {
            own(&actor, owner)?;
            Ok(found(db, owner, intent)?.map(|(f, _)| f))
        })
    }
}

impl RemoteSession<'_> {
    pub fn owner_append(
        &self,
        req: &Append,
        confirm: Option<&mut dyn Confirm>,
    ) -> Result<Appended> {
        self.0.owner_append(req, confirm)
    }
    pub fn owner_load(&self, owner: Id, stream: Id, after: u64) -> Result<Page> {
        self.0.owner_load(owner, stream, after)
    }
    pub fn owner_current(&self, owner: Id, stream: Id) -> Result<Head> {
        self.0.owner_current(owner, stream)
    }
    pub fn owner_lookup(&self, owner: Id, intent: &Hash) -> Result<Option<Found>> {
        self.0.owner_lookup(owner, intent)
    }
}

/// A member left the Group: their own record goes with them.
pub(crate) fn forget_member(db: &Connection, member: Id) -> Result<()> {
    if exists(db)? {
        db.execute("DELETE FROM owner_entries WHERE owner=?", [member])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Error, Service, SoftwareKey};
    use spaces_core::{wire::owner::request_stream, Command};

    struct Fixture {
        _dir: tempfile::TempDir,
        service: Service,
        group: Id,
        owner: Id,
        bob: Id,
        ada_key: SoftwareKey,
        bob_key: SoftwareKey,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let ada_key = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let bob_key = SoftwareKey::from_secret_bytes(&[2; 32]).unwrap();
        let mut service = Service::open(dir.path()).unwrap();
        let g = service.create(&ada_key, [1; 16], "Atlas", "Ada").unwrap();
        let bob = service
            .session(g.group, &ada_key)
            .unwrap()
            .apply(
                [2; 16],
                1,
                Command::Admit {
                    display: "Bob".into(),
                    key: bob_key.public_key(),
                    admin: false,
                },
            )
            .unwrap()
            .id;
        Fixture {
            _dir: dir,
            service,
            group: g.group,
            owner: g.owner,
            bob,
            ada_key,
            bob_key,
        }
    }

    fn append(owner: Id, stream: Id, expected: Hash, intent: u8, sealed: u8) -> Append {
        Append {
            owner,
            stream,
            expected,
            intent: [intent; 32],
            sealed: vec![sealed; 8],
            effect: false,
        }
    }

    fn recorded(out: Appended) -> (u64, Hash, bool) {
        match out {
            Appended::Recorded {
                seq, hash, replay, ..
            } => (seq, hash, replay),
            other => panic!("not recorded: {other:?}"),
        }
    }

    fn denied<T: std::fmt::Debug>(r: Result<T>) {
        assert!(matches!(r, Err(Error::Policy(Denied))), "{r:?}");
    }

    struct Keeper {
        calls: usize,
        up: bool,
    }

    impl Confirm for Keeper {
        fn confirm(&mut self, c: &Commit) -> std::result::Result<Vec<u8>, ConfirmError> {
            self.calls += 1;
            if !self.up {
                return Err(ConfirmError::Unavailable);
            }
            Ok(spaces_core::wire::owner::KeeperReceipt {
                group: c.group,
                message: c.entry,
                content: c.content,
                readers: vec![c.owner],
                head: [0; 32],
                generation: 1,
                position: 1,
                signature: vec![0; 64],
            }
            .encode())
        }
    }

    #[test]
    fn a_stale_predecessor_stores_nothing_and_names_the_head() {
        let f = fixture();
        let s = f.service.session(f.group, &f.ada_key).unwrap();
        let stream = request_stream(f.group, [7; 16]);
        let (seq, h1, _) = recorded(
            s.owner_append(&append(f.owner, stream, GENESIS, 1, 1), None)
                .unwrap(),
        );
        assert_eq!(seq, 1);
        // Another device decided at the empty head: refused, told the head.
        let stale = s
            .owner_append(&append(f.owner, stream, GENESIS, 2, 2), None)
            .unwrap();
        assert_eq!(stale, Appended::Stale { seq: 1, head: h1 });
        assert_eq!(
            s.owner_current(f.owner, stream).unwrap(),
            Head { seq: 1, head: h1 }
        );
        // After loading the head it goes on.
        let (seq, h2, _) = recorded(
            s.owner_append(&append(f.owner, stream, h1, 2, 2), None)
                .unwrap(),
        );
        assert_eq!(seq, 2);
        let page = s.owner_load(f.owner, stream, 0).unwrap();
        assert_eq!(page.seq, 2);
        assert_eq!(page.head, h2);
        assert_eq!(page.entries.len(), 2);
        assert_eq!(page.entries[1].prev, h1);
        assert!(!page.more);
        assert_eq!(
            spaces_core::wire::owner::verify_page(f.group, f.owner, stream, (0, GENESIS), &page)
                .unwrap(),
            (2, h2)
        );
        assert!(s.owner_load(f.owner, stream, 2).unwrap().entries.is_empty());
    }

    #[test]
    fn the_same_intent_again_returns_the_first_result_after_the_head_moved() {
        let f = fixture();
        let s = f.service.session(f.group, &f.ada_key).unwrap();
        let stream = request_stream(f.group, [7; 16]);
        let first = append(f.owner, stream, GENESIS, 1, 1);
        let (seq, h1, replay) = recorded(s.owner_append(&first, None).unwrap());
        assert!(!replay);
        recorded(
            s.owner_append(&append(f.owner, stream, h1, 2, 2), None)
                .unwrap(),
        );
        // The first answer was lost; the retry names the old head.
        assert_eq!(
            recorded(s.owner_append(&first, None).unwrap()),
            (seq, h1, true)
        );
        let found = s.owner_lookup(f.owner, &first.intent).unwrap().unwrap();
        assert_eq!((found.stream, found.seq, found.hash), (stream, 1, h1));
        assert_eq!(s.owner_lookup(f.owner, &[9; 32]).unwrap(), None);
        assert_eq!(s.owner_current(f.owner, stream).unwrap().seq, 2);
    }

    #[test]
    fn other_content_under_the_same_intent_conflicts() {
        let f = fixture();
        let s = f.service.session(f.group, &f.ada_key).unwrap();
        let stream = request_stream(f.group, [7; 16]);
        let (_, h1, _) = recorded(
            s.owner_append(&append(f.owner, stream, GENESIS, 1, 1), None)
                .unwrap(),
        );
        let conflict =
            |r: Result<Appended>| assert!(matches!(r, Err(Error::Policy(Conflict))), "{r:?}");
        // Other bytes, another stream, or another effect under intent 1.
        conflict(s.owner_append(&append(f.owner, stream, h1, 1, 2), None));
        let other = request_stream(f.group, [8; 16]);
        conflict(s.owner_append(&append(f.owner, other, GENESIS, 1, 1), None));
        let mut effect = append(f.owner, stream, h1, 1, 1);
        effect.effect = true;
        conflict(s.owner_append(&effect, None));
        assert_eq!(s.owner_current(f.owner, stream).unwrap().seq, 1);
        assert_eq!(s.owner_current(f.owner, other).unwrap().seq, 0);
    }

    #[test]
    fn another_member_is_denied_and_learns_nothing() {
        let f = fixture();
        let ada = f.service.session(f.group, &f.ada_key).unwrap();
        let bob = f.service.session(f.group, &f.bob_key).unwrap();
        let stream = request_stream(f.group, [7; 16]);
        let a = append(f.owner, stream, GENESIS, 1, 1);
        let (_, h1, _) = recorded(ada.owner_append(&a, None).unwrap());
        // The same answer for a stream that exists and one that does not.
        let missing = request_stream(f.group, [8; 16]);
        for s in [stream, missing] {
            denied(bob.owner_load(f.owner, s, 0));
            denied(bob.owner_current(f.owner, s));
            denied(bob.owner_append(&append(f.owner, s, GENESIS, 3, 3), None));
            denied(bob.owner_append(&append(f.owner, s, h1, 3, 3), None));
        }
        denied(bob.owner_lookup(f.owner, &a.intent));
        denied(bob.owner_lookup(f.owner, &[9; 32]));
        // Replaying Ada's exact append gets Bob nothing either.
        denied(bob.owner_append(&a, None));
        // Bob's own stream of the same ID is his alone.
        let (seq, _, _) = recorded(
            bob.owner_append(&append(f.bob, stream, GENESIS, 1, 5), None)
                .unwrap(),
        );
        assert_eq!(seq, 1);
        assert_eq!(
            ada.owner_current(f.owner, stream).unwrap(),
            Head { seq: 1, head: h1 }
        );
        denied(ada.owner_load(f.bob, stream, 0));
    }

    #[test]
    fn another_group_holds_nothing_of_it() {
        let mut f = fixture();
        let stream = request_stream(f.group, [7; 16]);
        let a = append(f.owner, stream, GENESIS, 1, 1);
        recorded(
            f.service
                .session(f.group, &f.ada_key)
                .unwrap()
                .owner_append(&a, None)
                .unwrap(),
        );
        let other = f
            .service
            .create(&f.ada_key, [3; 16], "Borealis", "Ada")
            .unwrap();
        let s = f.service.session(other.group, &f.ada_key).unwrap();
        // The first Group's member ID means nothing here.
        denied(s.owner_load(f.owner, stream, 0));
        denied(s.owner_lookup(f.owner, &a.intent));
        // Ada's own member here sees an empty stream and no intent.
        assert_eq!(
            s.owner_current(other.owner, stream).unwrap(),
            Head {
                seq: 0,
                head: GENESIS
            }
        );
        assert_eq!(s.owner_lookup(other.owner, &a.intent).unwrap(), None);
    }

    #[test]
    fn an_effect_is_stored_only_once_confirmed() {
        let f = fixture();
        let s = f.service.session(f.group, &f.ada_key).unwrap();
        let stream = request_stream(f.group, [7; 16]);
        let mut a = append(f.owner, stream, GENESIS, 1, 1);
        a.effect = true;
        // No keeper, or a keeper that does not answer: nothing stored.
        assert_eq!(s.owner_append(&a, None).unwrap(), Appended::Unconfirmed);
        let mut keeper = Keeper {
            calls: 0,
            up: false,
        };
        assert_eq!(
            s.owner_append(&a, Some(&mut keeper)).unwrap(),
            Appended::Unconfirmed
        );
        assert_eq!(s.owner_current(f.owner, stream).unwrap().seq, 0);
        assert_eq!(s.owner_lookup(f.owner, &a.intent).unwrap(), None);
        keeper.up = true;
        let out = s.owner_append(&a, Some(&mut keeper)).unwrap();
        let content = commit_content(f.group, f.owner, stream, &a.intent, &a.sealed, true).to_vec();
        let Appended::Recorded {
            receipt,
            replay: false,
            ..
        } = out
        else {
            panic!("{out:?}");
        };
        let stored =
            spaces_core::wire::owner::KeeperReceipt::decode(receipt.as_deref().unwrap()).unwrap();
        assert_eq!(stored.content.as_slice(), content.as_slice());
        assert_eq!(stored.readers, vec![f.owner]);
        // A retry replays the stored receipt without asking the keeper again.
        let calls = keeper.calls;
        let Appended::Recorded {
            receipt: again,
            replay: true,
            ..
        } = s.owner_append(&a, Some(&mut keeper)).unwrap()
        else {
            panic!("not a replay");
        };
        assert_eq!(again, receipt);
        assert_eq!(keeper.calls, calls);
        let page = s.owner_load(f.owner, stream, 0).unwrap();
        assert_eq!(page.entries[0].receipt, receipt);
        // The keeper is never asked for an entry without an effect.
        let h = page.head;
        recorded(
            s.owner_append(&append(f.owner, stream, h, 2, 2), Some(&mut keeper))
                .unwrap(),
        );
        assert_eq!(keeper.calls, calls);
    }

    #[test]
    fn a_departed_members_record_is_forgotten() {
        let f = fixture();
        let bob = f.service.session(f.group, &f.bob_key).unwrap();
        let stream = request_stream(f.group, [7; 16]);
        recorded(
            bob.owner_append(&append(f.bob, stream, GENESIS, 1, 1), None)
                .unwrap(),
        );
        f.service
            .with(f.group, |db| forget_member(db, f.bob))
            .unwrap();
        let left: i64 = f
            .service
            .with(f.group, |db| {
                Ok(db.query_row("SELECT count(*) FROM owner_entries", [], |r| r.get(0))?)
            })
            .unwrap();
        assert_eq!(left, 0);
    }
}
