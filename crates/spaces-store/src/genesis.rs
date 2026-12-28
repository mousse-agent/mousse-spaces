//! The signed first entry of a Group's access log, made at creation (Groups
//! stage 4).
//!
//! [`allow`] runs inside `seed`, in the creating transaction, and is the only
//! thing that lets a Group take a record: a Group without that mark never
//! takes one, whoever asks. The record is accepted once, from the device that
//! created the Group while it is still the owner's active device; the same
//! bytes again are an answer, other bytes a conflict. A Group without a
//! stored record has no verified authority, and private actions are denied.
//!
//! [`StoredGenesis::owner_unchanged`] is the fence: once ownership moved or
//! the creating device was revoked, the record no longer describes the
//! Group and nothing should be built from it. One exception, for signed
//! Local authority only (spec/local-owner-transfer.md): ownership that
//! moved only through this store's own authenticated transfers
//! ([`Transfer`], recorded by `apply` in the same transaction as the owner
//! term) keeps the Group's Local authority ([`attested`]).
use crate::{Connection, Id, Principal, RemoteSession, Result, Service, Session};
use rusqlite::{params, OptionalExtension, TransactionBehavior::*};
use spaces_core::{wire::genesis::GenesisRecord, Error::*};

fn tables(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS genesis_allowed (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS genesis (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            owner BLOB NOT NULL CHECK(length(owner)=16),
            device BLOB NOT NULL CHECK(length(device)=65),
            signed BLOB NOT NULL
         ) STRICT;",
    )?;
    Ok(())
}

/// Mark a Group being created now as one that may take a genesis. Called
/// from `seed`, in the creating transaction.
pub(crate) fn allow(tx: &Connection) -> Result<()> {
    tables(tx)?;
    tx.execute("INSERT INTO genesis_allowed VALUES(1)", [])?;
    Ok(())
}

fn allowed(db: &Connection) -> Result<bool> {
    if !crate::bots::has_table(db, "genesis_allowed")? {
        return Ok(false);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM genesis_allowed WHERE singleton=1)",
        [],
        |r| r.get(0),
    )?)
}

/// The device key of the revision-1 receipt, the one that created the Group.
fn creator(db: &Connection) -> Result<Vec<u8>> {
    Ok(
        db.query_row("SELECT actor FROM receipts WHERE revision=1", [], |r| {
            r.get(0)
        })?,
    )
}

/// The active owner's member ID.
fn owner(db: &Connection) -> Result<Id> {
    Ok(db.query_row(
        "SELECT id FROM members WHERE role='owner' AND active",
        [],
        |r| r.get(0),
    )?)
}

/// A stored genesis and whether it still describes the Group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredGenesis {
    /// The signed record, as the creating device sent it.
    pub signed: Vec<u8>,
    /// The Group is still in its original owner term: no ownership transfer
    /// was ever recorded (owner term 0, no `owner_transfers` row), the owner
    /// is still the member the record names, and the device that signed it
    /// is still theirs and not revoked. A return to the original owner is
    /// not unchanged: any later term needs the transfer chain ([`attested`]).
    pub owner_unchanged: bool,
}

pub(crate) fn stored(db: &Connection) -> Result<Option<StoredGenesis>> {
    if !crate::bots::has_table(db, "genesis")? {
        return Ok(None);
    }
    let row = db
        .query_row(
            "SELECT owner,device,signed FROM genesis WHERE singleton=1",
            [],
            |r| {
                Ok((
                    r.get::<_, Id>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .optional()?;
    let Some((stay, device, signed)) = row else {
        return Ok(None);
    };
    // The original term only: any recorded transfer or later term, even a
    // return to the founder, is a change (spec/local-owner-transfer.md).
    let original = owner_term(db)? == 0 && transfers(db)?.is_empty();
    Ok(Some(StoredGenesis {
        signed,
        owner_unchanged: original && owner_unchanged(db, stay, &device)?,
    }))
}

/// The store revision at which the current owner's term began: the last
/// ownership transfer, or 0 for the creating owner.
pub(crate) fn owner_term(db: &Connection) -> Result<u64> {
    if !crate::bots::has_table(db, "owner_term")? {
        return Ok(0);
    }
    let term: i64 = db.query_row(
        "SELECT revision FROM owner_term WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    u64::try_from(term).map_err(|_| crate::Error::Invalid)
}

pub(crate) fn set_owner_term(db: &Connection, revision: u64) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS owner_term (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            revision INTEGER NOT NULL CHECK(revision>=0)
         ) STRICT;",
    )?;
    let revision = i64::try_from(revision).map_err(|_| Limit)?;
    db.execute(
        "INSERT INTO owner_term VALUES(1,?) ON CONFLICT(singleton) DO UPDATE SET revision=excluded.revision",
        [revision],
    )?;
    Ok(())
}

/// One authenticated ownership transfer, as `apply` committed it: the
/// owner's `TransferOwner` (its device is that revision's receipt actor) and
/// the successor's own signed acceptance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// The store revision the transfer committed at: the new owner's term.
    pub revision: u64,
    pub op: Id,
    pub previous: Id,
    /// The authorizing owner's device key (SEC1), the receipt's actor.
    pub owner_device: Vec<u8>,
    pub successor: Id,
    /// The successor's signed `wire::Acceptance`.
    pub acceptance: Vec<u8>,
    /// The successor's device key (SEC1) that signed it.
    pub accepting_device: Vec<u8>,
}

fn transfer_table(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS owner_transfers (
            revision INTEGER PRIMARY KEY CHECK(revision>0),
            op BLOB NOT NULL CHECK(length(op)=16),
            previous BLOB NOT NULL CHECK(length(previous)=16),
            owner_device BLOB NOT NULL,
            successor BLOB NOT NULL CHECK(length(successor)=16),
            acceptance BLOB NOT NULL,
            accepting_device BLOB NOT NULL
         ) STRICT;",
    )?;
    Ok(())
}

/// Record a transfer, in the committing transaction of its `TransferOwner`.
pub(crate) fn record_transfer(db: &Connection, t: &Transfer) -> Result<()> {
    transfer_table(db)?;
    let revision = i64::try_from(t.revision).map_err(|_| Limit)?;
    db.execute(
        "INSERT INTO owner_transfers VALUES(?,?,?,?,?,?,?)",
        params![
            revision,
            t.op,
            t.previous,
            t.owner_device,
            t.successor,
            t.acceptance,
            t.accepting_device
        ],
    )?;
    Ok(())
}

/// Every recorded transfer, oldest first.
pub(crate) fn transfers(db: &Connection) -> Result<Vec<Transfer>> {
    if !crate::bots::has_table(db, "owner_transfers")? {
        return Ok(Vec::new());
    }
    let mut q = db.prepare(
        "SELECT revision,op,previous,owner_device,successor,acceptance,accepting_device
         FROM owner_transfers ORDER BY revision",
    )?;
    let rows = q.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, Id>(1)?,
            r.get::<_, Id>(2)?,
            r.get::<_, Vec<u8>>(3)?,
            r.get::<_, Id>(4)?,
            r.get::<_, Vec<u8>>(5)?,
            r.get::<_, Vec<u8>>(6)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (revision, op, previous, owner_device, successor, acceptance, accepting_device) = row?;
        out.push(Transfer {
            revision: u64::try_from(revision).map_err(|_| crate::Error::Invalid)?,
            op,
            previous,
            owner_device,
            successor,
            acceptance,
            accepting_device,
        });
    }
    Ok(out)
}

/// Whether ownership reached the current active owner from the owner the
/// genesis names only through this store's own authenticated transfers:
/// each one the receipt of an owner's `TransferOwner` at its revision, with
/// the successor's acceptance for this Group, that op and the revision
/// before it, signed by a device of the successor's; one unbroken chain
/// from the genesis owner to the active owner; the last at exactly the
/// owner term, within the current revision. A term alone, a changed owner
/// alone or a broken chain is not: no Local authority from it.
pub(crate) fn attested(db: &Connection, group: Id, record: &GenesisRecord) -> Result<bool> {
    let chain = transfers(db)?;
    let Some(last) = chain.last() else {
        return Ok(false);
    };
    if owner_term(db)? != last.revision || last.revision > crate::view::revision(db)? {
        return Ok(false);
    }
    let Ok(current) = owner(db) else {
        return Ok(false);
    };
    let mut holder = record.owner_stay;
    for t in &chain {
        if t.previous != holder {
            return Ok(false);
        }
        // The receipt of the owner's TransferOwner at exactly this revision
        // (the term), in this Group's own store: its actor is the recorded
        // authorizing device, its op the transfer's, and its result the
        // successor the command named. A receipt that differs in any of
        // them is no evidence.
        let receipt: Option<(Vec<u8>, Id, Vec<u8>)> = db
            .query_row(
                "SELECT actor,op,result FROM receipts WHERE revision=?",
                [i64::try_from(t.revision).map_err(|_| Limit)?],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if receipt != Some((t.owner_device.clone(), t.op, t.successor.to_vec())) {
            return Ok(false);
        }
        // That device was the previous owner's own.
        let owners_device: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM devices WHERE pub=? AND member_id=?)",
            params![t.owner_device, t.previous],
            |r| r.get(0),
        )?;
        if !owners_device {
            return Ok(false);
        }
        let successors_device: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM devices WHERE pub=? AND member_id=?)",
            params![t.accepting_device, t.successor],
            |r| r.get(0),
        )?;
        let accepted = successors_device
            && spaces_core::PublicKey::from_sec1(&t.accepting_device)
                .ok()
                .and_then(|k| spaces_core::wire::Acceptance::verify(&t.acceptance, k).ok())
                .is_some_and(|a| {
                    a.group == group
                        && a.op == t.op
                        && a.successor == t.successor
                        && a.revision.checked_add(1) == Some(t.revision)
                });
        if !accepted {
            return Ok(false);
        }
        holder = t.successor;
    }
    Ok(holder == current)
}

/// Who vouches for a Group's releases and confirmations, from its stored
/// genesis as the owner signed it. Anything short of a verified record for
/// this Group, its owner and creating device unchanged, is `Unspecified`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authority {
    /// No usable genesis, or one that names neither (older or partial).
    Unspecified,
    /// Local authority: this server, signing as `writer` (the key whose
    /// fingerprint the genesis names).
    Local { writer: [u8; 32] },
    /// The owner-named keeper and witness.
    Keepers,
}

/// The Group's [`Authority`], read in the caller's transaction.
pub(crate) fn authority(db: &Connection, group: Id) -> Result<Authority> {
    use spaces_core::wire::genesis::Authority as Signed;
    let Some(stored) = stored(db)? else {
        return Ok(Authority::Unspecified);
    };
    let Ok(record) = GenesisRecord::verify_stored(&stored.signed) else {
        return Ok(Authority::Unspecified);
    };
    if record.group != group {
        return Ok(Authority::Unspecified);
    }
    Ok(match record.authority() {
        // Signed Local authority survives an owner change only through this
        // store's authenticated transfers; the writer is the genesis's own.
        Signed::Local if stored.owner_unchanged || attested(db, group, &record)? => {
            Authority::Local {
                writer: record.writer,
            }
        }
        // Keepers: any owner change fences, as before.
        Signed::Keepers(_) if stored.owner_unchanged => Authority::Keepers,
        Signed::Local | Signed::Keepers(_) | Signed::Unspecified => Authority::Unspecified,
    })
}

/// Whether `receipt` vouches for `message` with `content` to exactly
/// `readers` (and, locally, exactly `bots` at `epoch`) in `group`, by the
/// Group's own authority: a local receipt signed by the genesis writer in a
/// local Group, decided no later than now; a keeper receipt otherwise. A
/// local receipt is never accepted where a keeper is, nor the other way.
/// `content: None` skips the content (a publication's receipt, admitted
/// again with its reply).
#[allow(clippy::too_many_arguments)]
pub(crate) fn vouches(
    db: &Connection,
    group: Id,
    receipt: &[u8],
    message: Id,
    content: Option<&spaces_core::wire::Hash>,
    readers: &[Id],
    bots: &[Id],
    epoch: u64,
) -> Result<bool> {
    use spaces_core::wire::{local::LocalReceipt, owner::KeeperReceipt};
    Ok(match authority(db, group)? {
        Authority::Local { writer } => {
            let revision = crate::view::revision(db)?;
            let term = owner_term(db)?;
            LocalReceipt::open(receipt, &writer).is_ok_and(|l| {
                l.group == group
                    && l.message == message
                    && content.is_none_or(|c| l.content == *c)
                    && l.readers == readers
                    && l.bots == bots
                    && l.epoch == epoch
                    && l.revision <= revision
                    // Decided in the current owner's term: an earlier
                    // term's approval or release is stale after a transfer.
                    && l.revision >= term
            })
        }
        Authority::Keepers | Authority::Unspecified => {
            KeeperReceipt::decode(receipt).is_ok_and(|k| {
                k.group == group
                    && k.message == message
                    && content.is_none_or(|c| k.content == *c)
                    && k.readers == readers
            })
        }
    })
}

/// Whether the active owner is still `stay` and `device` is still one of
/// their devices, not revoked.
pub(crate) fn owner_unchanged(db: &Connection, stay: Id, device: &[u8]) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM members m JOIN devices d ON d.member_id=m.id
          WHERE m.id=? AND m.role='owner' AND m.active AND d.pub=? AND NOT d.revoked)",
        params![stay, device],
        |r| r.get(0),
    )?)
}

impl Session<'_> {
    /// Store the Group's signed genesis. Accepted only for a Group marked at
    /// creation, from the device that created it while it is the active
    /// owner's device, naming this Group, that owner and that device. Once
    /// stored, the same bytes again succeed and any other bytes conflict.
    pub fn submit_genesis(&self, signed: &[u8]) -> Result<()> {
        self.transaction(Immediate, |db, actor| {
            let Principal::Person { id: me, role, .. } = &actor else {
                return Err(Denied.into());
            };
            if !allowed(db)? || role != "owner" || *me != owner(db)? {
                return Err(Denied.into());
            }
            let key = self.key.as_bytes().as_slice();
            if creator(db)? != key {
                return Err(Denied.into());
            }
            // The server checked the signature already; this is the store's own.
            let record = GenesisRecord::verify(signed, self.key).map_err(|_| Denied)?;
            if record.group != self.group || record.owner_stay != *me {
                return Err(Denied.into());
            }
            if let Some(held) = stored(db)? {
                return if held.signed == signed {
                    Ok(())
                } else {
                    Err(Conflict.into())
                };
            }
            db.execute(
                "INSERT INTO genesis VALUES(1,?,?,?)",
                params![me, key, signed],
            )?;
            Ok(())
        })
    }

    /// The stored genesis, for any member or bot of the Group.
    pub fn genesis(&self) -> Result<Option<StoredGenesis>> {
        self.transaction(Deferred, |db, _| stored(db))
    }

    /// The store revision the current owner's term began at (0: the
    /// creating owner), for any member: agreements bind to it.
    pub fn owner_term(&self) -> Result<u64> {
        self.transaction(Deferred, |db, _| owner_term(db))
    }

    /// The recorded ownership transfers, oldest first, and the active owner:
    /// what a client checks for itself before it accepts a Local Group's
    /// owner change (`group.info` field 6, key 3).
    pub fn owner_transfers(&self) -> Result<(Vec<Transfer>, Option<Id>)> {
        self.transaction(Deferred, |db, _| Ok((transfers(db)?, owner(db).ok())))
    }

    /// The Group's [`Authority`] now, with its store revision.
    pub fn authority(&self) -> Result<(Authority, u64)> {
        let group = self.group;
        self.transaction(Deferred, |db, _| {
            Ok((authority(db, group)?, crate::view::revision(db)?))
        })
    }
}

impl RemoteSession<'_> {
    /// See [`Session::submit_genesis`].
    pub fn submit_genesis(&self, signed: &[u8]) -> Result<()> {
        self.0.submit_genesis(signed)
    }

    /// See [`Session::genesis`].
    pub fn genesis(&self) -> Result<Option<StoredGenesis>> {
        self.0.genesis()
    }

    /// See [`Session::authority`].
    pub fn authority(&self) -> Result<(Authority, u64)> {
        self.0.authority()
    }

    /// See [`Session::owner_term`].
    pub fn owner_term(&self) -> Result<u64> {
        self.0.owner_term()
    }

    /// See [`Session::owner_transfers`].
    pub fn owner_transfers(&self) -> Result<(Vec<Transfer>, Option<Id>)> {
        self.0.owner_transfers()
    }
}

impl Service {
    /// The stored genesis of a published Group, without a session: for the
    /// server's own gate. `None` for a Group without one.
    pub fn genesis(&self, group: Id) -> Result<Option<StoredGenesis>> {
        self.with(group, |db| stored(db))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SoftwareKey;
    use spaces_core::wire::genesis::GenesisRecord;

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    fn setup() -> (tempfile::TempDir, Service, SoftwareKey, crate::Created) {
        let tmp = tempfile::tempdir().unwrap();
        let mut service = Service::open(tmp.path()).unwrap();
        let owner = key(1);
        let created = service.create(&owner, [7; 16], "Atlas", "Mina").unwrap();
        (tmp, service, owner, created)
    }

    fn record(created: &crate::Created, device: &SoftwareKey) -> GenesisRecord {
        GenesisRecord {
            group: created.group,
            owner_device: device.public_key(),
            owner_stay: created.owner,
            writer: key(9).public_key().fingerprint(),
            created_at: 1,
            keepers: None,
            local: false,
        }
    }

    #[test]
    fn the_creating_owner_device_stores_it_once() {
        let (_tmp, service, owner, created) = setup();
        let signed = record(&created, &owner).signed_with(&owner).unwrap();
        let session = service.session(created.group, &owner).unwrap();
        assert_eq!(session.genesis().unwrap(), None);
        session.submit_genesis(&signed).unwrap();
        // The same bytes again: an answer, not an error.
        session.submit_genesis(&signed).unwrap();
        let stored = service.genesis(created.group).unwrap().unwrap();
        assert_eq!(stored.signed, signed);
        assert!(stored.owner_unchanged);
        // Other bytes, even a valid record, conflict.
        let mut later = record(&created, &owner);
        later.created_at = 2;
        assert!(matches!(
            session.submit_genesis(&later.signed_with(&owner).unwrap()),
            Err(crate::Error::Policy(Conflict))
        ));
        assert_eq!(
            service.genesis(created.group).unwrap().unwrap().signed,
            signed
        );
    }

    #[test]
    fn records_naming_something_else_are_refused() {
        let (_tmp, service, owner, created) = setup();
        let session = service.session(created.group, &owner).unwrap();
        let mut other_group = record(&created, &owner);
        other_group.group = [0; 16];
        let mut other_owner = record(&created, &owner);
        other_owner.owner_stay = [0; 16];
        for r in [other_group, other_owner] {
            assert!(matches!(
                session.submit_genesis(&r.signed_with(&owner).unwrap()),
                Err(crate::Error::Policy(Denied))
            ));
        }
        // Signed by another key than the session's.
        let stranger = key(2);
        let foreign = record(&created, &stranger).signed_with(&stranger).unwrap();
        assert!(matches!(
            session.submit_genesis(&foreign),
            Err(crate::Error::Policy(Denied))
        ));
        assert!(matches!(
            session.submit_genesis(b"not a record"),
            Err(crate::Error::Policy(Denied))
        ));
        assert_eq!(service.genesis(created.group).unwrap(), None);
    }

    #[test]
    fn a_group_without_the_creation_mark_never_takes_one() {
        let (_tmp, service, owner, created) = setup();
        // Without the mark seed sets at creation.
        service
            .with(created.group, |db| {
                db.execute("DELETE FROM genesis_allowed", [])?;
                Ok(())
            })
            .unwrap();
        let signed = record(&created, &owner).signed_with(&owner).unwrap();
        let session = service.session(created.group, &owner).unwrap();
        assert!(matches!(
            session.submit_genesis(&signed),
            Err(crate::Error::Policy(Denied))
        ));
        assert_eq!(service.genesis(created.group).unwrap(), None);
    }

    #[test]
    fn an_owner_change_fences_the_record() {
        let (_tmp, service, owner, created) = setup();
        let signed = record(&created, &owner).signed_with(&owner).unwrap();
        service
            .session(created.group, &owner)
            .unwrap()
            .submit_genesis(&signed)
            .unwrap();
        // Ownership moves to another member.
        service
            .with(created.group, |db| {
                db.execute(
                    "UPDATE members SET role='member' WHERE id=?",
                    [created.owner],
                )?;
                db.execute(
                    "INSERT INTO members(id,display,role) VALUES(?,'Ada','owner')",
                    [[5u8; 16]],
                )?;
                Ok(())
            })
            .unwrap();
        let stored = service.genesis(created.group).unwrap().unwrap();
        assert!(!stored.owner_unchanged);
    }

    #[test]
    fn a_revoked_creating_device_fences_the_record() {
        let (_tmp, service, owner, created) = setup();
        let signed = record(&created, &owner).signed_with(&owner).unwrap();
        service
            .session(created.group, &owner)
            .unwrap()
            .submit_genesis(&signed)
            .unwrap();
        service
            .with(created.group, |db| {
                db.execute("UPDATE devices SET revoked=1", [])?;
                Ok(())
            })
            .unwrap();
        assert!(
            !service
                .genesis(created.group)
                .unwrap()
                .unwrap()
                .owner_unchanged
        );
    }

    // ——— Local authority across an authenticated transfer ———

    const NOW: u64 = 1_000_000;

    fn local(created: &crate::Created, device: &SoftwareKey) -> GenesisRecord {
        GenesisRecord {
            local: true,
            ..record(created, device)
        }
    }

    /// A Local Group with Ada (key 2) admitted, its genesis stored.
    fn local_group() -> (tempfile::TempDir, Service, SoftwareKey, crate::Created, Id) {
        let (tmp, service, owner, created) = setup();
        let signed = local(&created, &owner).signed_with(&owner).unwrap();
        let session = service.session(created.group, &owner).unwrap();
        session.submit_genesis(&signed).unwrap();
        let ada = admit(&service, &created, &owner, 2, [2; 16]);
        (tmp, service, owner, created, ada)
    }

    fn admit(service: &Service, created: &crate::Created, by: &SoftwareKey, n: u8, op: Id) -> Id {
        let session = service.session(created.group, by).unwrap();
        let revision = session.view().unwrap().revision;
        session
            .apply(
                op,
                revision,
                spaces_core::Command::Admit {
                    display: format!("P{n}"),
                    key: key(n).public_key(),
                    admin: false,
                },
            )
            .unwrap()
            .id
    }

    /// `from` hands the Group to `successor`, who accepts with `signer`.
    fn transfer(
        service: &Service,
        created: &crate::Created,
        from: &SoftwareKey,
        successor: Id,
        signer: &SoftwareKey,
        op: Id,
    ) -> Result<crate::Receipt> {
        let session = service.session(created.group, from).unwrap();
        let expected = session.view().unwrap().revision;
        let acceptance = spaces_core::wire::Acceptance {
            group: created.group,
            op,
            successor,
            revision: expected,
            expires: NOW + 60_000,
        }
        .signed(signer);
        session.apply(
            op,
            expected,
            spaces_core::Command::TransferOwner {
                successor,
                acceptance,
                now: NOW,
            },
        )
    }

    fn authority_of(
        service: &Service,
        created: &crate::Created,
        as_key: &SoftwareKey,
    ) -> Authority {
        service
            .session(created.group, as_key)
            .unwrap()
            .authority()
            .unwrap()
            .0
    }

    fn writer() -> [u8; 32] {
        key(9).public_key().fingerprint()
    }

    #[test]
    fn an_authenticated_transfer_keeps_local_authority() {
        let (_tmp, service, owner, created, ada) = local_group();
        transfer(&service, &created, &owner, ada, &key(2), [3; 16]).unwrap();
        // The record no longer names the owner, yet the transfer attests it.
        assert!(
            !service
                .genesis(created.group)
                .unwrap()
                .unwrap()
                .owner_unchanged
        );
        assert_eq!(
            authority_of(&service, &created, &key(2)),
            Authority::Local { writer: writer() }
        );
        let (chain, active) = service
            .session(created.group, &key(2))
            .unwrap()
            .owner_transfers()
            .unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(
            (chain[0].previous, chain[0].successor),
            (created.owner, ada)
        );
        assert_eq!(active, Some(ada));
        let term = service
            .session(created.group, &key(2))
            .unwrap()
            .owner_term()
            .unwrap();
        assert_eq!(term, chain[0].revision);
        // And back again: still Local, with a new term.
        transfer(&service, &created, &key(2), created.owner, &owner, [4; 16]).unwrap();
        assert_eq!(
            authority_of(&service, &created, &owner),
            Authority::Local { writer: writer() }
        );
        let later = service
            .session(created.group, &owner)
            .unwrap()
            .owner_term()
            .unwrap();
        assert!(later > term);
    }

    #[test]
    fn a_refused_transfer_changes_nothing() {
        let (_tmp, service, owner, created, ada) = local_group();
        // Not the owner.
        assert!(transfer(&service, &created, &key(2), ada, &key(2), [3; 16]).is_err());
        // An acceptance the successor's devices didn't sign.
        assert!(transfer(&service, &created, &owner, ada, &key(8), [4; 16]).is_err());
        // An inactive successor.
        let session = service.session(created.group, &owner).unwrap();
        let revision = session.view().unwrap().revision;
        session
            .apply([5; 16], revision, spaces_core::Command::RemoveMember(ada))
            .unwrap();
        assert!(transfer(&service, &created, &owner, ada, &key(2), [6; 16]).is_err());
        // Nothing recorded; the creating owner keeps Local authority.
        assert!(service
            .session(created.group, &owner)
            .unwrap()
            .owner_transfers()
            .unwrap()
            .0
            .is_empty());
        assert_eq!(
            authority_of(&service, &created, &owner),
            Authority::Local { writer: writer() }
        );
    }

    #[test]
    fn a_term_alone_or_a_broken_chain_is_no_authority() {
        let (_tmp, service, _owner, created, ada) = local_group();
        // Ownership moved and a term set, with no transfer recorded.
        service
            .with(created.group, |db| {
                db.execute(
                    "UPDATE members SET role='member' WHERE id=?",
                    [created.owner],
                )?;
                db.execute("UPDATE members SET role='owner' WHERE id=?", [ada])?;
                set_owner_term(db, 3)?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            authority_of(&service, &created, &key(2)),
            Authority::Unspecified
        );

        // A real transfer whose record is then tampered with.
        let (_tmp, service, owner, created, ada) = local_group();
        transfer(&service, &created, &owner, ada, &key(2), [3; 16]).unwrap();
        service
            .with(created.group, |db| {
                db.execute("UPDATE owner_transfers SET acceptance=x'00'", [])?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            authority_of(&service, &created, &key(2)),
            Authority::Unspecified
        );
        let _ = owner;
    }

    #[test]
    fn a_revoked_creating_device_alone_revives_nothing() {
        let (_tmp, service, owner, created, _ada) = local_group();
        service
            .with(created.group, |db| {
                db.execute(
                    "UPDATE devices SET revoked=1 WHERE pub=?",
                    [owner.public_key().as_bytes().as_slice()],
                )?;
                Ok(())
            })
            .unwrap();
        let authority = service
            .with(created.group, |db| authority(db, created.group))
            .unwrap();
        assert_eq!(authority, Authority::Unspecified);
    }

    #[test]
    fn a_transfer_keeps_local_authority_after_a_restart() {
        let (tmp, service, owner, created, ada) = local_group();
        transfer(&service, &created, &owner, ada, &key(2), [3; 16]).unwrap();
        drop(service);
        let service = Service::open(tmp.path()).unwrap();
        assert_eq!(
            authority_of(&service, &created, &key(2)),
            Authority::Local { writer: writer() }
        );
    }

    #[test]
    fn keeper_groups_stay_fenced_after_a_transfer() {
        let (_tmp, service, owner, created) = setup();
        let mut kept = record(&created, &owner);
        kept.keepers = Some(spaces_core::wire::genesis::Keepers {
            keeper: key(10).public_key(),
            witness: key(11).public_key(),
        });
        let signed = kept.signed_with(&owner).unwrap();
        service
            .session(created.group, &owner)
            .unwrap()
            .submit_genesis(&signed)
            .unwrap();
        assert_eq!(authority_of(&service, &created, &owner), Authority::Keepers);
        let ada = admit(&service, &created, &owner, 2, [2; 16]);
        transfer(&service, &created, &owner, ada, &key(2), [3; 16]).unwrap();
        assert_eq!(
            authority_of(&service, &created, &key(2)),
            Authority::Unspecified
        );
    }

    #[test]
    fn an_earlier_terms_local_receipt_is_stale_after_a_transfer() {
        let (_tmp, service, owner, created, ada) = local_group();
        let receipt = |revision: u64| {
            spaces_core::wire::local::LocalReceipt {
                group: created.group,
                message: [6; 16],
                content: [7; 32],
                readers: vec![created.owner],
                bots: vec![],
                epoch: 1,
                revision,
                writer: key(9).public_key(),
            }
            .sign(&key(9))
            .unwrap()
        };
        let vouched = |raw: &[u8]| {
            service
                .with(created.group, |db| {
                    vouches(
                        db,
                        created.group,
                        raw,
                        [6; 16],
                        Some(&[7; 32]),
                        &[created.owner],
                        &[],
                        1,
                    )
                })
                .unwrap()
        };
        let before = service
            .session(created.group, &owner)
            .unwrap()
            .view()
            .unwrap()
            .revision;
        let early = receipt(before);
        assert!(vouched(&early));
        transfer(&service, &created, &owner, ada, &key(2), [3; 16]).unwrap();
        let term = service
            .session(created.group, &key(2))
            .unwrap()
            .owner_term()
            .unwrap();
        // Decided before the transfer: refused now; in the new term: counts.
        assert!(!vouched(&early));
        assert!(vouched(&receipt(term)));
    }

    // ——— A return to the founder, and the founder's device ———

    #[test]
    fn an_intact_return_holds_local_only_through_the_full_chain() {
        let (_tmp, service, owner, created, ada) = local_group();
        transfer(&service, &created, &owner, ada, &key(2), [3; 16]).unwrap();
        transfer(&service, &created, &key(2), created.owner, &owner, [4; 16]).unwrap();
        // Back with the founder, the founder's device active: still not the
        // original term, so not "unchanged"; the chain carries authority.
        let stored = service.genesis(created.group).unwrap().unwrap();
        assert!(!stored.owner_unchanged);
        assert_eq!(
            authority_of(&service, &created, &owner),
            Authority::Local { writer: writer() }
        );
    }

    #[test]
    fn a_return_with_incomplete_history_has_no_authority() {
        let (_tmp, service, owner, created, ada) = local_group();
        transfer(&service, &created, &owner, ada, &key(2), [3; 16]).unwrap();
        transfer(&service, &created, &key(2), created.owner, &owner, [4; 16]).unwrap();
        // The first transfer's record is gone: the founder is owner again,
        // device active, yet nothing proves how ownership got back.
        service
            .with(created.group, |db| {
                db.execute(
                    "DELETE FROM owner_transfers WHERE revision=(SELECT MIN(revision) FROM owner_transfers)",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            !service
                .genesis(created.group)
                .unwrap()
                .unwrap()
                .owner_unchanged
        );
        assert_eq!(
            authority_of(&service, &created, &owner),
            Authority::Unspecified
        );
    }

    #[test]
    fn a_later_term_without_any_recorded_transfer_has_no_authority() {
        let (_tmp, service, owner, created, _ada) = local_group();
        // A term set (an attempted or unrecorded transfer), owner unchanged.
        service
            .with(created.group, |db| set_owner_term(db, 3))
            .unwrap();
        assert!(
            !service
                .genesis(created.group)
                .unwrap()
                .unwrap()
                .owner_unchanged
        );
        assert_eq!(
            authority_of(&service, &created, &owner),
            Authority::Unspecified
        );
    }

    #[test]
    fn a_keeper_group_stays_fenced_after_a_return() {
        let (_tmp, service, owner, created) = setup();
        let mut kept = record(&created, &owner);
        kept.keepers = Some(spaces_core::wire::genesis::Keepers {
            keeper: key(10).public_key(),
            witness: key(11).public_key(),
        });
        service
            .session(created.group, &owner)
            .unwrap()
            .submit_genesis(&kept.signed_with(&owner).unwrap())
            .unwrap();
        let ada = admit(&service, &created, &owner, 2, [2; 16]);
        transfer(&service, &created, &owner, ada, &key(2), [3; 16]).unwrap();
        transfer(&service, &created, &key(2), created.owner, &owner, [4; 16]).unwrap();
        assert!(
            !service
                .genesis(created.group)
                .unwrap()
                .unwrap()
                .owner_unchanged
        );
        assert_eq!(
            authority_of(&service, &created, &owner),
            Authority::Unspecified
        );
    }

    #[test]
    fn after_a_transfer_the_founders_device_no_longer_matters() {
        let (_tmp, service, owner, created, ada) = local_group();
        transfer(&service, &created, &owner, ada, &key(2), [3; 16]).unwrap();
        // The founder's creating device is revoked: the chain, not that
        // device, carries authority after term 0.
        service
            .with(created.group, |db| {
                db.execute(
                    "UPDATE devices SET revoked=1 WHERE pub=?",
                    [owner.public_key().as_bytes().as_slice()],
                )?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            authority_of(&service, &created, &key(2)),
            Authority::Local { writer: writer() }
        );
    }

    #[test]
    fn a_mismatched_transfer_receipt_is_no_evidence() {
        // The receipt at the transfer's revision names another successor,
        // another op, or another device than the previous owner's.
        let tampers = [
            "UPDATE receipts SET result=x'09090909090909090909090909090909' WHERE revision=(SELECT revision FROM owner_transfers)",
            "UPDATE receipts SET op=x'08080808080808080808080808080808' WHERE revision=(SELECT revision FROM owner_transfers)",
            "UPDATE owner_transfers SET owner_device=(SELECT pub FROM devices WHERE member_id=owner_transfers.successor LIMIT 1)",
        ];
        for sql in tampers {
            let (_tmp, service, owner, created, ada) = local_group();
            transfer(&service, &created, &owner, ada, &key(2), [3; 16]).unwrap();
            assert_eq!(
                authority_of(&service, &created, &key(2)),
                Authority::Local { writer: writer() }
            );
            service
                .with(created.group, |db| {
                    db.execute(sql, [])?;
                    Ok(())
                })
                .unwrap();
            assert_eq!(
                authority_of(&service, &created, &key(2)),
                Authority::Unspecified,
                "{sql}"
            );
        }
    }

    // ——— The founder's device, before and after a transfer ———

    fn revoke(service: &Service, created: &crate::Created, device: &SoftwareKey) {
        service
            .with(created.group, |db| {
                db.execute(
                    "UPDATE devices SET revoked=1 WHERE pub=?",
                    [device.public_key().as_bytes().as_slice()],
                )?;
                Ok(())
            })
            .unwrap();
    }

    /// A second, active device for a member, as an approved device would be.
    fn second_device(service: &Service, created: &crate::Created, member: Id, n: u8) {
        service
            .with(created.group, |db| {
                db.execute(
                    "INSERT INTO devices(id,member_id,pub) VALUES(?,?,?)",
                    params![[n; 16], member, key(n).public_key().as_bytes().as_slice()],
                )?;
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn a_founder_device_revoked_in_term_0_fences_and_transfers_nothing() {
        let (_tmp, service, owner, created, ada) = local_group();
        revoke(&service, &created, &owner);
        // D8 unchanged: no authority in the original term.
        assert_eq!(
            authority_of(&service, &created, &key(2)),
            Authority::Unspecified
        );
        // The revoked device can't log in, so it authorizes no transfer.
        assert!(service.session(created.group, &owner).is_err());
        // A transfer accepted by a revoked device of the successor is refused
        // too, even from an active owner device (a fresh Group).
        let (_tmp2, service2, owner2, created2, ada2) = local_group();
        revoke(&service2, &created2, &key(2));
        assert!(transfer(&service2, &created2, &owner2, ada2, &key(2), [3; 16]).is_err());
        assert!(service2
            .session(created2.group, &owner2)
            .unwrap()
            .owner_transfers()
            .unwrap()
            .0
            .is_empty());
        assert_eq!(
            authority_of(&service2, &created2, &owner2),
            Authority::Local { writer: writer() }
        );
        let _ = ada;
    }

    #[test]
    fn a_founder_device_revoked_after_a_transfer_keeps_the_new_owner_local_and_acts_for_nobody() {
        let (_tmp, service, owner, created, ada) = local_group();
        transfer(&service, &created, &owner, ada, &key(2), [3; 16]).unwrap();
        revoke(&service, &created, &owner);
        assert_eq!(
            authority_of(&service, &created, &key(2)),
            Authority::Local { writer: writer() }
        );
        // The revoked device itself is authorized for nothing: no session.
        assert!(service.session(created.group, &owner).is_err());
    }

    #[test]
    fn a_return_to_a_founder_whose_device_was_revoked_goes_only_through_an_active_device() {
        let (_tmp, service, owner, created, ada) = local_group();
        second_device(&service, &created, created.owner, 6);
        transfer(&service, &created, &owner, ada, &key(2), [3; 16]).unwrap();
        let first_term_revision = service
            .session(created.group, &key(2))
            .unwrap()
            .owner_term()
            .unwrap()
            - 1;
        revoke(&service, &created, &owner);
        // Accepted by the founder's revoked device: refused, nothing recorded.
        assert!(transfer(&service, &created, &key(2), created.owner, &owner, [4; 16]).is_err());
        // Accepted by the founder's active device: back, Local through the
        // whole chain.
        transfer(&service, &created, &key(2), created.owner, &key(6), [5; 16]).unwrap();
        let (chain, active) = service
            .session(created.group, &key(6))
            .unwrap()
            .owner_transfers()
            .unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(active, Some(created.owner));
        assert_eq!(
            authority_of(&service, &created, &key(6)),
            Authority::Local { writer: writer() }
        );
        // The revoked device still acts for nobody.
        assert!(service.session(created.group, &owner).is_err());
        // Nothing from the founder's first term is replayed: a local receipt
        // decided then no longer vouches.
        let early = spaces_core::wire::local::LocalReceipt {
            group: created.group,
            message: [6; 16],
            content: [7; 32],
            readers: vec![created.owner],
            bots: vec![],
            epoch: 1,
            revision: first_term_revision,
            writer: key(9).public_key(),
        }
        .sign(&key(9))
        .unwrap();
        let vouched = service
            .with(created.group, |db| {
                vouches(
                    db,
                    created.group,
                    &early,
                    [6; 16],
                    Some(&[7; 32]),
                    &[created.owner],
                    &[],
                    1,
                )
            })
            .unwrap();
        assert!(!vouched);
    }
}
