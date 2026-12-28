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
//! Group and nothing should be built from it.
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
    /// The owner is still the member the record names, and the device that
    /// signed it is still theirs and not revoked.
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
    Ok(Some(StoredGenesis {
        signed,
        owner_unchanged: owner_unchanged(db, stay, &device)?,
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
    let Some(stored) = stored(db)?.filter(|s| s.owner_unchanged) else {
        return Ok(Authority::Unspecified);
    };
    let Ok(record) = GenesisRecord::verify_stored(&stored.signed) else {
        return Ok(Authority::Unspecified);
    };
    if record.group != group {
        return Ok(Authority::Unspecified);
    }
    Ok(match record.authority() {
        Signed::Local => Authority::Local {
            writer: record.writer,
        },
        Signed::Keepers(_) => Authority::Keepers,
        Signed::Unspecified => Authority::Unspecified,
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
            LocalReceipt::open(receipt, &writer).is_ok_and(|l| {
                l.group == group
                    && l.message == message
                    && content.is_none_or(|c| l.content == *c)
                    && l.readers == readers
                    && l.bots == bots
                    && l.epoch == epoch
                    && l.revision <= revision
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
}
