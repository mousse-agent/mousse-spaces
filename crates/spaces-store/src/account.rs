//! Account devices on standalone servers (`docs/groups-account-devices.md`).
//!
//! The linking rule holds here: a device joins an existing member only by
//! verified Mousse ID linkage (a ticket from an active device of that member
//! plus a Plus-signed list naming it). Nothing is ever matched by display
//! name, device name, address or any other attribute; a device without that
//! linkage stays its own member.
//!
//! Every transition runs in one immediate transaction of the Group's file.
mod fresh;
pub(crate) use fresh::{suspended, unsuspended};
mod list;
mod signout;
pub use signout::Revoked;
#[cfg(any(test, feature = "test-verifier"))]
pub mod testing;
mod tickets;
pub use list::{ListEvidence, COMPUTER, GRACE};

pub use tickets::{Linked, Redemption, CHALLENGE_LIFETIME};

use crate::{Connection, Error, Id, Principal, Result, Session};
use rusqlite::{params, OptionalExtension, TransactionBehavior::Immediate};
use spaces_core::{
    wire::account::{Register, RevokeStatement},
    Error::*,
    PublicKey,
};

/// A refusal the account-device actions answer by name. Each one stores
/// nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The member already has another tag key id: adopt it and register again.
    #[error("tag_key_mismatch")]
    TagKeyMismatch,
    /// No ticket has this ID (yet): retry once it is issued.
    #[error("ticket_unknown")]
    TicketUnknown,
    /// The ticket's issuer is past its `fresh until`; the ticket is kept.
    #[error("issuer_suspended")]
    IssuerSuspended,
    /// No unused, unexpired challenge of this server for this ticket and
    /// key, or a freshness proof that does not answer it for this endpoint.
    #[error("fresh_proof_invalid")]
    FreshProofInvalid,
    /// The member's newest stored list is past its `not after`: present a
    /// list at least as new.
    #[error("current_list_needed")]
    CurrentListNeeded,
    /// This account device has no access now: past its `fresh until`, or
    /// registered with a binding no list has verified. Named only to the
    /// device itself, on a client that declared `account-devices`.
    #[error("suspended")]
    Suspended,
    /// This device is revoked, or its member left. Named as `Suspended`.
    #[error("revoked")]
    Revoked,
}

impl Refusal {
    /// The wire code.
    pub fn code(self) -> &'static str {
        match self {
            Self::TagKeyMismatch => "tag_key_mismatch",
            Self::TicketUnknown => "ticket_unknown",
            Self::IssuerSuspended => "issuer_suspended",
            Self::FreshProofInvalid => "fresh_proof_invalid",
            Self::CurrentListNeeded => "current_list_needed",
            Self::Suspended => "suspended",
            Self::Revoked => "revoked",
        }
    }
}

impl From<Refusal> for Error {
    fn from(r: Refusal) -> Self {
        Error::Account(r)
    }
}

/// A Net endpoint id, as an account list names it.
pub type Endpoint = [u8; 16];

/// The Mousse Net checks the store relies on, one method per
/// `mousse-net-core` function of mousse-net#231 (head 9e64bc20), with the
/// same inputs. Times are Unix ms here; Net's `UnixTime` is seconds.
///
/// TODO(mousse-net#231): implement this with those functions once the pin
/// moves; until then the server uses [`Unavailable`], which refuses
/// everything, so nothing renews or links and `account-devices` is not
/// echoed. Each method is pure and changes nothing.
pub trait AccountVerifier: Send + Sync {
    /// Whether these checks can verify anything: a server echoes
    /// `account-devices` only then.
    fn available(&self) -> bool {
        true
    }
    /// `KeyPin::first_use(chain)` with no `pinned` chain yet, else
    /// `KeyPin::first_use(pinned)?.advance(presented)` (each over
    /// `verify_chain`): the chain to keep pinned. A new chain
    /// (`key_changed`) answers `None`.
    fn chain(&self, pinned: Option<&[Vec<u8>]>, presented: &[Vec<u8>]) -> Option<Vec<Vec<u8>>>;
    /// `groups_device::SignedGroupsDevice::decode(binding)`, which checks
    /// the device identity's signature: the account of
    /// `binding().account`. On a member's first list the store verifies
    /// that list for this account, verifies the binding against it, and
    /// only then pins the account; every later list goes through
    /// [`Self::list_for_account`] with the pinned one.
    fn binding_account(&self, binding: &[u8]) -> Option<[u8; 16]>;
    /// `account::verify_list_for_account(list, pin, account, last, now,
    /// skew)`: every check of a list but "names me", under the pin of
    /// `chain`, for the member's pinned `account`. With `last`, Net's order
    /// rule applies through it (`ListRefusal::Stale`,
    /// `ListRefusal::Inconsistent`).
    fn list_for_account(
        &self,
        list: &[u8],
        chain: &[Vec<u8>],
        account: [u8; 16],
        last: Option<&Last>,
        now: u64,
    ) -> std::result::Result<ListEvidence, ListRefusal>;
    /// `groups_device::verify_groups_device(binding, list, group,
    /// device_key)` over the `VerifiedList` of `list` (verified as by
    /// [`Self::list_for_account`] for `account`, without `last`): the identity signature,
    /// the Group, the device key, and that the list names that computer as
    /// kind 1. Returns its endpoint id.
    // The inputs of `verify_list_for_account` and `verify_groups_device`.
    #[allow(clippy::too_many_arguments)]
    fn groups_device(
        &self,
        binding: &[u8],
        list: &[u8],
        chain: &[Vec<u8>],
        account: [u8; 16],
        now: u64,
        group: Id,
        device: PublicKey,
    ) -> Option<Endpoint>;
    /// `account::fresh::verify_fresh(proof, list_envelope, challenge, pin,
    /// endpoint, now, skew)`: a `mousse-plus-fresh-v1 {challenge,
    /// SHA-256(list), issued_at, endpoint}` envelope signed under the pin of
    /// `chain`, for exactly this challenge, list and endpoint. Returns its
    /// `issued_at`. Challenge age and single use are the store's.
    fn fresh(
        &self,
        proof: &[u8],
        list: &[u8],
        challenge: &[u8; 32],
        chain: &[Vec<u8>],
        endpoint: Endpoint,
        now: u64,
    ) -> Option<u64>;
}

/// Net's `account::Last`: the checkpoint of the newest accepted list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Last {
    pub epoch: u64,
    pub sequence: u64,
    pub members_digest: [u8; 32],
    /// Unix ms.
    pub not_after: u64,
}

/// Why a list was refused, as far as the store tells refusals apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListRefusal {
    /// `ListError::Stale`: a lower order, or the same with an earlier
    /// `not after`.
    Stale,
    /// `ListError::Inconsistent`: the same order with other members.
    Inconsistent,
    /// Any other `ListError` or `ChainError`.
    Invalid,
}

/// Refuses everything: the server's verifier until the Net functions exist.
pub struct Unavailable;

impl AccountVerifier for Unavailable {
    fn available(&self) -> bool {
        false
    }
    fn chain(&self, _: Option<&[Vec<u8>]>, _: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
        None
    }
    fn binding_account(&self, _: &[u8]) -> Option<[u8; 16]> {
        None
    }
    fn list_for_account(
        &self,
        _: &[u8],
        _: &[Vec<u8>],
        _: [u8; 16],
        _: Option<&Last>,
        _: u64,
    ) -> std::result::Result<ListEvidence, ListRefusal> {
        Err(ListRefusal::Invalid)
    }
    #[allow(clippy::too_many_arguments)]
    fn groups_device(
        &self,
        _: &[u8],
        _: &[u8],
        _: &[Vec<u8>],
        _: [u8; 16],
        _: u64,
        _: Id,
        _: PublicKey,
    ) -> Option<Endpoint> {
        None
    }
    fn fresh(
        &self,
        _: &[u8],
        _: &[u8],
        _: &[u8; 32],
        _: &[Vec<u8>],
        _: Endpoint,
        _: u64,
    ) -> Option<u64> {
        None
    }
}

// Created lazily so existing v2 Groups need no migration. Every row follows
// its member's departure (`forget_member`).
pub(crate) fn ensure(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS member_tag_keys (
            member BLOB PRIMARY KEY REFERENCES members(id),
            tag_key_id BLOB NOT NULL CHECK(length(tag_key_id)=16)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS account_devices (
            member BLOB NOT NULL REFERENCES members(id),
            tag BLOB NOT NULL CHECK(length(tag)=16),
            device BLOB UNIQUE REFERENCES devices(id),
            removed INTEGER NOT NULL DEFAULT 0 CHECK(removed IN (0,1)),
            statement BLOB,
            binding BLOB,
            endpoint BLOB CHECK(endpoint IS NULL OR length(endpoint)=16),
            fresh_until INTEGER,
            PRIMARY KEY(member,tag)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS device_tickets (
            id BLOB PRIMARY KEY CHECK(length(id)=16),
            member BLOB NOT NULL REFERENCES members(id),
            issuer BLOB NOT NULL REFERENCES devices(id),
            tag BLOB NOT NULL CHECK(length(tag)=16),
            hash BLOB NOT NULL CHECK(length(hash)=32),
            state TEXT NOT NULL CHECK(state IN ('open','consumed','withdrawn','void')),
            consumed_by BLOB CHECK(consumed_by IS NULL OR length(consumed_by)=65),
            device BLOB REFERENCES devices(id)
         ) STRICT;
         CREATE UNIQUE INDEX IF NOT EXISTS one_open_ticket
            ON device_tickets(issuer,tag) WHERE state='open';
         CREATE INDEX IF NOT EXISTS tickets_by_tag ON device_tickets(member,tag);
         CREATE TABLE IF NOT EXISTS ticket_challenges (
            ticket BLOB NOT NULL REFERENCES device_tickets(id),
            applicant BLOB NOT NULL CHECK(length(applicant)=65),
            challenge BLOB NOT NULL UNIQUE CHECK(length(challenge)=32),
            expires INTEGER NOT NULL CHECK(expires>0),
            PRIMARY KEY(ticket,applicant)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS member_account (
            member BLOB PRIMARY KEY REFERENCES members(id),
            account BLOB NOT NULL CHECK(length(account)=16),
            chain BLOB NOT NULL,
            list_epoch INTEGER NOT NULL,
            list_sequence INTEGER NOT NULL,
            list_members_digest BLOB NOT NULL CHECK(length(list_members_digest)=32),
            list_endpoints BLOB NOT NULL,
            list_not_after INTEGER NOT NULL
         ) STRICT;",
    )?;
    Ok(())
}

pub(crate) fn tracked(db: &Connection) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='account_devices')",
        [],
        |r| r.get(0),
    )?)
}

/// A device was revoked by any path: the tickets it issued are void.
pub(crate) fn device_revoked(db: &Connection, device: Id) -> Result<()> {
    if tracked(db)? {
        db.execute(
            "UPDATE device_tickets SET state='void' WHERE issuer=? AND state='open'",
            [device],
        )?;
    }
    Ok(())
}

/// The member left: every ticket is void, and its tags, statements, tag key
/// and list evidence go with it.
pub(crate) fn forget_member(db: &Connection, member: Id) -> Result<()> {
    if tracked(db)? {
        db.execute(
            "UPDATE device_tickets SET state='void' WHERE member=? AND state='open'",
            [member],
        )?;
        db.execute(
            "DELETE FROM ticket_challenges WHERE ticket IN
             (SELECT id FROM device_tickets WHERE member=?)",
            [member],
        )?;
        db.execute("DELETE FROM account_devices WHERE member=?", [member])?;
        db.execute("DELETE FROM member_tag_keys WHERE member=?", [member])?;
        db.execute("DELETE FROM member_account WHERE member=?", [member])?;
    }
    Ok(())
}

/// The Group was deleted: no ticket redeems any more.
pub(crate) fn forget_all(db: &Connection) -> Result<()> {
    if tracked(db)? {
        db.execute_batch(
            "UPDATE device_tickets SET state='void' WHERE state='open';
             DELETE FROM ticket_challenges;",
        )?;
    }
    Ok(())
}

/// Revoke `device` as `RevokeDevice` does: an owner keeps at least one active
/// device. Returns whether this call revoked it (false: it already was).
pub(crate) fn revoke_device(db: &Connection, device: Id) -> Result<bool> {
    let revoked: Option<bool> = db
        .query_row("SELECT revoked FROM devices WHERE id=?", [device], |r| {
            r.get(0)
        })
        .optional()?;
    match revoked {
        None => return Err(Denied.into()),
        Some(true) => return Ok(false),
        Some(false) => {}
    }
    let changed = db.execute(
        "UPDATE devices SET revoked=1 WHERE id=?1 AND NOT revoked
         AND (member_id NOT IN (SELECT id FROM members WHERE role='owner')
           OR EXISTS(SELECT 1 FROM devices o
               WHERE o.member_id=devices.member_id AND o.id!=?1 AND NOT o.revoked))",
        [device],
    )?;
    if changed != 1 {
        return Err(Denied.into());
    }
    crate::apply::disable_orphans(db)?;
    crate::devices::drop_requests_of(db, device)?;
    crate::managed::record_device_revoked(db, device)?;
    crate::private::forget_device(db, device)?;
    crate::channel_prefs::forget_signer(db, "id=?", device)?;
    device_revoked(db, device)?;
    crate::devices::prune(db, 0)?;
    bump(db)?;
    Ok(true)
}

/// Devices came or went outside a command: watchers read the Group again.
pub(crate) fn bump(db: &Connection) -> Result<()> {
    db.execute("UPDATE space SET revision=revision+1", [])?;
    Ok(())
}

impl Session<'_> {
    /// `RegisterAccountDevice{tag, tag key id, revoke statement}`: bind the
    /// caller's own device to `tag`. The member's first tag key id wins. Its
    /// `mousse-account-groups-device-v1` binding is kept and verified against
    /// a list at each refresh (`verify_groups_device` needs the list).
    pub fn register_account_device(&self, r: &Register) -> Result<()> {
        self.transaction(Immediate, |db, actor| {
            let Principal::Person { id, device, .. } = actor else {
                return Err(Denied.into());
            };
            let statement = RevokeStatement::verify(&r.statement, self.key).map_err(|_| Denied)?;
            if statement
                != (RevokeStatement {
                    group: self.group,
                    member: id,
                    device,
                })
            {
                return Err(Denied.into());
            }
            ensure(db)?;
            let known: Option<Vec<u8>> = db
                .query_row(
                    "SELECT tag_key_id FROM member_tag_keys WHERE member=?",
                    [id],
                    |r| r.get(0),
                )
                .optional()?;
            match known {
                Some(k) if k != r.tag_key_id => return Err(Refusal::TagKeyMismatch.into()),
                Some(_) => {}
                None => {
                    db.execute(
                        "INSERT INTO member_tag_keys VALUES(?,?)",
                        params![id, r.tag_key_id],
                    )?;
                }
            }
            let row: Option<(Option<Id>, bool)> = db
                .query_row(
                    "SELECT device,removed FROM account_devices WHERE member=? AND tag=?",
                    params![id, r.tag],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            match row {
                Some((_, true)) => return Err(Denied.into()),
                Some((Some(bound), false)) if bound == device => return Ok(()),
                Some((Some(_), false)) => return Err(Denied.into()),
                _ => {}
            }
            let elsewhere: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM account_devices WHERE device=?)",
                [device],
                |r| r.get(0),
            )?;
            if elsewhere {
                return Err(Denied.into());
            }
            db.execute(
                "INSERT INTO account_devices(member,tag,device,statement,binding)
                 VALUES(?1,?2,?3,?4,?5)
                 ON CONFLICT(member,tag) DO UPDATE
                 SET device=excluded.device,statement=excluded.statement,
                     binding=excluded.binding",
                params![id, r.tag, device, r.statement, r.binding],
            )?;
            // The tag is bound now: offers to it are done.
            db.execute(
                "UPDATE device_tickets SET state='void'
                 WHERE member=? AND tag=? AND state='open'",
                params![id, r.tag],
            )?;
            Ok(())
        })
    }

    /// `RemoveAccountDevice{tag}`: the computer with `tag` left the account.
    /// Its open tickets are withdrawn, the device bound to it is revoked and
    /// the tag is removed for good. Returns the device this call revoked.
    pub fn remove_account_device(&self, tag: [u8; 16]) -> Result<Option<Id>> {
        self.transaction(Immediate, |db, actor| {
            let Principal::Person { id, .. } = actor else {
                return Err(Denied.into());
            };
            ensure(db)?;
            let row: Option<(Option<Id>, bool)> = db
                .query_row(
                    "SELECT device,removed FROM account_devices WHERE member=? AND tag=?",
                    params![id, tag],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if matches!(row, Some((_, true))) {
                return Ok(None);
            }
            db.execute(
                "INSERT INTO account_devices(member,tag,removed) VALUES(?,?,1)
                 ON CONFLICT(member,tag) DO UPDATE SET removed=1",
                params![id, tag],
            )?;
            db.execute(
                "UPDATE device_tickets SET state='withdrawn'
                 WHERE member=? AND tag=? AND state='open'",
                params![id, tag],
            )?;
            let mut revoked = None;
            if let Some((Some(device), _)) = row {
                if revoke_device(db, device)? {
                    revoked = Some(device);
                }
            }
            Ok(revoked)
        })
    }
}

impl Session<'_> {
    /// `RefreshAccountDevice{list, chain}`: the caller's registered device
    /// presents the newest Plus list naming it. The list must verify under
    /// the member's pinned chain (pinned now on first use), be within its
    /// lifetime and pass the order rule; then it is kept and the device is
    /// fresh until its `not after` plus the grace. Otherwise nothing changes.
    pub fn refresh_account_device(
        &self,
        verifier: &dyn AccountVerifier,
        list: &[u8],
        chain: &[Vec<u8>],
        now: u64,
    ) -> Result<()> {
        self.transaction(Immediate, |db, actor| {
            let Principal::Person { id, device, .. } = actor else {
                return Err(Denied.into());
            };
            fresh::renew(
                db,
                verifier,
                self.group,
                (id, device, self.key),
                list,
                chain,
                now,
            )
        })
    }
}

impl crate::RemoteSession<'_> {
    /// See [`Session::refresh_account_device`].
    pub fn refresh_account_device(
        &self,
        verifier: &dyn AccountVerifier,
        list: &[u8],
        chain: &[Vec<u8>],
        now: u64,
    ) -> Result<()> {
        self.0.refresh_account_device(verifier, list, chain, now)
    }

    /// See [`Session::register_account_device`].
    pub fn register_account_device(&self, r: &Register) -> Result<()> {
        self.0.register_account_device(r)
    }

    /// See [`Session::remove_account_device`].
    pub fn remove_account_device(&self, tag: [u8; 16]) -> Result<Option<Id>> {
        self.0.remove_account_device(tag)
    }
}

#[cfg(test)]
mod fresh_tests;
#[cfg(test)]
mod signout_tests;
#[cfg(test)]
mod suspension_tests;
#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
mod ticket_tests;
