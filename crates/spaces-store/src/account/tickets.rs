//! Device tickets (§2, §7): issued by a fresh registered device for one
//! recipient tag, redeemed once by a new key with a verified Plus list and a
//! freshness proof over this server's one-time challenge.
use super::{
    fresh::is_fresh,
    list::{self, Order},
    AccountVerifier, Refusal,
};
use crate::{apply::new_key, Connection, Id, Principal, Result, Service, Session};
use rusqlite::{params, OptionalExtension, TransactionBehavior::Immediate};
use spaces_core::{
    wire::{
        account::{ticket_hash, Issue, TicketChallenge},
        Login, Proof,
    },
    Error::*,
    PublicKey,
};

/// A ticket challenge is valid for ten minutes.
pub const CHALLENGE_LIFETIME: u64 = 600_000;

/// Where a redeemed ticket's device stands now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Linked {
    /// Active and fresh: the redemption opens a session.
    Active,
    /// Past its `fresh until`: no session.
    Suspended,
    /// Revoked, or its member left: no session.
    Revoked,
}

/// A redemption's answer: only the device identity, and its state now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Redemption {
    pub member: Id,
    pub device: Id,
    pub state: Linked,
}

fn integer(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| Limit.into())
}

struct Ticket {
    member: Id,
    issuer: Id,
    tag: [u8; 16],
    hash: [u8; 32],
    state: String,
    consumed_by: Option<Vec<u8>>,
    device: Option<Id>,
}

fn ticket(db: &Connection, id: Id) -> Result<Option<Ticket>> {
    Ok(db
        .query_row(
            "SELECT member,issuer,tag,hash,state,consumed_by,device FROM device_tickets WHERE id=?",
            [id],
            |r| {
                Ok(Ticket {
                    member: r.get(0)?,
                    issuer: r.get(1)?,
                    tag: r.get(2)?,
                    hash: r.get(3)?,
                    state: r.get(4)?,
                    consumed_by: r.get(5)?,
                    device: r.get(6)?,
                })
            },
        )
        .optional()?)
}

/// `(device bound, removed)` for a tag of `member`, if it has a row.
fn tag_row(db: &Connection, member: Id, tag: [u8; 16]) -> Result<Option<(Option<Id>, bool)>> {
    Ok(db
        .query_row(
            "SELECT device,removed FROM account_devices WHERE member=? AND tag=?",
            params![member, tag],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

fn pending_tag(db: &Connection, member: Id, tag: [u8; 16]) -> Result<bool> {
    Ok(matches!(
        tag_row(db, member, tag)?,
        None | Some((None, false))
    ))
}

fn prune_challenges(db: &Connection, now: u64) -> Result<()> {
    db.execute(
        "DELETE FROM ticket_challenges WHERE expires<=?1
         OR ticket NOT IN (SELECT id FROM device_tickets WHERE state='open')",
        [integer(now)?],
    )?;
    Ok(())
}

/// The state now of a device a ticket bound.
fn linked(db: &Connection, device: Id, now: u64) -> Result<Linked> {
    let active: bool = db.query_row(
        "SELECT NOT d.revoked AND m.active FROM devices d JOIN members m ON m.id=d.member_id
         WHERE d.id=?",
        [device],
        |r| r.get(0),
    )?;
    Ok(if !active {
        Linked::Revoked
    } else if is_fresh(db, device, now)? {
        Linked::Active
    } else {
        Linked::Suspended
    })
}

impl Session<'_> {
    /// `IssueDeviceTicket{tag, id, hash}` from the caller's fresh registered
    /// device. Replaces this device's earlier open ticket for the same tag.
    /// The same ID with the same hash is the same ticket; with another hash
    /// it is refused.
    pub fn issue_device_ticket(&self, issue: &Issue, now: u64) -> Result<()> {
        self.transaction(Immediate, |db, actor| {
            let Principal::Person { id, device, .. } = actor else {
                return Err(Denied.into());
            };
            super::ensure(db)?;
            if let Some(t) = ticket(db, issue.id)? {
                let same = t.member == id
                    && t.issuer == device
                    && t.tag == issue.tag
                    && t.hash == issue.hash;
                return if same { Ok(()) } else { Err(Denied.into()) };
            }
            let registered: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM account_devices
                 WHERE device=? AND member=? AND NOT removed)",
                params![device, id],
                |r| r.get(0),
            )?;
            if !registered || !is_fresh(db, device, now)? {
                return Err(Denied.into());
            }
            if !pending_tag(db, id, issue.tag)? {
                return Err(Denied.into());
            }
            db.execute(
                "INSERT INTO account_devices(member,tag) VALUES(?,?)
                 ON CONFLICT(member,tag) DO NOTHING",
                params![id, issue.tag],
            )?;
            db.execute(
                "UPDATE device_tickets SET state='void' WHERE issuer=? AND tag=? AND state='open'",
                params![device, issue.tag],
            )?;
            db.execute(
                "INSERT INTO device_tickets(id,member,issuer,tag,hash,state)
                 VALUES(?,?,?,?,?,'open')",
                params![issue.id, id, device, issue.tag, issue.hash],
            )?;
            prune_challenges(db, now)?;
            Ok(())
        })
    }
}

impl Service {
    /// `TicketChallenge{member, ticket id}` from a new key: 32 random bytes
    /// for that ticket and key, valid for [`CHALLENGE_LIFETIME`]. A new
    /// challenge replaces the key's open one for the ticket. Never opens a
    /// session.
    pub fn ticket_challenge(&self, proof: &Proof, now: u64) -> Result<TicketChallenge> {
        let Login::TicketChallenge { member, ticket: id } = proof.login() else {
            return Err(Denied.into());
        };
        let applicant = proof.actor();
        self.with_remote(proof.group().ok_or(Denied)?, |db| {
            let tx = db.transaction_with_behavior(Immediate)?;
            if !super::tracked(&tx)? {
                return Err(Refusal::TicketUnknown.into());
            }
            prune_challenges(&tx, now)?;
            let t = ticket(&tx, *id)?.ok_or(Refusal::TicketUnknown)?;
            if t.member != *member || t.state != "open" || !pending_tag(&tx, t.member, t.tag)? {
                return Err(Denied.into());
            }
            new_key(&tx, applicant)?;
            let mut challenge = [0; 32];
            getrandom::fill(&mut challenge).map_err(|_| crate::Error::Random)?;
            let expires = now.checked_add(CHALLENGE_LIFETIME).ok_or(Limit)?;
            tx.execute(
                "INSERT INTO ticket_challenges VALUES(?1,?2,?3,?4)
                 ON CONFLICT(ticket,applicant) DO UPDATE
                 SET challenge=excluded.challenge,expires=excluded.expires",
                params![
                    id,
                    applicant.as_bytes().as_slice(),
                    challenge,
                    integer(expires)?
                ],
            )?;
            tx.commit()?;
            Ok(TicketChallenge { challenge, expires })
        })
    }

    /// `Login::DeviceTicket`: redeem a ticket with a new key. The checks run
    /// in the design's order, and a refusal stores nothing:
    ///
    /// 1. a ticket this key already redeemed with the same secret answers
    ///    the original device identity, and changes nothing;
    /// 2. the issuer is neither revoked nor suspended;
    /// 3. this server's unused, unexpired challenge for the ticket and key;
    /// 4. the list under the pinned chain and account, the binding of this
    ///    key to a computer the list names, the freshness proof over that
    ///    challenge, list and endpoint, and the order rule against the
    ///    member's newest stored list.
    pub fn redeem_ticket(
        &self,
        verifier: &dyn AccountVerifier,
        proof: &Proof,
        now: u64,
    ) -> Result<Redemption> {
        let Login::DeviceTicket(r) = proof.login() else {
            return Err(Denied.into());
        };
        // A list named by digest must be attached first (`Proof::attach_list`).
        if r.list_digest.is_some() {
            return Err(Denied.into());
        }
        let group = proof.group().ok_or(Denied)?;
        let applicant: PublicKey = proof.actor();
        let key = applicant.as_bytes().as_slice();
        self.with_remote(group, |db| {
            let tx = db.transaction_with_behavior(Immediate)?;
            if !super::tracked(&tx)? {
                return Err(Refusal::TicketUnknown.into());
            }
            let t = ticket(&tx, r.ticket)?.ok_or(Refusal::TicketUnknown)?;
            if t.member != r.member {
                return Err(Denied.into());
            }
            let secret_ok = t.hash == ticket_hash(&r.secret);
            // 1. A retry by the key that redeemed it.
            if t.state == "consumed" {
                return match (t.consumed_by.as_deref(), t.device) {
                    (Some(by), Some(device)) if by == key && secret_ok => Ok(Redemption {
                        member: t.member,
                        device,
                        state: linked(&tx, device, now)?,
                    }),
                    _ => Err(Denied.into()),
                };
            }
            if t.state != "open" || !secret_ok {
                return Err(Denied.into());
            }
            // 2. The issuer.
            let issuer_revoked: bool =
                tx.query_row("SELECT revoked FROM devices WHERE id=?", [t.issuer], |r| {
                    r.get(0)
                })?;
            if issuer_revoked {
                return Err(Denied.into());
            }
            if !is_fresh(&tx, t.issuer, now)? {
                return Err(Refusal::IssuerSuspended.into());
            }
            let active: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM members WHERE id=? AND active)",
                [t.member],
                |r| r.get(0),
            )?;
            if !active || !pending_tag(&tx, t.member, t.tag)? {
                return Err(Denied.into());
            }
            new_key(&tx, applicant)?;
            // 3. The challenge.
            let challenge: Option<([u8; 32], i64)> = tx
                .query_row(
                    "SELECT challenge,expires FROM ticket_challenges WHERE ticket=? AND applicant=?",
                    params![r.ticket, key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let challenge = match (challenge, &r.fresh) {
                (Some((c, expires)), Some(_)) if integer(now)? < expires => c,
                _ => return Err(Refusal::FreshProofInvalid.into()),
            };
            // 4. The list, the binding and the proof. The list verifies under
            // the pinned chain and account; the binding ties this key to a
            // computer the list names; the proof answers this challenge for
            // that computer's endpoint and this list.
            let stored = list::stored(&tx, t.member)?.ok_or(Denied)?;
            let presented = list::present(
                verifier,
                Some(&stored),
                &r.list,
                &r.chain,
                &r.binding,
                false,
                now,
            )
                .map_err(|_| Denied)?;
            let endpoint = verifier
                .groups_device(
                    &r.binding,
                    &r.list,
                    &presented.chain,
                    presented.list.account,
                    now,
                    group,
                    applicant,
                )
                .ok_or(Refusal::FreshProofInvalid)?;
            let envelope = r.fresh.as_deref().unwrap_or_default();
            verifier
                .fresh(envelope, &r.list, &challenge, &presented.chain, endpoint, now)
                .ok_or(Refusal::FreshProofInvalid)?;
            let not_after = match presented.order {
                Order::Accepted => presented.list.not_after,
                Order::Inconsistent => return Err(Denied.into()),
                // A lower order defers to the stored newest list, and only
                // while that list is within its own `not after`.
                Order::Stale if stored.list.not_after <= now => {
                    return Err(Refusal::CurrentListNeeded.into())
                }
                Order::Stale if !stored.list.names(&endpoint) => return Err(Denied.into()),
                Order::Stale => stored.list.not_after,
            };
            // Every check passed: bind the new device.
            if presented.order == Order::Accepted {
                list::keep(&tx, t.member, &presented)?;
            }
            let device = crate::random_id()?;
            tx.execute(
                "INSERT INTO devices(id,member_id,pub) VALUES(?,?,?)",
                params![device, t.member, key],
            )?;
            tx.execute(
                "UPDATE account_devices SET device=?,binding=?,endpoint=?,fresh_until=?
                 WHERE member=? AND tag=?",
                params![
                    device,
                    r.binding,
                    endpoint,
                    list::fresh_until(not_after)?,
                    t.member,
                    t.tag
                ],
            )?;
            tx.execute(
                "UPDATE device_tickets SET state='consumed',consumed_by=?,device=? WHERE id=?",
                params![key, device, r.ticket],
            )?;
            tx.execute(
                "UPDATE device_tickets SET state='void' WHERE member=? AND tag=? AND state='open'",
                params![t.member, t.tag],
            )?;
            prune_challenges(&tx, now)?;
            super::bump(&tx)?;
            tx.commit()?;
            Ok(Redemption {
                member: t.member,
                device,
                state: Linked::Active,
            })
        })
    }
}

impl crate::RemoteSession<'_> {
    /// See [`Session::issue_device_ticket`].
    pub fn issue_device_ticket(&self, issue: &Issue, now: u64) -> Result<()> {
        self.0.issue_device_ticket(issue, now)
    }
}
