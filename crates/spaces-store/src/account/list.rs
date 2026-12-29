//! The member's newest accepted Plus list (F3, §4) and Net's order rule.
//!
//! The server pins the account key chain per member on first use, keeps the
//! evidence of the newest list it accepted (order, members digest, the
//! endpoints and kinds it names, and its original `not after`) and replaces
//! it only with a list the order rule accepts.
use super::{AccountVerifier, Endpoint, Last, ListRefusal};
use crate::{Connection, Id, Result};
use rusqlite::{params, OptionalExtension};
use spaces_core::Error::*;

/// The F3 grace: a device stays fresh until `not after` plus this.
pub const GRACE: u64 = 24 * 60 * 60 * 1000;

/// A computer on an account list (Net `AccountKind::Computer`).
pub const COMPUTER: u64 = 1;

/// What a verified list says, as the store keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListEvidence {
    pub account: [u8; 16],
    pub epoch: u64,
    pub sequence: u64,
    pub members_digest: [u8; 32],
    /// The list's own `not after`, Unix ms.
    pub not_after: u64,
    /// Every `(endpoint id, kind)` it names.
    pub endpoints: Vec<(Endpoint, u64)>,
}

impl ListEvidence {
    /// Net's `VerifiedList::last()`: the next order checkpoint.
    pub fn last(&self) -> Last {
        Last {
            epoch: self.epoch,
            sequence: self.sequence,
            members_digest: self.members_digest,
            not_after: self.not_after,
        }
    }

    /// Whether it names `endpoint` as a computer.
    pub fn names(&self, endpoint: &Endpoint) -> bool {
        self.endpoints
            .iter()
            .any(|(e, kind)| e == endpoint && *kind == COMPUTER)
    }
}

/// How a presented list compares with the stored newest one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Order {
    /// Accepted: no list yet, a higher order, or the same order with the
    /// same members and the same or a later `not after`.
    Accepted,
    /// A lower order, or the same order with an earlier `not after`.
    Stale,
    /// The same order with other members.
    Inconsistent,
}

pub(crate) struct Stored {
    pub chain: Vec<Vec<u8>>,
    pub list: ListEvidence,
}

/// A list that verified under the member's (possibly advanced) chain.
pub(crate) struct Presented {
    pub chain: Vec<Vec<u8>>,
    pub list: ListEvidence,
    pub order: Order,
}

fn encode_chain(chain: &[Vec<u8>]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for link in chain {
        let len = u32::try_from(link.len()).map_err(|_| crate::Error::Invalid)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(link);
    }
    Ok(out)
}

fn decode_chain(mut raw: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut chain = Vec::new();
    while !raw.is_empty() {
        let (len, rest) = raw.split_first_chunk::<4>().ok_or(crate::Error::Invalid)?;
        let len = u32::from_be_bytes(*len) as usize;
        let link = rest.get(..len).ok_or(crate::Error::Invalid)?;
        chain.push(link.to_vec());
        raw = &rest[len..];
    }
    Ok(chain)
}

fn encode_endpoints(endpoints: &[(Endpoint, u64)]) -> Result<Vec<u8>> {
    let mut sorted = endpoints.to_vec();
    sorted.sort_unstable();
    let mut out = Vec::with_capacity(sorted.len() * 17);
    for (e, kind) in sorted {
        out.extend_from_slice(&e);
        out.push(u8::try_from(kind).map_err(|_| crate::Error::Invalid)?);
    }
    Ok(out)
}

fn decode_endpoints(raw: &[u8]) -> Result<Vec<(Endpoint, u64)>> {
    if !raw.len().is_multiple_of(17) {
        return Err(crate::Error::Invalid);
    }
    Ok(raw
        .chunks_exact(17)
        .map(|c| (c[..16].try_into().expect("16 bytes"), u64::from(c[16])))
        .collect())
}

fn integer(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| Limit.into())
}

fn unsigned(n: i64) -> Result<u64> {
    u64::try_from(n).map_err(|_| crate::Error::Invalid)
}

pub(crate) fn stored(db: &Connection, member: Id) -> Result<Option<Stored>> {
    let row = db
        .query_row(
            "SELECT account,chain,list_epoch,list_sequence,list_members_digest,
                    list_endpoints,list_not_after FROM member_account WHERE member=?",
            [member],
            |r| {
                Ok((
                    r.get::<_, [u8; 16]>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, [u8; 32]>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            },
        )
        .optional()?;
    let Some((account, chain, epoch, sequence, members_digest, endpoints, not_after)) = row else {
        return Ok(None);
    };
    Ok(Some(Stored {
        chain: decode_chain(&chain)?,
        list: ListEvidence {
            account,
            epoch: unsigned(epoch)?,
            sequence: unsigned(sequence)?,
            members_digest,
            not_after: unsigned(not_after)?,
            endpoints: decode_endpoints(&endpoints)?,
        },
    }))
}

/// Net's order rule (`verify_list` step 4) between the stored checkpoint
/// and a list verified without one. Only a redemption needs it here: an
/// older list there defers to the stored one instead of being refused, and
/// `verify_list_for_account` with a `last` gives no list to defer with.
fn order(last: &Last, new: &ListEvidence) -> Order {
    let (n, o) = ((new.epoch, new.sequence), (last.epoch, last.sequence));
    if n < o {
        Order::Stale
    } else if n > o {
        Order::Accepted
    } else if new.members_digest != last.members_digest {
        Order::Inconsistent
    } else if new.not_after < last.not_after {
        Order::Stale
    } else {
        Order::Accepted
    }
}

/// Verify `list` under the member's pinned chain (advanced by `chain`, or
/// pinned now on first use) and its pinned account. With `enforce`, Net
/// applies the order rule through the stored checkpoint and refuses a stale
/// or inconsistent list; without, the list is compared here. Changes
/// nothing.
pub(crate) fn present(
    verifier: &dyn AccountVerifier,
    stored: Option<&Stored>,
    list: &[u8],
    chain: &[Vec<u8>],
    binding: &[u8],
    enforce: bool,
    now: u64,
) -> std::result::Result<Presented, ListRefusal> {
    let chain = verifier
        .chain(stored.map(|s| s.chain.as_slice()), chain)
        .ok_or(ListRefusal::Invalid)?;
    let last = stored.map(|s| s.list.last());
    // The member's pinned account; on its first list, the account of the
    // presenting device's signed binding. The caller verifies the binding
    // against the list before `keep` pins it.
    let account = match stored {
        Some(s) => s.list.account,
        None => verifier
            .binding_account(binding)
            .ok_or(ListRefusal::Invalid)?,
    };
    let evidence = verifier.list_for_account(
        list,
        &chain,
        account,
        last.as_ref().filter(|_| enforce),
        now,
    )?;
    if now >= evidence.not_after || evidence.account != account {
        return Err(ListRefusal::Invalid);
    }
    let order = last.map_or(Order::Accepted, |l| order(&l, &evidence));
    Ok(Presented {
        chain,
        list: evidence,
        order,
    })
}

/// Keep `p` as the member's newest list. Only for an accepted order.
pub(crate) fn keep(db: &Connection, member: Id, p: &Presented) -> Result<()> {
    if p.order != Order::Accepted {
        return Err(Denied.into());
    }
    let l = &p.list;
    db.execute(
        "INSERT INTO member_account VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
         ON CONFLICT(member) DO UPDATE SET account=excluded.account,chain=excluded.chain,
           list_epoch=excluded.list_epoch,list_sequence=excluded.list_sequence,
           list_members_digest=excluded.list_members_digest,
           list_endpoints=excluded.list_endpoints,list_not_after=excluded.list_not_after",
        params![
            member,
            l.account,
            encode_chain(&p.chain)?,
            integer(l.epoch)?,
            integer(l.sequence)?,
            l.members_digest,
            encode_endpoints(&l.endpoints)?,
            integer(l.not_after)?
        ],
    )?;
    Ok(())
}

/// `fresh until` for a device named by a list with this `not after`.
pub(crate) fn fresh_until(not_after: u64) -> Result<i64> {
    integer(not_after.checked_add(GRACE).ok_or(Limit)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chains_and_endpoints_round_trip() {
        let chain = vec![vec![1, 2, 3], vec![], vec![4; 300]];
        assert_eq!(decode_chain(&encode_chain(&chain).unwrap()).unwrap(), chain);
        let endpoints = vec![([2; 16], 1), ([1; 16], 0)];
        let mut sorted = endpoints.clone();
        sorted.sort_unstable();
        assert_eq!(
            decode_endpoints(&encode_endpoints(&endpoints).unwrap()).unwrap(),
            sorted
        );
        assert!(decode_chain(&[0, 0, 0, 9, 1]).is_err());
        assert!(decode_endpoints(&[0; 16]).is_err());
    }
}
