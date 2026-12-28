//! The Group's confirmed access log, relayed by the server to a member
//! (permissions plan, stage 4).
//!
//! The server only relays what the keeper signed: nothing here is trusted
//! until the caller folds the entries and checks every receipt and the head
//! proof against the keeper key from the owner-signed record
//! (`groups_log::fold::fold`, `groups_log::gate::fresh`). This file decodes
//! and checks shape only.
//!
//! Frames (same field numbers and values as `groups_log::net`):
//! - `log.since {1 position}` → `{1 [[entry bytes, receipt map]…], 2 more}`,
//!   at most [`groups_log::net::PAGE`] entries, positions `position + 1…`.
//! - `log.head {1 nonce}` → the keeper's head proof map under that nonce.
use crate::{random, Client, Error, Result};
use groups_log::entry::Entry;
use groups_log::keeper::{HeadProof, Receipt};
/// Most entries in one page: `groups_log::net::PAGE`, behind its `net` feature.
const PAGE: usize = 256;
use mousse_net_core::identity::RawSignature;
use spaces_core::wire::{bytes, pack, Fields, SpaceSigner, Value, Value::*};

/// One page of confirmed entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogPage {
    pub entries: Vec<(Entry, Receipt)>,
    pub more: bool,
}

fn signature(f: &mut Fields, k: u64) -> Result<RawSignature> {
    RawSignature::from_slice(&f.fixed::<64>(k)?).map_err(|_| Error::Invalid)
}

pub(crate) fn receipt(v: Value) -> Result<Receipt> {
    let mut f = Fields::from_value(v)?;
    let r = Receipt {
        group: f.fixed(1)?,
        op: f.fixed(2)?,
        position: f.uint(3)?,
        prev: f.fixed(4)?,
        entry: f.fixed(5)?,
        head: f.fixed(6)?,
        generation: f.uint(7)?,
        signature: signature(&mut f, 8)?,
    };
    f.finish()?;
    Ok(r)
}

pub(crate) fn proof(mut f: Fields) -> Result<HeadProof> {
    let p = HeadProof {
        group: f.fixed(1)?,
        position: f.uint(2)?,
        head: f.fixed(3)?,
        generation: f.uint(4)?,
        nonce: f.fixed(5)?,
        signature: signature(&mut f, 6)?,
    };
    f.finish()?;
    Ok(p)
}

/// Decode a `log.since` answer to a request at `position` for `group`.
/// Positions must follow on from `position` with no gap; a page cut short
/// must hold something.
pub(crate) fn page(mut f: Fields, group: [u8; 16], position: u64) -> Result<LogPage> {
    let items = f.array(1)?;
    if items.len() > PAGE {
        return Err(Error::Invalid);
    }
    let more = match f.uint(2)? {
        0 => false,
        1 => true,
        _ => return Err(Error::Invalid),
    };
    f.finish()?;
    let mut entries = Vec::with_capacity(items.len());
    for (i, item) in items.into_iter().enumerate() {
        let Array(pair) = item else {
            return Err(Error::Invalid);
        };
        let [Bytes(raw), r] = <[Value; 2]>::try_from(pair).map_err(|_| Error::Invalid)? else {
            return Err(Error::Invalid);
        };
        let entry = Entry::decode(&raw).map_err(|_| Error::Invalid)?;
        let receipt = receipt(r)?;
        let at = position.checked_add(i as u64 + 1).ok_or(Error::Invalid)?;
        if receipt.group != group || entry.group != group || receipt.position != at {
            return Err(Error::Invalid);
        }
        entries.push((entry, receipt));
    }
    if more && entries.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(LogPage { entries, more })
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// `log.since`: one page of confirmed entries after `position`.
    pub async fn log_since(&mut self, position: u64) -> Result<LogPage> {
        let group = self.group;
        let f = self
            .ready()
            .await?
            .exchange("log.since", pack(vec![(1, Uint(position))]), "ok")
            .await?;
        page(f, group, position)
    }

    /// Every confirmed entry after `position`, page by page, at most `limit`.
    pub async fn log_all(&mut self, position: u64, limit: usize) -> Result<Vec<(Entry, Receipt)>> {
        let mut all = Vec::new();
        let mut at = position;
        loop {
            let p = self.log_since(at).await?;
            at += p.entries.len() as u64;
            all.extend(p.entries);
            if all.len() > limit {
                return Err(Error::Invalid);
            }
            if !p.more {
                return Ok(all);
            }
        }
    }

    /// `log.head`: the keeper's head proof under a fresh nonce, with the nonce.
    pub async fn log_head(&mut self) -> Result<(HeadProof, [u8; 32])> {
        let nonce: [u8; 32] = random()?;
        let f = self
            .ready()
            .await?
            .exchange("log.head", pack(vec![(1, bytes(&nonce))]), "ok")
            .await?;
        let p = proof(f)?;
        if p.nonce != nonce || p.group != self.group {
            return Err(Error::Invalid);
        }
        Ok((p, nonce))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use groups_log::entry::Change;
    use groups_log::fold::AccessState;
    use groups_log::keeper::{Keeper, MemoryKeeper};
    use mousse_net_core::identity::SoftwareKey;

    const G: [u8; 16] = [9; 16];

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    fn receipt_value(r: &Receipt) -> Value {
        Map(vec![
            (1, bytes(&r.group)),
            (2, bytes(&r.op)),
            (3, Uint(r.position)),
            (4, bytes(&r.prev)),
            (5, bytes(&r.entry)),
            (6, bytes(&r.head)),
            (7, Uint(r.generation)),
            (8, bytes(r.signature.as_bytes())),
        ])
    }

    fn confirmed(n: u8) -> Vec<(Entry, Receipt)> {
        let owner = key(1);
        let genesis = AccessState::genesis(G, &owner.public_key(), [1; 16], [60; 32]);
        let mut k = MemoryKeeper::new(key(99), genesis);
        for i in 0..n {
            let seen = k.state().seen();
            let change = Change::Member {
                stay: [10 + i; 16],
                present: true,
            };
            let e = Entry::sign(&owner, G, [i + 1; 16], seen, change);
            k.append(&e, 1).unwrap();
        }
        k.since(0).unwrap()
    }

    fn answer(entries: &[(Entry, Receipt)], more: u64) -> Fields {
        let items = entries
            .iter()
            .map(|(e, r)| Array(vec![bytes(&e.encode()), receipt_value(r)]))
            .collect();
        Fields::decode(&pack(vec![(1, Array(items)), (2, Uint(more))])).unwrap()
    }

    #[test]
    fn a_page_follows_on_from_the_position_asked() {
        let all = confirmed(3);
        let p = page(answer(&all, 0), G, 0).unwrap();
        assert_eq!(p.entries, all);
        assert!(!p.more);
        // Asked after 1, but the relay answered from 1: a gap or a repeat.
        assert_eq!(page(answer(&all, 0), G, 1), Err(Error::Invalid));
        // Another Group's entries.
        assert_eq!(page(answer(&all, 0), [8; 16], 0), Err(Error::Invalid));
        // Cut short with nothing in it.
        assert_eq!(page(answer(&[], 1), G, 0), Err(Error::Invalid));
        assert_eq!(page(answer(&all, 2), G, 0), Err(Error::Invalid));
    }
}
