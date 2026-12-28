//! The Group's confirmed access log, relayed by the server to a member
//! (permissions plan, stage 4).
//!
//! The server only relays what the keeper signed: nothing here is trusted
//! until the caller folds the entries and checks every receipt and the head
//! proof against the keeper key from the owner-signed record
//! (`groups_log::fold::fold`, `groups_log::gate::fresh`). This file decodes
//! and checks shape only.
//!
//! Frames (PENDING independent review, as `mousse-spaces` `log_relay.rs`):
//! each `ok` body is the keeper's own answer, encoded exactly as the
//! keeper protocol does (`groups_log::net::encode_answer`, answer ID 0).
//! - `log.since {1 position}` → `Answer::Entries` (at most
//!   [`groups_log::net::PAGE`]), positions `position + 1…`.
//! - `log.head {1 nonce}` → `Answer::Head`, the keeper's head proof.
//!
//! Any refusal, error or other answer (`Failed`, or a page a non-editor may
//! not see) is an error: never an empty log and never the head.
use crate::{random, Client, Error, Result};
use groups_log::entry::Entry;
use groups_log::keeper::{HeadProof, Receipt};
use groups_log::net::{decode_answer, Answer, PAGE};
use spaces_core::wire::{bytes, pack, Fields, SpaceSigner, Value::*};

/// One page of confirmed entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogPage {
    pub entries: Vec<(Entry, Receipt)>,
    pub more: bool,
}

/// Decode a `log.since` answer to a request at `position` for `group`.
/// Positions must follow on from `position` with no gap; a page cut short
/// must hold something.
pub(crate) fn page(raw: &[u8], group: [u8; 16], position: u64) -> Result<LogPage> {
    let Ok((0, Answer::Entries { entries, more })) = decode_answer(raw) else {
        return Err(Error::Invalid);
    };
    if entries.len() > PAGE || (more && entries.is_empty()) {
        return Err(Error::Invalid);
    }
    for (i, (entry, receipt)) in entries.iter().enumerate() {
        let at = position.checked_add(i as u64 + 1).ok_or(Error::Invalid)?;
        if receipt.group != group || entry.group != group || receipt.position != at {
            return Err(Error::Invalid);
        }
    }
    Ok(LogPage { entries, more })
}

/// The keeper's answer bytes again from the decoded reply: its fields in
/// key order, re-encoded canonically (`decode_answer` reads the bytes).
/// Any key an answer doesn't have is a refusal.
fn answer_bytes(mut f: Fields) -> Result<Vec<u8>> {
    let map = (0..4)
        .filter_map(|k| f.optional(k).map(|v| (k, v)))
        .collect::<Vec<_>>();
    f.finish()?;
    Ok(pack(map))
}

/// Decode a `log.head` answer under `nonce` for `group`.
pub(crate) fn head(raw: &[u8], group: [u8; 16], nonce: &[u8; 32]) -> Result<HeadProof> {
    match decode_answer(raw) {
        Ok((0, Answer::Head(p))) if p.nonce == *nonce && p.group == group => Ok(p),
        _ => Err(Error::Invalid),
    }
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
        page(&answer_bytes(f)?, group, position)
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
        Ok((head(&answer_bytes(f)?, self.group, &nonce)?, nonce))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use groups_log::entry::Change;
    use groups_log::fold::AccessState;
    use groups_log::keeper::{Keeper, KeeperError, MemoryKeeper};
    use groups_log::net::encode_answer;
    use mousse_net_core::identity::SoftwareKey;

    const G: [u8; 16] = [9; 16];

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    fn keeper(n: u8) -> MemoryKeeper {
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
        k
    }

    /// As the relay sends it: the keeper's answer, decoded by the transport.
    fn reply(answer: &Answer) -> Vec<u8> {
        answer_bytes(Fields::decode(&encode_answer(0, answer)).unwrap()).unwrap()
    }

    fn entries(all: &[(Entry, Receipt)], more: bool) -> Vec<u8> {
        reply(&Answer::Entries {
            entries: all.to_vec(),
            more,
        })
    }

    #[test]
    fn a_page_follows_on_from_the_position_asked() {
        let all = keeper(3).since(0).unwrap();
        let p = page(&entries(&all, false), G, 0).unwrap();
        assert_eq!(p.entries, all);
        assert!(!p.more);
        // Asked after 1, but the relay answered from 1: a gap or a repeat.
        assert_eq!(page(&entries(&all, false), G, 1), Err(Error::Invalid));
        // Another Group's entries.
        assert_eq!(page(&entries(&all, false), [8; 16], 0), Err(Error::Invalid));
        // Cut short with nothing in it.
        assert_eq!(page(&entries(&[], true), G, 0), Err(Error::Invalid));
    }

    #[test]
    fn a_refusal_or_other_answer_is_never_a_page_or_the_head() {
        let k = keeper(1);
        let nonce = [4; 32];
        let failed = reply(&Answer::Failed(KeeperError::Unavailable));
        assert_eq!(page(&failed, G, 0), Err(Error::Invalid));
        assert_eq!(head(&failed, G, &nonce), Err(Error::Invalid));
        let proof = k.head(nonce).unwrap();
        let ok = reply(&Answer::Head(proof.clone()));
        assert_eq!(head(&ok, G, &nonce), Ok(proof));
        // A head where a page was asked, another nonce, another Group.
        assert_eq!(page(&ok, G, 0), Err(Error::Invalid));
        assert_eq!(head(&ok, G, &[5; 32]), Err(Error::Invalid));
        assert_eq!(head(&ok, [8; 16], &nonce), Err(Error::Invalid));
    }
}
