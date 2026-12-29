//! A stand-in for the Mousse Net checks, with the contract of the
//! `mousse-net-core` functions it replaces, for tests of the store and the
//! server (TODO(mousse-net#231): replace with the real functions).
//!
//! A chain is any non-empty list of links; a later chain must extend the
//! pinned one. A list and a freshness envelope name the chain link that
//! "signed" them, and verify only when that link is in the pinned chain.
use super::{AccountVerifier, Endpoint, ListEvidence};
use crate::Id;
use spaces_core::{
    wire::{account::ticket_hash, bytes, pack, Fields, Value},
    PublicKey,
};

/// Binding bytes the stand-in accepts: `endpoint ‖ group ‖ device key`.
pub fn binding(endpoint: Endpoint, group: Id, device: PublicKey) -> Vec<u8> {
    [&endpoint[..], &group[..], device.as_bytes()].concat()
}

/// A Plus list as the stand-in reads it.
#[derive(Clone, Debug)]
pub struct TestList {
    pub signer: Vec<u8>,
    pub account: [u8; 16],
    pub epoch: u64,
    pub sequence: u64,
    /// Unix ms.
    pub not_after: u64,
    pub endpoints: Vec<(Endpoint, u64)>,
}

impl TestList {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            (1, bytes(&self.signer)),
            (2, bytes(&self.account)),
            (3, Value::Uint(self.epoch)),
            (4, Value::Uint(self.sequence)),
            (5, Value::Uint(self.not_after)),
            (
                6,
                Value::Array(
                    self.endpoints
                        .iter()
                        .map(|(e, k)| bytes(&[&e[..], &[*k as u8]].concat()))
                        .collect(),
                ),
            ),
        ])
    }
}

/// A `mousse-plus-fresh-v1` envelope as the stand-in reads it.
pub fn fresh_envelope(
    signer: &[u8],
    challenge: &[u8; 32],
    list: &[u8],
    endpoint: Endpoint,
) -> Vec<u8> {
    pack(vec![
        (1, bytes(signer)),
        (2, bytes(challenge)),
        (3, bytes(&ticket_hash(list))),
        (4, bytes(&endpoint)),
    ])
}

pub struct Double;

impl AccountVerifier for Double {
    fn binding(&self, binding: &[u8], group: Id, device: PublicKey) -> Option<Endpoint> {
        (binding.len() == 16 + 16 + 65
            && binding[16..32] == group
            && binding[32..] == device.as_bytes()[..])
            .then(|| binding[..16].try_into().expect("16 bytes"))
    }

    fn chain(&self, pinned: Option<&[Vec<u8>]>, presented: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
        if presented.is_empty() {
            return None;
        }
        let Some(pinned) = pinned else {
            return Some(presented.to_vec());
        };
        let shared = pinned.len().min(presented.len());
        if pinned[..shared] != presented[..shared] {
            return None;
        }
        Some(if presented.len() > pinned.len() {
            presented.to_vec()
        } else {
            pinned.to_vec()
        })
    }

    fn list(&self, chain: &[Vec<u8>], list: &[u8], now: u64) -> Option<ListEvidence> {
        let mut f = Fields::decode(list).ok()?;
        let signer = f.bytes(1).ok()?;
        let account = f.fixed(2).ok()?;
        let epoch = f.uint(3).ok()?;
        let sequence = f.uint(4).ok()?;
        let not_after = f.uint(5).ok()?;
        let mut endpoints = Vec::new();
        let mut raw = Vec::new();
        for v in f.array(6).ok()? {
            let Value::Bytes(b) = v else { return None };
            if b.len() != 17 {
                return None;
            }
            raw.extend_from_slice(&b);
            endpoints.push((b[..16].try_into().ok()?, u64::from(b[16])));
        }
        f.finish().ok()?;
        (chain.contains(&signer) && now < not_after).then(|| ListEvidence {
            account,
            epoch,
            sequence,
            members_digest: ticket_hash(&raw),
            not_after,
            endpoints,
        })
    }

    fn fresh(
        &self,
        envelope: &[u8],
        list: &[u8],
        challenge: &[u8; 32],
        chain: &[Vec<u8>],
    ) -> Option<Endpoint> {
        let mut f = Fields::decode(envelope).ok()?;
        let signer = f.bytes(1).ok()?;
        let signed: [u8; 32] = f.fixed(2).ok()?;
        let digest: [u8; 32] = f.fixed(3).ok()?;
        let endpoint = f.fixed(4).ok()?;
        f.finish().ok()?;
        (chain.contains(&signer) && signed == *challenge && digest == ticket_hash(list))
            .then_some(endpoint)
    }
}
