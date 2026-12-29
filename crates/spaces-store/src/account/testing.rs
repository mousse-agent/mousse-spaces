//! A deterministic stand-in for the Mousse Net checks of mousse-net#231,
//! with the contracts of the functions it replaces, for tests of the store
//! and the server (TODO(mousse-net#231): replace with the real functions
//! and Net's vectors).
//!
//! A chain is any non-empty list of links; a later chain must extend the
//! pinned one. A list and a freshness envelope name the chain link that
//! "signed" them, and verify only when that link is in the pinned chain.
use super::{AccountVerifier, Endpoint, Last, ListEvidence, ListRefusal, COMPUTER};
use crate::Id;
use sha2::{Digest, Sha256};
use spaces_core::{
    wire::{bytes, pack, text, Fields, Value},
    PublicKey,
};

/// The clock skew Net allows for `issued_at`, in ms.
pub const SKEW: u64 = 30_000;

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// The account the stand-in's bindings name unless a test asks otherwise.
pub const ACCOUNT: [u8; 16] = [0xAA; 16];

/// Binding bytes the stand-in accepts, signed for [`ACCOUNT`]:
/// `endpoint ‖ account ‖ group ‖ device key`.
pub fn binding(endpoint: Endpoint, group: Id, device: PublicKey) -> Vec<u8> {
    binding_for(ACCOUNT, endpoint, group, device)
}

/// A binding signed for `account`.
pub fn binding_for(account: [u8; 16], endpoint: Endpoint, group: Id, device: PublicKey) -> Vec<u8> {
    [&endpoint[..], &account[..], &group[..], device.as_bytes()].concat()
}

const BINDING: usize = 16 + 16 + 16 + 65;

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

/// `mousse-plus-fresh-v1 {challenge, sha256(list envelope), issued_at,
/// endpoint}`, "signed" by chain link `signer`. `issued_at` is Unix ms.
pub fn fresh_envelope_at(
    signer: &[u8],
    challenge: &[u8; 32],
    list: &[u8],
    issued_at: u64,
    endpoint: Endpoint,
) -> Vec<u8> {
    pack(vec![
        (1, text("mousse-plus-fresh-v1")),
        (2, bytes(signer)),
        (3, bytes(challenge)),
        (4, bytes(&sha256(list))),
        (5, Value::Uint(issued_at)),
        (6, bytes(&endpoint)),
    ])
}

/// [`fresh_envelope_at`] issued at time 0.
pub fn fresh_envelope(
    signer: &[u8],
    challenge: &[u8; 32],
    list: &[u8],
    endpoint: Endpoint,
) -> Vec<u8> {
    fresh_envelope_at(signer, challenge, list, 0, endpoint)
}

/// The stand-in's list format: signer link, account, order, `not after`
/// and `(endpoint, kind)` entries. `None` unless it verifies.
fn parse(
    list: &[u8],
    chain: &[Vec<u8>],
    account: Option<[u8; 16]>,
    now: u64,
) -> Option<ListEvidence> {
    let mut f = Fields::decode(list).ok()?;
    let signer = f.bytes(1).ok()?;
    let named: [u8; 16] = f.fixed(2).ok()?;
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
    let ok = chain.contains(&signer) && now < not_after && account.is_none_or(|a| a == named);
    ok.then(|| ListEvidence {
        account: named,
        epoch,
        sequence,
        members_digest: sha256(&raw),
        not_after,
        endpoints,
    })
}

pub struct Double;

impl AccountVerifier for Double {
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

    fn binding_account(&self, binding: &[u8]) -> Option<[u8; 16]> {
        (binding.len() == BINDING).then(|| binding[16..32].try_into().expect("16 bytes"))
    }

    fn list_for_account(
        &self,
        list: &[u8],
        chain: &[Vec<u8>],
        account: [u8; 16],
        last: Option<&Last>,
        now: u64,
    ) -> Result<ListEvidence, ListRefusal> {
        let list = parse(list, chain, Some(account), now).ok_or(ListRefusal::Invalid)?;
        if let Some(last) = last {
            let (n, o) = ((list.epoch, list.sequence), (last.epoch, last.sequence));
            if n < o
                || (n == o
                    && list.not_after < last.not_after
                    && list.members_digest == last.members_digest)
            {
                return Err(ListRefusal::Stale);
            }
            if n == o && list.members_digest != last.members_digest {
                return Err(ListRefusal::Inconsistent);
            }
        }
        Ok(list)
    }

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
    ) -> Option<Endpoint> {
        let list = parse(list, chain, Some(account), now)?;
        let endpoint: Endpoint = binding.get(..16)?.try_into().ok()?;
        (binding.len() == BINDING
            && binding[16..32] == account
            && binding[32..48] == group
            && binding[48..] == device.as_bytes()[..]
            && list
                .endpoints
                .iter()
                .any(|(e, k)| *e == endpoint && *k == COMPUTER))
        .then_some(endpoint)
    }

    fn fresh(
        &self,
        proof: &[u8],
        list: &[u8],
        challenge: &[u8; 32],
        chain: &[Vec<u8>],
        endpoint: Endpoint,
        now: u64,
    ) -> Option<u64> {
        let mut f = Fields::decode(proof).ok()?;
        let domain = f.text(1).ok()?;
        let signer = f.bytes(2).ok()?;
        let signed: [u8; 32] = f.fixed(3).ok()?;
        let digest: [u8; 32] = f.fixed(4).ok()?;
        let issued_at = f.uint(5).ok()?;
        let named: Endpoint = f.fixed(6).ok()?;
        f.finish().ok()?;
        (domain == "mousse-plus-fresh-v1"
            && chain.contains(&signer)
            && signed == *challenge
            && digest == sha256(list)
            && named == endpoint
            && issued_at <= now.saturating_add(SKEW))
        .then_some(issued_at)
    }
}
