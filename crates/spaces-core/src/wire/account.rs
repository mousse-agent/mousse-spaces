//! Account devices on standalone servers (`docs/groups-account-devices.md`).
//!
//! A device of a member registers a tag for itself, issues device tickets to
//! the member's other computers, and leaves a revoke statement the server can
//! act on after every key of that device is gone. A device without verified
//! Mousse ID linkage stays its own member: nothing here ever matches names or
//! any other attribute.
//!
//! Frames, only when the server echoes [`FEATURE_ACCOUNT_DEVICES`]:
//! `account.register` ([`Register`]), `account.remove` ([`Remove`]),
//! `account.ticket` ([`Issue`]) and `account.refresh` ([`Refresh`]). Logins: `ticket.challenge`
//! ([`super::Login::TicketChallenge`], answered by [`TicketChallenge`]) and
//! `device.ticket` ([`super::Login::DeviceTicket`], carrying [`Redeem`]),
//! `account.open` ([`super::Login::AccountOpen`], carrying [`Refresh`]) and
//! `revoke.statement` ([`super::Login::RevokeStatement`], carrying
//! [`Revocation`]).
use super::{bytes, checked, ensure, pack, sign, text, Fields, Invalid, Result, Value};
use crate::{Id, PublicKey};
use mousse_net_core::identity::SoftwareKey;
use sha2::{Digest, Sha256};
use Value::*;

/// Echoed in `challenge` field 2 by servers that serve the account-device
/// actions and logins.
pub const FEATURE_ACCOUNT_DEVICES: &str = "account-devices";

/// The refusals an account-device action or login answers by name.
pub const CODES: &[&str] = &[
    "tag_key_mismatch",
    "ticket_unknown",
    "issuer_suspended",
    "fresh_proof_invalid",
    "current_list_needed",
    "handoff_needed",
    "suspended",
    "revoked",
];

/// Bytes of a tag and of a tag key id.
pub const TAG: usize = 16;

/// `SHA-256("spaces/ticket-hash/v1" ‖ secret)`: what the server keeps of a
/// ticket secret.
pub fn ticket_hash(secret: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"spaces/ticket-hash/v1");
    h.update(secret);
    h.finalize().into()
}

/// `{v:1, "spaces/revoke/v1", group, member, device}`, signed by that
/// device's key. It can only revoke that one device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeStatement {
    pub group: Id,
    pub member: Id,
    pub device: Id,
}

impl RevokeStatement {
    fn record(&self) -> Vec<u8> {
        pack(vec![
            (1, text("spaces/revoke/v1")),
            (2, Uint(1)),
            (3, bytes(&self.group)),
            (4, bytes(&self.member)),
            (5, bytes(&self.device)),
        ])
    }

    pub fn signed(&self, k: &SoftwareKey) -> Vec<u8> {
        sign(self.record(), k)
    }

    /// Sign with any enrolled device signer, such as a platform key.
    pub fn signed_with(&self, k: &(impl super::SpaceSigner + ?Sized)) -> Result<Vec<u8>> {
        super::signer::envelope(
            k,
            k.public_key(),
            self.group,
            super::Purpose::Command,
            self.record(),
        )
    }

    /// The statement as it claims to be, before its signature is checked
    /// against the named device's stored key.
    pub fn claimed(raw: &[u8]) -> Result<Self> {
        let env = mousse_net_core::relay_hosted::records::SignedEnvelope::decode(raw)
            .map_err(|_| Invalid)?;
        Self::decode(&env.record)
    }

    pub fn verify(raw: &[u8], k: PublicKey) -> Result<Self> {
        Self::decode(&checked(raw, k)?)
    }

    fn decode(record: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(record)?;
        ensure(f.text(1)? == "spaces/revoke/v1" && f.uint(2)? == 1)?;
        let s = Self {
            group: f.fixed(3)?,
            member: f.fixed(4)?,
            device: f.fixed(5)?,
        };
        f.finish()?;
        Ok(s)
    }
}

/// `account.register`: bind the caller's device to `tag` under the member's
/// tag key id, storing its revoke statement and its Net identity binding
/// (`mousse-account-groups-device-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Register {
    pub tag: [u8; TAG],
    pub tag_key_id: [u8; TAG],
    pub statement: Vec<u8>,
    pub binding: Vec<u8>,
}

impl Register {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            (1, bytes(&self.tag)),
            (2, bytes(&self.tag_key_id)),
            (3, bytes(&self.statement)),
            (4, bytes(&self.binding)),
        ])
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let r = Self {
            tag: f.fixed(1)?,
            tag_key_id: f.fixed(2)?,
            statement: f.bytes(3)?,
            binding: f.bytes(4)?,
        };
        f.finish()?;
        Ok(r)
    }
}

/// `account.remove`: the computer with `tag` left the account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Remove {
    pub tag: [u8; TAG],
}

impl Remove {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, bytes(&self.tag))])
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let r = Self { tag: f.fixed(1)? };
        f.finish()?;
        Ok(r)
    }
}

/// `account.ticket`: `IssueDeviceTicket{tag, id, hash}`, where `hash` is
/// [`ticket_hash`] of the secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issue {
    pub tag: [u8; TAG],
    pub id: Id,
    pub hash: [u8; 32],
}

impl Issue {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            (1, bytes(&self.tag)),
            (2, bytes(&self.id)),
            (3, bytes(&self.hash)),
        ])
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let r = Self {
            tag: f.fixed(1)?,
            id: f.fixed(2)?,
            hash: f.fixed(3)?,
        };
        f.finish()?;
        Ok(r)
    }
}

/// The answer to `ticket.challenge`: 32 random bytes for Plus to sign over,
/// valid until `expires` (Unix ms).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketChallenge {
    pub challenge: [u8; 32],
    pub expires: u64,
}

impl TicketChallenge {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, bytes(&self.challenge)), (2, Uint(self.expires))])
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let r = Self {
            challenge: f.fixed(1)?,
            expires: super::count(&mut f, 2)?,
        };
        f.finish()?;
        Ok(r)
    }
}

/// A Plus key chain, generation 1 first.
fn chain_value(chain: &[Vec<u8>]) -> Value {
    Array(chain.iter().map(|l| bytes(l)).collect())
}

fn read_chain(f: &mut Fields, n: u64) -> Result<Vec<Vec<u8>>> {
    f.array(n)?
        .into_iter()
        .map(|v| match v {
            Bytes(b) => Ok(b),
            _ => Err(Invalid),
        })
        .collect()
}

/// `Login::DeviceTicket{member, ticket, secret, list, chain, binding,
/// fresh_envelope}`: redeem a ticket with a new key. `fresh` is the
/// `mousse-plus-fresh-v1` envelope over this server's challenge; a retry of
/// a ticket this key already redeemed needs none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Redeem {
    pub member: Id,
    pub ticket: Id,
    pub secret: [u8; 32],
    /// The list envelope; empty while it follows by `list_digest`.
    pub list: Vec<u8>,
    /// [`list_digest`] of a list sent after the login in `list.part`
    /// frames instead of in `list`.
    pub list_digest: Option<[u8; 32]>,
    pub chain: Vec<Vec<u8>>,
    pub binding: Vec<u8>,
    pub fresh: Option<Vec<u8>>,
}

impl Redeem {
    pub fn encode(&self) -> Vec<u8> {
        let mut m = vec![
            (1, bytes(&self.member)),
            (2, bytes(&self.ticket)),
            (3, bytes(&self.secret)),
            (5, chain_value(&self.chain)),
            (6, bytes(&self.binding)),
        ];
        m.push(list_field(&self.list, self.list_digest, 4, 8));
        if let Some(fresh) = &self.fresh {
            m.push((7, bytes(fresh)));
        }
        pack(m)
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let r = Self {
            member: f.fixed(1)?,
            ticket: f.fixed(2)?,
            secret: f.fixed(3)?,
            list: Vec::new(),
            list_digest: None,
            chain: read_chain(&mut f, 5)?,
            binding: f.bytes(6)?,
            fresh: match f.optional(7) {
                None => None,
                Some(Bytes(b)) => Some(b),
                Some(_) => return Err(Invalid),
            },
        };
        let (list, digest) = read_list(&mut f, 4, 8)?;
        f.finish()?;
        Ok(Self {
            list,
            list_digest: digest,
            ..r
        })
    }
}

/// `account.refresh`: `RefreshAccountDevice{list, chain}`, the newest Plus
/// list naming this device and the account key chain it verifies under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refresh {
    /// The list envelope; empty while it follows by `list_digest`.
    pub list: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
    /// As [`Redeem::list_digest`]. Only `account.open` takes a list this
    /// way; `account.refresh` takes it inline.
    pub list_digest: Option<[u8; 32]>,
}

impl Refresh {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            list_field(&self.list, self.list_digest, 1, 3),
            (2, chain_value(&self.chain)),
        ])
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let chain = read_chain(&mut f, 2)?;
        let (list, list_digest) = read_list(&mut f, 1, 3)?;
        f.finish()?;
        Ok(Self {
            list,
            chain,
            list_digest,
        })
    }
}

/// Whether an `auth` body is a login that adds a device when it succeeds
/// (`device.ticket`), so the Group's watchers must read it again.
pub fn adds_device(body: &[u8]) -> bool {
    login_purpose(body).is_some_and(|p| p == "device.ticket")
}

/// Whether an `auth` body is a login that may revoke a device
/// (`revoke.statement`): it narrows access like a command.
pub fn revokes_device(body: &[u8]) -> bool {
    login_purpose(body).is_some_and(|p| p == "revoke.statement")
}

fn login_purpose(body: &[u8]) -> Option<String> {
    Fields::decode(body).and_then(|mut f| f.text(1)).ok()
}

/// What happens to a Group at sign-out, checked before anything changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Plan {
    /// The device is revoked; the handoff condition must hold after it.
    None,
    /// Ownership moves to `successor`, whose signed acceptance it is; the
    /// handoff condition must hold with the successor as owner.
    Transfer { successor: Id, acceptance: Vec<u8> },
    /// The owner deletes the Group; no handoff applies.
    Delete,
}

/// `Login::RevokeStatement{statement, handoff, check, plan}`: revoke the
/// device the statement names, with no session and no other key. With
/// `check`, only evaluate `plan` and answer whether it is ready.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocation {
    pub statement: Vec<u8>,
    pub handoff: bool,
    pub check: bool,
    pub plan: Plan,
}

impl Revocation {
    pub fn encode(&self) -> Vec<u8> {
        let mut m = vec![
            (1, bytes(&self.statement)),
            (2, Uint(u64::from(self.handoff))),
            (3, Uint(u64::from(self.check))),
        ];
        match &self.plan {
            Plan::None => m.push((4, text("none"))),
            Plan::Delete => m.push((4, text("delete"))),
            Plan::Transfer {
                successor,
                acceptance,
            } => m.extend([
                (4, text("transfer")),
                (5, bytes(successor)),
                (6, bytes(acceptance)),
            ]),
        }
        pack(m)
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let statement = f.bytes(1)?;
        let handoff = super::flag(&mut f, 2)?;
        let check = super::flag(&mut f, 3)?;
        let plan = match f.text(4)?.as_str() {
            "none" => Plan::None,
            "delete" => Plan::Delete,
            "transfer" => Plan::Transfer {
                successor: f.fixed(5)?,
                acceptance: f.bytes(6)?,
            },
            _ => return Err(Invalid),
        };
        f.finish()?;
        Ok(Self {
            statement,
            handoff,
            check,
            plan,
        })
    }
}

/// SHA-256 of a list envelope's exact bytes: what a login signs when its
/// list follows in `list.part` frames.
pub fn list_digest(list: &[u8]) -> [u8; 32] {
    Sha256::digest(list).into()
}

/// Bytes of a list in one `list.part`, within a `CONTROL` frame.
pub const LIST_PART: usize = super::COMMAND_PART;

/// The list inline at `inline`, or its digest at `by_digest`.
fn list_field(list: &[u8], digest: Option<[u8; 32]>, inline: u64, by_digest: u64) -> (u64, Value) {
    match digest {
        Some(d) => (by_digest, bytes(&d)),
        None => (inline, bytes(list)),
    }
}

/// Exactly one of the inline list and its digest.
fn read_list(f: &mut Fields, inline: u64, by_digest: u64) -> Result<(Vec<u8>, Option<[u8; 32]>)> {
    match (f.optional(inline), f.optional(by_digest)) {
        (Some(Bytes(list)), None) => Ok((list, None)),
        (None, Some(Bytes(d))) => Ok((Vec::new(), Some(d.try_into().map_err(|_| Invalid)?))),
        _ => Err(Invalid),
    }
}

/// `list.part`: the next bytes of the list a verified login named by
/// digest, at `offset`; `last` runs the login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListPart {
    pub offset: u64,
    pub bytes: Vec<u8>,
    pub last: bool,
}

impl ListPart {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            (1, Uint(self.offset)),
            (2, bytes(&self.bytes)),
            (3, Uint(u64::from(self.last))),
        ])
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let r = Self {
            offset: super::count(&mut f, 1)?,
            bytes: f.bytes(2)?,
            last: super::flag(&mut f, 3)?,
        };
        f.finish()?;
        Ok(r)
    }

    /// `list` as the parts a client sends, in order.
    pub fn split(list: &[u8]) -> Vec<Self> {
        let chunks: Vec<&[u8]> = if list.is_empty() {
            vec![&[]]
        } else {
            list.chunks(LIST_PART).collect()
        };
        let n = chunks.len();
        let mut offset = 0;
        chunks
            .into_iter()
            .enumerate()
            .map(|(i, c)| {
                let part = Self {
                    offset,
                    bytes: c.to_vec(),
                    last: i + 1 == n,
                };
                offset += c.len() as u64;
                part
            })
            .collect()
    }
}

/// The member and ticket a `ticket.challenge` names.
pub(super) fn challenge_payload(member: &Id, ticket: &Id) -> Vec<u8> {
    pack(vec![(1, bytes(member)), (2, bytes(ticket))])
}

pub(super) fn read_challenge_payload(raw: &[u8]) -> Result<(Id, Id)> {
    let mut f = Fields::decode(raw)?;
    let r = (f.fixed(1)?, f.fixed(2)?);
    f.finish()?;
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_hash_is_domain_separated() {
        let secret = [7u8; 32];
        let mut plain = Sha256::new();
        plain.update(secret);
        let plain: [u8; 32] = plain.finalize().into();
        assert_ne!(ticket_hash(&secret), plain);
        let mut h = Sha256::new();
        h.update(b"spaces/ticket-hash/v1");
        h.update(secret);
        assert_eq!(ticket_hash(&secret), <[u8; 32]>::from(h.finalize()));
    }

    /// Net's `groups_slots::TicketSeed` vectors (mousse-net#231): the ticket
    /// secrets an issuer and its recipient derive, and the hash the server
    /// keeps of each.
    #[test]
    fn ticket_hash_vectors() {
        for (secret, hash) in [
            (
                "57e104952e336a9e2b145fbd29e65af699ff58a862f62337bd679fc4adff13c3",
                "da46af234bd3ad7a0a98e6e51cd12655549711ce8ab2b918ce86076f2367d0a5",
            ),
            (
                "a8f320b0aaff0b1818f4ffcf2e54b88d006fd8f22f88a0ad68b54dfc444d1ce1",
                "f52067ec0675015af4f204125684d86c86c8eda0bb74e34d70a348df35aae200",
            ),
            (
                "c6e01e06c5364018ce711b35dfadce3f106b4ff81d52326f45290c289a166216",
                "37930e8361fb757046b60366b6b32f9268d1e1c556618a70e70b688a15fbc93a",
            ),
        ] {
            let secret = hex::decode(secret).unwrap();
            assert_eq!(hex::encode(ticket_hash(&secret)), hash);
        }
    }

    #[test]
    fn a_revoke_statement_verifies_only_under_its_own_key() {
        let k = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let other = SoftwareKey::from_secret_bytes(&[2; 32]).unwrap();
        let s = RevokeStatement {
            group: [1; 16],
            member: [2; 16],
            device: [3; 16],
        };
        let raw = s.signed(&k);
        assert_eq!(RevokeStatement::verify(&raw, k.public_key()).unwrap(), s);
        assert_eq!(RevokeStatement::claimed(&raw).unwrap(), s);
        assert!(RevokeStatement::verify(&raw, other.public_key()).is_err());
    }

    #[test]
    fn bodies_round_trip() {
        let r = Register {
            tag: [1; 16],
            tag_key_id: [2; 16],
            statement: vec![3],
            binding: vec![4],
        };
        assert_eq!(Register::decode(&r.encode()).unwrap(), r);
        let r = Remove { tag: [5; 16] };
        assert_eq!(Remove::decode(&r.encode()).unwrap(), r);
        let r = Issue {
            tag: [1; 16],
            id: [2; 16],
            hash: [3; 32],
        };
        assert_eq!(Issue::decode(&r.encode()).unwrap(), r);
        let r = TicketChallenge {
            challenge: [4; 32],
            expires: 9,
        };
        assert_eq!(TicketChallenge::decode(&r.encode()).unwrap(), r);
        let mut r = Redeem {
            member: [1; 16],
            ticket: [2; 16],
            secret: [3; 32],
            list: vec![4],
            chain: vec![vec![5], vec![6]],
            list_digest: None,
            binding: vec![7],
            fresh: Some(vec![8]),
        };
        assert_eq!(Redeem::decode(&r.encode()).unwrap(), r);
        r.fresh = None;
        assert_eq!(Redeem::decode(&r.encode()).unwrap(), r);
        // A list by digest round-trips, and exactly one form is accepted.
        let by_digest = Refresh {
            list: Vec::new(),
            chain: vec![vec![2]],
            list_digest: Some([9; 32]),
        };
        assert_eq!(Refresh::decode(&by_digest.encode()).unwrap(), by_digest);
        let both = pack(vec![
            (1, bytes(&[1])),
            (2, chain_value(&[vec![2]])),
            (3, bytes(&[9; 32])),
        ]);
        assert!(Refresh::decode(&both).is_err());
        let neither = pack(vec![(2, chain_value(&[vec![2]]))]);
        assert!(Refresh::decode(&neither).is_err());
        let r = Refresh {
            list: vec![1],
            chain: vec![vec![2]],
            list_digest: None,
        };
        assert_eq!(Refresh::decode(&r.encode()).unwrap(), r);
        for plan in [
            Plan::None,
            Plan::Delete,
            Plan::Transfer {
                successor: [1; 16],
                acceptance: vec![2],
            },
        ] {
            let r = Revocation {
                statement: vec![3],
                handoff: true,
                check: false,
                plan,
            };
            assert_eq!(Revocation::decode(&r.encode()).unwrap(), r);
        }
    }

    #[test]
    fn list_parts_cover_the_list_once_in_order() {
        for len in [0, 1, LIST_PART, LIST_PART + 1, 5 * LIST_PART + 7] {
            let list: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let parts = ListPart::split(&list);
            assert!(parts.iter().all(|p| p.bytes.len() <= LIST_PART));
            assert_eq!(parts.iter().filter(|p| p.last).count(), 1);
            assert!(parts.last().unwrap().last);
            let mut joined = Vec::new();
            for p in &parts {
                assert_eq!(p.offset, joined.len() as u64);
                assert_eq!(ListPart::decode(&p.encode()).unwrap(), *p);
                joined.extend_from_slice(&p.bytes);
            }
            assert_eq!(joined, list);
        }
    }

    #[test]
    fn a_list_attaches_only_when_it_matches_the_signed_digest() {
        use super::super::{Challenge, Frame, Login, Proof};
        let k = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let list = vec![7u8; 40_000];
        let login = Login::AccountOpen(Refresh {
            list: Vec::new(),
            chain: vec![vec![1]],
            list_digest: Some(list_digest(&list)),
        });
        let c = Challenge {
            client: [1; 32],
            nonce: [2; 32],
            expires: 60_000,
        };
        let frame = Frame {
            kind: login.request_kind().into(),
            id: [3; 16],
            group: Some([4; 16]),
            body: login.body(&c, Some([4; 16]), [3; 16], &k),
        };
        let mut proof = Proof::verify(&frame, c, 1).unwrap();
        assert!(proof.attach_list(vec![7u8; 39_999]).is_err());
        proof.attach_list(list.clone()).unwrap();
        let Login::AccountOpen(r) = proof.login() else {
            panic!()
        };
        assert_eq!((r.list.as_slice(), r.list_digest), (list.as_slice(), None));
        // Once attached, there is nothing more to attach.
        assert!(proof.attach_list(list).is_err());
    }
}
