//! Which receipt confirms an effect in a Group, and checking one (owner
//! directive: Groups work on one server, with no keeper or witness).
//!
//! The verified genesis decides, never the server's answer:
//! - it names keepers: only a keeper receipt counts, checked against the
//!   keeper key the owner signed into it, exactly as before;
//! - it names none: only a LOCAL receipt counts, signed by the server key
//!   the genesis names as its writer (by fingerprint) and binding the
//!   Group, the entry or message, its content hash, the exact readers and
//!   bots, the epoch and the store revision;
//! - genesis missing, fenced by an owner change, another Group's, a writer
//!   that is not this session's server: nothing counts (`cannot_check`).
//!
//! A local receipt in a keeper Group, a keeper receipt in a local Group, an
//! unknown kind or a wrong signer is refused.
//!
//! PROVISIONAL: the local receipt's encoding below stands in for the
//! Keeper service worker's wire type (stage4-local) until its exact format
//! is forwarded; only [`LocalReceipt::decode`] changes then.
use groups_log::keeper::{SendIntent, SendReceipt};
use mousse_net_core::{
    cbor::{Fields, Value},
    identity::{PublicKey, RawSignature},
    relay_hosted::records::SignedEnvelope,
};
use spaces_core::{
    wire::{owner::KeeperReceipt, Hash},
    Id,
};

/// Who confirms effects in one Group, from its verified genesis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Authority {
    /// The genesis names keepers: the keeper's key.
    Keeper(PublicKey),
    /// The genesis names none: the server key it names as writer.
    Local(PublicKey),
    /// Nothing verified: no effect counts and none is written.
    Unknown,
}

impl Authority {
    /// Decide from a verified genesis and this session's pinned server key.
    pub(crate) fn of(
        genesis: Option<&spaces_client::GenesisStatus>,
        group: Id,
        server: &PublicKey,
    ) -> Self {
        let Some(g) = genesis else {
            return Self::Unknown;
        };
        if g.owner_changed || g.record.group != group {
            return Self::Unknown;
        }
        match g.record.keepers {
            Some(k) => Self::Keeper(k.keeper),
            None if g.record.writer == server.fingerprint() => Self::Local(*server),
            None => Self::Unknown,
        }
    }

    /// From this Group's session: its verified genesis and pinned server.
    pub(crate) async fn of_session(
        client: &mut spaces_client::Client<'_, crate::profile::Binding>,
    ) -> Self {
        let group = client.group();
        let server = client.server_key();
        match client.genesis_status().await {
            Ok(g) => Self::of(g.as_ref(), group, &server),
            Err(_) => Self::Unknown,
        }
    }

    pub(crate) fn known(&self) -> bool {
        !matches!(self, Self::Unknown)
    }
}

/// What a receipt must bind, exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Expect {
    pub group: Id,
    pub message: Id,
    pub content: Hash,
    /// Sorted member IDs.
    pub readers: Vec<Id>,
    /// Sorted bot IDs (local receipts only; a keeper send names none).
    pub bots: Vec<Id>,
    /// The conversation epoch, where there is one.
    pub epoch: Option<u64>,
}

/// Whether `raw` confirms `expect` under `authority`.
pub(crate) fn confirms(authority: &Authority, raw: &[u8], expect: &Expect) -> bool {
    match authority {
        Authority::Unknown => false,
        Authority::Keeper(key) => {
            // Never a local receipt where keepers are named.
            LocalReceipt::kind_of(raw).is_none() && keeper(key, raw, expect)
        }
        Authority::Local(server) => {
            // A keeper receipt never appears in a local Group.
            KeeperReceipt::decode(raw).is_err()
                && LocalReceipt::decode(raw, server).is_some_and(|r| r.binds(expect))
        }
    }
}

fn keeper(key: &PublicKey, raw: &[u8], expect: &Expect) -> bool {
    let Ok(r) = KeeperReceipt::decode(raw) else {
        return false;
    };
    let Ok(signature) = RawSignature::from_slice(&r.signature) else {
        return false;
    };
    if r.group != expect.group
        || r.message != expect.message
        || r.content != expect.content
        || r.readers != expect.readers
    {
        return false;
    }
    SendReceipt {
        intent: SendIntent {
            group: r.group,
            message: r.message,
            content: r.content,
            readers: r.readers,
            head: r.head,
            generation: r.generation,
        },
        position: r.position,
        signature,
    }
    .verify(key)
    .is_ok()
}

/// The domain of a local receipt (provisional, see the module notes).
pub(crate) const LOCAL: &str = "mousse-spaces-local-receipt-v1";

/// A server-signed local receipt: 1 domain, 2 group, 3 message, 4 content,
/// 5 readers (sorted), 6 bots (sorted), 7 epoch, 8 store revision; signed
/// as a `SignedEnvelope` by the genesis writer's key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocalReceipt {
    pub group: Id,
    pub message: Id,
    pub content: Hash,
    pub readers: Vec<Id>,
    pub bots: Vec<Id>,
    pub epoch: u64,
    pub revision: u64,
}

fn ids(f: &mut Fields, n: u64) -> Option<Vec<Id>> {
    let mut out: Vec<Id> = Vec::new();
    for v in f.array(n).ok()? {
        let Value::Bytes(b) = v else {
            return None;
        };
        let id: Id = b.try_into().ok()?;
        if out.last().is_some_and(|l| *l >= id) {
            return None;
        }
        out.push(id);
    }
    Some(out)
}

impl LocalReceipt {
    /// `Some(())` when `raw` is shaped as a local receipt, whoever signed it.
    fn kind_of(raw: &[u8]) -> Option<()> {
        let env = SignedEnvelope::decode(raw).ok()?;
        let mut f = Fields::decode(&env.record).ok()?;
        (f.text(1).ok()? == LOCAL).then_some(())
    }

    /// Decode and check the signature against `server`.
    pub(crate) fn decode(raw: &[u8], server: &PublicKey) -> Option<Self> {
        let env = SignedEnvelope::decode(raw).ok()?;
        env.verify(server).ok()?;
        let mut f = Fields::decode(&env.record).ok()?;
        if f.text(1).ok()? != LOCAL {
            return None;
        }
        let r = Self {
            group: f.fixed(2).ok()?,
            message: f.fixed(3).ok()?,
            content: f.fixed(4).ok()?,
            readers: ids(&mut f, 5)?,
            bots: ids(&mut f, 6)?,
            epoch: f.uint(7).ok()?,
            revision: f.uint(8).ok()?,
        };
        f.finish().ok()?;
        Some(r)
    }

    fn binds(&self, e: &Expect) -> bool {
        self.group == e.group
            && self.message == e.message
            && self.content == e.content
            && self.readers == e.readers
            && self.bots == e.bots
            && e.epoch.is_none_or(|epoch| self.epoch == epoch)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use mousse_net_core::{cbor::encode, identity::SoftwareKey};
    use spaces_core::wire::genesis::{GenesisRecord, Keepers};

    pub(crate) fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    /// A local receipt signed by `signer` (test helper for other modules).
    pub(crate) fn local(signer: &SoftwareKey, e: &Expect, epoch: u64) -> Vec<u8> {
        let ids = |v: &[Id]| Value::Array(v.iter().map(|i| Value::Bytes(i.to_vec())).collect());
        let record = encode(&Value::Map(vec![
            (1, Value::Text(LOCAL.into())),
            (2, Value::Bytes(e.group.to_vec())),
            (3, Value::Bytes(e.message.to_vec())),
            (4, Value::Bytes(e.content.to_vec())),
            (5, ids(&e.readers)),
            (6, ids(&e.bots)),
            (7, Value::Uint(epoch)),
            (8, Value::Uint(1)),
        ]));
        SignedEnvelope::sign(record, signer).encode()
    }

    fn expect() -> Expect {
        Expect {
            group: [1; 16],
            message: [2; 16],
            content: [3; 32],
            readers: vec![[4; 16], [5; 16]],
            bots: vec![[6; 16]],
            epoch: Some(7),
        }
    }

    fn genesis(keepers: Option<Keepers>, writer: [u8; 32]) -> spaces_client::GenesisStatus {
        spaces_client::GenesisStatus {
            record: GenesisRecord {
                group: [1; 16],
                owner_device: key(20).public_key(),
                owner_stay: [4; 16],
                writer,
                created_at: 1,
                keepers,
            },
            owner_changed: false,
        }
    }

    #[test]
    fn the_genesis_decides_the_authority() {
        let server = key(30).public_key();
        let local = genesis(None, server.fingerprint());
        assert_eq!(
            Authority::of(Some(&local), [1; 16], &server),
            Authority::Local(server)
        );
        let keepers = Keepers {
            keeper: key(31).public_key(),
            witness: key(32).public_key(),
        };
        let named = genesis(Some(keepers), server.fingerprint());
        assert_eq!(
            Authority::of(Some(&named), [1; 16], &server),
            Authority::Keeper(keepers.keeper)
        );
        // Missing, another Group's, fenced, or written by another server.
        assert_eq!(Authority::of(None, [1; 16], &server), Authority::Unknown);
        assert_eq!(
            Authority::of(Some(&local), [9; 16], &server),
            Authority::Unknown
        );
        let mut fenced = local.clone();
        fenced.owner_changed = true;
        assert_eq!(
            Authority::of(Some(&fenced), [1; 16], &server),
            Authority::Unknown
        );
        let other = key(33).public_key();
        assert_eq!(
            Authority::of(Some(&local), [1; 16], &other),
            Authority::Unknown
        );
    }

    #[test]
    fn a_local_receipt_confirms_only_in_a_local_group_from_its_writer() {
        let server = key(30);
        let e = expect();
        let raw = local(&server, &e, 7);
        let local_mode = Authority::Local(server.public_key());
        assert!(confirms(&local_mode, &raw, &e));
        // In a Group that names keepers: refused.
        assert!(!confirms(&Authority::Keeper(server.public_key()), &raw, &e));
        // Signed by anyone but the genesis writer: refused.
        assert!(!confirms(&local_mode, &local(&key(31), &e, 7), &e));
        // Another epoch, reader set, bot set, message or content: refused.
        assert!(!confirms(&local_mode, &local(&server, &e, 8), &e));
        for change in [
            |e: &mut Expect| e.readers = vec![[4; 16]],
            |e: &mut Expect| e.bots = vec![],
            |e: &mut Expect| e.message = [9; 16],
            |e: &mut Expect| e.content = [9; 32],
        ] {
            let mut other = e.clone();
            change(&mut other);
            assert!(!confirms(&local_mode, &raw, &other));
        }
        // Nothing verified: nothing counts.
        assert!(!confirms(&Authority::Unknown, &raw, &e));
        // An unknown kind or garbage.
        assert!(!confirms(&local_mode, b"not a receipt", &e));
    }

    #[test]
    fn a_keeper_receipt_never_counts_in_a_local_group() {
        let e = expect();
        let raw = KeeperReceipt {
            group: e.group,
            message: e.message,
            content: e.content,
            readers: vec![[4; 16]],
            head: [0; 32],
            generation: 1,
            position: 1,
            signature: vec![0; 64],
        }
        .encode();
        assert!(!confirms(&Authority::Local(key(30).public_key()), &raw, &e));
    }
}
