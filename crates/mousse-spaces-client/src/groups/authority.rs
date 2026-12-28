//! Which receipt confirms an effect in a Group, and checking one (owner
//! directive: Groups work on one server, with no keeper or witness).
//!
//! The verified genesis decides, as its owner signed it
//! (`GenesisRecord::authority`), never the server's answer:
//! - `Keepers`: only a keeper receipt counts, checked against the keeper
//!   key the owner signed into it, exactly as before;
//! - `Local`: only a local receipt counts (`wire::local::LocalReceipt`),
//!   signed by the server the genesis names as writer, which must also be
//!   the server this session pinned, binding the Group, the entry or
//!   message, its content hash, the exact readers and bots and the epoch;
//! - `Unspecified`, a missing or fenced genesis, another Group's: nothing
//!   counts (`cannot_check`).
//!
//! A local receipt where keepers are named, a keeper receipt in a local
//! Group, an unknown kind or a wrong signer is refused.
use groups_log::keeper::{SendIntent, SendReceipt};
use mousse_net_core::{
    cbor::Fields,
    identity::{PublicKey, RawSignature},
    relay_hosted::records::SignedEnvelope,
};
use spaces_core::{
    wire::{
        genesis::Authority as Signed,
        local::{LocalReceipt, KIND},
        owner::KeeperReceipt,
        Hash,
    },
    Id,
};

/// Whether the Group's owner is one its verified genesis allows: the
/// creating owner, or, under local authority only, a later owner whose term
/// the server reports in the same `group.info` answer (field 7, above 0).
/// Keeper Groups and changes without a reported term stay fenced.
pub(crate) fn owner_verified(g: &spaces_client::GenesisStatus) -> bool {
    !g.owner_changed
        || (matches!(g.record.authority(), Signed::Local) && g.owner_term.is_some_and(|t| t > 0))
}

/// Who confirms effects in one Group, from its verified genesis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Authority {
    /// The genesis names keepers: the keeper's key.
    Keeper(PublicKey),
    /// Local authority: the genesis writer, by its key's fingerprint.
    Local([u8; 32]),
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
        if !owner_verified(g) || g.record.group != group {
            return Self::Unknown;
        }
        match g.record.authority() {
            Signed::Keepers(k) => Self::Keeper(k.keeper),
            // The writer must be the server this session talks to.
            Signed::Local if g.record.writer == server.fingerprint() => {
                Self::Local(g.record.writer)
            }
            Signed::Local | Signed::Unspecified => Self::Unknown,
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
    /// Sorted bot IDs (local receipts only; a keeper send names none);
    /// empty for an owner confirmation.
    pub bots: Vec<Id>,
    /// The conversation epoch; 0 for an owner confirmation.
    pub epoch: u64,
}

/// Whether `raw` confirms `expect` under `authority`.
pub(crate) fn confirms(authority: &Authority, raw: &[u8], expect: &Expect) -> bool {
    match authority {
        Authority::Unknown => false,
        Authority::Keeper(key) => {
            // Never a local receipt where keepers are named.
            !local_kind(raw) && keeper(key, raw, expect)
        }
        Authority::Local(writer) => {
            // A keeper receipt never appears in a local Group.
            KeeperReceipt::decode(raw).is_err()
                && LocalReceipt::open(raw, writer).is_ok_and(|r| binds(&r, expect))
        }
    }
}

/// Shaped as a local receipt, whoever signed it.
fn local_kind(raw: &[u8]) -> bool {
    SignedEnvelope::decode(raw)
        .ok()
        .and_then(|env| Fields::decode(&env.record).ok())
        .and_then(|mut f| f.text(1).ok())
        .is_some_and(|kind| kind == KIND)
}

fn binds(r: &LocalReceipt, e: &Expect) -> bool {
    r.group == e.group
        && r.message == e.message
        && r.content == e.content
        && r.readers == e.readers
        && r.bots == e.bots
        && r.epoch == e.epoch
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use mousse_net_core::identity::SoftwareKey;
    use spaces_core::wire::genesis::{GenesisRecord, Keepers};

    pub(crate) fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    /// A local receipt for `e` at `epoch`, signed by `signer` as its writer.
    pub(crate) fn local(signer: &SoftwareKey, e: &Expect, epoch: u64) -> Vec<u8> {
        LocalReceipt {
            group: e.group,
            message: e.message,
            content: e.content,
            readers: e.readers.clone(),
            bots: e.bots.clone(),
            epoch,
            revision: 1,
            writer: signer.public_key(),
        }
        .sign(signer)
        .unwrap()
    }

    fn expect() -> Expect {
        Expect {
            group: [1; 16],
            message: [2; 16],
            content: [3; 32],
            readers: vec![[4; 16], [5; 16]],
            bots: vec![[6; 16]],
            epoch: 7,
        }
    }

    fn genesis(
        keepers: Option<Keepers>,
        local: bool,
        writer: [u8; 32],
    ) -> spaces_client::GenesisStatus {
        spaces_client::GenesisStatus {
            record: GenesisRecord {
                group: [1; 16],
                owner_device: key(20).public_key(),
                owner_stay: [4; 16],
                writer,
                created_at: 1,
                keepers,
                local,
            },
            owner_changed: false,
            owner_term: Some(0),
        }
    }

    #[test]
    fn the_signed_genesis_decides_the_authority() {
        let server = key(30).public_key();
        let w = server.fingerprint();
        let local = genesis(None, true, w);
        assert_eq!(
            Authority::of(Some(&local), [1; 16], &server),
            Authority::Local(w)
        );
        let keepers = Keepers {
            keeper: key(31).public_key(),
            witness: key(32).public_key(),
        };
        let named = genesis(Some(keepers), false, w);
        assert_eq!(
            Authority::of(Some(&named), [1; 16], &server),
            Authority::Keeper(keepers.keeper)
        );
        // Unspecified (neither, or both), missing, another Group's, fenced,
        // or a writer that is not this session's server.
        for g in [genesis(None, false, w), genesis(Some(keepers), true, w)] {
            assert_eq!(
                Authority::of(Some(&g), [1; 16], &server),
                Authority::Unknown
            );
        }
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
    fn a_verified_owner_change_keeps_local_authority_and_nothing_else_does() {
        let server = key(30).public_key();
        let w = server.fingerprint();
        // Handed over: the server reports the new owner's term.
        let mut handed = genesis(None, true, w);
        handed.owner_changed = true;
        handed.owner_term = Some(7);
        assert!(owner_verified(&handed));
        assert_eq!(
            Authority::of(Some(&handed), [1; 16], &server),
            Authority::Local(w)
        );
        // A change with no reported term, or term 0: not verifiable.
        for term in [None, Some(0)] {
            let mut g = handed.clone();
            g.owner_term = term;
            assert!(!owner_verified(&g));
            assert_eq!(
                Authority::of(Some(&g), [1; 16], &server),
                Authority::Unknown
            );
        }
        // Keeper Groups stay fenced on any owner change.
        let keepers = Keepers {
            keeper: key(31).public_key(),
            witness: key(32).public_key(),
        };
        let mut kept = genesis(Some(keepers), false, w);
        kept.owner_changed = true;
        kept.owner_term = Some(7);
        assert!(!owner_verified(&kept));
        assert_eq!(
            Authority::of(Some(&kept), [1; 16], &server),
            Authority::Unknown
        );
        // No change: verified whatever the term says.
        assert!(owner_verified(&genesis(None, true, w)));
    }

    #[test]
    fn a_local_receipt_confirms_only_in_a_local_group_from_its_writer() {
        let server = key(30);
        let e = expect();
        let raw = local(&server, &e, 7);
        let local_mode = Authority::Local(server.public_key().fingerprint());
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
        assert!(!confirms(&Authority::Unknown, &raw, &e));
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
        let local_mode = Authority::Local(key(30).public_key().fingerprint());
        assert!(!confirms(&local_mode, &raw, &e));
    }
}
