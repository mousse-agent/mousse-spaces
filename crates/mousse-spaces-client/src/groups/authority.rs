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

/// Whether the Group is still in its original owner term, by everything the
/// server sent: not flagged changed, owner term 0 (or not sent, from an
/// older server) and no transfer recorded. A return to the founder is not
/// the original term.
pub(crate) fn original_term(g: &spaces_client::GenesisStatus) -> bool {
    !g.owner_changed && g.owner_term.unwrap_or(0) == 0 && g.transfers.is_empty()
}

/// Whether the Group's owner is one its verified genesis allows: in the
/// original term, the creating owner; in any later term (a return to the
/// founder included), under signed Local authority only, an owner reached
/// through the store's authenticated transfers ([`transferred`]). A term
/// alone, a flag alone or a broken chain is not enough; Keeper Groups stay
/// fenced after any transfer (spec/local-owner-transfer.md in mousse-spaces).
pub(crate) fn owner_verified(g: &spaces_client::GenesisStatus) -> bool {
    original_term(g) || (matches!(g.record.authority(), Signed::Local) && transferred(g))
}

/// The Group's owner by its verified genesis: the creating owner in the
/// original term; after a verified transfer ([`owner_verified`]), the
/// active owner the chain reaches. `None` when neither holds. Callers still
/// check their own directory names the same owner.
pub(crate) fn active_owner(g: &spaces_client::GenesisStatus) -> Option<Id> {
    if original_term(g) {
        Some(g.record.owner_stay)
    } else if owner_verified(g) {
        g.owner
    } else {
        None
    }
}

/// Whether the transfers in the same `group.info` answer carry ownership
/// from the owner the genesis names to the active owner the server names:
/// one unbroken chain, revisions rising, each with the successor's
/// acceptance for this Group, its op and the revision before it, signed by
/// the device it names; the last at exactly the owner term (field 7).
pub(crate) fn transferred(g: &spaces_client::GenesisStatus) -> bool {
    let (Some(term), Some(owner), Some(last)) = (g.owner_term, g.owner, g.transfers.last()) else {
        return false;
    };
    if term == 0 || last.revision != term {
        return false;
    }
    let (mut holder, mut at) = (g.record.owner_stay, 0);
    for t in &g.transfers {
        if t.previous != holder || t.revision <= at {
            return false;
        }
        let accepted = PublicKey::from_sec1(&t.accepting_device)
            .ok()
            .and_then(|k| spaces_core::wire::Acceptance::verify(&t.acceptance, k).ok())
            .is_some_and(|a| {
                a.group == g.record.group
                    && a.op == t.op
                    && a.successor == t.successor
                    && a.revision.checked_add(1) == Some(t.revision)
            });
        if !accepted {
            return false;
        }
        (holder, at) = (t.successor, t.revision);
    }
    holder == owner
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
            transfers: Vec::new(),
            owner: Some([4; 16]),
        }
    }

    /// The Group handed from [4] to [5] at revision 7, as the store records
    /// it: [5]'s device (key 40) signed the acceptance for revision 6.
    pub(crate) fn handed(mut g: spaces_client::GenesisStatus) -> spaces_client::GenesisStatus {
        let op = [9; 16];
        let acceptance = spaces_core::wire::Acceptance {
            group: g.record.group,
            op,
            successor: [5; 16],
            revision: 6,
            expires: 1_000,
        }
        .signed(&key(40));
        g.owner_changed = true;
        g.owner_term = Some(7);
        g.owner = Some([5; 16]);
        g.transfers = vec![spaces_client::OwnerTransfer {
            revision: 7,
            op,
            previous: g.record.owner_stay,
            successor: [5; 16],
            acceptance,
            accepting_device: key(40).public_key().as_bytes().to_vec(),
        }];
        g
    }

    /// Handed to [5] at 7, then back to the founder [4] at 9, accepted by
    /// the founder's device (key 41) for revision 8.
    fn returned(g: spaces_client::GenesisStatus) -> spaces_client::GenesisStatus {
        let mut g = handed(g);
        let op = [10; 16];
        let acceptance = spaces_core::wire::Acceptance {
            group: g.record.group,
            op,
            successor: [4; 16],
            revision: 8,
            expires: 1_000,
        }
        .signed(&key(41));
        g.owner_term = Some(9);
        g.owner = Some([4; 16]);
        g.transfers.push(spaces_client::OwnerTransfer {
            revision: 9,
            op,
            previous: [5; 16],
            successor: [4; 16],
            acceptance,
            accepting_device: key(41).public_key().as_bytes().to_vec(),
        });
        g
    }

    #[test]
    fn the_active_owner_is_the_founder_then_whoever_the_chain_reaches() {
        let w = key(30).public_key().fingerprint();
        let local = genesis(None, true, w);
        assert_eq!(active_owner(&local), Some([4; 16]));
        // Handed to [5]: the active owner is [5], never the genesis owner.
        assert_eq!(active_owner(&handed(local.clone())), Some([5; 16]));
        // Back to the founder through the whole chain.
        assert_eq!(active_owner(&returned(local.clone())), Some([4; 16]));
        // A broken chain, a term with no transfer, or a Keeper Group after a
        // transfer: no owner.
        let mut broken = handed(local.clone());
        broken.transfers[0].previous = [7; 16];
        assert_eq!(active_owner(&broken), None);
        let mut bare = local.clone();
        bare.owner_term = Some(3);
        bare.owner = Some([5; 16]);
        assert_eq!(active_owner(&bare), None);
        let keepers = Keepers {
            keeper: key(31).public_key(),
            witness: key(32).public_key(),
        };
        let keeper = genesis(Some(keepers), false, w);
        assert_eq!(active_owner(&handed(keeper)), None);
    }

    #[test]
    fn a_return_to_the_founder_needs_the_whole_chain() {
        let server = key(30).public_key();
        let w = server.fingerprint();
        let back = returned(genesis(None, true, w));
        assert!(!original_term(&back));
        assert!(owner_verified(&back));
        assert_eq!(
            Authority::of(Some(&back), [1; 16], &server),
            Authority::Local(w)
        );
        // A server that says "unchanged" for a return proves nothing: the
        // term and the transfers still need the chain.
        let mut flagless = back.clone();
        flagless.owner_changed = false;
        assert!(!original_term(&flagless) && owner_verified(&flagless));
        // Incomplete history: the first transfer missing.
        let mut gap = back.clone();
        gap.transfers.remove(0);
        assert!(!owner_verified(&gap));
        gap.owner_changed = false;
        assert!(!owner_verified(&gap));
        // A later term with no transfer at all, flag or not.
        let mut bare = genesis(None, true, w);
        bare.owner_term = Some(9);
        assert!(!original_term(&bare) && !owner_verified(&bare));
        // A Keeper Group's return stays fenced.
        let keepers = Keepers {
            keeper: key(31).public_key(),
            witness: key(32).public_key(),
        };
        let mut kept = returned(genesis(Some(keepers), false, w));
        assert!(!owner_verified(&kept));
        kept.owner_changed = false;
        assert!(!owner_verified(&kept));
        assert_eq!(
            Authority::of(Some(&kept), [1; 16], &server),
            Authority::Unknown
        );
        // The original term, as before.
        assert!(original_term(&genesis(None, true, w)));
    }

    #[test]
    fn the_founder_device_before_and_after_a_transfer() {
        let server = key(30).public_key();
        let w = server.fingerprint();
        // (i) Term 0, the founder's device revoked: the server reports the
        // record changed, with no transfer. Fenced, as D8.
        let mut revoked = genesis(None, true, w);
        revoked.owner_changed = true;
        revoked.owner_term = Some(0);
        assert!(!original_term(&revoked) && !owner_verified(&revoked));
        assert_eq!(
            Authority::of(Some(&revoked), [1; 16], &server),
            Authority::Unknown
        );
        // (ii) After A→B: the chain carries authority; the founder's device
        // plays no part (none of it is in what's checked).
        let after = handed(genesis(None, true, w));
        assert!(owner_verified(&after));
        // A return to the founder accepted by the founder's other, active
        // device (key 41): Local through the whole chain.
        let back = returned(genesis(None, true, w));
        assert!(owner_verified(&back));
        // The same return claimed for the founder's creating device but
        // signed by another key: no authority.
        let mut forged = back.clone();
        forged.transfers[1].accepting_device = key(20).public_key().as_bytes().to_vec();
        assert!(!owner_verified(&forged));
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
        // Handed over through the store's authenticated transfer.
        let ok = handed(genesis(None, true, w));
        assert!(owner_verified(&ok));
        assert_eq!(
            Authority::of(Some(&ok), [1; 16], &server),
            Authority::Local(w)
        );
        // A numeric term alone, or the changed flag alone: not enough.
        let mut term_only = genesis(None, true, w);
        term_only.owner_changed = true;
        term_only.owner_term = Some(7);
        assert!(!owner_verified(&term_only));
        let broken = |f: fn(&mut spaces_client::GenesisStatus)| {
            let mut g = ok.clone();
            f(&mut g);
            owner_verified(&g)
        };
        // A term the last transfer isn't at, or none.
        assert!(!broken(|g| g.owner_term = Some(8)));
        assert!(!broken(|g| g.owner_term = None));
        // Another active owner than the chain reaches, or none named.
        assert!(!broken(|g| g.owner = Some([6; 16])));
        assert!(!broken(|g| g.owner = None));
        // A chain that doesn't start at the genesis owner.
        assert!(!broken(|g| g.transfers[0].previous = [3; 16]));
        // An acceptance by another device, for another op or Group.
        assert!(!broken(
            |g| g.transfers[0].accepting_device = key(41).public_key().as_bytes().to_vec()
        ));
        assert!(!broken(|g| g.transfers[0].op = [8; 16]));
        assert!(!broken(|g| g.record.group = [2; 16]));
        // Keeper Groups stay fenced, chain or not.
        let keepers = Keepers {
            keeper: key(31).public_key(),
            witness: key(32).public_key(),
        };
        let kept = handed(genesis(Some(keepers), false, w));
        assert!(!owner_verified(&kept));
        assert_eq!(
            Authority::of(Some(&kept), [1; 16], &server),
            Authority::Unknown
        );
        // No change: verified.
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
