//! `group.genesis`: a Group's signed first log entry, made at creation, and
//! the access state the private gate may start from (Groups stage 4).
//!
//! The record is checked here against the caller's device key and this
//! server's signing key, then stored; the store applies the rest (marked at
//! creation, its creating owner device, once). [`access_state`] is the only
//! way the gate gets a genesis from the store. A Group without a verified
//! authority (no record, or an owner change since) gets none, and its private
//! actions are denied under the same rules as every Group.

// The gate's installer reads access_state; it lands separately.
#![cfg_attr(not(test), allow(dead_code))]

use groups_log::fold::AccessState;
use groups_log::net::Genesis;
use spaces_core::wire::{self, genesis, genesis::GenesisRecord, genesis::Keepers};
use spaces_core::{Id, PublicKey};
use spaces_store::{RemoteSession, Service, StoredGenesis};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Check and store the caller's genesis. `device` is the key the caller
/// proved at login; `server` is this server's signing key, the log's first
/// writer. Replies with an empty `ok`.
pub(crate) fn submit(
    session: &RemoteSession<'_>,
    device: PublicKey,
    server: PublicKey,
    body: &[u8],
) -> Result<Vec<u8>> {
    let signed = genesis::target(body)?;
    let record = GenesisRecord::verify(&signed, device)?;
    wire::ensure(record.writer == server.fingerprint())?;
    session.submit_genesis(&signed)?;
    Ok(genesis::reply())
}

/// What the gate starts a Group from: its genesis access state, the genesis
/// the keeper opens its log from, and the keeper and witness the owner named.
/// All three come from the one verified record.
pub(crate) type Verified = (AccessState, Genesis, Keepers);

/// The [`Verified`] genesis of a stored record, or `None` when there is no
/// usable one: no record, a record that no longer checks out, an owner or
/// owner device that changed since it was signed, or a record that names no
/// keeper (an old one): without an owner-named keeper nobody can check the
/// keeper's receipts, so private conversations stay off.
fn verified(group: Id, stored: Option<StoredGenesis>) -> Option<Verified> {
    let stored = stored.filter(|s| s.owner_unchanged)?;
    let record = GenesisRecord::verify_stored(&stored.signed).ok()?;
    let keepers = record.keepers?;
    (record.group == group).then(|| {
        let genesis = Genesis {
            group,
            owner: record.owner_device,
            owner_stay: record.owner_stay,
            writer: record.writer,
        };
        let state = AccessState::genesis(group, &genesis.owner, genesis.owner_stay, genesis.writer);
        (state, genesis, keepers)
    })
}

fn state(group: Id, stored: Option<StoredGenesis>) -> Option<AccessState> {
    verified(group, stored).map(|(state, ..)| state)
}

/// [`gate_genesis`] from a stored genesis the server read itself: the
/// managed host's admin socket, which has no member session.
pub(crate) fn gate_genesis_stored(group: Id, stored: Option<StoredGenesis>) -> Option<Verified> {
    verified(group, stored)
}

/// The verified genesis of the session's Group, for its private gate, on a
/// standalone or a managed server alike: the same record and checks as
/// [`access_state`], read through the session instead of the service, so it
/// gives exactly the same state. `None` leaves the Group not_configured.
pub(crate) fn gate_genesis(session: &RemoteSession<'_>, group: Id) -> Option<Verified> {
    verified(group, session.genesis().ok()?)
}

/// The genesis access state of `group` on a standalone server, for the
/// private gate (`PrivateGate::configure`). `None` keeps the gate off.
#[allow(dead_code)] // kept for the keeper launch path and its tests
pub(crate) fn access_state(store: &Service, group: Id) -> Option<AccessState> {
    state(group, store.genesis(group).ok()?)
}

/// Whether `group` has a stored genesis whose owner or creating device
/// changed since it was signed. Fails closed: a store that can't answer
/// counts as changed. A Group without a record has no verified authority
/// ([`verified_authority`]), which denies private actions just the same.
#[allow(dead_code)] // kept for the keeper launch path and its tests
pub(crate) fn owner_changed(store: &Service, group: Id) -> bool {
    match store.genesis(group) {
        Ok(Some(stored)) => !stored.owner_unchanged,
        Ok(None) => false,
        Err(_) => true,
    }
}

/// Whether the session's Group has a verified authority: a verified record
/// for this Group is stored and its owner and creating device are unchanged.
pub(crate) fn verified_authority(session: &RemoteSession<'_>, group: Id) -> bool {
    matches!(session.genesis(), Ok(Some(stored)) if state(group, Some(stored.clone())).is_some())
}

/// The one check before any private method, read or write: the Group has a
/// [`verified_authority`] (an owner change fences it here, on every request) and its
/// gate, built from that genesis, releases to `reader` on `device` now. Private handlers
/// call this first and serve nothing otherwise; `private.list` then shows no
/// rows, and nothing falls back to the channel.
pub(crate) fn permit(
    session: &RemoteSession<'_>,
    group: Id,
    reader: Id,
    device: groups_log::DeviceId,
) -> std::result::Result<(), groups_log::Error> {
    if !verified_authority(session, group) {
        return Err(groups_log::Error::Unconfirmed);
    }
    crate::gate::private_allowed(group, reader, device)
}

/// `group.info` field 6, present only when a genesis is stored:
/// `bytes({1: signed record, 2: owner changed 0|1, 3?: transfers, 4?: active
/// owner})`. A client that doesn't read it ignores it; one that does denies
/// private work when it is absent or says changed, unless (signed Local
/// authority only) the transfers in key 3 carry ownership from the genesis
/// owner to the active owner in key 4, each with the successor's signed
/// acceptance, the last at the owner term (field 7):
/// spec/local-owner-transfer.md. Key 3 is
/// `[{1 revision, 2 op, 3 previous, 4 successor, 5 acceptance, 6 accepting
/// device (SEC1)}]`, oldest first.
pub(crate) fn info_field(session: &RemoteSession<'_>) -> Result<Option<(u64, wire::Value)>> {
    let Some(stored) = session.genesis()? else {
        return Ok(None);
    };
    let changed = u64::from(!stored.owner_unchanged);
    let mut fields = vec![
        (1, wire::bytes(&stored.signed)),
        (2, wire::Value::Uint(changed)),
    ];
    let (transfers, owner) = session.owner_transfers()?;
    if !transfers.is_empty() {
        let chain = transfers
            .iter()
            .map(|t| {
                wire::Value::Map(vec![
                    (1, wire::Value::Uint(t.revision)),
                    (2, wire::bytes(&t.op)),
                    (3, wire::bytes(&t.previous)),
                    (4, wire::bytes(&t.successor)),
                    (5, wire::bytes(&t.acceptance)),
                    (6, wire::bytes(&t.accepting_device)),
                ])
            })
            .collect();
        fields.push((3, wire::Value::Array(chain)));
    }
    if let Some(owner) = owner {
        fields.push((4, wire::bytes(&owner)));
    }
    Ok(Some((6, wire::bytes(&wire::pack(fields)))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use spaces_store::SoftwareKey;

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    fn keepers() -> Keepers {
        Keepers {
            keeper: key(10).public_key(),
            witness: key(11).public_key(),
        }
    }

    fn signed(owner: &SoftwareKey, group: Id) -> (GenesisRecord, Vec<u8>) {
        let record = GenesisRecord {
            group,
            owner_device: owner.public_key(),
            owner_stay: [2; 16],
            writer: key(9).public_key().fingerprint(),
            created_at: 1,
            keepers: Some(keepers()),
            local: false,
        };
        let raw = record.signed_with(owner).unwrap();
        (record, raw)
    }

    #[test]
    fn builds_the_genesis_state_from_a_current_record() {
        let owner = key(1);
        let (record, raw) = signed(&owner, [1; 16]);
        let stored = StoredGenesis {
            signed: raw,
            owner_unchanged: true,
        };
        assert_eq!(
            state([1; 16], Some(stored)),
            Some(AccessState::genesis(
                [1; 16],
                &owner.public_key(),
                record.owner_stay,
                record.writer
            ))
        );
    }

    #[test]
    fn the_gate_and_the_keeper_start_from_the_same_record() {
        let owner = key(1);
        let (record, raw) = signed(&owner, [1; 16]);
        let stored = StoredGenesis {
            signed: raw,
            owner_unchanged: true,
        };
        let (state, genesis, named) = verified([1; 16], Some(stored.clone())).unwrap();
        assert_eq!(Some(state), super::state([1; 16], Some(stored)));
        assert_eq!(named, keepers());
        assert_eq!(
            genesis,
            Genesis {
                group: [1; 16],
                owner: owner.public_key(),
                owner_stay: record.owner_stay,
                writer: record.writer,
            }
        );
    }

    #[test]
    fn no_record_an_owner_change_or_another_group_keeps_it_off() {
        let owner = key(1);
        let (_, raw) = signed(&owner, [1; 16]);
        assert_eq!(state([1; 16], None), None);
        let moved = StoredGenesis {
            signed: raw.clone(),
            owner_unchanged: false,
        };
        assert_eq!(state([1; 16], Some(moved)), None);
        let elsewhere = StoredGenesis {
            signed: raw.clone(),
            owner_unchanged: true,
        };
        assert_eq!(state([3; 16], Some(elsewhere)), None);
        let mut tampered = raw;
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        let tampered = StoredGenesis {
            signed: tampered,
            owner_unchanged: true,
        };
        assert_eq!(state([1; 16], Some(tampered)), None);
    }

    #[test]
    fn an_old_record_without_a_keeper_keeps_it_off() {
        let owner = key(1);
        let record = GenesisRecord {
            keepers: None,
            local: false,
            ..signed(&owner, [1; 16]).0
        };
        let stored = StoredGenesis {
            signed: record.signed_with(&owner).unwrap(),
            owner_unchanged: true,
        };
        // Still a valid record, but no authority for private conversations.
        assert!(GenesisRecord::verify_stored(&stored.signed).is_ok());
        assert_eq!(verified([1; 16], Some(stored.clone())), None);
        assert_eq!(gate_genesis_stored([1; 16], Some(stored)), None);
    }
}
