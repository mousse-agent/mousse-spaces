//! `group.genesis`: a new Group's signed first log entry, and the access
//! state the private gate may start from (Groups stage 4).
//!
//! The record is checked here against the caller's device key and this
//! server's signing key, then stored; the store applies the rest (a Group
//! this build created, its creating owner device, once). [`access_state`] is
//! the only way the gate gets a genesis from the store, and it gives none for
//! a Group without a record (every Group created before this build) or whose
//! owner changed since: those stay off.

// The gate's installer reads access_state; it lands separately.
#![cfg_attr(not(test), allow(dead_code))]

use groups_log::fold::AccessState;
use spaces_core::wire::{self, genesis, genesis::GenesisRecord};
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

/// The access state a stored genesis describes, or `None` when there is no
/// usable one: no record, a record that no longer checks out, or an owner
/// or owner device that changed since it was signed.
fn state(group: Id, stored: Option<StoredGenesis>) -> Option<AccessState> {
    let stored = stored.filter(|s| s.owner_unchanged)?;
    let record = GenesisRecord::verify_stored(&stored.signed).ok()?;
    (record.group == group).then(|| {
        AccessState::genesis(
            group,
            &record.owner_device,
            record.owner_stay,
            record.writer,
        )
    })
}

/// The genesis access state of `group` on a standalone server, for the
/// private gate (`PrivateGate::configure`). `None` keeps the gate off.
pub(crate) fn access_state(store: &Service, group: Id) -> Option<AccessState> {
    state(group, store.genesis(group).ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use spaces_store::SoftwareKey;

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    fn signed(owner: &SoftwareKey, group: Id) -> (GenesisRecord, Vec<u8>) {
        let record = GenesisRecord {
            group,
            owner_device: owner.public_key(),
            owner_stay: [2; 16],
            writer: key(9).public_key().fingerprint(),
            created_at: 1,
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
}
