//! The account checks of `mousse-net-core`, as the server runs them.
use super::{AccountVerifier, Endpoint, Last, ListEvidence, ListRefusal};
use crate::Id;
use mousse_net_core::{
    account::{
        fresh::verify_fresh, verify_list_for_account, AccountId, EndpointId, KeyPin,
        Last as NetLast, ListError, Order,
    },
    groups_device::{verify_groups_device, SignedGroupsDevice},
    time::UnixTime,
};
use spaces_core::PublicKey;

/// How far ahead of this server's clock Plus's `issued_at` may lie, in
/// seconds: the same 30 seconds a Space pass allows.
pub const SKEW_SECS: u64 = 30;

/// Store times are Unix ms; Net's are seconds.
fn secs(ms: u64) -> UnixTime {
    UnixTime(ms / 1000)
}

fn ms(t: UnixTime) -> u64 {
    t.0.saturating_mul(1000)
}

fn pin(chain: &[Vec<u8>]) -> Option<KeyPin> {
    KeyPin::first_use(chain).ok()
}

/// The server's account checks: `mousse-net-core` at the pinned revision.
pub struct NetVerifier;

impl AccountVerifier for NetVerifier {
    /// Not yet: the server echoes `account-devices` only once account lists
    /// of any size reach it after the login (mousse-spaces#197).
    fn available(&self) -> bool {
        false
    }

    fn binding_account(&self, binding: &[u8]) -> Option<[u8; 16]> {
        SignedGroupsDevice::decode(binding)
            .ok()
            .map(|b| b.binding().account.0)
    }

    fn chain(&self, pinned: Option<&[Vec<u8>]>, presented: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
        match pinned {
            None => {
                pin(presented)?;
                Some(presented.to_vec())
            }
            Some(pinned) => {
                pin(pinned)?.advance(presented).ok()?;
                Some(if presented.len() > pinned.len() {
                    presented.to_vec()
                } else {
                    pinned.to_vec()
                })
            }
        }
    }

    fn list_for_account(
        &self,
        list: &[u8],
        chain: &[Vec<u8>],
        account: [u8; 16],
        last: Option<&Last>,
        now: u64,
    ) -> std::result::Result<ListEvidence, ListRefusal> {
        let pin = pin(chain).ok_or(ListRefusal::Invalid)?;
        let last = last.map(|l| NetLast {
            order: Order {
                epoch: l.epoch,
                sequence: l.sequence,
            },
            members_digest: l.members_digest,
            not_after: secs(l.not_after),
        });
        let verified = verify_list_for_account(
            list,
            &pin,
            AccountId(account),
            last.as_ref(),
            secs(now),
            SKEW_SECS,
        )
        .map_err(|e| match e {
            ListError::Stale => ListRefusal::Stale,
            ListError::Inconsistent => ListRefusal::Inconsistent,
            _ => ListRefusal::Invalid,
        })?;
        Ok(ListEvidence {
            account,
            epoch: verified.order.epoch,
            sequence: verified.order.sequence,
            members_digest: verified.members_digest,
            not_after: ms(verified.not_after),
            endpoints: verified
                .members
                .iter()
                .map(|m| {
                    let s = m.member.statement();
                    (s.endpoint.0, s.kind.code())
                })
                .collect(),
        })
    }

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
        let pin = pin(chain)?;
        let verified =
            verify_list_for_account(list, &pin, AccountId(account), None, secs(now), SKEW_SECS)
                .ok()?;
        verify_groups_device(binding, &verified, &group, &device)
            .ok()
            .map(|b| b.endpoint.0)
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
        let pin = pin(chain)?;
        verify_fresh(
            proof,
            list,
            challenge,
            &pin,
            EndpointId(endpoint),
            secs(now),
            SKEW_SECS,
        )
        .ok()
        .map(ms)
    }
}

/// Net's `spec/vectors/groups.json`, through the real path.
#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::{
        account::{key_id, KeyLink},
        groups_device::GroupsDevice,
        groups_slots::TicketSeed,
        identity::{IdentitySigner, SoftwareKey},
    };
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../../../../../mousse-net/spec/vectors/groups.json"
        ))
        .unwrap()
    }

    fn hex<const N: usize>(v: &Value) -> [u8; N] {
        hex::decode(v.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn bytes(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().unwrap()).unwrap()
    }

    /// Ticket ids and secrets from Net's seed derivation, and the hash the
    /// server keeps of each secret.
    #[test]
    fn ticket_vectors_derive_and_hash() {
        let hashes = [
            "da46af234bd3ad7a0a98e6e51cd12655549711ce8ab2b918ce86076f2367d0a5",
            "f52067ec0675015af4f204125684d86c86c8eda0bb74e34d70a348df35aae200",
            "37930e8361fb757046b60366b6b32f9268d1e1c556618a70e70b688a15fbc93a",
        ];
        let tickets = vectors()["tickets"].as_array().unwrap().clone();
        assert_eq!(tickets.len(), hashes.len());
        for (t, hash) in tickets.iter().zip(hashes) {
            let seed = TicketSeed::from_bytes(hex(&t["seed"]));
            let (group, member) = (hex::<16>(&t["group"]), hex::<16>(&t["member"]));
            assert_eq!(seed.ticket_id(&group, &member), hex::<16>(&t["id"]));
            let secret = seed.ticket_secret(&group, &member);
            assert_eq!(*secret, hex::<32>(&t["secret"]));
            assert_eq!(
                hex::encode(spaces_core::wire::account::ticket_hash(&*secret)),
                hash
            );
        }
    }

    /// The vector's signing key as a one-link chain, issued just before the
    /// vector's list.
    fn chain(v: &Value) -> Vec<Vec<u8>> {
        let key = SoftwareKey::from_secret_bytes(&hex(&v["signingSecretKey"])).unwrap();
        let public = key.public_key();
        assert_eq!(public.as_bytes(), bytes(&v["signingPublicKey"]).as_slice());
        assert_eq!(key_id(&public).to_vec(), bytes(&v["keyId"]));
        let issued = UnixTime(v["issuedAt"].as_u64().unwrap() - 1_000);
        vec![KeyLink {
            signer: key_id(&public),
            generation: 1,
            key: public,
            issued_at: issued,
            previous_until: issued,
        }
        .sign(&key)]
    }

    /// Plus's `mousse-plus-fresh-v1` vector verifies through the server's
    /// path, and nothing else does.
    #[test]
    fn the_fresh_vector_verifies_and_nothing_else() {
        let v = vectors()["plusFresh"].clone();
        let chain = chain(&v);
        let net = NetVerifier;
        let (envelope, list) = (bytes(&v["envelope"]), bytes(&v["listEnvelope"]));
        let challenge = hex::<32>(&v["challenge"]);
        let endpoint = hex::<16>(&v["endpoint"]);
        let now = v["issuedAt"].as_u64().unwrap() * 1000;
        assert_eq!(
            net.fresh(&envelope, &list, &challenge, &chain, endpoint, now),
            Some(now)
        );
        assert_eq!(
            net.fresh(&envelope, &list, &[0; 32], &chain, endpoint, now),
            None
        );
        assert_eq!(
            net.fresh(&envelope, &list, &challenge, &chain, [0; 16], now),
            None
        );
        assert_eq!(
            net.fresh(
                &envelope,
                b"another list",
                &challenge,
                &chain,
                endpoint,
                now
            ),
            None
        );
        // Issued more than the skew after this clock.
        let early = now - (SKEW_SECS + 1) * 1000;
        assert_eq!(
            net.fresh(&envelope, &list, &challenge, &chain, endpoint, early),
            None
        );
    }

    /// The vector's list verifies for its account, with Net's order rule
    /// through the stored checkpoint; another account is refused.
    #[test]
    fn the_vector_list_verifies_for_its_account_only() {
        let v = vectors()["plusFresh"].clone();
        let chain = chain(&v);
        let net = NetVerifier;
        let list = bytes(&v["listEnvelope"]);
        let account = hex::<16>(&v["account"]);
        let now = v["issuedAt"].as_u64().unwrap() * 1000;
        let evidence = net
            .list_for_account(&list, &chain, account, None, now)
            .unwrap();
        assert_eq!((evidence.epoch, evidence.sequence), (1, 7));
        assert!(evidence.endpoints.is_empty());
        assert_eq!(
            net.list_for_account(&list, &chain, [0; 16], None, now),
            Err(ListRefusal::Invalid)
        );
        let newer = Last {
            epoch: 1,
            sequence: 8,
            ..evidence.last()
        };
        assert_eq!(
            net.list_for_account(&list, &chain, account, Some(&newer), now),
            Err(ListRefusal::Stale)
        );
        assert!(net
            .list_for_account(&list, &chain, account, Some(&evidence.last()), now)
            .is_ok());
        // A list the list does not name gives no binding.
        let k = SoftwareKey::from_secret_bytes(&[5; 32]).unwrap();
        let signed = SignedGroupsDevice::sign(
            GroupsDevice {
                account: AccountId(account),
                endpoint: EndpointId([0x0e; 16]),
                identity: IdentitySigner::public_key(&k),
                device_key: k.public_key(),
                group: [1; 16],
            },
            &k,
        )
        .unwrap();
        assert_eq!(net.binding_account(signed.envelope()), Some(account));
        assert_eq!(
            net.groups_device(
                signed.envelope(),
                &list,
                &chain,
                account,
                now,
                [1; 16],
                k.public_key()
            ),
            None
        );
    }

    /// A new chain (another generation-1 key) is `key_changed`: refused.
    #[test]
    fn a_new_chain_is_refused() {
        let v = vectors()["plusFresh"].clone();
        let chain = chain(&v);
        let other = SoftwareKey::from_secret_bytes(&[9; 32]).unwrap();
        let public = other.public_key();
        let foreign = vec![KeyLink {
            signer: key_id(&public),
            generation: 1,
            key: public,
            issued_at: UnixTime(1),
            previous_until: UnixTime(1),
        }
        .sign(&other)];
        assert!(NetVerifier.chain(Some(&chain), &foreign).is_none());
        assert_eq!(NetVerifier.chain(Some(&chain), &chain), Some(chain.clone()));
        assert_eq!(NetVerifier.chain(None, &chain), Some(chain));
        assert!(!NetVerifier.available());
    }

    /// Net's positive vector: a Plus-signed list naming one computer and
    /// that computer's binding verify through the server's path, in order
    /// (`verify_list_for_account`, then `verify_groups_device`). Signatures
    /// are randomized, so they are verified, never compared.
    #[test]
    fn the_groups_device_vector_is_accepted() {
        let v = vectors()["groupsDevice"].clone();
        let chain: Vec<Vec<u8>> = v["chain"].as_array().unwrap().iter().map(bytes).collect();
        let net = NetVerifier;
        let list = bytes(&v["listEnvelope"]);
        let binding = bytes(&v["bindingEnvelope"]);
        let account = hex::<16>(&v["account"]);
        let endpoint = hex::<16>(&v["endpoint"]);
        let group = hex::<16>(&v["group"]);
        let device = PublicKey::from_sec1(&bytes(&v["deviceKey"])).unwrap();
        let now = v["now"].as_u64().unwrap() * 1000;
        assert_eq!(net.chain(None, &chain), Some(chain.clone()));
        assert_eq!(net.binding_account(&binding), Some(account));
        let evidence = net
            .list_for_account(&list, &chain, account, None, now)
            .unwrap();
        assert!(evidence
            .endpoints
            .iter()
            .any(|(e, kind)| *e == endpoint && *kind == crate::COMPUTER));
        assert_eq!(
            net.groups_device(&binding, &list, &chain, account, now, group, device),
            Some(endpoint)
        );
        // Another Group, another device key or another account: refused.
        assert_eq!(
            net.groups_device(&binding, &list, &chain, account, now, [0; 16], device),
            None
        );
        let other = SoftwareKey::from_secret_bytes(&[8; 32])
            .unwrap()
            .public_key();
        assert_eq!(
            net.groups_device(&binding, &list, &chain, account, now, group, other),
            None
        );
        assert_eq!(
            net.groups_device(&binding, &list, &chain, [0; 16], now, group, device),
            None
        );
    }
}
