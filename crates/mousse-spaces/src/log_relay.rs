//! `log.since` and `log.head`: a Group's keeper-confirmed access log, for
//! its current members to fold and check themselves (Groups stage 4).
//!
//! The server only relays what the Group's keeper signed. It never alters,
//! filters, reorders or caches an answer, and never answers for the keeper:
//! a keeper that can't be asked is `unconfirmed`, never an empty log. A
//! member checks every receipt and head proof with the keeper key its
//! owner signed into the genesis (`group.info` field 6), not with anything
//! this server says.
//!
//! PENDING independent review (new wire format), all of it here:
//! - `log.since` request `{1: position}`: confirmed entries after
//!   `position`, at most [`PAGE`] per reply.
//! - `log.head` request `{1: nonce (32 bytes)}`: the keeper's head proof
//!   bound to the member's own nonce.
//! - Each `ok` reply body is the keeper's own answer, encoded exactly as the
//!   keeper protocol does (`groups_log::net::encode_answer`, `mousse.keeper.v0`,
//!   answer ID 0): `{0: 56, 1: 0, 2: [{1: entry, 2: receipt}..], 3: more 0|1}`
//!   for `log.since`, `{0: 53, 1: 0, 2: head proof}` for `log.head`. Members
//!   decode it with `groups_log::net::decode_answer`.
//!
//! Served only to an authenticated current member (an active membership on
//! a device not revoked, checked by the store on every request; bots have
//! no member view) of a Group with a verified, owner-named keeper whose gate
//! has that keeper configured, while the private gate is on.

use groups_log::keeper::Keeper;
use groups_log::net::{encode_answer, Answer};
use spaces_core::wire::{self, Fields};
use spaces_core::Id;
use spaces_store::RemoteSession;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The relay's frame kinds.
pub(crate) const KINDS: [&str; 2] = ["log.since", "log.head"];

/// Most confirmed entries in one reply: the keeper protocol's own page.
pub(crate) const PAGE: usize = groups_log::net::PAGE;

/// Room left in a frame for the reply's framing.
const REPLY_LIMIT: usize = wire::FRAME - 1024;

fn denied() -> Box<dyn std::error::Error + Send + Sync> {
    spaces_store::Error::from(spaces_core::Error::Denied).into()
}

fn unconfirmed() -> Box<dyn std::error::Error + Send + Sync> {
    spaces_store::Error::Unconfirmed.into()
}

/// Serve `kind` for the session's Group `group`. Runs on a blocking thread:
/// the keeper calls block.
pub(crate) fn handle(
    session: &RemoteSession<'_>,
    group: Id,
    kind: &str,
    body: &[u8],
) -> Result<Vec<u8>> {
    let member = session.view().ok().and_then(|v| v.people).map(|p| p.me);
    admit(
        crate::gate::enabled(),
        member,
        // Only after a member was found: a stranger learns nothing more.
        member.is_some() && crate::genesis::verified_authority(session, group),
    )?;
    // First use configures the Group's gate from its verified genesis, as a
    // first private request would; only an owner-named keeper is configured.
    crate::gate_config::ensure(session, group);
    crate::gate::with_keeper(group, |keeper| relay(keeper, kind, body))
        .unwrap_or_else(|| Err(denied()))
}

/// Who is served: only while the gate is on, only a current member, only
/// for a Group with a verified authority naming its keeper.
fn admit(enabled: bool, member: Option<Id>, authority: bool) -> Result<()> {
    if enabled && member.is_some() && authority {
        Ok(())
    } else {
        Err(denied())
    }
}

/// Ask `keeper` and pass its signed answer on unchanged.
fn relay(keeper: &dyn Keeper, kind: &str, body: &[u8]) -> Result<Vec<u8>> {
    let mut f = Fields::decode(body)?;
    match kind {
        "log.since" => {
            let position = f.uint(1)?;
            f.finish()?;
            let all = keeper.since(position).map_err(|_| unconfirmed())?;
            page(all)
        }
        "log.head" => {
            let nonce: [u8; 32] = f.fixed(1)?;
            f.finish()?;
            let proof = keeper.head(nonce).map_err(|_| unconfirmed())?;
            Ok(encode_answer(0, &Answer::Head(proof)))
        }
        _ => Err(wire::Invalid.into()),
    }
}

/// The first entries of `all` that fit one reply, at most [`PAGE`], in the
/// keeper's order, with `more` when any are left. A page only ever ends
/// early; nothing is skipped or changed. One entry too large alone is a
/// `limit`, never an empty page that says more.
fn page(all: Vec<(groups_log::entry::Entry, groups_log::keeper::Receipt)>) -> Result<Vec<u8>> {
    let mut n = all.len().min(PAGE);
    loop {
        let reply = encode_answer(
            0,
            &Answer::Entries {
                entries: all[..n].to_vec(),
                more: n < all.len(),
            },
        );
        if reply.len() <= REPLY_LIMIT {
            return Ok(reply);
        }
        if n <= 1 {
            return Err(spaces_store::Error::from(spaces_core::Error::Limit).into());
        }
        n /= 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use groups_log::entry::{Change, Entry};
    use groups_log::fold::AccessState;
    use groups_log::keeper::MemoryKeeper;
    use groups_log::net::decode_answer;
    use mousse_net_core::identity::SoftwareKey;

    const G: Id = [9; 16];

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    fn genesis() -> AccessState {
        AccessState::genesis(G, &key(1).public_key(), [1; 16], [60; 32])
    }

    /// A keeper (key 99) that confirmed `n` member changes by the owner.
    fn keeper(n: u8) -> MemoryKeeper {
        let mut k = MemoryKeeper::new(key(99), genesis());
        for op in 0..n {
            let change = Change::Member {
                stay: [op.wrapping_add(2); 16],
                present: true,
            };
            let entry = Entry::sign(&key(1), G, [op; 16], k.state().seen(), change);
            let generation = k.state().generation;
            k.append(&entry, generation).unwrap();
        }
        k
    }

    fn since(position: u64) -> Vec<u8> {
        wire::pack(vec![(1, wire::Value::Uint(position))])
    }

    #[test]
    fn since_passes_the_keepers_signed_entries_on_unchanged() {
        let k = keeper(3);
        let reply = relay(&k, "log.since", &since(1)).unwrap();
        let confirmed = k.since(1).unwrap();
        // Exactly the keeper protocol's own answer: same bytes.
        assert_eq!(
            reply,
            encode_answer(
                0,
                &Answer::Entries {
                    entries: confirmed.clone(),
                    more: false
                }
            )
        );
        let (_, Answer::Entries { entries, more }) = decode_answer(&reply).unwrap() else {
            panic!("not entries");
        };
        assert!(!more);
        assert_eq!(entries, confirmed);
        // A member checks every receipt with the owner-named keeper key.
        for (_, receipt) in &entries {
            receipt.verify(&key(99).public_key()).unwrap();
            assert!(receipt.verify(&key(98).public_key()).is_err());
        }
        // Past the head: an empty page, not more.
        let (_, Answer::Entries { entries, more }) =
            decode_answer(&relay(&k, "log.since", &since(3)).unwrap()).unwrap()
        else {
            panic!("not entries");
        };
        assert!(entries.is_empty() && !more);
    }

    #[test]
    fn since_pages_at_most_256_in_the_keepers_order() {
        let k = keeper(255);
        // 255 entries fit one page.
        let (_, Answer::Entries { entries, more }) =
            decode_answer(&relay(&k, "log.since", &since(0)).unwrap()).unwrap()
        else {
            panic!("not entries");
        };
        assert_eq!(entries.len(), 255);
        assert!(!more);
        // A page cut short says more, and keeps the keeper's first entries.
        let all: Vec<_> = (0..300)
            .map(|i| k.since(0).unwrap()[i % 255].clone())
            .collect();
        let (_, Answer::Entries { entries, more }) =
            decode_answer(&page(all.clone()).unwrap()).unwrap()
        else {
            panic!("not entries");
        };
        assert!(entries.len() <= PAGE && !entries.is_empty());
        assert_eq!(entries, all[..entries.len()]);
        assert!(more);
    }

    #[test]
    fn head_passes_the_keepers_proof_for_the_members_nonce() {
        let k = keeper(2);
        let nonce = [7; 32];
        let body = wire::pack(vec![(1, wire::bytes(&nonce))]);
        let reply = relay(&k, "log.head", &body).unwrap();
        assert_eq!(
            reply,
            encode_answer(0, &Answer::Head(k.head(nonce).unwrap()))
        );
        let (_, Answer::Head(proof)) = decode_answer(&reply).unwrap() else {
            panic!("not a head");
        };
        assert_eq!((proof.nonce, proof.position), (nonce, 2));
        proof.verify(&key(99).public_key()).unwrap();
    }

    #[test]
    fn a_keeper_that_cant_be_asked_is_unconfirmed_never_empty() {
        let mut k = keeper(1);
        k.down = true;
        for (kind, body) in [
            ("log.since", since(0)),
            ("log.head", wire::pack(vec![(1, wire::bytes(&[7; 32]))])),
        ] {
            let err = relay(&k, kind, &body).unwrap_err();
            assert!(matches!(
                err.downcast_ref::<spaces_store::Error>(),
                Some(spaces_store::Error::Unconfirmed)
            ));
        }
    }

    #[test]
    fn malformed_requests_are_invalid() {
        let k = keeper(0);
        for (kind, body) in [
            ("log.since", wire::pack(vec![])),
            (
                "log.since",
                wire::pack(vec![(1, wire::Value::Uint(0)), (2, wire::Value::Uint(0))]),
            ),
            ("log.head", wire::pack(vec![(1, wire::bytes(&[7; 31]))])),
            ("log.other", since(0)),
        ] {
            assert!(relay(&k, kind, &body).is_err(), "{kind}");
        }
    }

    fn is_denied(r: Result<()>) -> bool {
        matches!(
            r.unwrap_err().downcast_ref::<spaces_store::Error>(),
            Some(spaces_store::Error::Policy(spaces_core::Error::Denied))
        )
    }

    #[test]
    fn only_a_current_member_of_a_group_with_a_named_keeper_is_served() {
        assert!(admit(true, Some([1; 16]), true).is_ok());
        // Not a member (or a revoked device, which the store finds no member for).
        assert!(is_denied(admit(true, None, true)));
        // No verified, owner-named keeper.
        assert!(is_denied(admit(true, Some([1; 16]), false)));
        // Gate off.
        assert!(is_denied(admit(false, Some([1; 16]), true)));
        // Nothing in the tests installs the process gate: no keeper is lent.
        assert!(crate::gate::with_keeper(G, |_| ()).is_none());
    }

    #[test]
    fn a_group_without_a_configured_keeper_gets_none() {
        use crate::gate::tests::{doubles, genesis as gate_genesis, key as gkey, K, ME, W};
        use crate::gate::PrivateGate;
        doubles();
        let gate = PrivateGate::new(ME);
        gate.configure(
            gate_genesis(),
            gkey(99).public_key(),
            Box::new(K),
            Box::new(W),
        )
        .unwrap();
        assert!(gate.with_keeper(crate::gate::tests::G, |_| ()).is_some());
        assert!(gate.with_keeper([7; 16], |_| ()).is_none());
    }
}
