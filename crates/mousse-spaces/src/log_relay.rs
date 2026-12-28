//! `log.since` and `log.head`: a Group's keeper-confirmed access log, for
//! its editors to fold and check themselves (Groups stage 4).
//!
//! The server only relays what the Group's keeper signed. It never alters,
//! filters, reorders or caches an answer, and never answers for the keeper:
//! a keeper that can't be asked is `unconfirmed`, never an empty log. A
//! reader checks every receipt and head proof with the keeper key its
//! owner signed into the genesis (`group.info` field 6), not with anything
//! this server says.
//!
//! **Editors only, for now.** Role and Right entries carry holder lists,
//! which only the owner and admins may see; Member, Device and Admin
//! entries name rosters and devices whose disclosure to other members or
//! guests isn't established. So both frames are refused (`access_denied`,
//! which a client reads as cannot_check, never as the head) to anyone but an
//! editor at the confirmed head, before the keeper is asked. [`page`] checks
//! every entry against a closed allowlist ([`safe_for`]) before anything is
//! encoded and refuses the whole page when one isn't safe for the reader:
//! nothing is skipped, cut around or rewritten, and no prefix is offered.
//!
//! PENDING independent review (new wire format), all of it here:
//! - `log.since` request `{1: position}`: confirmed entries after
//!   `position`, at most [`PAGE`] per reply.
//! - `log.head` request `{1: nonce (32 bytes)}`: the keeper's head proof
//!   bound to the reader's own nonce.
//! - Each `ok` reply body is the keeper's own answer, encoded exactly as the
//!   keeper protocol does (`groups_log::net::encode_answer`, `mousse.keeper.v0`,
//!   answer ID 0): `{0: 56, 1: 0, 2: [{1: entry, 2: receipt}..], 3: more 0|1}`
//!   for `log.since`, `{0: 53, 1: 0, 2: head proof}` for `log.head`. Readers
//!   decode it with `groups_log::net::decode_answer`.
//!
//! Each request is decided under the Group's lock, with the keeper
//! confirming the server's state under a fresh nonce
//! ([`crate::gate::PrivateGate::read_log`]): an authenticated member on a
//! confirmed device, removal and revocation not pending, and an editor both
//! in that confirmed state and in the store. Nothing past that head is
//! served, so a demotion the keeper confirmed stops the next page.

use crate::gate::Audience;
use groups_log::entry::{Change, Entry};
use groups_log::keeper::{Keeper, Receipt};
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

/// Serve `kind` to the session's member on `device` for Group `group`. Runs
/// on a blocking thread: the keeper calls block.
pub(crate) fn handle(
    session: &RemoteSession<'_>,
    group: Id,
    device: groups_log::DeviceId,
    kind: &str,
    body: &[u8],
) -> Result<Vec<u8>> {
    let roster = session.view().ok().and_then(|v| v.people);
    let Some(roster) = roster else {
        return Err(denied());
    };
    let me = roster.me;
    let store = store_audience(
        roster
            .members
            .iter()
            .find(|p| p.id == me)
            .map(|p| p.role.as_str()),
    );
    // A non-editor is refused here, before anything that depends on the
    // Group's history is looked at, so the refusal is the same whatever the
    // log holds: see [`respond`].
    if store != Audience::Editor {
        return Err(denied());
    }
    if !crate::gate::enabled() || !crate::genesis::verified_authority(session, group) {
        return Err(denied());
    }
    // First use configures the Group's gate from its verified genesis, as a
    // first private request would; only an owner-named keeper is configured.
    crate::gate_config::ensure(session, group);
    respond(
        crate::gate::installed(),
        store,
        group,
        me,
        device,
        kind,
        body,
    )
}

/// The store's word on the reader: owner or admin may be an editor, a member
/// a member, and anyone else, or a role this server doesn't know, the least.
fn store_audience(role: Option<&str>) -> Audience {
    match role {
        Some("owner" | "admin") => Audience::Editor,
        Some("member") => Audience::Member,
        _ => Audience::Guest,
    }
}

/// Everything after the session: the reader, their device and the store's
/// word on them, against `gate`.
///
/// Anyone the store doesn't know as an editor gets `access_denied` before
/// the gate or the keeper is asked: never `unconfirmed` while the keeper is
/// ahead of this server, never a refusal that depends on a pending removal,
/// the cursor or the head. Those would tell a non-editor when the log moved,
/// confidential changes included (D3). Not even a head proof is given: its
/// position counts confidential changes, and its head hashes them
/// (`docs/stage4-limited-disclosure.md`).
fn respond(
    gate: Option<&crate::gate::PrivateGate>,
    store: Audience,
    group: Id,
    reader: groups_log::Stay,
    device: groups_log::DeviceId,
    kind: &str,
    body: &[u8],
) -> Result<Vec<u8>> {
    if store != Audience::Editor {
        return Err(denied());
    }
    let gate = gate.ok_or_else(denied)?;
    match gate.read_log(group, reader, device, store, |audience, head, keeper| {
        relay(audience, head, keeper, kind, body)
    }) {
        Ok(reply) => reply,
        Err(groups_log::Error::Unconfirmed) => Err(unconfirmed()),
        Err(_) => Err(denied()),
    }
}

/// Whether `change` may go to `audience`. A closed allowlist, one arm per
/// kind and no catch-all, so a new kind is refused until someone decides.
fn safe_for(audience: Audience, change: &Change) -> bool {
    if audience == Audience::Editor {
        return true;
    }
    match change {
        // Holder lists and role composition: editors only (product rule).
        Change::Role { .. } | Change::Right(_) => false,
        // Which roles and rights exist and change: editors only.
        Change::RoleRemoved { .. } | Change::RightRevoked { .. } => false,
        // Rosters, device keys and admin devices: not established as safe
        // for other members or guests, so refused to both.
        Change::Member { .. } | Change::Device { .. } | Change::Admin { .. } => false,
        // Names the writer's device: not established either.
        Change::Fence { .. } => false,
    }
}

/// Ask `keeper` for `audience`, whose authority was decided at confirmed
/// position `head`, and pass its signed answer on unchanged.
fn relay(
    audience: Audience,
    head: u64,
    keeper: &dyn Keeper,
    kind: &str,
    body: &[u8],
) -> Result<Vec<u8>> {
    let mut f = Fields::decode(body)?;
    match kind {
        "log.since" => {
            let position = f.uint(1)?;
            f.finish()?;
            // Unavailable to anyone but an editor until it is safe.
            if audience != Audience::Editor {
                return Err(denied());
            }
            // A cursor past the head can't be answered as "nothing more".
            if position > head {
                return Err(wire::Invalid.into());
            }
            let all = keeper.since(position).map_err(|_| unconfirmed())?;
            page(audience, position, head, all)
        }
        "log.head" => {
            let nonce: [u8; 32] = f.fixed(1)?;
            f.finish()?;
            if audience != Audience::Editor {
                return Err(denied());
            }
            let proof = keeper.head(nonce).map_err(|_| unconfirmed())?;
            // Only the head the reader's authority was decided at.
            if proof.position != head {
                return Err(unconfirmed());
            }
            Ok(encode_answer(0, &Answer::Head(proof)))
        }
        _ => Err(wire::Invalid.into()),
    }
}

/// The confirmed entries after `from`, as the keeper gave them, that fit one
/// reply for `audience`, at most [`PAGE`], with `more` when any are left.
///
/// Every entry is checked before anything is encoded: each must sit at the
/// next position and none past `head`, the position the reader's authority
/// was decided at (else `unconfirmed`), and each must be [`safe_for`] the
/// reader (else the whole page is refused). A page only ever ends early to
/// fit a frame; nothing is skipped or changed. One entry too large alone is
/// a `limit`, never an empty page that says more.
fn page(audience: Audience, from: u64, head: u64, all: Vec<(Entry, Receipt)>) -> Result<Vec<u8>> {
    let window = all.len().min(PAGE);
    for (at, (entry, receipt)) in (from + 1..).zip(&all[..window]) {
        if receipt.position != at || at > head {
            return Err(unconfirmed());
        }
        if !safe_for(audience, &entry.change) {
            return Err(denied());
        }
    }
    let mut n = window;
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
    use groups_log::entry::{Right, Subject};
    use groups_log::fold::AccessState;
    use groups_log::keeper::MemoryKeeper;
    use groups_log::net::decode_answer;
    use groups_log::Stay;
    use mousse_net_core::identity::SoftwareKey;

    const G: Id = [9; 16];
    const OWNER: Stay = [1; 16];
    /// A synthetic holder, named only in Role and Right entries.
    const HOLDER: Stay = [0xA7; 16];
    const ROLE: [u8; 16] = [0xB3; 16];
    const ALL: [Audience; 3] = [Audience::Guest, Audience::Member, Audience::Editor];

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    fn genesis() -> AccessState {
        AccessState::genesis(G, &key(1).public_key(), OWNER, [60; 32])
    }

    fn append(k: &mut MemoryKeeper, op: u16, change: Change) {
        let mut id = [0; 16];
        id[..2].copy_from_slice(&op.to_be_bytes());
        let entry = Entry::sign(&key(1), G, id, k.state().seen(), change);
        let generation = k.state().generation;
        k.append(&entry, generation).unwrap();
    }

    /// A keeper (key 99) that confirmed `n` member changes by the owner.
    fn keeper(n: u16) -> MemoryKeeper {
        let mut k = MemoryKeeper::new(key(99), genesis());
        for op in 0..n {
            let mut stay = [2; 16];
            stay[..2].copy_from_slice(&op.to_be_bytes());
            append(
                &mut k,
                op,
                Change::Member {
                    stay,
                    present: true,
                },
            );
        }
        k
    }

    /// Positions 1..=6: member HOLDER, role {HOLDER}, a right to HOLDER,
    /// member, the right revoked, member. HOLDER is named at 1, 2 and 3.
    fn mixed() -> MemoryKeeper {
        let mut k = MemoryKeeper::new(key(99), genesis());
        let member = |b: u8| Change::Member {
            stay: [b; 16],
            present: true,
        };
        append(
            &mut k,
            0,
            Change::Member {
                stay: HOLDER,
                present: true,
            },
        );
        append(
            &mut k,
            1,
            Change::Role {
                role: ROLE,
                version: 1,
                members: vec![HOLDER],
            },
        );
        append(
            &mut k,
            2,
            Change::Right(Right {
                id: [0xC5; 16],
                version: 1,
                bot: [0xD1; 16],
                ability: "answer".into(),
                to: vec![Subject::Person(HOLDER), Subject::Role(ROLE)],
            }),
        );
        append(&mut k, 3, member(4));
        append(
            &mut k,
            4,
            Change::RightRevoked {
                right: [0xC5; 16],
                version: 2,
            },
        );
        append(&mut k, 5, member(5));
        k
    }

    fn since(position: u64) -> Vec<u8> {
        wire::pack(vec![(1, wire::Value::Uint(position))])
    }

    fn nonce_body(n: [u8; 32]) -> Vec<u8> {
        wire::pack(vec![(1, wire::bytes(&n))])
    }

    fn head_of(k: &MemoryKeeper) -> u64 {
        k.state().position
    }

    fn entries(reply: &[u8]) -> (Vec<(Entry, Receipt)>, bool) {
        match decode_answer(reply).unwrap().1 {
            Answer::Entries { entries, more } => (entries, more),
            _ => panic!("not entries"),
        }
    }

    fn code(err: &(dyn std::error::Error + Send + Sync + 'static)) -> &'static str {
        match err.downcast_ref::<spaces_store::Error>() {
            Some(spaces_store::Error::Policy(spaces_core::Error::Denied)) => "denied",
            Some(spaces_store::Error::Policy(spaces_core::Error::Limit)) => "limit",
            Some(spaces_store::Error::Unconfirmed) => "unconfirmed",
            _ => "invalid",
        }
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn editors_get_the_keepers_signed_entries_unchanged() {
        let k = mixed();
        let reply = relay(Audience::Editor, head_of(&k), &k, "log.since", &since(0)).unwrap();
        let confirmed = k.since(0).unwrap();
        // Exactly the keeper protocol's own answer: same bytes, holders too.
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
        assert!(contains(&reply, &HOLDER));
        let (got, more) = entries(&reply);
        assert!(!more);
        assert_eq!(got, confirmed);
        for (entry, receipt) in &got {
            receipt.verify(&key(99).public_key()).unwrap();
            assert!(receipt.verify(&key(98).public_key()).is_err());
            assert_eq!(receipt.entry, entry.hash());
        }
    }

    #[test]
    fn an_editor_folds_a_continuous_chain_and_recovers_from_any_cursor() {
        let k = keeper(300);
        let head = head_of(&k);
        // Page by page from 0, then resume from every boundary and a few
        // arbitrary cursors: the same signed chain, linked receipt to receipt.
        let mut state = genesis();
        let mut at = 0;
        let mut pages = 0;
        loop {
            let (got, more) =
                entries(&relay(Audience::Editor, head, &k, "log.since", &since(at)).unwrap());
            assert!(got.len() <= PAGE);
            for (entry, receipt) in &got {
                receipt.verify(&key(99).public_key()).unwrap();
                assert_eq!(receipt.prev, state.head);
                state = state.apply(entry).unwrap();
                assert_eq!(receipt.head, state.head);
            }
            at += got.len() as u64;
            pages += 1;
            if !more {
                break;
            }
            assert!(!got.is_empty());
        }
        assert_eq!((pages, at), (2, 300));
        // The fold ends at the keeper's signed head for a fresh nonce.
        let reply = relay(Audience::Editor, head, &k, "log.head", &nonce_body([5; 32])).unwrap();
        let Answer::Head(proof) = decode_answer(&reply).unwrap().1 else {
            panic!("not a head");
        };
        proof.verify(&key(99).public_key()).unwrap();
        assert_eq!(
            (proof.position, proof.head, proof.nonce),
            (300, state.head, [5; 32])
        );
        for cursor in [1, 17, 255, 256, 257, 299, 300] {
            let (got, more) =
                entries(&relay(Audience::Editor, head, &k, "log.since", &since(cursor)).unwrap());
            let want = (300 - cursor as usize).min(PAGE);
            assert_eq!(got.len(), want, "cursor {cursor}");
            assert_eq!(more, 300 - cursor as usize > PAGE, "cursor {cursor}");
            assert_eq!(
                got.first().map(|(_, r)| r.position),
                (want > 0).then_some(cursor + 1)
            );
            assert_eq!(got, k.since(cursor).unwrap()[..want]);
        }
        // Past the head: refused, never "nothing more".
        let err = relay(Audience::Editor, head, &k, "log.since", &since(301)).unwrap_err();
        assert_eq!(code(&*err), "invalid");
    }

    #[test]
    fn non_editors_are_refused_before_the_keeper_is_asked() {
        let mut k = mixed();
        k.down = true;
        let head = 6;
        for audience in [Audience::Guest, Audience::Member] {
            for (kind, body) in [("log.since", since(0)), ("log.head", nonce_body([7; 32]))] {
                // Refused, not unconfirmed: the keeper was never asked.
                let err = relay(audience, head, &k, kind, &body).unwrap_err();
                assert_eq!(code(&*err), "denied", "{audience:?} {kind}");
            }
        }
    }

    #[test]
    fn no_non_editor_page_carries_holder_bytes_at_any_cursor_or_boundary() {
        let k = mixed();
        let head = head_of(&k);
        let log = k.since(0).unwrap();
        // Every cursor and every page length, through page() itself: any
        // window holding an entry not safe for the reader is refused whole,
        // before encoding; a reply that is produced never names a holder.
        for audience in [Audience::Guest, Audience::Member] {
            for from in 0..=head as usize {
                for len in 0..=log.len() - from {
                    let window = log[from..from + len].to_vec();
                    match page(audience, from as u64, head, window.clone()) {
                        Ok(reply) => {
                            assert!(window.is_empty(), "{audience:?} {from}+{len}");
                            assert!(!contains(&reply, &HOLDER));
                        }
                        Err(err) => assert_eq!(code(&*err), "denied"),
                    }
                }
            }
            // And through the frame handler, for every cursor.
            for from in 0..=head {
                for (kind, body) in [
                    ("log.since", since(from)),
                    ("log.head", nonce_body([7; 32])),
                ] {
                    assert!(relay(audience, head, &k, kind, &body).is_err());
                }
            }
        }
        // An editor gets the same windows whole.
        for from in 0..head as usize {
            let reply = page(Audience::Editor, from as u64, head, log[from..].to_vec()).unwrap();
            assert_eq!(contains(&reply, &HOLDER), from < 3, "editor from {from}");
        }
    }

    #[test]
    fn every_kind_is_decided_and_only_editors_get_any() {
        let k = mixed();
        for (entry, _) in k.since(0).unwrap() {
            for audience in ALL {
                assert_eq!(
                    safe_for(audience, &entry.change),
                    audience == Audience::Editor
                );
            }
        }
        let others = [
            Change::Device {
                stay: OWNER,
                device: [3; 32],
                present: true,
            },
            Change::Admin {
                device: [3; 32],
                present: true,
            },
            Change::Fence {
                generation: 2,
                writer: [4; 32],
            },
            Change::RoleRemoved {
                role: ROLE,
                version: 2,
            },
        ];
        for change in others {
            assert!(safe_for(Audience::Editor, &change));
            assert!(!safe_for(Audience::Member, &change));
            assert!(!safe_for(Audience::Guest, &change));
        }
    }

    #[test]
    fn nothing_past_the_head_the_reader_was_checked_at_is_served() {
        let k = mixed();
        // The keeper moved past the head authority was decided at.
        for kind in ["log.since", "log.head"] {
            let body = if kind == "log.since" {
                since(0)
            } else {
                nonce_body([7; 32])
            };
            let err = relay(Audience::Editor, 4, &k, kind, &body).unwrap_err();
            assert_eq!(code(&*err), "unconfirmed", "{kind}");
        }
        // A window out of order or with a gap is refused, not relayed.
        let mut log = k.since(0).unwrap();
        log.remove(1);
        let err = page(Audience::Editor, 0, 6, log).unwrap_err();
        assert_eq!(code(&*err), "unconfirmed");
    }

    #[test]
    fn a_keeper_that_cant_be_asked_is_unconfirmed_never_empty() {
        let mut k = keeper(1);
        k.down = true;
        for (kind, body) in [("log.since", since(0)), ("log.head", nonce_body([7; 32]))] {
            let err = relay(Audience::Editor, 1, &k, kind, &body).unwrap_err();
            assert_eq!(code(&*err), "unconfirmed");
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
            assert!(
                relay(Audience::Editor, 0, &k, kind, &body).is_err(),
                "{kind}"
            );
        }
    }

    #[test]
    fn nothing_is_lent_without_an_installed_gate() {
        let r = crate::gate::read_log(G, OWNER, [0; 32], Audience::Editor, |_, _, _| ());
        assert_eq!(r, Err(groups_log::Error::Unconfirmed));
    }

    #[test]
    fn a_reader_demoted_during_catch_up_gets_no_further_page() {
        use crate::gate::tests::{confirm, device, member, priya, setup, PRIYA};
        let gate = setup();
        assert_eq!(gate.start(groups_log_g()), Ok(()));
        let g = groups_log_g();
        confirm(1, member(PRIYA, true), true);
        confirm(2, device(PRIYA, priya(), true), true);
        confirm(
            3,
            Change::Admin {
                device: priya(),
                present: true,
            },
            true,
        );
        // A right naming a synthetic holder, which editors alone may see.
        let right = Change::Right(Right {
            id: [0xC5; 16],
            version: 1,
            bot: [0xD1; 16],
            ability: "answer".into(),
            to: vec![Subject::Person(HOLDER_IN_GATE)],
        });
        confirm(4, member(HOLDER_IN_GATE, true), true);
        confirm(5, right, true);
        assert_eq!(gate.start(g), Ok(()));
        let ask = |kind: &str, body: Vec<u8>| {
            gate.read_log(g, PRIYA, priya(), Audience::Editor, |a, head, k| {
                relay(a, head, k, kind, &body)
            })
        };
        // An admin's first page, holders included, unchanged.
        let first = ask("log.since", since(0)).unwrap().unwrap();
        let (got, more) = entries(&first);
        assert_eq!((got.len(), more), (5, false));
        assert!(contains(&first, &HOLDER_IN_GATE));
        // Demoted between pages: the next page waits for the server to catch
        // up, then is refused; never a page from before the demotion.
        confirm(
            6,
            Change::Admin {
                device: priya(),
                present: false,
            },
            true,
        );
        assert_eq!(
            ask("log.since", since(5)).unwrap_err(),
            groups_log::Error::Unconfirmed
        );
        assert_eq!(gate.start(g), Ok(()));
        for from in 0..=6 {
            let err = ask("log.since", since(from)).unwrap().unwrap_err();
            assert_eq!(code(&*err), "denied", "from {from}");
        }
        let err = ask("log.head", nonce_body([1; 32])).unwrap().unwrap_err();
        assert_eq!(code(&*err), "denied");
    }

    const HOLDER_IN_GATE: Stay = [0xA8; 16];

    fn groups_log_g() -> Id {
        crate::gate::tests::G
    }

    /// What a non-editor sees of one history: every request they could
    /// make, as the store's member or guest, on their confirmed device, an
    /// unknown device, or as a non-member, rendered as the bytes or error
    /// text they'd get. With the keeper's raw head proof for one nonce, which
    /// is not served to them.
    fn seen_by_non_editors(private_changes: u8, ahead: bool) -> (Vec<String>, u64) {
        use crate::gate::tests::{confirm, device, member, priya, setup, G, PRIYA};
        let gate = setup();
        confirm(1, member(PRIYA, true), true);
        confirm(2, device(PRIYA, priya(), true), true);
        confirm(3, member(HOLDER_IN_GATE, true), true);
        for n in 0..private_changes {
            let right = Change::Right(Right {
                id: [0xC5 + n; 16],
                version: 1,
                bot: [0xD1; 16],
                ability: "answer".into(),
                to: vec![Subject::Person(HOLDER_IN_GATE)],
            });
            confirm(4 + n, right, true);
        }
        assert_eq!(gate.start(G), Ok(()));
        if ahead {
            // One more confidential change the server hasn't caught up with.
            let right = Change::Right(Right {
                id: [0xE0; 16],
                version: 1,
                bot: [0xD2; 16],
                ability: "answer".into(),
                to: vec![Subject::Person(HOLDER_IN_GATE)],
            });
            confirm(20, right, true);
        }
        let mut requests: Vec<(&str, Vec<u8>)> = (0..=8).map(|c| ("log.since", since(c))).collect();
        requests.push(("log.since", since(u64::MAX)));
        requests.push(("log.head", nonce_body([3; 32])));
        requests.push(("log.head", wire::pack(vec![])));
        requests.push(("log.other", since(0)));
        let mut seen = Vec::new();
        for store in [Audience::Guest, Audience::Member] {
            for (reader, dev) in [(PRIYA, priya()), (PRIYA, [0x44; 32]), ([0x55; 16], priya())] {
                for (kind, body) in &requests {
                    let r = respond(Some(&gate), store, G, reader, dev, kind, body);
                    seen.push(match r {
                        Ok(bytes) => format!("ok {}", hex::encode(bytes)),
                        Err(e) => format!("err {e} {:?}", code(&*e)),
                    });
                }
            }
        }
        let raw = crate::gate::tests::keeper(|k| k.head([3; 32]).unwrap().position);
        (seen, raw)
    }

    #[test]
    fn paired_histories_with_and_without_private_changes_look_the_same_to_non_editors() {
        // Each history on its own thread: the doubles live in thread locals.
        let run = |private: u8, ahead: bool| {
            std::thread::spawn(move || seen_by_non_editors(private, ahead))
                .join()
                .unwrap()
        };
        let (plain, plain_head) = run(0, false);
        assert!(plain
            .iter()
            .all(|s| s.starts_with("err ") && s.ends_with("\"denied\"")));
        for (private, ahead) in [(1, false), (3, false), (0, true), (2, true)] {
            let (other, other_head) = run(private, ahead);
            assert_eq!(other, plain, "{private} private, ahead {ahead}");
            // The keeper's own head proof would tell them apart: its position
            // counts the confidential changes. So none is served to them.
            assert_ne!(other_head, plain_head, "{private} private, ahead {ahead}");
        }
    }
}
