//! Tickets, challenges and redemption (§2, §7, Outage boundaries).
use super::testing::{binding, fresh_envelope, Double, TestList};
use super::tests::*;
use super::*;
use crate::SoftwareKey;
use spaces_core::{
    wire::{
        account::{ticket_hash, Issue, Redeem},
        Challenge, Frame, Login, Proof,
    },
    Command,
};

fn proof(group: Id, k: &SoftwareKey, login: Login) -> Proof {
    let challenge = Challenge {
        client: [1; 32],
        nonce: [2; 32],
        expires: 60_000,
    };
    let id = [3; 16];
    let frame = Frame {
        kind: login.request_kind().into(),
        id,
        group: Some(group),
        body: login.body(&challenge, Some(group), id, k),
    };
    Proof::verify(&frame, challenge, 1).unwrap()
}

fn policy(e: Error) -> spaces_core::Error {
    match e {
        Error::Policy(p) => p,
        other => panic!("expected a policy refusal, got {other:?}"),
    }
}

fn refusal(e: Error) -> Refusal {
    match e {
        Error::Account(r) => r,
        other => panic!("expected an account refusal, got {other:?}"),
    }
}

const TAG_R: [u8; 16] = [20; 16];
const TICKET: Id = [30; 16];
const SECRET: [u8; 32] = [31; 32];

/// The new computer R.
fn r() -> SoftwareKey {
    key(50)
}

/// The owner's device W, registered and fresh until `T0 + 20 h + grace`,
/// under a list at sequence 2 naming W and R.
fn setup() -> Fixture {
    let f = Fixture::new();
    f.register(&key(1), [10; 16], [7; 16]).unwrap();
    f.refresh(&key(1), &list(2, T0 + 20 * HOUR, &[&key(1), &r()]), T0)
        .unwrap();
    f
}

impl Fixture {
    fn issue(
        &self,
        issuer: &SoftwareKey,
        tag: [u8; 16],
        id: Id,
        secret: &[u8; 32],
        now: u64,
    ) -> Result<()> {
        self.session(issuer).issue_device_ticket(
            &Issue {
                tag,
                id,
                hash: ticket_hash(secret),
            },
            now,
        )
    }

    fn challenge(&self, k: &SoftwareKey, ticket: Id, now: u64) -> Result<[u8; 32]> {
        let p = proof(
            self.group,
            k,
            Login::TicketChallenge {
                member: self.owner,
                ticket,
            },
        );
        Ok(self.service.ticket_challenge(&p, now)?.challenge)
    }

    fn redeem_with(&self, k: &SoftwareKey, r: Redeem, now: u64) -> Result<Redemption> {
        let p = proof(self.group, k, Login::DeviceTicket(r));
        self.service.redeem_ticket(&Double, &p, now)
    }

    /// The redemption R would send: its list, and an envelope over
    /// `challenge` naming its own endpoint.
    fn redeem_body(&self, k: &SoftwareKey, l: &[u8], challenge: Option<[u8; 32]>) -> Redeem {
        Redeem {
            member: self.owner,
            ticket: TICKET,
            secret: SECRET,
            list: l.to_vec(),
            chain: chain(),
            list_digest: None,
            binding: binding(endpoint_of(k), self.group, k.public_key()),
            fresh: challenge.map(|c| fresh_envelope(&chain()[0], &c, l, endpoint_of(k))),
        }
    }

    /// A full first redemption by `k` at `now` with list `l`.
    fn link(&self, k: &SoftwareKey, l: &[u8], now: u64) -> Result<Redemption> {
        let c = self.challenge(k, TICKET, now)?;
        self.redeem_with(k, self.redeem_body(k, l, Some(c)), now)
    }

    fn devices(&self) -> i64 {
        self.count("SELECT count(*) FROM devices")
    }

    fn ticket_state(&self, id: Id) -> String {
        self.db()
            .query_row("SELECT state FROM device_tickets WHERE id=?", [id], |r| {
                r.get(0)
            })
            .unwrap()
    }

    /// What a refused redemption must leave exactly as it was.
    fn snapshot(&self) -> (i64, String, i64, i64) {
        (
            self.devices(),
            self.ticket_state(TICKET),
            self.count("SELECT count(*) FROM ticket_challenges"),
            self.count("SELECT list_sequence FROM member_account"),
        )
    }
}

/// R's list as Plus signed it at `T0` (the same at any time it is shown).
fn r_list(_shown_at: u64) -> Vec<u8> {
    list(2, T0 + 20 * HOUR, &[&key(1), &r()])
}

#[test]
fn only_a_fresh_registered_device_issues() {
    let f = Fixture::new();
    // Not registered.
    assert_eq!(
        policy(f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap_err()),
        Denied
    );
    // Registered, never verified: no session at all, so no ticket.
    f.register(&key(1), [10; 16], [7; 16]).unwrap();
    assert!(f.service.session(f.group, &key(1)).is_err());
    f.refresh(&key(1), &list(1, T0 + HOUR, &[&key(1)]), T0)
        .unwrap();
    // Suspended: past `fresh until`.
    let late = T0 + HOUR + GRACE;
    assert_eq!(
        policy(f.issue(&key(1), TAG_R, TICKET, &SECRET, late).unwrap_err()),
        Denied
    );
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
}

#[test]
fn the_same_id_and_hash_is_the_same_ticket_and_another_hash_is_refused() {
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    assert_eq!(
        policy(f.issue(&key(1), TAG_R, TICKET, &[9; 32], T0).unwrap_err()),
        Denied
    );
    // A new ticket for the tag replaces this issuer's open one.
    f.issue(&key(1), TAG_R, [32; 16], &[9; 32], T0).unwrap();
    assert_eq!(f.ticket_state(TICKET), "void");
    assert_eq!(f.ticket_state([32; 16]), "open");
}

#[test]
fn an_unknown_ticket_answers_ticket_unknown_and_stores_nothing() {
    let f = setup();
    assert_eq!(
        refusal(f.challenge(&r(), TICKET, T0).unwrap_err()),
        Refusal::TicketUnknown
    );
    let body = f.redeem_body(&r(), &r_list(T0), Some([0; 32]));
    assert_eq!(
        refusal(f.redeem_with(&r(), body, T0).unwrap_err()),
        Refusal::TicketUnknown
    );
    assert_eq!(f.count("SELECT count(*) FROM device_tickets"), 0);
    // Offer before ticket: once issued, the same redemption proceeds.
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    assert_eq!(f.link(&r(), &r_list(T0), T0).unwrap().state, Linked::Active);
}

/// Rule 4, new linking: a list within its lifetime and a valid envelope for
/// this server's challenge link; the challenge is consumed.
#[test]
fn rule_4_a_first_redemption_with_a_fresh_proof_links() {
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    // Another device's open ticket for the same tag goes void.
    let w2 = key(2);
    f.add_device(f.owner, &w2);
    f.register(&w2, [11; 16], [7; 16]).unwrap();
    f.refresh(&w2, &list(3, T0 + 20 * HOUR, &[&key(1), &w2, &r()]), T0)
        .unwrap();
    f.issue(&w2, TAG_R, [33; 16], &[8; 32], T0).unwrap();
    let before = f.devices();
    let linked = f
        .link(
            &r(),
            &list(3, T0 + 20 * HOUR, &[&key(1), &w2, &r()]),
            T0 + HOUR,
        )
        .unwrap();
    assert_eq!(linked.member, f.owner);
    assert_eq!(linked.state, Linked::Active);
    assert_eq!(f.devices(), before + 1);
    assert_eq!(f.count("SELECT count(*) FROM ticket_challenges"), 0);
    assert_eq!(f.ticket_state(TICKET), "consumed");
    assert_eq!(f.ticket_state([33; 16]), "void");
    // R is a device of the owner's member, with the member's role.
    let roster = f.session(&r()).view().unwrap().people.unwrap();
    assert_eq!(roster.me, f.owner);
    assert_eq!(roster.device, linked.device);
    assert_eq!(f.fresh_until(&r()), Some((T0 + 20 * HOUR + GRACE) as i64));
}

/// Rule 4 and the older Plus: the same list without an envelope is refused,
/// and nothing is stored.
#[test]
fn rule_4_a_list_without_an_envelope_never_links() {
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    // Even with an open challenge.
    f.challenge(&r(), TICKET, T0).unwrap();
    let before = f.snapshot();
    let body = f.redeem_body(&r(), &r_list(T0), None);
    assert_eq!(
        refusal(f.redeem_with(&r(), body, T0).unwrap_err()),
        Refusal::FreshProofInvalid
    );
    assert_eq!(f.snapshot(), before);
    assert!(f.service.session(f.group, &r()).is_err());
}

#[test]
fn rule_4_a_list_past_not_after_is_refused() {
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    let now = T0 + 20 * HOUR;
    let before = f.snapshot();
    assert_eq!(policy(f.link(&r(), &r_list(now), now).unwrap_err()), Denied);
    let after = f.snapshot();
    assert_eq!((after.0, after.1, after.3), (before.0, before.1, before.3));
}

/// Rules 3, 6: a withdrawn, void or consumed ticket grants nothing, and a
/// removed tag refuses.
#[test]
fn rule_3_6_ended_tickets_and_removed_tags_grant_nothing() {
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    let c = f.challenge(&r(), TICKET, T0).unwrap();
    // Removal first: the redemption finds the tag removed.
    f.session(&key(1)).remove_account_device(TAG_R).unwrap();
    assert_eq!(f.ticket_state(TICKET), "withdrawn");
    let before = f.devices();
    let body = f.redeem_body(&r(), &r_list(T0), Some(c));
    assert_eq!(policy(f.redeem_with(&r(), body, T0).unwrap_err()), Denied);
    assert_eq!(f.devices(), before);
    // A void ticket (replaced) grants nothing either.
    let g = setup();
    g.issue(&key(1), [21; 16], TICKET, &SECRET, T0).unwrap();
    g.issue(&key(1), [21; 16], [34; 16], &[8; 32], T0).unwrap();
    assert_eq!(g.ticket_state(TICKET), "void");
    assert_eq!(policy(g.challenge(&r(), TICKET, T0).unwrap_err()), Denied);
}

/// Rule 3: a ticket for one member cannot bind a device to another member,
/// and a device named on a list but holding no ticket gets no session.
#[test]
fn rule_3_a_ticket_binds_only_its_own_member() {
    let f = setup();
    let bob = key(3);
    let bob_member = f.admit(&bob, "Bob");
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    assert!(f.service.session(f.group, &r()).is_err());
    let c = f.challenge(&r(), TICKET, T0).unwrap();
    let mut body = f.redeem_body(&r(), &r_list(T0), Some(c));
    body.member = bob_member;
    let before = f.devices();
    assert_eq!(policy(f.redeem_with(&r(), body, T0).unwrap_err()), Denied);
    assert_eq!(f.devices(), before);
}

/// Freshness proof: a replayed envelope, an expired challenge, a challenge
/// for another ticket or key, another endpoint, another list hash and a list
/// that omits the redeeming endpoint are each `fresh_proof_invalid` and
/// store nothing.
#[test]
fn freshness_proof_failures_store_nothing() {
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    let l = r_list(T0);
    let c = f.challenge(&r(), TICKET, T0).unwrap();
    let before = f.snapshot();
    let check = |why: &str, k: &SoftwareKey, body: Redeem, now: u64| {
        assert_eq!(
            refusal(f.redeem_with(k, body, now).unwrap_err()),
            Refusal::FreshProofInvalid,
            "{why}"
        );
        assert_eq!(f.snapshot(), before, "{why}");
    };
    // Expired.
    check(
        "expired",
        &r(),
        f.redeem_body(&r(), &l, Some(c)),
        T0 + CHALLENGE_LIFETIME,
    );
    // An envelope over a challenge this server never issued for this key.
    check(
        "unknown challenge",
        &r(),
        f.redeem_body(&r(), &l, Some([0; 32])),
        T0,
    );
    // Another key's challenge.
    let other = key(51);
    check(
        "another key",
        &other,
        f.redeem_body(&other, &l, Some(c)),
        T0,
    );
    // Another endpoint in the envelope.
    let mut body = f.redeem_body(&r(), &l, Some(c));
    body.fresh = Some(fresh_envelope(&chain()[0], &c, &l, endpoint_of(&key(9))));
    check("another endpoint", &r(), body, T0);
    // An envelope over another list.
    let mut body = f.redeem_body(&r(), &l, Some(c));
    body.fresh = Some(fresh_envelope(
        &chain()[0],
        &c,
        b"another list",
        endpoint_of(&r()),
    ));
    check("another list hash", &r(), body, T0);
    // A correctly signed envelope over a list that omits R.
    let omits = list(3, T0 + 20 * HOUR, &[&key(1)]);
    check(
        "list omits R",
        &r(),
        f.redeem_body(&r(), &omits, Some(c)),
        T0,
    );
    // An envelope signed by a key outside the pinned chain.
    let mut body = f.redeem_body(&r(), &l, Some(c));
    body.fresh = Some(fresh_envelope(b"forged", &c, &l, endpoint_of(&r())));
    check("unpinned signer", &r(), body, T0);
    // A challenge for another ticket.
    let g = setup();
    g.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    g.issue(&key(1), [22; 16], [35; 16], &[8; 32], T0).unwrap();
    let foreign = g.challenge(&r(), [35; 16], T0).unwrap();
    g.challenge(&r(), TICKET, T0).unwrap();
    let body = g.redeem_body(&r(), &l, Some(foreign));
    assert_eq!(
        refusal(g.redeem_with(&r(), body, T0).unwrap_err()),
        Refusal::FreshProofInvalid
    );
    // The valid attempt still succeeds afterwards.
    assert_eq!(
        f.redeem_with(&r(), f.redeem_body(&r(), &l, Some(c)), T0)
            .unwrap()
            .state,
        Linked::Active
    );
}

#[test]
fn a_used_challenge_is_refused_for_anyone_else() {
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    let l = r_list(T0);
    let c = f.challenge(&r(), TICKET, T0).unwrap();
    let used = f.redeem_body(&r(), &l, Some(c));
    f.redeem_with(&r(), used.clone(), T0).unwrap();
    // A second computer replays R's envelope for a new ticket.
    let s = key(52);
    f.refresh(&key(1), &list(3, T0 + 20 * HOUR, &[&key(1), &r(), &s]), T0)
        .unwrap();
    f.issue(&key(1), [23; 16], [36; 16], &[8; 32], T0).unwrap();
    let mut body = f.redeem_body(&s, &l, None);
    body.ticket = [36; 16];
    body.secret = [8; 32];
    body.fresh = used.fresh;
    let before = f.devices();
    assert_eq!(
        refusal(f.redeem_with(&s, body, T0).unwrap_err()),
        Refusal::FreshProofInvalid
    );
    assert_eq!(f.devices(), before);
}

/// Challenge replacement: of two challenges for one ticket and key only the
/// latest redeems.
#[test]
fn a_new_challenge_replaces_the_open_one() {
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    let l = r_list(T0);
    let first = f.challenge(&r(), TICKET, T0).unwrap();
    let second = f.challenge(&r(), TICKET, T0 + 1).unwrap();
    assert_ne!(first, second);
    let before = f.snapshot();
    assert_eq!(
        refusal(
            f.redeem_with(&r(), f.redeem_body(&r(), &l, Some(first)), T0 + 2)
                .unwrap_err()
        ),
        Refusal::FreshProofInvalid
    );
    assert_eq!(f.snapshot(), before);
    f.redeem_with(&r(), f.redeem_body(&r(), &l, Some(second)), T0 + 2)
        .unwrap();
}

/// Challenge expiry: a challenge that expires during the Plus round-trip is
/// refused; a new challenge on the next trigger succeeds.
#[test]
fn an_expired_challenge_is_refused_and_a_new_one_succeeds() {
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    let l = r_list(T0);
    let c = f.challenge(&r(), TICKET, T0).unwrap();
    let late = T0 + CHALLENGE_LIFETIME + 1;
    assert_eq!(
        refusal(
            f.redeem_with(&r(), f.redeem_body(&r(), &l, Some(c)), late)
                .unwrap_err()
        ),
        Refusal::FreshProofInvalid
    );
    let again = f.challenge(&r(), TICKET, late).unwrap();
    f.redeem_with(&r(), f.redeem_body(&r(), &l, Some(again)), late)
        .unwrap();
}

/// Check order and retry: a retry by the key that redeemed, with the same
/// secret, answers the original identity with a used envelope or none, and
/// adds nothing; another key or another secret is refused.
#[test]
fn a_retry_answers_the_original_identity_before_any_challenge_check() {
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    let l = r_list(T0);
    let c = f.challenge(&r(), TICKET, T0).unwrap();
    let first = f
        .redeem_with(&r(), f.redeem_body(&r(), &l, Some(c)), T0)
        .unwrap();
    let devices = f.devices();
    for body in [
        f.redeem_body(&r(), &l, Some(c)),
        f.redeem_body(&r(), &l, None),
    ] {
        assert_eq!(f.redeem_with(&r(), body, T0 + 1).unwrap(), first);
    }
    assert_eq!(f.devices(), devices);
    // Another key with the same secret.
    assert_eq!(
        policy(
            f.redeem_with(&key(53), f.redeem_body(&key(53), &l, None), T0)
                .unwrap_err()
        ),
        Denied
    );
    // The same key with another secret.
    let mut body = f.redeem_body(&r(), &l, None);
    body.secret = [0; 32];
    assert_eq!(policy(f.redeem_with(&r(), body, T0).unwrap_err()), Denied);
}

/// Lost reply, then suspension: the retry answers the identity and
/// `suspended`, opens no session and never extends `fresh until`.
#[test]
fn a_retry_after_suspension_answers_suspended_and_extends_nothing() {
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    let first = f.link(&r(), &r_list(T0), T0).unwrap();
    let until = f.fresh_until(&r());
    let late = T0 + 20 * HOUR + GRACE;
    let retry = f
        .redeem_with(&r(), f.redeem_body(&r(), &r_list(late), None), late)
        .unwrap();
    assert_eq!(
        (retry.device, retry.state),
        (first.device, Linked::Suspended)
    );
    assert_eq!(f.fresh_until(&r()), until);
}

/// Lost reply, then unlinking: the retry answers the identity and `revoked`.
#[test]
fn a_retry_after_unlinking_answers_revoked() {
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    let first = f.link(&r(), &r_list(T0), T0).unwrap();
    // Redemption first, removal second: the removal revokes R.
    assert_eq!(
        f.session(&key(1)).remove_account_device(TAG_R).unwrap(),
        Some(first.device)
    );
    let retry = f
        .redeem_with(&r(), f.redeem_body(&r(), &r_list(T0), None), T0 + 1)
        .unwrap();
    assert_eq!((retry.device, retry.state), (first.device, Linked::Revoked));
    assert!(f.service.session(f.group, &r()).is_err());
}

/// Outage boundaries: while the issuer is suspended, redemption answers
/// `issuer_suspended`, stores nothing and keeps the ticket; after the issuer
/// refreshes, the same ticket redeems; once the issuer is revoked, it is void.
#[test]
fn a_suspended_issuer_holds_the_ticket_until_it_refreshes() {
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    let suspended = T0 + 20 * HOUR + GRACE;
    // R's own list is within its lifetime.
    let l = list(3, suspended + HOUR, &[&key(1), &r()]);
    let c = f.challenge(&r(), TICKET, suspended).unwrap();
    let before = f.snapshot();
    assert_eq!(
        refusal(
            f.redeem_with(&r(), f.redeem_body(&r(), &l, Some(c)), suspended)
                .unwrap_err()
        ),
        Refusal::IssuerSuspended
    );
    assert_eq!(f.snapshot(), before);
    assert_eq!(f.ticket_state(TICKET), "open");
    f.refresh(&key(1), &l, suspended).unwrap();
    f.redeem_with(&r(), f.redeem_body(&r(), &l, Some(c)), suspended)
        .unwrap();
}

#[test]
fn a_revoked_issuer_voids_its_tickets() {
    let f = setup();
    let w2 = key(2);
    let d2 = f.add_device(f.owner, &w2);
    f.register(&w2, [11; 16], [7; 16]).unwrap();
    f.refresh(&w2, &list(3, T0 + 20 * HOUR, &[&key(1), &w2, &r()]), T0)
        .unwrap();
    f.issue(&w2, TAG_R, TICKET, &SECRET, T0).unwrap();
    let s = f.session(&key(1));
    let revision = s.view().unwrap().revision;
    s.apply([60; 16], revision, Command::RevokeDevice(d2))
        .unwrap();
    assert_eq!(f.ticket_state(TICKET), "void");
    assert_eq!(policy(f.challenge(&r(), TICKET, T0).unwrap_err()), Denied);
}

/// Outage boundaries: after the server accepted a newer list that omits R,
/// R's older list (within its lifetime) is refused and stores nothing; with
/// a newer accepted list that still names R, the same redemption succeeds.
#[test]
fn the_order_rule_defers_to_the_servers_newest_list() {
    let omitting = setup();
    let older = list(2, T0 + 20 * HOUR, &[&key(1), &r()]);
    omitting.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    omitting
        .refresh(&key(1), &list(5, T0 + 22 * HOUR, &[&key(1)]), T0)
        .unwrap();
    let before = omitting.snapshot();
    assert_eq!(
        policy(omitting.link(&r(), &older, T0 + HOUR).unwrap_err()),
        Denied
    );
    let after = omitting.snapshot();
    assert_eq!((after.0, after.1, after.3), (before.0, before.1, before.3));

    let naming = setup();
    naming.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    naming
        .refresh(&key(1), &list(5, T0 + 22 * HOUR, &[&key(1), &r()]), T0)
        .unwrap();
    naming.link(&r(), &older, T0 + HOUR).unwrap();
    // The stored evidence decides, so R's fresh until follows it.
    assert_eq!(
        naming.fresh_until(&r()),
        Some((T0 + 22 * HOUR + GRACE) as i64)
    );
    assert_eq!(naming.count("SELECT list_sequence FROM member_account"), 5);
}

/// Outage boundaries: with a stored newest list past its own `not after`, an
/// older list answers `current_list_needed`; a list at least as new proceeds.
/// The stored endpoints and `not after` are used, not recomputed.
#[test]
fn a_stale_stored_list_needs_a_current_one() {
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    // The stored list (sequence 5) ends at T0 + 2 h; W stays fresh in grace.
    f.refresh(&key(1), &list(5, T0 + 2 * HOUR, &[&key(1), &r()]), T0)
        .unwrap();
    let now = T0 + 3 * HOUR;
    let older = list(4, T0 + 20 * HOUR, &[&key(1), &r()]);
    let before = f.snapshot();
    assert_eq!(
        refusal(f.link(&r(), &older, now).unwrap_err()),
        Refusal::CurrentListNeeded
    );
    let after = f.snapshot();
    assert_eq!((after.0, after.1, after.3), (before.0, before.1, before.3));
    let current = list(6, T0 + 20 * HOUR, &[&key(1), &r()]);
    f.link(&r(), &current, now).unwrap();
    assert_eq!(f.count("SELECT list_sequence FROM member_account"), 6);
}

/// Outage boundaries: a computer removed from the account list that holds
/// an unexpired list and an open ticket, with no other device online, can
/// redeem only until that list's `not after`; its access then ends no later
/// than `not after` plus the grace.
#[test]
fn a_removed_computer_links_only_within_its_lists_lifetime() {
    let late = setup();
    late.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    let held = list(2, T0 + 20 * HOUR, &[&key(1), &r()]);
    assert_eq!(
        policy(late.link(&r(), &held, T0 + 20 * HOUR).unwrap_err()),
        Denied
    );

    let early = setup();
    early.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    early.link(&r(), &held, T0 + 19 * HOUR).unwrap();
    assert_eq!(
        early.fresh_until(&r()),
        Some((T0 + 20 * HOUR + GRACE) as i64)
    );
}

/// Permission changes during enrollment: the new device gets the member's
/// current role; a member that left between issue and redemption refuses it.
#[test]
fn enrollment_follows_the_members_current_rights() {
    let f = setup();
    let bob = key(3);
    let bob_member = f.admit(&bob, "Bob");
    f.register(&bob, [12; 16], [8; 16]).unwrap();
    f.refresh(
        &bob,
        &list(3, T0 + 20 * HOUR, &[&key(1), &r(), &bob, &key(54)]),
        T0,
    )
    .unwrap();
    f.session(&bob)
        .issue_device_ticket(
            &Issue {
                tag: TAG_R,
                id: TICKET,
                hash: ticket_hash(&SECRET),
            },
            T0,
        )
        .unwrap();
    let owner = f.session(&key(1));
    let revision = owner.view().unwrap().revision;
    owner
        .apply(
            [61; 16],
            revision,
            Command::SetAdmin {
                member: bob_member,
                admin: true,
            },
        )
        .unwrap();
    let k = key(54);
    let l = list(3, T0 + 20 * HOUR, &[&key(1), &r(), &bob, &k]);
    let c = f.challenge_for(&k, bob_member, T0).unwrap();
    let mut body = f.redeem_body(&k, &l, Some(c));
    body.member = bob_member;
    f.redeem_with(&k, body, T0).unwrap();
    let people = f.session(&k).view().unwrap().people.unwrap();
    assert_eq!(people.me, bob_member);
    assert_eq!(
        people
            .members
            .iter()
            .find(|p| p.id == bob_member)
            .unwrap()
            .role,
        "admin"
    );

    // The member leaves between issue and redemption.
    let g = setup();
    let carl = key(4);
    let carl_member = g.admit(&carl, "Carl");
    g.register(&carl, [13; 16], [9; 16]).unwrap();
    g.refresh(
        &carl,
        &list(3, T0 + 20 * HOUR, &[&key(1), &r(), &carl, &k]),
        T0,
    )
    .unwrap();
    g.session(&carl)
        .issue_device_ticket(
            &Issue {
                tag: TAG_R,
                id: TICKET,
                hash: ticket_hash(&SECRET),
            },
            T0,
        )
        .unwrap();
    let c = g.challenge_for(&k, carl_member, T0).unwrap();
    let s = g.session(&carl);
    let revision = s.view().unwrap().revision;
    s.apply([62; 16], revision, Command::RemoveMember(carl_member))
        .unwrap();
    let mut body = g.redeem_body(&k, &l, Some(c));
    body.member = carl_member;
    assert!(g.redeem_with(&k, body, T0).is_err());
}

impl Fixture {
    fn challenge_for(&self, k: &SoftwareKey, member: Id, now: u64) -> Result<[u8; 32]> {
        let p = proof(
            self.group,
            k,
            Login::TicketChallenge {
                member,
                ticket: TICKET,
            },
        );
        Ok(self.service.ticket_challenge(&p, now)?.challenge)
    }
}

/// A key that is already a device or a bot, or was ever revoked, never
/// redeems.
#[test]
fn a_used_key_never_redeems() {
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    // The issuer's own key.
    assert_eq!(
        policy(f.challenge(&key(1), TICKET, T0).unwrap_err()),
        Denied
    );
    // A revoked device's key.
    let old = key(5);
    let d = f.add_device(f.owner, &old);
    let s = f.session(&key(1));
    let revision = s.view().unwrap().revision;
    s.apply([63; 16], revision, Command::RevokeDevice(d))
        .unwrap();
    assert_eq!(policy(f.challenge(&old, TICKET, T0).unwrap_err()), Denied);
    // A bot's key.
    let bot = key(6);
    let revision = s.view().unwrap().revision;
    s.apply(
        [64; 16],
        revision,
        Command::RegisterBot {
            name: "Helper".into(),
            key: bot.public_key(),
        },
    )
    .unwrap();
    assert_eq!(policy(f.challenge(&bot, TICKET, T0).unwrap_err()), Denied);
}

/// A ticket has no time expiry: issued a year earlier, it still redeems
/// while its issuer is active and fresh.
#[test]
fn a_year_old_ticket_still_redeems() {
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    let year = T0 + 365 * 24 * HOUR;
    let l = list(400, year + 20 * HOUR, &[&key(1), &r()]);
    f.refresh(&key(1), &l, year).unwrap();
    f.link(&r(), &l, year).unwrap();
}

/// Rule 6: a computer that links again after removal has a new endpoint and
/// tag; its old tag stays removed, and it joins only with a fresh ticket.
#[test]
fn rule_6_linking_again_needs_a_new_tag_and_a_fresh_ticket() {
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    f.link(&r(), &r_list(T0), T0).unwrap();
    f.session(&key(1)).remove_account_device(TAG_R).unwrap();
    // The old tag never takes a ticket again.
    assert_eq!(
        policy(f.issue(&key(1), TAG_R, [37; 16], &[8; 32], T0).unwrap_err()),
        Denied
    );
    // The same computer, linked again: a new identity (endpoint) and tag.
    let again = key(55);
    let l = list(3, T0 + 20 * HOUR, &[&key(1), &again]);
    f.refresh(&key(1), &l, T0).unwrap();
    f.issue(&key(1), [24; 16], [38; 16], &[8; 32], T0).unwrap();
    let p = proof(
        f.group,
        &again,
        Login::TicketChallenge {
            member: f.owner,
            ticket: [38; 16],
        },
    );
    let c = f.service.ticket_challenge(&p, T0).unwrap().challenge;
    let mut body = f.redeem_body(&again, &l, Some(c));
    body.ticket = [38; 16];
    body.secret = [8; 32];
    f.redeem_with(&again, body, T0).unwrap();
    assert_eq!(
        f.count(
            "SELECT removed FROM account_devices WHERE tag=x'14141414141414141414141414141414'"
        ),
        1
    );
}

/// Rule 4: a list for another account cannot link.
#[test]
fn rule_4_a_foreign_list_never_links() {
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    let foreign = TestList {
        signer: chain()[0].clone(),
        account: [0xBB; 16],
        epoch: 1,
        sequence: 9,
        not_after: T0 + 20 * HOUR,
        endpoints: vec![
            (endpoint_of(&key(1)), COMPUTER),
            (endpoint_of(&r()), COMPUTER),
        ],
    }
    .encode();
    let before = f.devices();
    assert_eq!(policy(f.link(&r(), &foreign, T0).unwrap_err()), Denied);
    assert_eq!(f.devices(), before);
}

/// Two redemptions racing on one challenge, by the same key and secret:
/// exactly one links, the other gets the retry answer (the same identity),
/// and only one device is stored.
#[test]
fn a_concurrent_redemption_on_one_challenge_links_once() {
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    let c = f.challenge(&r(), TICKET, T0).unwrap();
    let body = f.redeem_body(&r(), &r_list(T0), Some(c));
    let before = f.devices();
    let start = std::sync::Barrier::new(2);
    let answers: Vec<Redemption> = std::thread::scope(|scope| {
        let race = || {
            let body = body.clone();
            let start = &start;
            let f = &f;
            scope.spawn(move || {
                start.wait();
                f.redeem_with(&r(), body, T0).unwrap()
            })
        };
        let (a, b) = (race(), race());
        vec![a.join().unwrap(), b.join().unwrap()]
    });
    assert_eq!(answers[0], answers[1]);
    assert_eq!(answers[0].state, Linked::Active);
    assert_eq!(f.devices(), before + 1);
    assert_eq!(f.count("SELECT count(*) FROM ticket_challenges"), 0);
}

/// Two different computers racing on one ticket, each with its own
/// challenge: exactly one links; the loser is refused and stores nothing.
#[test]
fn concurrent_redemptions_by_two_keys_link_exactly_one() {
    let f = setup();
    let s = key(52);
    f.refresh(&key(1), &list(3, T0 + 20 * HOUR, &[&key(1), &r(), &s]), T0)
        .unwrap();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    let l = list(3, T0 + 20 * HOUR, &[&key(1), &r(), &s]);
    let bodies: Vec<(SoftwareKey, Redeem)> = [r(), s]
        .into_iter()
        .map(|k| {
            let c = f.challenge(&k, TICKET, T0).unwrap();
            let body = f.redeem_body(&k, &l, Some(c));
            (k, body)
        })
        .collect();
    let before = f.devices();
    let start = std::sync::Barrier::new(2);
    let results: Vec<Result<Redemption>> = std::thread::scope(|scope| {
        let handles: Vec<_> = bodies
            .iter()
            .map(|(k, body)| {
                let (start, f) = (&start, &f);
                scope.spawn(move || {
                    start.wait();
                    f.redeem_with(k, body.clone(), T0)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    let loser = results
        .into_iter()
        .find(|r| r.is_err())
        .unwrap()
        .unwrap_err();
    assert_eq!(policy(loser), Denied);
    assert_eq!(f.devices(), before + 1);
    assert_eq!(f.count("SELECT count(*) FROM ticket_challenges"), 0);
}

/// Plus fixture: an envelope whose `issued_at` is ahead of the server's
/// clock by more than the skew is refused; within it, accepted.
#[test]
fn a_proof_issued_in_the_future_is_refused() {
    use super::testing::{fresh_envelope_at, SKEW};
    let f = setup();
    f.issue(&key(1), TAG_R, TICKET, &SECRET, T0).unwrap();
    let l = r_list(T0);
    let c = f.challenge(&r(), TICKET, T0).unwrap();
    let mut body = f.redeem_body(&r(), &l, Some(c));
    body.fresh = Some(fresh_envelope_at(
        &chain()[0],
        &c,
        &l,
        T0 + SKEW + 1,
        endpoint_of(&r()),
    ));
    assert_eq!(
        refusal(f.redeem_with(&r(), body.clone(), T0).unwrap_err()),
        Refusal::FreshProofInvalid
    );
    body.fresh = Some(fresh_envelope_at(
        &chain()[0],
        &c,
        &l,
        T0 + SKEW,
        endpoint_of(&r()),
    ));
    f.redeem_with(&r(), body, T0).unwrap();
}
