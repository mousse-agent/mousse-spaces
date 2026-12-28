# One order with limited disclosure: the non-editor projection

**Status: a proposal for independent protocol review. Not implemented, not enabled.** Nothing here may be encoded, served or written until it is reviewed and approved. It answers the questions [groups-access-decisions §"One order with limited disclosure"](https://github.com/mousse-agent/mousse/blob/master/docs/plans/groups-access-decisions.md) (#4320) puts to protocol review, for decisions D1–D6. Until then the interim in force is: `log.since` and `log.head` are served to editors only, and non-editors get `cannot_check` (`crates/mousse-spaces/src/log_relay.rs`).

## 1. What leaks today, and why non-editors get nothing

The access log is one hash chain: `head_i = H("head v1", head_{i-1}, entry_hash_i)`. Keeper receipts sign `(group, op, position, prev, entry_hash, head, generation)`. Head proofs sign `(group, position, head, generation, nonce)`.

Even a head proof with no entries leaks to a non-editor:

- **Counts and timing.** `position` goes up for every change, confidential ones included. A member can see roster changes, so subtracting those from the position change gives the number of grants, role edits and device changes. Two successive proofs also bound when those changes happened (D3). The test `paired_histories_with_and_without_private_changes_look_the_same_to_non_editors` shows this: the raw keeper proofs differ between paired histories, while what the relay gives non-editors does not.
- **Holder sets that can be guessed.** `entry_hash` is `H("entry", group, op, seen, author, change)`. **It does not cover the signature.** Suppose a reader knows `head_{i-1}` from an earlier proof, the author and `seen`, and can guess `op`. They can then test candidate changes against `head_i`, for example "a right on bot B, ability *answer*, to {me, Kim}". Small holder sets are few enough to try them all. Today the only protection is that op IDs are unpredictable, and the protocol doesn't require that.
- **Errors.** Before `7c21c2d`, a store member got `unconfirmed` while the keeper was ahead of the server, and refusals that depended on pending removals and devices. Both showed when the log moved. They now get `access_denied` before anything that depends on history.

So the safe non-editor head proof the brief allowed for D6 freshness **cannot be justified** in the current format. It would also not help: with no entries, a non-editor has nothing to check against a head, so freshness binds no decision. Non-editor D6 work stays at `cannot_check`.

## 2. Proposal: a public order of commitments

There is still one signed order. Each position has a **public record**. Only authorized readers see its **confidential body**.

```
body_i      = the signed Entry as today (author signature included)
salt_i      = 32 random bytes, fresh for each position, made by the keeper
C_i         = H("mousse groups-log commitment v1", group, version, generation,
                position_i, P_{i-1}, salt_i, body_i)
P_i         = H("mousse groups-log public head v1", group, version, generation,
                position_i, P_{i-1}, C_i, R_i)
R_i         = root of the effective-rights map after position i (§5)
```

- **Receipt v2** signs `(group, version, generation, position, P_{i-1}, C_i, R_i, P_i)` under a new domain. It drops the op ID and the plaintext entry hash.
  - The op ID moves into the body. The keeper keeps it privately for idempotency, and returns the original receipt only to the authenticated author of that op.
- **Head proof v2** signs `(group, version, generation, position, P, R, nonce)`. The keeper and the witness each sign their own.
- **Who stores what:**
  - The keeper and the writer keep every body and salt durably, for deterministic replay.
  - The witness keeps public records and recomputes `R` (§5); see open question 4 on whether it needs bodies.
  - Bodies are never relayed, except as openings under §4.
- **Hiding.** `C_i` hides its body as long as `salt_i` stays secret: 256 bits of fresh randomness per position, never reused and never derived from anything public. This holds whatever the holder set is, since guessing a body without the salt gains nothing. `P_i` and `R_i` hash only commitments and salted tree nodes. Receipts and head proofs therefore carry nothing that can be checked against a guess.
- **Continuity for everyone.** A member folds public records from a trusted anchor: the genesis, or a saved per-device floor. They check `P_{i-1} → P_i`, consecutive positions, generation and fence order, keeper and witness signatures, and no fork or rollback below the floor. They need no bodies.

## 3. Indistinguishability and padding

Commitments hide contents but not **how many changes happened, or when**. Proposed answer: **fixed-cadence blocks**.

- The writer seals one position per epoch (a period T to be set by review; on the order of seconds). Each position commits to a block of exactly `B` slots, padded with filler bodies of the same size as real ones.
  - A position then counts epochs, not changes.
  - The page size in positions is fixed, so page boundaries don't depend on content.
- **More than `B` changes in one epoch** spill into the next block, so a burst shows only as "the block was full" for longer. Review must choose `B` and T within a leakage budget.
- **Revocation latency.** Removals and revocations take effect at the keeper at once: release is refused from the moment the keeper accepts the change, as today. Only their public commitment waits for the next block. Grants wait for the block before they count.
- **Errors, retries and watches** must not differ between paired histories:
  - A non-editor gets the same refusal codes in the same order, whatever the content.
  - Retries return the original receipt only to the author.
  - Watch events reach non-editors only at block boundaries, and say only "new block".
  - The paired-history test of §1 becomes the acceptance test for every non-editor surface.
- **A fixed-size field alone is not enough.** Without the cadence, timing and counts leak. Without salts, a fixed size still allows guessing.

## 4. Historical openings

- **Editors** (owner and current admins at the confirmed head) can fetch `(body_i, salt_i)` for Group bot rights and roles, and check them against `C_i` (D1).
  - Authority is checked again at every page and at release, as `read_log` does now.
  - A demotion stops further openings. Copies already received can't be recalled.
- **Private conversation records** never enter this order. They stay scoped to their readers. Personal bot grants stay in the owner's sealed stream (D2).
- **Members and runners** get no openings of other people's entries. They get the decision proofs of §5.
- **Guests** get nothing beyond what a member gets: no roster or device history, and only blocks.

## 5. Recipient-specific decisions and completeness after a role change

A runner, or a member about to act, needs to know whether member `m` on device `d` may use ability `a` of bot `b` at head `h`. That answer must cover every role change and revocation, without seeing other people's rights.

- **`R_h` is the root of the effective-rights map at `h`.** It is computed by the shared Rust fold from all bodies, with role membership expanded. That is the same function editors and the gate already run.
  - Key: `k = VRF_keeper(group, b, a, m)`, a verifiable random function under a keeper VRF key named in the owner-signed genesis.
  - Leaf: `H("leaf", salt_leaf, b, a, m, allowed, version)`.
  - This is the structure of Key Transparency and CONIKS: a Merkle prefix tree with VRF-derived indexes.
- **The proof given to the asker:**
  - the VRF output and its proof for `(b, a, m)`;
  - the leaf opening `(salt_leaf, allowed, version)`;
  - the Merkle path to `R_h`;
  - keeper **and** witness head proofs v2 that both sign `R_h` at `h` under a fresh nonce.
- **What the runner checks:** the VRF proof binds the index to exactly `(b, a, m)`. The path binds the leaf to `R_h`. `R_h` is bound into the public chain at a fresh head. Device `d` must be in `m`'s confirmed devices at `h`; the device set is a second map in `R`.
  - Completeness needs no history: `R_h` already reflects every role change up to `h`.
  - A missing or failed proof is `cannot_check`, never "allowed".
  - A non-inclusion proof means "not allowed" only if review accepts it as complete.
- **Not trusting a single assertion:**
  - The witness recomputes `R_h` independently and signs it.
  - Editors can audit any `R_h` from bodies.
  - A keeper that signs a wrong root is caught by the witness at confirmation, and by any editor afterwards.
- **What it leaks:** sibling hashes are salted and VRF indexes look random. A sparse tree still leaks how full nearby subtrees are, and so roughly how many leaves it has. Proposed fix: pad the tree to fixed bucket sizes with salted dummy leaves. Review sets the budget.

## 6. What review must decide

1. The new domains: commitment v1, public head v1, receipt v2, head proof v2, leaf, and the VRF suite. Use an established ECVRF (RFC 9381) implementation, not our own.
2. The block size `B`, the epoch T and the overflow rule, with a measured leakage budget and its effect on availability.
3. Whether the keeper (as proposed) or the author makes the salt. If the author does, a malicious editor could pick a weak one.
4. How the witness recomputes `R` without becoming a second reader of bodies. One option: it receives bodies encrypted to it and keeps them only as long as replay needs. Alternatively the witness only co-signs and editors audit.
5. Migration: existing positions become a v1 prefix, and v2 starts at a fence. Clients must never mix proofs across the boundary.
6. Tree padding and the non-inclusion semantics in §5.

## 7. What is implemented now (no new format)

- Non-editors are refused with `access_denied` before anything that depends on history. A non-editor is anyone the store doesn't know as owner or admin, or whom the confirmed state doesn't name as the owner's or an admin's device (`log_relay::respond`).
  - No head proof, no entries, no `unconfirmed`.
  - The paired-history test runs with zero, one or three confidential changes, and with the keeper ahead of the server. It checks that every non-editor request (cursors 0–8, a huge cursor, the head, a malformed body, an unknown kind) gets byte-identical results. It covers members and guests, on the right device, an unknown device, and as a non-member.
  - With the early refusal removed, the test fails in two places:
    - Its all-`access_denied` check fails.
    - With that check also disabled, the paired comparison still fails, on the history where the keeper is ahead of the server (`0 private, ahead true`). That is the timing leak this change closes.
- Editors keep full pages and head proofs, as before.
- The gate never appends access-log entries (`gate::tests::the_server_writes_no_access_log_entry_so_no_holder_list`), so the server can't write plaintext holders.

## 8. Known gaps outside this note

- `mousse-keeper` still accepts Role and Right appends from the authenticated writer. No server path makes one today. A keeper-side refusal would be a separate, behaviour-only change.
- There is no relay for the witness head proof, so client D6 catch-up holds at `cannot_check` even for editors. Serving it needs a new frame, so it waits for review.
- `group.info` field 6 gives the owner-signed genesis to every member, guests included: owner device key, owner member ID, keeper and witness keys. Whether guests should get it is a product decision.
