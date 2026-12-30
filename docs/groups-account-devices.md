# One member per account on standalone servers

Status: approved design, built and on. The server, the store, the Net checks
and the client operations (`docs/groups-account-devices-client.md`) are in
place, and a server echoes `account-devices` to clients that declare it (see
"As built on the server" below).
The linking rule and the freshness decision below are normative. Covers self-hosted (standalone,
private-server) Groups only. Hosted Groups on Plus already bind every device
of a Mousse ID to its member through the pass (`person_ref`); that stays as
it is.

Mousse Net references are to the revision the desktop pins, `c95069fe`
(`mousse-agent/mousse-net`). That revision is not yet on Net `main`
(`702422a2`): it adds `account.device.remove`, which `main` does not have.
Nothing else this design relies on differs between the two.

## Goal

Groups membership belongs to the account. When one computer joins a Group,
every computer signed in to the same Mousse ID becomes a device of that
member: the ones signed in now, the ones that sign in later, and offline ones
once they reconnect. It is one member with the same roles and channel
permissions. There is no second join, no host approval and no rejoin by hand.

Each device still authenticates with its own key and enrolls its own seal key
for private conversations. Signing out of a computer revokes it. Leaving a
Group removes every device. A revoked device gets no key for any later
private epoch.

Standalone servers keep working with no Plus plan and with no Mousse ID.
People with no Mousse ID keep today's add-device flow, with its link and
comparison code.

## The linking rule (normative)

This rule governs every standalone (self-hosted) Spaces server and overrides
any other text in this document.

1. **A device without verified Mousse ID linkage is its own user.** On a
   standalone server such a device is a separate member, unless it was
   linked through add-device (rule 5).
2. **Nothing is shared automatically.** Membership, roles, permissions and
   bots are never shared between devices because any attribute matches:
   not display names, device names, IP addresses, platforms or anything
   else. The server never compares such attributes to decide membership.
3. **Account-wide behavior needs explicit verified linkage.** A device
   becomes a device of an existing member through the account only with
   both: (a) a Plus-signed account list, verified under the pinned account
   key chain, that names the device, as used for inclusion (§6) and for
   freshness (F3, §4); and (b) a device ticket issued by an active device of
   that same member and redeemed by this device (§2, §7). Neither alone is
   enough.
4. **No implicit linking and no fallback during outages.** When Plus or the
   account list is unreachable, a device never gains another device's
   membership or rights except through a verified list still within its own
   lifetime, as below; nothing else substitutes for one. A suspended account device stays suspended until a
   fresh list verifies (F3) and never falls back to a looser rule. An
   expired, stale, inconsistent or foreign list is refused and changes
   nothing. **New linking** (`Login::DeviceTicket`, the first redemption on
   a computer) requires a **freshness proof bound to a server challenge**:
   the server issues a one-time challenge for that ticket and key, Plus signs
   `mousse-plus-fresh-v1` over that challenge and the list, and the server
   verifies and consumes the challenge in the redemption's transaction
   (Outage boundaries). A list alone, however recent, is not enough, so a
   re-signed list cannot be replayed. A computer can link for the first time
   only if Plus signed a proof over a list naming it within that challenge's
   lifetime (about 10 minutes). New linking is therefore not possible
   while Plus cannot be reached, and an older Plus that cannot produce the
   proof cannot link at all (fail-closed). The F3 grace never applies to new
   linking.
   **Already-linked devices** (refresh and `Login::AccountOpen`) accept any
   list within its lifetime, so existing access continues through an outage
   up to the 48 h bound (rule 6).
5. **Add-device is the only other link.** Today's add-device flow is an
   explicit, per-device, user-confirmed link: the new device asks to join a
   named member, and an active device of that member approves it after both
   show the same comparison code. It is not automatic and is unchanged by
   this design. It is the only way two devices share one member without a
   Mousse ID. Add-device joins and invite joins never contact Plus and work
   with Plus unreachable; standalone per-device joins stay independent of
   Plus.
6. **Unlinking ends sharing.** A device removed from the account list loses
   account-wide access within the F3 bound (at most 48 h offline: 24 h list
   lifetime plus 24 h grace) and is revoked by any other device of the
   member as soon as one sees the change. Linking again needs a new link
   (new endpoint id, new tag) and a fresh ticket; nothing from the earlier
   link is reused.

### Outage boundaries (normative)

The server cannot observe whether Plus is reachable. Two notions of
currency are enforceable: a **freshness proof** answering a one-time
challenge from this server, required for new linking; and a list **within
lifetime** (`now ≤ not after`, at most 24 h after issue), sufficient for
already-linked devices. A list past
`not after` is stale and authorizes nothing. Revocations,
removals and suspensions already recorded on the server always take
precedence over any list or ticket.

**First redemption needs all of:**

1. R's Plus-signed list, verified under the member's pinned key chain,
   within its lifetime, naming R as a kind-1 (computer) member of the same
   account, **with a freshness proof**:
   - R asks the server `TicketChallenge{member, ticket id}` and gets
     `{challenge, expires}`: 32 random bytes, valid about 10 minutes, single
     use, stored server-side and bound to that ticket id and R's key.
   - R's helper calls `account.groups.list{fresh: challenge}`. Plus returns
     the list and `mousse-plus-fresh-v1 {challenge, sha256(list envelope),
     issued_at, endpoint}`, signed by the account key. The helper never
     answers this call from a cache; with Plus unreachable it answers
     `unavailable` and no attempt is made.
   - The first `Login::DeviceTicket` carries `fresh_envelope`. The server
     checks it with `mousse-net-core::verify_fresh(envelope, list envelope,
     challenge, pin)`: the challenge is one it issued for this ticket and
     key, unused and unexpired; the list hash matches; the signature verifies
     under the member's pinned key; the endpoint is the redeeming identity's
     endpoint on that list. A successful redemption consumes the challenge
     in its own transaction. A replayed, expired, replaced, reused or
     foreign challenge, an envelope for another endpoint, or a correctly
     signed envelope over a list that does not name the redeeming endpoint
     is refused with `fresh_proof_invalid` and nothing is stored.
   - **Order of checks.** If the ticket is already consumed by this key with
     the same secret, the server answers the retry (original device
     identity only, §7) before any challenge or envelope check. Otherwise
     the ticket, challenge and list checks apply, so a replayed or used
     challenge is refused.
   - **Serialization and recovery.** The client serializes attempts per
     (ticket, key). A new `TicketChallenge` replaces the open one, so a late
     envelope for the replaced challenge gets `fresh_proof_invalid`. If the
     Plus round-trip outlasts the challenge, the redemption gets
     `fresh_proof_invalid` and the client requests a new challenge on its
     next trigger (start, reconnect, catch-up, push or account change); no
     polling;
2. a ticket issued by a device W of the member that was fresh (F3) and
   neither revoked nor suspended when it issued it, with W neither revoked
   nor suspended at redemption. A known suspension wins: while W is
   suspended the redemption answers `issuer_suspended` and stores nothing.
   The ticket is kept, not voided, and redeems once W recovers; it is
   voided only when W is revoked. Meanwhile R can redeem a ticket from any
   other device of the member that is not suspended. When W recovers, it
   republishes so that R retries (§6, Publishing). If every device of the
   member that could issue is suspended or offline, a new computer waits
   until one of them is fresh again;
3. the ticket still open (not withdrawn, void or consumed), the member
   active and the tag not removed.

Nothing else counts: no names, addresses, platforms, lists without a
freshness proof for this server's challenge, or lists past `not after`.

**What redemption cannot override.** The server applies R's list by the
order rule against the newest list it has accepted for that member, and
stores the evidence of that list: its order, the members digest, the
endpoint ids and kinds it names, and its original `not after` (store, §7).
If R's list is of lower order, the server decides on that stored list
instead, and only while it is within its own stored `not after`: R must be
named in it as kind 1, or the redemption is refused and nothing is stored.
If the stored list is past its `not after`, the answer is
`current_list_needed` and nothing is stored; R joins after presenting a list
at least as new as the stored one. A
revocation the server knows of, through any device's newer list or an
explicit removal, therefore always wins. Revoked and suspended devices stay
refused, and the grace never applies to new linking.

| Case | Allowed only when | Never |
|---|---|---|
| First redemption | conditions 1-3 above: a list within its lifetime and a `fresh_envelope` answering this server's unused, unexpired challenge for that ticket and key | without an envelope, or with a replayed, expired, reused or foreign challenge, or an envelope for another endpoint (`fresh_proof_invalid`); with a list past `not after`, in the grace or not; with a list older than one the server accepted that omits R; with a withdrawn, void or consumed ticket; while the issuer is suspended or revoked; with a stored newest list past its `not after`; for a removed tag |
| First redemption while Plus is unreachable | not allowed: Plus cannot sign a freshness proof, and no cached list substitutes for one | refused, with nothing stored |
| Retry of a consumed ticket (same key and secret) | always answers with the original device identity only; a session follows only if the device is active and fresh now | refreshes `fresh until`, restores a suspended or revoked device, or links again |
| Continued access of an already-linked device (refresh, `AccountOpen`), also during an outage | until `fresh until = not after + 24 h` of the newest list naming it that the server accepted, so at most 48 h after the issue of the newest Plus-signed list naming it | extended by a restart, a retry, a replayed list (a lower order, or the same order with an earlier `not after`, is refused) or a list past `not after` |
| Restart of the client or helper | no list is available until Plus answers (the helper serves only lists verified online in its current run); an already-linked device keeps opening ordinary sessions while the server's `fresh until` holds, since that needs no list; only a refresh needs a list | extends or shortens existing access before the 48 h bound; serves a list stored before the restart |

**Residual window for new linking.** A computer can link for the first
time only with a proof Plus signed over a list naming it within that
challenge's lifetime. A removal Plus had already applied before signing
prevents linking: the signed list no longer names the computer. A removal
applied after signing but before redemption is bounded by the challenge
lifetime (at most about 10 minutes); after that the computer's access
follows the usual F3 bound, ending by `not after` + 24 h of the newest list
naming it, and any other device of the member revokes it once it sees the
removal (rule 6). A computer that was already linked keeps access until
`not after` + 24 h of the newest list naming it.

The alternative, letting a first redemption proceed without a freshness
proof (any list within its lifetime, so new linking works during an
outage), is an open owner decision (decision 7).

## What exists today

### Spaces (this repository)

- A member is a person with several devices: `members` and `devices` in
  `crates/spaces-store/src/schema.sql:12-26`. Roles and channel membership
  hang off the member, so every device of a member has the same rights.
- Add device: a device of the member shows a link
  (`spec/locators.md:41-43`). The new key sends `Login::AddDevice{member}`
  (`crates/spaces-core/src/wire.rs:273-277`); the server keeps the request
  for ten minutes (`crates/spaces-store/src/devices.rs:17`, `:120-180`) and
  only an active device of the same member approves it (`ApproveDevice`,
  `crates/spaces-store/src/apply.rs:101-102`, `:445-446`;
  `devices::approve`, `devices.rs:89-117`) after both screens show the same
  comparison code. The server never adds a device on its own.
- `MAX_LISTED` (`devices.rs:20`) is the page size of `groups.devices`
  (`devices.rs:196-212`), not a limit on devices per member. Nothing caps
  devices per member today.
- Revocation: `RevokeDevice` is allowed for the owner and for the member's
  own devices (`apply.rs:94`). It marks the device revoked, drops the
  member's open add-device requests and calls `private::forget_device`
  (`apply.rs:447-462`). An owner's last active device cannot be revoked
  (`apply.rs:449-457`). A revoked key stays bound to its row, so it can never
  apply again (`new_key`).
- Every request of a session looks its principal up again and refuses a
  revoked device or an inactive member (`crates/spaces-store/src/lib.rs:129-145`),
  so a revoked device's open session fails on its next request.
- Every action, `RevokeDevice` included, needs a session, and a session
  needs a login proof signed by the device key over a fresh server challenge
  (`crates/spaces-core/src/wire.rs:378-405`;
  `crates/mousse-spaces/src/dispatch.rs:886-1007`). A device that has deleted
  its key cannot revoke itself today.
- `TransferOwner` needs the successor's signed acceptance
  (`spec/local-owner-transfer.md`), so it cannot complete with the successor
  offline. Standalone Groups have no owner recovery.
- `forget_device` (`crates/spaces-store/src/private.rs:1563-1580`) moves the
  member's private conversations to a new epoch **only if the revoked device
  had enrolled a seal key**. A device that never enrolled had no key record
  sealed to it, so no epoch changes. Both cases need tests.
- Hosted binding: an unknown key with a Plus pass for a `person_ref` that maps
  to exactly one active member is bound to it
  (`crates/spaces-store/src/managed/binding.rs:515-571`). Standalone files
  never get these columns (`binding.rs:22-23`).
- Signing out: `groups.hosted.clear` drops hosted bindings and leaves
  standalone Groups untouched
  (`crates/mousse-spaces-client/src/groups/hosted.rs:696-698`). Nothing
  revokes a standalone device on sign-out.
- Features: a client lists optional features in `hello` field 3 and the
  server echoes the ones it serves (`crates/mousse-spaces/src/dispatch.rs:376`;
  names in `crates/spaces-core/src/wire.rs:32-38`).

### Mousse Net at the pinned revision

- **The account device list is signed by Plus.** A device signs a member
  statement (its own consent, binding its identity and agreement keys);
  Plus signs the list of an account's members with an account signing key
  that devices pin on first use and follow through chained rotations
  (`crates/mousse-net-core/src/account.rs:1-24`;
  `docs/account-trust-design.md` §4.1-4.3). The module says plainly that
  this is the one place Plus is a trust anchor.
- The older device-rooted roster, where one computer was the authority, is
  rejected (`account-trust-design.md:875-879`, §12). There is no authority
  computer and no user root to build on.
- **What Plus can do** (§6.1): its operator, or a thief of the account
  signing key, can add a member it controls to any account; account takeover
  gives the same power. A list names only devices that signed their own
  statement, so Plus cannot put a real device into another account (§6.2).
- **Freshness** (§5.3): a list lives at most 24 hours (`not after`). Removal
  reaches an online computer within seconds; a computer that cannot reach
  Plus fails closed at `not after`; after a restart nothing account-based is
  granted until a fresh list verifies online.
- **Recovery** (§4.3): if Plus loses its key or starts a new chain, devices
  stop account access (`key_changed`) and recover by signing out and in again.
- **Computer-to-computer access is not automatic for everything.** A
  computer gets an automatic grant from another computer of the account only
  when the receiving desktop has **Connect automatically to my other
  computers** on (the default) and enforces the account computer policy;
  otherwise only an explicit local choice or request counts
  (`crates/mousse-net-core/src/grants.rs:1141-1201`; §17). Such a grant
  starts at role `work`, with bot access off. A Groups design cannot assume
  general Bridge access between a person's computers.
- **Durable, sealed storage on Plus.** Plus keeps directory slots and inboxes
  whose contents it cannot read: keys come from a pair secret both devices
  derive by ECDH of their agreement keys
  (`crates/mousse-net-core/src/pairmail.rs:1-18`; §7.1). An account pair of
  computers gets a directory slot each way (§17), but account pairs get **no
  inbox** today: the slot carries a zero inbox id and no deposit token
  (§7.1-7.2, `account-trust-design.md:571-572`, `:600-603`). Inboxes exist
  only for manual pairings, and the helper consumes their mail itself
  (removals; `crates/mousse-helper/src/engine/mailbox.rs:1-22`).
- **Plus storage rules** (`docs/phase34-design.md` §A.5-A.6). Mail is at
  most 8 KiB and **expires after 30 days**. A directory slot holds one sealed
  value of at most 4 KiB, can be written only by the endpoint that created
  it, has **no time limit**, and goes only when its writer deletes it or
  unlinks; deletions are durable and a deleted slot id never comes back.
  Slots per endpoint are capped by a Plus setting
  (`MOUSSE_PLUS_DIR_SLOTS_PER_ENDPOINT`). Slot reads are anonymous. Sealing
  has no associated data (`pairmail.rs:13-15`), so any binding must be inside
  the sealed bytes.
- Phones are client apps (kind 0): each computer asks once before a phone
  gets access (§15), and phones get no inbox.

### What this means

With a Mousse ID, "the computers signed in to this account" is exactly the
Plus-signed list. There is nothing else to check it against. Any design that
adds devices because they are on the account inherits Plus as the authority
for which computers are the person's, with the exposure in §6.1. Without a
Mousse ID there is no account, and today's add-device flow is the only way.

## Options

### (a) Siblings approve each other through add-device, live

The new computer sends `Login::AddDevice{member}`; a computer of the member
that is already in the Group approves it without the code after checking
that the applicant is on the verified list.

- Needs both computers online within the ten-minute request window, and a
  Groups-specific way to send the request across (Bridge is not guaranteed).
  It fails the "offline devices once they reconnect" rule. Rejected as the
  main path; see the fallback below.

### (b) The Groups server verifies Plus-signed lists

The server pins the account signing key, binds a member to an account id,
and adds any device a current list names.

- Works with every sibling offline, but puts Plus's trust anchor and an
  account identifier on every self-hosted server that opts in, and makes the
  server fetch or receive lists that expire every 24 hours. A self-hosted
  owner who chose a private server now trusts Plus for membership directly.
  Rejected **for admission**. The same list check is reused below only to
  bound how long a device the account dropped keeps access (freshness mode
  F3), because nothing weaker meets the owner's rule for a stolen computer.

### (c) An account key on the person's devices

The previous version of this document. It assumed a device-rooted authority
computer and root key; at the pinned revision those do not exist, and Net
rejected that model (§12). Rejected.

### (d) Account-scoped discovery and device tickets

The reviewer's direction, made concrete:

- The person's devices use the existing verified list to decide **which
  computers to include**, and leave the Group's address and a **device
  ticket** for each one in a **sealed Plus directory slot** that only the two
  computers can read and that has no time limit.
- The Groups server never admits a device because of the account. It only
  adds a device that presents a ticket an active device of that member
  created, which is today's rule ("only the member's own device adds a
  device") moved in time. Under F3 (decided, §4) it does
  see the account id and the account's device list, to bound access.
- People with no Mousse ID keep add-device.

## Recommendation: (d)

The default below is meant to meet the owner's rule as stated: every
computer of the account is included, with no switch, and no computer keeps
access after it signs out or is removed from the account. Each place where
meeting the rule costs something is in "Deviations the owner may choose".

### Trust model, stated plainly

- **With a Mousse ID, Plus decides which computers are the person's.** Plus,
  its operator, a thief of the account signing key, or whoever takes over
  the account can add a computer it controls to the list. The person's
  computers then leave it a ticket, and it joins every Group of that member,
  including private conversations once it enrolls a seal key. This is the
  exposure Net already accepts for work access (§6.1), extended to Groups
  content. Every device of the member shows a notice and the Group's device
  list marks the device "added from your Mousse ID"; that is how the person
  finds out.
- **Without a Mousse ID** nothing changes.
- **Account recovery:** `key_changed` or a lost account stops new inclusions
  until the person signs in again. Under F3 (decided,
  below) account-registered devices also stop being fresh and are suspended
  until a list verifies again.
- **Malicious Groups server:** can refuse, withhold or add devices, as today
  (the server is already trusted with standalone membership).

### 1. Registration: every device of the member gets a tag

A **membership record** is kept on every device of the member; there is no
authority computer. It holds `{group, member, descriptor, tag key}`, where
`group` and `member` are typed 16-byte ids. The **descriptor** format is
owned by Spaces (this document), not by Net; Net carries it as opaque bytes.
It holds only the server URL and the server key (its fingerprint, with the
existing trust mode and optional TLS pin): no ids, no names, display names
or other display data, and never a bearer secret. Each id lives in exactly
one place.

The **tag** of a computer in one membership is
`HKDF(tag key, "spaces/account-tag/v1" ‖ endpoint id ‖ identity key)`, 16
bytes. Any device that holds the record computes the same tag for the same
computer, so it can find, withdraw or remove what any other device did,
even after that computer's own slots are gone.

Registration, for the device that joins (or creates) the Group and for every
device the member already has:

1. Right after a join or creation, the device makes the tag key (32 random
   bytes) and calls `RegisterAccountDevice{tag, tag key id, revoke
   statement}` on its session, where `tag key id = SHA-256(tag key)[..16]`.
2. The server keeps one tag key id per member, **first registration wins**.
   A device whose tag key id differs gets `tag_key_mismatch`: it takes the
   tag key from another device's slot (§6) and registers again. Until then
   it is an ordinary device, revocable by session as today.
3. **Migration:** a member that already has several devices from add-device,
   or a device that joined before this feature, registers the same way the
   first time it runs with the feature and the server echoes it. A device
   that is not on the person's account list (added by hand from a computer
   with no Mousse ID) never registers and stays an ordinary device.

So the original joining computer has a server-side tag like every other, and
removing it from the account revokes it exactly like any other computer.

### 2. Tickets that wait as long as the recipient needs

A ticket is a server row: `{id, member, issuer device, recipient tag,
SHA-256(secret), state}`. There is **no time expiry**. It stays redeemable
while all of these hold: the issuer device is active, the member is active,
the recipient tag is not removed, and the ticket is not consumed or
withdrawn. Each device of the member issues at most one open ticket per
recipient tag, so a recipient that comes back after a year still finds one
from any device that is still active.

The ticket secret travels only in the sealed slot from the issuer to that
recipient (§6). Removal of the recipient from the account withdraws its
tickets (§3). Removal of the issuer voids the issuer's tickets; the other
devices' tickets remain.

Example: A joins, leaves a ticket for B in A's slot for B, and goes offline.
After 48 h without a fresh list A is suspended (F3). B comes back 15 days,
or 15 months, later: the slot is still there (slots have no time limit) and
the ticket is still open (A is not revoked), but while A is suspended B's
redemption answers `issuer_suspended` and B keeps the offer pending. B
enrolls as soon as A refreshes (A's republish raises `groups.slots.changed`
at B), or as soon as another device of the member that is not suspended
issues B a ticket. If no device of the member that could issue is fresh, B
waits; that is the availability cost of the suspended-issuer rule. A cannot
sign out in between and strand B: sign-out waits for the handoff condition
in §3.

### 3. Revocation that survives sign-out and restart

At registration each device signs a **revoke statement**
`{v:1, "spaces/revoke/v1", group, member, device}` with its device key and
gives it to the server with `RegisterAccountDevice`; the device keeps its own
copy. The statement can only revoke that one device, so it is safe to keep
after every other key is gone.

- **Handoff condition, checked atomically by the server.** Signing out
  sends `Login::RevokeStatement{statement, handoff: true}`. In one immediate
  transaction the server revokes the device only if, **after** that
  revocation, every tag of the member that has any ticket and is neither
  bound nor removed still has an open ticket from an active issuer, and the
  Group still has an active owner device (the new owner's, after a
  transfer); otherwise it changes nothing and answers
  `handoff_needed` with those tags. Two computers signing out at once are
  serialized: the second finds the first's tickets void and is refused, so
  an offline third computer is never stranded. Before sending, the client
  also checks that every computer on its list has a ticket row or is bound
  (the server does not know the list); a computer that appears later is
  served by the devices that remain. A device writes its slots before it
  issues a ticket, so an open ticket means its offer is stored.
- **Two-phase sign-out.** Nothing irreversible happens in any Group until
  every Group is ready. A durable **sign-out journal** records the phase and,
  per Group, the decision and what is done.
  1. **Prepare (reversible, nothing changes on any server).** For every
     Group, the computer collects the person's decision for the §5 cases
     (wait for another computer, transfer to a named member, delete a
     sole-member Group), collects the successor's signed acceptance for each
     transfer (acceptance alone changes nothing), and asks each server
     `Login::RevokeStatement{statement, handoff: true, check: true, plan}`.
     `plan` is the confirmed plan for that Group: `none`, `transfer{successor,
     acceptance}` or `delete`. The server evaluates the state **after** the
     plan and answers `ready` or why not, changing nothing:
     - `none`: the handoff condition holds after revoking this device.
     - `transfer`: the acceptance is valid and current for this owner and
       successor, the successor is an active member with an active device,
       and the handoff condition holds with the successor as owner.
     - `delete`: the caller is the owner and may delete the Group; no
       handoff condition applies, since the Group ends.
     While any Group is not ready (`handoff_needed`, an unreachable server,
     an acceptance still missing), the computer stays fully signed in and
     shows "Waiting for <computer> to join <Group> before signing out", with
     Wait, Cancel, and **Sign out now**. It checks readiness again on the
     Group's live change events, on reconnect and when the account list
     changes; there is no timer. **Cancel** in this phase discards
     the journal and leaves every Group exactly as before.
  2. **Commit point.** When every Group is ready, the journal is marked
     `committed` and saved. From here sign-out only rolls forward; Cancel is
     no longer offered.
  3. **Commit, per Group**, each step idempotent by its operation id:
     - `delete`: run `DeleteGroup`. That is terminal: no revocation follows;
       delete the Group's local state and mark it done.
     - `transfer`: run `TransferOwner` first, record it in the journal, then
       send the revocation with `handoff: true`. If the transfer is refused
       at commit (the acceptance expired, the successor left or lost its
       devices), that Group waits: the computer stays signed in for it, keeps
       its keys, and asks for a new acceptance or another successor (or Sign
       out now); Cancel is not offered.
     - `none`: send the revocation with `handoff: true`.

     Once the server answers `revoked`, delete that Group's local state
     (below) and mark the Group done. A Group refused at this
     step (another device signed out between prepare and commit) keeps its
     keys and waits, retrying on the Group's live change events and on
     reconnect (no timer), with only Sign out now offered for it; the
     Groups already done stay done and the sign-out is still finishing, not
     cancelled. The Plus sign-out runs last, when every Group is done,
     because an unlink deletes this computer's slots.
- **Interrupted sign-out.** On start, the computer reads the journal. A
  crash in **prepare** changed nothing: the journal is discarded and the
  computer shows "Sign-out was interrupted" with Sign out again. A crash
  after the **commit point** rolls forward: every Group not marked done
  repeats its steps (a transfer or deletion already applied answers as
  applied, a revocation already applied answers `revoked`), then the Plus
  sign-out runs. Each step is idempotent, so a crash between any two steps
  resumes to the same end state.
- **Sign out now and forced unlink** skip prepare: the journal is written
  `committed` with `handoff: false` for every Group, and every Group's local
  state is deleted at once.
- **Deleting a Group's local state.** When a Group is done, or for Sign out
  now and a forced unlink, the computer: deletes
  that Group's device key, seal key, membership record and unsent replies,
  and its offers for it; for Sign out now and forced unlink, it first puts
  the revoke statement (with `handoff: false`) in a durable outbox. Its
  Groups slots go when the last Group is done. From then on it cannot act in
  that Group, even before a server hears of a queued revocation. The outbox
  survives restarts and sends the statement to each server until a definite
  answer. The server checks the signature against the device's stored key,
  then runs the same path as `RevokeDevice` (drop requests,
  `forget_device`), opens no session, and answers `revoked` again for any
  repeat.
- **Removed from another device** (`account.device.remove` at the pin, or
  the dashboard). Every other device of the member that sees a verified list
  without X calls `RemoveAccountDevice{tag of X}` on its session. That one
  action withdraws X's open tickets and revokes the device bound to that
  tag, atomically, and marks the tag removed. It is idempotent. X itself,
  once it sees it was unlinked, runs the sign-out steps above.
- **Private conversations.** `forget_device` moves the member's
  conversations to a new epoch when the revoked device had enrolled a seal
  key; a device that never enrolled had nothing sealed to it and changes no
  epoch. Either way no later key reaches it.
- **Existing sessions.** Each request rechecks the device, so a revoked
  device's next request fails; its live streams must close too.

### 4. Freshness: how long a dropped computer can keep access

Honest sign-out above leaves no access once each Group has handed off. The hard case is a computer
removed from the account while someone else holds it (stolen) and keeps it
away from the person's other devices. Three modes:

- **F3, decided: the server checks the account list.** The grace is 24 h, so
  a dropped computer keeps at most 48 h of offline access in total (24 h list
  lifetime plus 24 h grace). Each
  account-registered device binds its Net identity at registration (a new
  Net typed record, `mousse-account-groups-device-v1`, in which the identity
  key signs the Groups device key and Group id) and then presents, whenever
  its helper has a newer online-verified list, that Plus list naming it
  (`RefreshAccountDevice{list, key chain}`); ordinary opens need no list
  while the server's `fresh until` holds. The server pins the account key
  chain per member on first use, as Net devices do, accepts lists by Net's
  own order rule (below), and keeps `fresh until = not after + grace`. A
  device past `fresh until` is **suspended**: no ordinary session, and no key
  record of a later private epoch is sealed to it.
  - **Order rule, the same as Net's** (`mousse-net-core/src/account.rs:889-900`,
    `account-trust-design.md:305-312`). The server keeps per member the last
    accepted `(epoch, sequence)`, the digest of its members array and its
    `not after`. It refuses a lower order; at the same order it refuses a
    different members digest (`inconsistent`) or an earlier `not after`, and
    accepts the same members with the same or a later `not after`. Plus
    refreshes a list at the same order every day when nothing changes, so
    this is how a device renews with no change on the account.
  - **Recovery after suspension.** A suspended device cannot open an
    ordinary session, so it opens with `Login::AccountOpen{list, key chain}`:
    the same signed login proof over a fresh challenge as `Login::Open`,
    carrying the list. In one transaction the server checks the device is
    registered, not revoked and its member active, applies the list by the
    order rule, and opens the session only if the device is now fresh. A
    revoked device is refused as before. An account device that has an
    online-verified list may use this login on any open, so renewal and
    recovery are one path; without one, it opens ordinarily while fresh.
  - **During suspension** the device's seal key is kept. Key records of
    epochs that began while it was suspended were not sealed to it, so it
    cannot read private replies from that window; it reads again from the
    first epoch after it recovers (the next send moves the epoch, as for any
    change in sealed devices). Whether to reseal the missed window to it is
    decision 5. A dropped computer therefore
  loses access at most 48 h after removal (24 h list lifetime plus 24 h grace),
  even if no other device of the member ever comes online; a person who uses
  one computer alone keeps access as long as that computer reaches Plus.
  Cost: the server learns the account id and the whole Plus list (every
  member statement and platform of the account, however many devices it
  has: Net lists have no member cap), which
  links the person across Groups and servers, and trusts Plus's key for
  freshness (never for admission); a Plus outage longer than 24 h plus the
  grace suspends the member's account devices in every Group, as it ends
  account grants in Net (§5.3).
- **F2 (not chosen): siblings renew a lease.** Another device of the member renews each
  account device at least every N days; the server learns nothing about the
  account. A person who uses one computer for longer than N days while the
  others stay off loses access on it.
- **F1 (not chosen): no bound.** A dropped computer keeps access until another device of
  the member or a Group admin revokes it.

F3 is the only mode that meets the rule both for a stolen computer and for a
person who uses one computer alone. The owner chose F3 with a 24 h grace.
F2 and F1 are not part of the design.

### 5. Sign-out on the owner's last device

The server refuses to revoke the owner's last active device. Since every
computer of the account is included, the owner normally has other devices.
Sign-out handles the rest so that no access is kept:

1. **Another computer of the account is listed but has not redeemed yet.**
   This computer is the only issuer, so the handoff condition does not hold:
   sign-out waits, keys and slots kept, until the server shows that computer
   bound (confirmed enrollment), then revokes this one, which now succeeds
   because the owner has another device. The person can instead pick case 2
   or 3, or Sign out now.
2. **No other computer, and other members exist.** In prepare, the person
   names a member to transfer to and sign-out waits for that member's signed
   acceptance (or is cancelled); `TransferOwner` runs only after the commit
   point.
3. **No other computer, and the owner is the only member.** In prepare, the
   person confirms deleting the Group (or cancels); the deletion runs only
   after the commit point.
4. **Forced unlink** (dashboard, account deleted, `key_changed`), which
   cannot ask: the computer deletes its keys as in sign-out. In cases 2 and 3
   the Group is left with no usable owner device and no recovery. That loss
   is the cost of keeping no access; keeping the owner key is a deviation.

### 6. The Groups slot contract (the transport)

Offers travel in **Groups slots**: Plus directory slots with their own
derivations. Plus needs slot storage that grows with use and a replayable
`groups.slots.changed` event with a per-writer sequence and catch-up (below);
Net core and the helper need the derivations and helper operations the
desktop calls.
Mail is not used: it expires after 30 days, slots do not.

Each writer W keeps two kinds of slot, so storage grows with memberships
plus computers, not with their product:

- **One recipient slot per reader R**, fixed size. Take the account pair
  secret of the direction in which W is the calling computer (§17 gives each
  direction its own). Id `HKDF(pair, "mousse-groups-recipient-v1")`, key
  `HKDF(pair, "mousse-groups-recipient-key-v1")`. Sealed contents:
  `{v:1, purpose:"groups-recipient", account, writer endpoint, writer
  identity, reader endpoint, reader identity, sequence, book key, book
  generation, chunk count, ticket seed}`. The ticket seed (32 random bytes)
  is for R alone.
- **A book of chunks**, one per writer, shared by all its readers. Chunk `i`
  of generation `g` has id `HKDF(book key, "mousse-groups-book-v1" ‖ g ‖ i)`
  and key `HKDF(book key, "mousse-groups-book-key-v1")`. Sealed contents:
  `{v:1, purpose:"groups-book", writer endpoint, writer identity,
  generation, index, count, entries}`, each entry `{group, member,
  descriptor, tag key}` with `group` and `member` as typed 16-byte fields
  (about 250 bytes, so about 15 per 4 KiB chunk). The helper derives ticket
  ids and secrets from `group ‖ member` and never reads the descriptor.
- **Tickets.** W's ticket for R in a membership has
  - ID `HKDF(ticket seed of R, "spaces/ticket-id/v1" ‖ group ‖ member)`,
    first 16 bytes, and
  - secret `HKDF(ticket seed of R, "spaces/ticket/v1" ‖ group ‖ member)`.

  Both come from the seed W gave R alone, so R derives the ID and secret of
  W's ticket for every entry of W's book with nothing else delivered, and no
  other reader of the book can derive them. The seed is per writer and
  recipient, so the ID also names the issuer. W registers both with
  `IssueDeviceTicket{tag, id, hash}`; issuing the same ID and hash again
  returns the same ticket. A new seed (a new link of R) gives new IDs.
- **Publication, then issuance.** W writes the book entry and R's recipient
  slot first, then issues the ticket, so an open ticket always has a stored
  offer. R may therefore read an offer whose ticket is not on the server
  yet, and issuance does not change the book. R keeps every offer it has not
  redeemed in a durable **pending list**, per writer and membership. Net's
  publish is idempotent, so after the issuance succeeds W signals it
  explicitly with `groups.slots.publish{entries, issued: [reader
  endpoint…]}`: for each listed reader the helper bumps that reader's
  recipient-slot sequence with the same book and generation, which raises
  `groups.slots.changed` at R. There is no bump on withdrawal: R learns of
  it from the server's `void` or `withdrawn` answer to its next redemption
  attempt and drops that offer. A changed link (a new seed) changes the
  generation, so it is an ordinary write. R retries
  `Login::DeviceTicket` for its pending offers on that event, on start, on
  reconnect to the Group's server, and on every read of W's recipient slot,
  independently of book changes; there is no timer. `ticket_unknown` keeps
  the offer pending, and so does `issuer_suspended` (until W's recovery
  republish, §6); `void`,
  `withdrawn` or `consumed` by another key drops this writer's offer (R
  tries the other writers' offers); success ends the retries for that
  membership. R drops a pending offer when W leaves its list, when W's book
  no longer holds the entry, or when the server shows R bound.

Rules:

- **Purpose separation.** All infos above differ from each other and from
  the directory, mail and caller derivations, so no slot of one kind parses
  as another.
- **Authenticated sender and recipient.** Only W and R can derive the
  recipient slot's key (ECDH of agreement keys on the Plus-signed list; Plus
  holds public keys only), and only the endpoint that created a slot can
  write it. Sealing has no associated data, so the sealed bytes carry the
  bindings; R refuses a recipient slot that does not name itself as reader
  and the expected writer, and a chunk whose writer, generation or purpose
  differs from the recipient slot that pointed to it. Plus cannot reflect a
  slot to its writer: the direction secret and the reader field differ.
- **Eligibility.** W writes a recipient slot only for kind-1 computers on its
  current verified list that it has not blocked. R reads only slots of
  computers on its own current verified list; an expired list stops reading,
  it does not delete records.
- **Capacity: no limit.** All Groups limits are removed, so this design adds
  no cap on memberships, chunks or offers. W uses `ceil(memberships / 15)`
  chunks plus one recipient slot per other computer on its list (the list
  is Net's, not a new bound), and the book grows with every membership.
  The only outside bound is Plus's per-computer directory slot allowance
  (`MOUSSE_PLUS_DIR_SLOTS_PER_ENDPOINT`), a Plus quota that the Plus work is
  removing under the same owner decision. **Plus must provide** a slot
  allowance that grows with use, or no per-endpoint slot cap, so the book
  can always grow (a dependency, below).
- **Storage failure.** If Plus still answers `quota`, that is a storage
  failure, not a limit: W writes nothing partial, keeps the previous
  generation, retries on its next change, start or reconnect (no timer),
  and every device of the account shows
  "Plus couldn't store your Groups list; some of your computers can't be
  added to every Group yet".
- **Publishing.** W publishes through the helper with
  `groups.slots.publish{entries, issued}`. `entries` is W's full set of
  `{group, member, descriptor, tag key}`; publishing the same entries again
  writes nothing. A changed entry set or a changed link starts a new
  generation (below). `issued` lists the readers for which a ticket was
  just issued; for each, only the recipient-slot sequence rises (same book,
  same generation), raising `groups.slots.changed` at that reader. A
  withdrawal publishes nothing.
- **Republish on issuer recovery.** When W becomes fresh again after a
  suspension (a refresh or `AccountOpen` accepted by the server), it calls
  `groups.slots.publish{entries, issued: [every reader with an open ticket
  from W]}`. Each listed reader's recipient-slot sequence rises, raising
  `groups.slots.changed`, and R retries its offers pending on
  `issuer_suspended` on that event. No polling is involved.
- **Writing a new generation.** W writes every chunk of the new generation,
  then each recipient slot (pointing to it), then deletes the old chunks. A
  reader therefore sees either the old or the new book complete. A reader
  that finds a chunk missing (a write in progress) keeps what it has and
  resumes on the next trigger (see Resumable reads).
- **Rotation.** When a computer leaves W's list, W moves to a new generation
  under a new book key and deletes that computer's recipient slot. The
  removed computer keeps the old book, which holds only what it already
  knew as a device of the member, and it never had another reader's seed.
- **Retention.** Slots last until W rewrites or deletes them, or W unlinks.
  W drops an entry once every listed computer is bound for it on the server.
- **Acknowledgement and duplicates.** None needed: slots are state, not
  messages. W learns of redemption from the server (ticket consumed). R
  keeps the highest `sequence` per writer and ignores older recipient
  slots, and deduplicates by `(group, member)`. Redeeming twice gives the
  same result (§7).
- **Change events, replayable.** For each pair of writer W and reader R,
  Plus keeps a change counter that rises on every write or delete of a
  Groups slot W keeps for R or of W's book. The push event is
  `groups.slots.changed{writer, seq}`: it carries only the writer's endpoint
  id and the sequence, never Group ids, server addresses, names or slot
  contents. Plus delivers it only to computers of the same account as the
  writer, and it is replayable by sequence. R stores the last `seq` it fully
  processed per writer. On every connect or reconnect to Plus, and on an
  account or list change, R asks Plus for the current counters of all
  writers for it (catch-up) and processes every writer whose counter is
  above its stored one. A missed push is therefore recovered at the next
  connect or account event, and no event needs to be held by Plus forever.
- **Rights after a refresh.** On every refresh trigger (push, catch-up,
  reconnect, account or list change) the client re-reads its membership,
  role and channel rights from the Group's server before acting, and never
  reuses rights cached before the trigger.
- **Cadence, with no periodic polling.** R reads a writer's recipient slot
  on start, on catch-up and on a push for that writer, and reads the book
  only when the generation or sequence changed. A healthy idle connection
  with no events does no work.
- **Resumable reads.** R advances its stored `seq` for a writer only after it
  has read that writer's recipient slot and every chunk of the generation it
  points to, and stored the offers. A read cut short (a chunk missing during
  a write, a lost connection, a crash) leaves the writer pending at the old
  `seq`, and the next trigger for that writer, or the next catch-up, resumes
  it.

### 7. Ticket and device transitions (authoritative)

All transitions run in one immediate SQLite transaction on the Group's
server, so each has exactly one outcome. Every row names its Group (the
file), member, issuer device and recipient tag; a ticket is redeemable only
for that member and tag.

| Action | Precondition | Effect | Repeat |
|---|---|---|---|
| `RegisterAccountDevice{tag, tag key id, revoke statement}` | session of an active device of the member; tag key id equals the member's (or none yet) | tag bound to the caller's device, statement stored | same answer |
| `IssueDeviceTicket{tag, id, hash}` | session of an active registered device that is fresh (F3) and not suspended; tag not removed and not bound | open ticket under the given ID; replaces the issuer's earlier open ticket for that tag | same ID and hash: the same ticket; same ID, other hash: `denied` |
| `TicketChallenge{member, ticket id}` | the ticket is open and its tag not bound; the caller's key is new | a 32-byte challenge stored with the ticket id, the caller's key and `expires` (about 10 minutes); at most one open challenge per ticket and key: a new one replaces it, and the replaced challenge is refused afterwards | a new challenge each time |
| `Login::DeviceTicket{member, ticket, secret, list, chain, binding, fresh_envelope}` | ticket open; issuer neither revoked nor suspended (suspended: `issuer_suspended`, ticket kept, nothing stored); member active; tag not removed and not bound; key new (`new_key`); the list verifies under the member's pinned chain, names this device as kind 1 of the same account, is applied by the order rule (a lower-order list defers to the server's stored newest list, which must be within its own stored `not after` and name the device by endpoint id; if the stored list is past its `not after`, `current_list_needed` and nothing stored), is within its own lifetime (the grace does not apply); checks run in this order: (1) if the ticket is already consumed by this key with the same secret, the retry answer below applies and no envelope or challenge is checked; (2) otherwise, on a first redemption `fresh_envelope` passes `verify_fresh` against this server's unused, unexpired challenge for this ticket and key, with the endpoint of the redeeming identity (otherwise, including a replaced, expired or used challenge or a list that omits the redeeming endpoint, `fresh_proof_invalid`, nothing stored), and the challenge is consumed only by a successful redemption, in this transaction; a retry of a ticket already consumed by this key needs no envelope; and names the identity that `binding` (`mousse-account-groups-device-v1`) ties to this key; otherwise nothing is stored | device inserted, fresh until `not after` + grace; tag bound to it; ticket `consumed` with `consumed by = key` and the device id; the tag's other open tickets `void`; session opened | same key and secret (ticket consumed by that key): returns only the original device identity, idempotently, and changes nothing; a session opens only if that device is now active and fresh (F3), otherwise the answer is `suspended` or `revoked` with no session; another key: `denied`; no such ID: `ticket_unknown`, nothing stored |
| `RemoveAccountDevice{tag}` | session of an active device of the member | open tickets for the tag `withdrawn`; the bound device revoked (`forget_device`); tag `removed` | no-op |
| `Login::RevokeStatement{statement, handoff, check, plan}` | signature valid for that device's key; with `handoff: true`, the handoff condition holds after the revocation | with `check: true`: evaluates the state after `plan` (`none`, `transfer`, `delete`) and answers `ready` or why not, nothing changes; otherwise the device is revoked as `RevokeDevice` and its open tickets `void`, or `handoff_needed` and nothing changes | `revoked` |
| `Login::AccountOpen{list, chain}` (F3) | signed login proof; device registered, not revoked; member active; list verifies under the pinned chain, passes the order rule and names the device | list applied; `fresh until` advanced; session opened only if fresh | same list: same result |
| `RefreshAccountDevice{list, chain}` (F3) | session; same checks as above | list applied; `fresh until` advanced | same list: no-op; same order, same members, later `not after`: renewal |
| member departure | existing path | every ticket `void`, tags and statements deleted with the member | — |
| issuer revoked | any path | the issuer's open tickets `void` | — |
| issuer suspended | F3 lapse | the issuer's open tickets stay open and are not redeemable until it recovers | — |

Orderings that matter:

- **Removal and redemption at once.** Whichever commits first wins.
  Removal first: the redemption finds the tag removed and is refused.
  Redemption first: removal finds the tag bound and revokes that device in
  the same transaction. Either way the computer ends with no access.
- **Lost reply.** R stores its new device key and the offer in its journal
  before it sends the redemption. After a restart it sends the same key and
  secret and gets back only the original device identity; it never makes a
  second key for that ticket. Whether that retry also opens a session
  depends on the device's current state: active and fresh opens one;
  suspended (F3) or revoked answers `suspended` or `revoked` with no
  session. A retry never refreshes, restores or re-links the device.
- **Duplicate delivery.** The same offer from two slots, or the same slot
  twice, redeems once; a second redemption is a retry as above.
- **Offer before ticket.** A redemption that arrives before the issuance
  gets `ticket_unknown` and stores nothing; R's pending list retries until
  the ticket exists.
- **Concurrent handoffs.** Two devices' `RevokeStatement` with handoff are
  serialized; at most one succeeds while it would leave a pending tag
  without an open ticket from an active issuer.
- **Interrupted registration or issue.** Every step is idempotent, and every
  device that sees a listed computer with no bound tag issues again, so a
  crash at any point resolves on the next trigger (start, reconnect,
  catch-up, push or account change) of any device.
- Consumed, withdrawn, void and removed rows are kept (a few hundred bytes
  each) so retries keep their answers; they go with the member.

### Privacy (what is shown, not more)

- Under F3 (decided) the Groups server learns per-Group tags, each device's
  public key, which devices came from tickets, and timing; it receives no
  account id, identity key or list from tickets alone; through F3 it also
  receives the account id and the full Plus list (see §4).
- Plus learns how many Groups slots each computer keeps, their sizes and
  when they change; anonymous readers can read sealed slots by id. It cannot read the Group, server address or
  ticket.
- Devices of the account learn each other's Groups, as the rule requires.
- The change notification carries only a writer endpoint id and a sequence,
  and reaches only the account's own computers.

### Wire and store

Settled by §§1-7; listed here only to size the work.

- Spaces feature `account-devices` in `hello` field 3, covering the actions
  and logins in §7.
- Store, created lazily so existing v2 files need no migration:
  `member_tag_keys(member, tag key id)`,
  `account_devices(tag PK, member, device NULL, removed, revoke statement,
  fresh until NULL)` and `device_tickets(id, member, issuer, tag, hash,
  state, consumed by, device)`; all follow the member's departure.
- F3 adds `member_account(member PK, account id, pinned key chain,
  list_epoch, list_sequence, list_members_digest, list_endpoints,
  list_not_after)`: the evidence of the newest accepted list, where
  `list_endpoints` is the sorted array of `(endpoint id, kind)` it names and
  `list_not_after` its original `not after`. It is replaced only by a list
  the order rule accepts.
- Net: the recipient slot and book derivations, helper operations to write
  and read them, and (F3) the typed record
  `mousse-account-groups-device-v1` and access to the current signed list;
  the Plus push event `groups.slots.changed{writer, seq}` and its catch-up
  call, delivered by the helper. Helper feature `groups-slots`.

### As built on the server

- Frames on a session, only after the client declared `account-devices`:
  `account.register` (`RegisterAccountDevice`, which also carries the
  `mousse-account-groups-device-v1` binding §4 asks for at registration),
  `account.ticket` (`IssueDeviceTicket`), `account.refresh`
  (`RefreshAccountDevice`) and `account.remove` (`RemoveAccountDevice`).
- Logins (`auth`): `ticket.challenge`, `device.ticket`, `account.open` and
  `revoke.statement`. Their fields travel in proof body field 15 and are
  signed by SHA-256 in proof record field 19 (`spaces_core::wire::account`).
  `revoke.statement` may be signed with any key, since the statement is the
  authority; it answers `ready`, `revoked` or `handoff_needed` with the
  stranded tags. The plan is only checked: a transfer or deletion runs as
  its own command at commit, then the revocation with plan `none`.
- `account_devices` is keyed by `(member, tag)`, so one member's tag never
  collides with another's, and it keeps the endpoint id from the binding.
  The pinned chain lives in `member_account`. Challenges live in
  `ticket_challenges(ticket, applicant, challenge, expires)`.
- `verify_groups_device` needs a verified list, so registration keeps the
  binding and every refresh verifies it against the presented list; the
  endpoint it names is then fixed for that device. Until a list verifies
  it, a registered device has no access at all (no session, so no reads,
  sends or tickets, and nothing is sealed to it); it gets in with
  `account.open` and a list that names it.
- A list too large for a login frame (16 KiB) follows the login: the
  `device.ticket` or `account.open` login carries `SHA-256(list envelope)`
  in place of the list (signed with the rest of the login), the server
  answers `{1: "list"}`, and the client sends `list.part {offset, bytes,
  last}` frames in order, each within a control frame. The last part runs
  the login with the whole list, once its digest matches; parts out of
  order, a mismatched digest, or parts after the hello challenge's expiry
  close the socket with nothing stored. There is no total size cap.
  `account.refresh` takes its list inline only; a larger list renews through
  `account.open`.
- A device refused a session learns why, `suspended` or `revoked`, only
  after its own proof verified and only on a client that declared
  `account-devices`; any other caller, and any unknown key, gets
  `access_denied`.
- The server echoes `account-devices` only when its account checks are
  ready. `spaces_store::AccountVerifier` has one method per `mousse-net-core`
  function (`KeyPin::first_use`/`advance`,
  `verify_list_for_account` with the member's `Last`,
  `verify_groups_device`, `verify_fresh`, and `SignedGroupsDevice::decode`
  for the account). On a member's first list the server takes the account
  of the device's signed binding, verifies the list for that account and the
  binding against that list, and only then pins the account and the list's
  checkpoint; every later list is checked for the pinned account. The
  server runs these through `NetVerifier` at the pinned Net revision,
  tested against Net's `spec/vectors/groups.json` (including the positive
  `groupsDevice` vector) and with a list of 100 computers. The server echoes
  `account-devices` only to a client that declared it; any other client sees
  no echo and the server answers it as before.

### Compatibility

- **Old Groups server** (no `account-devices`): no automatic inclusion.
  Add-device with the comparison code stays; a live, code-free sibling
  approval could not be made to converge, so it is not offered.
- **Helper without `groups-slots`:** same as an old server.
- **New server, old client:** the old client never registers or issues;
  ticket devices look like ordinary devices and can be listed and revoked.
  A member whose devices are mixed keeps working; only the new devices take
  part in inclusion.
- **No Mousse ID:** nothing changes. **Hosted Groups:** unchanged.

### What each part must do

- **Desktop:** membership records, the outbox, tags, registration, slot
  writing and reading, revocation on list changes, the sign-out flow with
  the last-owner cases, notices.
- **mousse-spaces-client:** the actions and logins in §7, F3 refresh,
  ticket devices in `groups.devices`.
- **Net helper and core:** Groups slot derivations and operations; F3 typed
  record and list access.
- **Plus service:** slot storage that grows with use, and the replayable
  `groups.slots.changed{writer, seq}` event: per writer and reader change
  counters, push on change, and a catch-up call returning the current
  counters; and, for first linking, `POST /v1/account/devices {fresh:
  challenge}` returning the list and a `mousse-plus-fresh-v1` envelope
  signed by the account key (see Risks). It
  never sees Group data.
- **Android:** a client app, not a computer: it needs Allow on each computer (§15), and
  Groups slots are defined only between computers, so it is not included in
  this design and keeps add-device (decision 4).

## Tests

Linking-rule regression tests (each names the rule it guards):

- **Rules 1-2:** two devices that join the same Group with the same display
  name, the same device name, from the same IP address and with no linkage
  are separate members: separate member IDs, roles and channel rights; a
  role or right given to one does not reach the other; a bot of one is not
  listed for, usable by or removable by the other.
- **Rule 3:** a device named on a verified account list but holding no
  ticket gets no session for the member; a ticket redeemed by a device whose
  F3 list does not name it opens no session; a ticket for one member cannot
  bind a device to another member.
- **Rules 3, 6:** a withdrawn, void or consumed ticket grants nothing and
  stores nothing (tickets have no time expiry, §2; a ticket ends only by
  being consumed, withdrawn or voided).
- **Rule 4, new linking:** a first redemption with a list within its
  lifetime and a valid `fresh_envelope` for this server's challenge
  succeeds and consumes the challenge; the same list without an envelope is
  refused; a list past `not after` is refused; a redemption after the ticket
  was withdrawn or the tag removed is refused.
- **Rule 4, existing access:** an already-linked device's refresh and
  `AccountOpen` with a list issued 20 hours earlier (within its lifetime)
  succeed with no freshness envelope, also with Plus unreachable.
- **Rule 5:** an add-device join (comparison code) and an invite join both
  complete with Plus unreachable.
- **Notifications:** the `groups.slots.changed` payload contains only the
  writer endpoint id and the sequence, no Group id, address, name or
  content, and is delivered only to computers of the same account.
- **Rights after refresh:** a role revoked while the device was offline is
  not usable after the refresh trigger; the client re-reads rights and
  refuses the action.
- **Outage boundaries:** with a stored newest list past its own
  `not after`, a redemption with an older list answers `current_list_needed`
  and stores nothing; with a list at least as new, it proceeds. The stored
  `list_endpoints` and `list_not_after` are used, not recomputed from R's
  list.
- **Outage boundaries:** after the server accepted a newer list that omits
  R, R's redemption with its older list, still within its lifetime, is
  refused and stores nothing; with a newer accepted list that still names R,
  the same redemption succeeds.
- **Issuer recovery:** with R's offer pending on `issuer_suspended`, W's
  accepted refresh triggers `groups.slots.publish{…, issued: [R]}`; R gets
  `groups.slots.changed`, retries and redeems; with no refresh of W, R makes
  no attempts.
- **Freshness proof:** a replayed envelope (a challenge already consumed),
  an expired challenge, a challenge issued for another ticket or key, and a
  challenge used a second time are each refused with `fresh_proof_invalid`
  and store nothing; a correctly signed envelope over a list that omits the
  redeeming endpoint is refused with `fresh_proof_invalid` and stores
  nothing; an envelope whose endpoint is not the
  redeeming identity's endpoint is refused; an envelope whose list hash does
  not match the presented list is refused; with Plus unreachable,
  `account.groups.list{fresh: challenge}` answers `unavailable` and no
  attempt is made.
- **Older Plus, fail-closed:** against a Plus stand-in that ignores
  `fresh: challenge` and returns only a list (however recently signed), the
  first redemption has no envelope and is refused; no device is added; the
  same stand-in still serves already-linked devices' refreshes.
- **Challenge replacement:** two concurrent attempts for one ticket and key
  each obtain a challenge; only the latest challenge's envelope redeems, the
  replaced one gets `fresh_proof_invalid` and stores nothing.
- **Challenge expiry:** a challenge that expires during the Plus round-trip
  gets `fresh_proof_invalid`; on the next trigger the client obtains a new
  challenge and the retry succeeds.
- **Check order:** a retry of a ticket already consumed by this key with the
  same secret returns the original identity even when it carries a used or
  no envelope; a redemption that is not such a retry and carries an already
  used challenge is refused with `fresh_proof_invalid`.
- **Retry:** a retry of a ticket consumed by the same key needs no envelope
  and returns only the original device identity.
- **Outage boundaries:** a ticket cannot be issued by a suspended device;
  while the issuer of an open ticket is suspended, redemption answers
  `issuer_suspended` and stores nothing; after the issuer refreshes, the
  same ticket redeems; once the issuer is revoked, the ticket is void.
- **No polling:** a healthy idle connection with no push, no account change
  and no reconnect makes no slot reads, no catch-up calls and no redemption
  attempts, and loses nothing: a change made meanwhile is processed at the
  next push, connect or account event. A push after the issuance triggers
  exactly the retry that redeems.
- **Catch-up:** a push dropped while R is disconnected is recovered by the
  catch-up on reconnect, and R redeems; a push dropped on a live connection
  is recovered at the next connect or account event.
- **Resumed read:** a book read cut off after some chunks (connection lost,
  crash) leaves the stored `seq` unchanged; the next trigger reads the
  remaining chunks and only then advances `seq`.
- **Outage boundaries:** after a helper restart with Plus unreachable,
  `account.groups.list` answers `none`; an already-linked device still opens
  ordinary sessions until `fresh until`, and is suspended at `fresh until`
  as without the restart; a first redemption is refused because no
  online-verified list exists; presenting an older list after a newer one
  was accepted is refused by the order rule and changes nothing.
- **Outage boundaries:** a computer removed from the account list that holds
  an unexpired list and an open ticket, with no other device online, can
  redeem only until that list's `not after`, and its access ends no later
  than 48 h after that list's issue.
- **Rule 4:** a Plus outage longer than the grace suspends account devices
  in every Group; while suspended they get no session and no later epoch
  key, and no other path (add-device approval without a code, matching
  attributes, a sibling's session) restores access; they recover only with
  a fresh list through `Login::AccountOpen`.
- **Rule 4:** an expired list, a stale list (lower order, or the same order
  with an earlier `not after`), an inconsistent list (the same order with
  other members) and a list for another account are refused and change
  nothing.
- **Rule 5:** add-device still requires the member's own active device to
  approve after the comparison code; no account state lets a request skip
  it.
- **Rule 6:** a device unlinked from the account list, kept away from every
  other device of the member, is suspended within 48 h (24 h list lifetime
  plus 24 h grace) and never shares membership afterwards; once another
  device sees the change it is revoked.
- **Rule 6:** a computer that links again after removal has a new endpoint
  id and tag; its old tickets and tag stay removed, and it joins only by
  redeeming a fresh ticket.

Focused store and server tests, before broad runs:

- Registration: first registration wins; a second device with another tag
  key id gets `tag_key_mismatch` and succeeds after adopting the key; a
  device registered before the feature registers on first run with it.
- Tickets: a ticket adds one device with the member's current roles and
  channels; refused when consumed, withdrawn, void, the issuer is revoked,
  the member is inactive, the tag is removed or bound, or the key is already
  a device or bot or was ever revoked; a ticket issued a year earlier still
  redeems while its issuer is active.
- Both orderings of removal and redemption leave the computer with no
  access; a duplicate redemption returns the original device identity; a
  restart after a lost reply returns the original device identity and makes
  no second key.
- Lost reply, then suspension: the redemption succeeds but its reply is
  lost; the device passes `fresh until`; the retry with the same key and
  secret returns the original device identity, answers `suspended`, opens no
  session and does not extend `fresh until`.
- Lost reply, then unlinking: the redemption succeeds but its reply is lost;
  another device removes the computer (`RemoveAccountDevice`); the retry
  returns the original device identity, answers `revoked` and opens no
  session.
- Revoke statement: accepted with no session, after the device's keys are
  deleted, and again on repeat; refused for another device; refused for the
  owner's last device and accepted once another owner device exists.
- Two-phase sign-out, cancel: Group A is ready and Group B needs an
  ownership transfer; the person cancels while waiting for the acceptance;
  both Groups are unchanged on their servers and A's keys, records and slots
  are intact.
- Two-phase sign-out, crashes: a crash during prepare leaves every Group
  unchanged and the journal discarded; a crash after the commit point,
  after A is revoked and before B's transfer, resumes on restart, completes
  B's transfer and revocation without repeating A's, and then signs out of
  Plus; a crash between B's transfer and its revocation does not transfer
  twice.
- Sole owner, transfer, end to end: the owner's only computer signs out of a
  Group with other members; prepare collects the successor's acceptance and
  the check with `plan: transfer` answers `ready`; at commit the transfer
  runs, then the revocation succeeds, local state is deleted and Plus
  sign-out completes. A crash between the transfer and the revocation
  resumes without transferring twice and completes the revocation. An
  acceptance that expires between prepare and commit makes only that Group
  wait for a new one, then complete.
- Sole owner, deletion, end to end: the owner is the only member; the check
  with `plan: delete` answers `ready`; at commit the Group is deleted, no
  revocation is sent, and sign-out completes; a crash right after the
  deletion resumes with the Group marked done.
- A check with `plan: none` for the owner's last device answers
  `handoff_needed`.
- Two-phase sign-out, race: another device signs out between prepare and
  commit and B is refused at commit; A stays done, B waits with only Sign
  out now offered, and completes once a remaining device issues a ticket.
- `check: true` never changes server state.
- Handoff check: with `handoff: true`, refused (`handoff_needed`, nothing
  changed) when the caller holds the only open ticket for a pending tag;
  accepted once another active device issues one; two devices that each
  hold one of the two open tickets for an offline computer's tag sign out
  concurrently, in both commit orders: exactly one succeeds, and the
  offline computer later joins with the other's ticket.
- Ticket IDs: the recipient derives the same ID and secret as the issuer
  from the seed (shared vectors); an ID issued again with another hash is
  refused; an unknown ID answers `ticket_unknown` and stores nothing.
- Private conversations: revoking a device that had enrolled a seal key moves
  the member's conversations to a new epoch and a key record sealed to it is
  refused; one that never enrolled changes no epoch and still cannot open.
- Existing sessions: a revoked or suspended device's next request and its
  live stream both stop.
- Permission changes during enrollment: role or channel changes between issue
  and redemption give the new device the current ones; the member leaving
  between issue and redemption refuses it.
- F3: an older list, a list for another account, a list not naming the
  device, one under an unpinned key, a same-order list with other members,
  or a same-order list with an earlier `not after` changes nothing; a
  same-order list with the same members and a later `not after` renews the
  device with no membership change; past `fresh until` the device is
  suspended and gets no later epoch key.
- F3 recovery: a device suspended through a Plus outage longer than the
  grace opens with `Login::AccountOpen` and a fresh list once Plus answers,
  without any other device online; a revoked device cannot recover this
  way; a stale list at `AccountOpen` opens no session and changes nothing.

Groups slot and Net tests:

- A slot sealed for another reader, from an unexpected writer, with another
  purpose, or with a lower sequence is refused; a manifest slot never parses
  as a Groups slot and the reverse; a slot written by the reader itself is
  refused.
- A reader with an expired list reads nothing; a writer never writes for a
  computer off its list or blocked.
- Capacity: a book of more than one chunk (16+ memberships) and a much
  larger one (thousands of memberships, with a Plus stand-in that has no slot
  cap) delivers every entry, with no count check anywhere in the client or
  server; a reader that finds a chunk missing mid-write keeps the old book
  and completes on the next trigger; a Plus stand-in answering `quota` leaves
  the previous generation intact, shows the storage-failure warning and
  succeeds on retry once space is available.
- Rotation: after a computer leaves, the new generation is under a new key,
  its recipient slot is gone, and its seed cannot compute another reader's
  ticket.
- Interoperability: offers written by one helper version are read by the
  next; a helper without `groups-slots` leaves add-device unchanged.

Lifecycle, end to end with a Plus stand-in and helpers:

- A joins, leaves a ticket and goes offline until it is suspended; B
  comes online after more than 30 days, finds the offer, and its redemption
  answers `issuer_suspended` with nothing stored; B enrolls once A refreshes
  (no polling: A's republish raises the event B retries on), or earlier if
  another non-suspended device of the member issues B a ticket; with every
  issuing device suspended or offline, B stays pending.
- C links after the join while A and B are offline; the first of them to
  come online includes C.
- Removing the original joining computer revokes it in every Group.
- Sign-out while a Group's server is unreachable: the computer waits for
  that Group, signed in, and completes when the server returns; after Sign
  out now (or a forced unlink) instead, keys are gone at once, the
  revocation is still queued after a restart, it lands when the server
  returns, and the computer's delayed replies are refused.
- Offer before ticket: R reads W's book before W issues; R retries on the
  push raised by W's `groups.slots.publish{…, issued: [R]}` and joins with no change to
  the book; R stops retrying when W leaves its list or drops the entry.
- Removal from another device revokes the computer everywhere; under F3, a
  removed computer kept away from the others is suspended within 24 h plus
  the grace.
- Last owner device: each of the four sign-out cases ends with no access
  kept and no half-revoked state; in case 1, sign-out waits while B is
  offline, B later reads A's still-present slot, redeems, and A's revocation
  then succeeds.
- Handoff: a non-owner computer signing out while another listed computer
  has no ticket from a remaining device waits; once a remaining device
  issues one, sign-out completes and the other computer still joins.
- Mixed versions: old server, old helper, old client, mixed devices of one
  member.
- No Mousse ID: add-device with the code is unchanged, and no slot is
  written.

## Deviations the owner may choose

Each relaxes the rule; none is in the design. Freshness relaxations (F2, F1,
or exempting a single computer from F3) are excluded by the owner's F3
decision and the linking rule.

| Deviation | What it buys | What it costs |
|---|---|---|
| A per-computer switch for inclusion | the person can keep a computer out | that computer is not part of the member, against "every computer" |
| A Group-owner opt-out | an owner can refuse account devices | members of that Group add devices by hand |
| Keep the owner device on forced unlink | the Group keeps a working owner | the unlinked computer keeps owner access |

## Decided

- **Freshness:** F3, grace 24 h, so at most 48 h of offline access in total.
- **Linking:** the linking rule above.

## Decisions for the owner

1. **Accept Plus as the authority for "which computers are mine" in
   standalone Groups.** Plus, its operator or an account takeover could add
   a computer that joins every Group of the member. Required by the rule;
   the alternative is one Allow on an existing computer per new computer
   (like phones, §15), which breaks "no extra approval".
2. **Owner's last device on forced unlink:** delete its keys and lose the
   Group's owner (default, no access kept), or keep the owner device.
3. **Any other deviation** from the table above.
4. **Phones:** keep add-device for Android (proposed), or design phone
   inclusion separately.
5. **Private replies missed while suspended (F3):** leave them unreadable on
   that device (proposed), or have another device reseal that window to it.
6. **Sign out now:** offer it while the handoff waits (proposed, with a
   warning), or allow only Wait and the §5 choices.
7. **First linking during an outage:** keep the challenge-bound freshness
   proof for a computer's first redemption (current default), or allow any
   list within its lifetime without a proof, which lets new linking work
   during an outage and lets a computer removed from the account link for
   up to 24 hours after its removal.

## Risks

- Depends on Net changes (Groups slot derivations and operations; for F3 the
  typed record and list access) outside this repository.
- **First-time linking depends on Plus's freshness proof:**
  `POST /v1/account/devices {fresh: challenge}`, returning the list and
  `mousse-plus-fresh-v1 {challenge, sha256(list envelope), issued_at,
  endpoint}` signed by the account key. It is a draft pending owner
  approval.
- **Depends on Net's `mousse-net-core::verify_fresh(envelope, list
  envelope, challenge, pin)`** and the helper call
  `account.groups.list{fresh: challenge}`.
- **Fail-closed against an older Plus.** An older Plus cannot produce the
  envelope, so a first redemption is refused and nothing is stored, with no
  residual window; already-linked devices are unaffected.
- **Depends on Plus providing the replayable `groups.slots.changed` event**
  (per writer and reader sequence, push, and catch-up on connect). Without
  catch-up, a missed push would stall inclusion until the next account
  change. Plus draft mousse-plus#260 (pending owner approval) provides it as
  frame `{1:"dir", 2:seq, 3:writer}` on `/v1/account/events`: `writer` is the
  16-byte endpoint id, `seq` is that endpoint's count of committed directory
  slot writes; after subscribing, one frame per linked writer with its
  current value (the catch-up), then a frame on each increase; delivered only
  to the same account's authenticated devices; no slot id or content. An
  older Plus sends none, and the client then reads on every connect.
- **Depends on Plus lifting or scaling the per-computer directory slot cap
  (`MOUSSE_PLUS_DIR_SLOTS_PER_ENDPOINT`)**, as part of removing Groups
  limits. Until it does, a person with many Groups can hit storage failures
  that delay inclusion.
- Plus can admit a device into standalone Groups through the person's own
  computers; the notice is the main detection.
- Under F3 the Groups server learns the account's whole device list, and
  Groups access on account devices depends on reaching Plus at least once a
  day.
- A forced unlink of the owner's only device leaves its Group without an
  owner.
- Two ways to add a device (tickets and add-device) to keep
  revocation-correct.

## Adjacent defects (not designed here)

- Signing out of Mousse ID revokes nothing in standalone Groups
  (`groups/hosted.rs:696-698`); a small fix on its own.
- Live streams on revocation are not shown to close.
- Standalone Groups have no owner recovery, so losing the owner's only device
  loses the Group's owner in every design.
- The access log's `Device` entry (`crates/groups-log/src/entry.rs:57-63`)
  cannot be authorized by a ticket yet; needed before the log gates content.
- The pinned Net revision is not on Net `main`.
- Closed-account cleanup is tracked separately in issue i408.
