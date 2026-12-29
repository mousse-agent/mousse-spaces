# One member per account on standalone servers

Status: design proposal, nothing built. Covers self-hosted (standalone,
private-server) Groups only. Hosted Groups on Plus already bind every device
of a Mousse ID to its member through the pass (`person_ref`); that stays as
it is.

Mousse Net references are to the revision the desktop pins, `c95069fe`
(`mousse-agent/mousse-net`). That revision is not yet on Net `main`
(`702422a2`): it adds `account.device.remove`, which `main` does not have.
Nothing else this design relies on differs between the two.

## The rule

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
  (removals; `crates/mousse-helper/src/engine/mailbox.rs:1-22`). Mail is at
  most 8 KiB (`MAIL_ENVELOPE_MAX`, `docs/limits.md:376`).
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
  Rejected.

### (c) An account key on the person's devices

The previous version of this document. It assumed a device-rooted authority
computer and root key; at the pinned revision those do not exist, and Net
rejected that model (§12). Rejected.

### (d) Account-scoped discovery and device tickets

The reviewer's direction, made concrete:

- The person's devices use the existing verified list to decide **which
  computers to include**, and send the Group's address and a one-time
  **device ticket** to each one through a **sealed, durable Plus mailbox**
  between the two computers.
- The Groups server learns nothing about accounts. It only adds a device
  that presents a ticket an active device of that member created, which is
  today's rule ("only the member's own device adds a device") moved in time.
- People with no Mousse ID keep add-device.

## Recommendation: (d)

### Trust model, stated plainly

- **With a Mousse ID, Plus decides which computers are the person's.** Plus,
  its operator, a thief of the account signing key, or whoever takes over
  the account can add a computer it controls to the list. Every computer of
  the member then sends that computer a ticket, and it joins every
  account-included Group as that member, including private conversations
  once it enrolls a seal key. This is the same exposure Net already accepts
  for work access (§6.1), now extended to Groups content.
- **Mitigations:** a separate per-computer setting, **Include my other
  computers in my Groups** (decision 2), that a computer must have on before
  it sends tickets; a notice on every device of the member and an entry in
  the Group's device list ("added from your Mousse ID"); a Group owner can
  turn tickets off for the whole Group; and the self-hosted server never
  trusts Plus itself.
- **Without a Mousse ID** nothing changes.
- **Account recovery:** `key_changed` or a lost account stops new
  inclusions until the person signs in again. Devices already added keep
  working, because Groups keys do not depend on Plus. A malicious member
  inserted before recovery stays a device until someone revokes it; the
  notice is how the person learns of it.
- **Malicious Groups server:** can refuse, withhold or add devices, as today
  (the server is already trusted with standalone membership). It learns no
  account identifier.

### Pieces

**Membership record**, kept on every device of the member (no authority
computer): `{group, member, connection descriptor, tag key, state}`. The
descriptor is the existing connection record (origin, server fingerprint,
trust mode, optional pin), never a bearer secret. The tag key is 32 random
bytes made by the first device that turns inclusion on for that membership.

**Tag**: `HKDF(tag key, "spaces/account-tag/v1" ‖ endpoint id ‖ identity
key)`, 16 bytes, for one computer of the list. Every device of the member
computes the same tag for the same computer, so any of them can find,
withdraw or revoke what another one did. The server sees only random-looking
tags, different in every Group.

**Device ticket** (server): an active device of the member creates
`IssueDeviceTicket{tag, hash, expires}`, with `hash = SHA-256(secret)` of a
32-byte random secret. At most four open tickets per tag; expiry at most 14
days (decision 5). The new computer opens with
`Login::DeviceTicket{member, ticket, secret}` inside the signed proof; the
server checks the hash, expiry, that the member is active and that tickets
are allowed in the Group, binds the login key with `new_key`, records
`tag → device`, consumes every ticket of that tag and opens the session. A
retry with the same key and secret after a lost answer returns the same
device.

**Account mail** (Net and Plus): a deposit token and mail key for each
account pair of computers, as manual pairings have (`pairmail.rs`
derivations, same pair secret), plus a typed purpose `groups` that the
helper hands to the desktop instead of acting on itself. Plus stores the
sealed bytes and cannot read them; only the two devices can derive the mail
key, which also authenticates the sender as the other device of that pair.
A Groups mail is `{group, member, descriptor, tag key, ticket, secret,
issued by}` and fits well under 8 KiB.

This mail is the Groups-specific transport. It needs no Bridge grant and no
work access, so it works when **Connect automatically to my other
computers** is off. Eligibility: the sender and receiver are both kind 1 on
the sender's current verified list; the sender's inclusion setting is on;
the receiver is not blocked on the sender; the receiver accepts `groups`
mail only from a computer on its own current list.

### Flows

1. **Turn inclusion on (once per membership).** After a join, or later from
   the Group's device list, the device makes the tag key and the membership
   record. Nothing goes to the server yet.
2. **Include the others.** For each other computer X on the verified list
   with no device for its tag: issue a ticket, then deposit a Groups mail to
   X. Both steps go through a durable local outbox and retry until Plus or
   the server accepts; issuing again for the same tag is harmless.
3. **Redeem.** X reads its inbox on its next poll (default 300 s, and after a
   network change), checks the sender is on its own list, stores the record
   and redeems the ticket with a fresh key. It enrolls its seal key, then
   repeats step 2 for any computer it sees with no device (so the record
   spreads with no single source).
4. **Later sign-ins.** The first device of the member that sees a new
   computer on a list runs step 2 for it. Nobody needs to be online at the
   same time: the mail waits on Plus, the ticket waits on the server.

### Sign-out, removal and freshness

- **Signing out on this computer.** Before the Plus sign-out finishes, the
  computer puts `RevokeDevice(self)` for every account-included Group in a
  durable outbox, deletes its Groups keys, membership records and unsent
  replies at once, and retries the revocations until each server answers.
  Once the keys are deleted the computer cannot act in the Group, even while
  a revocation is still undelivered.
- **Removed from another device** (`account.device.remove` at the pin, or
  the dashboard). Any other device of the member that sees a list without X
  revokes the device of X's tag and withdraws X's open tickets; the outbox
  retries until done. X itself, when it sees it has been unlinked, does the
  sign-out steps above.
- **The gap, stated honestly.** If X is stolen and kept away from Plus, and
  no other device of the member reaches the Group's server, X keeps access
  until one does. Groups access does not depend on Plus being reachable, so
  the 24-hour list deadline does not cover it. An enforceable bound needs a
  **lease** (decision 4): an account-included device stays active only while
  another device of the member renews it at least every N days
  (`RenewDevices{tags, until}`, refused from the device itself). A lapsed
  lease suspends the device like a revocation (sessions refused, private
  epochs moved) until renewed. The cost: a person who uses one computer for
  weeks while the others stay off loses that Group on it.
- **Existing sessions.** Each request rechecks the device, so a revoked
  device's next request fails; live streams must close on revocation too
  (to verify, see Tests). Replies X queued before sign-out are deleted
  locally; any that reach the server later are refused.
- **Private conversations.** Revoking a device that had enrolled a seal key
  moves its member's conversations to a new epoch; one that never enrolled
  had nothing sealed to it. Either way no later key reaches it.
- **Leaving** uses the existing member departure: every device goes, open
  tickets are dropped (as `device_requests` are pruned for inactive
  members), and the next mail or open tells the other devices to delete the
  record.
- **The owner's last device.** The server refuses to revoke it. Sign-out
  first lists every Group where this computer is the owner's only device and
  asks for one of: include another computer of the account first (it then
  holds a device, and the revocation goes through), transfer ownership
  (`spec/local-owner-transfer.md`), delete the Group, or keep this computer
  in the Group (it stays a device after sign-out; the person is told). A
  Group whose owner is its only member works the same way.

### State contract

Per membership and computer tag, on every device of the member:

| State | Entered when | Next |
|---|---|---|
| none | X is not on the list, or inclusion is off | offered |
| offered | a device issued a ticket and queued mail | redeemed, expired, withdrawn |
| redeemed | the server bound X's key (`tag → device`) | revoked, suspended |
| expired | the ticket passed `expires` unredeemed | offered (any device reissues while X is listed) |
| withdrawn | X left the list before redeeming | none |
| revoked | X left the list, signed out or was removed | none; a new link has a new endpoint id, so a new tag |
| suspended | lease lapsed (only with leases) | redeemed (renewed), revoked |
| departed | the member left the Group | terminal; the record is deleted |

Rules: every server action is idempotent by tag (issuing again adds a ticket
up to the cap; withdrawing or revoking twice is a no-op). A redemption retry
with the same key and secret returns the original device. Mail is
deduplicated by `(group, member, ticket)`. A device that receives a mail for
a membership it already holds only merges the tag key it lacks. Every
outbox entry survives restarts and is dropped only on a definite answer. An
interrupted binding (ticket issued, mail not sent; or mail sent, redemption
lost) resolves by the next device that sees X listed with no device.

### Privacy (what is shown, not more)

- The Groups server learns: per-Group tags, each device's public key, which
  devices came from tickets, ticket timing. It does not receive a Mousse ID,
  account id, identity key or list. It can still correlate a person by
  network address and timing, as today.
- Plus learns that two computers of one account exchanged a mail of some
  size at some time. It cannot read the Group, server address or ticket.
- Devices of the account learn each other's Groups, as the rule requires.

### Wire and store

- Spaces feature `device-tickets` in `hello` field 3.
- Wire (`spaces-core`): `Login::DeviceTicket{member, ticket, secret}`;
  actions `IssueDeviceTicket`, `WithdrawDeviceTicket{tag}`, and, with
  leases, `RenewDevices`. A Group setting `account_devices` (on by default,
  decision 3) and, with leases, `device_lease_days`.
- Store, created lazily so existing v2 files need no migration:
  `device_tickets(id, member, tag, hash, expires)` and
  `account_devices(device, tag UNIQUE, lease_until)`, both following the
  member's departure.
- Net (`mousse-net-core`, helper) and Plus: account mail for account computer
  pairs, with purpose `groups`, behind a helper feature (`account-mail`).
  This is the one change outside Spaces and the desktop.

### Compatibility

- **Old Groups server** (no `device-tickets`): no automatic inclusion. Keep
  add-device with the comparison code. A live, code-free sibling approval
  could never be guaranteed to converge, so it is not offered.
- **Helper or Plus without `account-mail`:** same as an old server.
- **New server, old client:** the old client never issues tickets; ticket
  devices look like ordinary devices and can be listed and revoked.
- **No Mousse ID:** nothing changes. **Hosted Groups:** unchanged.

### What each part must do

- **Desktop:** the setting, membership records, outbox, tags, sign-out flow
  with the last-owner choices, notices, and revocation on list changes.
- **mousse-spaces-client:** issue, redeem, withdraw and revoke tickets;
  show ticket devices in `groups.devices`.
- **Net helper:** account mail deposit, inbox and the `groups` purpose
  handed to the desktop.
- **Plus service:** accept deposit tokens for account computer pairs. It
  never sees Group data.
- **Android:** a client app, not a computer: it gets no inbox and needs
  Allow per computer, so it is not included automatically in this design and
  keeps add-device (decision 6).

## Tests

Focused, before broad runs:

- Store: a ticket adds one device with the member's roles and channels;
  refused when expired, withdrawn, consumed, over the cap, member inactive,
  key already a device or bot or ever revoked, or tickets off in the Group;
  a retry with the same key and secret returns the same device; another key
  with a consumed secret is refused.
- Revocation of a ticket device that had enrolled a seal key moves its
  member's private conversations to a new epoch, and a key record sealed to
  it is refused; one that never enrolled changes no epoch and still cannot
  open.
- Existing sessions: a revoked device's next request and its live stream
  both stop.
- Permission changes during enrollment: the member's role or channels change
  between issue and redemption, and the new device gets the current ones;
  tickets turned off in the Group between issue and redemption refuse it;
  the member leaves between issue and redemption, and redemption fails.
- Last owner: sign-out of the owner's only device offers the choices and
  never leaves a half-revoked state.

Client and end to end, with a Plus stand-in and helpers:

- Disconnected: A joins and goes offline before B is online; B comes online
  later, reads the mail and is added with A still offline.
- Later sign-in: C links after the join while A and B are offline, then B
  comes online and includes C.
- Interrupted binding: crash after issue before mail, and after redemption
  before the answer; both resolve without a duplicate device.
- Sign-out: the signed-out computer's delayed replies are refused, its keys
  are gone at once, and its revocations go through when the server returns.
- Removal from another device revokes X in every included Group.
- Mixed versions: old server, helper without account mail, old client.
- No Mousse ID: add-device with the code is unchanged, and no mail is sent.
- Inclusion setting off on a computer: it sends no tickets.

## Decisions for the owner

1. **Accept Plus as the authority for "which computers are mine" in
   standalone Groups.** Plus, its operator or an account takeover could add
   a computer that joins every included Group. This is required by the rule
   as written; the alternative is one Allow on an existing computer per new
   computer (like phones, §15), which breaks "no extra approval".
2. **The inclusion setting:** on by default (proposed), separate from
   **Connect automatically to my other computers**.
3. **Group owners may turn account devices off for their Group** (proposed:
   yes, on by default).
4. **Leases:** off (proposed for the first version, with the stolen-computer
   gap stated in the UI), or on with N days.
5. **Ticket lifetime:** 14 days proposed; any device reissues while the
   computer stays listed.
6. **Phones:** keep add-device for Android (proposed), or design phone
   inclusion separately.
7. **Sign-out with the owner's last device:** the four choices above, with
   "keep this computer in the Group" allowed.

## Risks

- Depends on a Net and Plus change (account mail) outside this repository.
- Plus becomes able to admit a device into standalone Groups through the
  person's own computers; the notice is the main detection.
- Without leases, a stolen computer kept off Plus keeps access until another
  device of the member reaches the server.
- Two ways to add a device (tickets and add-device) to keep
  revocation-correct.

## Adjacent defects (not designed here)

- Signing out of Mousse ID revokes nothing in standalone Groups
  (`groups/hosted.rs:696-698`); a small fix on its own.
- Live streams on revocation are not shown to close; covered by a test above
  and worth checking separately.
- The access log's `Device` entry (`crates/groups-log/src/entry.rs:57-63`)
  cannot be authorized by a ticket yet; needed before the log gates content.
- The pinned Net revision is not on Net `main`.
- Closed-account cleanup is tracked separately in issue i408.
