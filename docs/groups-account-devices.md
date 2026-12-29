# One member per account on standalone servers

Status: design proposal, nothing built. Covers self-hosted (standalone,
private-server) Groups only. Hosted Groups on Plus already bind every device
of a Mousse ID to its member through the pass (`person_ref`); that stays as
it is.

## The rule

Groups membership belongs to the account. When one computer joins a Group,
every computer signed in to the same Mousse ID is a device of that member:
the ones signed in now, the ones that sign in later, and offline ones once
they reconnect. It is one member with the same roles and channel
permissions. There is no second join, no host approval and no rejoin by hand.

Each device still authenticates with its own key, and each still enrolls its
own seal key for private conversations. Signing out of a computer revokes it.
Leaving a Group removes every device. A revoked device gets no key for any
later private epoch.

Standalone servers keep working with no Plus plan and with no Mousse ID.
People with no Mousse ID keep today's add-device flow, with its link and
comparison code.

## What exists today

Spaces (this repository):

- A member is a person with several devices: `members` and `devices` in
  `crates/spaces-store/src/schema.sql:12-26`. Roles and channel membership
  hang off the member, so every device of a member has the same rights.
- Add device (standalone): a device of the member shows a link
  (`spec/locators.md:41-43`). The new key sends `Login::AddDevice{member}`
  (`crates/spaces-core/src/wire.rs:273-277`), the server records a request
  for ten minutes (`crates/spaces-store/src/devices.rs:17`, `:122-180`), and
  only an active device of the same member approves it
  (`ApproveDevice`, `crates/spaces-store/src/apply.rs:101-102`, `:445-446`;
  `devices::approve`, `devices.rs:89-117`) after both screens show the same
  comparison code. The server never decides on its own.
- Revocation: `RevokeDevice` is allowed for the owner and for the member's
  own devices (`apply.rs:94`). It marks the device revoked, drops the
  member's open add-device requests, and calls `private::forget_device`
  (`apply.rs:448-462`), which deletes its seal key and moves every private
  conversation its member reads to a new epoch
  (`crates/spaces-store/src/private.rs:1563-1580`). A revoked key stays bound
  to its row, so it can never apply again (`new_key`). The owner always keeps
  one active device.
- `private.enroll` (`private.rs:1274`) enrolls a device's seal key; key
  records for an epoch must be sealed to exactly the enrolled, unrevoked
  devices of the readers.
- Hosted binding: an unknown device key that presents a Plus pass for a
  `person_ref` that maps to exactly one active member is bound to it
  (`crates/spaces-store/src/managed/binding.rs:515-571`). Plus is the
  authority; standalone files never get these columns
  (`ensure_managed_binding`, `binding.rs:22-23`).
- Signing out: `groups.hosted.clear` drops hosted bindings and leaves
  standalone Groups untouched
  (`crates/mousse-spaces-client/src/groups/hosted.rs:696-698`). Nothing
  revokes a standalone device on sign-out.
- Features: a client lists optional features in `hello` field 3 and the
  server echoes the ones it serves (`crates/mousse-spaces/src/dispatch.rs:376`,
  constants in `crates/spaces-core/src/wire.rs:32-38`).
- The access log (`crates/groups-log`) has a `Device` entry signed by one of
  the member's confirmed devices, an admin or the owner
  (`crates/groups-log/src/entry.rs:57-63`). No server path uses it yet.

Mousse (the desktop repository), Mousse Net:

- Each person has a user root key. Root possession is user authority; one
  computer, the authority, holds it and can hand it to another
  (`src/mms/net/enrollment/authorityTransfer.ts`). The root signs the device
  list (roster) of node delegations; revocations stay in every later roster
  (`docs/net/protocol.md` §5, §8; `docs/net/threat-model.md`, "Assets").
- Only the authority issues computer invitations. Signing in to Mousse ID on
  a new computer uses a sponsored enrollment through the Mousse relay, but
  the delegation itself is still root-signed inside Net
  (`docs/net/PLUS_NATIVE_LOCAL_TRIAL.md:15`).
- Same-user RPC: a registered method on one of the person's computers can be
  called only by the same user's certified nodes, over pinned TLS, with
  relays as untrusted carriers (`protocol.md` §7). This is the end-to-end
  channel among an account's own devices.

So "the computers signed in to one Mousse ID" are, cryptographically, the
nodes in one root-signed device list. The Mousse ID service sponsors
enrollment but does not sign the list.

## Options

### (a) The account's devices approve each other

The new computer sends `Login::AddDevice{member}` as today. A device of the
member that is already in the Group sees the request and approves it with no
comparison code when the applicant proves it is in the same device list.

- **Trust root.** The Net device list. The applicant sends, over same-user
  RPC, its Groups key signed by its Net node key. The approver checks the
  node's current root-signed delegation and that the Groups key in the
  request equals the one the node signed. The server sees an ordinary
  approval.
- **How the new computer learns its Groups.** Same-user RPC: a computer in
  the Group sends `{group, member, connection descriptor}` to its siblings.
  The descriptor is the existing connection record (origin, server
  fingerprint, trust mode, optional pin), never a bearer secret.
- **No sibling online.** Nothing happens. Requests expire after ten minutes,
  so the new computer retries whenever a sibling appears. A Group where only
  one computer was ever online at a time may never converge.
- **Security.** Any device of the member could already approve; this only
  automates the check. A compromised device can approve attacker keys
  (as today). The server learns nothing new. A malicious server can only
  withhold.
- **Compatibility.** No server change at all; works on every server that has
  add-device.
- **Weakness.** Fails the "offline devices once they reconnect" rule
  whenever no sibling is online at the same time.

### (b) The server accepts an issuer attestation

The Mousse ID service signs "device key X belongs to account A". The member
is bound to A on join; the server binds any key with a valid attestation for
A, as hosted Groups do with `person_ref`.

- **Trust root.** The Mousse ID service's signing key, configured on every
  self-hosted server that opts in.
- **Offline.** Works with no sibling online, but the service must be
  reachable when the attestation is issued.
- **Security.** Compromise or compulsion of the service adds devices to
  every opted-in standalone Group. Account takeover at the service (password
  reset, support) is enough to join. A self-hosted owner who chose a private
  server for independence now trusts Mousse's service for membership.
- **Privacy.** The server learns a stable account identifier, the same in
  every Group, unless the service issues pairwise identifiers.
- **Compatibility.** Needs a new login, a store table and server
  configuration of the issuer key; old servers refuse it.
- **Weakness.** Adds a central trust anchor to self-hosted Groups, which is
  what standalone exists to avoid.

### (c) An account key on the person's devices signs device certificates

The person's authority computer holds, per Group, a member account key. The
member registers its public half with the server once. When a computer
enters the device list, the authority signs a device certificate for it in
each such Group. The server binds a new key that presents a valid
certificate for that member.

- **Trust root.** The user root, through the authority. The account key is
  generated and held on the authority next to the root and moves with it on
  authority transfer. No central issuer.
- **Offline.** The authority is online whenever a computer joins the device
  list, because only it issues the delegation. It signs the certificates in
  the same step. The new computer redeems them whenever it reaches each
  server, with no other device online.
- **Security.** Detailed below.
- **Compatibility.** A new login and a lazily created table behind a
  feature; old servers fall back to (a).

