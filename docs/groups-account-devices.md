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

## Recommendation: (c), with (a) as the fallback for older servers

### Keys and certificates

- **Member account key** `A`: a P-256 key the authority creates for one
  membership (one Group, one member). It is pairwise: a different random key
  per Group, never derived from the root or the list id, so servers cannot
  link one person across Groups.
- **Device certificate**: `{v:1, group, member, device_key, epoch, serial,
  expires}` signed by `A`, domain-separated (`spaces/account-device/v1`).
  `epoch` is the account key's epoch on the server; `serial` is random;
  `expires` is at most 30 days ahead, so a lost certificate cannot be
  redeemed for long. The authority reissues expired ones for devices still
  in the list.
- The private half of `A` never leaves the authority. A Group device that is
  not the authority never holds it.

### Flows

1. **Binding the account (once per membership).** The first device of the
   member that joins, or any active device later, asks the authority over
   same-user RPC for `A`'s public key and a proof of possession, then calls
   a new authenticated action `BindAccount{key, proof}`. The server stores
   it for the member. If a key is already bound, only a rotation signed by
   the current `A` replaces it (`epoch + 1`). Members without a Mousse ID
   never bind and keep the add-device flow.
2. **Including the other computers.** After binding, that device reports
   `{group, member, connection descriptor}` to the authority. The authority
   keeps a per-account list of account-bound memberships and signs a
   certificate for every other current node in the device list. It pushes
   `{group, member, descriptor, certificate}` to each of them over same-user
   RPC; an offline computer pulls its pending ones from the authority, or
   from any sibling holding a copy, when it reconnects.
3. **Redeeming.** The computer opens the server with
   `Login::AccountDevice{member, certificate}`. The server checks: the
   member is active and has an account key of that epoch; the signature; the
   certificate's group and member; `device_key` equals the login's key;
   `expires` is in the future; the key is new (`new_key`, which also refuses
   any key ever revoked here); the serial is not refused. It inserts the
   device for that member, like `devices::approve`, and opens the session.
   The device then enrolls its seal key with `private.enroll` and reports its
   new device ID back to the authority.
4. **Later sign-ins.** A computer that joins the device list later gets
   certificates for every account-bound membership in the authority's list
   in the same enrollment step.

### Sign-out, revocation and leaving

- **Signing out of one computer** removes its node from the device list (the
  authority signs the revocation). For each account-bound membership the
  authority, which is itself an active device of that member, calls the
  existing `RevokeDevice(target)`. That already drops open requests and
  calls `forget_device`, so every private conversation of the member moves
  to a new epoch and the revoked device gets no later key.
- **Certificates not yet redeemed** for that computer are refused with a new
  action `RefuseAccountDevice{device_key}`, signed by `A` and sent from any
  active device. The server inserts the key as an already revoked device row,
  so `new_key` refuses it forever. Expiry bounds the window if the authority
  is offline when the computer is signed out.
- **The signed-out computer**, when online, also revokes itself first
  (`RevokeDevice` of its own device is allowed today) and deletes its local
  Group state.
- **Leaving** (account-wide) uses the existing member departure, which
  deactivates the member and so every device. The authority drops the
  membership from its list and tells every sibling to delete local state.
- **The owner's last device** cannot be revoked today. Signing out of the
  owner's only computer in a Group must ask for an ownership transfer first.

### Security model

- **Who can add devices:** the authority (through certificates), and, as
  today, any active device of the member through add-device approval.
- **One device compromised:** it can read what that device could read and
  approve add-device requests (as today). It cannot sign certificates
  because it never holds `A`. It cannot replace `A`: a rotation must be
  signed by the current `A`. Signing it out revokes it everywhere and rekeys
  private conversations.
- **Authority compromised:** that is root compromise, which is already
  account takeover in Net (it can enroll any computer). Same blast radius,
  nothing new.
- **Account takeover at the Mousse ID service:** a sponsored enrollment
  still needs the authority to issue the delegation, so the service alone
  cannot add a computer to the device list or sign a certificate.
- **Malicious server:** it can withhold, refuse or delay, as today. It
  cannot forge a certificate. A server is already trusted with membership in
  a standalone Group; once the access log is wired in, the certificate is
  carried in the `Device` entry so other members can check it (the log's
  fold then needs to accept a certificate signed by the member's account
  key as authority for that entry).
- **Replay:** a certificate names one device key, and the login proves
  possession of that key, so a copied certificate is useless to anyone else.

### Privacy

The server learns: that a member has an account key (a random key per
Group), each device's public key, which devices came through a certificate,
and certificate serials. It never learns the Mousse ID, an email, the root
key, the device list or its id, device names, or the person's other Groups.

### Wire and store

- Feature `account-devices` in `hello` field 3. A client sends the new login
  and actions only when the server echoes it.
- Wire (`spaces-core`): `Login::AccountDevice{member, certificate}`;
  actions `BindAccount{key, proof, epoch}` and
  `RefuseAccountDevice{device_key, signature}`; the certificate codec with
  test vectors in `spec/vectors/`.
- Store (`spaces-store`), created lazily so existing v2 files need no
  migration, like `device_requests`:
  - `member_accounts(member PK, key 65 bytes UNIQUE, epoch)`;
  - `account_devices(device PK REFERENCES devices, serial UNIQUE)` to mark
    certificate-bound devices and refuse a serial twice.
  A refused key is an ordinary revoked `devices` row. Both tables follow the
  member's departure.
- Limits: certificate size fixed; at most `MAX_LISTED` (64) devices per
  member, as listed today.

### Compatibility

- **Old server, new client:** no echo, so the client falls back to (a): a
  sibling already in the Group approves its siblings' requests after
  checking the Net delegation, without a code. Until a sibling is online,
  the Group shows as "waiting for another of your computers".
- **New server, old client:** the old client never binds an account and
  keeps add-device. Account-bound devices look like ordinary devices; an old
  client can list and revoke them.
- **No Mousse ID or no Net:** nothing changes.
- **Hosted Groups:** unchanged; the pass binding stays the authority there.

### What each part must do

- **Desktop (Mousse):** keep the per-account membership list and account keys
  with the authority's state and move them on authority transfer; sign
  certificates on enrollment and on binding; serve and pull pending
  certificates over a registered same-user method; revoke on sign-out in
  every account-bound Group; fall back to (a) on old servers.
- **mousse-spaces-client:** bind the account after a join; redeem
  certificates; report device IDs; revoke itself on sign-out; show
  account-bound devices in `groups.devices`.
- **Android:** redeem certificates and report device IDs like any device;
  honour sign-out. It never holds the authority role for this, so it signs
  no certificates; while a phone is the only computer online, new computers
  wait (or use add-device).
- **Plus / Mousse ID service:** nothing for standalone. Sponsored enrollment
  stays as it is; the service never sees Group data.
- **Server operators:** nothing to configure; the feature is on with the
  version.

### Tests

Store and server (focused, before broad runs):

- A certificate for an active member opens a session and adds one device
  with the member's roles and channels.
- Refused: wrong signature, wrong group or member, `device_key` not the
  login key, expired, epoch not current, member inactive, key already a
  device or bot, key ever revoked, serial reused, refused key.
- `BindAccount`: first bind from an active device; a second bind without a
  rotation signature is refused; a rotation signed by the old key works and
  the old key's certificates stop working.
- Revoking a certificate-bound device moves every private conversation of
  its member to a new epoch; the next key record sealed to the revoked device
  is refused.
- `RefuseAccountDevice` before redemption: the later redemption fails.
- Departure removes the account key, so later certificates fail.
- An old client (no feature) sees and revokes certificate-bound devices.

Client and end to end:

- Two computers of one device list: the first joins, the second is added
  with no prompt, and both see the same roles.
- The second computer is offline at join and reconnects later with the
  first one offline: it is added.
- A computer signs in after the join: it is added.
- Sign-out of one computer: it is revoked in every account-bound Group, its
  unredeemed certificates are refused, and it reads no new private reply.
- Authority transfer: certificates signed after the transfer use the moved
  key and still work.
- Old server: the fallback approves only a sibling with a current
  delegation; a key without one still needs the comparison code.
- A member with no Mousse ID: add-device unchanged.

## Decisions for the owner

1. **Is "signed in to the same Mousse ID" the same as "in the same Net device
   list"?** The design assumes yes (the list is what can be checked without
   trusting a service). If a person can be signed in to Mousse ID on a
   computer that is not in their device list, that computer is not
   included.
2. **Opt-in level.** Per member by default when the person has a Mousse ID
   (proposed), and may a Group owner turn certificate devices off for the
   whole Group?
3. **Fallback (a) without a code on old servers.** Accept automatic sibling
   approval there, or keep the comparison code until the server updates?
4. **Lost authority with no transfer.** Today that loses the root. Should any
   active device of the member be able to unbind the account key (with a
   delay, and a notice to the other devices), or must the person fall back
   to add-device?
5. **Signing out of Mousse ID for members that never bound an account.**
   Leave their standalone devices alone (proposed), or also revoke them?
6. **Certificate lifetime.** 30 days proposed.

## Risks

- Depends on the Net authority being reachable when a computer joins the
  device list; it is today by construction, but the per-account membership
  list now becomes authority state that must survive authority transfer and
  backups.
- A server that stays unreachable during a sign-out leaves the revoked
  computer able to open that Group until the revocation reaches it. The
  computer's own self-revocation and certificate expiry narrow this; it is
  not zero.
- The fallback (a) on old servers removes the comparison code for siblings;
  its check is only as strong as the Net delegation check in the client.
- Two parallel paths (certificates and add-device) mean two code paths to
  keep revocation-correct.

## Adjacent defects (not designed here)

- Signing out of Mousse ID revokes nothing in standalone Groups
  (`groups/hosted.rs:696-698`): the signed-out computer keeps a working
  device key. A small independent fix: revoke this device in every
  standalone Group on sign-out, with a prompt.
- The owner's last device cannot be revoked, so sign-out on the owner's only
  computer silently keeps access; it needs a transfer prompt.
- The access log's `Device` entry has no way to be authorized by an account
  key; needed before the log gates content.
- Closed-account cleanup is tracked separately in issue i408.
