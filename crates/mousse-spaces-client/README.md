# Profile client

## Native Rust host

Depend on the `mousse-spaces-client` package as a Rust library. The native
host provisions the profile directly. The desktop executable below uses the
same operations, persistence and result objects. See the
[two-profile loopback example](tests/native.rs) or run
`cargo test --locked -p mousse-spaces-client --test native`.

```rust
use mousse_spaces_client::{Endpoint, Enrollment, Id, Operation, Profile, Result, SpaceSigner};
use std::path::Path;

async fn start(
    root: &Path, profile_id: Id, endpoint: Endpoint, group: Id,
    signer: Box<dyn SpaceSigner>,
) -> Result<(Profile, serde_json::Value)> {
    let mut profile = Profile::open(root, profile_id, endpoint, vec![Enrollment { group, signer }])?;
    let page = profile.request(Operation::List, "{}").await?;
    Ok((profile, page))
}
```

* Supply a stable 16-byte profile ID, any number of distinct enrolled Group IDs
  and one trusted `Endpoint { address, ca, spki, server }`. Use a loopback
  `SocketAddr` with a nonzero port, DER CA bytes (1â€“65536), a 32-byte TLS
  leaf SPKI SHA-256 pin and the server signing `PublicKey`. Trust is
  checked when connecting, and the server checks current authorization on
  every request. Pairing is outside this interface. An IP endpoint always needs pinned trust.
  For Groups on several servers call `Profile::open_servers` with one
  `PrivateServer { endpoint, enrollments }` for each. Give each signing key
  once. The same Group ID on two servers is two Groups.
* Each Group has one connection of its own between requests. It stays open,
  with a ping while idle, until the Group is left, the account signs out, the
  server closes it or the profile is dropped. A request that finds it in use
  opens another, and a watch always has its own. A read that finds it lost is
  asked once more on a new one. Nothing else is sent twice.
* A phone calls `connections.keep(false)` when its app goes to the background and
  `connections.keep(true)` when it is back, with `connections` taken once from
  `profile.connections()`. The first closes the kept connections of all Groups
  of the profile, which would otherwise ping every 25 seconds. It does not wait
  for a running request: that one ends as usual and its connection closes then.
  Until the second call each request signs in anew and leaves nothing open.
  A watch is not affected.
* Implement `SpaceSigner: Send + Sync` with `public_key(&self) -> PublicKey`
  and `sign(&self, record: &SpaceRecord) -> std::result::Result<RawSignature, SignerError>`.
  All types are re-exported. Bind the native handle to its enrolled Group
  and public key (`PublicKey::from_sec1` on the uncompressed point). Check
  `record.group()` and `record.purpose()` (`Purpose::Open`, `Purpose::Message` or
  `Purpose::Command` for Group edits).
  Use ECDSA P-256 with SHA-256 on `record.as_bytes()`, hashing once.
  Convert a platform DER result with `RawSignature::from_der`. The library
  verifies signatures locally. Keep signing, provisioning and key handles
  inside native code. Never log records or expose a signing bridge to scripts.
* Give each profile its own existing absolute directory on encrypted private
  storage with trusted parents, no links and mode 0700 on Unix or an equivalent
  private ACL. The library opens `client.sqlite` exclusively under that root.
  It stores readable signed messages and positions, with no application-level
  encryption. No cwd changes, key files or desktop configuration are needed.
  Drop the profile before replacing its bindings or reopening its root.
* Run one ordered worker per profile on a host Tokio runtime with I/O and
  time enabled. `request(&mut self, op: Operation, input: &str)` accepts
  the raw JSON input object for `List`, `Info`, `ChannelInfo`, `Open` or
  `Send` in the table below. It returns the result as `serde_json::Value`
  or a `Failure` with `code()`. Omit framing and hello. Both input and
  serialized result must be under 262144 bytes. The 30-second timeout is
  cooperative. Bound synchronous signer calls and keep them and SQLite off
  the UI thread. The host owns cancellation and shutdown. After interruption,
  retry the identical send with its original token as described below.

## Desktop executable

Build with `cargo build --locked -p mousse-spaces-client`. Run the
[process integration test](tests/stdio.rs) with
`cargo test --locked -p mousse-spaces-client --test stdio`.
The child owns the device keys and outbound pinned connections. It has no
control listener, discovery, setup or pairing commands.

## Bootstrap one disposable local profile

1. Use the [standalone server instructions](../../README.md#standalone-server)
   to prepare a new server root, dedicated signing identity, separate creator
   public key and directly CA-signed loopback TLS certificate. Keep the server
   stopped during local CLI changes. Keep its private files outside the profile.
2. Provision a new durable, private working directory on encrypted local
   storage. Only the app account may access or modify it. On Unix use mode
   0700 and private keys with mode 0600. On Windows the provisioner must set
   and verify an equivalent private ACL. Trust the parent directory chain.
   Never use a shared directory or links. This file-based provisioning
   boundary requires OS protection. SQLite and the raw keys have no separate
   application-level encryption.
3. For a new test Group, use the local CLI with a fresh operator owner key.
   In the following commands replace each uppercase token with its value.
   Use fresh operation IDs from `mousse-spaces op` for each write.
   The first field printed by `create` is GROUP, its 32-character lowercase
   hex ID. Create the device key **in the client directory**. Transfer only
   the public hex printed by `keygen` to the operator for admission.

   ```sh
   mousse-spaces keygen OWNER.key
   mousse-spaces DATA OWNER.key create CREATE_OP Atlas Mina
   mousse-spaces keygen CLIENT_DIR/GROUP.key
   mousse-spaces DATA OWNER.key GROUP apply ADMIT_OP 1 member Jo DEVICE_PUBLIC_HEX
   ```

4. Place the trusted CA certificate in `ca.der` and write UTF-8
   `profile.json` without a BOM in the same client directory. Replace the
   placeholders below. Generate PROFILE_ID once with `mousse-spaces op`.
   SERVER_PUBLIC_HEX is the 65-byte uncompressed signing public key printed
   when creating the server key. PIN is the lowercase hex SHA-256 digest of
   the TLS leaf's DER SubjectPublicKeyInfo. Derive it offline from a trusted
   leaf with `hex::encode(spaces_client::pin(&leaf_der)?)`. Verify both values
   independently. Use the exact listener IP and port.

   ```json
   {
     "version": 1,
     "profileId": "PROFILE_ID",
     "address": "127.0.0.1:8443",
     "serverKey": "SERVER_PUBLIC_HEX",
     "spki": "PIN",
     "groups": ["GROUP"]
   }
   ```

   Use any number of distinct Group IDs on one server, each with its own
   `<group-id>.key` containing exactly 32 raw bytes. All hex is lowercase.
   The JSON and CA files are limited to 64 KiB each.

   For more servers add `servers`, each with its own key, pin and CA file in
   the same directory, and its `groups`. Leave `groups` out for a server
   you will join or create on. A signing key and a Group ID appear once in the
   whole file. Without the three fields above, `servers` alone also works.

   ```json
   "servers": [{
     "address": "192.0.2.7:8443",
     "serverKey": "SERVER_PUBLIC_HEX",
     "spki": "PIN",
     "ca": "ca-2.der",
     "groups": []
   }]
   ```

   Each Group is reached at its own server only. When that server does not
   answer, its Group is `unreachable` and no other server is asked. A Group
   saved on a server that is no longer listed stays in `client.sqlite`, out of
   use, and is there again under the same `groupId` once the server is back.
   A Group on a private server and a hosted one can have the same wire ID.
   They are two Groups with their own `groupId`, key and data.
5. Start the isolated listener as described above. Launch the trusted
   executable by absolute path with the sole argument `stdio`, the private
   directory as cwd and anonymous stdin/stdout pipes. No environment settings
   are needed. Launch one process per profile. Stop it on profile or trust
   changes. Never log frames or forward keys, file paths or endpoint data
   through the pipes.

## IPC v1

Prefix each UTF-8 JSON object with a four-byte big-endian length and a byte
of value 1. Length includes the type byte, excludes the prefix and cannot
exceed 262144. Exchange one request at a time. Start with
`{"id":1,"op":"hello","input":{"version":1}}`. Expect
`{"re":1,"result":{"version":1,"capabilities":["groups.list","groups.info","groups.channels.info","groups.open","groups.send"]}}`.
Version 1 always lists exactly these five. Send `{"version":2}` instead to get
`{"version":2,"capabilities":[...]}` listing every operation in the table below.
Other versions are refused.
Hello validates local provisioning. Remote access is checked on each operation.

Use unique positive u32 IDs, at most 65536 requests per process. Malformed
frames, envelopes or duplicate IDs close the pipe. Operation failures carry
`re` and a bounded `error` code instead of `result`. A reply too large for one
frame returns `limit`, unless the request envelope has `"parts":true`, which a
parent may send once `groups.reply.parts` is advertised. Then the result's JSON
text arrives as consecutive frames `{"re":id,"part":"...","n":0,"more":true}`,
the last with `"more":false`. Check that `n` counts up from 0 without a gap,
join every `part` and parse it: text with a part missing can still be JSON. Once
`groups.request.parts` is advertised, a request too large for a frame may be
sent the same way, as consecutive frames
`{"id":id,"op":op,"part":"...","n":0,"more":true}` whose `part`s join into the
input's JSON text; a gap in `n`, or anything between them, closes the pipe. An
input over 64 MiB answers `limit`. Remote work has a 30-second deadline and a 45-second
watchdog covers startup, each active frame and every write,
including pushed events: a parent that stops reading ends the child. Close stdin for normal shutdown.
Terminate the process to cancel an in-flight call and treat writes as uncertain.

| Operation | Input fields | Behavior |
| --- | --- | --- |
| `groups.list` | optional `cursor` | Returns `groups` with up to one authorized summary and optional `next`. Follow the cursor until absent. A denied Group is omitted even if access changes during the read. A Group that cannot be read right now is listed as `{groupId, name, unreachable, channels: []}`: `unreachable` is the reason (an error code) and `name` its last known name. Only faults of the profile itself fail the list. |
| `groups.info` | `groupId` | Current summary with retention, members and bots at one revision. |
| `groups.channels.info` | `groupId, channelId` | Current selection and caller-specific controls. |
| `groups.audience` | `groupId, channelId` | Version 2. Who can read the channel now, read at one revision: `{groupId, channelId, revision, open, readers: [{memberId, name, role, because}], bots: [{botId, name, ownerMemberId}]}`. `open` is true for `#general`, which every present and later member reads. `readers` are the channel's members (`because` holds `"member"`) and the owner of each active bot in it, whose device runs the bot (`"botOwner"`), each once, ordered by ID. Nobody else is named: a Group owner outside a channel is not a reader. A change during the read is retried once, then `stale_revision`. Re-read it on `groups.changed` with reason `revision`. |
| `groups.features` | `groupId` | `{methods}`: the permission methods that work in this Group for this person now. Only what this Group's own server supports (it echoes `roles-v1`); edits only for the owner and admins. |
| `groups.roles.list` | `groupId` | `{groupId, version, roles: [{roleId, name, memberIds}], canEdit}`. `version` is the Group revision as a JSON number. Every member reads roles. |
| `groups.roles.save` | `groupId, opId, expectedVersion, name, memberIds`, optional `roleId` | Owner and admins. Creates (without `roleId`, which is then derived from `opId`) or replaces a role. Names are 1–64 characters, unique ignoring case; members must be current. Answers like `groups.roles.list` at the new version. |
| `groups.roles.remove` | `groupId, opId, expectedVersion, roleId` | Owner and admins. Rights that named the role no longer count through it. |
| `groups.rights.read` | `groupId, botId` | `{groupId, botId, version, personal: false, set, abilities, groupOwner, canEdit}`. The only ability is `{abilityId: "answer", kind: "answer", version: 1, to}`. `set: false`: no right was saved, so nobody may ask the bot until the owner or an admin grants it. The owner and admins see the holders in `to` (`{kind: "everyone"}`, `{kind: "role", roleId}`, `{kind: "person", memberId}`). Anyone else gets the ability with `to: []` only when they may ask, and no ability otherwise (also when no right is saved): the server never sends them holders. |
| `groups.rights.save` | `groupId, opId, expectedVersion, botId, abilities: [{abilityId: "answer", version: 1, to}]` | Owner and admins. Exactly that one ability; any other field or ability is `invalid_request`. An empty `to` answers nobody. Answers like `groups.rights.read`. |
| `groups.open` | `groupId, channelId`, optional `after`, `clientMessageIds` | Returns the newest contiguous window that fits the encoded reply (up to 12 verified messages), ascending, with the head, and (version 2 only) `floor` when retention removed messages up to that sequence; a version 1 session gets `update_required` instead of a page with that gap. If the entire range after an explicit cursor cannot fit, the read position stays unchanged and the call returns `limit`. Once the channel was opened here before, and the server shares read positions, the reply has the member's new one as `maxRead`. It counts towards the frame, and is left out when it could not be had or no longer fits. Each message has `messageId`, `sequence`, `memberId`, `text`, `created` (when it was written, by the writer's clock) and `committed` (when the server took it), both as JSON numbers of Unix milliseconds. |
| `groups.send` | `groupId, channelId, clientMessageId, text, mentions`, optional `createdAt` | Nonblank text up to 16384 UTF-8 bytes and up to 32 unique bot IDs in `mentions` (when `groups.send.mentions` is advertised). Returns the scoped IDs, actual message ID, sequence, `created` and `committed` (left out for a file send acknowledged by an older client). `createdAt` makes the send recoverable (see below). Optional `expectedRevision` (decimal, `groups.send.guarded`): the Group revision the message's readers were checked at. The server commits it only while the Group is at exactly that revision, in the transaction that stores it; any change of who reads a channel takes a new revision. Otherwise `stale_revision`: nothing committed, and the draft stays, so the same `clientMessageId` sends the same message again at the revision its readers are checked at next. A message that already committed is answered from its receipt whatever the revision is now. A server without `guarded-send-v1` makes it `unsupported` before anything is sent or kept. It is not part of the draft. |
| `groups.invite` | `groupId, opId, action`, then `purpose: "member", expires` for `invite.issue` or `inviteId` for `invite.revoke` | Issue returns `groupId, inviteId, purpose, locator, expires` (Unix ms). Revoke returns `revision`. A private loopback endpoint cannot issue an invitation. Hosted Groups issue managed invitations even on profiles with a private loopback server. |
| `groups.pending.list` | `groupId`, optional `cursor` | Returns `requests` of `requestId, displayName, comparison, expires` (up to 16) and optional `next`. |
| `groups.pending.decide` | `groupId, opId, expectedRevision, requestId, approve` | Approves or denies one join request. Returns `revision`. |
| `groups.history` | `groupId, channelId, before`, optional `clientMessageIds` | Up to 12 messages just before `before`, ascending, within one frame, with the head and any retention `floor`. Messages are as in `groups.open`. Does not change the read position. Page on from the lowest returned sequence. |
| `groups.channels.create` | `groupId, opId, expectedRevision, name, memberIds, botIds` | Returns `revision, channelId`. The caller must be one of `memberIds`. |
| `groups.channels.update` | the same plus `channelId` | Replaces the name and roster. Returns `revision, channelId`. |
| `groups.permissions` | `groupId, opId, expectedRevision, membersCanAddChannels, membersCanInvite` | Returns `revision`. |
| `groups.retention` | `groupId, opId, expectedRevision, retentionDays` | Message retention in days, `0` for none. Returns `revision`. Version 2 only. A server too old for retention refuses it with `access_denied`. |
| `groups.channels.posting` | `groupId, opId, expectedRevision, channelId, adminsOnly` | Version 2 only. Only owners and admins may post in that channel, or everyone again. Returns `revision`. |
| `groups.channels.mute` | `groupId, opId, channelId, muted` | Version 2 only. Mutes or unmutes the channel for this member only, signed on the session that sends it. Changes no revision. Returns `groupId, channelId, muted`. |
| `groups.leave` | `groupId, opId, expectedRevision` | Version 2 only. Removes your own member and revokes this device. Returns `revision`. |
| `groups.delete` | `groupId, opId, expectedRevision` | Version 2 only. Owner only. Deletes the Group and revokes this device. Returns `revision`. |
| `groups.transfer.offer` | `groupId, opId, expectedRevision, successorMemberId` | Version 2 only. Owner only. Journals a new transfer ID and posts an in-band offer to `#general` for `successorMemberId`. Returns `{opId, groupId, transferId, successorMemberId, expectedRevision, expires, state}` (`offered`, `expired`, or `committed` on retry after commit). |
| `groups.transfer.pending` | `groupId` | Version 2 only. Lists live ownership transfer offers from the current owner at the current revision addressed to this member: `{groupId, offers: [{transferId, fromMemberId, expectedRevision, expires, state, acceptanceExpires?}]}`. |
| `groups.transfer.accept` | `groupId, opId, transferId, expectedRevision` | Version 2 only. Successor verifies the live offer, signs an `Acceptance` with its device key (60-second window), journals the reply and posts it to `#general`. Returns `{opId, groupId, transferId, expectedRevision, expires, state}` (`accepted` or `expired`). |
| `groups.transfer.status` | `groupId, opId` | Version 2 only. Owner polls or completes a journaled transfer. Once the successor's acceptance appears within its 60-second window, journals and submits `Action::TransferOwner` and returns `{..., state: "committed", revision}`. After a prepared submission, reads the receipt via `command_status` and returns `uncertain` on a denied lookup, never resending. Also readable via `groups.commands.status`. |
| `groups.commands.status` | `groupId, opId` | Reads the receipt without running the command: `{opId, state: "committed", result}`. A denied read (access may have changed since) returns `access_denied`, never absence. An unknown opId returns `unknown_operation`. |
| `groups.join.preview` | `locator` | Parses a Join locator offline. Returns `{kind: "managed", expires}` for Plus or `{kind: "standalone", host, fingerprint, expires}` for a configured private server. Any other private server returns `trust_failed`. |
| `groups.join` | `operationId, locator, displayName` | Applies with a new key. Returns `{operationId, state: "pending", comparison, expires}`. |
| `groups.join.status` | `operationId` | Returns the pending result, `{state: "joined", groupId, memberId, channelId}`, `{state: "failed", errorCode: "closed"}`, or `{state: "cancelled"}`. For a private join, if a lost reply left no request ID, the child looks the request up on the server with the applicant key, saves its ID and answers as usual; `{state: "retry"}` means the server holds no request, asked only after the original could no longer land. `uncertain` means the server could not give that explicit answer (unreachable, busy or a storage fault), or less than a minute has passed since the last server challenge a join was signed for. |
| `groups.join.cancel` | `operationId` | Withdraws the request and returns `{state: "cancelled"}`. Private requests can be looked up after a lost reply. For hosted recovery see below. An approval that committed first returns the joined result. |
| `groups.devices` | `action: "list", groupId`, optional `cursor`, `revoked`, `includeServer` | Returns `groupId, group, memberId`, up to 64 active (or, with `revoked: true`, revoked) `devices` of `deviceId, current, revoked`, optional `next`, and open `requests` of `requestId, comparison, expires` for this member. For a private Group also `server`, the fingerprint of its server's key, with `includeServer: true` or when the profile has several private servers. |
| `groups.devices` | `action: "approve", groupId, opId, expectedRevision, requestId` | Approves a listed request for this member. Returns `revision, deviceId`. Journaled like other edits; repeating the opId returns the same receipt. |
| `groups.devices` | `action: "revoke", groupId, opId, expectedRevision, deviceId` | Revokes one of this member's devices. Returns `revision`. |
| `groups.devices` | `action: "add", operationId, group, memberId`, optional `server` | On the new device, with `group` and `memberId` from the other device's list. `server` is the `server` of that list. With several servers it is required, and without it the call is `invalid_request`. Returns `{operationId, state: "pending", requestId, comparison, expires}`. Repeat the same call after approval to get `{operationId, state: "added", groupId}`. |
| `groups.protect` | `value` | Holds a private input in memory and returns a one-use `codeHandle`. For a server link the value is the setup link and code separated by whitespace. |
| `groups.connect` | `intent: "create", locator: "server_link", codeHandle` | Parses the link offline and returns `candidateId, host, fingerprint, trust, capabilities` (`["create"]`). `trust` is `verified` only when the link names the origin, server key and TLS pin of one of this profile's servers, else `mismatch`. |
| `groups.confirm` | `operationId, decision: "connect", candidateId` | Claims creator rights with the code. Returns `{state: "ready", serverHandle}` or `{state: "failed", errorCode}` (`trust_failed`, `pairing_failed`, `unsupported`). The candidate is single use. The creator key and claim are journaled per server before it is contacted. Any later confirmation for that server, under any `operationId`, resumes the saved claim through claim status and returns the same handle. While a sent finish could still commit (code lifetime plus the attempt window, 11 minutes) it returns `pairing_pending` and keeps the key. |
| `groups.create` (private server) | `opId, target: {serverHandle}, name, displayName`, optional `projectId, agentIds` | Creates a Group as the claimed creator with a new owner key and enrolls it. Returns `{state: "created", groupId, channelId}`, `{state: "pending"}` when the reply was lost, or `{state: "failed", errorCode}`. A string `target` such as `"hosted"` goes to hosted creation (see below). Retry with the same `opId`. |
| `groups.status` | `operationId` (the create `opId`) | `{state: "retry"}` when nothing was journaled, so nothing was sent. Otherwise looks up the receipt on the server without sending the create: the created result, or `retry` when the server has no such Group. Only an explicit `groups.create` with the same `opId` sends it again. |
| `groups.watch` | `groupId, channelIds`, with `groups.watch.resume` optional `resume, cursors, revision, readMarks`, and with `groups.limits` optional `limits` | Version 2 only. Subscribes from each channel's current head, or from its sequence in `cursors`, and returns `{groupId, channels: [{channelId, head}]}`; a resumable watch also returns `revision` and each channel's `floor` and `maxRead`. The child then pushes events between replies (see below). `reset_required` when the server holds less than was already seen. A server without `watch-resume` watches at most 8 channels. Only the first 8 asked for are watched then, and a resumable watch names the others: `notLive: {channelIds, reason: "server_update"}`. Show them as not live until the server is updated, put the channel on screen first, and watch again to change which ones are covered. The field is absent when every channel is covered, as on any current server. |
| `groups.unwatch` | `groupId` | Version 2 only. Ends every watch of that Group and frees their slots at once. Returns `{groupId, unwatched}`, `false` when none was active. Each ended watch then writes one final `{reason: "ended", error: "unwatched"}` frame and nothing after it. To change a watch's channels, unwatch and watch again. |
| `groups.bots.prepare` | `groupId, opId, name` | Version 2 only, private server only. Generates and stores a bot key locally in `client.sqlite` under `opId`, returning `{groupId, name, publicKey}` (65-byte uncompressed SEC1 hex; never the private key). A moderator uses that `publicKey` in `groups.bots.register`, and this device binds and activates it with `groups.bots.approve`. |
| `groups.bots.register` | `groupId, opId, expectedRevision, name`, optional `ownerMemberId, publicKey` | Version 2 only, private server only. Without `ownerMemberId` and `publicKey`, registers a bot owned by this member, with a new key made and kept in `client.sqlite` (never returned); the server enables it at once, run by this device. With both `ownerMemberId` and `publicKey` (moderators only, for another member), registers a pending bot with that member's public key and keeps no key locally. Returns `{revision, botId}`. A retry with the same `opId` replays the same registration; read a lost reply back with `groups.commands.status`. |
| `groups.bots.approve` | `groupId, opId, expectedRevision, botId, publicKey` | Version 2 only, private server only. Owner only. Approves a pending bot registered for this member, binding this device as its runner on the server and binding `botId` to the local private key prepared for `publicKey` (fails with `not_found` if this device does not hold that key). Returns `{revision}`. |
| `groups.bots.remove` | `groupId, opId, expectedRevision, botId` | Version 2 only, private server only. Removes a bot (its owner or a moderator). Returns `revision`. Once it committed, this profile forgets the key of a bot it ran. |
| `groups.bots.list` | `groupId` | Version 2 only, private server only. Read locally: `{groupId, bots: [{botId, name}]}`, the bots this profile runs in that Group. |
| `groups.bots.pending` | `groupId` | Version 2 only, private server only. Moderators: `{groupId, bots: [{botId, name, ownerMemberId}]}`, bots registered for members who have not approved them yet. |
| `groups.bots.mentions` | `groupId, botId`, optional `after`, optional `bots` | Version 2 only, private server only, for a bot this profile runs. People's mentions of the bot, oldest first, at most 12: `{groupId, botId, start, head, mentions: [{cursor, channelId, messageId, memberId, sequence, text}]}` (each also with `allowed` from a server with roles: whether its author may ask the bot now). The first read records the newest mention as the bot's `start` and returns none: earlier mentions are context, never invocations. Later reads never reach back past `start`, whatever `after` says. Without `bots`, a bot's message never appears. With `bots: true` (advertised as `groups.bots.asks`), mentions of the bot in other bots' replies appear too, each with `botId` (the calling bot) and `askerId` (the author of the person's message the chain started from); `memberId` stays the reply's member, and `allowed` is whether both that author and the calling bot's owner may ask the bot now. A server without the feature returns people's mentions only. Pass the last handled `cursor` as `after`, and dedupe by cursor and `messageId` before invoking. A page that would not fit one reply frame is cut to its longest oldest-first prefix; read on after its last cursor. A single mention too large alone keeps its IDs, with `text` shortened and `truncated: true` (read it whole with `groups.history`). |
| `groups.bots.reply` | `groupId, botId, opId, channelId, text`, optional `replyTo` (the mention answered), optional `mentions` | Version 2 only, private server only. Posts as the bot. The server commits it only with `replyTo` naming a mention of the bot whose author may ask it now, else `access_denied` and nothing is kept. For a bot's mention, both the author of the person's message the chain started from and the calling bot's owner must be allowed. With no right saved, nobody may ask. The reply's outline is kept before it is first sent, never its text; a retry with the same `opId` reads its status and sends the same reply again only if it never committed. Returns `{messageId, sequence}`. Once a reply committed, only a small receipt is kept (its outline is dropped): a retry answers from it and sends nothing. The newest 1024 receipts are kept; a reply still in flight is never dropped. A reply the server refused is forgotten. `mentions` (`groups.bots.asks`): unique 32-hex bot IDs in one list of any length, never the bot itself, else `invalid_request`; past the first 32 they go in the mentions extension. Such a list on a server without `unbounded-v1` is `update_required`, and a reply too large for one frame is `limit`; either way nothing is sent or kept, so the same `opId` can be used again. On a server with the feature, each named bot is invoked once per person's message the chain started from: never one that message named, one already invoked under it, or the bot itself; a skipped one stays in the signed reply. The kept reply covers its mentions, so a retry with other mentions is `id_conflict`, and a retry after a lost acknowledgement sends the same ones. Optional `expectedRevision` (decimal, `groups.bots.reply.guarded`, needs `replyTo`): the Group revision the reply's readers were checked at. The server commits it only while the Group is at exactly that revision, in the transaction that stores it; any change of who reads a channel takes a new revision. Otherwise `stale_revision`: nothing committed, so the same `opId` can go again with the revision its readers are checked at next. A first try keeps nothing; a retry keeps its row, as an earlier try may still commit, and the next call reads its status before sending it again. A server without `guarded-send-v1` makes it `unsupported` before anything is sent, and a first try keeps nothing. It is not part of the kept reply: a retry that already committed is answered from its receipt whatever the revision is now. |
| `groups.bots.limits.read` | `groupId` | Version 2 only. Listed in `groups.features` only where the Group's server echoed `bot-limits-v1`; elsewhere `unsupported`. `{groupId, version, bots: [{botId, mayAsk}]}`: which bots each of this member's own bots may start by mentioning them in a reply. `version` is a decimal string, `"0"` before the first set. Nobody else reads them. |
| `groups.bots.limits.set` | `groupId, opId, expectedVersion, bots: [{botId, mayAsk}]` | Version 2 only, offered like `groups.bots.limits.read`. Replaces the limits of the bots it names (this member's own) and leaves the others; `mayAsk: []` starts no bot. Repeats are folded and a bot naming itself is dropped; a bot named twice is `invalid_request`, more than 64 bots per set (limits, not IDs) `limit`, a set whose signed command would not fit 16 KiB (about 900 IDs in total across the set; one bot's list has no count of its own, and there is no cap per owner) `limit` before anything is kept, an ID that was never a bot of the Group `invalid_request`, another member's bot `access_denied`, a wrong `expectedVersion` `stale_revision`. Returns `{groupId, version}`, one more when something changed. Journaled under `opId`: the same input answers the first `version` again, other input is `id_conflict`, a refusal frees the `opId`. `groups.commands.status` reads it too. The Group revision does not change. |
| `groups.bots.reply.status` | `groupId, botId, opId` | Version 2 only, private server only. Never sends: `{state: "committed" \| "purged", messageId, sequence}` or `{state: "not_committed", messageId}`. `unknown_operation` when nothing was kept under that `opId`. |

After `groups.watch`, the child writes unsolicited frames with the same
framing, `{"ev":"groups.changed", ...}` with no `re`, only to a parent that
said hello version 2:

- `{groupId, channelId, reason: "message", head}` (plus optional `mentions`,
  an array of mentioned 32-hex bot IDs when the watch opted in with
  `mentions: true`, advertised as `groups.watch.mentions`, and the message
  carries verified mentions, together with `messageId`, the ID of the
  message those mentions were verified against) for each new message; call `groups.open` with
  `after` to read it.
- `{groupId, reason: "revision", revision}` when the roster, channels,
  permissions or settings change; re-read `groups.info`.
  A resumable watch adds `channelsAdded` and `channelsRemoved`; to follow an
  added channel, unwatch and watch again with `cursors`.
- `{groupId, channelId, reason: "reset", cause: "floor", floor}` on a
  resumable watch when messages expired before they were pushed.
- `{groupId, reason: "ended", error}` once when the watch stops, for example
  `access_denied` after a removal or `unavailable` when the connection drops.
  Watch again to resume; `groups.open` with `after` fills any gap.
  Once the child sees a watch end, it drops that watch's unwritten notices,
  so `ended` is the next and last frame for it, and its slot is free at once.
  `groups.unwatch` ends a watch the same way, with `error: "unwatched"`.
  Its final frames are written right after its reply, before the next
  request is handled.

A watch that asks with `limits: true` (offered with `groups.limits`) also gets
`limits: {unbounded, longBody}` in its reply, from that watch's own connection,
and `{groupId, reason: "capabilities", limits}`, with the new values, on that
watch's own event stream when they changed since the Group's last such watch. `unbounded` is true when the Group's server echoed
`unbounded-v1`, so a send may name more than 32 bots; it is a hint, and the
send on its own connection decides. A watch without the flag gets neither.

Every `groups.watch` reply and every `groups.changed` frame from a watch also
carry `watchId`, a decimal string unique within the process, so a parent can
tell an old watch's frames from a new watch on the same Group.

Use the opaque `groupId` from the list. It binds the profile, server signing
key, Group and enrolled device. Other wire IDs use 32 lowercase hex digits.
Revisions, sequences and heads are decimal strings. Unread is the channel
head minus the last opened head (local or shared, and never below the
retention floor), less the sends of this device the server acknowledged after
that head. It never counts a send of this device whose receipt is known. A
send without a receipt yet still counts until its receipt is known. A server
that answers `channel.unread` counts instead, for the channels that look
unread: then the member's own messages from its other devices are not
unread either, while its bots' messages are. An initial open shows the latest window
and marks through its head. It does not establish a complete archive.

Use a durable client message ID (1â€“128 ASCII letters, digits or `-_:.`)
unique within the Group handle. Preserve `client.sqlite` with the profile.
It holds read positions, Group names and the outline of every message sent,
acknowledged ones included: everything a message is signed over but its text.
Outlines, commands and transfers are kept for as long as the profile holds the
Group, so a retry finds its record however late it comes. No number of them and
no file size stops the profile; only the disk does. A send commits the outline
before transmission. On an uncertain outcome, explicitly retry the same request
with a fresh IPC request ID. The same signed record is rebuilt from the outline
and the text of the retry, so the server answers with the first receipt. The
child rechecks current access and requires a live matching receipt even after earlier success. Changed text
cannot reuse a token once its message committed, and a changed channel or
mentions never can. No automatic replay or eviction occurs.
Deleting the database loses retry identity. Never reset it.

**Finding a send whose answer was lost.** When `groups.messages.sent` is
advertised (version 2), `groups.open` and `groups.history` take an optional
`clientMessageIds`: up to 64 different client message IDs of sends the parent
is unsure about. A message on the returned page that is one of them carries its
`clientMessageId`, and no other message does. Without the field no message in
any reply has one.

- A name means that the server has that send, with this `messageId`, `sequence`
  and text. It is given only when the signed message agrees with the outline
  saved for that ID in this Group and channel: server, message ID, member, this
  device's key, time and mentions. Text, author or sequence alone never count,
  so the same words from another device, or sent twice, stay separate.
- No name says nothing. The send may be on another page, may still be on its way
  or may never have arrived, or its record may be damaged or contradict another
  one. Keep the send as uncertain, and retry it only with its original ID.
- A name is final. A later failure or timeout of that send does not undo it.
- With more than 64 uncertain sends, ask in batches. `groups.history` with
  `before` one above the `head` reads the newest page again and leaves the read
  position alone. New messages can move the page between two batches, so join
  the replies by `messageId`. Older pages need their own request.
- Names count towards the frame. A page may then hold fewer messages than
  without them: page on with `groups.history` as usual. With an `after`,
  `groups.open` returns `limit` when the whole range no longer fits, and marks
  nothing as read. Ask without the field or with fewer IDs.
- More than 64 IDs, a repeated or malformed one, or `null` is
  `invalid_request`, before anything is contacted. An empty list asks for
  nothing. Version 1 refuses the field, as it always did.

The match is made in this process, after the server allowed the read. The IDs
are never sent to the server, and a refused read returns only its error. Asking
changes no saved send. `groups.open` marks messages as read as it does without
the field. Events never carry a `clientMessageId`.

**A send that survives a lost or older `client.sqlite`.** When
`groups.send.recoverable` is advertised (version 2), `groups.send` takes an
optional `createdAt`: when the person sent the message, a JSON integer of Unix
milliseconds from 1 to 9007199254740991. `clientMessageId` must then be 32
lowercase hex digits of a random 128-bit value, never a counter or a hash of the
text. The client derives the message ID from the `groupId` and `clientMessageId`
and uses `createdAt` for the message time. This lets the server recognize the
same send even if the client has lost its outline. A successful retry returns
the original `messageId` and `sequence`.

- Before the first call, save the whole request encrypted: `groupId`,
  `channelId`, `clientMessageId`, `createdAt`, `text` and `mentions`, with the
  account and its place in the queue. After a restart, repeat it unchanged and in
  order. The child stores no text and keeps no order.
- The request never changes, `createdAt` included. Edited text is a new send.
- Only a receipt or a verified history match (above) confirms a send. If the
  pages you read have no match, retry the saved request unchanged.
- `id_conflict` leaves delivery uncertain. The request may have changed, or
  retention may have deleted a message and its bot mentions. In that case the
  server can no longer verify the mentions even on an exact retry. Stop
  automatic retries, keep the text available to its owner and never resend it
  under a new ID automatically.
- `access_denied` confirms nothing either. Keep the message, and send nothing
  until the person has access again. The server also gives it for a `createdAt`
  more than two minutes ahead of its clock.
- A device that enrolled again has a new key and a new `groupId`, and the old one
  is refused. Never move a saved request to the new `groupId`: the message may
  have arrived from the old one, and would be posted twice. Let the person decide.
- Use `createdAt` from the first attempt on. A send first tried without it keeps
  its own message ID while its outline is there, and is not recoverable without.
- `null`, any other type or range, and another form of `clientMessageId` are
  `invalid_request`, before anything is contacted. So is the field in version 1.
  Without the field a send works as it always did.

Neither the `clientMessageId` nor the `groupId` is sent to the server, only a
message ID made from their SHA-256.

No message text stays in `client.sqlite`, its journal or a temporary file.
An open turns messages and bot replies an earlier version stored whole into
outlines, and writes the file anew, so that its unused parts hold none either.
That takes about as much memory as the file is large. It is done at the first
open with this version, and again only when an earlier version stored text or
the file has free pages that may hold some. Triggers in the file note such text,
whichever version writes it. Every other open neither reads all records nor
rewrites the file. When a wipe fails no record is lost, the profile does not
open (`storage_unavailable`), and the next open tries again. The digest of a bot
reply is kept. Copies outside the profile, such as backups, are not reached.

Group edits (`groups.invite`, `groups.pending.decide`, `groups.channels.create`,
`groups.channels.update`, `groups.permissions`, `groups.retention`,
`groups.channels.posting`, `groups.channels.mute`, `groups.leave`, `groups.delete`) take an `opId`
(1–128 ASCII letters, digits or `-_:.`) unique within the Group handle.
The child signs the command at the reviewed revision and journals it in
`client.sqlite` before sending it. Every command is kept. Reusing an
opId with a different request returns `id_conflict`. To recover a lost reply,
call `groups.commands.status`, or explicitly retry the same request, which
reads the receipt on a fresh connection. The server answers a missing and an
inaccessible receipt alike (`access_denied`), so a retry that cannot read one
returns `uncertain`: the command stays journaled and is never resent. Reload
the current state before deciding on a new operation with a new `opId`.
Nothing is replayed automatically.

A join is journaled under its `operationId` with a new software key before the
server is contacted. The key is stored in `client.sqlite`, and a Group approved
for it is enrolled at once and again on every start. Private joins must target one
of this profile's own servers; a locator is never followed elsewhere. The reviewed
origin, server key fingerprint and TLS pin are saved with the operation, and
retry, status and cancel return `trust_failed` without contacting anything if
the profile's endpoint has changed. At start, a joined Group is enrolled only if its saved
destination matches the current endpoint; otherwise it stays in the journal,
unlisted, and nothing about it is sent. A retry after a lost reply first checks
whether the key was already admitted. Private invitations require a publicly
reachable endpoint. A hosted invitation carries no private endpoint.

Before creating a profile, run `mousse-spaces-client preview-hosted-join`
with the raw locator on stdin (up to 4096 bytes, no trailing newline).
It reads no profile, makes no network request and writes a single JSON
object to stdout. A valid hosted invitation returns the same managed
preview as `groups.join.preview`. Other inputs return `{error: code}`.
Preview alone never submits a membership request.

## Groups hosted by Mousse Plus (IPC v2)

The child can also hold Groups hosted by Mousse Plus beside the profile's
private server. It never contacts Plus. The parent calls Plus
(`/v1/spaces/reserve`, `/v1/spaces/resolve`) and hands each Space pass to the
child with the node that serves it. Hosted operations need `hello` version 2.
A version 1 session never sees hosted Groups: they are left out of
`groups.list`, any operation naming one returns `access_denied`, the hosted
operations return `unsupported`, and no events are written.

Pin the Plus issuer keys in `profile.json` as `"plusIssuers": ["SEC1_HEX", ...]`
(1-8 keys, provisioned like the server CA). Without them `groups.create`
returns `unsupported` and every pass is `pass_invalid`. The parent can replace them later with
`groups.issuers.set` (below) without rewriting files.

**Profile with only hosted Groups.** Private servers are optional. Leave
out `address`, `serverKey`, `spki`, `groups`, `servers` and `ca.der`, and give
`plusIssuers` instead:

```json
{ "version": 1, "profileId": "PROFILE_ID", "plusIssuers": ["SEC1_HEX"] }
```

Give all three of `address`, `serverKey` and `spki` (with any `groups`) or
none of them. A profile with neither a private server nor issuer keys is
refused at `hello` with `storage_unavailable`. A profile with only issuer keys supports
hosted invitations and joins in version 2. A version 1 session lists no
hosted Groups. Existing private profiles work as before. The child checks every supplied pass itself before
using it: the Plus signature, the Space, purpose, expiry, creation operation
and this device. The pass must also name the node (`nodeId`, the SHA-256 of
`serverKey`), and the node must prove that key in `hello` before the pass is
sent. So a parent alone cannot point the child at another server.

**Hosted joins.** A confirmed `groups.join` saves the exact request and
applicant key before it asks for a pass. Keep the operation ID under the
same desktop profile and Plus account. To repeat an explicit application
after a restart, use `groups.join {operationId, resume: true}` without
copying the locator into a second journal. This form cannot start a new
operation or resume a private join.

Status and cancellation never submit an application. Before the first
send, status returns `retry` and cancellation is local. If the node may
have received the request but its reply was lost, status can return
`replay`. This means the pending ID is missing and the person can
explicitly repeat the same application. The node returns the same pending
request for the same applicant key. Without that ID, cancellation returns
`uncertain` until the pending request is recovered or admission is proved.
With the ID, status and cancellation use the node's applicant operations.
An approval that wins a race with cancellation still requires a successful
open. Keep checking if Plus has yet to receive the new roster.

**Events.** In version 2 the child may write event frames, framed like
replies, with `ev` and no `re`. They come only just before the reply to the
request that raised them, at most one per Space or creation, so the pipe
stays one request at a time and in order:

* `{"ev":"pass.needed","purpose":"initialize","creationOpId"}`: fetch an
  `initialize` pass for that creation.
* `{"ev":"pass.needed","purpose":"open","creationOpId","spaceId"}`: an
  `initialize` for that creation was sent and may have committed (for
  example the child stopped before recording it). Fetch an `open` pass for
  the Space. The next `groups.create` opens it, checks that this device owns
  it and returns `created`. If Plus will not issue an `open` pass because the
  Space never became active, supply an `initialize` pass instead.
* `{"ev":"pass.needed","purpose":"open","groupId","spaceId"}`: fetch an
  `open` pass for that Space (`spaceId` is the Plus Space ID, `groupId` the
  opaque handle). A joined member also supplies `devicePublicKey` here.
* `{"ev":"pass.needed","purpose":"join","joinOpId","spaceId","inviteId","devicePublicKey"}`:
  resolve a join pass for that invitation and applicant. If Plus reports
  existing membership after a lost reply, try an open pass for the same key
  and operation. A conflict by itself never grants membership.
* `{"ev":"pass.needed","purpose":"open","joinOpId","spaceId","devicePublicKey"}`:
  resolve an open pass for the applicant after approval. The node must
  admit this key before enrollment. The public key is SEC1 hex.
* `{"ev":"pass.needed","purpose":"bot","groupId","spaceId","botKeyHash","botPublicKey"}`:
  fetch a `bot` pass for that bot (`botPublicKey` is its 65-byte SEC1 hex
  public key for Plus `resolve`, `botKeyHash` its SHA-256 hex).

Events never carry private keys or passes. The child raises `open` or `bot` when it has no
live pass, when the node refused the one it had, and early, while the
current pass still works, once it expires within 60 seconds. A request that
needed a pass it did not have fails with `pass_required`; supply one and
retry the same request (sends and Group edits are already idempotent by
their tokens). When no pass can be had for a `groups.list` page, ask for that
page once more with `unreachable: {groupId, code}`: the Group is then listed
as unreachable for that reason, or left out for `not_found`.

| Operation | Input fields | Behavior |
| --- | --- | --- |
| `groups.create` | `target: "hosted", opId, name, displayName` | `opId` is 32 lowercase hex, the Plus `creationOpId`. The first call journals a new device key and returns `{opId, state: "reserving", devicePublicKey}` (65-byte SEC1 hex, for `reserve`) with an `initialize` event. After that pass is supplied, the same call initializes the Space and returns `{opId, state: "created", groupId, spaceId, memberId, channelId}` (`channelId` is #general). Retry with the same opId at any step; a changed name returns `id_conflict`. A refused pass returns `pass_required` with a new event. |
| `groups.create.status` | `opId` | The journaled `reserving` or `created` result, without contacting anything. Unknown returns `unknown_operation`. |
| `groups.pass.supply` | `spaceId, purpose, origin, serverKey, pass, expires`, plus `creationOpId` for `initialize` or `botKeyHash` for `bot`, or `joinOpId` for an applicant | `purpose` is `open`, `initialize`, `join` or `bot`. Applicant passes are consumed once and must match the journaled key, Space and, for a join, invitation. `origin` is the node's `https://host[:port]` (a host name; WebPKI trust), `serverKey` its 65-byte signing key, `pass` the pass bytes in lowercase hex, `expires` Unix ms. Returns `{}`. A pass that fails the checks above returns `pass_invalid`, or `trust_failed` when it names another node. Expired returns `pass_expired`; an `open` or `bot` pass for a Space or bot this profile does not hold returns `access_denied`. |

| `groups.issuers.set` | `issuers, generation` | Replaces the pinned Plus issuer keys (1-8 distinct 65-byte SEC1 hex keys) and returns `{generation}`. `generation` is a positive integer that never goes back: an older one returns `stale_generation`, the same one with a different set returns `id_conflict`, and the same one with the same set, in any order and with duplicates removed, is accepted again. An empty set returns `invalid_request`. The set is saved in `client.sqlite` in one statement, takes precedence over `plusIssuers` from then on (also after restarts), and the next pass check uses it. Every cached pass from an issuer no longer pinned is dropped at once, and each use rechecks its issuer, so the next operation needing it raises `pass.needed` and returns `pass_required` (or `reserving` for `groups.create`). |
| `groups.names` | `long` | Only `{"long":true}`, which returns `{"long":true}`; anything else returns `invalid_request`. The host says it reads names of any length (Group, channel, display, bot and role names up to 4,096 bytes; trimmed, NFC, no control characters), not only up to 120 characters (64 for roles). Connections opened after it declare `long-names-v1`, so their servers may send such names; connections already open keep the old limits until they reconnect. It cannot be undone for this process. Send it right after `hello`, and only once every reader and input of the host takes long names. After it, `groups.create`, `groups.join`, `groups.channels.create`/`update`, `groups.roles.save` and `groups.bots.register` take names of that length where the Group's server echoes `long-names-v1`; anywhere else, or without `groups.names`, a name over 120 characters (64 for roles) returns `invalid_name` before anything is sent. |

Once created or joined, a hosted Group appears in `groups.list` and works with
`groups.info`, `groups.channels.info`, `groups.open`, `groups.send`,
`groups.history` and the Group edits, each using the current `open` pass.
Passes and nodes are kept in memory only, so after a restart every hosted
Group asks again. The device key lives in `client.sqlite` and is enrolled at
every start. Plus admits hosted Groups against the current plan. A profile
itself sets no limit on how many Groups it holds.

Hosted nodes are trusted through the public WebPKI roots. In test and debug
builds only (a release build refuses it), add `"hostedRoots": "FILE"` to `profile.json` naming one DER root
certificate in the profile directory; this also allows a
`https://localhost:PORT` origin. See the [hosted test](tests/hosted.rs) or run
`cargo test --locked -p mousse-spaces-client --test hosted`.

A profile may start with no enrolled Groups and pair as creator. The setup
link must name one of this profile's own servers. Protected inputs and candidates
live only in memory, at most eight each. The creator key, owner keys and
added device keys are stored in `client.sqlite` with their reviewed
destination, and Groups created or added here are enrolled again on start.

**Leaving and deleting.** Both revoke the device that sends them. For an hour
after the commit the server still lets that device read the one receipt, so
an explicit retry of the same request and `groups.commands.status` answer as
usual. In a hosted Group that read still needs a valid Plus `open` pass. A
lost reply is not success or failure, and neither is a refusal after the
hour ends: both return `uncertain`. Once the receipt is confirmed the client
keeps it and retires the Group locally (its binding, bot keys, mention
starts and reply journal), so later retries and status reads still return
that receipt, and the Group is no longer listed.

**Transferring ownership.** Uses an automatic in-band handoff over `#general`:
the owner calls `groups.transfer.offer`, the successor sees the offer via
`groups.transfer.pending` and signs its 60-second acceptance via
`groups.transfer.accept`, and the owner completes the transfer via
`groups.transfer.status`. Both sides journal drafts and commands before
transmitting; a lost reply is recovered via `groups.transfer.status` or
`groups.commands.status`, and a denied receipt lookup returns `uncertain`
without resending.
