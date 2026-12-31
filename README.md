# Mousse Spaces

A local Rust service for Groups and channels. Each Group has its own SQLite file,
owner, roster and permanent `general` channel. Use the local CLI for offline
administration or start the [standalone listener](#standalone-server)
for signed messages and explicit invitation approval.

## Build and verify

Use Rust 1.96, Cargo, a C compiler for bundled SQLite and the build tools
for AWS-LC (including CMake on Windows). Check out
[mousse-net](https://github.com/mousse-agent/mousse-net) beside this repository
at `dc7b0ee5076c1ff6cf005f1d1706a75e6bae400d`. Cargo resolves the sibling
`mousse-net-core` by path, so check the revision separately. Both endpoints
use the AWS-LC provider in Rustls for TLS 1.3.

```sh
git -C ../mousse-net rev-parse HEAD
cargo test --locked --test group_isolation
cargo test --locked --test enrollment
cargo test --locked -p spaces-store --test limits
cargo test --locked -p spaces-store --test managed_stage
cargo test --locked -p spaces-store --lib managed::tests::interrupted_stage
cargo test --locked --test message
cargo test --locked --test standalone_roundtrip
cargo test --locked --test managed_roundtrip
cargo test --locked --test admin_socket
cargo test --locked -p spaces-core --test pass_vectors
cargo test --locked --test pairing_matrix
cargo test --workspace --locked
cargo run --locked -p mousse-spaces -- --help
```

## Preview a Space link offline

Pass an app URI or prefixed paste directly to the headless client. This
example takes in-memory input and returns the intended action and destination
for review. It makes no network requests and needs no keys or command-line
arguments.

```rust
use spaces_client::{locator::{self, Action, Context, Destination}, preview_locator};

fn review(input: &str) -> locator::Result<(Action, String)> {
    let preview = preview_locator(input, Context::Remote)?;
    let destination = match preview.destination {
        Destination::Managed => "Managed Group".to_owned(),
        Destination::Standalone(server) => {
            format!("{}:{}", server.origin.host(), server.origin.port())
        }
    };
    Ok((preview.action, destination))
}
```

The preview contains unverified claims. Compare the full connection details
independently before trusting a server. Link handling stops at preview.
See the [proposed locator format](spec/locators.md) for the typed encoder,
address checks, expiration rules and public vectors.

A standalone server can also start without a creator and pair one with a
[creator code](spec/creator-pairing.md). See
[Claiming creator rights with a code](#claiming-creator-rights-with-a-code).

## Standalone server

For a pre-enrolled desktop profile, see the
[stdio client bootstrap and protocol](crates/mousse-spaces-client/README.md).

Use an existing, durable private data directory on encrypted local storage.
Run the server under its own unprivileged account. Protect all private files
with owner-only permissions or an equivalent Windows ACL. Stop the listener
before opening this root with the local CLI.

1. On the server, use `mousse-spaces keygen server.key` for a dedicated
   signing identity. Record the printed public key.
2. On the creator's client, generate a separate key with `keygen`. Give the
   operator only its public hex value. This is the single authorized creator.
   Keep this key separate from every Group device key.
3. Supply a private CA-signed TLS leaf certificate in DER format with the
   listening IP or host name in its subject alternative names and a matching unencrypted
   PKCS#8 DER key. The leaf must chain directly to the supplied CA.

```sh
mousse-spaces serve ./data 127.0.0.1:8443 leaf.der tls.pk8 server.key "$CREATOR_PUBLIC_HEX"
```

`serve` binds a loopback address only and drops other peers. To listen on a
LAN or public address, use `serve-public` and name the host clients dial. The
certificate must cover that host, and each client must send it with the bound
port as the WebSocket `Host`, compared without ASCII case. Put IPv6 hosts in
brackets. The certificate file may hold the leaf DER followed by
intermediate DER certificates; the server sends the whole chain.

```sh
mousse-spaces serve-public ./data 0.0.0.0:8443 spaces.example.com leaf.der tls.pk8 server.key "$CREATOR_PUBLIC_HEX"
```

The Rust `spaces-client` library is the headless client. Configure its
`Endpoint` out of band with the server address, its TLS trust and the server
signing public key. The address is an IP and port (`Address::Socket`) or a
host name and port (`Address::Name`). The trust is one of:

- `Trust::Pinned`: the CA certificate DER and the SHA-256 of the leaf's DER
  SubjectPublicKeyInfo. Both are required. `Endpoint::pinned` builds this.
- `Trust::WebPki`: a host name with a CA-validated certificate. The SPKI pin
  is optional here. Bare IP addresses are refused. `roots: None` uses the
  public WebPKI roots; `Some` replaces them with the given DER roots.

Derive the pin with `spaces_client::pin` on a trusted copy of the certificate.
Verify these values independently before connecting. There is no discovery,
password pairing, browser access or cleartext fallback. The client checks
TLS 1.3, the IP or host name and any pin before upgrading `/spaces/v1` with
`mousse.spaces.v1`. In both modes it checks a fresh challenge signed by the
server signing key before authenticating.

See [the runnable client flow](crates/mousse-spaces/tests/standalone_roundtrip.rs).
Use random operation IDs in applications. `Endpoint::create` proves both the
creator key and a distinct owner device. Use `open` for membership operations.
An authorized inviter can issue a one-use invite for at most 24 hours.
`join` proves a new device and returns a pending request. Compare all six
bytes of `Pending::comparison` as 12 hex digits through a known channel
before signing `Action::Decide`. Approval requires another `open` by the new
member. Each socket serves one role and Group. Reconnect after errors.

### Claiming creator rights with a code

Instead of `CREATOR_PUBLIC_HEX`, pass `@CREATOR_FILE`. If that file holds a
paired key, the server uses it. Otherwise the server writes a setup link and
a 12-character code to the new private file `CREATOR_FILE.code`. Deliver the
code privately and separately from the link. The code is single use, lasts
ten minutes and allows five attempts. An expired, unused code can be
replaced; a restart rewrites the code file in place. The server never logs it.

On the creator's client, configure the `Endpoint` as above, then call
`Endpoint::review_setup_link(link)` to compare the link with that endpoint
and `Endpoint::claim_creator(link, code, creator_key, claim_id, save)`. `save` must
durably store the key and claim; it runs before the final step is sent. If the
reply is then lost, `Endpoint::claim_status(creator_key)` proves the key and
reports `Installed` or `NotInstalled`. The client
refuses a link for another origin, TLS pin or server key, and verifies the
pin and signed hello before the exchange. On success the server saves the
key to `CREATOR_FILE` and deletes the code file. That key is then the only
creator and can call `Endpoint::create`. `Endpoint::create_status(creator_key, op, owner)` looks up
a create's receipt without running it and returns `None` when there is none. The listener accepts one pairing
socket at a time. Library hosts use `Server::bind(..., None)` and
`Server::issue_creator_code(save)`.

### Group permissions

Active human members can call `Client::group_info()` to refresh the Group name,
revision and settings. Members can add channels by default. Member invitations
default to off. Only owners and admins can change these flags. Send both
values together with `Action::Permissions { members_can_add_channels,
members_can_invite }` at the revision you reviewed. On `stale_revision`,
reload and confirm the change again. The local `allow-channels` command
still changes only channel creation.

Owners and admins can issue and withdraw invitations and are the only people
who can list and decide join requests. When enabled, ordinary members can
issue member invitations and withdraw their own. The server checks the
issuing device, active membership and invitation authority through approval.
Disabling member invitations permanently removes those invitations and
their pending requests, including invitations issued before a promotion.
Moderator invitations remain valid. Demotion retires the affected admin's
invitations even when members can invite. An authorized retry can recover
an old receipt, but it cannot restore an invitation or reapply a settings edit.

The signed `group.permissions` payload uses keys 1 and 2 for channel creation
and invitations, each a required unsigned 0 or 1. It uses the existing
command revision and returns the committed revision. The empty `group.info`
request returns keys 1–5 in order for name, revision, retention days
(0 for no automatic cutoff), channel creation and invitations.

### Adding a device to a member

A member can add another device. On the new device, call
`Endpoint::add_device(new_key, group, member)` with the member ID from an
existing device. It returns a `DeviceRequest` that lasts ten minutes and
opens no session. On an existing active device of the same member,
`Client::devices(after, revoked)` lists one page of up to 64 of that member's
active (or revoked) devices, and up to 64 of its open requests. A member may
have any number of open requests: follow `requests_next` with
`Client::devices_with` to list them all. An older server lists only the
newest 64. Follow `next` until absent. Compare
`DeviceRequest::comparison(group, member)` on both devices, then send
`Action::ApproveDevice { request, applicant }`. The reply carries the new
device ID. The new key can then `open`. Nobody else can approve, including
the owner. A key that was ever bound, including a revoked one, cannot apply.
Removing the member, or revoking any of its devices, drops its open requests. A member's own device can
revoke any other device of that member with `Action::Revoke`. An owner keeps
at least one active device.

The signed `device.add` auth adds the member ID at field 18 of the proof
record and field 14 of the body. `device.approve` carries the request ID
and applicant key at keys 1 and 2 and returns revision and device ID.
`device.list` takes an optional cursor at key 1 and a revoked flag at key 2.
It returns `([device], [request], next?)`, where a device is
`(deviceId, revoked, current)` and a request `(requestId, applicant, expires)`.
A client that declares `device-request-pages`, when the server echoes it,
gets up to 64 requests by ID after the optional request cursor at key 3,
with the next request cursor at key 4. Other clients get the member's 64
newest requests and no key 4.

### Checking or cancelling a join

Call `Endpoint::pending_status(device, group, pending.id)` or
`Endpoint::cancel_pending(device, group, pending.id)` with the applicant's
device. Each call opens a new connection and signs a single-use challenge
for that operation, Group and pending ID. Neither call opens a member session.

- `Pending` means the request is still awaiting a decision.
- `Closed` means cancelled or denied. Repeating cancellation returns the
  same state while the invite remains live. That key cannot reapply on the
  same invite, and an outstanding approval can no longer succeed.
- `Approved` means approval committed first. Cancellation leaves membership
  intact. Use a fresh `open` to enter the Group.

Once an invite expires, is withdrawn or is consumed, its unapproved requests
are removed. Unknown, removed and unrelated requests return `access_denied`.
Approval status requires a matching active device and an approval recorded by
this version. Older approvals have no pending ID binding. Use `open` for them.

### Keeping a connection between requests

A `Client` closes its connection when it is dropped. With
`client.keep(&kept, &endpoint, &again)` it goes to `kept` instead, unless an
answer on it is missing or was an error, and `kept.take(..)` hands it to the
next `Client` of the same device and Group. `Kept` holds one connection, open
with pings, and shows a hosted server a newer pass with `renew(pass)`. The
server checks access on every request, so a removed device is refused on the
next one. A kept connection may be lost without a sign: the first read on it
is then asked once more after `again` signed in, and anything else is sent
only once the server was heard.
Places made with `Kept::among(&connections)` close together with
`connections.keep(false)`, and keep nothing until `connections.keep(true)`.

Reads that do not depend on each other's answers take one round trip when
`client.read_ahead(&[Ahead::Directory, Ahead::Roles])` sends them together
before they are called in the same order. Each is still a request of its own
with its own access check. After a refusal, or an answer of another version of
the Group, nothing sent with it is used.

### Recovering an administrative command

For a recoverable member operation, call `Client::prepare_command(op, action)`
once. Save the returned `PreparedCommand` to a new private outbox file before
calling `transmit_command(&saved).await?.acknowledge().await`. The convenience
`command` method prepares a new request at the client's current revision.

If the reply is lost, open a fresh session with the same device, Group and
trusted server. Call `load_command(path)` and reuse that signed record. Within
its 60-second lifetime, retransmission can complete a missing write or return
its original receipt. `command_status(&saved)` only reads a matching receipt,
even after expiry. Both paths check current authority. Reading an old receipt
never lowers the client's revision. A missing or inaccessible receipt returns
`access_denied`. Reconcile current state before deciding on any new operation.

For both status and retry, reusing a channel operation ID with different
arguments returns `id_conflict` only while the original channel is accessible
and the submitted action is authorized. Losing access returns `access_denied`
even if the new target is editable. The ID stays reserved. This check uses
the result ID already stored in v1 and v2 receipts and needs no migration.

A storage failure returns `busy` or `storage_unavailable`, before the sign-in
too, without filesystem paths or database diagnostics. Told as `access_denied`
it would make a Group vanish from the lists of its own people. It shows that a
Group exists only to who has its ID, a random one that they have from a
member. An ID the server has no Group for returns `access_denied`, whatever
the disk does.

### Leaving, transferring ownership and deleting a Group

A member leaves with `member.remove` naming their own member ID. Their
channel grants are removed, their devices revoked and the bots run on them
disabled. The only owner cannot leave. `owner.transfer` takes the successor
ID at key 1 and, at key 2, a `SignedEnvelope` from one of the successor's
active devices over `{1:"mousse-spaces-accept-owner-v1", 2:spaceId, 3:opId,
4:successorId, 5:expectedRevision, 6:expires}` (at most five minutes ahead).
`Client::accept_ownership(op)` builds it on the successor. The former owner
becomes an admin. Only the owner sends `group.delete` (empty payload): it
removes messages, grants and invitations, revokes every device and closes
the Group's other sockets at once.

After a leave or delete, the revoked device may `open` for one hour, also
with a hosted open pass. That session has role `departed`, reports only its
own receipt revision and allows only `status` for that one operation.

### Reading channels and the Group roster

On an open member connection, `Client::group_directory()` joins the existing
`group_info()` settings with the caller's member ID and role, visible channels,
active people and registered bots. It discards partial pages and reloads once
if the Group revision changes. Individual `channel_list`, `members`, `bots`
and `channel_info` reads require the client's current revision. On
`stale_revision`, discard old cursors and reload before editing. On
`access_denied`, discard the affected view immediately.

The following reads use canonical maps with keys numbered from 1 in the
order shown. Omitted fields keep their positions. Flags use unsigned 0 or 1.

| Request | Reply |
| --- | --- |
| `channel.list(after?, limit)` | `([summary], next?, revision)` |
| `channel.info(channelId)` | `(summary, memberIds, botIds, revision, canManage, adminsOnly, muted)` |
| `channel.roster(channelId, after?, limit, kind)` | `([id], next?, revision)` |
| `group.roster(after?, limit, kind)` | `([row], next?, revision)` |

The standalone roster extension takes text `members` for rows
`(memberId, name, role)` or `bots` for `(botId, name, ownerMemberId, online)`.
Both order by ID bytes. Channels order by `general` first, then name with
ASCII case folding. Start with no cursor. Pass the last returned ID in
`next` as the exclusive `after` for that same list, Group and revision.
Only pages with more visible rows include `next`. `channel.list` limits are
1–24 so even maximum-length names fit a 16 KiB control reply.

A server that names `large-rosters` in `challenge` key 2 serves people and
bots in any number: `group.roster` takes limits up to 256 (24 on an older
server), and `channel.roster` pages up to 512 IDs of the `members` or `bots`
with access to one channel. `channel.info` with key 2 set to 1 leaves out both
ID lists, so its size never depends on the channel, and `bot.pending` takes
`(after?, limit)` with limits up to 256 and adds `next` at key 2 and the Group
revision at key 3: pages of different revisions are not one list.
`Client::channel_info` joins these pages; `Client::channel_state` reads the
channel without them. Without key 2, `channel.info` and `bot.pending` answer
`update_required` once a list passes 256 entries, the most an older client
reads. A list is never cut short.

A server that names `unread-own` in `challenge` key 2 answers
`channel.unread` `{1: [[channelId, after], ...]}` (1–512 entries) with
`{1: [count, ...], 2: [count, ...]}` in the same order: the messages of the
main list above `after`, and the unread replies that count for the caller.
Neither has what the caller's member wrote as a person, from any of its
devices, what is removed, or what expired. A bot's message is never its
owner's own. A channel the caller cannot see counts 0; bots are refused.
Clients never declare the name.

A summary is `(channelId, name, isGeneral, head)`. The head is the latest
channel sequence, zero when empty. It advances independently of the Group
revision. Unread counts require the application's read positions. Channel
info returns sorted active IDs and the caller's management right. Everyone
in the Group belongs to `general`, which nobody can manage. A hidden or
foreign channel ID as target or cursor returns `access_denied`. If the Group
changes between pages, the last channel cursor issued on that same connection
returns `stale_revision` once, provided the device is still a member. Discard
partial results and restart the list on that connection. Bot sessions
can read visible summaries locally only. Standalone has no connected bot
runners, posting restrictions or mutes, so `online`, `adminsOnly` and
`muted` are false.

### Creating and editing channels

Use `Action::CreateChannel(selection)` or
`Action::UpdateChannel(channel_id, selection)` with a
`spaces_core::Selection { name, members, bots }`. Pass the Group revision
you reviewed to `Client::prepare_command_at(op, revision, action)`. Both
commands return `Some(channel_id)` on acknowledgement and advance the Group
revision once. On a stale revision, review current access before preparing
a new edit. For a lost reply, recover the original signed command as above.

Each save replaces the name, People and Bots together. Include yourself
in People. Only a retained creator or an included Group owner or admin
can edit the channel. Removing the creator permanently clears that creator
role. An empty Bots list removes all bot access.
Selecting a bot gives its runner access to channel text without adding its
owner to People. New participants can read retained history. Removing
someone from a channel leaves Group membership and `general` unchanged.
Use the IDs and revision from the reviewed directory and channel info.

The signed `channel.create` map uses keys 1–3 for name, member IDs and bot
IDs. `channel.update` puts the channel ID first and uses keys 2–4 for those
same fields. Both arrays are required, with distinct active Group IDs of
the correct kind. A signed command larger than a 16 KiB frame, about 900 IDs,
goes to a server that names `large-commands` in `challenge` key 2 as
`command.part` frames `(sha256, offset, bytes)` of up to 12 KiB, each answered
with the bytes held. `command` or `status` with only the digest at key 2 then
runs the whole record as one command: one signature, one permission and
revision check, one transaction and one receipt. A socket holds one upload, no
larger than a selection of everyone in the Group, and loses it with the
connection; sending the same saved command again is safe. The client refuses a
large selection for an older server with `limit` before it sends anything. The client sorts each by byte
value. The server rejects unsorted or duplicate IDs. Both replies carry
revision and channel ID at keys 1 and 2.

`Action::Private(name)` retains its original bytes and receipts. A create
with just the caller and no bots decodes as `Private`. Existing Rust callers
that match `Action` exhaustively must handle both new variants. Older servers
support creation for the caller alone. Never silently narrow a rejected
selection for compatibility.

The server checks channel authority before validating the name.
An invalid label returns `invalid_name`. Reserved names and collisions
with visible or hidden channels all return
`name_unavailable` without identifying the channel. Inaccessible resources
return `access_denied`.

### Posting policy and mutes

`channel.posting` (channel ID at key 1, adminsOnly at key 2) is set by an
owner or admin who has access to the channel; it bumps the Group revision.
In such a channel only owners and admins can send, checked again at commit,
and a retry of a message that already committed still gets its receipt.
`channel.mute` (channel ID at key 1, muted at key 2) changes only the
caller's preference, never the Group revision, and replies `{1:muted}`.
`channel.info` keys 6 and 7 report both. Mutes and other commands share one
operation ID space per device; pruned mute receipts leave a permanent
tombstone. A device may make any number of mutes. A device keeps its last
64 mute receipts and those of the last ten minutes; tombstones last while
the device can sign, and go when it is revoked or its member removed.

### Pictures of people

`picture.set` puts in the signer's own picture, or takes it away. The signed
command holds its fingerprint (key 1, SHA-256) and optionally a mark of the
Mousse ID it follows (key 2, 32 bytes). An empty one takes the picture away. The
bytes go beside the command, as `command` field 3, and
[`wire::pictures`](crates/spaces-core/src/wire/pictures.rs) says which files are
taken. The server compares them with the fingerprint and never decodes them, and
it loads nothing from any address.

The Group file holds the newest picture of each member alone. The bytes go in the
same commit when it is replaced or taken away, when its member leaves or is
removed, and when the Group is deleted. `group.roster` names the fingerprint in
the member's row (key 4), and the mark (key 5) only to that member's own devices.
`member.picture` (member ID at key 1, fingerprint at key 2) answers `{1:bytes}` to
people in the Group, or `gone`. A bot's connection has no such request.

### Sending messages

Save each `Draft` to a new file in a private profile outbox before calling
`transmit`. After an uncertain result, open a fresh session, load the same
file and retry. Remove the file only after matching the acknowledgement.
The application owns outbox ordering and cleanup.

Requests for one Group take turns in arrival order. A command waits for older
replies in that Group to go out. A request waiting for its turn occupies no
thread. Connected devices in other Groups can keep working while a store
thread is free. New connections also need a sign-in slot.

At startup the server checks how many processors it can use, taking CPU
affinity and container limits into account. It runs one worker per processor
(minimum 2, maximum 16). It starts store threads as needed, up to twice the
processor count (minimum 4, maximum 64). An idle store thread exits after
ten seconds. A slow disk can tie up a store thread for each affected Group.

The server keeps up to 64 idle Group databases open alongside the active
ones. It checks the whole file on open and checks membership, access and
policy on every request. It closes a database idle for ten minutes when
another Group is used. Stop the server before copying its files for backup.
Recent messages may still be in the `-wal` file.

After an unclean shutdown, opening a database with SQLite sidecar files
requires a temporary copy of the database and any journal or write-ahead
log in the same directory. Allow disk space for several such copies when
many Groups reconnect together.

Watch disk use. The server reserves no disk space and does not stop a Group
from filling the disk, so plan for the whole volume being used. A managed
host's volume may share a disk with other services, such as the Plus
database; a full disk then stops those too. When the disk is full or fails,
a write that fails inside a transaction rolls back whole; if a failure happens
after commit during flush, checkpoint, or directory sync (such as managed
initialization or staging), the error reply means the outcome is unknown, and
retrying the same operation recovers the original receipt and repeats the
durability barriers. The answer is `storage_unavailable` with retry 1, before
the sign-in too. Reads go on. The same operation ID commits once when retried
after space returns. Clients do not retry by themselves.

A Group whose file can't be opened, or brought to the format of a new version,
has one line in the server's log with its ID and the reason, and again only
after it could be opened in between. The other Groups work.

The server has 64 sign-in slots. Other connections wait, even if they are
for a different Group. There is no fixed limit on signed-in or live devices.
When sizing the file descriptor limit (`ulimit -n`, `LimitNOFILE=`), count
one per socket and allow for each open database and its `-wal` and `-shm`
files. A device usually has two sockets for each of its Groups: one that
watches and one kept between requests. An idle one takes about 30 KB of memory. If the system runs out of descriptors, new sockets wait and connected
devices stay. A socket has no limit on how many requests it sends; they
are answered one after another. It has a 60-second idle timeout and a 5-second write timeout.
A server takes any number of Groups. A Group has no limit on people, bots,
devices, messages or live invites. A Group can be written in for as long as
the disk has room, with or without a host policy: the policy is reported,
never enforced. Any number of applications may wait for a decision, and
moderators page through them. Denial or cancellation blocks that key on the
same invite. Applications and denials go with their invite when it expires
(at most a day after issue), is withdrawn or is used up by an approval.

Approval, withdrawal and loss of issuer authority retire the invite and
all its applications together. Issuing an invite or submitting, listing,
checking, cancelling or deciding applications removes expired invites using
the server clock. Once observed, expiry survives a clock rollback. Keep
the server clock accurate. Command
receipts are retained separately for retries, even after retirement. Replaying
an issuance returns the original ID without reopening the invite.

### Message retention

An owner or admin sets retention with `policy.set` (days at key 1; 0 keeps
messages; at most 36500). `group.info` reports it. Retention removes only a
contiguous prefix of each channel by sequence, so a later message never
expires before an earlier one even if the clock stepped back. Expired
messages are purged on the change and on each send. A purged message keeps a
tombstone of its ID and digest, so a retried draft returns its original
receipt, and its sequence number is never reused. Every page of messages and a
channel summary's field 5 carry the floor: the last purged or hidden
sequence. A watch tells when it moves.

### Mentions past 32 (`unbounded-v1`, Stage W)

The v1 annotation keeps at most 32 mentions, so every older reader still
verifies it and shows authorship. A message that mentions more bots carries
the rest in a separate signed record, `mousse-spaces-message-mentions-v1`
{1 domain, 2 version 1, 3 group, 4 channel, 5 message ID, 6 SHA-256 of the
message record, 7 SHA-256 of the annotation record, 8 author key, 9 mentions},
signed by the message's author. Its mentions are strictly increasing, not
empty and disjoint from the annotation's; a server records and invokes each bot
once per message. Digests are of the signed records, not of their envelopes.

- A client declares `unbounded-v1` in `hello` field 3 (after today's names, in
  the `hello-names-v1` order). A server's echo means it enforces no count
  caps: mentions past 32 in the extension, no store count caps, and rosters and
  device requests read by page (`docs/groups-wire-caps.md`, section 3). Every
  server echoes it. Records still fit one `send` frame (`wire::SEND`); records
  larger than a frame will use parts, under their own future feature
  `parts-v1`. Integration tests can act as an older server without the echo
  (`Server::without_unbounded_echo`, feature `test-legacy-server`).
- `send` field 5 (person or bot) carries the extension, accepted only on a
  connection that declared the feature to a server that echoed it. Clients
  refuse such a draft locally (`update_required`) on any other connection.
- Readers get one list of everybody a message names (`message.list`, below).
- The server keeps the identity of every message that has a record beside it,
  over all of its records (`message_identity`). A retry that adds, drops or
  changes one is `id_conflict`, also after the message expired or was removed.

### Replies and changes

Two more signed records (`crates/spaces-core/src/wire/context.rs` and
`change.rs`).

- `mousse-spaces-message-context-v1` stands beside a message like its
  annotation: the message it replies to, whether the reply stands in the main
  list too, the people the words name, and whether they say `@channel` or
  `@here`. The parent is a message of the main list in the same channel, so a
  reply has no replies.
- `mousse-spaces-change-v1` is the newest state of one thing about a message:
  its words, that it is removed, or the answer chosen under it. It names its
  target with everything that identifies it, so the first words of an edited
  message are not needed any more, and the server drops them.

The server decides once, in the transaction that takes a change. Only the
writer changes words, only the writer of a question chooses its answer, and
the writer, the owner of the bot that wrote it, and admins remove. An edit or
a choice names the version it replaces, and a choice the version of the reply.
If either isn't the newest, nothing is written and the newest comes back.
Removing takes the words, files, names, reactions and other changes at once.
The number, the signed removal and the receipts stay, so a retry is still
answered and brings nothing back. The bytes on disk go when SQLite reuses
them.

A server that names `message-changes-v1` in `challenge` key 2 hands out
messages as they stand now, whole: the words, who is named, the files, the
reactions, how many replies there are, and the chosen answer
(`crates/spaces-core/src/wire/messages.rs` has every field). It lets no client
sign in that does not declare the name (`update_required`), because an older
app would go on showing words that are gone. A client that reaches a server
without it reports `server_update_required`.

| Request | What it does |
| --- | --- |
| `message.list` | A page of a channel's main list or of the replies to one message: the newest, before or after a number, or around a message. It says which numbers it covers, so a message missing in between is gone. |
| `message.get` | Up to 64 messages by their IDs. |
| `message.change` | Takes a signed change, with the new words. The reply is the message as it stands then: saved, changed by somebody faster, or gone. |
| `message.reactions` | Who reacted to one message, in parts, when they are too many to come with it. |
| `react` | Puts one emoji of this member on a message, or takes it off. Their other emojis stay. The reply is the same as to a change. |
| `message.watch` | New and changed messages of the named channels, from where the device left off or from now. |

A watch is one stream for catching up and for what is new. Every change moves
its channel's clock by one, and the message carries that number. A device keeps
the last `place` it got and gives it back when it returns; it then gets every
message with a higher clock, once, in its newest state. A place also names the
run of the server that gave it out. If the server was restored from a copy, it
doesn't know that run or never got as far, and answers `reset`: the device
reads its lists again.

The app keeps that place, but the device keeps things of its own: how far it
read a channel, what it removed there, how far it searched it. It saves each
together with the place that came in the same answer, and a watch names those
places too. So the server also notices that it was restored when the app has
no place or an old one. Then only its word on reading counts, and the device
removes again what is back. If it knows all the places, nothing was lost and
nothing is looked at.

`send` key 8 carries the context of a message, and `read.advance` key 3 the
message whose replies were read. Each member has a place in the main list and
one under each message whose replies count for them: they wrote it, wrote
there, or were named there. Moves of these places come with the watch, to the
member's own devices only.

### A bot answers the question as it stands

A bot's connection reads the same pages (`message.list`, `message.get`), and
three requests of its own (`crates/spaces-core/src/wire/bots.rs`):

| Request | What it does |
| --- | --- |
| `mentions` | The questions to this bot after a place, each as it stands now: people's, and with key 3 set also other bots', each with the ID of its root, the person's message the chain began with. A question that was removed, or no longer names the bot, is left out. |
| `send` | Its reply. Key 3 is the question and key 6 the version of the words it read, of the root's words if a bot asked. Key 7 is the first message of the same answer, for the later ones. |
| `question.check` | Right before the bot does something outside the Group: whether its reply would be taken now. Same keys as the reply, and only for the newest words. |

The server compares the version in the transaction that takes the reply. If
the words are others by now, it answers `question_changed` and writes nothing;
the bot reads the question again and starts over. If the question, its root or
the reply that asked is gone, it answers `question_removed`. A reply goes where
the question stands, and a question is answered once (`question_answered`),
apart from the later messages of that answer. They are taken even when the
question was edited in between.

The server notes the version a check passed with. The answer to it is taken
even when the words change afterwards, because the act is done. The bot's
message then says that its question changed.

A bot's place in its questions names runs of the server too, each with the
last number it gave out: the last runs, and fewer the further back they are. A
server restored from a copy goes on after the last question that the place and
the copy both have, and says so (`reset`), since the numbers after it are given
out once more. Where the bot began (key 4) is found the same way, and nothing
before it is a question to this bot.

An edit starts no bot. A bot that an edit takes out of a question stays out.
Who was asked under a root stays known when the reply that asked is removed,
so no bot runs twice.

### One format for every Group file

A build raises an older Group file to its own format when it first opens it,
in one transaction. If that fails, the file is as it was. No older build opens
the file afterwards (`user_version` + 16 for each format). The first hosted
server didn't look at that number, so a hosted Group's file also gets another
`application_id` (`0x4d535448`) with the format of replies and changes.

### Going back after an update

Before a standalone server changes a Group's file, it copies it to
`space.sqlite.before-update` beside it, with the same rights. An update needs
room for that: the size of the file once more, and about a fifth of it for the
change. Without the copy nothing is changed. The log says why, and the next use
of the Group tries again. A managed server makes no copies, so keep backups.
Only a whole copy has this name. One ending in `-part` was cut off: don't use
it, the server removes it.

The copy still holds what people delete later. The server removes it seven days
after the update by the copy's own date. It looks when it starts and then once
a day. It also removes it just before it deletes the Group, so a Group whose
deletion fails is still there, but without its copy.

To go back within these days:

1. Stop the server.
2. In every folder of `spaces/` that has a copy, put it in the place of
   `space.sqlite`, and remove `space.sqlite-wal` and `space.sqlite-shm`.
3. Start the older program.

What was written since the update is gone, and whoever was removed since is
back in, so remove them again. An app that is already new shows such a Group
but can't open it until the server is new again. A Group made since the update
opens again only then too.

### Invitation retirement across versions

A database trigger closes every invitation issued by a person whose role
changes from admin to member. The writer's usual cleanup removes those
invitations and pending requests in the same transaction. Reassigning the
same role leaves them intact. Promotion and restart cannot reopen them.

- New v2 Groups install the trigger at creation.
- Plain v2 Groups retain their channel setting and default to member
  invitations off. The first committed permissions edit adds the Group and
  invitation flags, updates the live invitation view and installs the trigger
  in one transaction. Existing invitations retain
  moderator authority.
- For v2 Groups that already have the flags, this build installs the trigger
  on the first new committed permissions edit, invitation issue or admin role
  assignment. Opening, reading, replaying a receipt or rolling back a write
  leaves the schema unchanged. Version 1 stays local-only without migration.

Before using an older writer on an extended Group, save the current flags
with a fresh permissions operation on this build and confirm it committed.
This advances the revision. Older writers must preserve and run SQLite
triggers and prune closed invitations on demotion. Installation cannot
reconstruct earlier demotions or recover lost requests. If an older writer
may have missed a demotion, withdraw suspect invitations before approving
requests.

Storage encryption is unverified.
The server can read message content. This is a same-machine development
service and should never be exposed through a proxy.

## Try a Group locally

Provision the data root as an operator-only directory on encrypted local storage
before opening it. The service requires an existing root and assumes its own
directory entry is already durable. The CLI cannot verify
volume encryption. Key files contain raw P-256 secrets. Keep them outside the
database root, restrict access using filesystem permissions and never share them.
Anyone with direct filesystem access can read or alter the databases. This CLI
assumes the operator controls the directory tree and all local input.

From the checkout, run this Bash example with a fresh private directory.
`keygen` writes a new file and prints only the public key. Use a separate key
for each device or bot. Verify public keys independently before approving them.

```bash
set -eu
umask 077
work=$(mktemp -d)
mkdir "$work/data"
spaces() { cargo run -q --locked -p mousse-spaces -- "$@"; }
owner() { spaces "$work/data" "$work/owner.key" "$@"; }

spaces keygen "$work/owner.key"
jo=$(spaces keygen "$work/jo.key")
notes=$(spaces keygen "$work/notes.key")

create_op=$(spaces op)
read -r group me general rev <<< "$(owner create "$create_op" Atlas Mina)"
read -r member rev <<< "$(owner "$group" apply "$(spaces op)" "$rev" member Jo "$jo")"
read -r bot rev <<< "$(owner "$group" apply "$(spaces op)" "$rev" bot Notes "$notes")"
read -r channel rev <<< "$(owner "$group" apply "$(spaces op)" "$rev" channel Design "$me,$member" "$bot")"
owner "$group" info "$channel"

# Rename the channel and remove Jo and Notes in one commit.
read -r channel rev <<< "$(owner "$group" apply "$(spaces op)" "$rev" update "$channel" Review "$me" -)"
spaces "$work/data" "$work/jo.key" "$group" show
spaces "$work/data" "$work/notes.key" "$group" show
owner "$group" show
printf 'Keep the private directory safe: %s\n' "$work"
```

Jo and Notes should see only `general`. Mina should also see Review. The owner
can approve people and admins. A person registers bots against their own device.
Bot access is independent of the owner's channel grants. Bots get visible channel
summaries only. Disabling a bot, revoking its runner or removing its owner cuts
off its access. A person can add more devices (see [Adding a device](#adding-a-device-to-a-member)).

For a lost device, the Group owner can use the member ID from `show` to
look up the active device ID and current revision without the lost key.
Only the owner can run this lookup. Revocation also disables the device's bots.

```bash
read -r device rev <<< "$(owner "$group" device "$member")"
revoke_op=$(spaces op)
owner "$group" apply "$revoke_op" "$rev" revoke "$device"
```

## Storage and command contract

- `spaces-core` validates names and selections and hashes canonical operation
  intents. Channel names are trimmed and normalized to NFC. Names allow
  1–120 Unicode scalar values and no controls. Channel names are unique
  within a Group under ASCII case folding.
- `spaces-store` locks the root, stages creation in `catalog.sqlite` and checks
  the identity and format of `spaces/<group-id>/space.sqlite` before use. Keep
  the root, catalog and SQLite sidecars together. Use a local filesystem with
  locking and WAL support. A second operator process may receive `busy`.
- `Service::session` takes a Group ID and a local software key. Every read or
  write resolves the public key again against active device or bot bindings.
  The CLI accepts no caller-supplied acting member ID. Only trusted local
  operators should call this API. Never forward remote arguments or private
  keys to the CLI.
- `create` prints Group, member and general IDs followed by revision 1.
  `apply` prints the affected ID and committed revision. IDs are 16 random
  bytes in lowercase hex. Generate a fresh operation ID with `op` per mutation.
  Save it before submitting. On an uncertain result, repeat the same operation,
  key, revision and arguments. Changed intent returns `id_conflict` subject
  to the receipt access checks above.
- `show` and `info` return the current revision. After `stale_revision`, reload
  and review the selection before submitting a fresh operation. Channel edits
  replace the complete name, member list and bot list atomically. Include
  yourself. Use `-` for no bots. A Group takes any number of members, bots
  and channels.
- Only an included creator or included owner/admin may change a private
  channel. A forced removal can leave it without a manager. The owner can
  promote an existing participant through `Command::SetAdmin` in the store API.
  Inaccessible and unknown channels both return `access_denied`.

### Managed staging for an embedding host

Use a dedicated, initially empty directory on encrypted local storage. Supply
an absolute path without parent traversal. Provision the directory durably
with mode 0700 on Unix or an equivalent private ACL on Windows. The host
verifies ownership, encryption, trusted ancestors and exclusive access.
Keep the root lock, `managed.v1` marker, catalog, Space files and SQLite
sidecars together. Standalone and managed roots have incompatible formats.

The host must authenticate the assignment and verify its freshness before
calling this synchronous Rust API. Use one store per volume and call it from
blocking workers: calls for one Space wait for each other, those for different
Spaces run side by side. Only the host chooses the root.

```rust
use spaces_store::{GroupLimits, ManagedStore, StageRequest};

let store = ManagedStore::open(root)?;
let receipt = store.stage(StageRequest {
    space_id, epoch, job_id,
    limits: GroupLimits { version, max_people, max_bytes, read_only },
})?;
```

Space and job IDs are externally assigned 16-byte arrays. Epoch and policy
version are positive `u64` values. All counters fit signed 64-bit SQLite
integers. Any policy can stage an empty file, including zero capacity,
read-only, and the largest values Plus signs for an unlimited Group.
The first reservation binds the Space, epoch, volume-unique job and all
policy fields. A lower epoch returns `stale_revision`. Changed intent,
including a higher epoch, returns `id_conflict`. Staging cannot reassign
an existing Space.

On success, report state `staged` with head zero. `StageReceipt` contains
`space_id`, `epoch`, `job_id` and an opaque 16-byte `handle`. The file initially
has no owner or channel. The host authenticates the device and constructs a
short-lived `ManagedGrant` from the receipt, policy, device public key and
monotonic deadline. Call `store.initialize(grant, op, name, display)` only
for the verified creator. This commits the owner and `general` together.
Retry the same operation to obtain the same IDs. After the host confirms
activation it calls `store.open_or_bind(grant, now)` when a device opens a
session. It binds a new key of the pass's Mousse ID (`person_ref`) to that
person's one active member, as [`spec/pass.md`](spec/pass.md) describes;
there is no setting to turn this off. `store.authorized(grant)` rechecks an
enrolled device and never binds. Each transaction checks the grant deadline
and current device permissions.

After interruption, repeat the exact request. The store resumes the reserved
slot, checks the file binding, policy and stage or creation receipt, and repeats pending
publication barriers before recording completion. The [filesystem durability
limits](#publication-and-recovery) below apply. A completed retry verifies
the file before returning the original receipt. A missing or mismatched
completed file requires reconciliation. Never mint a replacement job,
discard the catalog or treat a receipt as permission to serve.

### Local admin socket for `serve --managed`

`serve --managed` holds the root lock, so a supervisor stages Spaces through
the running server instead. Pass `ADMIN_SOCKET` as the last argument:

- **Linux and macOS:** a Unix domain socket path. The server sets mode 0600
  and refuses any peer whose effective uid differs from its own, root
  included. Pass a path in a dedicated directory: the directory must be a
  real directory owned by the server's uid and not writable by group or
  others, and every ancestor of its resolved path must be owned by root or
  that uid and not group or world writable (a root-owned sticky directory
  such as `/tmp` is accepted). The server holds an exclusive `flock` on
  `<socket>.lock` (0600, never through a symlink) while it runs, so a second
  binder fails. Under that lock it removes a stale socket of its own uid that
  no listener answers on; a live socket, a symlink or any other file at the
  path is refused. The socket is bound inside a fresh 0700 directory, set to
  0600 and renamed into place; the umask is never changed.
- **Windows:** a local named pipe `\\.\pipe\NAME` with a protected
  DACL with one entry for the server's own user SID (`D:P(A;;GA;;;<user SID>)`, no `OW`). Remote pipe clients are rejected.

A TCP address is refused. The admin endpoint is never served on the network.

Each frame is a 4-byte big-endian length followed by one canonical CBOR map
(integer keys, as in `mousse-net-core::cbor`). Requests are 1 to 4096 bytes,
replies at most 1024, except `roster` replies, which may be up to 256 KiB.
A connection carries up to 16 requests, each read
within 5 seconds; at most 4 connections send requests at once, not counting
those that `listen`. Unknown fields in a request are refused.

| Request | Fields |
|---|---|
| stage | `{1: "stage", 2: spaceId (16 bytes), 3: epoch (uint), 4: receipt (bytes, at most 2048)}` |
| settle | `{1: "settle", 2: spaceId, 3: epoch, 4: "inspect" or "roster" or "cancel" or "expire"}` |
| settle (roster part) | `{1: "settle", 2: spaceId, 3: epoch, 4: "roster", 5: cursor (uint)}` |
| deny | `{1: "deny", 2: endpointRef (32 bytes), 3: untilMs (uint)}` |
| undeny | `{1: "undeny", 2: endpointRef (32 bytes)}` |
| listen | `{1: "listen"}` |
| reload | `{1: "reload"}` |

The receipt is the signed `mousse-spaces-assignment-v1` envelope the Plus
issuer signs for a `stage` job. An issuer pinned in `ISSUER_KEYS` (chosen by key ID, key 2) signed
it, keys 3 and 4 name this node and boot, key 7 is `stage`, epoch and policy
version are 1, both limits are positive, key 10 lies 1 to 30 000 ms ahead and
key 11 is 1. Its Space and epoch must equal fields 2 and 3. If the receipt's key 10 passes while
waiting for the Space or a thread, nothing is staged, and the reply is `stage_refused`. It is the
same when key 10 passes while staging, or after 5 seconds without a start. A retry is verified the same
way, so an expired receipt gets `invalid_receipt`; ask Plus for a fresh one.

| Reply | Fields |
|---|---|
| staged | `{1: "staged", 2: spaceId, 3: epoch, 4: jobId, 5: handle}` |
| exists | `{1: "exists", 2: spaceId, 3: epoch, 4: jobId, 5: handle}`: this (spaceId, epoch, jobId) was already staged and its file was revalidated |
| settlement | `{1: state, 2: spaceId, 3: epoch}`; `deleted` adds `4: purgeAtMs (uint)`, when to ask again so that the files are removed |
| initialized | `{1: "initialized", 2: spaceId, 3: epoch, 4: jobId, 5: handle, 7: ownerDeviceKeyHash (32), 8: creationOpId (16), 9: intentHash (32), 10: generalChannelId (16), 11: initializedAtMs (uint)}` |
| roster | `{1: "roster", 2: spaceId, 3: epoch, 4: seq, 5: [{1: personRef (32), 2: role}], 6: [{1: botKeyHash (32), 2: ownerPersonRef (32)}]}` |
| denied | `{1: "denied", 2: endpointRef, 3: untilMs}` |
| undenied | `{1: "undenied", 2: endpointRef}` (also when nothing was denied) |
| listening | `{1: "listening"}`, then `{1: "changed", 2: spaceId}` for each change |
| reloaded | `{1: "reloaded"}`: both files are in use |
| error | `{1: "error", 6: code}` |

Error codes: `invalid_request`, `invalid_receipt`, `stage_refused` (the
store refused it, for example another epoch or job for this Space), `busy`,
`storage_unavailable`, `too_large`, `invalid_files` and `not_managed`.
Except for `deny` and `reload`, a request that could not start within 5 seconds, as its Space or every
thread was in use, answers `busy`: it did nothing and won't later. One that
started is answered when it ends. `reload` waits for a thread however long it takes. Retry `stage` with the same receipt
after any uncertain result while it is still fresh. Rust callers can use
`mousse_spaces::admin_call(path, request)`.

The store serializes settlement of a Space with its staging and
initialization. A pending Space answers `pending` until the supervisor requests cancellation or expiry.
Once initialized it returns the first receipt, even when cancellation races
with initialization. An active Space answers a roster request with its members
and bots. Only a committed owner deletion yields `deleted`. The host retains
the departing device's receipt for an hour and then removes the files.
`purged_deleted`, `purged_cancelled` and `purged_expired` confirm removal.
The catalog records the terminal outcome before unlinking files so a retry
can complete interrupted removal and delayed jobs cannot restage the ID.

`listen` turns the connection into a stream of changes. The server writes
`changed` right after it committed something the supervisor keeps: the owner
initialized the Space, a command changed it (people, roles, bots, settings,
deletion), or an endpoint was revoked. Messages and read positions are not
told. It names the Space, not what changed: ask with `settle`. Changes to one
Space that wait for a slow supervisor are merged, so none is dropped however
many there are. Ask about every Space once after each `listening`: that covers
what changed while nobody listened. Rust callers can use
`mousse_spaces::admin_changes(path)`.

Never ask again on a timer. A `settle` that got no answer is told as `changed`
when an answer is possible:

- `busy`: once, when the Space and a thread are free again.
- `storage_unavailable`: once the Space's file was read for any later request.
  Nothing tries the file for this. An epoch or file that is refused for good is
  not told.
- An answer that did not reach the supervisor: once, until one arrives.

A server from before this tells none of these. With it, ask about the Space at
its next change and after the next `listening`.

Plus checks fields 7 and 8 against the reserved creator device
(the SHA-256 fingerprint of its SEC1 key, as in passes) and creation
operation; field 9 is the bootstrap hash of the name and display name.
Field 11 is the node clock (Unix ms) when the first receipt was committed,
recorded in the same transaction as the owner and general channel.

`deny` refuses every pass whose `endpointRef` (pass key 16) matches until
`untilMs`, and closes open sessions and subscriptions admitted with it at
once (close code policy, reason `access_denied`). One that is waiting for the
store closes when that wait is over, and is sent nothing more. `deny` and `undeny` change
memory only: they take effect when they are read, even while every thread of
the server is busy. `deny` is also a barrier: it answers `denied` only after
all store work that was started or queued before it, in any Space, has ended and
every reply, ack or event that had passed its denial check has been written.
Nothing is committed or written for that endpoint after `denied`. When the older
work takes more than 5 seconds, or the older sends then more than 60, the reply
is `busy`: the denial holds, new passes and requests of that endpoint are
refused, but something from before it may still end. Send the same `deny` again
until it answers `denied`. `untilMs` must
lie in the future and at most 30 days ahead. A later `deny` can only extend
a denial; `undeny` lifts it for new passes only. Every `deny` gets a
sequence number, and a session admitted before it closes even if the
denial is lifted again before the session notices. There is no limit on how
many denials are held: each is dropped once it ends, and its sequence number
11 minutes after it was made (a session renews its pass within 10 minutes and
then needs only later denials). The list is held in memory: the supervisor re-sends live denials after a restart.

The roster lists active
members by the pass `personRef` (key 7) recorded when they were admitted (the
owner at `initialize`) with role `owner`, `admin` or `member`, and active bots
by the SHA-256 of their SEC1 key with their owner's `personRef`. Members
without a recorded `personRef`, and their bots, are left out. A bot drops out
when its owner is removed, it is disabled or its runner device is revoked.
`seq` increases with every committed change that can alter the roster (join,
leave, removal, role change, bot registration or removal, device revocation,
recording or removing a person reference)
and never decreases; `epoch`, `seq` and both lists are read in one store
transaction. A roster has no size limit. Asked whole, one whose reply would
pass 256 KiB answers `too_large`, never a truncated list. Read it in parts
then: ask with key 5 set to 0, and again with the `next` at key 7 of each
reply until a reply has none; every row comes back once, in order. A part holds up to
3,000 rows, members before bots, and costs the same wherever it starts. The
cursor is opaque: pass `next` back unchanged and never compute one (a row
count is not a cursor). Any non-zero cursor may answer `invalid_request`:
one the roster did not give, one from an older server, or one above
2^63 − 1. Then start again at 0.
Parts with the same `seq` make up one snapshot; when `seq` changes in
between, or a cursor answers `invalid_request` after a change, start again at 0. Person references are never shown to clients. Space files
staged or initialized before this bookkeeping existed gain it the next time
the store opens them; their earlier members have no person reference.

`NODE_ID_HEX` must be SHA-256 of the 65-byte SEC1 public key in
`SERVER_KEY` (the pass `nodeId`); `serve --managed` and
`serve-public --managed` refuse to start otherwise.

`ISSUER_KEYS` and `ASSIGNMENTS` are read at startup and again on `reload`,
never by themselves: send it after replacing either. `reloaded` means that
both are in use, for the next login on. A Space that was left out or whose
terms changed ends its open sessions and subscriptions at once, with close code
1013 as for a pass that ran out: the app signs in again and hears how it
stands. When a file is refused the reply is `invalid_files`; the other one
still applies. Without an answer the server may hold the old files: no session
outlives the lease in `ASSIGNMENTS`, so access ends then.

Both files are sealed, so a torn or altered copy is never read as a smaller
set (an empty `ASSIGNMENTS` would revoke every Space):

```text
mousse-spaces-assignments v1 2        (or mousse-spaces-issuer-keys v1 COUNT)
<entry>
<entry>
end <SHA-256 hex, lowercase, of every byte before this line>
```

Lines end with `\n`, including the trailer. The count is the number of
entry lines; no blank lines. Each file is read up to its cap (1 MiB for
`ASSIGNMENTS`, 64 KiB for `ISSUER_KEYS`); a longer file is refused.
An empty set is a header with count 0 and its trailer. A file whose header,
count or checksum does not match (or, for `ISSUER_KEYS`, lists no key) is
refused: at startup the server does not start, while serving it keeps the
last good state and logs one line without the file's contents. Writers
should still write a temporary file in the same directory and rename it into
place. Rust writers can use `mousse_spaces::seal(FORMAT, entries)`.

For the rollout, a file that does not start with the format name is still
read in the old unsealed form (one entry per non-empty line, an empty
`ASSIGNMENTS` revoking every Space) and logs one deprecation line. Once a
sealed file has been accepted, later unsealed files are refused for the rest
of the run, so a torn file can never downgrade the server. Plus's supervisor
will switch to sealed files; unsealed support will then be removed.

### Optional per-Group host policy

An embedding host can install a `spaces_store::GroupLimits` policy. The
store keeps and reports it, and decides no write with it. The
host authenticates the owner and verifies device possession before creation.
Resolve limits for the Group as a whole through a trusted host source.
Never accept policy or a claimed identity from a client.

```rust
let initial = GroupLimits { version, max_people, max_bytes, read_only: false };
let group = service.create_with_limits(owner_public_key, op, name, display, initial)?;
let usage = service.usage(group.group)?;
service.set_limits(group.group, next_policy)?;
let installed = service.limits(group.group)?;
```

Retry creation with the same original arguments, including policy. Recovery
checks the active owner device and returns the original receipt without
reinstalling old limits. To opt an existing v2 Group in, call `set_limits`
before exposing it for writes. The first installation permanently upgrades
only that file to v3. Earlier v1/v2 engines refuse it. Preserve the format
marker, policy and receipts together on restore. Reconcile with the current
host policy before resuming writes. Opening a file does not install limits.
Ordinary creation stays v2. Legacy v1 stays local-only and cannot opt in.

An early v3 file may lack the message size index. Calling `set_limits` adds
it, even with identical limits. Writes never need it, and it isn't usage.

Send a complete new policy to the owning `Service` on each refresh. Versions
start at 1 and increase independently of the Group revision. Identical
updates succeed, older versions return `stale_revision`, and a different
policy at the same version returns `id_conflict`. Numeric values must fit
nonnegative signed 64-bit integers; Plus sends 2^63−1 for a Group without
limits. `max_people`, `max_bytes` and `read_only` are kept and reported but
never enforced, in new and existing Groups alike: a Group takes any number of
people and bytes, and a read-only policy freezes nothing. The last installed
policy persists until replaced. There is no policy-setting wire command.

Authorization, validation and receipt checks decide every write as in any
other Group. Usage above `max_bytes` is reported by `Service::usage` and
refuses nothing. Retention, invite and request expiry bound what a Group
keeps.

#### Logical accounting v1

`Service::usage` returns the accounting version, active people and logical
bytes for one snapshot. Each active member row counts once, including the
owner, even if all its devices are revoked. Devices and bots consume no seats.
The [accounting query](crates/spaces-store/src/usage_v1.sql) computes
usage from retained rows. Sum these charges per row, adding string lengths
in stored UTF-8 bytes. Inactive rows count until physically removed.

| Row | Logical bytes |
| --- | --- |
| Group | 26 + name |
| Member | 18 + display name |
| Device | 98 |
| Bot | 114 + name |
| Channel | 33 + name |
| Channel member or bot grant | 32 |
| Command receipt | 137 |
| Invitation | 42 |
| Pending or denied request | 98 + stored display name |
| Approval binding | 81 |
| Message including its receipt | 169 + exact canonical signed envelope length |
| Mentions or bot annotation of a message | 32 + signed annotation length |
| Mention | 40 |
| Bot reply receipt | 80 |
| Bot's mention of another bot (its cursor, root and calling bot) | 72 |
| Parent and people named beside a message | 16 + signed record length |
| Change of a message | 73, and for the newest of its kind the signed record and words |

Fixed fields use 16-byte IDs, 65-byte public keys, 32-byte digests, 8-byte
integers and single-byte flags or roles. Reserve the creator slot even
when empty and permission flags even on older v2 files. The initial cost
is 319 bytes plus Group and owner names. Catalog, policy, schema, indexes,
page overhead, journals and backups are outside this measure. Budget disk
space separately.

### Publication and recovery

Creation reserves the Group ID in the catalog before initializing its database.
The service uses SQLite WAL with `synchronous=FULL`. It checkpoints the reservation,
syncs the root containing the catalog and `spaces/`, then checkpoints, closes
and flushes the Group file. It syncs the Group directory and its entry in
`spaces/` before marking the Group ready. An unpublished Group cannot open a
session. After an interruption, repeat `create` with the same key, operation ID
and names. The service reuses the reservation and any committed bootstrap
receipt and repeats pending syncs.

- On Unix, directory syncs must succeed within the data root, including the
  root itself. Its ancestors need only allow traversal. When provisioning a
  new root, make each new entry durable by syncing its parent directory
  before using the service.
- On Windows, file flushes are required. Directory flushes are best effort.
  Windows can deny directory write handles or reject directory flushes. Creation
  continues in those cases. There is no guarantee that newly created names
  survive sudden power loss on Windows.
- Recovery assumes the filesystem and hardware honor completed flushes and
  the files remain together. Keep backups. A missing database for a ready
  Group is an error and will never be initialized as a new Group.

### Opening interrupted databases

Keep the service root private and exclude other writers, including external
SQLite tools, while the service holds its lock. Clean files are checked in
place through a read-only immutable connection. If SQLite sidecars exist, the
service checks the file types and link counts first, then copies the database
and rollback journal or WAL into a private `.recovery-*` directory beside the
database. SQLite rebuilds the shared-memory index there. Leave enough free
space for this copy and recovery. Mixed rollback and WAL files, orphan
sidecars and multi-database super-journals are unsupported.

Only after checking the recovered catalog format or Group identity and any
required creation receipt does the service open the original for recovery.
The service removes staging files on success and error. An abrupt process
exit can leave private copies behind. Inspect and remove leftover
`.recovery-*` directories with the service stopped. Never remove the original
database's SQLite sidecars as part of that cleanup.

## Licence

Mousse Spaces is available under the [MIT licence](LICENSE).
