# Account devices: client operations

Status: built in `mousse-spaces-client` (`groups.account`). A server with its
default account checks echoes `account-devices` to this client; a server that
does not echo it leaves every action `unsupported`. Implements the client side
of `docs/groups-account-devices.md` (#156) in `mousse-spaces-client`, on top of
the server stack (#189–#192). Every operation needs the server to echo
`account-devices`; otherwise it answers `unsupported` and changes nothing.

## Conventions

- One method, `groups.account`, with `action` naming the operation, like
  `groups.devices`.
- `groupId` is the profile's local Group handle, as in every other `groups.*`
  method.
- `group` is the **stable Group ID**: the server's 16-byte Group ID as 32
  lowercase hex characters. It never changes for a Group, it is the same on
  every device of the member, and it is what desktop keeps in the membership
  record `{group, member, descriptor, tag key}`. Every reply carries it, next
  to `groupId`.
- `member` and `device` are 16-byte IDs as 32 hex characters. Tags, tag key
  IDs and ticket IDs are 16 bytes (32 hex); ticket secrets, tag keys and
  challenges are 32 bytes (64 hex).
- Signed Plus and Net records travel exactly as the Net helper hands them
  out (Net `2ec267bb7a`, `mousse-helper` `app/groups_ops.rs` and
  `plus/account.rs`): base64url without padding of their exact bytes. That
  covers `list` (the list envelope), `chain` (array, generation 1 first),
  `binding` (from `account.groups.bind`) and `envelope` (the helper's
  `fresh_envelope`). Desktop passes them through unchanged. `challenge` is
  hex, which is what the helper's `fresh` takes.
- `freshUntil` is Unix ms, or `null` where the device has no access now.
  Desktop never extends access locally: it shows what the server says.

## Whether a Group's server serves account devices

`groups.features` reports it on request: `{"groupId": ..., "accountDevices":
true}` adds `"accountDevices": bool` to the reply, true exactly when this
Group's server echoed `account-devices` on this session. Without the opt-in
(or with `false`) the reply is unchanged. A value that is not a boolean is
`invalid_request`. A client from before this field refuses the unknown
request field, so desktop sends it only with a pinned client that has it.

## Errors

Every failure of an operation is a stdio reply `{"re": id, "error": code}`,
where `error` is the stable code string itself and nothing else, as for every
other `groups.*` method (`Failure` in `mousse-spaces-client`). This protocol
is not JSON-RPC: desktop maps the string into its own structured error. A
failure is never only in message text.
Codes the account operations answer:

- from the server: `issuer_suspended`, `ticket_unknown`,
  `current_list_needed`, `fresh_proof_invalid`, `tag_key_mismatch`,
  `handoff_needed`, `access_denied`;
- `suspended` and `revoked` where the server names them (see Open points);
- the client's own: `unsupported` (no `account-devices` echo), `unreachable`,
  `invalid`, `storage_unavailable`.

`unreachable` means the server could not be reached at all. These codes come
only in `groups.account` replies: every other operation keeps its earlier
codes in the same states (a suspended or revoked device answers
`access_denied`, a server that cannot be reached `unavailable`), since older
desktops read an unknown code as a protocol failure.

The client keeps each server code as the same string (both places in
`spaces-client`'s `transport.rs` that read a server error), and stdio tests
assert the exact `error` string for every code above.

## Operations

| `action` | Input | Answer |
|---|---|---|
| `register` | `groupId`, `tag`, `tagKeyId`, `binding`, `list`, `chain` | `groupId`, `group`, `member`, `device`, `freshUntil` |
| `refresh` | `groupId`, `list`, `chain` | `groupId`, `group`, `freshUntil` |
| `issue` | `groupId`, `tag`, `ticketId`, `secret` | `groupId`, `group`, `ticketId` |
| `challenge` | `operationId`, `group`, `member`, `server`, `ticketId` | `operationId`, `group`, `challenge`, `expires`, `deviceKey` |
| `redeem` | `operationId`, `group`, `member`, `server`, `ticketId`, `secret`, `list`, `chain`, `binding`, `envelope` (omit on a retry) | `operationId`, `groupId`, `group`, `member`, `device`, `state`, `freshUntil` |
| `remove` | `groupId`, `tag` | `groupId`, `group`, `revoked` (`device` or `null`) |
| `signout.check` | `groupId`, `plan` | `groupId`, `group`, `ready`, `stranded` |
| `signout.revoke` | `group`, `server`, `handoff` | `group`, `state`, `stranded` |

Details:

- `register` sends `account.register`, then at once opens with
  `account.open` and the same list: a registered device has no access until a
  list verifies its binding. The client makes and signs the revoke statement
  with this device's key, keeps it in its outbox, and sends it with the
  registration. `tagKeyId` is `SHA-256(tag key)[..16]`; desktop computes it
  and `tag` from the membership record. On `tag_key_mismatch` desktop adopts
  the tag key from another device's slot and calls `register` again.
- `refresh` presents a newer online-verified list. It uses `account.refresh`
  on an open session, and `account.open` when the device is suspended. A
  refused list changes nothing.
- `issue` hashes the secret itself (`SHA-256("spaces/ticket-hash/v1" ‖
  secret)`) and sends `IssueDeviceTicket{tag, ticketId, hash}`. Desktop
  derives `ticketId` and `secret` from the slot seed (Net
  `groups_slots::TicketSeed`) and writes the slot before it calls `issue`.
- `challenge` and `redeem` run on the new computer, which has no handle for
  the Group yet, so they name it by `group`, `member` and `server` (the
  server key fingerprint from the descriptor). `operationId` is one per
  (Group, ticket): the client makes the new device key on the first
  `challenge`, journals it under that ID, and reuses it on every later
  `challenge` and `redeem` for that operation, so a lost reply never makes a
  second key.
- `challenge` names the new device key it journaled, as `deviceKey`
  (base64url without padding of the 65-byte SEC1 key): desktop passes it to
  the helper's `account.groups.bind {group, device_key}` for this
  computer's `binding`.
- `freshUntil` is the server's own value: `account.open`, `device.ticket`
  and `account.refresh` answer it, so the client never computes it.
- A list larger than one part (12 KiB) goes after the login in
  `list.part` frames (#197); desktop passes it the same way.
- `redeem` answers `state`: `active` (a session opened and the Group is now
  in the profile, under `groupId`; `freshUntil` is the server's), or
  `suspended` or `revoked` (a retry of a ticket this key already redeemed:
  only the original identity, no session, `freshUntil` `null`). A retry sends the same `operationId` and `secret` and no
  `envelope`.
- `plan` is `{"kind":"none"}`, `{"kind":"transfer","successor":member,
  "acceptance":hex}` or `{"kind":"delete"}`. `signout.check` never changes
  anything; `stranded` lists the tags that would have no open ticket.
- `signout.revoke` sends the stored revoke statement with
  `Login::RevokeStatement`, signed with a fresh throwaway key, so it works
  after the Group's device key is deleted. It is named by `group` and
  `server` for that reason. `state` is `revoked` or `handoff_needed`. The
  outbox keeps the statement until the answer is definite.

## First linking: the call order

On the new computer R, for an offer read from W's slot:

1. `groups.account` `challenge`: the client sends the `ticket.challenge`
   login and returns `{challenge, expires}` (about 10 minutes; a new
   challenge replaces the open one).
2. Desktop calls the Net helper op `account.groups.list {fresh: <challenge
   hex>}`. Desktop never calls Plus itself: the helper fetches the list from
   Plus bound to the challenge (`POST /v1/account/devices {4: challenge}`),
   never from memory. Its `ok` answer carries `list`, `chain` and
   `fresh_envelope`.
3. `groups.account` `redeem` with that `list`, `chain` and `fresh_envelope`
   (as `envelope`), unchanged, and this computer's `binding`.

Outcomes, with no polling (every retry waits for the next trigger: start,
reconnect, catch-up, push or account change):

| Where | Answer | What desktop does |
|---|---|---|
| helper | `unavailable` (Plus not answering, 503 `issuer_not_ready`, or a missing or wrong proof) | no attempt now; new `challenge` on the next trigger |
| helper | state `expired` or `none` (no list verified online in this run) | no attempt now; retry once the helper has a list |
| helper | state `key_changed`, or the unlinked event (Plus 401: this computer is off the account) | stop; run the forced unlink |
| helper | `invalid_challenge` or `bad_request` (Plus 400 is also a client bug) | report a client bug; no retry |
| server | `fresh_proof_invalid` | the challenge was replaced, expired or used: new `challenge` on the next trigger |
| server | `issuer_suspended` | keep the offer; retry when W republishes (`groups.slots.changed`) or another device issues |
| server | `ticket_unknown` | keep the offer; retry on the push that follows W's issuance |
| server | `current_list_needed` | refresh the list, then new `challenge` |
| server | `access_denied` | the ticket is withdrawn, void or another key's, or the tag is removed: drop the offer |
| client | lost reply | `redeem` again with the same `operationId` and no `envelope` |

The forced unlink is triggered only by the helper's `key_changed` state or
its unlinked event, never by a Groups server answer.

## Open points

- The server names `suspended` and `revoked` only in a `device.ticket`
  retry (where they are `redeem`'s `state`). A suspended or revoked device's
  `refresh`, `register` or ordinary open gets `access_denied` today; the
  client answers that code until the server names the two cases.

- Ticket devices are not marked in `device.list` yet (no server field);
  `groups.devices` cannot show "added from your Mousse ID" until it is.
- `auth` frames are capped at 16 KiB, so a list of more than about 45
  computers does not fit in `device.ticket` or `account.open`.
