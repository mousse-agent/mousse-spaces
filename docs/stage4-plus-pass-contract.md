# Plus passes and retry contract (desktop)

What the native client (`mousse-spaces-client`) promises the desktop parent
about `pass.needed` and about whether a refused call wrote anything. It covers
Plus-hosted Groups. Self-hosted Groups never raise `pass.needed`.

## `pass.needed`

An event, sent only to a version 2 parent. It comes before the reply that
raised it, and before the reply to `groups.watch` when the approval scan on
that watch raised it. That reply is `pass_required`, except for a watch reply
or a scan the runner started itself. Answer every `pass.needed` in the batch
with `groups.pass.supply`, then retry the call once. Each event carries no
private key or pass.

| `purpose` | Raised by | Fields besides `ev`, `purpose` |
|---|---|---|
| `initialize` | `groups.create` (hosted) before the Space exists | `creationOpId` |
| `open` | `groups.create` once the Space exists | `creationOpId`, `spaceId` |
| `open` | any member-session call on an enrolled hosted Group (missing, expiring, unpinned or node-refused member pass), and a watch's renewal | `groupId`, `spaceId`; `devicePublicKey` when the device joined (not the creator) |
| `join` | `groups.join` before the request is admitted | `joinOpId`, `spaceId`, `devicePublicKey`, `inviteId` |
| `open` | `groups.join` / `groups.join.status` once approved | `joinOpId`, `spaceId`, `devicePublicKey` |
| `bot` | any call that acts as a bot this profile runs in a hosted Group: `groups.bots.*`, `groups.approvals.*`, and the approval scan (a missing, expiring, unpinned or node-refused `bot` pass) | `groupId`, `spaceId`, `botKeyHash`, `botPublicKey` |

All IDs and keys are lowercase hex: `spaceId` is 16 bytes, `botKeyHash` is 32
bytes, and public keys are SEC1. The `groupId` is the profile's Group handle.

How to answer: call `groups.pass.supply {spaceId, purpose, origin, serverKey,
pass, expires}`, plus exactly the one key its purpose names: `creationOpId`
(initialize, creation open), `joinOpId` (join, join open) or `botKeyHash`
(bot). A `bot` pass is signed for that bot's key. The member pass is never
used in its place, and a `bot` pass is never used for the member.

The approval scan (`groups.watch`, and private changes on a live watch) asks
for a `bot` pass only once it has a request to propose. It asks before it
opens any bot session or writes anything, and it settles nothing until the
pass is there. The request is proposed on a later scan from the same place.
An accepted `groups.pass.supply` of a `bot` pass runs that scan for its Group
before replying, so the card's `groups.changed {what:"approvals"}` comes with
the supply's reply, with no other private change or watch needed. A refused
supply scans nothing, and a request is still proposed exactly once.

## Refused before any write: nothing written, safe to retry

These codes mean the call wrote nothing. Retrying the same input, with the
same `opId` where it has one, cannot double anything.

- `pass_required`: a pass was missing or refused. A hosted approvals call and
  the approval scan check every pass they need (the member pass and each run
  bot's own pass) before opening or writing anything. Supply every
  `pass.needed` in the batch, then retry once.
- `invalid_request`: malformed input.
- `access_denied` from a route or membership gate. One case is a hosted Group
  reached from a session that may not see hosted Groups, for the policy and
  wake methods too. Another is a device the node refused twice with a fresh
  pass. Don't retry until the state changes.
- `not_available` from `groups.wake.verified`, `groups.owner.current` and
  `groups.owner.verified`, which are reads. `cannot_check` from those reads is
  also pre-write.
- `groups.wake.take` with `unavailable`, `storage_unavailable`, `busy` or
  `pass_required`: the wake is still live and unspent, so retry with the same
  `wakeId`.

## May have been written: `uncertain` / `unknown`

These codes mean the write may have landed. Never resend it under a new
`opId`.

- `uncertain` (error): a journaled command, departure, transfer, join or
  personal-bot operation was sent, and the server's answer can't prove
  whether it committed. A denied read after the send is not proof of absence.
  Recover with the operation's status method (for example
  `groups.personal.status`, `groups.join.status`, `groups.bots.reply.status`)
  or retry with the same `opId`. The journal makes that idempotent.
- `{"state":"unknown"}` (result, for status and lookup methods such as
  `groups.personal.status`, `groups.personal.phone.*`,
  `groups.owner.publication.lookup`): it can't be checked now. Ask again
  later and never treat it as absent.
- `groups.approvals.decide|revise|end` refused with `cannot_check` after a
  card write: the client emits `groups.changed {reason:"permissions",
  what:"approvals", groupId}` for every Group whose cards were written,
  before the reply, even when the call is then refused. When that event came
  with the refusal, re-list before acting. Approval publication looks up the
  pending ID before it publishes, so a retry never sends twice.
- `groups.wake.take` / `groups.wake.open` returning `not_available` on a
  retry after a lost reply: the first call may have spent the wake, or
  recorded the open. For `take`, `groups.wake.verified {groupId, requestId}`
  gives the same projection without spending. `open` has no read-only
  equivalent yet (an open gap).
