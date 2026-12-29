# Groups wire caps: removing them without breaking old peers (design)

Status: design for owner review. Nothing here is implemented. Base: `main` @ 3089b15. Paths are under `crates/`.

The owner's decision: remove every Groups usage limit, including those baked into the shared wire format.
Constraints: readers on old code must not break; history is never silently truncated or broken; transport
integrity holds (a bounded frame, with paging or parts above it). Old clients stay in the field for a while.

Peers: the Rust server (`mousse-spaces`, also run by Plus as nodes), the Rust client crates (`spaces-client`,
`mousse-spaces-client`), desktop (TypeScript over the bundled `mousse-spaces-client`, with its own composer caps),
Android (TypeScript UI over the bundled Rust client; Kotlin only passes bytes) and Plus (signs passes, runs nodes).

## 1. Decisions for the owner

1. **One new feature name, `unbounded-v1`**, declared in `hello` field 3 by clients whose decoders have no usage
   caps (Stage R), and echoed in `challenge` field 2 by servers that store and send items over the old caps
   (Stage W). No new handshake, no version bump (section 3).
2. **Degrade rule for old readers**: a server never sends an old reader an item its decoder refuses. It leaves out
   an optional field (an annotation an old reader can live without), or answers that one request with
   `update_required`. It never shortens or skips a page silently (section 4).
3. **Messages over 16 KiB** (section 6): recommended is to keep 16 KiB as the size of one signed message
   *record* (a frame-format bound), and carry a longer body as a separate signed body record read in parts.
   Old readers see the author's own signed lead-in with an explicit "continued" line. Alternatives: split into
   several ordinary messages, or keep 16 KiB as the message limit.
4. **New wire surface** (all behind `unbounded-v1`): relaxed decoders; a short `history` page; generic `part`
   upload and `part.read`; a `mousse-spaces-message-body-v1` record; new optional row and event fields.
5. **Sealed private content** cannot be degraded by the server. Proposed: the server records, per
   conversation, whether every current reader's devices declared `unbounded-v1`, and a writer exceeds an old
   cap inside the seal only when that holds (section 5).
6. **Kept bounds** (section 9): the 256 KiB frame, the 16 KiB control frame and the server's ~18 KiB inbound
   frame stay as transport bounds, with parts above them. Page sizes stay, with cursors. Auth, crypto and
   identifier bounds stay.

## 2. Failure modes today

What a peer on today's code does when it receives more than the old maximum. Two facts decide most rows:

- **Any server error closes the socket.** `Engine::respond` sets `State::Closed` on every handler error
  (`mousse-spaces/src/dispatch.rs:761-766`), except `stale_revision` on `channel.list` and `readers_changed` on
  `private.send`. So a new client that sends an old server anything over a cap loses its connection, not just
  that request. Non-store errors are also reported as `access_denied` (`dispatch.rs:633`, `:759`).
- **A client keeps its connection on a bad reply, but loses the whole reply.** The reply is read whole and then
  decoded (`spaces-client/src/transport.rs:676-713`); one bad row fails the call with `Error::Invalid`. On a live
  watch the same error ends the watch (`spaces-client/src/live.rs:351-357`; `mousse-spaces-client/src/groups.rs:993-999`);
  resubscribing from the saved cursor replays the same event, so the watch can never pass it.

Scopes: **item** (only that item is refused), **reply** (the whole page or reply fails), **watch** (live watch
ends and replays), **connection** (socket closed), **stuck** (fails every time; no way past it without an update).

### 2.1 Messages, mentions and frames

| Cap | Value | Old reader's check | Writer / server enforcement | Old reader receives more | Kind |
|---|---|---|---|---|---|
| `MAX_MENTIONS` | 32 | `Meta::verify` → `read_ids(.., MAX_MENTIONS)` `spaces-core/src/wire.rs:1346`, `:665-668` | `Meta::signed_with` `wire.rs:1314`; private `spaces-client/src/private.rs:32`, `:122`, `:155` | History: whole page fails (`verified` `spaces-client/src/lib.rs:1605-1609` via `decode_history` `:1640`), so every older page is **stuck**. Live: **watch** (`live.rs:506`). Bot `mentions` inbox: whole page fails, the bot's cursor cannot advance (**stuck**, `spaces-client/src/bot.rs:217`). Outbox reload: that draft (`lib.rs:878`). | Usage cap inside signed content |
| `META` | 1,024 B | `Meta::verify` `wire.rs:1336` | `wire.rs:1331`; also the server's inbound frame | Same as `MAX_MENTIONS` (it is what bounds 32 mentions plus envelope) | Follows `MAX_MENTIONS` |
| `MESSAGE` | 16 KiB text, 16.5 KiB record | `Message::verify` `wire.rs:1249`, `:1269` | same, at send; desktop composer | History: whole page **stuck**. Live: **watch**. Same scopes as mentions. | Usage cap today; section 6 |
| `send`/`event` frame | `MESSAGE + 2048` | `Frame::decode` `wire.rs:181-186` | server inbound WebSocket `mousse-spaces/src/lib.rs:689-690` | Event: `Frame::decode` fails in `recv_event_or_reply` (`transport.rs:806`): **watch**. Inbound at server over ~18 KiB: tungstenite error, **connection**. | Transport bound |
| `FRAME` | 256 KiB | `Frame::decode` `wire.rs:177`; WebSocket `max_message_size` `transport.rs:308-309` | `transport.rs:664` | WebSocket read error: **connection** | Transport bound (kept) |
| `CONTROL` | 16 KiB | `Frame::decode` `wire.rs:183` for other kinds; `Frame::reply_limit` `wire.rs:157-161`; signed command `wire.rs:1194` | client `transport.rs:664`; command parts `lib.rs:1205-1222` | Reply: **reply**. Command over it to a server without `large-commands`: client returns `Limit` before sending. | Transport bound (kept, parts above it) |
| `COMMAND_PART` | 12 KiB | server `Upload::add` `dispatch.rs:527` | client `lib.rs:1211` | Part over it: **connection** | Transport bound (kept) |
| history page | 12 rows | `decode_history` `lib.rs:1631-1636` demands exactly `min(12, rows left)` rows | `spaces-store/src/exchange.rs:1292`, `:1330` | A short page fails the **reply**. So a server cannot shorten a page for an old reader. | Page size (cursor `before`) |
| `hello` features | 16 names | server `dispatch.rs:820` | client sends 10 today (`transport.rs:573-588`) | A client declaring 17+ names to an old server gets `access_denied`, falls back to no features and is remembered as legacy (`transport.rs:606-611`, `:646-648`) | Format bound on the handshake |

### 2.2 Owner stream, requests, answers, directory

| Cap | Value | Old reader's check | Server enforcement | Old reader receives more | Kind |
|---|---|---|---|---|---|
| owner `ENTRY` | 32 KiB | `sealed()` `spaces-core/src/wire/owner.rs:154` (via `Append::decode` :250, `Entry::from_value` :358) | `spaces-store/src/owner.rs:189-190` → `Limit` | Client: whole page and whole `owner_entries` read fail (**reply**; repeats, so **stuck**). Server: append refused, **connection**. | Usage cap per item |
| owner `MAX_ENTRIES` | 4,096 | not in a decoder: `spaces-client/src/owner.rs:79` checks the running total of all pages; copy at `mousse-spaces-client/src/groups/requests.rs:46`, checked `:1032` | `spaces-store/src/owner.rs:212` → `Limit` | Client: every page decodes, then the total check fails the whole stream read (**stuck**: `read_stream`/`read`, `owner_stream.rs:239`). Server: append 4,097 refused, **connection**. | Usage cap (lifetime total per stream) |
| `MAX_OWNER_ENTRIES` | 16,384 | none | `spaces-store/src/owner.rs:64`, `:212` | append refused, **connection** | Usage cap, server only |
| owner `PAGE` | 64 | `Page::decode` `owner.rs:393` | `spaces-store/src/owner.rs:331-332` | **reply** | Page size (cursor `Load.after`, `Page.more`) |
| `MAX_RECEIPT_READERS` | 4,096 | `KeeperReceipt::decode` `owner.rs:559`, `approvals.rs:119` | from the keeper | that receipt: **item** (entry shown unconfirmed); the page holds it as opaque bytes | Usage cap (readers of one publication) |
| `answer::MAX` | 1,024 B | `AnswerAuthorization::verify` `spaces-core/src/wire/answer.rs:85` | `mousse-spaces/src/bot.rs:180` | bot `send` refused, **connection** | Format bound (fixed fields of one signed envelope) |
| `MAX_PASSES` / `MAX_CONFIRMATIONS` | 2 | `verify_chain` `spaces-core/src/wire/requests.rs:420`; `Check::decode` :561 | via `spaces-store/src/requests.rs:346` | `requests.check` refused, **connection** | Usage cap (bot hops per request) |
| `MAX_STEPS` | 8 | `Check::decode` `requests.rs:560`; `Handoff` :594; `verify_chain` :394 | same | server: **connection**; bot: whole handoff dropped | Usage cap (chain length) |
| `MAX_VALUES` | 32 | `Values::read` `requests.rs:157` | never reaches the server | whole `Handoff`/`Return` dropped | Usage cap (values sealed bot to bot; digest signed) |
| `MAX_RECEIVERS` | 8 | `Confirmation::verify` `requests.rs:486` | `spaces-store/src/requests.rs:415` | that confirmation ignored → `NotConfirmed`, command refused; a Group with 9+ receivers can never pass a restricted request | Usage cap inside signed content |
| `MAX_ABILITY` | 32 B | `valid_ability` `requests.rs:91` | via `verify_chain` | whole chain refused | Identifier bound (kept) |
| `LISTED` | 256 | `channel.info` `read_ids(.., LISTED)` `spaces-core/src/wire/directory.rs:334-336`; unpaged `bot.pending` | server sends `update_required` instead: `dispatch.rs:1221`, `:1511-1516` | already degraded: that request gets `update_required` and the **connection** closes (`dispatch.rs:752`, `:766`); `transport.rs:704` maps it | Old-reader bound, already handled by paging (`large-rosters`) |
| `role.list` / `right.read` reply | `FRAME - 1024` | — | `dispatch.rs:1241`, `:1254` → `Limit` for every client | **connection** (reported as `access_denied`) | Must become paged (Stage W) |
| `MAX_CHANNELS` | 256 | none | `spaces-store/src/apply.rs:731` → `Limit` | server only; clients page `channel.list` with `after` | Usage cap, server only |
| `BOT_LOOK_MAX` / `MAX_LABEL_BYTES` | 64 B / 4,096 B | `lib.rs:23`, `directory.rs:254`; `label()` `lib.rs:61` | same on commands | **reply** / **connection** | Format bounds (kept; the visible name limit is 120 characters, `lib.rs:64-65`) |

### 2.3 Rights, private conversations, approvals and personal bots

| Cap | Value | Old reader's check | Server / writer enforcement | Old reader receives more | Kind |
|---|---|---|---|---|---|
| `MAX_ROLES` | 64 | `role.list` `spaces-core/src/wire.rs:1733`; `right.read` `:1846`; `bot.right` command `:1091` | `spaces-store/src/rights.rs:123`; `spaces-core/src/lib.rs:409` | **reply**, and callers fail the whole operation (`spaces-client/src/lib.rs:1283`, `:1301` → `mousse-spaces-client/src/groups/policy_local.rs:336-339`, `personal_io.rs:201`, `roles.rs:78`). Command over it to an old server: **connection**. | Usage cap; not paged |
| `MAX_NAMED` | 1,024 | role members `wire.rs:1739`; right people `:1847`; `role.save` `:1076`; `bot.right` `:1092` | `lib.rs:394`; `spaces-store/src/requests.rs:114` | same as `MAX_ROLES`. 64 × 1,024 IDs cannot fit one frame: `dispatch.rs:1241` answers `Limit` | Usage cap; not paged |
| `MAX_ROLE_NAME` | 64 chars | `wire.rs:1738` → `rights.rs:35` | `lib.rs:393`; `groups/roles.rs:120` | **reply** | Name format (kept) |
| local receipt `MAX_NAMED` | 4,096 | `read_ids` `spaces-core/src/wire/local.rs:62` (`decode_record` :97-98, `open` :118) | none: the signer (`mousse-spaces/src/local.rs:82`) does not check | **item**: that receipt is treated as not confirming (`is_ok_and`, `authority.rs:176`; `spaces-store/src/genesis.rs:367`) | Usage cap on signed content |
| `MAX_PEOPLE` | 1,024 | conversation readers/bots `spaces-core/src/wire/private.rs:363-364`, repliers `:345`; `Start` :104-105, `Devices` :260 | server on `private.start` (`mousse-spaces/src/private.rs:198`); **`private_add` has none** (`spaces-store/src/private.rs:1039`) | whole `private.list` **reply** (`Listing::decode` `:396` → `spaces-client/src/private.rs:211`); command: **connection** | Usage cap; not paged |
| `MAX_DEVICES` | 16,384 | `wire/private.rs:644` | none; the frame bounds it first | **reply** (start/rekey cannot seal, `spaces-client/src/private.rs:254`) | In practice a frame bound |
| `MAX_READERS` (publications) | 4,096 | `spaces-core/src/wire/approvals.rs:119` | server decode only (`mousse-spaces/src/approvals.rs:30`, `:59`) | command: **connection** | Usage cap |
| private `MENTIONS` | 32 | `unpayload` `spaces-client/src/private.rs:155` | writer `:122`; the server cannot see it (sealed) | whole `private_open` page (`:602`); the same `after` hits it again: **stuck** | Usage cap in sealed content |
| private `PAYLOAD` | `MESSAGE`·¾ − 64 | not checked on read | writer `private.rs:131` | follows `MESSAGE` | Follows `MESSAGE` (section 6) |
| `MAX_ABOUT` / `MAX_SKILLS` | 2,000 UTF-16 units / 256 | **none** on read (`groups/personal_rights.rs:26`, `personal.rs:266`) | writer only, `groups/personal_io.rs:849-850` | accepted; only the owner `ENTRY` (32 KiB) applies, so beyond ~32 KiB the owner page fails as in 2.2 | Writer UI cap (desktop's own count). Group bots use other limits (`roles.rs:382-383`: 4,096 B / 64) |
| approvals `MAX_CHARS` / `MAX_FILES` | 4,000 / 10 | none on read | `groups/approvals.rs:412` (card "too long"), `:1238` | accepted (bounded by owner `ENTRY`) | Writer UI cap |
| receipt log `READERS` | 256 | `groups/receipt_log.rs:329` (checked before the `before` filter) | `:137` | every receipt page fails: **stuck** | Usage cap |
| requests `MAX_ENTRIES` | 4,096 | `groups/requests.rs:1032` | none (grows) | every requests operation fails `cannot_check`: **stuck** | Usage cap that grows with use |
| policy `MAX_LOG` | 65,536 | `groups/policy_source.rs:470`, `:589` → `spaces-client/src/log.rs:90` | none (grows) | whole catch-up fails: **stuck** | Usage cap that grows with use |
| handoff `MAX_READ` | 4,096 replies | `groups/handoff.rs:54`, `:328` | none (grows) | whole handoff lookup fails: **stuck** | Usage cap that grows with use |

The last four are local to `mousse-spaces-client` (no wire peer), so they only need Stage R: page or stream
instead of counting. The writer UI caps (`MAX_ABOUT`, `MAX_SKILLS`, `MAX_CHARS`, `MAX_FILES`) can go as soon as
readers take any owner entry size (Stage R) and the server takes it (Stage W); up to the old 32 KiB `ENTRY` they
need no negotiation at all, because old readers do not count them.

## 3. Negotiation that already exists (reused, nothing new invented)

- **`hello` field 2** must be exactly `[1]` (`dispatch.rs:816`). It cannot carry a new version: an old server
  refuses `[1, 2]`. Not used.
- **`hello` field 3**: optional feature names, per connection, unknown ones ignored (`dispatch.rs:818-853`),
  stored in `State::Challenged(c, features)` then `State::Active { features }` (`:884`, `:917`).
- **`challenge` field 2**: the server's echo (`dispatch.rs:856-881`); the client matches only names it knows
  (`transport.rs:615-637`) and ignores echoes when it did not declare.
- **Precedents for degrading an old reader per connection**: live annotations left out unless declared
  (`mousse-spaces/src/dispatch/live.rs:371`, `:436-447`); `mentions` row field 7 only when `roles_ok`
  (`mousse-spaces/src/bot.rs:91`); `max_read` stripped without `read-sync` (`dispatch.rs:1192`); history with a
  retention floor answers `update_required` without `retention-floor` (`dispatch.rs:1583`); large rosters
  page or answer `update_required` (`dispatch.rs:1221`).
- **Precedent for parts**: `large-commands` + `command.part` {1: digest, 2: offset, 3: ≤12 KiB}, then
  `command` {2: digest}; the server checks offset continuity and SHA-256 and uses the upload once
  (`dispatch.rs:509-566`; client `lib.rs:1203-1222`).
- `private-v0` is not offered per Group after a proof: it is echoed to everyone and each request is decided for
  its own Group (`dispatch.rs:874-879`).

**Decision:** add `FEATURE_UNBOUNDED = "unbounded-v1"` beside the others in `spaces-core/src/wire.rs:30-75`.
The client declares it (11 names, under the old server's 16) only once its decoders are Stage R. A server
echoes it only once it is Stage W. A client sends over-old-cap items only when the server echoed it. A server
sends over-old-cap items only to a connection that declared it. No per-Group step: the feature is a property of
the code on each end.

## 4. Design rules

1. **Split the decode bound from the write policy.** Today one constant serves both, so relaxing a decoder in
   `spaces-core` would also relax the server that links it. Stage R moves every old cap to a `legacy` module
   (`spaces-core/src/wire/legacy.rs`: `MENTIONS = 32`, `META = 1024`, `ENTRIES = 4096`, ...) used only by write
   policy and by the degrade checks. Decoders lose the count checks.
2. **A decoder's bound is the container it arrived in**: the frame (`FRAME`, or the per-kind frame), a page
   with a cursor, or a part stream with a digest. Never a count.
3. **`legacy::readable(item)`**: one function per item kind that answers "would a peer on old code accept
   this?". It is a frozen copy of the old check, as `spaces-store/tests/old_client.rs` already does for
   messages. The server calls it at store time and keeps a flag per row, so serving stays cheap.
4. **Serving an item to a connection without `unbounded-v1`**, in this order:
   - If `legacy::readable`: send as today.
   - Else, if the field is optional for the old reader: leave it out (history row field 4, live event field 6).
   - Else: answer that request with `update_required`. Never skip the item and never shorten the page.
5. **Sending to a server without the echo**: the client refuses locally with a clear error
   (`update_required`-style "this Group's server must update"), never sends and loses its socket.
