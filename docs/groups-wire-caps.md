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
| signed command over `CONTROL` | 16 KiB | `Command` decode `wire.rs:1192-1195`: only `channel.create` / `channel.update` may exceed it, even in parts | same code on the server | any other command (`role.save`, `bot.right` with many names) is refused: **connection** | Usage cap via a format check |
| desktop/Android bridge `groups.open` | one 12-row page; 256 KiB stdio frame | `mousse-spaces-client/src/groups.rs:496-498` (a continuation more than one page behind), `:521-538` (a message whose JSON exceeds `FRAME`) | — | `limit` (`FULL`) to the app for that open | Bridge bound; must page or use reply parts |
| bridge request input | 64 MiB | `mousse-spaces-client/src/lib.rs:25`, joined parts `main.rs:68` | — | `limit` for that operation | Memory guard on one JSON operation |
| `hello` features | 16 names | server `dispatch.rs:820` | client sends 10 today (`transport.rs:573-588`) | A client declaring 17+ names to an old server gets `access_denied`, falls back to no features and is remembered as legacy (`transport.rs:606-611`, `:646-648`) | Format bound on the handshake |

### 2.2 Owner stream, requests, answers, directory

| Cap | Value | Old reader's check | Server enforcement | Old reader receives more | Kind |
|---|---|---|---|---|---|
| owner `ENTRY` | 32 KiB | `sealed()` `spaces-core/src/wire/owner.rs:154` (via `Append::decode` :250, `Entry::from_value` :358); `SealedEntry::decode` :179-180 | `spaces-store/src/owner.rs:189-190` → `Limit` | Client: whole page and whole `owner_entries` read fail (**reply**; repeats, so **stuck**). Server: append refused, **connection**. | Usage cap per item |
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
| publication signed reply | `MESSAGE` × 2 | `spaces-core/src/wire/approvals.rs:130` | same | command refused: **connection** | Follows the message record size (section 6) |
| Group bot about / skills | 4,096 B / 64 | none on read | `groups/roles.rs:382-383` | — | Writer cap (differs from personal bots) |
| receipt log `READERS` | 256 | `groups/receipt_log.rs:137-138`, checked again on read `:321-330` (before the `before` filter) | writer `:137` | every receipt page fails: **stuck** | Usage cap in **shared** sealed data: each receipt is a sealed entry in the owner's stream (`receipt_log.rs:1-19`, `:415-423`), read by all the owner's devices, old ones included |
| receipt `bot_ids` | 1..=3 | `groups/receipt_log.rs:123`; `groups/receipts.rs:228` | same | that receipt or the whole page refused | Follows the request chain length (`MAX_PASSES` + 1) |
| requests `MAX_ENTRIES` | 4,096 | `groups/requests.rs:1032` | none (grows) | every requests operation fails `cannot_check`: **stuck** | Usage cap that grows with use |
| policy `MAX_LOG` | 65,536 | `groups/policy_source.rs:470`, `:589` → `spaces-client/src/log.rs:90` | none (grows) | whole catch-up fails: **stuck** | Usage cap that grows with use |
| handoff `MAX_READ` | 4,096 replies | `groups/handoff.rs:54`, `:328` | none (grows) | whole handoff lookup fails: **stuck** | Usage cap that grows with use |

Requests `MAX_ENTRIES`, policy `MAX_LOG` and handoff `MAX_READ` are local to one `mousse-spaces-client` (no
other reader), so they only need Stage R: page or stream instead of counting. The receipt log is not local: it is
sealed owner-stream data that the owner's other devices read, so it is gated like other sealed content
(section 5, sealed content). The writer UI caps (`MAX_ABOUT`, `MAX_SKILLS`, `MAX_CHARS`, `MAX_FILES`) can go as soon as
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

## 5. Stages

### Stage R — readers accept more (ships alone, now)

No sender, store or server-policy change. Every check below stops counting; the bound comes from the frame,
the page or the parts.

| Check today | Becomes |
|---|---|
| `Meta::verify`: `raw.len() <= META`, `read_ids(.., MAX_MENTIONS)` (`wire.rs:1336`, `:1346`) | no length or count check; bounded by the frame it came in (row or event), or by its part stream |
| `Frame::decode`: `send`/`event` ≤ `MESSAGE + 2048` (`wire.rs:185`) | `event` ≤ `FRAME` on the client side. The server's inbound limit (`lib.rs:689`) stays: inbound large items arrive in parts |
| `decode_history`: exactly `min(12, left)` rows (`lib.rs:1632-1636`) | when the connection declared `unbounded-v1`: 1..12 rows, contiguous, cursor from the last row (a page shortened to fit `FRAME`) |
| `owner_entries` total ≤ `MAX_ENTRIES` (`spaces-client/src/owner.rs:79`; `requests.rs:1032`) | no total; pages until `more` is false |
| `sealed()` ≤ `ENTRY` (`wire/owner.rs:154`) | bounded by the page frame; a larger entry by reference (Stage W) |
| `KeeperReceipt::decode` ≤ `MAX_RECEIPT_READERS` (`owner.rs:559`, `approvals.rs:119`) | bounded by `FRAME` (already checked at `approvals.rs:111`) |
| `requests.rs` `MAX_STEPS`, `MAX_VALUES`, `MAX_RECEIVERS`, `MAX_PASSES`/`MAX_CONFIRMATIONS` on decode | no count; bounded by the frame. Chain verification stays (each step links to the one before) |
| server `hello` ≤ 16 names (`dispatch.rs:820`) | bounded by `CONTROL` |
| `role.list` / `right.read` `MAX_ROLES`, `MAX_NAMED` (`wire.rs:1733`, `:1739`, `:1846-1847`) | no count; bounded by the frame, plus a decoder for the paged form (Stage W) |
| local receipt `read_ids` (`wire/local.rs:62`), private `MAX_PEOPLE`/`MAX_DEVICES` (`wire/private.rs:345`, `:363-364`, `:644`), publications `MAX_READERS` (`approvals.rs:119`) | no count; bounded by the frame |
| private `MENTIONS` on open (`spaces-client/src/private.rs:155`) | no count (bounded by the sealed payload) |
| client-local `READERS` 256, requests `MAX_ENTRIES`, policy `MAX_LOG`, handoff `MAX_READ` (section 2.3) | no total; page or stream to the end |

Also in Stage R: decoders for the Stage W additions (short history pages, `part.read`, the body record and the
new optional fields), so a Stage R client is ready the day a server echoes. Declare `unbounded-v1` in the same
release. Nothing changes on the wire until a server echoes it.

### Stage N — negotiation

`unbounded-v1` in `hello` field 3 and `challenge` field 2 (section 3). Server side, one bool on `Features`
(`dispatch.rs:378-400`) and a `legacy::readable` flag per stored row (rule 3). This is small enough to ship with
Stage W on the server and with Stage R on the client.

Does a server ever have to send an over-old-cap item to an old client? Yes, through history: a new writer's
message stays in history and an old reader scrolls to it. What it sends instead:

| Item | To an old reader |
|---|---|
| History row with an annotation over 32 mentions / 1 KiB | row without field 4 (old `decode_history` reads field 4 as optional and does not `finish` the row, `lib.rs:1631-1640`). The text is intact; the old reader shows no mention chips. |
| Live `message` event with such an annotation | event without field 6 (already optional, `live.rs:499-506`) |
| History row / event for a long message (section 6) | the author's signed lead-in message as today; the new body field left out |
| Bot `mentions` row whose annotation an old bot refuses | `update_required` for that `mentions` request (field 6 is required and the row is `finish`ed, `bot.rs:217-223`). Skipping it would silently lose a request for that bot. |
| Owner stream over 4,096 entries, or an entry over 32 KiB | `update_required` for that read (the old client's total check fails anyway, so this turns a silent `CHECK` into a clear message) |
| Requests chain over old step/receiver counts | `update_required` for that request |
| `role.list` / `right.read` over 64 roles or 1,024 names; `private.list` over 1,024 people | `update_required` for that request (declared readers get the paged form) |
| Sealed private reply with 33+ mentions | cannot be degraded (the server cannot see inside the seal). The writer sends it only when every reader's device declared `unbounded-v1`; otherwise the client refuses locally. The server keeps, per conversation, whether all current readers' devices are Stage R and returns it with the key record. |
| `channel.info` lists / unpaged `bot.pending` over 256 | unchanged: `update_required` (already) |

### Stage W — writers and stores allow more, only toward declared peers

- **Server**: removes the usage caps in the store and policy (`MAX_ENTRIES`, `MAX_OWNER_ENTRIES`, `ENTRY`,
  `MAX_CHANNELS`, `MAX_RECEIVERS`, `MAX_STEPS`, `MAX_PASSES`, mentions...). An item over the old cap is accepted
  only on a connection that declared `unbounded-v1` (an old writer cannot produce one anyway). It echoes
  `unbounded-v1`, applies rule 4 on every read path (history, live, `mentions`, owner stream, requests, rosters),
  pages `role.list` and `right.read` instead of answering `Limit` (`dispatch.rs:1241`, `:1254`), and shortens
  history pages for declared readers so a page fits `FRAME`.
- **Large signed items** (an annotation with thousands of mentions, a big owner entry, a long body) use one
  generic **part** mechanism, generalizing `command.part`: `part` {1: digest, 2: offset, 3: ≤ `COMMAND_PART`
  bytes} to upload, then the carrying frame names {digest, length} in place of the bytes; `part.read`
  {1: digest, 2: offset} returns up to `FRAME - 1024` bytes. Uploads stream to disk keyed by digest and expire
  with the connection, so memory stays flat with no size cap. Pages that would carry such an item inline carry
  the reference instead.
- **Clients** lift their writer caps only when the server echoed `unbounded-v1`; otherwise they refuse locally.
- **Mentions and about text live in signed or sealed content in history.** A stored message with 40 mentions is
  served to an old reader as the same row without its annotation (rule 4). Page gating by capability was
  rejected: one new message would make every older page unreadable for old clients. Splitting the annotation
  was rejected: a message has one annotation, and old readers refuse 33+ anyway.

### Stage L — messages over 16 KiB (recommended option)

See section 6. Ships after Stage W, behind the same feature.

## 6. Messages over 16 KiB

Today 16 KiB is the limit on what a person can say in one message, and also the size of one signed record that
must fit one `send` frame and 12 per history page. The owner asked to remove usage caps and keep transport
integrity, so:

**Option A (recommended): long body as a separate signed record, read in parts.**
- The author signs, as today, a `mousse-spaces-message-v1` record whose text is a lead-in: the first part of
  the body cut at a character boundary, plus a final line such as "… continued (update Mousse to read the
  rest)". It is ≤ 16 KiB and every old reader verifies it.
- The author also signs a `mousse-spaces-message-body-v1` record {group, channel, message id, digest of the
  lead-in record, body length, `head`}. `head` is the start of a hash chain over parts of the full body:
  `h_n = SHA-256(part_n)`, `h_i = SHA-256(part_i || h_{i+1})`. A reader checks each part as it arrives, so it can
  show a long message as it loads without holding all of it, and a missing, reordered or swapped part fails.
- Upload: the body parts go up with `part` (section 5, Stage W); `send` carries the lead-in, the annotation and
  the body record, and the server checks the chain before it commits the message. Read: history rows and live
  events carry the body record in a new optional field (history row field 5, event field 7) only for
  `unbounded-v1` connections; the reader fetches parts with `part.read`.
- Old readers see one row: the author's signed lead-in with the explicit "continued" line. Never a broken page,
  never a silent cut.
- Search and notifications on new clients use the full body; on old clients, the lead-in.
- Private (sealed) replies: the writer seals the lead-in as today and seals the body record and parts with the
  same conversation key. The server cannot degrade sealed content, so the gate in section 5 (every reader's
  device declared `unbounded-v1`) applies.

**Option B: split into several ordinary messages.** No new record kind; old readers see N consecutive messages,
new readers join them through an annotation field. Costs: N sequence numbers and N notifications, a body that is
all whitespace across a split cannot be signed (each message must be non-blank, `wire.rs:1269`), and old
readers see an unmarked cut between parts.

**Option C: keep 16 KiB as a format bound.** Smallest. It is then a product limit, not a transport limit,
which conflicts with the owner's decision; listed only so the choice is explicit.

## 7. Order across peers

1. **Rust crates, Stage R** (`spaces-core`, `spaces-client`, `mousse-spaces-client`): relaxed decoders, the
   `legacy` module, decoders for the Stage W shapes, `unbounded-v1` declared. One PR per concern (mentions/meta,
   history short pages, owner stream, requests, rosters/private, approvals/personal), each with old-decoder
   fixtures.
2. **Desktop and Android pin bumps** to the Stage R client. No UI change; they now read anything a Stage W server
   might send. This must reach most of the field before step 4 matters; until then old clients just get the
   degraded forms.
3. **Server, Stage N + W** (`mousse-spaces`, `spaces-store`): store caps removed, rule 4 on all read paths,
   `part`/`part.read`, paged `role.list`/`right.read`, echo `unbounded-v1`. Plus deploys it to its nodes (no
   deployment here).
4. **Writers**: `spaces-client`/`mousse-spaces-client` lift writer caps when echoed; desktop and Android lift
   their composer and form caps in the same pin bump, reading the echo through the bundled client.
5. **Stage L** (long bodies): crates, then server, then pin bumps, as above.

What each peer does:

| Peer | Stage R | Stage N/W | Stage L |
|---|---|---|---|
| Rust server (`mousse-spaces`) | nothing (keeps write policy via `legacy`) | feature bool, readable flags, degrade paths, part upload/read, paging, echo | body record check, chain check, part store |
| Rust client crates | relaxed decoders, new-shape decoders, declare | writer caps lifted when echoed; refuse locally otherwise | body upload, chained reads |
| Desktop | pin bump only | pin bump; lift Groups composer/form caps only for a Group whose watch reply says `unbounded: true` (see "How desktop and Android learn the echo" below). The stdio pipe's 256 KiB frame already has `groups.request.parts` / `groups.reply.parts` above it, so large bodies need no desktop transport change. (`SPACES_MAX_BODY` 16 KiB only bounds Plus control calls, never Group traffic.) | pin bump; show the lead-in, then load the rest |
| Android | pin bump only (Kotlin passes bytes) | pin bump; lift UI caps as desktop | pin bump; same UI |
| Plus | nothing | deploy the Stage W server to nodes; pass format unchanged (`PURPOSE_MAX`, `ENVELOPE_MAX` stay) | deploy |

**How desktop and Android learn the echo.** The bundled `mousse-spaces-client` advertises the capability
`groups.unbounded` in its stdio hello `capabilities` list (`mousse-spaces-client/src/lib.rs`, beside
`groups.reply.parts`) once it is Stage W on the writer side. For each Group, the `groups.watch` reply carries
`unbounded: true` only when that Group's server echoed `unbounded-v1` (the same pattern as `private: true`,
`mousse-spaces-client/src/groups.rs:1326`). An app lifts a composer cap for a Group only when both hold; a missing
capability or a missing field means "keep the old caps".

## 8. Tests per stage

Reuse the frozen-decoder pattern of `spaces-store/tests/old_client.rs` (a copy of the old check that never
changes) and the existing stdio tests in `mousse-spaces-client/tests/stdio.rs`.

- **Stage R** (unit, per decoder): accept old cap + 1 and 10× old cap (33 and 320 mentions; 4,097 and 40,960
  owner entries across pages; 9 and 80 steps/receivers; 257 and 2,560 roster IDs); a history page of 1..11 rows
  for a declared connection; still refuse malformed input (unsorted IDs, wrong digest, a broken chain step, a
  frame over `FRAME`); still refuse a short history page on an undeclared connection.
- **Stage N** (server dispatch): `unbounded-v1` echoed only by a Stage W server; 11 declared names accepted by
  an old-server fixture (≤ 16); a client that did not get the echo refuses locally and keeps its socket.
- **Stage W** (server + store): bursts at old cap + 1 and 10× for every removed cap; for each, an undeclared
  connection reads it through the frozen old decoder and gets the degraded form (row without field 4, event
  without field 6, or `update_required` for that request only) and never a page the old decoder refuses;
  outsiders and members without the right are still refused; a permission change mid-paging stops the next page;
  a stale cursor after retention gets the floor or `update_required`; a reconnect mid-upload starts over and an
  expired upload is gone; a history page of rows that would exceed `FRAME` comes back shortened for a declared
  reader and still full-size (≤ 12 rows, all old-readable) for an old one.
- **Stage L**: a 16 KiB + 1 and a 1 MiB body round trip; a swapped, missing, reordered or truncated part fails at
  that part; the old decoder reads the lead-in row and its "continued" line; a live event for a long message
  stays under the old event frame for an undeclared watch.
- **Old-decoder fixtures**: commit the encoded replies of a Stage W server (history page, live event, `mentions`
  page, owner page, roster page) for an undeclared connection and decode them with the frozen old decoders in
  CI, so a later server change cannot silently break old readers.

## 9. Limits that stay, and why

| Limit | Why it stays |
|---|---|
| `FRAME` 256 KiB, server inbound `MESSAGE + 2048`, `CONTROL` 16 KiB, `COMMAND_PART` 12 KiB | Transport bounds: one WebSocket message must be bounded to read safely. Anything larger goes in parts with a digest. |
| One signed message record ≤ 16.5 KiB (Option A) | Record format bound so every old reader verifies it; bodies above it use the body record. |
| History 12 rows, owner `PAGE` 64, `channel.list`/roster/bot pages | Page sizes with cursors; a caller can page to the end. |
| `PURPOSE_MAX`, `ENVELOPE_MAX` (`pass.rs`), pass lifetime and clock skew | Auth bounds on a pass signed by the issuer. |
| `answer::MAX` 1,024 B | Fixed fields of one signed envelope; nothing a user adds grows it. |
| `MAX_ABILITY` 32 B, `BOT_LOOK_MAX` 64 B, `MAX_LABEL_BYTES` 4,096 B, `MAX_ROLE_NAME` | Identifier and name formats (the visible name limit is 120 characters). |
| Locator `MAX_INPUT` 4,096 B | Input format of a locator, not part of the protocol. |
| `hello` field 2 `[1]`, Frame field 1 = 1, `mousse.spaces.v1` | Version markers; new behaviour goes through feature names. |
| Creator pairing `MAX_ATTEMPTS` 5 | Anti-guessing bound on a short secret (crypto), not usage. |

## 10. Adjacent defects (not fixed here)

1. Non-store errors are reported as `access_denied` (`dispatch.rs:633`, `:759`), including the boxed bare
   `spaces_core::Error::Limit` at `dispatch.rs:1242`, `:1255`. An oversize command looks like a permission change.
2. A `limit` error closes the session (`dispatch.rs:764-766`); any refused request costs the connection.
3. History always sends the annotation (row field 4) and never checks its size (`mousse-spaces/src/bot.rs:206-208`);
   only the inbound frame bounds it today.
4. `MAX_ENTRIES` is defined twice (`mousse-spaces-client/src/groups/requests.rs:46`).
5. The live-socket close map has no `reset_required` arm for replies (`transport.rs:815-830`).
6. `MAX_RECEIVERS` is checked against the Group's current receivers (`spaces-store/src/requests.rs:415`); older
   confirmations stop matching when receivers change. Needs a focused test.
7. `private_add` (`spaces-store/src/private.rs:1039`) has no reader cap, so a conversation can pass 1,024 readers;
   then `private.list` fails to decode for every reader of the channel.
8. The local receipt signer (`mousse-spaces/src/local.rs:82`) can sign more than 4,096 readers, which its own
   `open` (`spaces-core/src/wire/local.rs:62`) refuses.
9. A role list at its full allowed size (64 × 1,024) cannot fit one frame (`dispatch.rs:1241`).
10. Personal bots and Group bots have different about/skills limits (2,000 UTF-16 units / 256 vs 4,096 B / 64).
