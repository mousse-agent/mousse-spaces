# Groups wire caps: removing them without breaking old peers (design)

Status: design for owner review, revised after independent review. Nothing here is implemented. Base: `main` @
3089b15. Paths are under `crates/` unless a desktop path is named.

The owner's decision: remove every Groups usage limit, including those baked into the shared wire format.
Constraints: readers on old code must not break; history is never silently truncated or broken; transport
integrity holds (a bounded frame, with paging or parts above it). Old clients stay in the field for a while.

Peers: the Rust server (`mousse-spaces`, also run by Plus as nodes), the Rust client crates (`spaces-client`,
`mousse-spaces-client`), desktop (TypeScript over the bundled `mousse-spaces-client`, with its own composer caps),
Android (TypeScript UI over the bundled Rust client; Kotlin only passes bytes) and Plus (signs passes, runs nodes).

## 1. Owner approval packet

**Recommendation.** Approve R0 → R → W for unsealed Group data now, with the narrow first PR below. Approve L
(long messages, Option A), S1 (sealed counts) and S2 (large sealed items) as designed. Each ships only after
the one before it is in.

**What remains a limit.**

*Transport constraints.* They bound one frame, page or record, never what a person can say or store in total:

| Constraint | Above it |
|---|---|
| Frames: 256 KiB, 16 KiB control, ~18 KiB server inbound, 256 KiB stdio | parts (`part`, `command.part`, reply parts) |
| Parts: 12 KiB up, `FRAME - 1024` down | more parts |
| Pages: history 12, owner 64, channel/roster/bot/receipt pages | cursors |
| Records: message 16.5 KiB, owner `ENTRY` 32 KiB, sealed payload, publication reply | body record or sealed parts (L, S2) |
| Bridge: 64 MiB per JSON operation | streamed body upload |
| Auth, crypto, identifier and version formats; old servers' 16 `hello` names | not user-facing |

*User limits*, each with the stage that removes it:

| User limit (old value) | Removed by |
|---|---|
| Mentions per message (32) | W (extension record) |
| Message length (16 KiB) | L |
| Roles (64), people per role or right (1,024), signed command size outside channel create/update | W |
| Private conversation people (1,024), devices (16,384), one-frame device lists and key records | W (paging, references) |
| Channels (256), owner entries per stream / owner (4,096 / 16,384), publication readers (4,096), local receipt readers (4,096) | W |
| Request chain, server-checked: passes (2), steps (8), receivers (8) | W |
| Request chain inside sealed handoffs: values (32), steps (8) | S1 (larger handoff bodies: S2) |
| Bridge: catch-up more than one page behind | W |
| Client-local logs: requests (4,096), policy (65,536), handoff (4,096) | R |
| Approval card text (4,000) and files (10) | owner device ability `approvals-uncapped` (8.1a), up to one entry; beyond it, S2 |
| Private reply mentions (32) | S1 |
| Receipt readers (256) and bot IDs (3) | S1 |
| Personal bot name (64), about (2,000) and skills (256) | owner device ability `bot-text-uncapped` (8.1a), up to one entry; beyond it, S2 |
| Private reply length inside the seal (16 KiB), owner entry size (32 KiB) | S2 |
| Group bot about / skills (4,096 B / 64) | R (dead check; Group bot descriptions are not stored, decision 8) |
| Visible names (120 characters), role names (64) | Names stage, `long-names-v1` (section 5, decided: cap, goes) |

**Compatibility.**
- Old readers never get an item their decoder refuses. They get a legacy-readable form, "unreadable", or
  `update_required`. Nothing is skipped, no page is shortened, and authorship always arrives.
- Legacy admission checks go on every server path first (R0).
- Over-cap writes happen only on a sending connection whose server echoed the feature. For sealed content, every
  key holder must also have declared it.
- A monotonic format floor per Group file (W, files, and each later format) stops any older build from serving data it cannot read
  (section 7.4). It is raised with the first write an older build would read differently (for W, the first
  extended message), and kept through rights and limits initialisation. Rollback after ordinary W traffic stays
  safe.
- Message identity covers every record a message carries from W on, so a retry never commits a different
  version silently. Records from before W keep today's retry rules, and extended content cannot be added to them.
  Legacy digest columns are never changed; the new identity lives in a side table that old servers ignore.
- Sealed content is written only into epochs whose every holder has the whole required ability set; losing an
  ability advances the epoch in the same transaction. Device declarations are signed, counted and stored
  unchanged; the server tracks withdrawals separately, so a replayed declaration cannot restore an ability.

**Risks.**
- `update_required` costs an old client the operation, and today the socket too (section 4, rule 6). An old bot
  mentioned beyond the old 32 stays in `update_required` until it updates.
- Old readers see at most 32 mention chips, a lead-in with a "continued" line, or a description with a marker
  line.
- Rolling back after the first over-cap write needs the newer server build.
- No size caps and no free-disk floor (owner decision): members who may write can fill a server's shared disk.
  Writers then get `storage_unavailable`; committed data and reads are unaffected; clients back off with jitter
  (section 7.5).
- A device that flips between old and new builds advances its conversations' epochs each time.

**Decisions needed.**
1. Feature names: `unbounded-v1`, `parts-v1` (was `long-body-v1`, #208), `sealed-unbounded-v1` and `sealed-long-v1`, each echoed only
   once its stage is complete.
2. The degrade rule (section 4).
3. Messages over 16 KiB: Option A (recommended), B or C (section 6).
4. The format floor per stage and its rollback consequence (section 7.4).
5. 120-character names and 64-character role names: decided, a cap; it goes (section 5, Names).
6. Sealed records: device and epoch abilities records, with an epoch-level marker and no per-reply marker
   (section 8.1).
7. Recovery policy for old devices in sealed conversations: rekey to legacy (recommended) or exclude until
   updated (section 8.3).
8. Whether Group bots should store descriptions at all (a new feature, not a cap removal).
9. The 60-second upload progress deadline (a liveness rule, not a size limit).
10. Purged annotated retries: keep today's `id_conflict` (recommended) or keep annotations past retention
    (section 5, Stage W).

**Review status (fourth review, final).** W: approve with changes, applied here (publication receipt
references, `private.keys` for empty reads, purged-retry behaviour stated and kept). L, S1 and S2: approve,
contingent on W.

**First PR and order.** PR 1 (#155) is R0 on `send` plus a relaxed `Meta::verify` for history and live, proven
end to end with old-decoder fixtures; review judged it sound. Then R0/R one concern per PR, then W, pin bumps and writers, then L, S1 and S2
(section 9.1). Adjacent defects are tracked separately (section 11).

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
| Group bot about / skills | 4,096 B / 64 | none on read | `groups/roles.rs:382-383` | — | Dead check: any non-empty Group bot about/skills is refused at `roles.rs:403-411` (not stored natively) |
| receipt log `READERS` | 256 | `groups/receipt_log.rs:137-138`, checked again on read `:321-330` (before the `before` filter) | writer `:137` | every receipt page fails: **stuck** | Usage cap in **shared** sealed data: each receipt is a sealed entry in the owner's stream (`receipt_log.rs:1-19`, `:415-423`), read by all the owner's devices, old ones included |
| receipt `bot_ids` | 1..=3 | `groups/receipt_log.rs:123`; `groups/receipts.rs:228` | same | that receipt or the whole page refused | Follows the request chain length (`MAX_PASSES` + 1) |
| requests `MAX_ENTRIES` | 4,096 | `groups/requests.rs:1032` | none (grows) | every requests operation fails `cannot_check`: **stuck** | Usage cap that grows with use |
| policy `MAX_LOG` | 65,536 | `groups/policy_source.rs:470`, `:589` → `spaces-client/src/log.rs:90` | none (grows) | whole catch-up fails: **stuck** | Usage cap that grows with use |
| handoff `MAX_READ` | 4,096 replies | `groups/handoff.rs:54`, `:328` | none (grows) | whole handoff lookup fails: **stuck** | Usage cap that grows with use |

Requests `MAX_ENTRIES`, policy `MAX_LOG` and handoff `MAX_READ` are local to one `mousse-spaces-client` (no
other reader), so they only need Stage R: page or stream instead of counting. The receipt log is not local: it is
sealed owner-stream data that the owner's other devices read, so it is gated like other sealed content
(section 8). The writer UI caps (`MAX_ABOUT`, `MAX_SKILLS`, `MAX_CHARS`, `MAX_FILES`) can be lifted
now up to the old 32 KiB `ENTRY` with no negotiation, because old readers do not count them; beyond it they wait
for sealed owner entries (section 8).

## 3. Negotiation: what exists and what is added

Existing, reused:
- **`hello` field 2** must be exactly `[1]` (`dispatch.rs:816`). An old server refuses `[1, 2]`, so it cannot
  carry a new version. Not used.
- **`hello` field 3**: optional feature names, per connection; unknown names are ignored (`dispatch.rs:818-853`).
  They are stored in `State::Challenged` and then `State::Active { features }` (`:884`, `:917`). An old server
  refuses more than 16 names. Clients send 10 today; this plan adds 2.
- **`challenge` field 2**: the server's echo (`dispatch.rs:856-881`). The client matches only names it knows and
  ignores echoes when it did not declare (`transport.rs:615-637`).
- **Per-connection degrade precedents**:
  - live annotations are left out unless declared (`mousse-spaces/src/dispatch/live.rs:371`, `:436-447`);
  - `mentions` row field 7 is sent only when `roles_ok` (`mousse-spaces/src/bot.rs:91`);
  - a bot's `mentions` request gets mentions in other bots' replies only with request field 3 = 1, which a
    client sends only after the `bot-asks-v1` echo; each such row carries its root as row field 9 (a map:
    1 = the root's signed message, 2 = its signed annotation). Those rows live only in the store's
    `bot_asks` table, never in `mentions`, and share its cursor sequence. Without field 3 they are not
    read, so an old bot never sees one and pages past them (this is not an item an old reader could
    decode, so rule 5 below does not apply). An older server build reads only `mentions`, so after a
    rollback it neither delivers such a row nor accepts a reply to one. **Row field 9 is claimed by `bot-asks-v1`**;
  - the bot `mentions` row as served now: 1-6 as before, 7 `allowed` (`roles-v1`), 8 the mentions extension
    (`unbounded-v1`), 9 the root (`bot-asks-v1`, only on a bot's mention when asked), 10 the files record
    (`files-v1`; never for a bot's mention, whose message has no files the bot may read). History rows: 5 the
    extension, 6 reserved for the long body (`long-body-v1`, not served yet), 7 the files record. A page is cut
    so its rows fit one reply frame, always keeping its first row; the size counts the message, annotation,
    extension, root message, root annotation and files record of each row (`wire::row_fits`). A bot's reply
    that would start a bot is refused with `limit` at commit when its row, with the root, could not fit a
    page alone, so no row ever blocks a bot's feed;
  - `max_read` is stripped without `read-sync` (`dispatch.rs:1192`);
  - a retention floor without `retention-floor` gets `update_required` (`dispatch.rs:1583`);
  - large rosters page, or get `update_required` (`dispatch.rs:1221`).
- **Parts precedent**: `large-commands` + `command.part` {digest, offset, ≤12 KiB}, then `command` {digest}. The
  server checks offset continuity and SHA-256, and uses an upload once (`dispatch.rs:509-566`; client
  `spaces-client/src/lib.rs:1203-1222`).
- **Durable format mark precedent**: roles add to the Group file's `user_version`, and older builds refuse it
  (`spaces-store/src/rights.rs:1-6`, `:12`, `:61`).
- `private-v0` is not offered per Group after a proof. It is echoed to everyone, and each request is decided for
  its own Group (`dispatch.rs:874-879`).

Added, beside the other names in `spaces-core/src/wire.rs:30-75`:
- `FEATURE_UNBOUNDED = "unbounded-v1"`. A client declares it once all its Stage R decoders are in. A server's echo
  means **this server enforces no count caps**:
  - mentions past 32 are accepted and served in the mentions extension;
  - the store keeps no count caps;
  - rosters and device requests are read by page.

  Every server that has all three echoes it; it is not a setting. Records still fit one `send` frame
  (`wire::SEND`): a record larger than one frame needs parts, which get their own feature, `parts-v1`, later. That
  is not part of `unbounded-v1`, and a client never needs this echo to know whether parts exist, because
  `send_fits` refuses an oversized frame locally.
- `FEATURE_PARTS = "parts-v1"` (Stage L, #208; it replaces the earlier `long-body-v1` and takes its place in the
  hello order below). Content larger than one frame, starting with message bodies over 16 KiB. It **reuses the files
  transport** (`docs/groups-files-reactions.md`): no second upload or part mechanism.
  - **Upload:** the body's UTF-8 bytes go up as one upload with files' `file.begin` / `file.part` (128 KiB chunks,
    resumable, checked against its SHA-256 and length when the message commits), on the same signed-in connection
    and under the same `read_bound` (`FRAME` for `file.part` and `send` on a `files-v1` session).
  - **Reference:** the message carries a small signed body record (section 6) naming the body by length and
    SHA-256, and its upload ID, inline in `send` beside the lead-in. The body itself never rides inline, so every
    `send` frame still fits `wire::send_bound`.
  - **Read:** `body.read` {channel, message, offset} returns up to 128 KiB at a time, paged like `file.read`, with
    access rechecked on every call. Readers check the SHA-256 and length when the last page arrives.
  - **Old readers (the bounded form):** every reader verifies the lead-in, an ordinary `mousse-spaces-message-v1`
    record of at most 16 KiB: the body's start, cut at a character boundary, and a fixed line saying the rest needs an
    update. Connections without `parts-v1` get only the lead-in, never the body record.
  - **Echo:** a server echoes `parts-v1` only when it also has files' upload store and serves `body.read`; it may
    echo `unbounded-v1` without it, never the reverse. A client sends a long body only on a connection that got the
    echo, and refuses it locally otherwise (`update_required`), keeping the draft.
  - **App signal:** `limits.longBody` (opted-in `groups.watch` replies) is true only when that watch's connection got
    `parts-v1` and the bundled client reads and writes bodies.
  - **Format floor:** the first stored body record raises the Group file's floor to the next free value when
    Stage L ships (W 1, files 2, so 3 if L ships after files), in the same transaction.
  - **Identity:** the body record fills `slot(body)` of the W identity (content digest, signature excluded). It binds
    the body's length and SHA-256, so a retry with another body is `id_conflict`, also after retention.

**Hello name budget.** Old servers refuse a `hello` with more than 16 names (`dispatch.rs:820`).
- **Count once all planned features exist: 19.**
  - 10 declared today (`spaces-client/src/transport.rs:573-588`).
  - 4 from this plan: `unbounded-v1`, `parts-v1` (was `long-body-v1`), `sealed-unbounded-v1`, `sealed-long-v1`.
  - `device-request-pages` (store PR #165).
  - 1 watch-changes feature (being designed).
  - `files-v1` and `reactions-v1` (#166).
  - `account-devices` (#156, `docs/groups-account-devices.md`).
- **Rule: never send more than 16 to a server that has not just echoed `hello-names-v1`.**
  - **Relaxed bound ships first.** The first server release that adds any new name also replaces the 16-name
    check with the `CONTROL` frame bound (Stage R list), and echoes `hello-names-v1`. Echoes have no count limit on
    the client.
  - **Per connection, no memory.** The client remembers nothing about which servers echoed `hello-names-v1`, so
    a server rolled back since an earlier connection's echo is never sent more than 16; only a rollback between
    the two hellos of one connection can cost one refused `hello` (below).
  - **First `hello` of every connection:** the client sends today's 10 names, then new names in this fixed
    priority order until 16 are sent:
    1. `unbounded-v1`
    2. `device-request-pages`
    3. the watch-changes feature
    4. `parts-v1` (the place reserved for `long-body-v1`)
    5. `files-v1`
    6. `reactions-v1`
    7. `account-devices`
    8. `sealed-unbounded-v1`
    9. `sealed-long-v1`
  - **Echo on that same `hello`:** if names were dropped and its challenge echoes `hello-names-v1`, the client
    reconnects once at once with the full list, so a dropped feature costs one handshake, not a session. If that
    second `hello` is refused (a rollback in between), the client uses the first connection's answer, with 16
    names. At most two `hello`s carry names, plus the existing fallback with none.
  - An old server does not know any new name, so dropping names toward it loses nothing.
- Every future name joins the end of that order. Then `hello-names-v1` is the only thing an old server needs to
  have shipped first. A client never sends more than 16 names to a server unless that server just echoed
  `hello-names-v1` on the immediately preceding connection; a rollback in that window costs one refused `hello`
  and falls back without retrying.

**Where the decision is made.** `spaces-client` checks the echo on the transport that is about to send
(`Transport` gains `unbounded` and `long_body`, set as `large_commands` is at `transport.rs:636-637`). If a
reconnect lands on a server without the echo (for example after a rollback), the send is refused locally. The
draft stays in the outbox and the error says the Group's server must update. Nothing over a cap is sent to a
server that would close the socket on it.

## 4. Design rules

1. **Admission is separate from decoding.** Today one function does both, and the server and store call it
   when they accept data. Examples: `Message::verify`/`Meta::verify` in `Session::send`
   (`spaces-store/src/exchange.rs:1161-1169`, called through `mousse-spaces/src/bot.rs:187-196`), and
   `Check::decode`/`verify_chain` (`mousse-spaces/src/requests.rs:20`, `spaces-store/src/requests.rs:346`).
   Stage R0 adds a `legacy` module (`spaces-core/src/wire/legacy.rs`) of frozen admission checks with the old
   constants. Every server and store accept path calls it explicitly, so a relaxed decoder can never widen
   admission. Stage W replaces each call with "legacy, unless this connection declared `unbounded-v1`".
2. **A decoder's bound is its container**: the frame, a page with a cursor, or a part stream bound to an object.
   Never a count.
3. **Readability is decided per response, not per row.** `legacy::readable_<reply>(...)` is a frozen copy of the
   old client's check for that whole reply, like `spaces-store/tests/old_client.rs` does for messages. It covers:
   - each row;
   - the page's row count (`decode_history` demands exactly `min(12, left)`, `spaces-client/src/lib.rs:1632-1636`);
   - aggregate counts across pages (the owner stream's total, `spaces-client/src/owner.rs:74-81`; private listings,
     `spaces-core/src/wire/private.rs:345`, `:363-364`);
   - the frame size.

   The server keeps per-row and per-stream flags written at store time (for example, "this stream has more than
   4,096 entries"), so the check stays cheap. For an aggregate it answers on the first page, so an old client
   fails at once rather than after paging.
4. **Annotations stay legacy-readable, always.** The v1 annotation (`mousse-spaces-message-meta-v1`) keeps the
   bot ID and at most 32 mentions (`wire.rs:1292-1295`). Old apps show authorship from it
   (`mousse-spaces-client/src/groups.rs:444-464`), so it is never dropped. Mentions beyond 32 go in a new signed
   `mousse-spaces-message-mentions-v1` record. It is bound to the message digest and to the annotation's digest,
   and travels in a new optional field (history row field 5, live event field 7, `mentions` row field 8) only to
   `unbounded-v1` connections. The server invokes bots from both records together.
5. **Serving a connection without the feature.** If the whole reply is legacy-readable, send it. Else, leave out
   only fields that old decoder treats as optional (the extension field is never sent to them in the first place).
   Else, answer `update_required`. Never skip an item, never shorten a page.
6. **`update_required` is not request-local today, so it is the last resort.**
   - The server closes the socket on every error (`dispatch.rs:761-766`). Stage W keeps the socket open after an
     `update_required` reply (a server-only change), but old callers still drop their client on error.
   - What each old caller does with it:
     - history → `update_required` to the app (`mousse-spaces-client/src/lib.rs:47`);
     - owner stream → `cannot_check` (`owner_stream.rs:96-97`, `:238-239`), not "update";
     - bot `mentions` → one retry on a fresh connection, then the error (`bots.rs:881-891`), each poll.

   Where it is unavoidable, the old app shows a failure it already knows, and nothing is lost.

## 5. Stages

### Stage R0: legacy admission (server and store), no behaviour change

Install the frozen legacy checks on every accept path, before any decoder changes:
- `send` and bot `send` (message, annotation);
- `requests.check`;
- `role.save` / `bot.right` (roles, names);
- `private.start` / `private.devices`;
- publications;
- owner `append` (`ENTRY`, totals);
- local receipts;
- the signed-command size rule (`wire.rs:1192-1195`);
- `hello`.

Test each at old cap + 1 and 10× old cap: still refused with today's error code. Members without the right and
outsiders are refused as before.

### Stage R: readers accept more (ships alone)

Each check stops counting; the bound comes from the container. Client and shared decoders only. Admission is
untouched because of R0.

| Check today | Becomes |
|---|---|
| `Meta::verify` length and `read_ids(.., MAX_MENTIONS)` (`wire.rs:1336`, `:1346`) | no count; bounded by the frame (inbound admission stays legacy via R0) |
| `Frame::decode` `event` ≤ `MESSAGE + 2048` (`wire.rs:185`) | `event` ≤ `FRAME` on clients; the server's inbound limit (`lib.rs:689`) stays |
| `decode_history` exact row count (`lib.rs:1632-1636`) | on an `unbounded-v1` connection: 1..12 contiguous rows (a page shortened to fit `FRAME`) |
| owner stream total (`spaces-client/src/owner.rs:79`; `mousse-spaces-client/src/groups/requests.rs:1032`) | no total; page until `more` is false |
| `sealed()` / `SealedEntry::decode` ≤ `ENTRY` (`wire/owner.rs:154`, `:179-180`) | unchanged in R; removed by S2 (section 8.4) |
| `KeeperReceipt::decode` (`owner.rs:559`, `approvals.rs:119`) | bounded by `FRAME` (`approvals.rs:111`) |
| request chain `MAX_STEPS`/`MAX_VALUES`/`MAX_RECEIVERS`/`MAX_PASSES` on decode | no count; chain linking and signatures stay |
| `role.list` / `right.read` `MAX_ROLES`, `MAX_NAMED` (`wire.rs:1733-1739`, `:1846-1847`) | no count, plus a decoder for the paged form |
| local receipt `read_ids` (`wire/local.rs:62`), publications `MAX_READERS` (`approvals.rs:119`) | no count |
| server `hello` ≤ 16 names (`dispatch.rs:820`) | bounded by `CONTROL` (server decoder; admission is the same thing here, so it ships in Stage W) |
| client-local requests `MAX_ENTRIES`, policy `MAX_LOG`, handoff `MAX_READ` | page or stream to the end |

Also in R: decoders for the Stage W shapes (the mentions extension, paged rosters, short history pages,
object-bound `part.read`), and `unbounded-v1` declared. Nothing changes on the wire until a server echoes.

### Stage W: the server and writers allow more, only toward declared peers

Server (`mousse-spaces`, `spaces-store`):
- Lift the store caps (`MAX_ENTRIES`, `MAX_OWNER_ENTRIES`, `MAX_CHANNELS`, `MAX_RECEIVERS`, `MAX_STEPS`,
  `MAX_PASSES`, roles and names, the command-size rule) for `unbounded-v1` connections. Legacy admission stays for
  the rest.
- Rule 5 on every read path (table below).
- Page `role.list`, `right.read` and `private.list` instead of `Limit` (`dispatch.rs:1241`, `:1254`).
- **Publications** (`Publication::decode`, `spaces-core/src/wire/approvals.rs:111`, checks `raw.len() <= FRAME`)
  name every reader of an epoch. From W a publication larger than the frame is uploaded with `part` and decoded
  from the assembled upload. The `FRAME` check becomes a check on the upload's declared length. Its signed reply
  stays bounded by the message record (≤ `MESSAGE` × 2, `:130`), which is a record bound.
- **Publication receipts.** The keeper receipt lists every reader (`KeeperReceipt`, `spaces-core/src/wire/owner.rs:532-546`),
  and both `approval.publish` (`Published::Sent`, `wire/approvals.rs:184-187`) and `approval.lookup`
  (`Sent::encode_lookup`, `:236-240`) embed it inline. So a 40,960-reader receipt would exceed the reply frame.
  From W, for a declared connection, both replies carry the receipt inline when it fits and otherwise a typed
  reference (kind 5, section 7.2) read in parts. Old connections get the inline form, or `update_required` when
  it cannot fit.
- Parts upload and read (section 7).
- **Message identity from W on**, not only from L. `exchange.rs:1178-1183` (bot receipts) and `:1211-1216`
  (retries) compare only the message digest and the stored v1 annotation, so an extension added in W would
  otherwise retry silently with different mentions. W stores and compares
  `identity = SHA-256("mousse-spaces-message-identity-v1" || lead-in digest || slot(annotation) ||
  slot(extension) || slot(body record) || slot(files))`. In it, `slot(x)` is the byte `0x00` when the record is
  absent and `0x01 || SHA-256(content of x)` when present, always in that order. The content digest excludes the
  signature: it is the record's signed fields, the record inside its envelope, as for the lead-in digest. A platform
  signer gives another signature on every retry, so a digest over signed bytes would turn an identical retry into
  `id_conflict`. Signatures are still verified on admission and on read. A `send` carries at most one record of each
  kind (a second one is `invalid_request`).
  - `files` is reserved for the signed `mousse-spaces-message-files-v1` record of the files and reactions design
    (draft PR #166, `docs/groups-files-reactions.md`). Until `files-v1` exists it is always absent (`0x00`), and a
    `send` carrying it is `invalid_request`. Reserving it now means files need no identity v2 and no new format
    floor. The extension's mentions must be strictly increasing and disjoint from the v1
  annotation's (a duplicate is `invalid_request`).
- **Where identity is stored, so old servers keep working.** The legacy columns stay exactly as they are and keep
  the message digest: `messages.digest`, `purged_messages.digest` (`spaces-store/src/retention.rs:86-115`) and
  `bot_receipts.digest` (`spaces-store/src/bots.rs:491-506`). The versioned identity goes in a new side table,
  `message_identity(id PRIMARY KEY, identity, extended)`, written only for messages that carry an extension or a
  body (`extended = 1`). Retention keeps those rows when it moves a message to `purged_messages`. It cannot be a
  new column: an old server's retention copies rows positionally (`INSERT … SELECT id,channel,seq,author,digest,
  committed`, `retention.rs:110-115`), which would fail on a seventh column. Old servers ignore the extra table.
- **Retry rules** (`exchange.rs:1175-1216`):
  - **Legacy record** (no `message_identity` row: everything written before W, and every W message without an
    extension or body): today's rules, unchanged.
    - A live row matches on digest plus stored annotation.
    - A bot's reply receipt matches on digest only (`exchange.rs:1177-1184`).
    - A purged person-authored row compares digest **and** stored annotation (`exchange.rs:1213`), but purging
      deletes the annotation (`forget_message_meta` trigger, `spaces-store/src/bots.rs:463-466`). So an exact
      retry *without* an annotation matches, and a retry *with* one is `id_conflict` today, even when it is
      byte-identical to the original.
    - **Decision: keep today's behaviour** (recommended, smallest; owner decision 10). W changes no legacy retry
      rule. A client whose annotated draft gets `id_conflict` after retention reconciles from history as it does
      today. Changing it would mean keeping annotations of purged messages, which retention exists to remove.
  - A retry that **adds** an extension or body to a legacy record is `id_conflict`. Extended content can never be
    attached to a message that was first committed without it.
  - **Extended record**: matches only on the full identity, live or purged, including a bot's reply receipt.
- **Format floor** (section 7.4) raised to `W` in the same transaction as the first *extended* write: the first
  row in `message_identity`, or the first over-cap item. Until then a W server writes nothing an older server
  reads differently, so rollback after ordinary W traffic is safe. An exact retry of an ordinary message still
  matches on the old server's digest comparison.
- Echo `unbounded-v1` only when all of this is in.

Writers (`spaces-client`, `mousse-spaces-client`, then the apps) go over an old cap only on a connection with the
echo (section 3).

What the server sends a connection without `unbounded-v1`:

| Item | To an old reader |
|---|---|
| Message with more than 32 mentions | the row as today, with its v1 annotation (bot ID and 32 mentions); the extension record is not sent |
| Bot `mentions` page with a row whose v1 annotation does not name that bot (named only in the extension) | `update_required` (field 6 is required and the row is `finish`ed, `spaces-client/src/bot.rs:217-223`; skipping would lose the request silently). The same for a bot's mention, but only on a request that asked for bots' mentions (field 3); one that did not never reads those rows and pages past them |
| History page whose rows would exceed `FRAME` | cannot occur: rows to old readers stay ≤ 16.5 KiB + 1 KiB, and 12 fit |
| Owner stream with more than 4,096 entries | `update_required` on the first page (the old total check would fail anyway) |
| Requests chain over the old step or receiver counts | `update_required` |
| `role.list` / `right.read` over 64 roles or 1,024 names; `private.list` over 1,024 people | `update_required`; declared readers get the paged form |
| `channel.info` lists or unpaged `bot.pending` over 256 | unchanged: `update_required` (already) |

### Names: no character limit (`long-names-v1`)

Owner decision 5: the 120-character name limit (Group, channel, display and bot names) and the 64-character role
name limit go. What stays: a name is trimmed, NFC, not empty, has no control characters and is at most
`MAX_LABEL_BYTES` (4,096 B), which keeps a row inside its frame.

Old readers refuse a longer name for the whole reply: `wire::name` in channel, member and bot rows, `role.list`,
and `group.info` (**reply**; on the bridge the call fails). Desktop's own reader also refuses one
(`src/mms/groups/validation.ts`, `name`), and a refused reply there stops the session, as the watch `limits`
field did (#206). Old readers also refuse a directory page with a cursor and fewer rows than asked, so a server
cannot shorten a page for them. So, in order:

1. Readers (Rust): any `read_label` name in replies; a directory page may be short if it ends at its cursor.
   Writers and server-side request checks keep the old limits. No behaviour change.
2. The bridge declares `long-names-v1` in `hello` only for a host that opted in (a session-level flag, like
   `limits` in section 9.3). A host opts in once its own readers and inputs take long names.
3. Server, old readers: to a connection without `long-names-v1`, a name over the old limit goes shortened
   (`spaces_core::shortened`: the first characters and `…`, 120 in all, 64 for roles), so its pages keep the
   old byte bound and full length. Such a connection writing back exactly the shortened form of the current
   Group, channel or role name keeps the whole name (no silent rename from an old client's edit), and it keeps
   the old writer limits.
4. Server, new readers and writers: to a `long-names-v1` connection, directory pages fill only as far as their
   frame holds, and its longer names are accepted on every write (commands, create, initialize, join). The
   server echoes `long-names-v1` to it, so the echo always means both. A server never echoes it before it
   accepts longer names: a newer client writing one to a server that refuses it would lose its socket.
5. Clients: a client writes a longer name only on a connection whose server echoed `long-names-v1`.
   `unbounded-v1` is not reused: today's `unbounded-v1` clients still refuse long names.

## 6. Messages over 16 KiB (Stage L, `parts-v1`)

**Decision (#208):** Option A, with the body carried by files' upload transport instead of the part chain of
section 7.3 (section 3, `FEATURE_PARTS`). The body record is
`mousse-spaces-message-body-v1` {1 domain, 2 version 1, 3 group, 4 channel, 5 message ID, 6 lead-in digest,
7 author, 8 length, 9 SHA-256 of the body's UTF-8 bytes}. A body of at most 16 KiB is an ordinary message with no
body record. A longer one has exactly one lead-in: the longest prefix that ends on a character boundary and fits
16 KiB together with the fixed line `\n\n… continued: update Mousse to read the rest.`, so the server and every
reader recompute and compare it. Wire fields: `send` 6 (body record) and 7 (its upload ID); history row 6, live
event 8, bot `mentions` row 11, only to `parts-v1` connections.

Today 16 KiB is both what a person may write in one message and the size of one signed record. The record must
fit one `send` frame, and 12 of them must fit one history page.

**Option A (recommended): a separate signed body, read in parts.**
- **Lead-in.** The author signs a `mousse-spaces-message-v1` record whose text is a lead-in: the start of the
  body, cut at a character boundary, plus a final line such as "… continued (update Mousse to read the rest)".
  It is ≤ 16 KiB and every old reader verifies it.
- **Body record.** The author also signs a `mousse-spaces-message-body-v1` record {group, channel, message ID,
  lead-in digest, length, count, head}.
  - **Signer:** a reader and the server accept the body record only if it is signed by the lead-in's author
    (`Message.author`) and names the lead-in's group, channel and ID and its SHA-256.
  - **Lead-in matches body:** the lead-in text must be exactly a prefix of the body, cut at a character
    boundary, followed by the fixed continuation line. The server checks this at commit and readers check it on
    load, so a lead-in cannot say something other than the body.
- **Parts and chain** (section 7.3 gives the exact rules): the body's UTF-8 bytes in canonical parts, chained
  from the last part back to `head`. The sender computes the chain before uploading, the server recomputes it
  before commit, and readers check each part as it arrives.
- **Identity**: the W identity (section 5, Stage W) with the body slot filled. A retry with another body is
  `id_conflict`, including after retention purged the original.
- **Who sees what.**
  - The body record is sent only to `long-body-v1` connections (history row field 6, event field 8).
  - Old readers and `unbounded-v1`-only readers see one row: the author's signed lead-in, with its explicit line.
  - Search and notifications use the full body on Stage L clients and the lead-in elsewhere.
- Private (sealed) replies over 16 KiB: Stage S2 (section 8.4).

**Option B: split into several ordinary messages.** No new record kind. Old readers see N messages with an
unmarked cut. Each part must be non-blank (`wire.rs:1269`), so whitespace runs across a split cannot be signed.
It also costs N sequences, N notifications and N retry identities.

**Option C: keep 16 KiB.** Smallest. It is then a product limit, contrary to the owner's decision.

## 7. Parts: upload, read, lifetime and resources

### 7.1 Upload

Upload generalizes `command.part`. It is used from Stage W for large annotations, extensions, commands and key
records, from Stage L for bodies, and from S2 for sealed parts.
- `part` {1: upload ID (the digest, or the chain head for bodies), 2: offset, 3: ≤ `COMMAND_PART` bytes}.
- An upload is bound to its connection, its Group and the signed item that will name it. Using it for anything
  else is `invalid_request`.

### 7.2 Typed references and reads

A large record is named by a typed reference, never fetched by bare digest. Every `part.read` rechecks the
reference's own rule:

| Kind | Reference | Authorization, rechecked on every read |
|---|---|---|
| 1 message record (annotation, extension, body) | {channel, sequence, record, identity} | the member may read the channel now; the sequence is above the floor and not deleted |
| 2 private reply record or sealed part (S2) | {conversation, sequence, record, identity} | the member reads the conversation at that sequence (as `private.open`) |
| 3 owner entry part (S2) | {owner, stream, sequence, entry hash} | the connection's member is the owner (as `owner.load`, `spaces-core/src/wire/owner.rs:191-207`) |
| 4 key record | {conversation, epoch, record digest} | the member reads the conversation (as `private.open`) |
| 5 keeper receipt of a publication | {owner, publication ID, receipt digest} | the same rule as `approval.lookup` for that owner and ID, rechecked per read |

- `part.read` {reference, offset} returns up to `FRAME - 1024` bytes. Body parts are returned whole, with the
  next link (section 7.3).
- **Deletion during download:** if the object is deleted, purged or no longer readable between two reads, the next
  read answers the floor reply or `access_denied`. The reader discards what it holds and shows the item as
  removed. A reference whose identity no longer matches is `gone`.
- Nothing is shared or looked up across Groups, so a digest leaks nothing.

### 7.3 Canonical parts and the chain

Superseded for message bodies (#208, section 6): they reuse files' uploads, checked against their whole SHA-256
and length at commit and when read. Kept as the design record.

- **Boundaries:** the body's UTF-8 bytes (length ≥ 1) are cut into parts of exactly `COMMAND_PART` bytes, the
  last one 1..`COMMAND_PART`. Then `count = ceil(length / COMMAND_PART)`. Any other split is refused. Parts are
  byte slices; only the lead-in is cut at a character boundary.
- **Chain:** `h_i = SHA-256("mousse-spaces-body-part-v1" || i || count || part_i || h_{i+1})` for `i < count-1`,
  and the last link is `h_{count-1} = SHA-256(domain || count-1 || count || part_{count-1})`. The index and count
  in every link stop truncation and reordering. `head = h_0`.
- **The sender** holds the whole body locally (the outbox file), computes the links back to front once, then
  uploads front to back.
- **The server**, after the last part, recomputes the chain from the spool. It commits only if `head`, `count`
  and `length` match the signed body record, and stores each `h_{i+1}` beside its part.
- **Next-link delivery:** the reply for part `i` carries `part_i` and `h_{i+1}`. The reader checks
  `h_i = SHA-256(domain || i || count || part_i || h_{i+1})` and keeps `h_{i+1}` for the next part.
- **Terminal check:** at `i = count-1` there is no next link, and the bytes received must equal `length`.

### 7.4 Format floor (rollback safety)

`files.rs:110-117` accepts only `user_version` 1 and 2..=5. `rights.rs:61` and the limits initialisation
(`limits.rs:155-157`) rewrite it while keeping only the rights mark. So one mark cannot protect each later format.
- **A monotonic minimum reader format per Group file**: legacy 0, W 1, files 2. Each later format (L, S1, S2 and
  any other) takes the next value at ship time, in the order formats ship; no value is reserved ahead. Floors are
  ordinal: a build that understands floor N understands every format at or below N. It is stored as
  `user_version = base + 16 × floor`; `base` is today's value, keeping the rights mark.
- It is raised in the same transaction as the first write that an older build would read differently, and never
  lowered. For W that is the first extended message or over-cap item, not the first W write (section 5, Stage W).
  Legacy columns are never repurposed, so ordinary writes below the floor stay readable by older builds.
- Every code path that writes `user_version` (file creation, `rights::ensure`, limits initialisation, admission
  setup) goes through one helper that keeps `max(floor)` and the rights mark.
- A build refuses a file whose floor is above what it reads. Builds from before this plan refuse any value with a
  floor, because `files.rs` already refuses unknown versions.

### 7.5 Lifetime and resources (owner decision: no size caps, no free-disk floor)

- **Streaming:** uploads stream to a spool file per upload on disk, never into memory. Parts are separate small
  writes, so uploads from different connections progress independently (fair staging) and one large upload never
  blocks another.
- **Backpressure:** each `part` reply carries the bytes held, and a client sends the next part only after it.
- **Progress deadline:** an upload that makes no progress for 60 seconds is dropped (a liveness deadline, not a
  size limit). Uploads are also dropped when the connection closes, when they are cancelled, or when they are
  committed or refused.
- **Crash recovery:** on start, every spool file is deleted; only committed data counts.
- **Disk full:**
  - the current part is answered `storage_unavailable` and that upload is discarded;
  - committed data is untouched, because the spool is separate from the store and store writes are transactional;
  - the client keeps the draft and retries with jittered exponential backoff, so there is no retry storm and no
    data loss.
- **Committed data:** bodies, extensions and parts follow the message's retention and deletion.
- **Remaining risk, accepted by the owner:** with no caps, members who may write can fill the server's shared
  disk. The effect is `storage_unavailable` for every writer of that server until space is freed (retention,
  deletion, or more disk). Reads keep working.

## 8. Sealed content: stages S1 and S2

Sealed content is read only by devices that hold a key: conversation readers' devices for private replies, the
owner's devices for owner-stream entries (receipts and personal bot descriptions included). The server cannot
see inside, so it cannot degrade an over-cap item. The plan below has the same three parts as the unsealed
stages: writers exceed an old cap only inside a key whose every holder declared the ability; a marker outside
the seal lets the server withhold from anyone else; and devices that cannot read get today's "unreadable" or
"update required" view, never a broken page. Confidentiality is unchanged. Keys are still sealed only to
enrolled, proof-checked devices, and the new records carry only feature names and digests, never content.

Facts this rests on:
- A `KeyRecord` is decoded strictly (`spaces-seal/src/lib.rs:254-307`, `finish()`), and its header is the HPKE
  `info` (`:203-221`). A new field would break every old device, so the shape stays v1 and the binding goes in a
  separate signed record.
- An old device already shows a reply as **unreadable**, not as an error, when it holds no key for that reply's
  epoch (`spaces-client/src/private.rs:543-547`, `:588-592`). It still checks each entry's outer
  `Message::verify` (`:577`), so the outer message must stay ≤ 16 KiB.
- Sealed plaintexts are strict: the payload uses `finish()` (`private.rs:141-160`), and owner-entry JSON uses
  `deny_unknown_fields` (`groups/personal.rs:265`, `groups/receipt_log.rs:66`, `:86`). An unknown kind or version
  fails the whole read (`receipt_log.rs:325-327`). Over-cap content therefore never goes where an old device
  decrypts it.
- The server knows each connection's device key (`exchange.rs:1162`, `m.author != self.key`) and each enrolled
  device's seal key (`DeviceKeys`, `spaces-core/src/wire/private.rs:618-662`).

### 8.1 Records and frames (S1, feature and device ability `sealed-unbounded-v1`)

- **Device abilities declaration**, signed by the device key, beside the enrollment proof (`private.rs:520-557`):
  `mousse.spaces.private.abilities.v1` {1 domain, 2 group, 3 member, 4 device, 5 seal, 6 abilities (sorted
  names), 7 counter}. `counter` increases with every declaration that device signs.
  - It is sent with a new `private.abilities` command. The server stores it **unchanged**: it cannot edit a
    device-signed record, and does not try.
  - The server accepts a declaration only if its counter is higher than the last one it accepted for that device.
    A replayed older declaration is refused, so it can never restore withdrawn abilities.
  - **Effective abilities** are server state, kept separately: the latest declaration's names, minus any name
    withdrawn since. A name is withdrawn when the device connects without declaring it in `hello`. It is restored
    only by a new declaration with a higher counter, which the device signs when it next connects declaring it.
  - `private.devices` returns each device's declaration and effective set (`DeviceKey` fields 5 and 6), only to
    `sealed-unbounded-v1` connections (old decoders `finish()` each item, `:653`).
  - A writer seals into a required set only when both the declaration and the effective set contain it. The
    server can lie about the effective set, but only toward legacy (safe) or toward sealing a device it already
    holds a proof for (availability, not confidentiality).
- **Epoch abilities record**, signed by the key record's author: `mousse.spaces.private.epoch.v1` {1 domain,
  2 group, 3 conversation, 4 epoch, 5 SHA-256 of the `KeyRecord`, 6 abilities, 7 SHA-256 of the sorted sealed-to
  device keys}. It is sent with `private.rekey` / `private.start` as a new optional field and stored beside the
  key record. It is returned only to declared connections. This record is the **epoch binding**, and the server's
  copy is the **marker outside the seal**: an epoch either is capable or is not. There is no per-reply marker, so
  no single reply reveals that it is large or has many mentions.
- **Owner entries**: an owner-stream entry is its own one-entry epoch (a fresh key sealed to the owner's devices,
  `spaces-core/src/wire/owner.rs:16-20`). `owner.append` gets a new optional **field 7** carrying the same
  epoch abilities record. Field 6 is already the approval-effect flag (`wire/owner.rs:232-253`). The server
  stores it as the entry's marker.
- **Required ability set.** The `abilities` of an epoch or entry record is the full set its content needs:
  `{sealed-unbounded-v1}` for S1 content, `{sealed-unbounded-v1, sealed-long-v1}` for S2 content. Every
  comparison below is "the device's abilities ⊇ the required set". It is never one feature name alone. An S1
  device declares `sealed-unbounded-v1` but refuses S2 payload field 4 (`spaces-client/src/private.rs:149-155`,
  `finish()`), so it must never be sealed into an epoch that requires `sealed-long-v1`.
- **Device lists and key records at any size.**
  - Today `private.devices` and `private.open` each answer in one frame (`mousse-spaces/src/private.rs:305-330`),
    and key records are never cut (`:265-273`).
  - From W, `private.devices` pages by (member, device) cursor. Each page carries a `devices_version` that moves
    on every enrollment, removal or abilities change. A client pages with one version; if it moves mid-paging, the
    next page answers `stale_revision` and the client restarts. That gives a consistent snapshot for sealing.
  - A key record too large for the frame (sealed to thousands of devices) is uploaded with `part` and returned in
    `private.open` as a typed reference (kind 4, section 7.2) instead of inline.
  - **Epoch keys page too.** Three client calls read every key record of a conversation with an empty
    `private_read(id, MAX - 1)`, which returns no entries:
    - `private_epoch_keys` (`spaces-client/src/private.rs:554-565`);
    - `private_check_sealed` (`:330-339`, run before every send under an epoch);
    - `private_epoch_record` (`:369-376`).

    From W, `private.open` carries only the key records of the epochs its entries use. So all three move to a new
    `private.keys` {conversation, after_epoch, or one epoch}. It pages by epoch, with large records by reference,
    and can ask for just the current epoch. Without the move, an empty read would return no keys and sending after
    a rekey would fail.
  - Old readers get today's inline forms, or `update_required` when those cannot fit.

### 8.1a Owner device abilities (built first)

Old desktops refuse an approval card past 4,000 characters or 10 files (the whole approvals list fails), a
personal bot name past 64 characters (the bot stays silent) and an about past 2,000 UTF-16 units (the rights
sheet fails). The readers are the owner's own devices, and the Rust readers on every pin already take larger
values. So the gate is per owner, in the owner stream, ahead of the server-stored declarations of 8.1:

- **Record.** Each device appends `{kind: "device.abilities", version: 1, seal, abilities}` to the owner
  stream `devices.abilities`, sealed like every owner entry. `seal` must be the key that signed the entry's
  key record, so no device speaks for another. `abilities` is sorted, known names only:
  `approvals-uncapped` (approval cards) and `bot-text-uncapped` (personal bot name, about and skills).
- **Who announces.** The desktop declares the abilities in `hello` (`abilities`, version 2) once its readers
  take larger values; the helper announces the known ones and names them in its reply. A desktop that
  declares nothing writes nothing. A device writes on a Group's first verified watch in each process, and
  only when its latest record says something else or was sealed to other devices than the ones enrolled now.
- **Host API.** A stdio host declares with `groups.abilities {"abilities":[...]}` (version 2), which returns
  `{"abilities":[...]}`, the known names it took. `hello`'s `abilities` field does the same and keeps working. Older
  clients refuse unknown fields, so a host sends a plain `hello` first and uses the op only when `groups.abilities`
  is in the reply's capabilities. `groups.uncapped` there means the watch's `uncapped` opt-in is understood. A library
  host (Android) calls `Profile::declare_abilities(&[String]) -> Vec<String>` with the same effect. The declaration
  belongs to that profile, is kept in memory only, and applies at each Group's next watch. Declaring an empty list
  withdraws at the next watch. A profile that never declared writes nothing.
- **Host-visible gate.** A `groups.watch` that asks with `uncapped: true` gets
  `uncapped: {approvals: bool, botText: bool}` on every reply: whether every device enrolled now announced
  `approvals-uncapped` and `bot-text-uncapped`. When the values changed since the Group's last opted-in watch, it
  also gets a `groups.changed` with reason `uncapped` carrying the new `uncapped` on that watch's own stream. The
  value is read when the watch opens or reopens. While a flag is true, a host may drop its own copy of those caps;
  the writer still decides. Without the opt-in the reply and events keep their shape, because `limits` readers check
  key by key.
- **Reading.** A device's latest entry is what it says now: a newer record with fewer abilities withdraws
  them, and a newer one this device cannot open hides the older one.
- **The gate.** A writer passes an owner-side cap only when every device enrolled now (`private.devices`
  lists unrevoked devices) has a latest record listing the ability. Each of these counts as not announcing:
  no record, a record this device cannot open (sealed before it enrolled), a record from an earlier seal
  key, or a stream that cannot be read. So a device added without the ability pulls writers back to the old
  caps until it announces, and revoking it restores them.
- **Still bounded.** Entries past one `send` frame or one `ENTRY` stay `limit`. An approval card that cannot
  go out closes at "too long".
- **Known gap.** A device rolled back to a build that never writes records keeps its last record. 8.1's
  server-held counters close that gap; until then a desktop never declares an ability its readers would
  lose on rollback within the same install.

### 8.2 Rules

- **Writing.** A writer puts over-cap content inside a key only when that key has an epoch abilities record
  listing the ability, and every sealed-to device has a verified abilities record listing it. Examples: 33+
  mentions in a private payload, a receipt with 257+ readers or 4+ bot IDs.
- **Recheck at commit**, in the same store transaction as the write:
  - `private.rekey` / `private.start` / `owner.append` with an epoch record are refused unless field 5 matches
    the key record and field 7 matches its sealed list;
  - every sealed-to device's *effective* abilities (and its declaration) must contain the record's whole required
    set;
  - the sealed list must cover every currently enrolled device of every reader, minus devices the conversation's
    recovery policy excludes (8.3).
  - `private.send` into a capable epoch is refused with the existing `readers_changed` if any of that has changed
    since (a reader or device added or removed, or a device downgraded). The client already rekeys on
    `readers_changed`.
- **Serving a connection that lacks any ability in an epoch's required set** (old, S1-only, or downgraded):
  - a device that is not sealed to that epoch gets the entries as today and shows them as unreadable;
  - a device that is sealed to it (a downgrade, S2→S1 or S1→legacy) gets `update_required` for that page;
  - owner-stream pages with a marked entry get `update_required` on the first page (the stream is a hash chain
    and cannot skip, `owner.rs:130-147`).
- **Reading on a capable device.** Over-cap content found in an epoch without the ability is shown as one
  unreadable reply, not a failed page. It is either a writer bug or a forgery.

### 8.3 Recovery

- **Advance the epoch atomically when its ability set breaks.** Today a client reuses the current epoch's key
  when it has one (`mousse-spaces-client/src/groups/private.rs:1309-1318`), and the store treats a second record
  for the same epoch as a conflict (`spaces-store/src/private.rs:1110-1123`). So "refuse and rekey" alone would
  loop on the same epoch. Instead, in the same transaction that changes any device's effective abilities, the
  server calls the existing `advance` (as `private_add` does) for every conversation whose current epoch's
  required set is no longer covered by its sealed-to devices' effective abilities. The triggers are: a newer
  declaration with fewer names, a device that connects without declaring them (withdrawal), and enrollment of a
  device without them.
  Senders then see a new epoch with no record, so the first sender stores one. A concurrent sender that loses the
  race gets the conflict, re-reads the stored record and uses it (`current_key` finds it), with no loop.
- **Downgraded device** (S2→S1, or S1→legacy): the server withdraws the missing names from that device's
  effective abilities (the signed declaration stays as it was), advances the affected epochs as above, and sends the existing `private` live event. Pages of earlier
  capable epochs sealed to that device get `update_required` ("update to read"). The next epoch follows the
  policy below. Nothing is lost.
- **Offline device**: nothing changes. It holds the epoch keys and catches up through legacy and capable epochs.
  If it returns on an old build, it is a downgraded device.
- **Newly enrolled device**: same as today for epochs sealed before it enrolled (unreadable). If it lacks the
  current epoch's required set, its enrollment advances the epoch (above). The next epoch is capable if it
  declared the abilities, and otherwise follows the policy.
- **Policy per conversation** (owner decision 7):
  - **rekey to legacy** (recommended default): the new epoch has no abilities record and is sealed to every
    device, and over-cap content is refused locally ("a reader's device must update");
  - **exclude until updated**: the capable epoch is sealed only to capable devices, and old devices show the
    new replies as unreadable, an existing view.
- **Revocation mid-epoch** (a reader or device removed): unchanged. Removal already moves the epoch, and the
  new epoch is evaluated from scratch.

### 8.4 Large sealed items (S2, ability `sealed-long-v1`, after Stage L and S1)

Superseded in part by section 8.7 (#209): sealed bodies and large owner entries reuse Stage L's transport (one
files upload, checked against a signed record), not the chained sealed parts below. The rest of this section
(the outer message stays a verifiable v1 record, the AAD binding, what the server can check) still holds.

- **Private reply over 16 KiB.**
  - The outer v1 message stays ≤ 16 KiB, so old devices still pass `Message::verify`. Its sealed lead-in payload
    gains field 4 `{length, count, head}`, allowed only in epochs whose required set holds `sealed-long-v1`.
  - **Parts are canonical by ciphertext size.** Each sealed part is `nonce (12) || AEAD ciphertext || tag (16)`
    (`spaces-seal/src/lib.rs:431-443`), so it is 28 bytes longer than its plaintext. The plaintext capacity per
    part is `CAP = COMMAND_PART - 28` = 12,260 bytes, so every sealed part fits one `part` upload exactly.
  - **Length and count:** `length` is the plaintext body length (≥ 1) and `count = ceil(length / CAP)`. Every
    part but the last holds exactly `CAP` plaintext bytes (exactly `COMMAND_PART` sealed bytes). The last holds
    `length - (count-1) × CAP` bytes (1..`CAP`). Any other split is refused by readers.
  - Each part is encrypted under the epoch key with its own AAD (group, conversation, message id, epoch, part
    index, count), so a part cannot move to another position or message.
  - `head` is the section 7.3 chain over the sealed part bytes (index and count in every link), committed inside
    the sealed payload.
  - **What the server can and cannot check.** It cannot see `head`, `length` or `count`. So the sender also puts,
    outside the seal, an unsigned upload descriptor {count, sealed length, chain head over the sealed bytes}. The
    server checks the upload against that descriptor (canonical sizes, chain, terminal), stores the links, and
    serves the next-link form. Readers then check the same chain against the `head` inside the seal and the
    plaintext length and count. A server that altered the descriptor produces parts that fail the reader's check:
    integrity is the reader's. The server sees only sizes, which it would see anyway.
  - Upload uses `part` and reading uses object-bound `part.read` (section 7). Access is rechecked as "reader of
    that epoch at that sequence".
  - Identity includes the body record (section 6).
- **Owner entry over 32 KiB.** The entry stays ≤ `ENTRY` as a sealed lead plus field `{length, count, head}`.
  The rest is parts under the entry's own key, with the same `CAP`, descriptor and AAD rules (the stream, entry ID
  and part index in the AAD). A marked entry follows the serving rule above.
- After S2, `ENTRY` and the private payload size are record bounds like the 16 KiB message record, not limits
  on what a person can store.

### 8.5 Each cap

| Cap | Stage | How |
|---|---|---|
| Private reply mentions 32 (`spaces-client/src/private.rs:32`, `:122`, `:155`) | S1 | unbounded payload field 2 in capable epochs |
| Private reply body 16 KiB inside the seal (`PAYLOAD`, `private.rs:35`) | S2 | sealed lead-in plus sealed parts |
| Owner `ENTRY` 32 KiB (`wire/owner.rs:34`) | S2 | sealed lead plus parts; `ENTRY` becomes a record bound |
| Receipt readers 256, bot IDs 3 (`groups/receipt_log.rs:46`, `:127`; `groups/receipts.rs:228`) | S1 | the owner-device gate of 8.1a with a new ability, `receipts-uncapped` (section 8.7): only the owner's own devices read the receipt stream |
| Personal bot `MAX_ABOUT` 2,000 / `MAX_SKILLS` 256 (`groups/personal_io.rs:817-850`) | S1 up to one entry, S2 beyond | see below |
| Request-chain values 32 and steps 8 inside sealed handoffs (`spaces-core/src/wire/requests.rs:157`, `:594`; `groups/handoff.rs:5-10`, `:295-297`) | S1 | A handoff is a sealed private reply, read by the receiving bot's runner. The server-visible checks (`requests.check`: passes, steps, receivers, `spaces-store/src/requests.rs:346`, `:415`) move in W. The sealed `Handoff` / `Return` values and steps move only in epochs whose required set holds `sealed-unbounded-v1`; a larger sealed handoff body needs `sealed-long-v1` (S2). |
| Group bot about / skills 4,096 B / 64 (`groups/roles.rs:382-383`) | R (removal) | not a storage cap. Any non-empty Group bot about or skills is refused right after (`roles.rs:403-411`: "Nothing native keeps a Group bot's about or skills"), so the check is dead and can go. Storing Group bot descriptions at all is a new feature (owner decision 8). |

**Personal bot descriptions** need no device gating, because the legacy entry stays readable by everyone:
- **Legacy entry.** The `Admission` entry (`groups/personal.rs:265-272`, strict) keeps `about` within 2,000
  UTF-16 units and `skills` within 256. When the full description is longer, `about` is cut at a character
  boundary and ends with a fixed marker line: "… The full description has N more characters and M more skills.
  Update Mousse to see all of it." So an old device never shows a cut description as complete. Skills beyond
  256 are counted in that line.
- **Full description.** It goes in a separate named stream, `personal.profile.v1`, which old devices never open
  (`owner::named_stream`). Its entry is {admission entry hash, about, skills}, written after the admission entry.
  A Stage S1 reader shows the full version when the profile entry names the current admission entry's hash, and
  the legacy one otherwise. S2 parts remove the 32 KiB bound on that entry.
- **Editing without a partial-commit hole.** Today the save is a record step and then a publish step
  (`groups/personal_io.rs:873-900`), and a two-stream edit adds a second append.
  - First, the client persists the whole intended edit (both plaintexts and both intents; the profile intent is
    derived from the admission intent) in the profile's local journal.
  - Then it appends the admission entry, appends the profile entry, and publishes. Each step is idempotent by its
    intent, so an exact retry replays.
  - On restart, or after `uncertain`, it resumes from the journal at the first step not yet confirmed, and
    removes the journal entry only after the publish.
  - A reader in between sees the new admission's marked legacy text, never a wrong full description, because a
    profile entry counts only when it names the current admission hash. A reader that sees a profile entry for an
    older admission ignores it.

### 8.7 Building S1 and S2 on Stage L and 8.1a (#209)

What still carries a sealed count or length cap on `main`, and how each goes:

| Cap (code) | Readers | Gate | Stage |
|---|---|---|---|
| Receipt readers 256, bot IDs 3 (`groups/receipt_log.rs:46`, `groups/receipts.rs:228`) | the owner's devices | 8.1a ability `receipts-uncapped` | S1 |
| Owner `ENTRY` 32 KiB (`wire/owner.rs:34`): long receipts, personal bot profile entries | the owner's devices | 8.1a ability `sealed-long-v1` | S2 |
| Private reply mentions 32 (`spaces-client/src/private.rs:32`) | every reader's devices | 8.1 declarations and epoch record, `sealed-unbounded-v1` | S1 |
| Sealed handoff values 32, steps 8 (`wire/requests.rs:35-37`) | the receiving bot's runner | as private replies, `sealed-unbounded-v1` | S1 |
| Private reply body, about 12 KiB inside the seal (`PAYLOAD`, `private.rs:35`) | every reader's devices | 8.1, `sealed-long-v1` | S2 |
| Private readers 1,024 and devices 16,384 in one listing (`wire/private.rs:20-22`) | every member listing them | paging (8.1, `private.devices`), not a device gate | W |

Approval cards, personal bot name, about and skills already pass their old caps under 8.1a.

- **Owner-side items need no server change.** Their readers are the owner's own devices, which 8.1a already
  gates, and the server only ever sees sealed entries. `receipts-uncapped` joins the known abilities, and a
  receipt past 256 readers or 3 bot IDs is written only while every enrolled owner device announced it. No
  format floor: no stored format changes.
- **Private conversations need 8.1 as designed.** Their readers are other members' devices, so a per-owner
  record cannot speak for them. The device declarations (`private.abilities`, server-held counters and
  withdrawal), the epoch abilities record and the recheck at commit of 8.1-8.3 come first, with their tests in
  8.6. Until they ship, private writers keep today's caps.
- **Sealed bodies reuse Stage L (S2), sealed end to end.**
  - The body's plaintext, padded with zeros to a multiple of 4 KiB, is sealed in one AEAD under the epoch key
    (private replies) or the entry key (owner entries). The AAD is the group, conversation or stream, message
    or entry ID, and epoch. The sealed bytes go up as one files upload (`file.begin` / `file.part`), under
    `read_bound`.
  - The lead-in is an ordinary sealed reply or entry within today's bounds. Inside the seal it carries the
    body's plaintext length and SHA-256, so a reader checks the opened body against what the author sealed.
  - Outside the seal, a signed record `mousse-spaces-private-body-v1` {group, conversation, message ID, lead-in
    digest, author, sealed length, SHA-256 of the sealed bytes} names the upload, as Stage L's body record does.
    The server checks the upload against it at commit and serves the bytes with an access-checked read. It sees
    only the sealed size, rounded up to 4 KiB, as it sees a short reply's sealed size today; no plaintext, no
    plaintext digest, and nothing a non-member can read.
  - **Transport feature:** none new. A server that echoes `parts-v1` with `files-v1` takes sealed bodies too,
    since the checks are Stage L's without the lead-in comparison (the server cannot read the lead-in).
  - **Device ability:** `sealed-long-v1`, under 8.1 for private replies and 8.1a for owner entries. A writer
    seals a body only into an epoch or entry whose readers all declared it; otherwise it refuses locally and
    keeps the draft.
  - **Old readers:** a device without the ability is never sealed into such an epoch (8.2), so it reads lead-ins
    only as today. A downgraded device gets `update_required` for that page, never a corrupted one.
- **Format floors** take the next value when each ships (W 1, files 2, L 3): the first of 8.1's stored records
  (an abilities declaration or an epoch abilities record) raises the floor to 4; sealed bodies, if they ship
  later, raise it to the next value then. Owner-side gates raise none.
- **Permissions stay as they are.** Every new read is checked as the matching read is today: a private body
  as `private.open` for that epoch and sequence, an owner body as `owner.load` by the owner.
- **Build order.** `receipts-uncapped`; then 8.1 (declarations, epoch records, recheck, recovery); then private
  mentions and handoffs (S1); then sealed bodies for owner entries and private replies (S2).

### 8.6 Tests (focused first)

- **Old-device fixtures**: frozen copies of today's `KeyRecord::decode`, `unpayload`, receipt `valid`, and the
  `Admission` serde type read an S1/S2 server's replies for an undeclared device: unreadable, `update_required`,
  or the marked legacy description, never a failed page.
- **Bursts**: 33 and 320 mentions; 257 and 2,570 receipt readers; 4 and 40 bot IDs; 2,001 and 20,000
  characters and 257 and 2,560 skills; 16 KiB + 1 and 1 MiB sealed bodies; 32 KiB + 1 and 1 MiB owner entries.
- **Recheck at commit**: a device enrolls, downgrades or is removed between rekey and send → `readers_changed`;
  an epoch record whose digests do not match → refused; an outsider or non-reader asking `part.read` → denied.
- **Revocation mid-epoch**: removing a reader during a capable epoch moves the epoch; the removed device reads
  nothing after it.
- **Ability downgrades**: S2→S1→legacy on one device. Each step advances every affected epoch atomically. The
  device gets `update_required` only for epochs it can no longer read and is never sealed into one whose required
  set it lacks. Two concurrent senders after the advance store one record between them and both send, with no
  loop.
- **Ability declarations**: a replayed older declaration is refused and cannot restore a withdrawn name; a
  withdrawal followed by a new declaration with a higher counter restores it; the stored signed declaration is
  byte-identical after withdrawal.
- **Sealed part boundaries**: plaintext lengths 1, `CAP`-1, `CAP`, `CAP`+1, 2×`CAP` and 1 MiB: every non-final
  sealed part is exactly `COMMAND_PART` bytes; a sealed part of `COMMAND_PART`+1 bytes, a short non-final part, a
  wrong count or a moved part (AAD mismatch) is refused; a descriptor that disagrees with the sealed `head` fails
  on the reader.
- **Epoch keys**: a conversation with 1,000 epochs pages its key records to the end, with large records by
  reference.
- **Device paging**: 16,385 and 163,840 devices page to the end; an enrollment mid-paging gives `stale_revision`
  and a clean restart; a key record over the frame round-trips by reference.
- **Profile edit interrupted** after each step (journal written, admission appended, profile appended): restart
  resumes and finishes with one admission, one profile and one publish.
- **Sealed handoffs**: 33 and 320 values, 9 and 80 steps in capable epochs; an old receiving bot in a legacy
  epoch never gets one.
- **Rekey**: an old device enrolls → the next send rekeys to legacy (default policy) and over-cap content is
  refused locally; with the exclude policy, the old device sees the new replies as unreadable.
- **Downgrade and offline**: a downgraded device holding a capable key gets `update_required` and its abilities
  are dropped; an offline device catches up through legacy and capable epochs.
- **Integrity**: a swapped, missing, reordered or truncated sealed part fails at that part; parts never decrypt
  under another message's or part index's AAD.

## 9. Order, peers and tests

### 9.1 Order

1. **PR 1 (narrow)**: R0 for `send` (legacy annotation admission, tests prove 33 and 320 mentions are still
   refused by the server), plus a relaxed `Meta::verify` and `Frame::decode` for history and live on clients. It
   is proven end to end with old-decoder fixtures. No server behaviour change.
2. R0 for the other accept paths, then the other Stage R decoders, one concern per PR.
3. Desktop and Android pin bumps to the Stage R client (no UI change).
4. Server Stage W (store caps, degrade paths, paging, parts, format floor, echo). Plus deploys it to its
   nodes (no deployment here).
5. Writers: client crates lift caps on echoing connections; apps lift composer caps in the same pin bump.
6. Stage L.
7. Stage S1 (sealed counts: private mentions, receipts, personal bot descriptions within one entry), after W.
8. Stage S2 (large sealed items), after L and S1.

Each of L, S1 and S2 needs its own approval.

### 9.2 What each peer does

| Peer | R0 + R | W | L |
|---|---|---|---|
| Rust server | legacy admission everywhere | flags, degrade, paging, parts, mark, echo | body record, identity, chain checks |
| Rust client crates | relaxed decoders, new-shape decoders, declare | writer caps lifted per sending connection | body upload, chained reads, outbox by reference |
| Desktop | pin bump | pin bump, composer caps lifted by the app signal (9.3) | pin bump, lead-in then rest; S1/S2: pin bump, description marker, unreadable/update views it already has |
| Android | pin bump (Kotlin passes bytes) | as desktop | as desktop |
| Plus | nothing | deploy to nodes; pass format unchanged | deploy |

### 9.3 The app signal and the bridge

- **Capabilities: one name, `groups.limits`.** The bundled `mousse-spaces-client` adds a single name,
  `groups.limits`, to the public `mousse_spaces_client::CAPABILITIES` array (`mousse-spaces-client/src/lib.rs:339`,
  beside `groups.reply.parts`).
  - It means the client reports the per-Group watch field `limits: {unbounded, longBody}` and supports both send
    paths: over-old-cap items (W) and long bodies (L).
  - Which path a Group may use is decided per Group by the watch flags, from what that Group's server echoed.
  - Before Stage L ships, the client may list `groups.limits` while always reporting `longBody: false`. No second
    name is ever added for L.
  - The desktop reads the array from the stdio hello. Android has no stdio hello and reads the array directly, so
    the name must be in the array itself.
- **No capability-name count limit.** Desktops before mousse 8203424e refused a bundled client whose
  `CAPABILITIES` had more than 128 names; current desktops have no cap (the stdio frame and parts bound the list),
  and Android checks only that a name is in the list. Older desktops bundle their own client, so they never see a
  newer, longer list. The client therefore checks only each name's format and uniqueness, not the count.
- **Capability-name format.** Every desktop, old or new, refuses the whole hello unless each client capability
  matches `^groups(\.[a-z][a-z0-9_]*)+$`, is at most 64 characters and is unique. So client capabilities never
  contain hyphens (`groups.limits`, never `groups.long-body`). Server `hello` feature names (`unbounded-v1`,
  `long-body-v1`, ...) are a separate namespace and are not affected.
- **Per-Group signal, opt-in.** A `groups.watch` that asks with `limits: true` (like `mentions` and `readSync`) gets
  `limits: {unbounded, longBody}` from that watch's own connection on every reply (first open, restarts and reopens),
  and, when the values changed since the Group's last opted-in watch, a `groups.changed` with reason `capabilities`
  carrying the new `limits`. The event comes on that watch's own event stream, so hosts that read only watch events
  see it without watching again. Each flag is `false` when that connection got no
  echo, including after a server downgrade. Apps drop the signal when the watch ends. A watch that does not ask gets
  the reply shape from before this plan and no `capabilities` event: strict readers check watch replies and events
  key by key, and an unknown key or reason ends their session (desktop, mousse-agent/mousse#4414).
- **Authority.** The signal is a UI hint only. The send-time check on the sending connection decides (section 3),
  and the app treats a refusal as final for that draft.
- **Mentions to the app (Stage W client contract).** The bundled client gives the app ONE `mentions` array per
  message: the v1 annotation's mentions together with the `mousse-spaces-message-mentions-v1` extension's,
  deduplicated, in a stable order. It applies to history rows (field 5), live events (field 7) and bot `mentions` rows
  (field 8) alike, so the app never merges or sees the split.
- **Idempotent retry.** The outbox keeps the signed annotation and extension bytes from the first attempt. A retry
  with the same client message ID resends those exact bytes, so the message identity and receipt match and the
  server commits once. A bot is invoked once per message, however many records name it.
- **Test the app can rely on.** A client stdio test sends 40 mentions of distinct bots, retries the send after a
  dropped reply, and asserts that each bot is notified exactly once and that every reader's merged array has all 40,
  over both history and live delivery. The desktop and Android sending switch for more than 32 mentions stays off
  until this test passes.
- **Bridge bounds.**
  - `groups.open` answers `limit` when a continuation is more than one page behind, or when one message's JSON
    exceeds the 256 KiB stdio frame (`groups.rs:496-498`, `:521-538`). In Stage W it returns the pages it has
    with a cursor, and sends large replies through `groups.reply.parts`.
  - Bodies are read with a paged op over `part.read`.
  - Desktop's `SPACES_MAX_BODY` 16 KiB (`src/mms/groups/hosted/engineTransport.ts:7` in the desktop repo) bounds
    only Plus control calls, never Group traffic, so it needs no change.
  - The 64 MiB input bound (`lib.rs:25`, `main.rs:68`; refused at `lib.rs:505`, `:520`) stays as a memory guard
    on one JSON operation. Every input that can grow without bound gets a streamed op and a durable reference:
    `groups.draft.begin` / `groups.draft.part` / `groups.draft.commit`. They write a field (mentions first in W,
    then role and right members, private readers, bodies in L) into a draft file in the profile's outbox
    directory, and the ordinary op names that draft by ID.
  - The outbox record (`RECORD` 19,000 B, `spaces-client/src/lib.rs:898`, read at `:942-955`) keeps the signed
    lead-in and v1 annotation inline. It holds the extension, body and other large signed records by reference
    {kind, digest, length} to files beside it. A retry resends the referenced bytes exactly (same identity).

### 9.4 Tests

Run focused tests first; reuse `spaces-store/tests/old_client.rs` (frozen old checks) and
`mousse-spaces-client/tests/stdio.rs`.

- **R0**: every accept path at old cap + 1 and 10× old cap is still refused with today's code. Outsiders and
  members without the right are still refused.
- **R**: decoders accept old cap + 1 and 10× old cap (33/320 mentions; 4,097/40,960 owner entries across pages;
  9/80 steps and receivers; 257/2,560 roster IDs). Malformed input is still refused (unsorted IDs, wrong digest,
  broken chain link, a frame over `FRAME`). A short history page is refused on an undeclared connection.
- **W**: bursts at old cap + 1 and 10× for each removed cap. For each, an undeclared connection reads it through
  the frozen old decoder and gets the legacy form or `update_required`, never a reply the old decoder refuses.
  Authorship survives (bot replies with 40 mentions keep their bot ID for old readers). Also covered:
  - a permission change between pages stops the next page and the next `part.read`;
  - a stale cursor after retention gets the floor;
  - an interrupted upload is gone after reconnect, idle expiry or restart;
  - a full disk returns `storage_unavailable` and commits nothing.
- **App capability**: the `CAPABILITIES` array gains exactly one name, `groups.limits`, and holds no
  `groups.unbounded` or `groups.long-body`; every name is unique and well formed (a unit test asserts it). Every `groups.watch` reply has `limits` with both flags. Against a W-only server, `unbounded` is true
  and `longBody` false. Against an old server, both are false, and an over-cap send is refused locally.
- **Hello budget**: with all 18 names compiled in, the client sends exactly 16 (today's 10 plus the first 6 in
  priority order) to an old-server fixture on every connection, and the fixture accepts it. A server that echoes
  `hello-names-v1` gets 16 and then all 18 through the single immediate reconnect, on every connection. A rollback
  between the two keeps 16 with no third `hello`. A name echoed but not sent stays off. A future 19th name still
  sends 16 to the old fixture.
- **Reserved files slot**: identity with no files equals the identity with `0x00` in the fifth slot; a `send`
  carrying a files record before `files-v1` is `invalid_request`.
- **Mixed versions**: new client with an old-server fixture (refuses locally, keeps its socket and draft); old
  client with a new server (fixtures below); reconnect from an echoing to a non-echoing server between compose
  and send.
- **Rollback pairs**: for every pair (file at floor k, build that reads floor j), the build opens the file only
  when j ≥ k; a pre-plan build refuses every floored file. Rights and limits initialisation keep the floor (open a
  floored file, add a role, reinitialise limits, check the floor is unchanged).
- **Historical retries across upgrade and retention**: a message written before W, retried exactly after W
  while live, returns its original receipt; the same for a bot's reply receipt, live and purged. A retry that adds
  an extension to such a message is `id_conflict`. A W extended message purged and then retried exactly returns
  its receipt, and with a changed extension it is `id_conflict`.
- **Purged annotated person messages (today's behaviour, kept)**, as a separate test: after retention purges an
  annotated message, an exact retry without the annotation returns the original receipt; a byte-identical retry
  with the annotation is `id_conflict`, on both the pre-W and the W build.
- **Publication receipts**: a 4,097- and a 40,960-reader publication. `approval.publish` and `approval.lookup`
  both return a reference that reads back in parts to a receipt verifying against the keeper's key. A
  non-owner's read of the reference is refused. An undeclared connection gets the inline form or
  `update_required`.
- **Send after rekey**: a reader is added (epoch moves), a new record is stored, and the next send passes
  `private_check_sealed` through `private.keys` and commits. The same happens with 1,000 earlier epochs.
- **Rollback after ordinary W writes**: a file with only ordinary W messages (no extended ones) has no raised floor.
  It opens on the pre-W build, which serves those messages and resolves their exact retries; its retention still
  runs (positional copy into `purged_messages`). After the first extended message the floor is W and the pre-W
  build refuses the file.
- **Publications**: 4,097 and 40,960 readers go up by parts and decode from the upload.
- **Retry identity (from W)**: a resend after reconnect with the same records commits once. A resend that adds,
  drops or changes the extension (or, in L, the body) is `id_conflict`, including after retention purged the
  original, and for a bot's reply receipt. Two extensions in one `send`, or a mention in both records, is
  `invalid_request`.
- **Parts**: a non-canonical split, a wrong index or count in a link, a missing terminal or a length mismatch is
  refused; deletion or loss of access between two `part.read` calls stops the next one; an owner-entry or
  key-record reference is refused for a non-owner or non-reader.
- **Resources**: a stalled upload is dropped at its deadline; a cancelled or crashed upload leaves no spool file;
  a full disk returns `storage_unavailable` to the uploader, keeps committed data intact, and the client backs off
  with jitter; two concurrent large uploads both progress.
- **L**: a 16 KiB + 1 and a 1 MiB body round trip. A swapped, missing, reordered or truncated part fails at that
  part. Old and `unbounded-v1`-only decoders read the lead-in row.
- **Old-decoder fixtures in CI**: encoded replies of a Stage W server for an undeclared connection (history page,
  live event, `mentions` page, owner page, roster page), decoded with the frozen old decoders.

- **Private conversations (Stage S1).** The key record reply for a private conversation carries
  `limits: {unbounded}` for that conversation's current epoch, true only when every current reader's devices
  declared the ability (section 8). Apps keep the private caps until it is true, and re-read it on every epoch change.

## 10. Limits that stay, and why

| Limit | Why it stays |
|---|---|
| `FRAME` 256 KiB, server inbound `MESSAGE + 2048`, `CONTROL` 16 KiB, `COMMAND_PART` 12 KiB, stdio 256 KiB frame | Transport bounds: one WebSocket or stdio message must be bounded to read safely; anything larger goes in parts |
| One signed message record ≤ 16.5 KiB; publication reply ≤ `MESSAGE` × 2 (`approvals.rs:130`) | Record bounds that every old reader verifies; longer text uses the body record (Option A) |
| Bridge input 64 MiB (`lib.rs:25`) | Memory guard on one JSON operation; long bodies stream around it |
| History 12 rows, owner `PAGE` 64, `channel.list`/roster/bot/receipt pages | Page sizes with cursors |
| `PURPOSE_MAX`, `ENVELOPE_MAX`, pass lifetime and skew | Auth bounds on a pass signed by the issuer |
| `answer::MAX` 1,024 B | Fixed fields of one signed envelope |
| `MAX_ABILITY` 32 B, `BOT_LOOK_MAX` 64 B, `MAX_LABEL_BYTES` 4,096 B | Identifier formats |
| Locator `MAX_INPUT` 4,096 B | Input format, not protocol |
| `hello` field 2 `[1]`, Frame field 1 = 1, `mousse.spaces.v1` | Version markers; behaviour changes go through feature names |
| Creator pairing `MAX_ATTEMPTS` 5 | Anti-guessing bound on a short secret |
| `ENTRY` 32 KiB and the sealed payload size, after S2 | Record bounds: larger content goes in sealed parts (section 8) |

## 11. Adjacent defects (not fixed here)

1. Non-store errors are reported as `access_denied` (`dispatch.rs:633`, `:759`), including the boxed bare
   `spaces_core::Error::Limit` at `dispatch.rs:1242`, `:1255`.
2. Every server error closes the session (`dispatch.rs:764-766`).
3. History always sends the annotation and never checks its size (`mousse-spaces/src/bot.rs:206-208`).
4. `MAX_ENTRIES` is defined twice (`mousse-spaces-client/src/groups/requests.rs:46`).
5. The live-socket close map has no `reset_required` arm for replies (`spaces-client/src/transport.rs:815-830`).
6. `MAX_RECEIVERS` is checked against the Group's current receivers (`spaces-store/src/requests.rs:415`).
7. `private_add` (`spaces-store/src/private.rs:1039`) has no reader cap, so `private.list` can stop decoding for
   every reader.
8. The local receipt signer (`mousse-spaces/src/local.rs:82`) can sign more readers than its own `open` accepts.
9. A full-size role list (64 × 1,024) cannot fit one frame (`dispatch.rs:1241`).
10. Personal and Group bots have different about/skills limits.
