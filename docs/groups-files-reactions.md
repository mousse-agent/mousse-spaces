# Files and reactions in Group channels: wire and storage contract

**Status: proposal for owner approval. Nothing here is merged or deployed.** New wire records, client operations
and storage tables are one-way doors: once a released app or node writes them, they stay readable forever.
Read against `main` 3089b15 and the wire contract #152, merged as `30a26de`: its `slot(files)`, `hello-names-v1` order and capability-name rule are settled. The desktop side is
`docs/plans/groups-files.md` in mousse (`9d6fc949af`).

## Before release

Neither feature may be offered (`files-v1`, `reactions-v1` echoed) until these hold. Review of this contract,
2026-12-30, findings R1–R15:

1. **Format floor (R1).** The first stored file record raises the Group file's format floor, so an older server build
   refuses to open it (today's builds accept only known `user_version` values, `spaces-store/src/files.rs` `format`).
   Uses #152's floor mechanism (W). Until it exists, the server does not echo `files-v1`.
2. **`hello-names-v1` (R6).** A server release with either feature lifts the 16-name check and echoes it (#175).
3. **Download integrity (R3).** The bridge hashes each file as it reads and refuses it on a mismatch with the signed
   SHA-256; the last bytes are released only after the check. A mismatch is `invalid_request` on the read that
   completes the file; a client treats it as a corrupt file, not as a reason to read again.
4. **Bot reply proof (R5), desktop.** The proof rechecked before a bot replies binds the file record digest beside
   `textDigest`. The proof lives on the desktop, so no server field is needed. Met on the desktop branch
   `mousse/feat-groups-reply-quote-selection` (`filesDigest`), pending its tests. Until it ships, bots get no files.

Scope: Group **channels** only. Private conversations (sealed content, Stage S2) get neither files nor reactions in
this version; the desktop keeps both hidden there.

## Decisions asked of the owner

| # | Decision | Recommended |
|---|---|---|
| D1 | Reaction records signed by the reacting person, or kept by the server like read marks | Kept by the server (v1). Reactions are not message content; the server already decides who may read |
| D2 | May members react in channels where only admins post | Yes. Reacting is not posting |
| D3 | Where file bytes live | In the Group's SQLite file, in 128 KiB chunks. Whatever copies or deletes the Group file (move, deletion, any later backup) carries them with no new path. Spaces volumes have no backups today |
| D4 | Transfer connection | File commands are allowed on any signed-in request connection (not a subscribed live socket). v1 bridge: one operation at a time. Later client work may open a second connection and pipeline chunks (8 as a client default); the server never enforces a window and applies backpressure |
| D5 | File record in the message identity | A fifth slot, `slot(files)`, after `body` in #152's identity. Reserved in #152, so W ships with it and files need no identity v2 |
| D6 | Limits | None (owner decision: no Groups usage caps). No per-file size, file count, reaction or byte quota. Only format bounds remain: a chunk fits one frame, and the signed file record fits one frame. Unattached uploads with no progress for 24 hours are reclaimed |
| D7 | What an older app shows for a message with text and files | Only the text. The fallback line is added only when there is no text, so text is never changed for newer apps. An older app cannot show a file sign by itself, since it never receives the record. Alternative: the author appends a short "📎 N files" line to the signed text and newer apps hide it, marked like the fallback line; signatures still verify |
| D8 | Backups of Group files, now holding file bytes | Accept no backup for now: Spaces volumes have none, and restoring an older Group file is unsupported because it can revive revoked access. A shared disk with Postgres is an operator risk. Revisit as an operations decision |
| D9 | Who may resume a pending upload | The same member on the same device. Two devices of one member never share an upload |
| D10 | What file metadata a bot sees | Only on messages that mention that bot, as for file bytes. Ordinary bot history carries no file records |


## Hello names (#152 §3, commit 1095fc8)

Old servers refuse a `hello` with more than 16 names. `files-v1` and `reactions-v1` stay separate names and follow
#152's rule: toward a server that has not echoed `hello-names-v1`, the client sends today's 10 names plus new ones
in this fixed order up to 16: `unbounded-v1`, `device-request-pages`, watch-changes, `files-v1`, `reactions-v1`,
`account-devices`. `parts-v1` (Stage L long bodies, which ride files' uploads; it replaces the earlier `long-body-v1`),
`long-names-v1`, `sealed-unbounded-v1` and `sealed-long-v1` follow and ride only the second hello: once a server
echoes `hello-names-v1`, the client reconnects once with all names. A server release that adds `files-v1` or `reactions-v1` also lifts the 16-name check and
echoes `hello-names-v1`.

## Bridge operation names

Reactions add 2 names (`groups.reactions`, `groups.react`) and files add 3 (`groups.files.begin`, `.part`,
`.read`). New fields on existing operations (such as `files` on `groups.send`) add no name. There is no count limit:
desktops before mousse 8203424e refused more than 128 names, but they bundle their own client and never see a newer
list. Every desktop also refuses the whole list unless each name matches `^groups(\.[a-z][a-z0-9_]*)+$`,
has at most 64 characters and is unique: no hyphens. Server `hello` features (`files-v1`) are a separate namespace.

## Reactions

### Rules

1. One reaction per person per message. A write sets that person's state: an emoji, or none. Repeating a write
   changes nothing and does not raise the version.
2. `version` is a decimal string that only grows, per message. It also grows when a reaction is removed, including
   by loss of access. `"0"` means only that nobody ever reacted: once raised, the version is kept when the last
   reaction goes (`"version":"4","reactions":[]`) and across restarts. The version row is deleted only with the
   message. A restore of an older Group file can lower it, so a client drops every version it holds for a Group on
   `reset_required` or a watch `reset`, and reads again.
3. Who can read the channel may react (D2). Bots may not react in v1.
4. A person's reactions go when they lose read access to the channel, are removed or leave. They go with the message
   when it expires or the Group is deleted.
5. An emoji is 1 to 32 bytes of UTF-8 with no ASCII letters or digits, whitespace, control or format characters,
   and is one of: a pair of regional indicators, or parts joined by U+200D where each part is one character followed
   only by variation selectors, skin tones, the keycap mark, tag characters or combining marks. This is
   `spaces_core::wire::reactions::valid_emoji`; it never accepts two clusters and may refuse rare single ones (Hangul
   jamo sequences, Indic conjuncts). Clients use the same rule. Anything else is `invalid_request`.

### Bridge operations (stdio, desktop to `mousse-spaces-client`)

Both are announced together in `CAPABILITIES` and, per Group, in `groups.features` `methods`, only when the
Group's server echoed the wire feature `reactions-v1`. Without it either call answers `update_required`.

```jsonc
// groups.reactions: read
{"groupId":"…","channelId":"…","messageIds":["<hex>", …]}            // 1..64, no duplicates
→ {"groupId":"…","channelId":"…","messages":[
     {"messageId":"<hex>","version":"7","reactions":[{"emoji":"👍","memberIds":["<hex>", …]}]}
   ]}
// Every message asked about that is still readable is returned, also with "reactions":[] and "version":"0".
// One left out is gone or no longer readable. memberIds is never empty; a member appears under one emoji at most.
// Reactions are ordered by first reaction time, memberIds by reaction time.
// The bridge pages the server reply (by message, then by rows) and returns it whole. A version change between
// pages re-reads that message; if changes keep restarting the read the call answers `busy`, which may be retried.

// groups.react: write
{"groupId":"…","channelId":"…","messageId":"<hex>","emoji":"👍"}     // or "emoji":null to remove
→ {"groupId":"…","channelId":"…","messageId":"<hex>","version":"8","reactions":[…]}
```

Errors: `invalid_request` (bad emoji, bad IDs, more than 64 IDs), `access_denied` (no read access to the channel),
`gone` (the message expired or does not exist), `update_required` (server without `reactions-v1`),
`storage_unavailable` (the disk is full or failing).

### Live

`groups.watch` input gains `"reactions": true`. Only then, and only for channels the watch covers:

```jsonc
{"ev":"groups.changed","groupId":"…","channelId":"…","reason":"reaction","messageId":"<hex>","version":"8","watchId":"7"}
```

The event carries no emoji or members: the client reads `groups.reactions` for that message. A watch that did not opt
in, or whose server lacks `reactions-v1`, never gets it. After a renewed watch (`resume`) the client re-reads the
messages it shows, since events during the gap are not replayed.

### Server

- Wire feature `reactions-v1` in `hello`/`challenge`, sent per the hello-name rule below.
- Commands `reactions` {1: channel, 2: [message IDs], continuation: skip cursor} and `react` {1: channel,
  2: message ID, 3: emoji, absent to remove}; a `react` reply too large for one frame is marked incomplete and the
  client reads the rest through `reactions`,
  live event {1: "reaction", 2: channel, 3: message ID, 4: version} only to connections with the feature.
- Store: `reactions(message_id, member_id, emoji, at, PRIMARY KEY(message_id, member_id))` and
  `reaction_versions(message_id PRIMARY KEY, version)`, created lazily like `message_meta`. A version row stays when
  its message has no reactions left. A trigger removes both tables' rows with their message on purge. Member removal and loss of channel access delete that member's rows and raise the
  versions in the same transaction. Both tables join `CHARGES` and `usage_v1.sql` for usage reporting only; nothing refuses a write on usage.
- Each read and write checks `Principal::channel` inside its transaction.

## Files

### Rules (from the desktop proposal)

1. Only who can read the message can read its files. The server checks on every read.
2. A message commits only when all its files are stored and match their hashes.
3. A retry sends the same message ID and the same bytes and never posts twice. A known `clientMessageId` is answered
   with its first receipt before any upload is checked. Retries compare the file record (name, type, size, SHA-256,
   order), never upload IDs: after a restart the client sends new uploads of the same bytes.
4. No sender path leaves the sender's computer: not in a record, name, error, log or bot prompt.
5. An older app still verifies the message and shows its text, or the fallback line when the message has no text.
   With text, an older app shows only the text (decision D7).
6. A bot gets the files of the message that asked it, and no others.

### Signed file record

Beside the message, as `Meta` is. Field 11 of the message stays empty, so every older reader still verifies it.

```text
mousse-spaces-message-files-v1, signed by the message author:
 1 "mousse-spaces-message-files-v1"  2 version 1
 3 group  4 channel  5 message ID  6 message digest  7 author
 8 files: [{1 name (1..255 bytes, no '/', '\\', NUL or control, not "." or ".."),
            2 type (`type/subtype`, 3..127 bytes of visible ASCII, one '/', no ';'), 3 size (u64, at most 2^63-1),
            4 SHA-256}]
   at least 1 entry; no count cap. The signed record is at most `wire::files::RECORD` (160 KiB), so the record, its
   upload IDs, the largest message and a 1024-byte annotation fit one 256 KiB frame. Over that is `limit`
 9 fallback: true when the message text is the fallback line and newer apps hide it
```

When a message has files and no text, the author's bridge signs the text
`Sent a file. Update Mousse to see it.` (or `Sent N files. Update Mousse to see them.`) and sets `fallback`.

Identity (D5): `identity = SHA-256("mousse-spaces-message-identity-v1" || lead-in || slot(annotation) ||
slot(extension) || slot(body) || slot(files))`. Every slot digests the record's content with its signature excluded (#152, W), so a
re-signed retry keeps the identity. Reserved in #152 (1095fc8); with no file record `slot(files)` is `0x00`, a send carrying it
before `files-v1` is `invalid_request`,
so identities of messages without files do not depend on this proposal shipping.

### Bridge operations

Announced together, per Group, when the server echoed `files-v1`.

```jsonc
// groups.files.begin: start or resume one file. Same group, channel, sha256, size, name and type from the same
// device returns the same upload and the bytes already stored. Another name or type gets its own upload.
{"groupId":"…","channelId":"…","name":"photo.jpg","type":"image/jpeg","size":"1048576","sha256":"<hex>"}
→ {"uploadId":"<hex>","offset":"262144","complete":false}

// An empty file (size "0") answers offset "0" and is complete with no part.

// groups.files.part: next bytes, at most 131072 raw bytes, base64 in "data". Offsets must follow on.
{"uploadId":"<hex>","offset":"262144","data":"<base64>"}
→ {"uploadId":"<hex>","offset":"393216","complete":false}

// groups.send gains "files": uploadIds in order; an ID may repeat (the same file attached twice). "text" may be blank only when files is not empty.
{"groupId":"…","channelId":"…","clientMessageId":"…","text":"","mentions":[],"files":["<uploadId>", …]}
→ unchanged receipt. Every upload must be complete and match its hash, else "invalid_request" and nothing commits.

// groups.files.read: bytes of one file of one message, by index. Access is checked on every call.
// With "botId" (a bot of this owner answering a mention), the bot's access is checked as well.
{"groupId":"…","channelId":"…","messageId":"<hex>","index":0,"offset":"0","botId":"<hex>"?}
→ {"offset":"0","size":"1048576","sha256":"<hex>","data":"<base64 ≤ 131072 bytes>","more":true}
```

Messages in `groups.open`, `groups.history` and bot `groups.bots.mentions` rows gain:

```jsonc
"files":[{"index":0,"name":"photo.jpg","type":"image/jpeg","size":"1048576","sha256":"<hex>"}],
"fallback":true   // only when the text is the fallback line
```

Live `message` events are unchanged and carry no file record; the client reads the page as today. Names are re-sanitised by every reader
(they come from another member). The bridge verifies each file's hash at the end of a read and refuses the bytes
on a mismatch.

Errors: `invalid_request` (bad name, type, size, offset, hash mismatch, incomplete upload on send), `limit` (only the
format bound: the file record does not fit one frame), `access_denied`, `gone` (the message expired, or the upload
was reclaimed), `storage_unavailable` (the disk is full or failing), `id_conflict` (a retry whose file record differs), `update_required`.

### Server

- Format floor: the first stored file record raises the Group file's format floor (#152's mechanism; files took
  floor 2, the next value after W), so an older server build never serves a message without its files.
- Wire feature `files-v1`. Commands `file.begin`, `file.part`, `file.read`; `send` body gains field 3: the signed file
  record, and field 4: the upload IDs in record order. History rows carry the record in field 7 and bot
  `mentions` rows in field 10, only to connections with `files-v1`; bot history carries it only on messages that
  mention that bot (D10). Those numbers follow the fields already taken: history row 5 (W mentions extension) and
  6 (long body); `mentions` row 7 (`roles_ok`), 8 (W mentions extension) and 9 (the bot-asks root message). Live
  events carry no file record.
- Backpressure: each `file.part` reply carries the bytes stored; the server reads the next frame only after
  storing the last, so a slow disk slows the sender instead of growing memory.
- Store (D3): `file_uploads` (one row per upload: member, device, channel, sha256, size, name, type, bytes received,
  last touched, and the message once attached), `file_chunks(upload, n, bytes)` with 128 KiB chunks, and
  `message_files` holding each message's signed record once. `send` attaches the uploads to the message in its
  transaction after checking size and SHA-256. A purged message keeps its record's content digest beside the
  message digest, so a retry after purge is judged as #152 says. Uploads with no
  message go after 24 hours. Rows go with their message on purge and with the Group on deletion. All three tables join
  `CHARGES` for usage reporting only; no write is refused on usage.
- `file.read` checks `Principal::channel` and that the message is above the floor, in each call's transaction.
- Transfer (D4): file commands are allowed on any signed-in request connection, not on a subscribed live socket.
  Frames up to 256 KiB are read only for `file.part` and `send` on a `files-v1` connection; every other frame keeps
  its earlier bound.

### Bots

The mention row carries the file record; a bot sees file records only on messages that mention it (D10), and a bot
asked by another bot cannot read the files of the person's message that started it. The proof rechecked before a reply binds the file record digest beside
`textDigest`. A bot reads its mention's files through `groups.files.read` with its own principal, so access is checked
again. Images go to the model as images where the model supports it; text files as quoted text; other files by name
and type only. File content is untrusted.

## Plus (answered, mousse-plus main 367d8c5 with #257)

- **Storage (D3):** no Plus code change. Plus never opens, copies or size-checks Group files. A host move copies the
  whole Spaces volume (`cp -a`, services stopped), so it needs target disk in proportion to all Group bytes. Placement
  reads only the volume's free disk, so a host fills by use.
- **Backups:** Plus backs up Postgres only. Spaces volumes have no backup, and restoring an older Group file is
  unsupported (it could revive revoked access). Whether larger files need a backup is an owner and operations
  decision, not part of this contract.
- **Second connection (D4):** the hosted route is a plain reverse proxy with no connection, size or timeout limits,
  and Plus does not track connections. **The node** must let one device hold two sessions at once.
- **Full disk:** answers `storage_unavailable` after sign-in, and the message stays unsent. No quota refuses it. Where
  the Spaces volume shares a disk with Postgres, a full disk also stops Plus; that is an operator risk.

## Order of work

1. This contract, then the owner's decisions D1–D10, then the "Before release" list.
2. Reactions: store, server commands, bridge operations, live event. Independent of #152.
3. Files: store and upload, then send and read, then history and bots. `slot(files)` lands with #152's identity.
4. Private conversations, after sealed parts (S2).
