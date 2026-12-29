# Files and reactions in Group channels: wire and storage contract

**Status: proposal for owner approval. Nothing here is merged or deployed.** New wire records, client operations
and storage tables are one-way doors: once a released app or node writes them, they stay readable forever.
Read against `main` 3089b15 and the wire contract #152, merged as `30a26de`: its `slot(files)`, `hello-names-v1` order and capability-name rule are settled. The desktop side is
`docs/plans/groups-files.md` in mousse (`9d6fc949af`).

Scope: Group **channels** only. Private conversations (sealed content, Stage S2) get neither files nor reactions in
this version; the desktop keeps both hidden there.

## Decisions asked of the owner

| # | Decision | Recommended |
|---|---|---|
| D1 | Reaction records signed by the reacting person, or kept by the server like read marks | Kept by the server (v1). Reactions are not message content; the server already decides who may read |
| D2 | May members react in channels where only admins post | Yes. Reacting is not posting |
| D3 | Where file bytes live | In the Group's SQLite file, in 128 KiB chunks. Whatever copies or deletes the Group file (move, deletion, any later backup) carries them with no new path. Spaces volumes have no backups today |
| D4 | Transfer connection | Any connection may carry file operations. The bridge opens a second connection with the same sign-in for files and pipelines chunks; 8 in flight is only the client's default window, never enforced by the server, which applies backpressure instead |
| D5 | File record in the message identity | A fifth slot, `slot(files)`, after `body` in #152's identity. Reserved in #152, so W ships with it and files need no identity v2 |
| D7 | What an older app shows for a message with text and files | Only the text. The fallback line is added only when there is no text, so text is never changed for newer apps |
| D6 | Limits | None (owner decision: no Groups usage caps). No per-file size, file count, reaction or byte quota. Only format bounds remain: a chunk fits one frame, and the signed file record fits one frame. Unattached uploads with no progress for 24 hours are reclaimed |

## Hello names (#152 §3, commit 1095fc8)

Old servers refuse a `hello` with more than 16 names. `files-v1` and `reactions-v1` stay separate names and follow
#152's rule: toward a server that has not echoed `hello-names-v1`, the client sends today's 10 names plus new ones
in this fixed order up to 16: `unbounded-v1`, `device-request-pages`, watch-changes, `long-body-v1`, `files-v1`,
`reactions-v1`, `sealed-unbounded-v1`, `sealed-long-v1`. Once a server echoes `hello-names-v1`, the client reconnects
once with all names. A server release that adds `files-v1` or `reactions-v1` also lifts the 16-name check and
echoes `hello-names-v1`.

## Bridge operation names

Every desktop up to now refuses a bridge whose `CAPABILITIES` list has more than 128 names, and then no Groups work.
`main` has 120. Reactions add 2 (`groups.reactions`, `groups.react`) and files add 3 (`groups.files.begin`, `.part`,
`.read`): 125. #152 adds one, `groups.limits`: 126. New fields on existing operations (such as `files` on
`groups.send`) add no name. mousse#4370 removes the desktop cap, but stay at 128 or fewer until that desktop is the
oldest in use. Every desktop also refuses the whole list unless each name matches `^groups(\.[a-z][a-z0-9_]*)+$`,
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
5. An emoji is 1 to 32 bytes of UTF-8, one extended grapheme cluster, with no ASCII letters, digits, spaces or
   control characters. Anything else is `invalid_request`.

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
{"ev":"groups.changed","groupId":"…","channelId":"…","reason":"reaction","messageId":"<hex>","version":"8","watchId":7}
```

The event carries no emoji or members: the client reads `groups.reactions` for that message. A watch that did not opt
in, or whose server lacks `reactions-v1`, never gets it. After a renewed watch (`resume`) the client re-reads the
messages it shows, since events during the gap are not replayed.

### Server

- Wire feature `reactions-v1` in `hello`/`challenge`, sent per the hello-name rule below.
- Commands `reactions` {1: channel, 2: [message IDs]} and `react` {1: channel, 2: message ID, 3: emoji or nil},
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
 8 files: [{1 name (1..255 bytes, no '/', '\\', NUL or control), 2 type (MIME, ≤ 127 bytes), 3 size (u64), 4 SHA-256}]
   at least 1 entry; no count cap, the signed record must fit one frame (a format bound)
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

Live `message` events are unchanged; the client reads the page as today. Names are re-sanitised by every reader
(they come from another member). The bridge verifies each file's hash at the end of a read and refuses the bytes
on a mismatch.

Errors: `invalid_request` (bad name, type, size, offset, hash mismatch, incomplete upload on send), `limit` (only the
format bound: the file record does not fit one frame), `access_denied`, `gone` (the message expired, or the upload
was reclaimed), `storage_unavailable` (the disk is full or failing), `id_conflict` (a retry whose file record differs), `update_required`.

### Server

- Format floor: the first stored file record raises the Group file's format floor (#152's mechanism, the next value
  when files land), so an older server build never serves a message without its files.
- Wire feature `files-v1`. Commands `file.begin`, `file.part`, `file.read`; `send` body gains field 3: the signed file
  record, and field 4: the upload IDs in record order. History rows, live events and bot mention rows carry the
  record as a new field only to connections with `files-v1`.
- Backpressure: each `file.part` reply carries the bytes stored; the server reads the next frame only after
  storing the last, so a slow disk slows the sender instead of growing memory.
- Store (D3): `file_uploads(id, member, channel, sha256, size, name, type, received, touched)`,
  `file_chunks(upload_id, n, bytes)` with 128 KiB chunks, `message_files(message_id, idx, upload_id, …)`.
  `send` moves the uploads to the message in its transaction after checking size and SHA-256. Uploads with no
  message go after 24 hours. Rows go with their message on purge and with the Group on deletion. All three tables join
  `CHARGES` for usage reporting only; no write is refused on usage.
- `file.read` checks `Principal::channel` and that the message is above the floor, in each call's transaction.
- Transfer (D4): file commands are allowed on any authenticated connection. The bridge keeps a second connection for
  them so a large upload never delays chat.

### Bots

The mention row carries the file record. The proof rechecked before a reply binds the file record digest beside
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

1. This contract, then the owner's decisions D1–D6.
2. Reactions: store, server commands, bridge operations, live event. Independent of #152.
3. Files: store and upload, then send and read, then history and bots. `slot(files)` lands with #152's identity.
4. Private conversations, after sealed parts (S2).
