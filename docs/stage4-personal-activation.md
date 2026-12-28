# Stage 4: personal bot activation after a revocation (release blocker)

Status: **open blocker. Activation on hold.** Nothing here changes the protocol. Section 4 is a proposal
for review.

Code references are to `stage4-personal2` at the commit that adds this file.

## 1. What commits where

An admission is a chain of server commits and journal records (`crates/mousse-spaces-client/src/groups/personal.rs`):

| Step | Server commit (signed by the owner's device) | Journal record afterwards |
|---|---|---|
| register | `bot.register` key 4 → `bots(enabled=0, personal=1)` + `pending_bots` | `recording`, botId |
| owner record | sealed `personal.admit` entry in the owner stream "personal" | `approving` |
| approve | `bot.approve` → `enabled=1`, out of `pending_bots` | `granting`, `approved_at = tick()` |
| grant | `bot.right` (answer right: agreed people + owner) | `committed` |

A phone revocation is local only. `personal_revoked(binding, at = tick())` is recorded when the desktop
service calls `groups.personal.phone.revoke`. **The server never learns of it.**

### a) Revoke before approve

`approved_at` is unset, so the request never goes forward (`resume` → `revoked_end`):
- `registering`: proven never registered (expired signature, no receipt on a live session) → `terminal`.
  Otherwise it resolves the registration and goes on to the next case.
- `recording` / `approving` with the approval never sent: the owner's signed `bot.withdraw`. The server
  takes it only while the bot is still pending and disabled.
  - Receipt → `terminal`. No later `bot.approve` can find the bot, because it left `pending_bots` disabled.
  - The server's single order is the proof. Withdraw and approve can't both commit.
- Server unreachable: stays pending and `unknown`. The bot is pending on the server: hidden, unable to sign
  in, never activated.

### b) Revoke after approve, reply received

The journal recorded `granting` with `approved_at < at` before the revocation. That ordering is durable,
in one process, on one exclusive database. The request is preserved and finishes: grant → `committed`.
The regranted phone gets `not_available`; the old botId stays private.

### c) Revoke after approve, reply lost, server unreachable

Order on the two sides:
1. Server: `bot.approve` committed. `enabled=1`; the bot is active.
2. Journal: still `approving`; `approved_at` unset. The reply never arrived.
3. Journal: revocation recorded (`at`).
4. Native, on revocation: `bot.withdraw` is refused, because the bot is no longer pending. It then sends
   `bot.remove`, which can't reach the server (disconnected) → `uncertain`. The request shows `unknown`.
5. When the server is reachable again, `bot.remove` commits: `enabled=0`, its rights are dropped, and it
   can never be approved again → `terminal`.

**Between 1 and 5 the bot is active on the server.** Native can't prevent this: the approval left before
the revocation existed, and the server can't know about the revocation. Neither an eventual `bot.remove`
nor a lost acknowledgement proves the bot was inactive.

## 2. What the bot can really do in that window

An approved personal bot, with no answer right and no channel placement (native grants neither before
`committed`):

| Ability | During the window | Why (store code) |
|---|---|---|
| Sign in | **Yes** | The bot principal resolves through `active_bots` (`spaces-store/src/lib.rs:145`). |
| Read the general channel: history, channel list, its mentions there | **Yes** | A bot sees `is_general OR` its `channel_bots` (`spaces-store/src/view.rs:81-83`); `mentions` uses the same visible set (`bots.rs` `mentions`). |
| Read other channels | Only if someone adds it | Any channel editor may put any active bot in a channel (`apply.rs` `save_channel`, `INSERT INTO channel_bots ... FROM active_bots`). |
| Be mentioned | Yes, in general | `check_mentions` admits active bots in general (`bots.rs:304`). |
| Answer or post anything | **No** | Every bot post goes through `check_reply` (`exchange.rs` `send_reply`). With no answer right saved, nobody may ask, so nothing commits (`rights.rs` `may_ask`, `check_reply`). |
| Private conversations | Only if a member starts or adds one including it and the private gate is open. It can't send: `private_send` needs the keeper's release, and there is no keeper. | `private.rs` reads by membership; bots can't add themselves (`private_add` refuses bots). |
| Be seen | Yes | It is in the directory for every member (it is active). |

**So "no grant until committed" closes answering and posting, but not reading.** An approved bot reads the
general channel's history and mentions, and anything a member puts it in, until `bot.remove` commits. That
is real use. Grant-after-commit alone is therefore **not** a sufficient fix.

## 3. Can existing signed authority prove the ordering or prevent use?

- **Proving the ordering: partly.**
  - The server's revision order already decides withdraw versus approve. A `bot.withdraw` receipt proves
    the approval never committed and never can. Native uses that as proof today.
  - When approve commits first, the server order shows only that the approval came before native's
    withdraw. It can't show that it came before the local revocation, because the server never sees that.
- **Preventing use until proof: no.**
  - `bot.approve` is the only activation, and the server checks nothing beyond "owner, pending".
  - Every signed command carries the Group revision it was signed at. But a revocation doesn't change the
    Group revision, and an approval already in flight can always land before anything native sends after
    the revocation.
  - The approval's expiry (60 s) bounds when it can land, not what it can do afterwards.
- **Withholding the grant: closes answering, not reading** (section 2).

No existing authority keeps an approved bot from reading general.

## 4. Smallest server-side proposal (for review; not implemented)

The window can't be removed: an approval already in flight can always land first. Make it harmless:
**an approved personal bot reads and is reachable only where its owner places it, and that placement comes
from native only after `committed`.** It is keyed on the signed, immutable kind that already exists
(`bots.personal`, pending review), with no new wire field.

1. **No implicit general access for personal bots.** In `Principal::channels` (`view.rs`) and
   `check_mentions` (`bots.rs`), the `is_general` shortcut applies to Group bots only. A personal bot sees,
   and can be mentioned in, only channels it is placed in (`channel_bots`).
2. **Only the owner places a personal bot.** In `save_channel` (and private conversation membership), a
   personal bot may be added to a channel or conversation only by a command signed by its owner. A Group
   owner's or editor's edit that adds someone else's personal bot is refused (`Denied`). Removing it stays
   open to channel editors, so taking access away still works offline-first.
3. **Native places it last.** A new last step, `placing`, comes after `granting` and before `committed`:
   one owner-signed `channel.update` adding the bot to the bound `channelId`. It runs only when
   `approved_at < revoked.at` holds, or under the window's own authority.

With 1 to 3, a bot activated in the window can sign in, but sees no channel, receives no mention, can't be
added by anyone else, and can't post. It has no real ability until native, under proven authority, places
it. If its revocation was recorded first, native never places it and retires it with `bot.remove`.

**Cost:** the `channel.update` step and two authorization rules, all on existing records.
**Review needed:**
- whether personal bots losing implicit general access is acceptable product behaviour (a personal bot then
  answers only where its owner put it);
- how hosted (Plus) nodes apply the same rules (same store code).

## 5. Adjacent defects (recorded, not fixed here)

- **Admission never places the bot in its `channelId`.** It is bound in the intent but never applied, so
  even a committed personal bot can be asked only in general today. Section 4 step 3 fixes this.
- **No harness can reach a committed admission.** The server's private gate, which the owner stream needs,
  opens only through the keeper configuration (`mousse-spaces/src/gate.rs`, crate-private). Neither the
  stdio nor the hosted client harness can open it, so a positive end-to-end admission (self-hosted or
  hosted) needs a keeper fixture in those harnesses first.
- **Role join identity now comes from the keeper log** (decision: Option 1). Personal admission takes
  `joinId` only from the confirmed log (`personal_io.rs` `verified_joins`, to be wired to
  `stage4-policy5` `NativeSource::access().roles`). Until then, and wherever that source answers
  `cannot_check` (no witness head relay, D6 gap 1; non-editors), list and add fail closed. The
  server's `role_joins` table and `role.list` key 4 are no longer used for consent: **flagged for
  removal.** Their lazy migration also stamps existing members with the migration-time revision.
- **`tools.rs` is not compiled** (`groups.rs` has no `mod tools`). Paused tools aren't covered.

## 6. Proof tests

The tests run when the build slot is given. They are listed in the report, with results, at the commit
that runs them.
