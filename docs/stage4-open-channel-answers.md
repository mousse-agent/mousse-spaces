# Open-channel bot answers and revocable rights (stage 4, D5)

**For the owner's decision.** It does not change any wire format.

## What happens today

A Group bot speaks only when someone mentions it (base plan `groups-where-teams-work.md` §3 "Bots", §4 "Asking the bot in a channel"). Since stage 3 an answer also needs a revocable **answer right**: the bot answers only a person who holds it, by name or through a role. A missing right denies. The server checks this at commit (`spaces-store` `rights::check_reply`): the reply must name a mention of the bot in that channel, and its author must hold the right now.

That right is read from the serving disk: the `bot_rights`, `bot_right_roles` and `role_members` tables. A server restored from a copy made before a revocation reads the revoked right as valid. The base plan requires the opposite. A removal must survive a restore (§9 package 15, §10 item 5, §11 item 6, §11.3), and so must a confirmed revocation (#4320 D5–D6, "Test a spent invitation and a revoked right").

## Decisions this rests on

#4320, mousse `083d5ae19d` `docs/plans/groups-access-decisions.md`:

- **D5.** Rights found only on the serving disk are unconfirmed for restricted work, including during migration. A restore may block work for a while. Allowing it from the restored copy could revive a revoked right.
- **D8.** Initial Group authority is bound to signed records. Existing Groups without that authority stay ineligible until verified enrollment.

## What `stage4-d5` does

**A Group whose signed genesis names a keeper and witness.** Every bot answer, open channels included, needs the answer right confirmed at the server's verified head. That head is the gate's fresh keeper and witness proof (`may_ask_confirmed`). The check runs inside the committing transaction, and the disk's own rule must hold too. A right revived by a restore is `unconfirmed` (cannot_check) before catch-up. It stays refused after catch-up, because the confirmed log has the revocation.

- Evidence: `spaces-store/tests/restored_grants.rs`, keeper cases.
- Evidence: `mousse-keeper/tests/recovery_sim.rs` S7 and S8.

**A Group without a keeper.** This covers existing Groups, and Plus or self-hosted Groups with no keeper provisioned. Nothing confirmed exists to check against, so the disk decides alone. **A restored server uses the revoked grant**, whether it was the person's own or came through a role (`restored_grants.rs`, no-keeper cases).

## The options

| | A. Keep today's rule (stage4-d5) | B. No keeper, no confirmed answer (branch `stage4-d5-nokeeper`) |
|---|---|---|
| Keeper-named Groups | A revived right is refused; valid confirmed rights answer | The same |
| Groups without a keeper | Bots answer from the disk. After a restore, a revoked grant works again until revoked anew | No bot answers at all: every reply is `unconfirmed` |
| Existing Groups (no genesis) | Unchanged | Their bots stop answering until verified enrollment (D8), which does not exist yet |
| Plus without keeper provisioning | Unchanged | Bots stop answering in every such Group |
| Self-hosted without a keeper | Unchanged | Bots stop answering; the self-hoster must run a keeper (§11.3) |
| Matches D5 | Only where a keeper exists; the gap is explicit | Fully |
| Rollout | Nothing to migrate | Needs keeper provisioning for Plus, a self-hosted keeper, and D8 enrollment for existing Groups first, or bots go silent |

Branch B grants no exception for open channels and adds no enrollment.

## Recommendation for the decision

Keep A until D8 enrollment and Plus keeper provisioning exist. Show Groups without a keeper as "bot rights are not restore-safe" in the owner's settings. Switch to B per Group at enrollment: once a Group names a keeper, A already gives B's behaviour.
