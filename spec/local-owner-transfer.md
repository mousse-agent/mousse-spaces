# Local authority across an ownership transfer

Status: decided (Decision A), for signed Local authority only.

## Rule

A Group whose owner-signed genesis chose **Local** authority keeps that
authority after its ownership changes **only** when the change is this
store's own authenticated `TransferOwner`. Anything else fences it, as D8
requires. Keeper (keeper and witness) Groups are unchanged: any owner change
fences them.

## What counts as an authenticated transfer

A transfer counts only when every one of these holds:

1. **The owner authorized it.** The `TransferOwner` command came from the
   active owner's device. Its receipt at that revision names that device as
   actor and the transfer's op.
2. **The successor accepted it.** The successor signed a fresh acceptance
   (`wire::Acceptance`) for this Group, this op and the revision before it,
   with one of their active devices. That successor was an active member
   when it was applied.
3. **It is recorded atomically.** `apply` records the transfer
   (`owner_transfers`) in the same transaction that moves the owner role and
   sets the owner term. The record holds the revision, op, previous owner,
   the authorizing device, the successor, the signed acceptance and the
   accepting device.

## When Local authority holds

`spaces-store` `genesis::authority` gives Local authority only when:

- the stored genesis still verifies and names this Group;
- its writer is the one it was signed with. The server also compares the
  writer to its own signing key (`local::mode`), so the original writer
  continues. Local mode has no writer generation.
- and **either** the Group is still in its **original term** (the D8
  case), **or** `attested` finds one unbroken chain of recorded transfers:
  - the chain starts at the owner the genesis names;
  - each transfer's previous owner is the last one's successor;
  - each is backed by its receipt and its re-verified acceptance;
  - it ends at the active owner;
  - the last transfer is at exactly the owner term, within the current
    revision.

## The original term, returns and the founder's device

- **The original term:** owner term 0 and no transfer recorded. The owner is
  still the member the genesis names, and the founder's creating device is
  theirs and not revoked. `StoredGenesis::owner_unchanged` is true only here.
  In this term a revoked founder device fences the Group, exactly as D8 does.
- **Every later term needs the full chain,** a return to the founder
  included. Once any transfer is recorded or the owner term is above 0, the
  Group is never "unchanged" again. `group.info` field 6 then says changed,
  even when ownership came back to the founder. A return (A→B→A) holds Local
  authority only through the complete chain A→B, B→A. If any part of that
  history is missing, there is no authority.
- **The founder's creating device, by timing:**
  - **(i) Before any transfer**, in the original term: a revoked founder
    device fences the Group. This is D8, unchanged.
  - **(ii) After an attested transfer**: the founder's creating device plays
    no part in deciding authority; the chain of transfers does. That never
    means the revoked device is authorized. It still can't log in, sign,
    authorize or accept a transfer, or vouch. Only active devices do any of
    these, and the founder acts in a later term only through one of their
    active devices. Grants and receipts from an earlier term are never
    replayed: they need the new owner's agreement, and an earlier-term local
    receipt no longer vouches.
- **Keeper Groups** are fenced after any transfer, a return included.

## What does not count

None of these give Local authority:

- a numeric owner term alone;
- `owner_unchanged = false` alone;
- a broken, reordered or tampered chain;
- a revoked creating device in the original term (with no transfer);
- a later term (owner term above 0) with no recorded transfer, or a return
  whose earlier transfers are missing;
- a missing genesis, or another Group's;
- a writer that isn't this server;
- any unverifiable change;
- a Keeper genesis, after any transfer, a return included.

Groups whose owner changed before transfers were recorded have no chain, so
they stay fenced.

## Earlier terms stay fenced

- **Grants:** grants agreed under an earlier owner term are not carried over.
  `agree::in_term` marks grants only in the creating owner's term, so in any
  later term each grant waits for the new owner's agreement
  (`new_group_owner`).
- **Receipts and approvals:** a local receipt (release or confirmation)
  decided before the current owner term no longer vouches
  (`genesis::vouches` requires `revision >= term`). A release or approval
  from an earlier term is refused at commit.
- **Receipt readers:** they stay scoped. A receipt vouches only for its exact
  readers, bots and epoch.
- **Stored receipt rows:** after an attested transfer the owner stream is not
  fenced, so a bot's owner still reads the receipt rows they wrote, unchanged
  and only to them (`groups.owner.receipts`). Reading a row is not vouching:
  a new receipt for the earlier term is refused, and nothing decided in the
  earlier term counts for a new effect.

## What clients check

`group.info` field 6 carries the record, the owner-changed flag, the
recorded transfers (key 3: revision, op, previous, successor, acceptance,
accepting device) and the active owner (key 4). Field 7 is the owner term.

A client (`authority::owner_verified`) treats a Group as unchanged only in
the original term (`original_term`): not flagged changed, owner term 0 and no
transfers sent. It accepts any later term, a return included, only under
signed Local authority and only when the transfers form the same chain as
above. It doesn't rely on the flag:

- each acceptance verifies under the device it names, for this Group, its
  op and the revision before it;
- the last transfer is at exactly the owner term;
- the chain ends at the active owner;
- its own directory agrees on who that owner is.

Otherwise the client fences private work, as before.
