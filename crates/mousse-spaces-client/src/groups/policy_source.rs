//! The verified native inputs of [`super::policy`]. Draft, not activated.
//!
//! - [`confirmed`] is authenticated catch-up (access decisions D6): fold
//!   every signed entry and receipt from the trusted anchor, the Group's
//!   verified genesis, with the keeper key its owner signed into it
//!   (`GenesisRecord.keepers`); then require fresh head proofs under this
//!   device's own nonces from BOTH named authorities, the keeper and the
//!   witness, for exactly that Group, generation, position and head; and
//!   check the device's saved [`Floor`]: a lower generation, a rollback, a
//!   fork or a gap is `cannot_check`. A device with no floor still needs
//!   both proofs.
//! - [`access`] maps that state to [`Access`]; [`view`] maps the Group
//!   directory read on an authenticated session; [`ABILITIES`] is the fixed
//!   local catalogue (desktop `abilities/personal.ts`).
//! - [`verified_step`] checks a signed request chain with
//!   `spaces_core::wire::requests::verify_chain`, with [`LogKeys`]: a key
//!   counts only as one of the member's devices the confirmed log names.
//!
//! Gaps (nothing is faked; each is `cannot_check`):
//! 1. No relay serves the witness: `log.head` is the keeper's alone, so no
//!    independent current evidence reaches a member ([`witness_head`]).
//! 2. The log names device fingerprints, not keys, and a signed envelope
//!    carries no key: candidate keys must come from a key read (any source;
//!    the log decides). No member-facing frame serves other members' keys.
//! 3. The log names no bot keys, so a bot's pass can't be verified.
#![allow(dead_code)] // parts are wired once single-server (local) mode lands
/// Each (role, member) pair's confirmed join position.
type Joins = BTreeMap<([u8; 16], [u8; 16]), u64>;

use super::policy::{
    Ability, AbilityKind, Access, Bot, External, Member, Place, PlaceKind, PolicySource, Right,
    RoleMembership, Subject, VerifiedStep, View,
};
use super::requests::Actor;
use crate::{Failure, Result};
use groups_log::entry::{Entry, Subject as LogSubject};
use groups_log::fold::AccessState;
use groups_log::keeper::{HeadProof, Receipt};
use groups_log::{DeviceId, Hash};
use sha2::{Digest, Sha256};
use spaces_client::GroupDirectory;
use spaces_core::wire::genesis::GenesisRecord;
use spaces_core::wire::requests::{verify_chain, Keys};
use spaces_core::PublicKey;
use std::collections::{BTreeMap, BTreeSet};

const CANNOT_CHECK: Failure = Failure("cannot_check");

fn ensure(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(CANNOT_CHECK)
    }
}

// ——— Authenticated catch-up ———

/// The highest confirmed point this device accepted for a Group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Floor {
    pub generation: u64,
    pub position: u64,
    pub head: Hash,
}

/// Fresh head proofs from both named authorities, each under its own nonce.
pub struct Evidence<'a> {
    pub keeper: (&'a HeadProof, &'a [u8; 32]),
    pub witness: (&'a HeadProof, &'a [u8; 32]),
}

fn proves(proof: &HeadProof, nonce: &[u8; 32], key: &PublicKey, state: &AccessState) -> bool {
    proof.verify(key).is_ok()
        && proof.nonce == *nonce
        && proof.group == state.group
        && proof.generation == state.generation
        && proof.position == state.position
        && proof.head == state.head
}

/// Authenticated catch-up one page at a time (see the module doc). Each
/// entry is checked against its keeper receipt and folded as it arrives;
/// only the folded state and each member's join and tenure positions are
/// kept, never the log. `upto` is the position of the head the keeper
/// proved before the read began: the read stops there, so entries
/// confirmed meanwhile never move it, and [`Catchup::finish`] checks both
/// proofs against exactly that state.
pub struct Catchup {
    keeper: PublicKey,
    witness: PublicKey,
    start: Hash,
    state: AccessState,
    upto: u64,
    floor: Option<Floor>,
    floor_seen: bool,
    last: Option<Receipt>,
    joins: Joins,
    since: BTreeMap<String, u64>,
}

/// A checked catch-up: the state, its last receipt, the floor to save, and
/// where each role member joined and each member's membership started.
pub struct Caught {
    pub state: AccessState,
    pub last: Receipt,
    pub next: Floor,
    pub joins: Joins,
    pub since: BTreeMap<String, u64>,
}

impl Catchup {
    pub fn new(genesis: &GenesisRecord, floor: Option<&Floor>, upto: u64) -> Result<Self> {
        let keepers = genesis.keepers.ok_or(CANNOT_CHECK)?;
        // One authority can't stand in for both.
        ensure(keepers.keeper != keepers.witness)?;
        let state = AccessState::genesis(
            genesis.group,
            &genesis.owner_device,
            genesis.owner_stay,
            genesis.writer,
        );
        Ok(Self {
            keeper: keepers.keeper,
            witness: keepers.witness,
            start: state.head,
            state,
            upto,
            floor: floor.copied(),
            floor_seen: false,
            last: None,
            joins: BTreeMap::new(),
            since: BTreeMap::from([(stay(&genesis.owner_stay), 0)]),
        })
    }

    /// The position the next page is read after.
    pub fn position(&self) -> u64 {
        self.state.position
    }

    /// Whether the read reached the proved head.
    pub fn done(&self) -> bool {
        self.state.position >= self.upto
    }

    /// Check and fold one page. Entries past the proved head are not read.
    pub fn push(&mut self, page: &[(Entry, Receipt)]) -> Result<()> {
        for (e, r) in page {
            if self.done() {
                break;
            }
            // As `groups_log::fold`, one entry at a time.
            r.verify(&self.keeper).map_err(|_| CANNOT_CHECK)?;
            let s = &self.state;
            ensure(
                r.group == s.group
                    && r.prev == s.head
                    && r.position == s.position + 1
                    && r.generation == s.generation
                    && r.entry == e.hash(),
            )?;
            let next = s.apply(e).map_err(|_| CANNOT_CHECK)?;
            ensure(next.head == r.head)?;
            // Role joins: a removal from the role, the role's removal or a
            // membership end drops one, so coming back is a new join.
            self.joins.retain(|(role, m), _| {
                next.roles
                    .get(role)
                    .is_some_and(|(_, held)| held.contains(m))
            });
            for (role, (_, held)) in &next.roles {
                for m in held {
                    self.joins.entry((*role, *m)).or_insert(r.position);
                }
            }
            if let groups_log::entry::Change::Member { stay: m, present } = &e.change {
                if *present {
                    self.since.entry(stay(m)).or_insert(r.position);
                } else {
                    self.since.remove(&stay(m));
                }
            }
            // The same history up to the saved floor, or it is a fork.
            if let Some(f) = &self.floor {
                if f.position == r.position {
                    ensure(r.generation <= f.generation && r.head == f.head)?;
                    self.floor_seen = true;
                }
            }
            self.state = next;
            self.last = Some(r.clone());
        }
        Ok(())
    }

    /// Require both fresh proofs for exactly the folded state, and the floor.
    pub fn finish(self, ev: &Evidence) -> Result<Caught> {
        ensure(ev.keeper.1 != ev.witness.1)?;
        let state = self.state;
        // A Group with no confirmed entry has no receipt to pin: hold.
        let last = self.last.ok_or(CANNOT_CHECK)?;
        ensure(last.position == state.position && last.head == state.head)?;
        ensure(proves(ev.keeper.0, ev.keeper.1, &self.keeper, &state))?;
        ensure(proves(ev.witness.0, ev.witness.1, &self.witness, &state))?;
        if let Some(f) = self.floor {
            ensure(state.generation >= f.generation && state.position >= f.position)?;
            ensure(if f.position == 0 {
                self.start == f.head
            } else {
                self.floor_seen
            })?;
        }
        let next = Floor {
            generation: state.generation,
            position: state.position,
            head: state.head,
        };
        Ok(Caught {
            state,
            last,
            next,
            joins: self.joins,
            since: self.since,
        })
    }
}

/// Catch up from the anchor over entries already read, and check it (see
/// the module doc). Returns the state, its last receipt and the new floor.
pub fn confirmed(
    genesis: &GenesisRecord,
    entries: &[(Entry, Receipt)],
    ev: &Evidence,
    floor: Option<&Floor>,
) -> Result<(AccessState, Receipt, Floor)> {
    let mut c = Catchup::new(genesis, floor, u64::MAX)?;
    c.push(entries)?;
    let caught = c.finish(ev)?;
    Ok((caught.state, caught.last, caught.next))
}

/// A stay in the log is the membership's member ID (`GenesisRecord.owner_stay`).
fn stay(id: &[u8; 16]) -> String {
    hex::encode(id)
}

/// A role join's identity, exactly as personal admission defines it
/// (`personal.rs` `join_id`, `mousse-groups-role-join-v0`): Group, role,
/// member and where that member was last added to the role. Kept across
/// edits that keep them in it; new after they leave the role and return.
pub fn join_id(group: &[u8; 16], role: &[u8; 16], member: &[u8; 16], joined: u64) -> String {
    let mut h = Sha256::new();
    for part in [
        b"mousse-groups-role-join-v0".as_slice(),
        group,
        role,
        member,
        &joined.to_be_bytes(),
    ] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    hex::encode(h.finalize())
}

/// Where each current role member was last added: the confirmed position
/// of the entry that put them in. Replayed from the anchor over the same
/// entries [`confirmed`] checked; a membership end, a removal from the role
/// or the role's removal drops it, so coming back is a new join.
pub fn role_joins(genesis: &GenesisRecord, entries: &[(Entry, Receipt)]) -> Result<Joins> {
    let mut state = AccessState::genesis(
        genesis.group,
        &genesis.owner_device,
        genesis.owner_stay,
        genesis.writer,
    );
    let mut joins = BTreeMap::new();
    for (e, r) in entries {
        let next = state.apply(e).map_err(|_| CANNOT_CHECK)?;
        ensure(next.head == r.head && next.position == r.position)?;
        joins.retain(|(role, s), _| {
            next.roles
                .get(role)
                .is_some_and(|(_, held)| held.contains(s))
        });
        for (role, (_, held)) in &next.roles {
            for s in held {
                joins.entry((*role, *s)).or_insert(r.position);
            }
        }
        state = next;
    }
    Ok(joins)
}

/// Where each present member's current membership started: the owner's at
/// genesis (0), anyone else's at the confirmed position of the entry that
/// last added them. An end removes the stay, so a rejoin starts afresh.
/// `entries` are the confirmed log from genesis, as [`confirmed`] checked.
pub fn tenures(owner: &[u8; 16], entries: &[(Entry, Receipt)]) -> BTreeMap<String, u64> {
    let mut since = BTreeMap::from([(stay(owner), 0)]);
    for (e, r) in entries {
        if let groups_log::entry::Change::Member { stay: s, present } = &e.change {
            if *present {
                since.entry(stay(s)).or_insert(r.position);
            } else {
                since.remove(&stay(s));
            }
        }
    }
    since
}

fn catalogued(ability: &str) -> Option<&'static Spec> {
    ABILITIES.iter().find(|s| s.id == ability)
}

/// Map folded state to [`Access`] for this reader. `device` is the
/// fingerprint of the key this session authenticated with.
/// `entries` are the confirmed history `state` was folded from.
pub fn access(
    state: &AccessState,
    genesis: &GenesisRecord,
    entries: &[(Entry, Receipt)],
    last: &Receipt,
    reader: Actor,
    device: &DeviceId,
) -> Result<Access> {
    ensure(entries.last().map(|(_, r)| r) == Some(last))?;
    let joins = role_joins(genesis, entries)?;
    access_with(state, genesis, &joins, last, reader, device)
}

/// [`access`] with the role join positions a [`Catchup`] kept.
pub fn access_with(
    state: &AccessState,
    genesis: &GenesisRecord,
    joins: &Joins,
    last: &Receipt,
    reader: Actor,
    device: &DeviceId,
) -> Result<Access> {
    ensure(state.group == genesis.group && state.members.contains(&genesis.owner_stay))?;
    ensure(last.head == state.head)?;
    let editor = *device == state.owner || state.admins.contains(device);
    let members = state
        .members
        .iter()
        .map(|s| Member {
            member_id: stay(s),
            stay: stay(s),
            guest: None,
            // Admins are devices in the log, not memberships: unknown here.
            admin: None,
        })
        .collect();
    let mut roles = Vec::new();
    for (role, (_, held)) in &state.roles {
        for s in held {
            let joined = *joins.get(&(*role, *s)).ok_or(CANNOT_CHECK)?;
            roles.push(RoleMembership {
                role: hex::encode(role),
                stay: stay(s),
                join_id: join_id(&state.group, role, s, joined),
            });
        }
    }
    let mut rights = Vec::with_capacity(state.rights.len());
    for r in state.rights.values() {
        // A right for an ability outside the catalogue can't be checked.
        let spec = catalogued(&r.ability).ok_or(CANNOT_CHECK)?;
        // Every role it names exists now, held or empty. The log checks
        // this when the right is set, but a later role removal leaves the
        // right naming it: unknown, so `cannot_check` (`policy::build`
        // checks only the ID's form, as local reads check existence too).
        let to =
            r.to.iter()
                .map(|s| match s {
                    LogSubject::Everyone => Ok(Subject::Everyone),
                    LogSubject::Role(id) if state.roles.contains_key(id) => Ok(Subject::Role {
                        role: hex::encode(id),
                    }),
                    LogSubject::Role(_) => Err(CANNOT_CHECK),
                    LogSubject::Person(s) => Ok(Subject::Person {
                        person: stay(s),
                        stay: stay(s),
                    }),
                })
                .collect::<Result<Vec<_>>>()?;
        rights.push(Right {
            id: hex::encode(r.id),
            version: u64::from(r.version),
            bot: hex::encode(r.bot),
            ability: r.ability.clone(),
            ability_version: spec.version,
            scope: Vec::new(),
            to,
            agreed: None,
            group_owner: Some(stay(&genesis.owner_stay)),
            group_owner_term: None,
            alone: None,
        });
    }
    Ok(Access {
        authority: super::policy::Authority::Keeper,
        group: hex::encode(state.group),
        group_owner: stay(&genesis.owner_stay),
        reader,
        editor,
        // The keeper log carries no sealed personal grants of this reader.
        own: Vec::new(),
        members,
        roles,
        rights,
        position: state.position,
        head: hex::encode(state.head),
        receipt: Some((last.position, hex::encode(last.head))),
        device: hex::encode(device),
        // Filled from the entries by the caller ([`tenures`]).
        since: BTreeMap::new(),
    })
}

// ——— View ———

/// One catalogue entry (desktop `abilities/personal.ts` `catalogue`).
pub struct Spec {
    pub id: &'static str,
    pub kind: AbilityKind,
    pub version: u64,
    pub passable: bool,
    /// The bot's owner must also consent (their calendar).
    pub confirm_with_owner: bool,
    pub external: Option<External>,
}

/// Fixed and local. `free_busy` returns fixed structured slots, so it may
/// be passed on; `create_event` acts on its owner's calendar and invites
/// outside recipients, so it needs the owner's consent and counts as a send.
pub const ABILITIES: [Spec; 4] = [
    Spec {
        id: "answer",
        kind: AbilityKind::Answer,
        version: 1,
        passable: false,
        confirm_with_owner: false,
        external: None,
    },
    Spec {
        id: "free_busy",
        kind: AbilityKind::Read,
        version: 1,
        passable: true,
        confirm_with_owner: false,
        external: None,
    },
    Spec {
        id: "create_event",
        kind: AbilityKind::Act,
        version: 1,
        passable: false,
        confirm_with_owner: true,
        external: Some(External::Send),
    },
    // A personal bot's private answers, repeated to an asker for today
    // (`approval_source::can_today`): the owner's sealed grant.
    Spec {
        id: "private_answers",
        kind: AbilityKind::PrivateAnswers,
        version: 1,
        passable: false,
        confirm_with_owner: false,
        external: None,
    },
];

/// The Group view from one directory read at `revision` (the session's,
/// read after the directory so a concurrent edit is never mixed in). Every
/// channel is open to all members; private conversations are not places
/// here, so a request in one has no place and is refused by the policy.
pub fn view(group: &str, d: &GroupDirectory, revision: u64) -> Result<View> {
    ensure(hex::encode(d.group_id) == group)?;
    let people: BTreeSet<[u8; 16]> = d.members.iter().map(|m| m.id).collect();
    ensure(d.bots.iter().all(|b| people.contains(&b.owner_member_id)))?;
    let bots: Vec<Bot> = d
        .bots
        .iter()
        .map(|b| Bot {
            id: hex::encode(b.id),
            owner: Some(stay(&b.owner_member_id)),
            operators: None,
            paused: b.inactive,
        })
        .collect();
    let active: Vec<String> = bots
        .iter()
        .filter(|b| !b.paused)
        .map(|b| b.id.clone())
        .collect();
    let places = d
        .channels
        .iter()
        .map(|c| Place {
            id: hex::encode(c.id),
            kind: PlaceKind::Open,
            version: revision,
            members: Vec::new(),
            bots: active.clone(),
        })
        .collect();
    let abilities = bots
        .iter()
        .flat_map(|b| {
            ABILITIES.iter().map(|s| Ability {
                bot: b.id.clone(),
                id: s.id.to_owned(),
                version: s.version,
                kind: s.kind,
                passable: s.passable.then_some(true),
                confirm_with: if s.confirm_with_owner {
                    b.owner.clone()
                } else {
                    None
                },
                external: s.external,
            })
        })
        .collect();
    Ok(View {
        group: group.to_owned(),
        revision,
        places,
        bots,
        abilities,
    })
}

// ——— Verified step ———

/// `requests::verified_step`: check the signed slip and steps (blocker 4:
/// the owner stream must keep the signed steps) against current keys
/// (blocker 3), then pick `step` by its hex link, or the head. The versions
/// are the ones the keys and replay index were read at.
#[allow(clippy::too_many_arguments)]
pub fn verified_step(
    group: &str,
    request: &str,
    raw_slip: &[u8],
    raw_steps: &[Vec<u8>],
    keys: &dyn Keys,
    step: Option<&str>,
    versions: (&str, &str),
    audience_version: u64,
) -> Result<VerifiedStep> {
    let chain = verify_chain(raw_slip, raw_steps, keys).map_err(|_| CANNOT_CHECK)?;
    ensure(hex::encode(chain.slip.group) == group && hex::encode(chain.slip.request) == request)?;
    ensure(chain.links.len() == chain.steps.len() + 1)?;
    let at = match step {
        None => chain.links.len() - 1,
        Some(link) => chain
            .links
            .iter()
            .position(|l| hex::encode(l) == link)
            .ok_or(CANNOT_CHECK)?,
    };
    Ok(VerifiedStep {
        chain,
        at,
        rights_version: versions.0.to_owned(),
        source_version: versions.1.to_owned(),
        audience_version,
    })
}

// ——— The source ———

/// The only source until blockers 1–4 land: every call is `cannot_check`.
pub struct Unavailable;

impl PolicySource for Unavailable {
    async fn access(&mut self, _: &str) -> Result<Access> {
        Err(CANNOT_CHECK)
    }
    async fn view(&mut self, _: &str) -> Result<View> {
        Err(CANNOT_CHECK)
    }
    async fn verified_step(&mut self, _: &str, _: &str, _: Option<&str>) -> Result<VerifiedStep> {
        Err(CANNOT_CHECK)
    }
    fn now(&self) -> u64 {
        0
    }
}

// ——— The native source ———

fn floors(db: &rusqlite::Connection) -> Result<()> {
    db.execute(
        "CREATE TABLE IF NOT EXISTS log_floor (scope TEXT NOT NULL, device BLOB NOT NULL,
            generation INTEGER NOT NULL, position INTEGER NOT NULL, head BLOB NOT NULL,
            PRIMARY KEY (scope, device)) STRICT",
        [],
    )?;
    Ok(())
}

/// The floor this device saved for a Group, across restarts.
pub fn load_floor(
    db: &rusqlite::Connection,
    scope: &str,
    device: &DeviceId,
) -> Result<Option<Floor>> {
    floors(db)?;
    let row: Option<(i64, i64, Vec<u8>)> = rusqlite::OptionalExtension::optional(db.query_row(
        "SELECT generation, position, head FROM log_floor WHERE scope=? AND device=?",
        rusqlite::params![scope, device.as_slice()],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    ))?;
    row.map(|(g, p, h)| {
        Ok(Floor {
            generation: u64::try_from(g).map_err(|_| CANNOT_CHECK)?,
            position: u64::try_from(p).map_err(|_| CANNOT_CHECK)?,
            head: h.try_into().map_err(|_| CANNOT_CHECK)?,
        })
    })
    .transpose()
}

/// Raise the saved floor; a lower one never replaces it.
pub fn save_floor(
    db: &rusqlite::Connection,
    scope: &str,
    device: &DeviceId,
    f: &Floor,
) -> Result<()> {
    floors(db)?;
    let g = i64::try_from(f.generation).map_err(|_| CANNOT_CHECK)?;
    let p = i64::try_from(f.position).map_err(|_| CANNOT_CHECK)?;
    db.execute(
        "INSERT INTO log_floor VALUES(?1,?2,?3,?4,?5)
         ON CONFLICT(scope, device) DO UPDATE SET
            generation=excluded.generation, position=excluded.position, head=excluded.head
         WHERE excluded.generation > generation
            OR (excluded.generation = generation AND excluded.position >= position)",
        rusqlite::params![scope, device.as_slice(), g, p, f.head.as_slice()],
    )?;
    Ok(())
}

/// D6 gap 1: the witness's fresh head proof under this device's nonce. No
/// relay serves the witness (`log.head` is the keeper's alone), and the
/// keeper alone is not enough: `cannot_check`.
async fn witness_head(
    _client: &mut spaces_client::Client<'_, crate::profile::Binding>,
) -> Result<(HeadProof, [u8; 32])> {
    Err(CANNOT_CHECK)
}

/// Keys for `verify_chain`, trusted only through the confirmed log: a
/// candidate key counts for a member only while its fingerprint is one of
/// that present member's confirmed devices. The log names no bot keys.
pub struct LogKeys<'a> {
    pub state: &'a AccessState,
    pub candidates: &'a [PublicKey],
}

impl Keys for LogKeys<'_> {
    fn person(&self, member: spaces_core::Id) -> Vec<PublicKey> {
        let Some(devices) = self.state.devices.get(&member) else {
            return Vec::new();
        };
        if !self.state.members.contains(&member) {
            return Vec::new();
        }
        self.candidates
            .iter()
            .filter(|k| devices.contains(&k.fingerprint()))
            .copied()
            .collect()
    }
    fn bot(&self, _: spaces_core::Id) -> Option<PublicKey> {
        None
    }
}

/// Reads verified native state for one profile. Group IDs are the
/// profile's handles; every value is checked against the binding's Group.
pub struct NativeSource<'p> {
    pub profile: &'p mut crate::Profile,
    pub now: u64,
}

impl NativeSource<'_> {
    fn binding(&self, handle: &str) -> Result<&crate::profile::Binding> {
        self.profile
            .groups
            .iter()
            .find(|g| g.handle == handle)
            .ok_or(CANNOT_CHECK)
    }
}

impl PolicySource for NativeSource<'_> {
    async fn access(&mut self, handle: &str) -> Result<Access> {
        use spaces_core::wire::SpaceSigner;
        let b = self.binding(handle)?;
        let (group, device) = (b.group, b.public_key().fingerprint());
        let mut client = super::connect(&self.profile.groups, handle).await?;
        let genesis = client.genesis_status().await?.ok_or(CANNOT_CHECK)?;
        ensure(!genesis.owner_changed && genesis.record.group == group)?;
        let floor = load_floor(&self.profile.db, handle, &device)?;
        // The head both authorities prove comes first; the log is then read
        // up to it a page at a time, each page checked and folded on
        // arrival. Any refusal (a page this reader may not see, an
        // unconfirmed keeper) fails the whole catch-up: never an empty log
        // or the head, and nothing is saved before every check passed.
        let keeper = client.log_head().await?;
        let witness = witness_head(&mut client).await?;
        let mut catchup = Catchup::new(&genesis.record, floor.as_ref(), keeper.0.position)?;
        while !catchup.done() {
            let page = client.log_since(catchup.position()).await?;
            catchup.push(&page.entries)?;
            if !page.more {
                break;
            }
        }
        let ev = Evidence {
            keeper: (&keeper.0, &keeper.1),
            witness: (&witness.0, &witness.1),
        };
        let caught = catchup.finish(&ev)?;
        save_floor(&self.profile.db, handle, &device, &caught.next)?;
        let me = hex::encode(client.member());
        let reader = Actor {
            member_id: me.clone(),
            stay: me,
        };
        let joins = &caught.joins;
        let mut a = access_with(
            &caught.state,
            &genesis.record,
            joins,
            &caught.last,
            reader,
            &device,
        )?;
        a.since = caught.since;
        a.group = handle.to_owned();
        Ok(a)
    }

    async fn view(&mut self, handle: &str) -> Result<View> {
        let group = self.binding(handle)?.group;
        let mut client = super::connect(&self.profile.groups, handle).await?;
        let d = client.group_directory().await?;
        let mut v = view(&hex::encode(group), &d, client.revision().await?)?;
        v.group = handle.to_owned();
        Ok(v)
    }

    /// Gaps 2 and 3: no candidate keys for other members' devices reach
    /// this device, and the log names no bot keys ([`LogKeys`]).
    async fn verified_step(&mut self, _: &str, _: &str, _: Option<&str>) -> Result<VerifiedStep> {
        Err(CANNOT_CHECK)
    }

    fn now(&self) -> u64 {
        self.now
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::policy::{build, PolicyState};
    use groups_log::entry::{Change, Right as LogRight};
    use groups_log::keeper::{Keeper, MemoryKeeper};
    use mousse_net_core::identity::SoftwareKey;
    use spaces_core::wire::genesis::Keepers;
    use spaces_core::wire::requests::Slip;

    const G: [u8; 16] = [9; 16];
    const OWNER: [u8; 16] = [1; 16];
    const BOB: [u8; 16] = [2; 16];
    const KIM: [u8; 16] = [3; 16];
    const BOT: [u8; 16] = [7; 16];
    const SERVER: DeviceId = [60; 32];
    const K: [u8; 32] = [4; 32];
    const W: [u8; 32] = [6; 32];

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    fn genesis() -> GenesisRecord {
        GenesisRecord {
            group: G,
            owner_device: key(1).public_key(),
            owner_stay: OWNER,
            writer: SERVER,
            created_at: 1,
            keepers: Some(Keepers {
                keeper: key(99).public_key(),
                witness: key(97).public_key(),
            }),
            local: false,
        }
    }

    /// The keeper and an independent witness given every confirmed entry.
    struct World {
        keeper: MemoryKeeper,
        witness: MemoryKeeper,
        op: u8,
    }

    impl World {
        fn new() -> Self {
            let g = genesis();
            let start = AccessState::genesis(G, &g.owner_device, OWNER, SERVER);
            let mut w = Self {
                keeper: MemoryKeeper::new(key(99), start.clone()),
                witness: MemoryKeeper::new(key(97), start),
                op: 0,
            };
            for stay in [BOB, KIM] {
                w.change(Change::Member {
                    stay,
                    present: true,
                });
            }
            w.change(Change::Right(LogRight {
                id: [5; 16],
                version: 1,
                bot: BOT,
                ability: "answer".into(),
                to: vec![LogSubject::Person(BOB)],
            }));
            w
        }
        /// Append and confirm; the witness is caught up with it.
        fn change(&mut self, change: Change) {
            self.op += 1;
            let seen = self.keeper.state().seen();
            let e = Entry::sign(&key(1), G, [self.op; 16], seen, change);
            let generation = self.keeper.state().generation;
            self.keeper.append(&e, generation).unwrap();
            // The witness holds the same entries at the same heads.
            self.witness.append(&e, generation).unwrap();
        }
        fn all(&self) -> Vec<(Entry, Receipt)> {
            self.keeper.since(0).unwrap()
        }
        fn check(&self, floor: Option<&Floor>) -> Result<(AccessState, Receipt, Floor)> {
            let (k, w) = (self.keeper.head(K).unwrap(), self.witness.head(W).unwrap());
            let ev = Evidence {
                keeper: (&k, &K),
                witness: (&w, &W),
            };
            confirmed(&genesis(), &self.all(), &ev, floor)
        }
    }

    fn member(stay: [u8; 16]) -> Change {
        Change::Member {
            stay,
            present: true,
        }
    }

    fn group_view() -> View {
        let bot = hex::encode(BOT);
        View {
            group: hex::encode(G),
            revision: 4,
            places: vec![Place {
                id: hex::encode([8; 16]),
                kind: PlaceKind::Open,
                version: 4,
                members: Vec::new(),
                bots: vec![bot.clone()],
            }],
            bots: vec![Bot {
                id: bot.clone(),
                owner: Some(hex::encode(OWNER)),
                operators: None,
                paused: false,
            }],
            abilities: ABILITIES
                .iter()
                .map(|s| Ability {
                    bot: bot.clone(),
                    id: s.id.into(),
                    version: s.version,
                    kind: s.kind,
                    passable: s.passable.then_some(true),
                    confirm_with: s.confirm_with_owner.then(|| hex::encode(OWNER)),
                    external: s.external,
                })
                .collect(),
        }
    }

    fn state_for(reader: [u8; 16], device: DeviceId) -> Result<PolicyState> {
        let w = World::new();
        let (state, last, _) = w.check(None)?;
        let actor = Actor {
            member_id: hex::encode(reader),
            stay: hex::encode(reader),
        };
        let a = access(&state, &genesis(), &w.all(), &last, actor, &device)?;
        build(&hex::encode(G), &a, &group_view(), 10)
    }

    const NO: Option<Failure> = Some(CANNOT_CHECK);

    #[test]
    fn a_long_log_is_checked_page_by_page_up_to_the_proved_head() {
        let mut w = World::new();
        // 150 joins and 30 leaves (op IDs stay below 256).
        for n in 0..150u8 {
            w.change(member([100 + n; 16]));
        }
        for n in 0..30u8 {
            w.change(Change::Member {
                stay: [100 + n; 16],
                present: false,
            });
        }
        let (k, wit) = (w.keeper.head(K).unwrap(), w.witness.head(W).unwrap());
        // Confirmed after both proofs were taken: never read.
        for n in 0..20u8 {
            w.change(member([30 + n; 16]));
        }
        let all = w.all();
        let ev = Evidence {
            keeper: (&k, &K),
            witness: (&wit, &W),
        };
        let whole = {
            let (state, last, next) =
                confirmed(&genesis(), &all[..k.position as usize], &ev, None).unwrap();
            (state.head, last, next)
        };
        for size in [1, 7, groups_log::net::PAGE] {
            let mut c = Catchup::new(&genesis(), None, k.position).unwrap();
            let mut read = 0;
            while !c.done() {
                let at = c.position() as usize;
                let page = &all[at..(at + size).min(all.len())];
                read += page.len();
                c.push(page).unwrap();
            }
            assert!(read <= k.position as usize + size);
            let caught = c.finish(&ev).unwrap();
            assert_eq!((caught.state.head, caught.last, caught.next), whole);
            // The kept join and tenure positions are the replayed ones.
            let upto = &all[..k.position as usize];
            assert_eq!(caught.joins, role_joins(&genesis(), upto).unwrap());
            assert_eq!(caught.since, tenures(&OWNER, upto));
        }
        // A forged receipt in a later page fails the whole catch-up.
        let mut c = Catchup::new(&genesis(), None, k.position).unwrap();
        c.push(&all[..50]).unwrap();
        let mut bad = all[50].clone();
        bad.1.head = [0; 32];
        assert_eq!(c.push(&[bad]), Err(CANNOT_CHECK));
    }

    #[test]
    fn a_fresh_device_needs_both_authorities_now() {
        let w = World::new();
        // No saved position, both current: accepted, at the head.
        let (state, _, floor) = w.check(None).unwrap();
        assert_eq!((floor.position, floor.head), (3, state.head));
        assert_eq!(floor.generation, 1);
    }

    #[test]
    fn a_missing_or_lagging_witness_is_cannot_check() {
        let mut w = World::new();
        let all = w.all();
        let k = w.keeper.head(K).unwrap();
        // The keeper's proof offered for the witness too.
        let ev = Evidence {
            keeper: (&k, &K),
            witness: (&k, &K),
        };
        assert_eq!(confirmed(&genesis(), &all, &ev, None).err(), NO);
        // A witness that hasn't seen the latest entry.
        let behind = w.witness.head(W).unwrap();
        w.op += 1;
        let seen = w.keeper.state().seen();
        let e = Entry::sign(&key(1), G, [w.op; 16], seen, member([11; 16]));
        w.keeper.append(&e, 1).unwrap();
        let k = w.keeper.head(K).unwrap();
        let ev = Evidence {
            keeper: (&k, &K),
            witness: (&behind, &W),
        };
        assert_eq!(confirmed(&genesis(), &w.all(), &ev, None).err(), NO);
        // A genesis that names no keepers, or one authority as both.
        let mut g = genesis();
        g.keepers = None;
        let w = World::new();
        let (k, v) = (w.keeper.head(K).unwrap(), w.witness.head(W).unwrap());
        let ev = Evidence {
            keeper: (&k, &K),
            witness: (&v, &W),
        };
        assert_eq!(confirmed(&g, &w.all(), &ev, None).err(), NO);
        g.keepers = Some(Keepers {
            keeper: key(99).public_key(),
            witness: key(99).public_key(),
        });
        assert_eq!(confirmed(&g, &w.all(), &ev, None).err(), NO);
    }

    #[test]
    fn a_gap_in_the_log_is_cannot_check() {
        let w = World::new();
        let mut all = w.all();
        all.remove(1);
        let (k, v) = (w.keeper.head(K).unwrap(), w.witness.head(W).unwrap());
        let ev = Evidence {
            keeper: (&k, &K),
            witness: (&v, &W),
        };
        assert_eq!(confirmed(&genesis(), &all, &ev, None).err(), NO);
    }

    #[test]
    fn a_rollback_below_the_floor_is_cannot_check() {
        let mut w = World::new();
        let old = World::new();
        w.change(member([11; 16]));
        let (_, _, floor) = w.check(None).unwrap();
        // Keeper and witness both restored to before the last change.
        assert_eq!(old.check(Some(&floor)).err(), NO);
        // The same history again, or newer, is fine.
        assert!(w.check(Some(&floor)).is_ok());
        w.change(member([12; 16]));
        assert!(w.check(Some(&floor)).is_ok());
    }

    #[test]
    fn a_fork_at_the_floor_is_cannot_check() {
        let (mut a, mut b) = (World::new(), World::new());
        a.change(member([11; 16]));
        b.change(member([12; 16]));
        let (_, _, floor) = a.check(None).unwrap();
        // Same position, another head.
        assert_eq!(b.check(Some(&floor)).err(), NO);
        b.change(member([13; 16]));
        assert_eq!(b.check(Some(&floor)).err(), NO);
    }

    #[test]
    fn a_lower_generation_is_cannot_check() {
        let w = World::new();
        let (_, _, mut floor) = w.check(None).unwrap();
        floor.generation += 1;
        assert_eq!(w.check(Some(&floor)).err(), NO);
    }

    #[test]
    fn a_stale_or_replayed_head_proof_is_cannot_check() {
        let mut w = World::new();
        let old = w.all();
        w.change(member([11; 16]));
        let (k, v) = (w.keeper.head(K).unwrap(), w.witness.head(W).unwrap());
        let ev = Evidence {
            keeper: (&k, &K),
            witness: (&v, &W),
        };
        // Proofs of a head the entries don't reach.
        assert_eq!(confirmed(&genesis(), &old, &ev, None).err(), NO);
        // A proof under another nonce is a replay.
        let replay = w.keeper.head([5; 32]).unwrap();
        let ev = Evidence {
            keeper: (&replay, &K),
            witness: (&v, &W),
        };
        assert_eq!(confirmed(&genesis(), &w.all(), &ev, None).err(), NO);
        // An empty log has no receipt to pin.
        assert_eq!(confirmed(&genesis(), &[], &ev, None).err(), NO);
    }

    #[test]
    fn a_restart_keeps_the_floor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profile.db");
        let device = [33; 32];
        let mut w = World::new();
        w.change(member([11; 16]));
        let (_, _, floor) = w.check(None).unwrap();
        {
            let db = rusqlite::Connection::open(&path).unwrap();
            save_floor(&db, "g", &device, &floor).unwrap();
            // A lower floor never replaces it.
            let (_, _, lower) = World::new().check(None).unwrap();
            save_floor(&db, "g", &device, &lower).unwrap();
        }
        let db = rusqlite::Connection::open(&path).unwrap();
        let saved = load_floor(&db, "g", &device).unwrap();
        assert_eq!(saved, Some(floor));
        // Per device: another device of this profile starts with none.
        assert_eq!(load_floor(&db, "g", &[34; 32]).unwrap(), None);
        assert_eq!(World::new().check(saved.as_ref()).err(), NO);
    }

    #[test]
    fn a_good_chain_is_a_policy_state() {
        let owner_device = key(1).public_key().fingerprint();
        let s = state_for(OWNER, owner_device).unwrap();
        assert!(s.current);
        assert_eq!(s.group_owner, hex::encode(OWNER));
        assert_eq!(s.members.len(), 3);
        assert_eq!(s.rights.len(), 1);
        assert_eq!(
            s.rights[0].to,
            vec![Subject::Person {
                person: hex::encode(BOB),
                stay: hex::encode(BOB),
            }]
        );
        // Bob, Kim and the right: three confirmed entries.
        assert!(s.rights_version.starts_with("3:"));
        assert!(s.source_version.starts_with("4:"));
    }

    #[test]
    fn a_reader_who_may_not_edit_sees_only_their_own_use() {
        let device = key(2).public_key().fingerprint();
        // Bob holds the right: he sees it, naming only himself.
        let bob = state_for(BOB, device).unwrap();
        assert_eq!(bob.rights.len(), 1);
        assert_eq!(
            bob.rights[0].to,
            vec![Subject::Person {
                person: hex::encode(BOB),
                stay: hex::encode(BOB),
            }]
        );
        // Kim doesn't: no right, and nothing about who holds it.
        let kim = state_for(KIM, device).unwrap();
        assert!(kim.rights.is_empty());
        // Someone outside the log is not a reader at all.
        assert_eq!(state_for([12; 16], device).err(), NO);
    }

    fn slip(asker: [u8; 16], by: &SoftwareKey) -> Vec<u8> {
        Slip {
            group: G,
            request: [20; 16],
            asker,
            bot: BOT,
            place: [8; 16],
            question: [21; 16],
            at: 1,
        }
        .signed_with(by)
        .unwrap()
    }

    #[test]
    fn chain_keys_count_only_as_confirmed_devices() {
        let (state, _, _) = World::new().check(None).unwrap();
        let candidates = [key(1).public_key(), key(5).public_key()];
        let keys = LogKeys {
            state: &state,
            candidates: &candidates,
        };
        let check = |raw: &[u8]| {
            verified_step(
                &hex::encode(G),
                &hex::encode([20; 16]),
                raw,
                &[],
                &keys,
                None,
                ("r", "s"),
                0,
            )
        };
        // The owner's confirmed device signed it.
        assert!(check(&slip(OWNER, &key(1))).is_ok());
        // A key the log doesn't name for this member, offered or not.
        assert_eq!(check(&slip(OWNER, &key(5))).err(), NO);
        assert_eq!(check(&slip(BOB, &key(1))).err(), NO);
        // No bot keys come from the log.
        assert_eq!(keys.bot(BOT), None);
    }

    // ——— Receipt access (receipts.rs) ———

    fn receipt_view(owner: [u8; 16]) -> View {
        let mut v = group_view();
        v.bots[0].owner = Some(hex::encode(owner));
        v
    }

    fn receipt_access(
        w: &World,
        reader: [u8; 16],
        device: u8,
        bot_owner: [u8; 16],
    ) -> Result<Json> {
        let (state, last, _) = w.check(None)?;
        let actor = Actor {
            member_id: hex::encode(reader),
            stay: hex::encode(reader),
        };
        let mut a = access(&state, &genesis(), &w.all(), &last, actor, &[device; 32])?;
        a.since = tenures(&OWNER, &w.all());
        let p = build(&hex::encode(G), &a, &receipt_view(bot_owner), 10)?;
        super::super::receipts::project("p1", &hex::encode(BOT), &p, &a)
    }

    use serde_json::Value as Json;

    #[test]
    fn tenures_start_at_the_last_addition_and_end_with_departure() {
        let mut w = World::new();
        let h = hex::encode;
        assert_eq!(
            tenures(&OWNER, &w.all()),
            BTreeMap::from([(h(OWNER), 0), (h(BOB), 1), (h(KIM), 2)])
        );
        w.change(Change::Member {
            stay: BOB,
            present: false,
        });
        assert!(!tenures(&OWNER, &w.all()).contains_key(&h(BOB)));
        w.change(member(BOB));
        assert_eq!(tenures(&OWNER, &w.all())[&h(BOB)], 5);
    }

    #[test]
    fn the_bots_owner_and_the_group_owner_get_their_tenures() {
        let w = World::new();
        let mine = receipt_access(&w, BOB, 2, BOB).unwrap();
        assert_eq!(mine["viewer"], hex::encode(BOB));
        assert_eq!(mine["profileId"], "p1");
        assert_eq!(
            (
                mine["groupOwnerSince"].clone(),
                mine["botOwnerSince"].clone()
            ),
            (0.into(), 1.into())
        );
        assert_eq!(mine["state"]["group"], hex::encode(G));
        let office = receipt_access(&w, OWNER, 1, BOB).unwrap();
        assert_eq!(office["viewer"], hex::encode(OWNER));
        assert_ne!(office["epoch"], mine["epoch"]);
    }

    #[test]
    fn anyone_else_or_an_unknown_bot_is_not_available() {
        let w = World::new();
        assert_eq!(
            receipt_access(&w, KIM, 3, BOB),
            Err(Failure("not_available"))
        );
        let (state, last, _) = w.check(None).unwrap();
        let actor = Actor {
            member_id: hex::encode(BOB),
            stay: hex::encode(BOB),
        };
        let mut a = access(&state, &genesis(), &w.all(), &last, actor, &[2; 32]).unwrap();
        a.since = tenures(&OWNER, &w.all());
        let p = build(&hex::encode(G), &a, &receipt_view(BOB), 10).unwrap();
        let other = hex::encode([8; 16]);
        assert_eq!(
            super::super::receipts::project("p1", &other, &p, &a),
            Err(Failure("not_available"))
        );
    }

    #[test]
    fn an_unknown_tenure_or_old_state_holds() {
        let w = World::new();
        let (state, last, _) = w.check(None).unwrap();
        let actor = Actor {
            member_id: hex::encode(BOB),
            stay: hex::encode(BOB),
        };
        let a = access(&state, &genesis(), &w.all(), &last, actor, &[2; 32]).unwrap();
        // Tenures never filled in: unknown, not "from the start".
        let p = build(&hex::encode(G), &a, &receipt_view(BOB), 10).unwrap();
        assert_eq!(
            super::super::receipts::project("p1", &hex::encode(BOT), &p, &a),
            Err(CANNOT_CHECK)
        );
        let mut old = p.clone();
        old.current = false;
        let mut filled = a.clone();
        filled.since = tenures(&OWNER, &w.all());
        assert_eq!(
            super::super::receipts::project("p1", &hex::encode(BOT), &old, &filled),
            Err(CANNOT_CHECK)
        );
    }

    #[test]
    fn a_rejoin_a_new_device_or_another_profile_is_a_new_epoch() {
        let mut w = World::new();
        let first = receipt_access(&w, BOB, 2, BOB).unwrap();
        assert_ne!(
            receipt_access(&w, BOB, 9, BOB).unwrap()["epoch"],
            first["epoch"]
        );
        w.change(Change::Member {
            stay: BOB,
            present: false,
        });
        // Departed: no tenure, no reader.
        assert_eq!(receipt_access(&w, BOB, 2, BOB), Err(CANNOT_CHECK));
        w.change(member(BOB));
        let again = receipt_access(&w, BOB, 2, BOB).unwrap();
        assert_eq!(again["botOwnerSince"], 5);
        assert_ne!(again["epoch"], first["epoch"]);
    }

    const DESIGN: [u8; 16] = [40; 16];

    fn role(version: u32, members: &[[u8; 16]]) -> Change {
        Change::Role {
            role: DESIGN,
            version,
            members: members.to_vec(),
        }
    }

    /// Bob's (Sam's) join ID in Design as the policy source gives it now.
    fn joins_of(w: &World) -> BTreeMap<String, String> {
        let (state, last, _) = w.check(None).unwrap();
        let actor = Actor {
            member_id: hex::encode(OWNER),
            stay: hex::encode(OWNER),
        };
        let device = key(1).public_key().fingerprint();
        let a = access(&state, &genesis(), &w.all(), &last, actor, &device).unwrap();
        a.roles.into_iter().map(|r| (r.stay, r.join_id)).collect()
    }

    fn bob(w: &World) -> Result<String> {
        let (state, last, _) = w.check(None)?;
        joins_from(&state, &last, &w.all())
    }

    fn joins_from(
        state: &AccessState,
        last: &Receipt,
        entries: &[(Entry, Receipt)],
    ) -> Result<String> {
        let actor = Actor {
            member_id: hex::encode(OWNER),
            stay: hex::encode(OWNER),
        };
        let device = key(1).public_key().fingerprint();
        let a = access(state, &genesis(), entries, last, actor, &device)?;
        a.roles
            .into_iter()
            .find(|r| r.stay == hex::encode(BOB))
            .map(|r| r.join_id)
            .ok_or(CANNOT_CHECK)
    }

    /// Bob (Sam) in Design from the fourth confirmed entry.
    fn design() -> World {
        let mut w = World::new();
        w.change(role(1, &[BOB]));
        w
    }

    /// The owner's state over `w`, read on the owner's device.
    fn owner_state(w: &World) -> Result<PolicyState> {
        let (state, last, _) = w.check(None)?;
        let actor = Actor {
            member_id: hex::encode(OWNER),
            stay: hex::encode(OWNER),
        };
        let device = key(1).public_key().fingerprint();
        let a = access(&state, &genesis(), &w.all(), &last, actor, &device)?;
        build(&hex::encode(G), &a, &group_view(), 10)
    }

    #[test]
    fn a_right_to_an_empty_role_builds_and_one_to_a_removed_role_is_cannot_check() {
        let mut w = World::new();
        w.change(role(1, &[]));
        w.change(Change::Right(LogRight {
            id: [6; 16],
            version: 1,
            bot: BOT,
            ability: "answer".into(),
            to: vec![LogSubject::Role(DESIGN)],
        }));
        // Design exists with nobody in it: the state builds and the right
        // covers nobody.
        let s = owner_state(&w).unwrap();
        assert!(s.current);
        // The world already grants Bob by person ([5; 16]); this is [6; 16].
        let by_role = s
            .rights
            .iter()
            .find(|r| r.id == hex::encode([6u8; 16]))
            .unwrap_or_else(|| panic!("{:?}", s.rights));
        assert_eq!(
            by_role.to,
            vec![Subject::Role {
                role: hex::encode(DESIGN)
            }]
        );
        assert!(s.roles.iter().all(|r| r.role != hex::encode(DESIGN)));
        // Nobody gains it through Design (Bob holds the other right). The
        // bot's own owner asks it anyway, never as a holder ("Only me").
        assert!(!super::super::approval_source::may_ask(
            &s,
            &hex::encode(BOT),
            &hex::encode(KIM)
        ));
        let owns = s
            .bots
            .iter()
            .any(|b| b.id == hex::encode(BOT) && b.owner == Some(hex::encode(OWNER)) && !b.paused);
        assert_eq!(
            super::super::approval_source::may_ask(&s, &hex::encode(BOT), &hex::encode(OWNER)),
            owns
        );
        // Design is removed; the right still names it: unknown.
        w.change(Change::RoleRemoved {
            role: DESIGN,
            version: 2,
        });
        assert_eq!(owner_state(&w).err(), NO);
    }

    #[test]
    fn a_join_is_where_the_member_was_last_added() {
        let mut w = design();
        assert_eq!(bob(&w).unwrap(), join_id(&G, &DESIGN, &BOB, 4));
        // Adding Kim keeps Bob's join and starts Kim's.
        w.change(role(2, &[BOB, KIM]));
        assert_eq!(bob(&w).unwrap(), join_id(&G, &DESIGN, &BOB, 4));
        assert_eq!(
            joins_of(&w)[&hex::encode(KIM)],
            join_id(&G, &DESIGN, &KIM, 5)
        );
    }

    #[test]
    fn a_an_unrelated_edit_keeps_the_join() {
        let mut w = design();
        let first = bob(&w).unwrap();
        w.change(member([11; 16]));
        w.change(Change::Right(LogRight {
            id: [6; 16],
            version: 1,
            bot: BOT,
            ability: "answer".into(),
            to: vec![LogSubject::Everyone],
        }));
        assert_eq!(bob(&w).unwrap(), first);
    }

    #[test]
    fn b_leaving_the_role_and_coming_back_is_a_new_join() {
        let mut w = design();
        let first = bob(&w).unwrap();
        w.change(role(2, &[KIM]));
        assert_eq!(bob(&w).err(), NO);
        w.change(role(3, &[BOB, KIM]));
        let again = bob(&w).unwrap();
        assert_ne!(again, first);
        assert_eq!(again, join_id(&G, &DESIGN, &BOB, 6));
    }

    #[test]
    fn c_a_stale_restore_is_cannot_check_never_an_old_join() {
        let mut w = design();
        w.change(role(2, &[KIM]));
        w.change(role(3, &[BOB, KIM]));
        let (state, last, floor) = w.check(None).unwrap();
        // Keeper and witness restored to when Bob's first join was current:
        // the floor refuses it, so the old join never comes back.
        assert_eq!(design().check(Some(&floor)).err(), NO);
        // Current state with history replayed only up to an older head.
        let all = w.all();
        let older = &all[..4];
        assert_eq!(joins_from(&state, &last, older).err(), NO);
        let (_, old_last) = older.last().unwrap().clone();
        assert_eq!(joins_from(&state, &old_last, older).err(), NO);
    }

    #[test]
    fn d_an_ordinary_member_without_the_log_is_cannot_check() {
        let w = design();
        let (state, last, _) = w.check(None).unwrap();
        // log.since/log.head are editor-only: an ordinary member gets no
        // entries, and no join is inferred from the roster or role version.
        assert_eq!(joins_from(&state, &last, &[]).err(), NO);
        let (k, v) = (w.keeper.head(K).unwrap(), w.witness.head(W).unwrap());
        let ev = Evidence {
            keeper: (&k, &K),
            witness: (&v, &W),
        };
        assert_eq!(confirmed(&genesis(), &[], &ev, None).err(), NO);
    }

    #[test]
    fn a_join_id_is_the_personal_admission_definition() {
        // Computed independently from personal.rs `join_id`: SHA-256 over
        // length-prefixed (u64 big-endian) parts: domain, Group, role,
        // member, joined (u64 big-endian).
        assert_eq!(
            join_id(&G, &DESIGN, &BOB, 4),
            "80c3346f14a4c03f7961bbfae72fffda91ec52fec54e6ae94c7b75d13868dc7b"
        );
    }
}
