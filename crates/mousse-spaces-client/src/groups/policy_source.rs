//! The verified native inputs of [`super::policy`]. Draft, not activated.
//!
//! - [`confirmed`] folds keeper-confirmed access-log entries from the
//!   Group's verified genesis with `groups_log::fold::fold` (every receipt
//!   checked against the keeper key) and then requires a fresh keeper head
//!   proof at exactly that position and head, under this device's nonce.
//! - [`access`] maps that state to [`Access`]; [`view`] maps the Group
//!   directory read on an authenticated session; [`ABILITIES`] is the fixed
//!   local catalogue (desktop `abilities/personal.ts`).
//! - [`verified_step`] checks a signed request chain with
//!   `spaces_core::wire::requests::verify_chain`.
//!
//! Blockers (no protocol is invented here; nothing is faked):
//! 1. No member-facing frame serves access-log entries, receipts or a head
//!    proof. The keeper's `Since`/`Head` (`groups_log::net`) admit only the
//!    one service key, and no Spaces frame relays them.
//! 2. The verified genesis (`wire::genesis::GenesisRecord`) names no keeper
//!    key, so a receipt can't be checked against anything the owner signed.
//! 3. No member-facing frame serves other members' device keys or bot keys
//!    (`requests::Keys`); `requests.check` is the server's own verdict.
//! 4. The owner stream stores the signed slip (`Stored.slip`) but not the
//!    signed steps, so a chain can't be re-verified from it.
//!
//! Until those land, [`Unavailable`] is the only [`PolicySource`]: every
//! call is `cannot_check`.
use super::policy::{
    Ability, AbilityKind, Access, Bot, External, Member, Place, PlaceKind, PolicySource, Right,
    RoleMembership, Subject, VerifiedStep, View,
};
use super::requests::Actor;
use crate::{Failure, Result};
use groups_log::entry::{Entry, Subject as LogSubject};
use groups_log::fold::{fold, AccessState};
use groups_log::gate::{fresh, Check, Witness};
use groups_log::keeper::{HeadProof, Receipt};
use groups_log::DeviceId;
use sha2::{Digest, Sha256};
use spaces_client::GroupDirectory;
use spaces_core::wire::genesis::GenesisRecord;
use spaces_core::wire::requests::{verify_chain, Keys};
use spaces_core::PublicKey;
use std::collections::BTreeSet;

const CANNOT_CHECK: Failure = Failure("cannot_check");

fn ensure(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(CANNOT_CHECK)
    }
}

// ——— Access ———

/// What this device knows of the keeper: its key (blocker 2: from the
/// verified genesis once it names one) and the newest position it has seen.
pub struct KeeperView<'a> {
    pub key: &'a PublicKey,
    pub witness: &'a Witness,
}

/// Fold confirmed entries (blocker 1: from a member-facing `log.since`)
/// from the verified genesis, then check a fresh head proof (`log.head`)
/// under `nonce`. Any receipt that fails, a gap, a rollback below the
/// witness or a head that moved is `cannot_check`.
pub fn confirmed(
    genesis: &GenesisRecord,
    entries: &[(Entry, Receipt)],
    keeper: &KeeperView,
    proof: &HeadProof,
    nonce: &[u8; 32],
) -> Result<(AccessState, Receipt)> {
    let start = AccessState::genesis(
        genesis.group,
        &genesis.owner_device,
        genesis.owner_stay,
        genesis.writer,
    );
    let state = fold(&start, entries, keeper.key).map_err(|_| CANNOT_CHECK)?;
    // A Group with no confirmed entry has no receipt to pin: hold.
    let (_, last) = entries.last().ok_or(CANNOT_CHECK)?;
    let check = Check {
        proof,
        nonce,
        keeper: keeper.key,
        witness: keeper.witness,
    };
    fresh(&state, &check).map_err(|_| CANNOT_CHECK)?;
    ensure(proof.position == state.position && proof.head == state.head)?;
    ensure(last.position == state.position && last.head == state.head)?;
    Ok((state, last.clone()))
}

/// A stay in the log is the membership's member ID (`GenesisRecord.owner_stay`).
fn stay(id: &[u8; 16]) -> String {
    hex::encode(id)
}

/// The log keeps a role's version and members, not each addition: this ID
/// names the role version that includes the stay, so an agreement bound
/// to it lapses on any change to the role (fails closed).
fn join_id(role: &[u8; 16], version: u32, member: &[u8; 16]) -> String {
    hex::encode(
        Sha256::new()
            .chain_update(b"mousse role join v1")
            .chain_update(role)
            .chain_update(version.to_be_bytes())
            .chain_update(member)
            .finalize(),
    )
}

fn catalogued(ability: &str) -> Option<&'static Spec> {
    ABILITIES.iter().find(|s| s.id == ability)
}

/// Map folded state to [`Access`] for this reader. `device` is the
/// fingerprint of the key this session authenticated with.
pub fn access(
    state: &AccessState,
    genesis: &GenesisRecord,
    last: &Receipt,
    reader: Actor,
    device: &DeviceId,
) -> Result<Access> {
    ensure(state.group == genesis.group && state.members.contains(&genesis.owner_stay))?;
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
    for (role, (version, held)) in &state.roles {
        for s in held {
            roles.push(RoleMembership {
                role: hex::encode(role),
                stay: stay(s),
                join_id: join_id(role, *version, s),
            });
        }
    }
    let mut rights = Vec::with_capacity(state.rights.len());
    for r in state.rights.values() {
        // A right for an ability outside the catalogue can't be checked.
        let spec = catalogued(&r.ability).ok_or(CANNOT_CHECK)?;
        let to =
            r.to.iter()
                .map(|s| match s {
                    LogSubject::Everyone => Subject::Everyone,
                    LogSubject::Role(id) => Subject::Role {
                        role: hex::encode(id),
                    },
                    LogSubject::Person(s) => Subject::Person {
                        person: stay(s),
                        stay: stay(s),
                    },
                })
                .collect();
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
            alone: None,
        });
    }
    Ok(Access {
        group: hex::encode(state.group),
        group_owner: stay(&genesis.owner_stay),
        reader,
        editor,
        members,
        roles,
        rights,
        position: state.position,
        head: hex::encode(state.head),
        receipt: Some((last.position, hex::encode(last.head))),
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
pub const ABILITIES: [Spec; 3] = [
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

/// Most confirmed entries one fold reads.
const MAX_LOG: usize = 64 * 1024;

/// The newest confirmed position this device has seen for a Group. It only
/// moves forward, so a keeper or relay that answers with less is a rollback.
fn last_seen(db: &rusqlite::Connection, scope: &str) -> Result<u64> {
    db.execute(
        "CREATE TABLE IF NOT EXISTS log_seen (scope TEXT PRIMARY KEY, position INTEGER NOT NULL) STRICT",
        [],
    )?;
    let at: Option<i64> = rusqlite::OptionalExtension::optional(db.query_row(
        "SELECT position FROM log_seen WHERE scope=?",
        [scope],
        |r| r.get(0),
    ))?;
    u64::try_from(at.unwrap_or(0)).map_err(|_| CANNOT_CHECK)
}

fn saw(db: &rusqlite::Connection, scope: &str, position: u64) -> Result<()> {
    let at = i64::try_from(position).map_err(|_| CANNOT_CHECK)?;
    db.execute(
        "INSERT INTO log_seen VALUES(?1,?2)
         ON CONFLICT(scope) DO UPDATE SET position=max(position, excluded.position)",
        rusqlite::params![scope, at],
    )?;
    Ok(())
}

/// The keeper's key from the owner-signed keeper record (stage4-keeperkey).
/// Until that record can be read and verified here, there is no key to
/// check a receipt against: `cannot_check`.
async fn keeper_key(
    _client: &mut spaces_client::Client<'_, crate::profile::Binding>,
    _genesis: &GenesisRecord,
) -> Result<PublicKey> {
    Err(CANNOT_CHECK)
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
        let keeper = keeper_key(&mut client, &genesis.record).await?;
        let entries = client.log_all(0, MAX_LOG).await?;
        let (proof, nonce) = client.log_head().await?;
        let witness = Witness {
            position: last_seen(&self.profile.db, handle)?,
        };
        let view = KeeperView {
            key: &keeper,
            witness: &witness,
        };
        let (state, last) = confirmed(&genesis.record, &entries, &view, &proof, &nonce)?;
        saw(&self.profile.db, handle, state.position)?;
        let me = hex::encode(client.member());
        let reader = Actor {
            member_id: me.clone(),
            stay: me,
        };
        let mut a = access(&state, &genesis.record, &last, reader, &device)?;
        a.group = handle.to_owned();
        Ok(a)
    }

    async fn view(&mut self, handle: &str) -> Result<View> {
        let group = self.binding(handle)?.group;
        let mut client = super::connect(&self.profile.groups, handle).await?;
        let d = client.group_directory().await?;
        let mut v = view(&hex::encode(group), &d, client.revision())?;
        v.group = handle.to_owned();
        Ok(v)
    }

    /// The asker's and bots' current keys can't be derived here: the log
    /// holds memberships and admin devices, the roster no keys, and
    /// `device.list` only this member's own devices (blocker 3).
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

    const G: [u8; 16] = [9; 16];
    const OWNER: [u8; 16] = [1; 16];
    const BOB: [u8; 16] = [2; 16];
    const KIM: [u8; 16] = [3; 16];
    const BOT: [u8; 16] = [7; 16];
    const SERVER: DeviceId = [60; 32];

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
            keepers: None,
            local: false,
        }
    }

    struct World {
        keeper: MemoryKeeper,
        op: u8,
    }

    impl World {
        fn new() -> Self {
            let g = genesis();
            let start = AccessState::genesis(G, &g.owner_device, OWNER, SERVER);
            let mut w = Self {
                keeper: MemoryKeeper::new(key(99), start),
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
        fn change(&mut self, change: Change) {
            self.op += 1;
            let seen = self.keeper.state().seen();
            let e = Entry::sign(&key(1), G, [self.op; 16], seen, change);
            let generation = self.keeper.state().generation;
            self.keeper.append(&e, generation).unwrap();
        }
        fn all(&self) -> Vec<(Entry, Receipt)> {
            self.keeper.since(0).unwrap()
        }
        fn proof(&self, nonce: [u8; 32]) -> HeadProof {
            self.keeper.head(nonce).unwrap()
        }
    }

    fn check(
        entries: &[(Entry, Receipt)],
        seen: u64,
        proof: &HeadProof,
        nonce: &[u8; 32],
    ) -> Result<(AccessState, Receipt)> {
        let k = key(99).public_key();
        let witness = Witness { position: seen };
        let view = KeeperView {
            key: &k,
            witness: &witness,
        };
        confirmed(&genesis(), entries, &view, proof, nonce)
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
        let nonce = [4; 32];
        let (state, last) = check(&w.all(), 0, &w.proof(nonce), &nonce)?;
        let actor = Actor {
            member_id: hex::encode(reader),
            stay: hex::encode(reader),
        };
        let a = access(&state, &genesis(), &last, actor, &device)?;
        build(&hex::encode(G), &a, &group_view(), 10)
    }

    #[test]
    fn a_gap_in_the_log_is_cannot_check() {
        let w = World::new();
        let nonce = [4; 32];
        let mut all = w.all();
        assert!(check(&all, 0, &w.proof(nonce), &nonce).is_ok());
        all.remove(1);
        assert_eq!(
            check(&all, 0, &w.proof(nonce), &nonce).err(),
            Some(CANNOT_CHECK)
        );
    }

    #[test]
    fn a_rollback_below_the_last_seen_is_cannot_check() {
        let w = World::new();
        let nonce = [4; 32];
        let all = w.all();
        let n = all.len() as u64;
        assert!(check(&all, n, &w.proof(nonce), &nonce).is_ok());
        assert_eq!(
            check(&all, n + 1, &w.proof(nonce), &nonce).err(),
            Some(CANNOT_CHECK)
        );
    }

    #[test]
    fn a_stale_or_replayed_head_proof_is_cannot_check() {
        let mut w = World::new();
        let nonce = [4; 32];
        let old = w.all();
        // The keeper moved on after this device read the entries.
        w.change(Change::Member {
            stay: [11; 16],
            present: true,
        });
        assert_eq!(
            check(&old, 0, &w.proof(nonce), &nonce).err(),
            Some(CANNOT_CHECK)
        );
        // A proof under another nonce is a replay.
        let all = w.all();
        assert_eq!(
            check(&all, 0, &w.proof([5; 32]), &nonce).err(),
            Some(CANNOT_CHECK)
        );
        // An empty log has no receipt to pin.
        assert_eq!(
            check(&[], 0, &w.proof(nonce), &nonce).err(),
            Some(CANNOT_CHECK)
        );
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
        assert_eq!(state_for([12; 16], device).err(), Some(CANNOT_CHECK));
    }
}
