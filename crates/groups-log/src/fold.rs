//! The pure decision from confirmed entries to the Group's access state.
//!
//! Only entries the keeper confirmed count: each comes with its receipt, which
//! names the entry, the head before it and the writer generation. A pending
//! change gives nobody anything.

use crate::entry::{Change, Entry, Right, Seen, Subject};
use crate::keeper::Receipt;
use crate::{digest, DeviceId, Error, GroupId, Hash, RightId, RoleId, Stay};
use mousse_net_core::identity::PublicKey;
use std::collections::{BTreeMap, BTreeSet};

const GENESIS: &[u8] = b"mousse groups-log genesis v1";
const HEAD: &[u8] = b"mousse groups-log head v1";

/// The head after `entry` is appended at `prev`.
pub fn next_head(prev: &Hash, entry: &Hash) -> Hash {
    let mut bytes = prev.to_vec();
    bytes.extend_from_slice(entry);
    digest(HEAD, &bytes)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessState {
    pub group: GroupId,
    /// How many entries are confirmed, and the hash chain over them.
    pub position: u64,
    pub head: Hash,
    pub generation: u64,
    /// The one device that may write under `generation`.
    pub writer: DeviceId,
    pub owner: DeviceId,
    pub admins: BTreeSet<DeviceId>,
    pub members: BTreeSet<Stay>,
    /// The confirmed devices of each present member. Only these are served.
    /// The owner's creating device is the owner's first; every other device
    /// is added by a confirmed [`Change::Device`].
    pub devices: BTreeMap<Stay, BTreeSet<DeviceId>>,
    /// Role -> (version, members).
    pub roles: BTreeMap<RoleId, (u32, BTreeSet<Stay>)>,
    pub rights: BTreeMap<RightId, Right>,
    /// The last version of each role or right, also after removal, so an old
    /// version can't come back.
    role_versions: BTreeMap<RoleId, u32>,
    right_versions: BTreeMap<RightId, u32>,
}

impl AccessState {
    /// A new Group: its owner's device and membership, and its first
    /// writer, generation 1.
    pub fn genesis(group: GroupId, owner: &PublicKey, owner_stay: Stay, writer: DeviceId) -> Self {
        let owner = owner.fingerprint();
        let mut bytes = group.to_vec();
        bytes.extend_from_slice(&owner);
        bytes.extend_from_slice(&owner_stay);
        bytes.extend_from_slice(&writer);
        Self {
            group,
            position: 0,
            head: digest(GENESIS, &bytes),
            generation: 1,
            writer,
            owner,
            admins: BTreeSet::new(),
            members: BTreeSet::from([owner_stay]),
            devices: BTreeMap::from([(owner_stay, BTreeSet::from([owner]))]),
            roles: BTreeMap::new(),
            rights: BTreeMap::new(),
            role_versions: BTreeMap::new(),
            right_versions: BTreeMap::new(),
        }
    }

    /// Where an entry made now must say it saw the log.
    pub fn seen(&self) -> Seen {
        Seen {
            position: self.position,
            head: self.head,
        }
    }

    fn may_administer(&self, device: &DeviceId) -> bool {
        *device == self.owner || self.admins.contains(device)
    }

    /// Whether `device` is a confirmed device of present member `stay`.
    pub fn device_present(&self, stay: &Stay, device: &DeviceId) -> bool {
        self.members.contains(stay)
            && self
                .devices
                .get(stay)
                .is_some_and(|devices| devices.contains(device))
    }

    /// Whether `stay` holds `right` now, through Everyone, by name or through
    /// a role as it is now.
    pub fn holds(&self, right: &RightId, stay: &Stay) -> bool {
        let Some(r) = self.rights.get(right) else {
            return false;
        };
        self.members.contains(stay)
            && r.to.iter().any(|s| match s {
                Subject::Everyone => true,
                Subject::Person(p) => p == stay,
                Subject::Role(role) => self
                    .roles
                    .get(role)
                    .is_some_and(|(_, members)| members.contains(stay)),
            })
    }

    /// Check one entry against this state, without a receipt, and return the
    /// state after it. The keeper runs this before it confirms anything, so
    /// the confirmed log never holds a change that devices would refuse.
    pub fn apply(&self, entry: &Entry) -> Result<Self, Error> {
        entry.verify()?;
        if entry.group != self.group {
            return Err(Error::Invalid);
        }
        if entry.seen != self.seen() {
            return Err(Error::OutOfOrder);
        }
        let author = entry.author_id();
        let allowed = match &entry.change {
            Change::Admin { .. } => author == self.owner,
            // A member's own confirmed device, or the owner or an admin.
            Change::Device { stay, .. } => {
                self.may_administer(&author) || self.device_present(stay, &author)
            }
            _ => self.may_administer(&author),
        };
        if !allowed {
            return Err(Error::NotAllowed);
        }
        let mut next = self.clone();
        match &entry.change {
            Change::Member {
                stay,
                present: true,
            } => {
                if !next.members.insert(*stay) {
                    return Err(Error::StaleVersion);
                }
            }
            Change::Member {
                stay,
                present: false,
            } => {
                if !next.members.remove(stay) {
                    return Err(Error::StaleVersion);
                }
                // Leaving ends every device, role and right given by name.
                next.devices.remove(stay);
                for (_, members) in next.roles.values_mut() {
                    members.remove(stay);
                }
                for r in next.rights.values_mut() {
                    r.to.retain(|s| *s != Subject::Person(*stay));
                }
            }
            Change::Admin { device, present } => {
                if *device == next.owner {
                    return Err(Error::NotAllowed);
                }
                let changed = if *present {
                    next.admins.insert(*device)
                } else {
                    next.admins.remove(device)
                };
                if !changed {
                    return Err(Error::StaleVersion);
                }
            }
            Change::Role {
                role,
                version,
                members,
            } => {
                bump(&mut next.role_versions, role, *version)?;
                if members.iter().any(|m| !next.members.contains(m)) {
                    return Err(Error::Invalid);
                }
                next.roles
                    .insert(*role, (*version, members.iter().copied().collect()));
            }
            Change::RoleRemoved { role, version } => {
                bump(&mut next.role_versions, role, *version)?;
                if next.roles.remove(role).is_none() {
                    return Err(Error::StaleVersion);
                }
            }
            Change::Right(r) => {
                bump(&mut next.right_versions, &r.id, r.version)?;
                // It names only roles and people that exist now.
                let unknown = r.to.iter().any(|s| match s {
                    Subject::Everyone => false,
                    Subject::Role(role) => !next.roles.contains_key(role),
                    Subject::Person(p) => !next.members.contains(p),
                });
                if unknown {
                    return Err(Error::Invalid);
                }
                next.rights.insert(r.id, r.clone());
            }
            Change::RightRevoked { right, version } => {
                bump(&mut next.right_versions, right, *version)?;
                if next.rights.remove(right).is_none() {
                    return Err(Error::StaleVersion);
                }
            }
            Change::Device {
                stay,
                device,
                present,
            } => {
                if !next.members.contains(stay) {
                    return Err(Error::Invalid);
                }
                if *present {
                    // One device acts for one member only.
                    let elsewhere = next
                        .devices
                        .iter()
                        .any(|(s, d)| s != stay && d.contains(device));
                    if elsewhere {
                        return Err(Error::Invalid);
                    }
                    if !next.devices.entry(*stay).or_default().insert(*device) {
                        return Err(Error::StaleVersion);
                    }
                } else {
                    // The owner's device stays: a new one comes in first,
                    // through a fence or an owner change, not here.
                    if *device == next.owner {
                        return Err(Error::NotAllowed);
                    }
                    let removed = next.devices.get_mut(stay).is_some_and(|d| d.remove(device));
                    if !removed {
                        return Err(Error::StaleVersion);
                    }
                    // A device that no longer acts for anyone administers
                    // nothing either.
                    next.admins.remove(device);
                }
            }
            Change::Fence { generation, writer } => {
                if *generation != next.generation + 1 {
                    return Err(Error::StaleVersion);
                }
                if *writer == next.writer {
                    return Err(Error::Invalid);
                }
            }
        }
        let entry_hash = entry.hash();
        next.position += 1;
        next.head = next_head(&self.head, &entry_hash);
        if let Change::Fence { generation, writer } = entry.change {
            next.generation = generation;
            next.writer = writer;
        }
        Ok(next)
    }
}

fn bump<K: Ord + Copy>(seen: &mut BTreeMap<K, u32>, id: &K, version: u32) -> Result<(), Error> {
    if seen.get(id).is_some_and(|v| *v >= version) {
        return Err(Error::StaleVersion);
    }
    seen.insert(*id, version);
    Ok(())
}

/// Apply confirmed entries in order. Any entry without a matching receipt
/// from `keeper`, or out of order, stops the fold: the caller holds.
pub fn fold(
    prev: &AccessState,
    confirmed: &[(Entry, Receipt)],
    keeper: &PublicKey,
) -> Result<AccessState, Error> {
    let mut state = prev.clone();
    for (entry, receipt) in confirmed {
        receipt.verify(keeper)?;
        if receipt.group != state.group
            || receipt.prev != state.head
            || receipt.position != state.position + 1
            || receipt.generation != state.generation
            || receipt.entry != entry.hash()
        {
            return Err(Error::OutOfOrder);
        }
        let next = state.apply(entry)?;
        if next.head != receipt.head {
            return Err(Error::Invalid);
        }
        state = next;
    }
    Ok(state)
}
