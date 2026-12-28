//! Policy for Groups in normal single-server operation (local mode): the
//! Group's verified genesis names no keepers, so its access state is the
//! server's own reads at one store revision. Draft, not activated.
//!
//! - [`mode`] decides per call from the verified genesis: keepers named →
//!   [`Mode::Keeper`] (the log path, `policy_source::NativeSource`, exactly
//!   as before); none named → [`Mode::Local`]; no verified genesis or an
//!   owner change → `cannot_check`.
//! - [`local_access`] and [`local_view`] build from ONE [`LocalRead`]:
//!   the directory (roster, bots, channels), `role.list` with each member's
//!   join revision (key 4) and every bot's `right.read`, all at the same
//!   revision. A read at another revision is mixed: `cannot_check`. A
//!   revoked right is gone at the next read; nothing is cached across calls.
//! - Readers who may not edit get the server's projection: whether they
//!   may ask, never who else may.
//! - Join IDs are personal admission's `join_id` over the server revision
//!   at the member's last addition to the role. A role whose joins the
//!   server didn't send (no `personal-v0`) is `cannot_check`.
//! - No recovery floor, no keeper receipt: `Authority::Server`.
use super::policy::{
    Access, Authority, Member, PolicySource, Right, RoleMembership, Subject, VerifiedStep, View,
};
use super::policy_source::{view, NativeSource};
use super::requests::Actor;
use crate::{Failure, Result};
use groups_log::DeviceId;
use serde_json::json;
use sha2::{Digest, Sha256};
use spaces_client::GroupDirectory;
use spaces_core::wire::genesis::GenesisRecord;
use spaces_core::wire::roles::{RightRead, RoleList};
use spaces_core::Id;
use std::collections::{BTreeMap, BTreeSet};

const CANNOT_CHECK: Failure = Failure("cannot_check");

fn ensure(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(CANNOT_CHECK)
    }
}

/// How a Group's access state is verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Keeper,
    Local,
}

/// From the Group's verified genesis (`group.info` field 6) only.
pub fn mode(genesis: Option<&GenesisRecord>, owner_changed: bool, group: Id) -> Result<Mode> {
    let g = genesis.ok_or(CANNOT_CHECK)?;
    ensure(!owner_changed && g.group == group)?;
    Ok(match g.keepers {
        Some(_) => Mode::Keeper,
        None => Mode::Local,
    })
}

/// One set of live reads on one session.
pub struct LocalRead {
    pub group: Id,
    pub me: Id,
    pub revision: u64,
    pub directory: GroupDirectory,
    pub roles: RoleList,
    /// Every bot in the directory, with its `right.read`.
    pub rights: Vec<(Id, RightRead)>,
}

fn hexs(id: &Id) -> String {
    hex::encode(id)
}

/// Map one read to [`Access`] for this reader (see the module doc).
pub fn local_access(r: &LocalRead, handle: &str, device: &DeviceId) -> Result<Access> {
    let d = &r.directory;
    ensure(d.group_id == r.group && d.my_member_id == r.me)?;
    // All at the one revision this read was made at.
    ensure(
        r.roles.revision == r.revision && r.rights.iter().all(|(_, x)| x.revision == r.revision),
    )?;
    let mut owner = None;
    let mut members = Vec::with_capacity(d.members.len());
    for m in &d.members {
        let admin = match m.role.as_str() {
            "owner" => {
                ensure(owner.replace(m.id).is_none())?;
                false
            }
            "admin" => true,
            "member" => false,
            _ => return Err(CANNOT_CHECK),
        };
        members.push(Member {
            member_id: hexs(&m.id),
            stay: hexs(&m.id),
            guest: None,
            admin: admin.then_some(true),
        });
    }
    let owner = owner.ok_or(CANNOT_CHECK)?;
    let me = d
        .members
        .iter()
        .find(|m| m.id == r.me)
        .ok_or(CANNOT_CHECK)?;
    let editor = matches!(me.role.as_str(), "owner" | "admin");

    let mut roles = Vec::new();
    let mut role_ids = BTreeSet::new();
    for role in &r.roles.roles {
        role_ids.insert(role.id);
        // One join revision per member, from the server, or no check.
        ensure(role.joined.len() == role.members.len())?;
        for (m, joined) in role.members.iter().zip(&role.joined) {
            ensure(d.members.iter().any(|x| x.id == *m) && *joined <= r.revision)?;
            roles.push(RoleMembership {
                role: hexs(&role.id),
                stay: hexs(m),
                join_id: super::personal::join_id(&r.group, &role.id, m, *joined),
            });
        }
    }

    // Exactly the directory's bots, each read once.
    let bots: BTreeSet<Id> = d.bots.iter().map(|b| b.id).collect();
    let read: BTreeSet<Id> = r.rights.iter().map(|(b, _)| *b).collect();
    ensure(bots == read && read.len() == r.rights.len())?;
    let mut rights = Vec::new();
    for (bot, x) in &r.rights {
        ensure(x.owner == owner)?;
        // The server's projection must agree with this reader's role now.
        ensure(editor == x.allowed.is_none() || x.personal)?;
        let to = match (&x.right, x.allowed) {
            (Some(right), None) => {
                let mut to = Vec::new();
                if right.everyone {
                    to.push(Subject::Everyone);
                }
                for role in &right.roles {
                    ensure(role_ids.contains(role))?;
                    to.push(Subject::Role { role: hexs(role) });
                }
                for p in &right.people {
                    ensure(d.members.iter().any(|m| m.id == *p))?;
                    to.push(Subject::Person {
                        person: hexs(p),
                        stay: hexs(p),
                    });
                }
                to
            }
            (_, Some(true)) => vec![Subject::Person {
                person: hexs(&r.me),
                stay: hexs(&r.me),
            }],
            (None, None) | (_, Some(false)) => continue,
        };
        rights.push(Right {
            id: format!("{}:answer", hexs(bot)),
            version: r.revision,
            bot: hexs(bot),
            ability: "answer".into(),
            ability_version: 1,
            scope: Vec::new(),
            to,
            agreed: None,
            group_owner: Some(hexs(&owner)),
            group_owner_term: None,
            alone: None,
        });
    }

    let body = serde_json::to_vec(&json!({"members":members,"roles":roles,"rights":rights}))
        .map_err(|_| CANNOT_CHECK)?;
    let head = hex::encode(
        Sha256::new()
            .chain_update(b"mousse local access v1")
            .chain_update(r.revision.to_be_bytes())
            .chain_update(&body)
            .finalize(),
    );
    Ok(Access {
        authority: Authority::Server,
        group: handle.to_owned(),
        group_owner: hexs(&owner),
        reader: Actor {
            member_id: hexs(&r.me),
            stay: hexs(&r.me),
        },
        editor,
        members,
        roles,
        rights,
        position: r.revision,
        head,
        receipt: None,
        device: hex::encode(device),
        // When each membership started isn't in these reads: unknown.
        since: BTreeMap::new(),
    })
}

/// The Group view from the same read.
pub fn local_view(r: &LocalRead, handle: &str) -> Result<View> {
    let mut v = view(&hexs(&r.group), &r.directory, r.revision)?;
    v.group = handle.to_owned();
    Ok(v)
}

async fn read_local(profile: &mut crate::Profile, handle: &str, group: Id) -> Result<LocalRead> {
    let mut client = super::connect(&profile.groups, handle).await?;
    ensure(client.supports_roles())?;
    let directory = client.group_directory().await?;
    let revision = client.revision();
    let roles = client.roles().await?;
    let mut rights = Vec::with_capacity(directory.bots.len());
    for b in &directory.bots {
        rights.push((b.id, client.answer_right(b.id).await?));
    }
    Ok(LocalRead {
        group,
        me: client.member(),
        revision,
        directory,
        roles,
        rights,
    })
}

/// The source `groups.owner.current|verified` use: the log path for a
/// keeper-named Group, local reads otherwise, decided once per state read.
pub struct GroupSource<'p> {
    pub profile: &'p mut crate::Profile,
    pub now: u64,
    /// The mode `access` found, and the view read with it in local mode.
    pub found: Option<(String, Mode, Option<View>)>,
}

impl GroupSource<'_> {
    fn native(&mut self) -> NativeSource<'_> {
        NativeSource {
            profile: &mut *self.profile,
            now: self.now,
        }
    }
}

impl PolicySource for GroupSource<'_> {
    async fn access(&mut self, handle: &str) -> Result<Access> {
        use spaces_core::wire::SpaceSigner;
        self.found = None;
        let b = self
            .profile
            .groups
            .iter()
            .find(|g| g.handle == handle)
            .ok_or(CANNOT_CHECK)?;
        let (group, device) = (b.group, b.public_key().fingerprint());
        let status = super::connect(&self.profile.groups, handle)
            .await?
            .genesis_status()
            .await?;
        let found = mode(
            status.as_ref().map(|s| &s.record),
            status.as_ref().is_some_and(|s| s.owner_changed),
            group,
        )?;
        match found {
            Mode::Keeper => {
                let a = self.native().access(handle).await?;
                self.found = Some((handle.to_owned(), Mode::Keeper, None));
                Ok(a)
            }
            Mode::Local => {
                let r = read_local(&mut *self.profile, handle, group).await?;
                let a = local_access(&r, handle, &device)?;
                let v = local_view(&r, handle)?;
                self.found = Some((handle.to_owned(), Mode::Local, Some(v)));
                Ok(a)
            }
        }
    }

    async fn view(&mut self, handle: &str) -> Result<View> {
        match self.found.take() {
            Some((h, Mode::Keeper, None)) if h == handle => self.native().view(handle).await,
            Some((h, Mode::Local, Some(v))) if h == handle => Ok(v),
            // No access read first, another Group or another mode: mixed.
            _ => Err(CANNOT_CHECK),
        }
    }

    /// Local mode has no candidate keys for other members' devices or for
    /// bots, so a chain can't be verified there yet.
    async fn verified_step(
        &mut self,
        handle: &str,
        request: &str,
        step: Option<&str>,
    ) -> Result<VerifiedStep> {
        self.native().verified_step(handle, request, step).await
    }

    fn now(&self) -> u64 {
        self.now
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::policy::build;
    use spaces_client::{Bot, ChannelSummary, GroupInfo, Member as Person};
    use spaces_core::rights::{AnswerRight, Role};
    use spaces_core::wire::genesis::Keepers;

    const G: Id = [9; 16];
    const OWNER: Id = [1; 16];
    const ADMIN: Id = [2; 16];
    const SAM: Id = [3; 16];
    const KIM: Id = [4; 16];
    const BOT: Id = [7; 16];
    const DESIGN: Id = [40; 16];
    const NO: Option<Failure> = Some(CANNOT_CHECK);

    fn person(id: Id, role: &str) -> Person {
        Person {
            id,
            name: "n".into(),
            role: role.into(),
        }
    }

    /// A Group at `rev`: Sam in Design since `sam_joined`, the bot's answer
    /// right to Design (or nobody), read by `me`.
    fn read(me: Id, rev: u64, sam_joined: u64, right: bool) -> LocalRead {
        let editor = me == OWNER || me == ADMIN;
        let held = right.then(|| AnswerRight {
            everyone: false,
            roles: vec![DESIGN],
            people: vec![],
        });
        let allowed = (!editor).then(|| right && me == SAM);
        LocalRead {
            group: G,
            me,
            revision: rev,
            directory: GroupDirectory {
                group_id: G,
                my_member_id: me,
                role: "member".into(),
                settings: GroupInfo {
                    name: "Atlas".into(),
                    revision: rev,
                    retention_days: 0,
                    members_can_add_channels: false,
                    members_can_invite: false,
                },
                channels: vec![ChannelSummary {
                    id: [8; 16],
                    name: "general".into(),
                    is_general: true,
                    head: 0,
                    floor: 0,
                    max_read: None,
                }],
                members: vec![
                    person(OWNER, "owner"),
                    person(ADMIN, "admin"),
                    person(SAM, "member"),
                    person(KIM, "member"),
                ],
                bots: vec![Bot {
                    id: BOT,
                    name: "Helper".into(),
                    owner_member_id: OWNER,
                    online: true,
                    look: None,
                    inactive: false,
                    personal: false,
                }],
            },
            roles: RoleList {
                revision: rev,
                roles: vec![Role {
                    id: DESIGN,
                    name: "Design".into(),
                    members: vec![SAM],
                    joined: vec![sam_joined],
                }],
            },
            rights: vec![(
                BOT,
                RightRead {
                    revision: rev,
                    right: if editor { held } else { None },
                    owner: OWNER,
                    allowed,
                    personal: false,
                    personal_version: None,
                },
            )],
        }
    }

    fn state(r: &LocalRead) -> Result<crate::groups::policy::PolicyState> {
        let a = local_access(r, "h", &[5; 32])?;
        build("h", &a, &local_view(r, "h")?, 10)
    }

    fn design() -> Subject {
        Subject::Role {
            role: hexs(&DESIGN),
        }
    }

    fn me(id: Id) -> Subject {
        Subject::Person {
            person: hexs(&id),
            stay: hexs(&id),
        }
    }

    #[test]
    fn the_owner_and_an_admin_see_who_holds_a_right() {
        for who in [OWNER, ADMIN] {
            let s = state(&read(who, 5, 3, true)).unwrap();
            assert!(s.current);
            assert_eq!(s.group_owner, hexs(&OWNER));
            assert_eq!(s.rights.len(), 1);
            assert_eq!(s.rights[0].to, vec![design()]);
            assert!(s.rights_version.starts_with("server:5:"));
        }
    }

    #[test]
    fn a_member_gets_only_the_servers_projection() {
        // Sam may ask: one right, naming only Sam.
        let sam = state(&read(SAM, 5, 3, true)).unwrap();
        assert_eq!(sam.rights.len(), 1);
        assert_eq!(sam.rights[0].to, vec![me(SAM)]);
        // Kim may not: no right, and nothing about who holds it.
        let kim = state(&read(KIM, 5, 3, true)).unwrap();
        assert!(kim.rights.is_empty());
        // A member shown holders is a stale or wrong projection.
        let mut wrong = read(KIM, 5, 3, true);
        wrong.rights[0].1.right = Some(AnswerRight::default());
        wrong.rights[0].1.allowed = None;
        assert_eq!(state(&wrong).err(), NO);
    }

    #[test]
    fn a_revocation_shows_at_the_next_read() {
        let before = state(&read(SAM, 5, 3, true)).unwrap();
        assert_eq!(before.rights.len(), 1);
        let after = state(&read(SAM, 6, 3, false)).unwrap();
        assert!(after.rights.is_empty());
        assert_ne!(before.rights_version, after.rights_version);
        // The right read before the revocation, mixed into a newer read.
        let mut mixed = read(SAM, 6, 3, false);
        mixed.rights = read(SAM, 5, 3, true).rights;
        assert_eq!(state(&mixed).err(), NO);
        let mut mixed = read(OWNER, 6, 3, true);
        mixed.roles.revision = 5;
        assert_eq!(state(&mixed).err(), NO);
    }

    fn genesis(keepers: bool) -> GenesisRecord {
        let k = |n: u8| {
            mousse_net_core::identity::SoftwareKey::from_secret_bytes(&[n; 32])
                .unwrap()
                .public_key()
        };
        GenesisRecord {
            group: G,
            owner_device: k(1),
            owner_stay: OWNER,
            writer: [60; 32],
            created_at: 1,
            keepers: keepers.then(|| Keepers {
                keeper: k(99),
                witness: k(97),
            }),
            local: !keepers,
        }
    }

    #[test]
    fn a_keeper_named_group_takes_the_log_path() {
        assert_eq!(mode(Some(&genesis(true)), false, G), Ok(Mode::Keeper));
        assert_eq!(mode(Some(&genesis(false)), false, G), Ok(Mode::Local));
    }

    #[test]
    fn an_unknown_or_mixed_mode_is_cannot_check() {
        // No verified genesis, an owner change, another Group's genesis.
        assert_eq!(mode(None, false, G).err(), NO);
        assert_eq!(mode(Some(&genesis(false)), true, G).err(), NO);
        assert_eq!(mode(Some(&genesis(false)), false, [8; 16]).err(), NO);
        // A role whose joins the server didn't send.
        let mut r = read(OWNER, 5, 3, true);
        r.roles.roles[0].joined.clear();
        assert_eq!(state(&r).err(), NO);
        // An unknown role, or two owners.
        let mut r = read(OWNER, 5, 3, true);
        r.directory.members[3].role = "guest".into();
        assert_eq!(state(&r).err(), NO);
        let mut r = read(OWNER, 5, 3, true);
        r.directory.members[1].role = "owner".into();
        assert_eq!(state(&r).err(), NO);
        // A bot the rights weren't read for.
        let mut r = read(OWNER, 5, 3, true);
        r.rights.clear();
        assert_eq!(state(&r).err(), NO);
    }

    fn sams_join(r: &LocalRead) -> String {
        state(r)
            .unwrap()
            .roles
            .into_iter()
            .find(|m| m.stay == hexs(&SAM))
            .unwrap()
            .join_id
    }

    #[test]
    fn a_local_join_lasts_until_the_member_leaves_the_role() {
        let first = sams_join(&read(OWNER, 5, 3, true));
        assert_eq!(first, super::super::personal::join_id(&G, &DESIGN, &SAM, 3));
        // An unrelated edit moves the revision, not Sam's join.
        assert_eq!(sams_join(&read(OWNER, 9, 3, true)), first);
        // Kim added to Design: Sam's join stays, Kim's starts.
        let mut r = read(OWNER, 10, 3, true);
        r.roles.roles[0].members = vec![SAM, KIM];
        r.roles.roles[0].joined = vec![3, 10];
        assert_eq!(sams_join(&r), first);
        // Sam left Design and came back at 12: a new join.
        let again = sams_join(&read(OWNER, 12, 12, true));
        assert_ne!(again, first);
        // A join from the future of this read can't be checked.
        assert_eq!(state(&read(OWNER, 5, 6, true)).err(), NO);
    }
}
