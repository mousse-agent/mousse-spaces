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
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spaces_client::{Ahead, GroupDirectory};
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
/// `owner_fenced`: the owner changed in a way that can't be verified
/// (`authority::owner_verified`); a verified change is no fence.
pub fn mode(genesis: Option<&GenesisRecord>, owner_fenced: bool, group: Id) -> Result<Mode> {
    let g = genesis.ok_or(CANNOT_CHECK)?;
    ensure(!owner_fenced && g.group == group)?;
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
    /// This reader's own personal bots, each with the latest record of its
    /// owner's sealed grants (`personal_io::sealed_rights`), if any.
    pub sealed: Vec<(Id, Option<(u64, super::personal::Admission)>)>,
}

/// The rights a personal bot of this reader's has, from its owner's sealed
/// record at exactly the server's `personal.rights.version`. None saved yet
/// (version 0, no record): nobody but its owner. Any other mismatch, a
/// stale record or a missing one: `cannot_check`.
fn sealed_rights(
    bot: &Id,
    server: Option<u64>,
    sealed: Option<&(u64, super::personal::Admission)>,
    members: &[spaces_client::Member],
    role_ids: &BTreeSet<Id>,
) -> Result<Vec<Right>> {
    let version = server.ok_or(CANNOT_CHECK)?;
    let Some((at, admission)) = sealed else {
        ensure(version == 0)?;
        return Ok(Vec::new());
    };
    ensure(*at == version)?;
    let mut out = Vec::with_capacity(admission.grants.len());
    for g in &admission.grants {
        let mut to = Vec::with_capacity(g.to.len());
        for s in &g.to {
            // A person who left holds nothing: their membership ended, and
            // rejoining never revives it. That is no reason to leave the
            // whole Group unchecked.
            if let Value::Object(m) = s {
                if m.get("role").is_none() {
                    let person = m
                        .get("person")
                        .and_then(Value::as_str)
                        .ok_or(CANNOT_CHECK)?;
                    if !members.iter().any(|x| hexs(&x.id) == person) {
                        continue;
                    }
                }
            }
            to.push(match s {
                Value::String(e) if e == "everyone" => Subject::Everyone,
                Value::Object(m) => {
                    if let Some(role) = m.get("role").and_then(Value::as_str) {
                        let id: Id = hex::decode(role)
                            .ok()
                            .and_then(|b| b.try_into().ok())
                            .ok_or(CANNOT_CHECK)?;
                        ensure(role_ids.contains(&id))?;
                        Subject::Role { role: role.into() }
                    } else {
                        let person = m
                            .get("person")
                            .and_then(Value::as_str)
                            .ok_or(CANNOT_CHECK)?;
                        let stay = m.get("stay").and_then(Value::as_str).ok_or(CANNOT_CHECK)?;
                        ensure(members.iter().any(|x| hexs(&x.id) == person))?;
                        Subject::Person {
                            person: person.into(),
                            stay: stay.into(),
                        }
                    }
                }
                _ => return Err(CANNOT_CHECK),
            });
        }
        let agreed: Vec<RoleMembership> = g
            .agreed
            .iter()
            .map(|j| RoleMembership {
                role: j.role.clone(),
                stay: j.stay.clone(),
                join_id: j.join_id.clone(),
            })
            .collect();
        out.push(Right {
            id: format!("{}:{}", hexs(bot), g.ability),
            version,
            bot: hexs(bot),
            ability: g.ability.clone(),
            ability_version: g.ability_version,
            scope: g.scope.clone(),
            to,
            agreed: (!agreed.is_empty()).then_some(agreed),
            group_owner: Some(g.group_owner.clone()),
            group_owner_term: None,
            alone: g.alone.then_some(true),
        });
    }
    Ok(out)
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
    let mut own_bots = Vec::new();
    for (bot, x) in &r.rights {
        ensure(x.owner == owner)?;
        // The server's projection must agree with this reader's role now.
        ensure(editor == x.allowed.is_none() || x.personal)?;
        // This reader's own personal bot: its owner's sealed grants, never
        // a server holder list (D2/D3).
        let own = d
            .bots
            .iter()
            .any(|b| b.id == *bot && b.personal && !b.inactive && b.owner_member_id == r.me);
        if own {
            ensure(x.personal)?;
            own_bots.push(hexs(bot));
            let sealed = r
                .sealed
                .iter()
                .find(|(b, _)| b == bot)
                .ok_or(CANNOT_CHECK)?;
            rights.extend(sealed_rights(
                bot,
                x.personal_version,
                sealed.1.as_ref(),
                &d.members,
                &role_ids,
            )?);
            continue;
        }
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
        own: own_bots,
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

/// How many rights are asked for together: their questions and answers fit the
/// buffers of a connection, so neither side waits for the other to read.
const TOGETHER: usize = 64;

/// A local-mode read on `client`. The sealed records of this reader's own
/// personal bots are left for the caller to read on the same connection
/// (`personal_io::OwnerRead::sealed`): that needs the profile.
async fn read_local(client: &mut super::private::Session<'_>, group: Id) -> Result<LocalRead> {
    ensure(client.supports_roles())?;
    let directory = client.group_directory().await?;
    let revision = client.revision().await?;
    let roles = client.roles().await?;
    let mut rights = Vec::with_capacity(directory.bots.len());
    for bots in directory.bots.chunks(TOGETHER) {
        let ahead: Vec<Ahead> = bots.iter().map(|b| Ahead::Right(b.id)).collect();
        client.read_ahead(&ahead).await;
        for b in bots {
            rights.push((b.id, client.answer_right(b.id).await?));
        }
    }
    Ok(LocalRead {
        group,
        me: client.member(),
        revision,
        directory,
        roles,
        rights,
        sealed: Vec::new(),
    })
}

/// The source `groups.owner.current|verified` use: the log path for a
/// keeper-named Group, local reads otherwise, decided once per state read.
pub struct GroupSource<'p> {
    pub profile: &'p mut crate::Profile,
    pub now: u64,
    /// The mode `access` found, and the view read with it in local mode.
    pub found: Option<(String, Mode, Option<View>)>,
    pub seen: Seen,
}

/// What `access` read besides, for a caller that goes on with it.
#[derive(Default)]
pub struct Seen {
    /// The owner's term, read before everything else.
    pub term: Option<u64>,
    /// In local mode, the directory the policy was built from.
    pub directory: Option<GroupDirectory>,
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
        // One connection for the genesis and, in local mode, every read after
        // it: each asks the server again, and a failure fails the read.
        let mut client = super::connect(&self.profile.groups, handle).await?;
        // What local mode reads next comes along.
        client
            .read_ahead(&[Ahead::Group, Ahead::Directory, Ahead::Roles])
            .await;
        let status = client.genesis_status().await?;
        self.seen = Seen {
            term: status.as_ref().and_then(|s| s.owner_term),
            directory: None,
        };
        let found = mode(
            status.as_ref().map(|s| &s.record),
            status
                .as_ref()
                .is_some_and(|s| !super::authority::owner_verified(s)),
            group,
        );
        if found != Ok(Mode::Local) {
            client.skip_ahead().await?;
        }
        match found? {
            Mode::Keeper => {
                drop(client);
                let a = self.native().access(handle).await?;
                self.found = Some((handle.to_owned(), Mode::Keeper, None));
                Ok(a)
            }
            Mode::Local => {
                let mut r = read_local(&mut client, group).await?;
                // The owner's sealed grants of each of this reader's personal bots.
                let mine: Vec<Id> = r
                    .directory
                    .bots
                    .iter()
                    .filter(|b| b.personal && b.owner_member_id == r.me && !b.inactive)
                    .map(|b| b.id)
                    .collect();
                if !mine.is_empty() {
                    let read = super::personal_io::OwnerRead::prepare(self.profile, handle)?;
                    r.sealed = read
                        .sealed(&mut client, handle, &r.directory, &mine)
                        .await?;
                }
                drop(client);
                let a = local_access(&r, handle, &device)?;
                let v = local_view(&r, handle)?;
                self.found = Some((handle.to_owned(), Mode::Local, Some(v)));
                self.seen.directory = Some(r.directory);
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
            picture: None,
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
                    unread_replies: 0,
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
            sealed: vec![],
        }
    }

    /// The same Group with the bot as the owner's personal bot, its server
    /// rights version at `server` and the owner's sealed record `sealed`.
    fn personal(server: Option<u64>, sealed: Option<(u64, Vec<Value>)>) -> LocalRead {
        let mut r = read(OWNER, 5, 3, false);
        r.directory.bots[0].personal = true;
        r.rights[0].1.personal = true;
        r.rights[0].1.personal_version = server;
        let record = sealed.map(|(v, to)| {
            let grant = json!({"ability":"answer","abilityVersion":1,"scope":[],"to":to,
                "groupOwner":hexs(&OWNER)});
            let admission = json!({"owner":hexs(&OWNER),"name":"Notes","about":"",
                "skills":[],"grants":[grant]});
            (v, serde_json::from_value(admission).unwrap())
        });
        r.sealed = vec![(BOT, record)];
        r
    }

    fn sam() -> Value {
        json!({"person":hexs(&SAM),"stay":hexs(&SAM)})
    }

    #[test]
    fn the_owners_personal_bot_has_its_sealed_grants() {
        let s = state(&personal(Some(2), Some((2, vec![sam()])))).unwrap();
        assert_eq!(s.rights.len(), 1, "{:?}", s.rights);
        assert_eq!(s.rights[0].to, vec![me(SAM)]);
        assert_eq!(s.rights[0].version, 2);
        // Nothing saved yet (version 0, no record): only its owner.
        assert!(state(&personal(Some(0), None)).unwrap().rights.is_empty());
    }

    /// The owner's personal bot after the Group was handed to Kim: the
    /// former owner is an ordinary member, and the sealed grant still names
    /// them as the Group owner it was saved under.
    fn handed(to: Vec<Value>) -> LocalRead {
        let mut r = personal(Some(2), Some((2, to)));
        for m in &mut r.directory.members {
            if m.id == OWNER {
                m.role = "member".into();
            }
            if m.id == KIM {
                m.role = "owner".into();
            }
        }
        r.rights[0].1.owner = KIM;
        r
    }

    #[test]
    fn after_a_transfer_the_new_owners_term_waits_on_the_bots_owner() {
        use super::super::agreements::{self, Decision, Kind, Outcome};
        let mut s = state(&handed(vec![json!({"role":hexs(&DESIGN)})])).unwrap();
        assert_eq!(s.group_owner, hexs(&KIM));
        // Their own bot's grant, whole: not cut to what they may ask.
        assert_eq!(s.rights.len(), 1, "{:?}", s.rights);
        assert_eq!(s.rights[0].to, vec![design()]);
        // Judged in Kim's term: the grant of the earlier term is not marked.
        super::super::agree::in_term(&mut s, 1);
        assert_eq!(s.rights[0].group_owner_term, None);
        let owner = hexs(&OWNER);
        let versions = [(hexs(&BOT), 2)].into();
        let waiting = agreements::pending(&s, &owner, &versions, &[]).unwrap();
        let office = waiting
            .iter()
            .find(|p| p.kind == Kind::NewGroupOwner)
            .unwrap_or_else(|| panic!("{waiting:?}"));
        assert_eq!(office.member_id, hexs(&KIM));
        // And decidable by the bot's owner.
        let yes = Decision {
            group_id: s.group.clone(),
            op_id: "office".into(),
            expected_version: 2,
            bot_id: hexs(&BOT),
            agreement_id: office.agreement_id.clone(),
            yes: true,
        };
        let out = agreements::decide(&s, &owner, 2, &yes, None);
        assert!(matches!(out, Ok(Outcome::Agreed(_))), "{out:?}");
        // In the original term, with the same owner, nothing of the sort waits.
        let mut first = state(&personal(Some(2), Some((2, vec![sam()])))).unwrap();
        super::super::agree::in_term(&mut first, 0);
        let none = agreements::pending(&first, &owner, &versions, &[]).unwrap();
        assert!(
            none.iter().all(|p| p.kind != Kind::NewGroupOwner),
            "{none:?}"
        );
    }

    /// The owner's view of the roster for the reply path (`may_answer`).
    fn shown() -> super::super::personal::Snapshot {
        super::super::personal::Snapshot {
            group_id: "h".into(),
            roles_version: 5,
            owner: hexs(&OWNER),
            group_owner: hexs(&OWNER),
            members: [OWNER, ADMIN, SAM, KIM]
                .iter()
                .map(|m| super::super::personal::Member {
                    member_id: hexs(m),
                    admin: *m == ADMIN,
                })
                .collect(),
            roles: vec![],
        }
    }

    /// The owner's personal bot as created from an admission that never set
    /// `answer`: its first sealed record, with the Only-me default written.
    fn created() -> LocalRead {
        let mut r = personal(Some(1), Some((1, vec![])));
        let admission = &mut r.sealed[0].1.as_mut().unwrap().1;
        admission.grants.clear();
        super::super::personal::only_me(admission, &shown());
        r
    }

    fn sealed_of(r: &LocalRead) -> super::super::personal::Admission {
        r.sealed[0].1.as_ref().unwrap().1.clone()
    }

    #[test]
    fn a_fresh_personal_bot_answers_its_owner_until_removed_or_paused() {
        use super::super::approval_source::may_ask;
        use super::super::personal_rights::may_answer;
        let (owner, bot, sam) = (hexs(&OWNER), hexs(&BOT), hexs(&SAM));
        // Fresh: Only me, written at creation. The owner can ask and is
        // answered; nobody else.
        let fresh = created();
        let s = state(&fresh).unwrap();
        assert_eq!(s.rights.len(), 1, "{:?}", s.rights);
        assert!(s.rights[0].to.is_empty());
        assert!(may_ask(&s, &bot, &owner));
        assert!(may_answer(&sealed_of(&fresh), &shown(), &owner, false));
        assert!(!may_ask(&s, &bot, &sam));
        assert!(!may_answer(&sealed_of(&fresh), &shown(), &sam, false));

        // The answer ability removed by a later save (version 2): the owner
        // can neither ask nor be answered. Nothing brings it back.
        let mut removed = personal(Some(2), Some((2, vec![])));
        removed.sealed[0].1.as_mut().unwrap().1.grants.clear();
        let s = state(&removed).unwrap();
        assert!(s.rights.is_empty(), "{:?}", s.rights);
        assert!(!may_ask(&s, &bot, &owner));
        assert!(!may_answer(&sealed_of(&removed), &shown(), &owner, false));

        // Paused (inactive): neither. Its rights are not its owner's to use,
        // and the reply path refuses it too.
        let mut paused = created();
        paused.directory.bots[0].inactive = true;
        assert!(state(&paused).map_or(true, |s| !may_ask(&s, &bot, &owner)));
        assert!(!may_answer(&sealed_of(&paused), &shown(), &owner, true));

        // A stale record is still cannot_check, never permission.
        let mut stale = created();
        stale.rights[0].1.personal_version = Some(2);
        assert_eq!(state(&stale).err(), NO);
    }

    #[test]
    fn a_stale_or_missing_sealed_record_is_cannot_check() {
        // The server moved to 3; the record read is still 2.
        assert_eq!(state(&personal(Some(3), Some((2, vec![sam()])))).err(), NO);
        // The server has a version but no record could be read.
        assert_eq!(state(&personal(Some(1), None)).err(), NO);
        // No server version for a personal bot.
        assert_eq!(state(&personal(None, Some((1, vec![sam()])))).err(), NO);
    }

    #[test]
    fn a_former_member_in_an_up_to_date_record_holds_nothing() {
        // The record is at the server's version but names someone who left:
        // they hold nothing, and the Group stays checked (a480263).
        let gone = json!({"person":hexs(&[9; 16]),"stay":hexs(&[9; 16])});
        let s = state(&personal(Some(1), Some((1, vec![gone, sam()])))).unwrap();
        assert_eq!(s.rights.len(), 1, "{:?}", s.rights);
        assert_eq!(s.rights[0].to, vec![me(SAM)]);
        // A stale record naming them is still refused.
        let gone = json!({"person":hexs(&[9; 16]),"stay":hexs(&[9; 16])});
        assert_eq!(state(&personal(Some(2), Some((1, vec![gone])))).err(), NO);
    }

    #[test]
    fn a_revoked_grant_is_gone_at_the_next_version() {
        let before = state(&personal(Some(2), Some((2, vec![sam()])))).unwrap();
        assert_eq!(before.rights[0].to, vec![me(SAM)]);
        // The owner saved again without Sam: version 3, nobody named.
        let after = state(&personal(Some(3), Some((3, vec![])))).unwrap();
        assert_eq!(after.rights.len(), 1);
        assert!(after.rights[0].to.is_empty());
        assert_ne!(before.rights_version, after.rights_version);
    }

    #[test]
    fn a_grant_narrowed_to_an_empty_role_verifies_and_lets_nobody_ask() {
        const EMPTY: Id = [41; 16];
        let before = state(&personal(Some(2), Some((2, vec![sam()])))).unwrap();
        let mut r = personal(Some(3), Some((3, vec![json!({"role":hexs(&EMPTY)})])));
        r.roles.roles.push(Role {
            id: EMPTY,
            name: "Nobody yet".into(),
            members: vec![],
            joined: vec![],
        });
        let after = state(&r).unwrap();
        assert!(after.current);
        assert_eq!(after.rights.len(), 1, "{:?}", after.rights);
        assert_eq!(
            after.rights[0].to,
            vec![Subject::Role { role: hexs(&EMPTY) }]
        );
        assert_ne!(before.rights_version, after.rights_version);
        let bot = hexs(&BOT);
        // Nobody gains it through the role; the bot's owner still asks it,
        // as under "Only me", while its answer right stands.
        for who in [ADMIN, SAM, KIM] {
            assert!(
                !crate::groups::approval_source::may_ask(&after, &bot, &hexs(&who)),
                "{who:?} may not ask"
            );
        }
        assert!(crate::groups::approval_source::may_ask(
            &after,
            &bot,
            &hexs(&OWNER)
        ));
        // A role the server does not list is still refused.
        let mut gone = personal(Some(3), Some((3, vec![json!({"role":hexs(&EMPTY)})])));
        gone.roles.roles.retain(|x| x.id != EMPTY);
        assert_eq!(state(&gone).err(), NO);
    }

    #[test]
    fn private_answers_is_in_the_catalogue() {
        let v = local_view(&read(OWNER, 5, 3, true), "h").unwrap();
        assert!(v
            .abilities
            .iter()
            .any(|a| a.id == "private_answers" && a.version == 1));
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

    /// A person named in the owner's sealed grant who has since left holds
    /// nothing, and the rest of the grant still stands: the Group's state
    /// is not left unchecked.
    #[test]
    fn a_departed_person_in_a_sealed_grant_holds_nothing() {
        let jo = hexs(&[4; 16]);
        let sam = hexs(&[5; 16]);
        let admission: super::super::personal::Admission = serde_json::from_value(json!({
            "owner": hexs(&[3; 16]), "name": "Notes", "about": "", "skills": [],
            "grants": [{"ability": "answer", "abilityVersion": 1, "scope": [],
                "to": [{"person": jo, "stay": jo}, {"person": sam, "stay": sam}],
                "groupOwner": hexs(&[3; 16])}]
        }))
        .unwrap();
        let member = |n: u8| spaces_client::Member {
            id: [n; 16],
            name: "x".into(),
            role: "member".into(),
            picture: None,
        };
        // Jo left: only Sam is a member now.
        let members = vec![member(3), member(5)];
        let rights = sealed_rights(
            &[9; 16],
            Some(1),
            Some(&(1, admission)),
            &members,
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(rights.len(), 1);
        assert_eq!(
            rights[0].to,
            vec![Subject::Person {
                person: sam.clone(),
                stay: sam
            }]
        );
    }
}
