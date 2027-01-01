//! Roles and a Group bot's `answer` right (permissions plan, stage 3).
//!
//! Versions are the Group revision as a JSON number. Who holds a right is
//! shown only to the owner and admins; the server sends anyone else just
//! whether they may ask, and this maps it to the contract's shape.

use super::{commands, connect, fixed, object, private::Session, Profile};
use crate::{Failure, Result, INVALID};
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_client::{Ahead, GroupDirectory};
use spaces_core::{
    rights::AnswerRight,
    wire::{roles::RightRead, Action},
    Id,
};

/// JSON numbers are exact up to here.
const SAFE: u64 = (1 << 53) - 1;
const UNSUPPORTED: Failure = Failure("unsupported");
const STALE: Failure = Failure("stale_revision");

fn version(n: u64) -> Result<Value> {
    if n > SAFE {
        return Err(INVALID);
    }
    Ok(json!(n))
}

fn expected(n: u64) -> Result<u64> {
    if n > SAFE {
        return Err(INVALID);
    }
    Ok(n)
}

/// A role created under this opId always gets the same ID.
fn derived_role(group: &str, op: &str) -> Id {
    use sha2::{Digest, Sha256};
    let digest = Sha256::new()
        .chain_update(b"mousse role v1")
        .chain_update(group.as_bytes())
        .chain_update([0])
        .chain_update(op.as_bytes())
        .finalize();
    digest[..16].try_into().unwrap_or([0; 16])
}

fn ids(list: &[String]) -> Result<Vec<Id>> {
    let mut out = list
        .iter()
        .map(|s| fixed::<16>(s))
        .collect::<Result<Vec<Id>>>()?;
    out.sort_unstable();
    if out.windows(2).any(|w| w[0] == w[1]) {
        return Err(INVALID);
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Group {
    group_id: String,
}

/// `groups.features`: a Group, and the opt-ins that add reply keys.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct FeaturesRequest {
    group_id: String,
    /// Opt in to `accountDevices` in the reply: whether this Group's server
    /// echoed `account-devices`. Without it the reply keeps its earlier
    /// shape, which strict readers check key by key.
    #[serde(default)]
    account_devices: bool,
}

/// Whether this member is the owner or an admin, read on `client`.
async fn editor(client: &mut spaces_client::Client<'_, crate::profile::Binding>) -> Result<bool> {
    Ok(edits(&client.group_directory().await?))
}

fn edits(d: &GroupDirectory) -> bool {
    matches!(d.role.as_str(), "owner" | "admin")
}

async fn roles_of(profile: &mut Profile, group: &str) -> Result<Value> {
    let mut client = connect(&profile.groups, group).await?;
    if !client.supports_roles() {
        return Err(UNSUPPORTED);
    }
    let can_edit = editor(&mut client).await?;
    let list = client.roles().await?;
    let roles: Vec<Value> = list
        .roles
        .iter()
        .map(|r| {
            json!({"roleId":hex::encode(r.id),"name":r.name,
                "memberIds":r.members.iter().map(hex::encode).collect::<Vec<_>>()})
        })
        .collect();
    Ok(json!({"groupId":group,"version":version(list.revision)?,"roles":roles,"canEdit":can_edit}))
}

/// `groups.roles.list`
pub(super) async fn list(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Group = object(input)?;
    roles_of(profile, &req.group_id).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SaveRole {
    group_id: String,
    op_id: String,
    expected_version: u64,
    #[serde(default)]
    role_id: Option<String>,
    name: String,
    member_ids: Vec<String>,
}

/// `groups.roles.save`: create (no roleId) or replace a role.
pub(super) async fn save(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: SaveRole = object(input)?;
    if !commands::token(&req.op_id) {
        return Err(INVALID);
    }
    let expected = expected(req.expected_version)?;
    let role = match &req.role_id {
        Some(id) => fixed::<16>(id)?,
        None => derived_role(&req.group_id, &req.op_id),
    };
    let members = ids(&req.member_ids)?;
    let name = spaces_core::read_label(&req.name).map_err(|_| Failure("invalid_name"))?;
    let request = json!({"kind":"roles.save","expectedVersion":expected,"roleId":hex::encode(role),
        "name":name,"memberIds":members.iter().map(hex::encode).collect::<Vec<_>>()});
    commands::execute(
        &mut profile.db,
        &profile.groups,
        &req.group_id,
        &req.op_id,
        &request.to_string(),
        expected,
        Some(Action::SaveRole {
            role,
            name,
            members,
        }),
    )
    .await?;
    roles_of(profile, &req.group_id).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RemoveRole {
    group_id: String,
    op_id: String,
    expected_version: u64,
    role_id: String,
}

/// `groups.roles.remove`
pub(super) async fn remove(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: RemoveRole = object(input)?;
    if !commands::token(&req.op_id) {
        return Err(INVALID);
    }
    let expected = expected(req.expected_version)?;
    let role = fixed::<16>(&req.role_id)?;
    let request = json!({"kind":"roles.remove","expectedVersion":expected,"roleId":req.role_id});
    commands::execute(
        &mut profile.db,
        &profile.groups,
        &req.group_id,
        &req.op_id,
        &request.to_string(),
        expected,
        Some(Action::RemoveRole(role)),
    )
    .await?;
    roles_of(profile, &req.group_id).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Bot {
    group_id: String,
    bot_id: String,
    /// Internal, owner only, desktop version 2 only: the runner's view of
    /// the sealed record. Refused for anyone else (`access_denied`).
    #[serde(default)]
    include_runner: bool,
}

fn holders(r: &AnswerRight) -> Vec<Value> {
    let mut to = Vec::new();
    if r.everyone {
        to.push(json!({"kind":"everyone"}));
    }
    to.extend(
        r.roles
            .iter()
            .map(|id| json!({"kind":"role","roleId":hex::encode(id)})),
    );
    to.extend(
        r.people
            .iter()
            .map(|id| json!({"kind":"person","memberId":hex::encode(id)})),
    );
    to
}

/// By Group handle: the latest Group revision at which this device saw its
/// access change (a revision event on a watch). A read made before it may
/// show a holder list to someone demoted since: it is discarded.
static SEEN: std::sync::Mutex<std::collections::BTreeMap<String, u64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// The Group changed at `revision`: older reads of who holds what are late.
pub(super) fn saw_change(handle: &str, revision: u64) {
    if let Ok(mut seen) = SEEN.lock() {
        let at = seen.entry(handle.to_owned()).or_default();
        *at = (*at).max(revision);
    }
}

/// A read at `revision` is late when the Group is known to have changed since.
fn late(handle: &str, revision: u64) -> bool {
    SEEN.lock()
        .is_ok_and(|seen| seen.get(handle).is_some_and(|at| revision < *at))
}

/// The server's projection of `bot`'s rights, read on `client`.
async fn rights_on(client: &mut Session<'_>, group: &str, bot_hex: &str) -> Result<Value> {
    let bot = fixed::<16>(bot_hex)?;
    if !client.supports_roles() {
        return Err(UNSUPPORTED);
    }
    let read = client.answer_right(bot).await?;
    // A reply older than a change this device saw is discarded, never shown:
    // it may name holders to someone no longer allowed to see them.
    if late(group, read.revision) {
        return Err(STALE);
    }
    project(group, bot_hex, &read)
}

/// The contract's `BotRights` for one server read. `personal` is the bot's
/// signed kind from the server (`personal-v0`), never local inference: a
/// server without it has only Group bots. `set` is true exactly
/// when the server has a committed right for the bot, also an empty one
/// (granted to nobody). Without one, `set` is false and nobody holds
/// anything: the same as granted to nobody, and no other list stands in.
fn project(group: &str, bot_hex: &str, read: &RightRead) -> Result<Value> {
    let answer = |to: Vec<Value>| json!({"abilityId":"answer","kind":"answer","version":1,"to":to});
    let can_edit = read.allowed.is_none();
    let abilities = match (&read.right, read.allowed) {
        // An editor sees who holds it.
        (Some(r), None) => vec![answer(holders(r))],
        (None, None) => vec![answer(vec![])],
        // Anyone else sees only what they can use, without holders. With no
        // right saved nobody may ask, so there is nothing to show.
        (Some(_), Some(true)) => vec![answer(vec![])],
        (None, Some(_)) | (Some(_), Some(false)) => vec![],
    };
    Ok(
        json!({"groupId":group,"botId":bot_hex,"version":version(read.revision)?,
        "personal":read.personal,"set":read.right.is_some(),"abilities":abilities,
        "groupOwner":hex::encode(read.owner),"canEdit":can_edit}),
    )
}

/// A save is confirmed only by a readback that carries `set: true`: one
/// without a committed right cannot show the save took effect.
fn confirmed(readback: Value) -> Result<Value> {
    if readback["set"] == true {
        Ok(readback)
    } else {
        Err(STALE)
    }
}

/// `groups.rights.read`
pub(super) async fn read(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Bot = object(input)?;
    if req.include_runner {
        if !owns_personal(profile, &req.group_id, &req.bot_id).await? {
            return Err(crate::DENIED);
        }
        return super::personal_io::runner_read(profile, &req.group_id, &req.bot_id).await;
    }
    // One connection for the whole read: each phase asks the server again
    // on it, and a failure in any phase fails the read.
    let id = fixed::<16>(&req.bot_id)?;
    let mut client = connect(&profile.groups, &req.group_id).await?;
    // The owner of a personal bot reads its sealed record; anyone else gets
    // the server's projection, which never carries a personal bot's holders.
    if owns_personal_on(&mut client, id).await? {
        let read = super::personal_io::OwnerRead::prepare(profile, &req.group_id)?;
        return read.run(&mut client, &req.group_id, &req.bot_id).await;
    }
    rights_on(&mut client, &req.group_id, &req.bot_id).await
}

/// Whether `bot` is this member's own personal bot, by the server's signed
/// kind and owner.
pub(super) async fn owns_personal(profile: &mut Profile, group: &str, bot: &str) -> Result<bool> {
    let id = fixed::<16>(bot)?;
    let mut client = connect(&profile.groups, group).await?;
    owns_personal_on(&mut client, id).await
}

/// [`owns_personal`], read on `client`.
async fn owns_personal_on(client: &mut Session<'_>, id: Id) -> Result<bool> {
    if !client.supports_personal() {
        return Ok(false);
    }
    let d = client.group_directory().await?;
    Ok(d.bots
        .iter()
        .any(|b| b.id == id && b.personal && b.owner_member_id == d.my_member_id))
}

/// Whether `bot` is a personal bot at all, by the server's signed kind.
pub(super) async fn is_personal(profile: &mut Profile, group: &str, bot: Id) -> Result<bool> {
    let mut client = connect(&profile.groups, group).await?;
    Ok(client.supports_personal() && client.answer_right(bot).await?.personal)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", tag = "kind")]
enum Holder {
    #[serde(rename = "everyone")]
    Everyone,
    #[serde(rename = "role", rename_all = "camelCase")]
    Role { role_id: String },
    #[serde(rename = "person", rename_all = "camelCase")]
    Person { member_id: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Ability {
    ability_id: String,
    version: u64,
    to: Vec<Holder>,
    /// `BotRightsChange` fields of calendar abilities: never on `answer`.
    #[serde(default)]
    scope: Option<Vec<String>>,
    #[serde(default)]
    tools: Option<Vec<Value>>,
    #[serde(default)]
    alone: Option<bool>,
}

/// The contract's `BotRightsChange & Change`. `about` and `skills` are the
/// owner's own words and choices: accepted, never sent to the Group server
/// (no native home yet). `rolesVersion` is required for a personal bot.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SaveRights {
    group_id: String,
    op_id: String,
    expected_version: u64,
    bot_id: String,
    abilities: Vec<Ability>,
    #[serde(default)]
    roles_version: Option<u64>,
    #[serde(default)]
    about: Option<String>,
    #[serde(default)]
    skills: Option<Vec<String>>,
    #[serde(default)]
    private_answers: Option<Vec<Holder>>,
}

/// `groups.rights.save`: only the `answer` ability's holders can change.
pub(super) async fn save_rights(profile: &mut Profile, input: &str) -> Result<Value> {
    // A personal bot's choices go only to its owner's sealed record.
    let raw: Value = serde_json::from_str(input).map_err(|_| INVALID)?;
    let (Some(group), Some(bot)) = (raw["groupId"].as_str(), raw["botId"].as_str()) else {
        return Err(INVALID);
    };
    if is_personal(profile, group, fixed::<16>(bot)?).await? {
        if !owns_personal(profile, group, bot).await? {
            return Err(crate::DENIED);
        }
        return super::personal_io::owner_save(profile, input).await;
    }
    let req: SaveRights = object(input)?;
    if !commands::token(&req.op_id) {
        return Err(INVALID);
    }
    let expected = expected(req.expected_version)?;
    let bot = fixed::<16>(&req.bot_id)?;
    let [ability] = req.abilities.as_slice() else {
        return Err(INVALID);
    };
    if ability.ability_id != "answer"
        || ability.version != 1
        || ability.scope.as_ref().is_some_and(|s| !s.is_empty())
        || ability.tools.is_some()
        || ability.alone == Some(true)
        || req.private_answers.as_ref().is_some_and(|p| !p.is_empty())
        || req.about.as_ref().is_some_and(|a| a.len() > 4096)
        || req.skills.as_ref().is_some_and(|s| s.len() > 64)
    {
        return Err(INVALID);
    }
    let mut right = AnswerRight::default();
    let (mut roles, mut people) = (Vec::new(), Vec::new());
    for h in &ability.to {
        match h {
            Holder::Everyone if !right.everyone => right.everyone = true,
            Holder::Everyone => return Err(INVALID),
            Holder::Role { role_id } => roles.push(role_id.clone()),
            Holder::Person { member_id } => people.push(member_id.clone()),
        }
    }
    right.roles = ids(&roles)?;
    right.people = ids(&people)?;
    // A Group bot: editors only, roles stay roles.
    if req.roles_version.is_some_and(|v| v != expected)
        || req.private_answers.as_ref().is_some_and(|p| !p.is_empty())
        || req.skills.as_ref().is_some_and(|s| !s.is_empty())
        || req.about.as_ref().is_some_and(|a| !a.is_empty())
    {
        // Nothing native keeps a Group bot's about or skills: refused, not
        // dropped.
        return Err(if req.roles_version.is_some_and(|v| v != expected) {
            STALE
        } else {
            INVALID
        });
    }
    let to = holders(&right);
    let request =
        json!({"kind":"rights.save","expectedVersion":expected,"botId":req.bot_id,"to":to});
    commands::execute(
        &mut profile.db,
        &profile.groups,
        &req.group_id,
        &req.op_id,
        &request.to_string(),
        expected,
        Some(Action::SetAnswerRight { bot, right }),
    )
    .await?;
    let mut client = connect(&profile.groups, &req.group_id).await?;
    confirmed(rights_on(&mut client, &req.group_id, &req.bot_id).await?)
}

/// The permission methods this client implements at all.
pub const METHODS: [&str; 27] = [
    // A private server the person confirms from a link: no Group needed.
    "groups.server.review",
    "groups.server.trust",
    "groups.features",
    "groups.roles.list",
    "groups.roles.save",
    "groups.roles.remove",
    "groups.rights.read",
    "groups.rights.save",
    "groups.private.channels",
    "groups.private.list",
    "groups.private.start",
    "groups.private.open",
    "groups.private.history",
    "groups.private.send",
    "groups.private.people",
    "groups.private.preview",
    "groups.private.status",
    "groups.requests.list",
    "groups.requests.cancel",
    "groups.requests.confirm",
    "groups.requests.mine",
    "groups.approvals.list",
    "groups.approvals.decide",
    "groups.approvals.revise",
    "groups.approvals.end",
    "groups.rights.agree",
    "groups.receipts.list",
];

/// `groups.features`: what works in this Group for this person now. Only
/// what this Group's own server has; edits only for the owner and admins.
pub(super) async fn features(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: FeaturesRequest = object(input)?;
    // Approvals need the Group's policy state to verify now; read it before
    // this Group's session holds the profile.
    let now = spaces_client::now()?;
    let policy = super::owner_ops::policy_in_term(profile, &req.group_id, now).await;
    let runs = super::owner_ops::runs_personal(&profile.db, &req.group_id);
    let mut client = connect(&profile.groups, &req.group_id).await?;
    let (term, known) = policy.map_or((None, None), |(_, term, d)| (Some(term), d));
    // Everything below is decided on these two, read once: the genesis now,
    // and the policy's directory if the Group is still at its version.
    let mut ahead = vec![Ahead::Group];
    if let Some(d) = &known {
        ahead.push(Ahead::Group);
        // The last thing asked below, where it is.
        let general = d.channels.first();
        let general = general.filter(|_| !super::private::refused(&req.group_id));
        ahead.extend(general.map(|c| Ahead::Private(c.id)));
    } else {
        ahead.push(Ahead::Directory);
    }
    client.read_ahead(&ahead).await;
    let genesis = client.genesis_status().await.ok().flatten();
    let genesis = genesis.as_ref();
    let revision = match &known {
        Some(_) => client.group_info().await.ok().map(|i| i.revision),
        None => None,
    };
    let d = match known {
        Some(d) if revision == Some(d.settings.revision) => Ok(d),
        _ => client.group_directory().await,
    };
    let d = if client.supports_roles() {
        Some(d?)
    } else {
        d.ok()
    };
    // The policy holds only if the owner's term is still the same after it.
    let policy_verified = term.is_some() && genesis.and_then(|g| g.owner_term) == term;
    let mut methods = vec!["groups.features", "groups.audience"];
    // Only when this Group's server echoed `reactions-v1`.
    if super::reactions::offered(&client) {
        methods.extend(super::reactions::METHODS);
    }
    // A reply may name its revision only where this Group's server echoed
    // `guarded-send-v1`; the send checks it again on its own connection.
    if client.supports_guarded() {
        methods.push("groups.bots.reply.guarded");
    }
    let mut personal = false;
    if let Some(d) = d.as_ref().filter(|_| client.supports_roles()) {
        methods.extend(["groups.roles.list", "groups.rights.read"]);
        let editor = edits(d);
        if editor {
            methods.extend([
                "groups.roles.save",
                "groups.roles.remove",
                "groups.rights.save",
            ]);
        }
        // Personal bots, where this Group's signed genesis supports them.
        // A personal bot's owner saves its rights, editor or not.
        personal = super::personal_io::offered(&client, genesis, editor);
        if personal {
            if !editor {
                methods.push("groups.rights.save");
            }
            methods.extend(super::personal_io::PERSONAL_METHODS);
        }
    }
    // Only when this Group's server echoed `private-v0`. `private` is for the
    // handover warning only; it is left out when not known.
    let (private, offer) =
        super::private::features(&mut client, &req.group_id, d.as_ref(), genesis).await?;
    let private_offered = !private.is_empty();
    methods.extend(private);
    // Owner-stream methods: a version 2 desktop session (hosted Groups
    // visible only there), self-hosted or hosted, and only with private and
    // the owner stream both offered on this Group's session.
    let hosted = profile
        .groups
        .iter()
        .any(|g| g.handle == req.group_id && g.hosted().is_some());
    let (owner, owner_tools) = super::owner_ops::owner_features(
        profile.hosted_visible,
        hosted,
        private_offered,
        client.supports_owner_stream(),
    );
    methods.extend(owner);
    // Requests and approvals: only where this Group's effects can be
    // verified now (a Local or Keepers genesis, the owner stream offered).
    let authority = super::authority::Authority::of(genesis, client.group(), &client.server_key());
    let requests = super::owner_ops::request_features(
        private_offered,
        client.supports_owner_stream(),
        authority.known(),
        policy_verified,
    );
    let approvals = requests.contains(&"groups.approvals.list");
    methods.extend(requests);
    // The bot's draft calls ride the owner's version 2 path: approvals
    // offered, personal bots offered, and a personal bot of theirs run here.
    methods.extend(super::owner_ops::policy_features(
        profile.hosted_visible,
        hosted,
        private_offered && client.supports_owner_stream() && authority.known(),
        policy_verified,
        approvals && personal && runs,
    ));
    // Agreements and receipts live in this member's sealed owner stream and
    // need a verified authority for it: a Local or Keepers genesis, owner
    // unchanged. Agreements also need personal bots (and, under keepers, an
    // editor, as `personal_io::offered` decides).
    let stream = private_offered && client.supports_owner_stream();
    let verified = super::receipt_log::authority(genesis);
    if stream && verified.is_some() {
        if personal {
            methods.push("groups.rights.agree");
        }
        methods.push("groups.receipts.list");
        if profile.hosted_visible && !hosted {
            methods.push("groups.owner.receipt");
            // Who may read needs membership starts, which only the keeper
            // log records.
            if verified == Some(super::receipt_log::Verified::Keepers) {
                methods.push("groups.owner.access");
            }
        }
    }
    // Files, only where this Group's server echoed `files-v1`.
    if client.supports_files() {
        methods.extend(super::files::METHODS);
    }
    let mut out = json!({ "methods": methods });
    if owner_tools {
        out["ownerTools"] = json!(true);
    }
    if let Some(offer) = offer {
        out["private"] = json!(offer);
    }
    if req.account_devices {
        out["accountDevices"] = json!(client.serves_account_devices());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_holder_list_read_before_a_change_seen_is_late() {
        let h = "h-late";
        assert!(!late(h, 3));
        saw_change(h, 5);
        assert!(late(h, 4));
        assert!(!late(h, 5) && !late(h, 6));
        // Never backwards.
        saw_change(h, 2);
        assert!(late(h, 4));
    }

    use super::*;

    const BOT: &str = "02020202020202020202020202020202";

    fn read(right: Option<AnswerRight>, allowed: Option<bool>) -> RightRead {
        RightRead {
            revision: 7,
            right,
            owner: [1; 16],
            allowed,
            personal: false,
            personal_version: None,
        }
    }

    #[test]
    fn an_empty_committed_right_is_set_with_no_holders() {
        let v = project("g1", BOT, &read(Some(AnswerRight::default()), None)).unwrap();
        assert_eq!(v["set"], true);
        assert_eq!(v["abilities"][0]["to"], json!([]));
    }

    #[test]
    fn no_committed_right_is_not_set_and_holds_nobody() {
        let v = project("g1", BOT, &read(None, None)).unwrap();
        assert_ne!(v["set"], true);
        assert!(v["abilities"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["to"] == json!([])));
        // A reader who may not edit sees nothing to use.
        let v = project("g1", BOT, &read(None, Some(false))).unwrap();
        assert_ne!(v["set"], true);
        assert_eq!(v["abilities"], json!([]));
    }

    #[test]
    fn holders_show_only_for_a_committed_right() {
        let right = AnswerRight {
            everyone: true,
            ..AnswerRight::default()
        };
        let v = project("g1", BOT, &read(Some(right), None)).unwrap();
        assert_eq!(v["set"], true);
        assert_eq!(v["abilities"][0]["to"], json!([{"kind":"everyone"}]));
    }

    #[test]
    fn a_save_is_confirmed_only_by_a_readback_with_set() {
        let set = project("g1", BOT, &read(Some(AnswerRight::default()), None)).unwrap();
        assert_eq!(confirmed(set.clone()), Ok(set));
        let unset = project("g1", BOT, &read(None, None)).unwrap();
        assert_eq!(confirmed(unset), Err(STALE));
        assert_eq!(confirmed(json!({})), Err(STALE));
    }

    #[test]
    fn personal_comes_only_from_the_servers_signed_kind() {
        let v = project("g1", BOT, &read(None, None)).unwrap();
        assert_eq!(v["personal"], false);
        let mut mine = read(Some(AnswerRight::default()), None);
        mine.personal = true;
        let v = project("g1", BOT, &mine).unwrap();
        assert_eq!(v["personal"], true);
        assert_eq!(v["canEdit"], true);
        // An editor of the Group reading someone's personal bot: no holders.
        let mut theirs = read(Some(AnswerRight::default()), Some(false));
        theirs.personal = true;
        let v = project("g1", BOT, &theirs).unwrap();
        assert_eq!(
            (v["personal"].clone(), v["canEdit"].clone()),
            (json!(true), json!(false))
        );
    }

    #[test]
    fn a_save_accepts_the_contract_fields_and_refuses_others() {
        let base = r#"{"groupId":"g","opId":"o","expectedVersion":1,"botId":"b","abilities":[]"#;
        for extra in [
            "",
            r#","rolesVersion":1"#,
            r#","about":"x","skills":["s"]"#,
            r#","privateAnswers":[]"#,
        ] {
            assert!(
                serde_json::from_str::<SaveRights>(&format!("{base}{extra}}}")).is_ok(),
                "{extra}"
            );
        }
        assert!(serde_json::from_str::<SaveRights>(&format!(r#"{base},"other":1}}"#)).is_err());
    }
}
