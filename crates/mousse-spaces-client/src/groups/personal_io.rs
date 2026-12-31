//! D7: the admission engine's ports on this profile (`personal.rs`).
//! PENDING architecture review. Self-hosted and Plus-hosted Groups: every
//! step is the owner member's own command or owner-stream entry.
use super::object;
use super::{
    commands, connect,
    owner_stream::OwnerIo,
    personal::{
        self, AddInput, Member, Origin, Ports, Role, Snapshot, StatusInput, Step, CANNOT_CHECK,
    },
    private::Session,
    Profile,
};
use crate::{Failure, Result, INVALID};
use mousse_net_core::identity::SoftwareKey;
use rusqlite::params;
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_core::{wire::Action, Id};
use zeroize::Zeroizing;

pub(super) struct Live<'p> {
    pub profile: &'p mut Profile,
    pub scope: String,
    pub me: Id,
}

/// Whether personal bots of Group `scope` are offered on this profile.
fn visible(profile: &Profile, scope: &str) -> Result<()> {
    let entry = profile
        .groups
        .iter()
        .find(|g| g.handle == scope)
        .ok_or(personal::NOT_AVAILABLE)?;
    // Plus-hosted Groups too, through the member's own hosted session,
    // and only where a version 2 parent sees them. Admission needs no
    // bot pass; running the bot afterwards does (`bots.rs` BotConn).
    if entry.hosted().is_some() && !profile.hosted_visible {
        return Err(personal::NOT_AVAILABLE);
    }
    Ok(())
}

/// This member's ID, on a server that records bot kinds and keeps roles.
async fn member_on(client: &mut Session<'_>) -> Result<Id> {
    if !client.supports_personal() || !client.supports_roles() {
        return Err(Failure("update_required"));
    }
    Ok(client.group_directory().await?.my_member_id)
}

impl<'p> Live<'p> {
    /// Bound to this member of a self-hosted Group that records bot kinds.
    pub(super) async fn open(profile: &'p mut Profile, scope: &str) -> Result<Self> {
        visible(profile, scope)?;
        let me = {
            let mut client = connect(&profile.groups, scope).await?;
            member_on(&mut client).await?
        };
        personal::tables(&profile.db)?;
        Ok(Self {
            profile,
            scope: scope.into(),
            me,
        })
    }

    async fn run(
        &mut self,
        op: &str,
        request: String,
        action: impl Fn() -> Action,
        key: Option<(&str, &[u8; 32])>,
    ) -> Step<Option<Id>> {
        let p = &mut *self.profile;
        for _ in 0..3 {
            let sent = commands::execute_with(
                &mut p.db,
                &p.groups,
                &self.scope,
                op,
                &request,
                None,
                Some(action()),
                key.map(|(name, secret)| commands::BotKey { name, secret }),
            )
            .await;
            match sent {
                Ok(receipt) => return Step::Done(receipt.id),
                // Refused before it ran: sign afresh at today's revision.
                Err(f) if f.code() == "stale_revision" => {
                    if commands::forget_refused(&mut p.db, &self.scope, op).is_err() {
                        return Step::Uncertain;
                    }
                }
                Err(f) if definitive(f) => return Step::Refused(f),
                Err(_) => return Step::Uncertain,
            }
        }
        Step::Uncertain
    }
}

/// Refusals that prove the command did not run.
fn definitive(f: Failure) -> bool {
    matches!(
        f.code(),
        "access_denied" | "invalid_request" | "update_required" | "limit" | "id_conflict"
    )
}

/// Local mode: each role member's join from the server's own record of the
/// revision at which they were last added. A server without it can't show
/// which joins were agreed: `cannot_check`.
fn local_joins(group: &Id, list: &spaces_core::wire::roles::RoleList) -> Result<Vec<Role>> {
    list.roles
        .iter()
        .map(|r| {
            if r.joined.len() != r.members.len() {
                return Err(CANNOT_CHECK);
            }
            let id = hex::encode(r.id);
            Ok(Role {
                joins: r
                    .members
                    .iter()
                    .zip(&r.joined)
                    .map(|(m, at)| personal::Join {
                        role: id.clone(),
                        stay: hex::encode(m),
                        join_id: personal::join_id(group, &r.id, m, *at),
                    })
                    .collect(),
                id,
            })
        })
        .collect()
}

/// Keeper mode: the log's confirmed joins, which must agree with the
/// server's roles exactly.
fn confirmed_joins(
    list: &spaces_core::wire::roles::RoleList,
    verified: &[personal::Join],
) -> Result<Vec<Role>> {
    let mut roles = Vec::with_capacity(list.roles.len());
    for r in &list.roles {
        let id = hex::encode(r.id);
        let joins: Vec<personal::Join> =
            verified.iter().filter(|j| j.role == id).cloned().collect();
        let mut shown: Vec<String> = r.members.iter().map(hex::encode).collect();
        let mut confirmed: Vec<String> = joins.iter().map(|j| j.stay.clone()).collect();
        shown.sort();
        confirmed.sort();
        if shown != confirmed {
            return Err(CANNOT_CHECK);
        }
        roles.push(Role { id, joins });
    }
    if verified
        .iter()
        .any(|j| !roles.iter().any(|r| r.id == j.role))
    {
        return Err(CANNOT_CHECK);
    }
    Ok(roles)
}

/// Every current role join, from the keeper log's confirmed history (D6):
/// `joinId` is `personal::join_id` over the confirmed position of the entry
/// that last added the member to the role. PENDING integration: on the
/// branch that has the verified policy source (`stage4-policy5`
/// `policy_source::NativeSource`), this is
/// `NativeSource { profile, now }.access(scope).await?.roles`, mapped
/// `RoleMembership { role, stay, join_id }` → `personal::Join`. That source
/// fails closed without the witness's fresh head (its D6 gap 1). Here no
/// verified log is available: `cannot_check`, never the server's revision.
async fn verified_joins(_scope: &str) -> Result<Vec<personal::Join>> {
    Err(CANNOT_CHECK)
}

fn new_key() -> Result<SoftwareKey> {
    loop {
        let secret = Zeroizing::new(spaces_client::random::<32>()?);
        if let Ok(key) = SoftwareKey::from_secret_bytes(&secret) {
            return Ok(key);
        }
    }
}

impl Ports for Live<'_> {
    /// The profile's own database. It is opened exclusively by one process
    /// and requests run one at a time, so the engine's compare-and-set
    /// decisions never race another writer here.
    fn db(&self) -> &rusqlite::Connection {
        &self.profile.db
    }
    async fn snapshot(&mut self) -> Result<Snapshot> {
        let mut client = connect(&self.profile.groups, &self.scope).await?;
        snapshot_on(&mut client, &self.scope, self.me).await
    }

    fn me(&self) -> Id {
        self.me
    }

    async fn register(&mut self, op: &str, name: &str) -> Step<Id> {
        let Ok(key) = new_key() else {
            return Step::Uncertain;
        };
        let secret = Zeroizing::new(*key.secret_bytes());
        let request =
            serde_json::json!({"kind":"personal.register","opId":op,"name":name}).to_string();
        let public = key.public_key();
        let action = || Action::RegisterPersonalBot {
            name: name.into(),
            key: public,
        };
        match self.run(op, request, action, Some((name, &secret))).await {
            Step::Done(Some(bot)) => {
                // The key this profile holds is now that bot's.
                let set = self.profile.db.execute(
                    "UPDATE bot_keys SET bot=? WHERE scope=? AND op_id=? AND removed=0",
                    params![bot, self.scope, op],
                );
                if set.is_err() {
                    return Step::Uncertain;
                }
                Step::Done(bot)
            }
            Step::Done(None) => Step::Uncertain,
            Step::Uncertain => Step::Uncertain,
            Step::Refused(f) => Step::Refused(f),
        }
    }

    async fn never_registered(&mut self, op: &str) -> Result<bool> {
        let p = &mut *self.profile;
        commands::proven_absent(&mut p.db, &p.groups, &self.scope, op).await
    }

    async fn record(&mut self, intent: &[u8; 32], plain: &[u8]) -> Step<()> {
        let Ok(seal) = super::private::seal_key(&self.profile.db, &self.scope) else {
            return Step::Uncertain;
        };
        let Ok(mut client) = connect(&self.profile.groups, &self.scope).await else {
            return Step::Uncertain;
        };
        if !client.supports_private() {
            return Step::Uncertain;
        }
        // The owner stream takes only entries sealed by an announced seal
        // key of this member: announce this device's, once (idempotent),
        // as the private views do. Without it nothing could ever be written.
        super::private::enroll(&self.profile.db, &self.scope, &mut client).await;
        let Ok(place) = super::owner_ops::general(&mut client).await else {
            return Step::Uncertain;
        };
        // The admission entry is not an effect: no authority confirms it.
        let mut io = OwnerIo::new(
            &mut client,
            self.scope.clone(),
            seal,
            place,
            super::authority::Authority::Unknown,
        );
        for _ in 0..3 {
            match io.find(intent).await {
                Ok(Some(found)) if found == plain => return Step::Done(()),
                Ok(Some(_)) => return Step::Refused(CANNOT_CHECK),
                Ok(None) => {}
                Err(_) => return Step::Uncertain,
            }
            let Ok((head, _)) = io.read(personal::STREAM).await else {
                return Step::Uncertain;
            };
            use super::requests::Appended;
            match io
                .write(personal::STREAM, &head, intent, plain, false)
                .await
            {
                Appended::Recorded => return Step::Done(()),
                // Moved, or written by an earlier attempt: look again.
                Appended::Stale | Appended::Conflict => continue,
                // The owner's streams are full: nothing was stored.
                Appended::Limit => return Step::Refused(crate::Failure("limit")),
                Appended::Unconfirmed | Appended::Unknown => return Step::Uncertain,
            }
        }
        Step::Uncertain
    }

    async fn approve(&mut self, op: &str, bot: Id) -> Step<()> {
        let request =
            serde_json::json!({"kind":"personal.approve","opId":op,"botId":hex::encode(bot)})
                .to_string();
        match self
            .run(op, request, || Action::ApproveBot(bot), None)
            .await
        {
            Step::Done(_) => {
                // Now enabled: bind its key so other members can check it.
                super::bot_binds::after_commit(self.profile, &self.scope).await;
                Step::Done(())
            }
            Step::Uncertain => Step::Uncertain,
            Step::Refused(f) => Step::Refused(f),
        }
    }

    async fn withdraw(&mut self, op: &str, bot: Id) -> Step<()> {
        let request =
            serde_json::json!({"kind":"personal.withdraw","opId":op,"botId":hex::encode(bot)})
                .to_string();
        match self
            .run(op, request, || Action::WithdrawPersonalBot(bot), None)
            .await
        {
            Step::Done(_) => Step::Done(()),
            Step::Uncertain => Step::Uncertain,
            Step::Refused(f) => Step::Refused(f),
        }
    }

    async fn place(&mut self, op: &str, bot: Id, channel: &str) -> Step<()> {
        let Ok(channel) = super::fixed::<16>(channel) else {
            return Step::Refused(INVALID);
        };
        let Ok(mut client) = connect(&self.profile.groups, &self.scope).await else {
            return Step::Uncertain;
        };
        let Ok(d) = client.group_directory().await else {
            return Step::Uncertain;
        };
        if d.channels.iter().any(|c| c.id == channel && c.is_general) {
            return Step::Done(());
        }
        let info = match client.channel_info(channel).await {
            Ok(info) => info,
            Err(spaces_client::Error::Denied) => return Step::Refused(personal::ACCESS_DENIED),
            Err(_) => return Step::Uncertain,
        };
        if info.bot_ids.contains(&bot) {
            return Step::Done(());
        }
        let mut bots = info.bot_ids.clone();
        bots.push(bot);
        bots.sort_unstable();
        let selection = spaces_core::Selection {
            name: info.summary.name.clone(),
            members: info.member_ids.clone(),
            bots,
        };
        drop(client);
        let request = serde_json::json!({"kind":"personal.place","opId":op,
            "botId":hex::encode(bot),"channelId":hex::encode(channel)})
        .to_string();
        let make = || {
            Action::UpdateChannel(
                channel,
                spaces_core::Selection {
                    name: selection.name.clone(),
                    members: selection.members.clone(),
                    bots: selection.bots.clone(),
                },
            )
        };
        match self.run(op, request, make, None).await {
            Step::Done(_) => Step::Done(()),
            Step::Uncertain => Step::Uncertain,
            Step::Refused(f) => Step::Refused(f),
        }
    }

    async fn remove(&mut self, op: &str, bot: Id) -> Step<()> {
        let request =
            serde_json::json!({"kind":"personal.remove","opId":op,"botId":hex::encode(bot)})
                .to_string();
        match self.run(op, request, || Action::RemoveBot(bot), None).await {
            Step::Done(_) => Step::Done(()),
            Step::Uncertain => Step::Uncertain,
            Step::Refused(f) => Step::Refused(f),
        }
    }

    /// The owner's signed `personal.rights.version`: the server's rights
    /// version of this bot moves from `expected` to the next. The only
    /// rights state the server keeps for a personal bot.
    async fn publish(&mut self, op: &str, bot: Id, expected: u64) -> Step<()> {
        let version = expected + 1;
        let request = serde_json::json!({"kind":"personal.rights.version","opId":op,
            "botId":hex::encode(bot),"version":version})
        .to_string();
        match self
            .run(
                op,
                request,
                || Action::PersonalRightsVersion { bot, version },
                None,
            )
            .await
        {
            Step::Done(_) => Step::Done(()),
            Step::Uncertain => Step::Uncertain,
            Step::Refused(f) => Step::Refused(f),
        }
    }

    async fn bot_text_uncapped(&mut self) -> bool {
        super::abilities::uncapped_in(
            self.profile,
            &self.scope,
            super::abilities::BOT_TEXT_UNCAPPED,
        )
        .await
    }

    async fn mine(&mut self, bot: Id) -> Result<bool> {
        let mut client = connect(&self.profile.groups, &self.scope).await?;
        mine_on(&mut client, self.me, bot).await
    }
}

/// Whether `bot` is `me`'s own active personal bot, read on `client`.
async fn mine_on(client: &mut Session<'_>, me: Id, bot: Id) -> Result<bool> {
    let d = client.group_directory().await?;
    Ok(d.bots
        .iter()
        .any(|b| b.id == bot && b.personal && !b.inactive && b.owner_member_id == me))
}

/// The live roster and role joins a decision needs, read on `client`.
async fn snapshot_on(client: &mut Session<'_>, scope: &str, me: Id) -> Result<Snapshot> {
    if !client.supports_personal() || !client.supports_roles() {
        return Err(CANNOT_CHECK);
    }
    let d = client.group_directory().await?;
    if d.my_member_id != me {
        return Err(personal::ACCESS_DENIED);
    }
    // The verified genesis decides the mode. None, or one the owner or
    // creating device has moved away from: no verified authority.
    let genesis = client.genesis_status().await?.ok_or(CANNOT_CHECK)?;
    if !super::authority::owner_verified(&genesis) {
        return Err(CANNOT_CHECK);
    }
    let list = client.roles().await?;
    let owner = d
        .members
        .iter()
        .find(|m| m.role == "owner")
        .ok_or(CANNOT_CHECK)?;
    // The owner the verified genesis reaches: the creating owner in the
    // original term, else the active owner after attested transfers.
    if super::authority::active_owner(&genesis) != Some(owner.id) {
        return Err(CANNOT_CHECK);
    }
    use spaces_core::wire::genesis::Authority;
    let roles = match genesis.record.authority() {
        // An older or partial record: neither mode, nothing runs.
        Authority::Unspecified => return Err(CANNOT_CHECK),
        // Local mode, as the owner signed it: the Group's one server is
        // its authority. A join is the server revision at which the
        // member was last added to the role (`role.list` key 4),
        // readable by every member.
        Authority::Local => local_joins(&d.group_id, &list)?,
        // Keeper mode: only the keeper log's confirmed history, never
        // the server's revision.
        Authority::Keepers(_) => {
            // RELEASE BLOCKER, not a scope decision: an ordinary member
            // has no verified view of the log's role joins to consent
            // to (limited-disclosure review). Until then: cannot_check.
            if !matches!(d.role.as_str(), "owner" | "admin") {
                return Err(CANNOT_CHECK);
            }
            let verified = verified_joins(scope).await?;
            confirmed_joins(&list, &verified)?
        }
    };
    Ok(Snapshot {
        group_id: scope.to_owned(),
        roles_version: list.revision,
        owner: hex::encode(me),
        group_owner: hex::encode(owner.id),
        members: d
            .members
            .iter()
            .map(|m| Member {
                member_id: hex::encode(m.id),
                admin: m.role == "admin",
            })
            .collect(),
        roles,
    })
}

// ---- Operations. ----

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Group {
    group_id: String,
}

/// `groups.personal.list`
pub(super) async fn list(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Group = object(input)?;
    let mut live = Live::open(profile, &req.group_id).await?;
    let joined = personal::joined(&live.profile.db, &req.group_id)?;
    Ok(live.snapshot().await?.json(&joined))
}

/// `groups.personal.add`
pub(super) async fn add(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: AddInput = object(input)?;
    let scope = req.group_id.clone();
    let op = req.op_id.clone();
    let mut live = Live::open(profile, &scope).await?;
    let bot = personal::add(&mut live, &scope, req).await?;
    let mut out = json!({"botId": hex::encode(bot)});
    personal::placement(&live.profile.db, &scope, &op, &mut out)?;
    Ok(out)
}

/// `groups.personal.status`
pub(super) async fn status(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: StatusInput = object(input)?;
    let scope = req.group_id.clone();
    let mut live = Live::open(profile, &scope).await?;
    personal::status(&mut live, &scope, req).await
}

/// PENDING review: the desktop service's calls for a paired phone's request
/// (`groups.phone.personal.*`, mousse #4323). `binding` is the verified
/// phone authorization binding the service checked, hex; native keeps only
/// its digest and never trusts a member ID as evidence.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PhoneCall {
    phone_identity: String,
    binding: String,
    group_id: String,
    op_id: String,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    mousse_bot_id: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    add: Option<AddInput>,
}

/// The verified phone, from the desktop service's own records: `identity`
/// and `binding` as hex of the bytes it built (each at most 1024 bytes).
fn caller(identity: &str, binding: &str) -> Result<Origin> {
    let bytes = |h: &str| -> Result<Vec<u8>> {
        let raw = hex::decode(h).map_err(|_| INVALID)?;
        if raw.is_empty() || raw.len() > 1024 {
            return Err(INVALID);
        }
        Ok(raw)
    };
    Ok(Origin::Phone {
        identity: bytes(identity)?,
        binding: bytes(binding)?,
    })
}

fn now_ms() -> Result<u64> {
    Ok(spaces_client::now()?)
}

const REASONS: [&str; 5] = ["declined", "unconfirmed", "stale", "lost", "expired"];

/// `groups.personal.phone.reserve|confirm|end|expire|status`
pub(super) async fn phone(profile: &mut Profile, verb: &str, input: &str) -> Result<Value> {
    let req: PhoneCall = object(input)?;
    let who = caller(&req.phone_identity, &req.binding)?;
    let scope = req.group_id.clone();
    let mut live = Live::open(profile, &scope).await?;
    let now = now_ms()?;
    match verb {
        "reserve" => {
            let (Some(digest), Some(bot)) = (&req.digest, &req.mousse_bot_id) else {
                return Err(INVALID);
            };
            personal::phone_reserve(&mut live, &scope, &who, &req.op_id, digest, bot, now).await
        }
        "confirm" => {
            let add = req.add.ok_or(INVALID)?;
            if add.op_id != req.op_id {
                return Err(INVALID);
            }
            let bot = personal::phone_confirm(&mut live, &scope, &who, add, now).await?;
            Ok(json!({"state": "added", "botId": hex::encode(bot)}))
        }
        "end" => {
            let reason = req
                .reason
                .as_deref()
                .filter(|r| REASONS.contains(r))
                .ok_or(INVALID)?;
            personal::phone_exclude(&mut live, &scope, &who, &req.op_id, reason, now).await
        }
        "expire" => personal::phone_expire(&mut live, &scope, &who, &req.op_id, now).await,
        "status" => personal::phone_status(&mut live, &scope, &who, &req.op_id, now).await,
        _ => Err(INVALID),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Revoke {
    phone_identity: String,
    binding: String,
    /// Groups this phone's requests may be in: each is reconciled there.
    group_ids: Vec<String>,
}

/// `groups.personal.phone.revoke`: full revocation of one phone's access.
pub(super) async fn phone_revoke(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Revoke = object(input)?;
    let who = caller(&req.phone_identity, &req.binding)?;
    let now = now_ms()?;
    let mut unresolved = 0;
    for scope in &req.group_ids {
        let mut live = Live::open(profile, scope).await?;
        unresolved += personal::phone_revoke(&mut live, &who, now).await?;
    }
    Ok(json!({"unresolved": unresolved}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PendingCall {
    phone_identity: String,
    binding: String,
    group_id: String,
    /// The `next` of the page before.
    #[serde(default)]
    after: Option<String>,
}

/// `groups.personal.phone.pending`: this binding's unresolved requests in
/// one Group, as recorded, a page at a time (`next` pages on). Overdue
/// reservations are first ended as expired, as a status read would.
pub(super) async fn phone_pending(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: PendingCall = object(input)?;
    let who = caller(&req.phone_identity, &req.binding)?;
    let live = Live::open(profile, &req.group_id).await?;
    personal::phone_pending(
        &live.profile.db,
        &req.group_id,
        &who,
        now_ms()?,
        req.after.as_deref(),
    )
}

/// Whether `groups.personal.*` may be offered for this Group to this member:
/// a server that records bot kinds and keeps roles, and a verified genesis
/// whose owner signed Local or Keepers (never Unspecified). In keeper mode
/// only editors, until a verified consent view exists for anyone else.
pub(super) fn offered(
    client: &spaces_client::Client<'_, crate::profile::Binding>,
    genesis: Option<&spaces_client::GenesisStatus>,
    editor: bool,
) -> bool {
    use spaces_core::wire::genesis::Authority;
    if !client.supports_personal() || !client.supports_roles() {
        return false;
    }
    match genesis {
        Some(g) if super::authority::owner_verified(g) => match g.record.authority() {
            Authority::Local => true,
            Authority::Keepers(_) => editor,
            Authority::Unspecified => false,
        },
        _ => false,
    }
}

/// The personal bot methods, as `groups.features` and a version 2 `hello`
/// list them. PENDING review.
pub const PERSONAL_METHODS: [&str; 10] = [
    "groups.personal.list",
    "groups.personal.add",
    "groups.personal.status",
    "groups.personal.phone.reserve",
    "groups.personal.phone.confirm",
    "groups.personal.phone.end",
    "groups.personal.phone.expire",
    "groups.personal.phone.status",
    "groups.personal.phone.pending",
    "groups.personal.phone.revoke",
];

// ---- A personal bot's rights, from and to the sealed record (D2/D3). ----

/// The server's current rights version of a personal bot (`right.read`
/// key 9). None yet: `cannot_check`, never a guess.
async fn rights_version_on(client: &mut Session<'_>, bot: Id) -> Result<u64> {
    let read = client.answer_right(bot).await?;
    if !read.personal {
        return Err(CANNOT_CHECK);
    }
    read.personal_version.ok_or(CANNOT_CHECK)
}

/// The verified plaintexts of the owner stream "personal", read on
/// `client` with this device's seal key `seal`.
async fn sealed_on(
    client: &mut Session<'_>,
    scope: &str,
    place: Id,
    seal: SoftwareKey,
) -> Result<Vec<Vec<u8>>> {
    if !client.supports_private() {
        return Err(CANNOT_CHECK);
    }
    super::private::enroll_with(&seal, scope, client).await;
    // A read only: no authority confirms anything here.
    let mut io = OwnerIo::new(
        client,
        scope.to_owned(),
        seal,
        place,
        super::authority::Authority::Unknown,
    );
    Ok(io.read(personal::STREAM).await?.1)
}

/// [`Live::rights`], every phase on `client`. `seal` is this device's seal
/// key, read before any await (a `&Connection` is not `Send`) and needed
/// only once the bot is known to be `me`'s.
async fn rights_on(
    client: &mut Session<'_>,
    scope: &str,
    me: Id,
    bot: Id,
    seal: Result<SoftwareKey>,
) -> Result<(u64, personal::Admission)> {
    if !mine_on(client, me, bot).await? {
        return Err(personal::ACCESS_DENIED);
    }
    let place = super::owner_ops::general(client).await?;
    let plains = sealed_on(client, scope, place, seal?).await?;
    let (version, body) =
        super::personal_rights::latest(&plains, &hex::encode(bot))?.ok_or(CANNOT_CHECK)?;
    // The sealed record and the server's version must be the same one.
    if rights_version_on(client, bot).await? != version {
        return Err(CANNOT_CHECK);
    }
    Ok((version, body))
}

impl Live<'_> {
    /// The verified plaintexts of the owner stream "personal".
    async fn sealed(&mut self) -> Result<Vec<Vec<u8>>> {
        let seal = super::private::seal_key(&self.profile.db, &self.scope)?;
        let mut client = connect(&self.profile.groups, &self.scope).await?;
        let place = super::owner_ops::general(&mut client).await?;
        sealed_on(&mut client, &self.scope, place, seal).await
    }

    /// The owner's own personal bot: its rights version and sealed body,
    /// read on one connection.
    async fn rights(&mut self, bot: Id) -> Result<(u64, personal::Admission)> {
        let seal = super::private::seal_key(&self.profile.db, &self.scope);
        let mut client = connect(&self.profile.groups, &self.scope).await?;
        rights_on(&mut client, &self.scope, self.me, bot, seal).await
    }
}

/// `groups.rights.read` of the owner's own personal bot: the owner
/// projection of the verified sealed record. Never a server holder list.
pub(super) async fn owner_read(profile: &mut Profile, group: &str, bot: &str) -> Result<Value> {
    let read = OwnerRead::prepare(profile, group)?;
    let mut client = connect(&profile.groups, group).await?;
    read.run(&mut client, group, bot).await
}

/// One owner read of their own personal bots on a connection the caller
/// already holds: [`owner_read`], or the sealed records a policy read
/// needs. What it needs from the profile is read first, before any await:
/// a `&Connection` is not `Send`.
pub(super) struct OwnerRead {
    seal: Result<SoftwareKey>,
}

impl OwnerRead {
    pub(super) fn prepare(profile: &Profile, group: &str) -> Result<Self> {
        visible(profile, group)?;
        personal::tables(&profile.db)?;
        Ok(Self {
            seal: super::private::seal_key(&profile.db, group),
        })
    }

    /// Every phase asks the server again on `client`, and any failure ends
    /// the read: nothing is kept past it, and no part of a read is returned.
    pub(super) async fn run(
        self,
        client: &mut Session<'_>,
        group: &str,
        bot: &str,
    ) -> Result<Value> {
        let id = super::fixed::<16>(bot)?;
        let me = member_on(client).await?;
        let (version, body) = rights_on(client, group, me, id, self.seal).await?;
        // The live role revision, so the desktop sees a concurrent edit
        // before it saves.
        let now = snapshot_on(client, group, me).await?;
        let roles_version = now.roles_version;
        let mut read =
            super::personal_rights::project(group, bot, version, &body, &now.group_owner)?;
        read["rolesVersion"] = serde_json::json!(roles_version);
        Ok(read)
    }

    /// The latest sealed record of each of `bots`, this member's own
    /// personal bots, from one read of their owner stream on `client`, or
    /// `None` for one with none yet. The caller compares each version with
    /// the server's `personal.rights.version` from the same read it builds
    /// on (`policy_local`), as it took `bots` from that read's directory `d`;
    /// [`rights_on`] is the same reader with both checks made on a fresh read.
    pub(super) async fn sealed(
        self,
        client: &mut Session<'_>,
        scope: &str,
        d: &spaces_client::GroupDirectory,
        bots: &[Id],
    ) -> Result<Vec<(Id, Option<(u64, personal::Admission)>)>> {
        let place = super::owner_ops::general_in(d)?;
        let plains = sealed_on(client, scope, place, self.seal?).await?;
        let mut out = Vec::with_capacity(bots.len());
        for bot in bots {
            out.push((
                *bot,
                super::personal_rights::latest(&plains, &hex::encode(bot))?,
            ));
        }
        Ok(out)
    }
}

/// What an answer authorization is decided on.
pub(super) trait Standing {
    /// The member of `mention` in `channel`, looked for back to its floor,
    /// and whether a bot wrote it.
    async fn author(&mut self, channel: Id, mention: Id) -> Result<Option<(Id, bool)>>;
    /// The root's author of a bot's `mention` of `bot`, as this profile's
    /// verified feed showed it.
    async fn ask_root(&mut self, bot: Id, mention: Id) -> Result<Option<Id>>;
    /// The bot's sealed rights at the server's current rights version, and
    /// the live membership.
    async fn standing(&mut self, bot: Id) -> Result<(u64, personal::Admission, Snapshot)>;
}

impl Standing for Live<'_> {
    async fn author(&mut self, channel: Id, mention: Id) -> Result<Option<(Id, bool)>> {
        let mut client = connect(&self.profile.groups, &self.scope).await?;
        super::history::find_back(&mut client, channel, |r| {
            (r.message.id == mention).then_some((
                r.message.member,
                r.meta.as_ref().is_some_and(|m| m.bot.is_some()),
            ))
        })
        .await
    }
    async fn ask_root(&mut self, bot: Id, mention: Id) -> Result<Option<Id>> {
        super::bots::ask_root(&self.profile.db, &self.scope, &bot, &mention)
    }
    async fn standing(&mut self, bot: Id) -> Result<(u64, personal::Admission, Snapshot)> {
        // `rights` reads this bot as the owner's own and active (`mine`).
        let (version, body) = self.rights(bot).await?;
        let now = self.snapshot().await?;
        Ok((version, body, now))
    }
}

/// The asker of `mention`, everyone who must be allowed, and the rights its
/// answer is authorized on. For a mention in another bot's reply the asker
/// is the root's author, and the calling bot's owner (the mention's member)
/// must be allowed too. The bot is checked first, so nothing is searched for
/// a bot that is not this owner's; the rights and membership that decide are
/// read again after the search, so a revocation or a departure during a long
/// search is what counts.
async fn asker_standing<S: Standing>(
    s: &mut S,
    bot: Id,
    channel: Id,
    mention: Id,
) -> Result<(Id, Vec<Id>, u64, personal::Admission)> {
    s.standing(bot).await?;
    let (member, by_bot) = s
        .author(channel, mention)
        .await?
        .ok_or(personal::NOT_AVAILABLE)?;
    let (asker, askers) = if by_bot {
        let root = s
            .ask_root(bot, mention)
            .await?
            .ok_or(personal::NOT_AVAILABLE)?;
        (root, vec![root, member])
    } else {
        (member, vec![member])
    };
    let (version, body, now) = s.standing(bot).await?;
    // Never a paused (inactive) bot: `standing` read it as active.
    for who in &askers {
        if !super::personal_rights::may_answer(&body, &now, &hex::encode(who), false) {
            return Err(personal::ACCESS_DENIED);
        }
    }
    Ok((asker, askers, version, body))
}

/// The owner's answer authorization for one reply of their personal bot
/// (`spaces_core::wire::answer`): the mention's author must be allowed by
/// the sealed record at the server's current rights version. For a mention
/// in another bot's reply, the root's author (as this profile's verified
/// feed showed it) and the calling bot's owner both must be, and the
/// authorization names the root's author. Signed by the owner's device,
/// valid for five minutes.
pub(super) async fn authorize(
    profile: &mut Profile,
    group: &str,
    bot: Id,
    channel: Id,
    mention: Id,
) -> Result<Vec<u8>> {
    use spaces_core::wire::SpaceSigner;
    let mut live = Live::open(profile, group).await?;
    let (asker, askers, version, body) = asker_standing(&mut live, bot, channel, mention).await?;
    // After an ownership transfer, a grant of the earlier term holds nothing
    // until the bot's owner agrees to the new owner's term: it is never
    // silently reused. A grant to everyone needs no such agreement, and the
    // bot's owner always reaches their own bot.
    let open = body
        .grants
        .iter()
        .any(|g| g.ability == "answer" && g.to.iter().any(|t| t == "everyone"));
    if !open
        && askers.iter().any(|who| *who != live.me)
        && super::agree::term(&live.profile.groups, group).await? != 0
        && super::agree::term_waits(&mut *live.profile, group, &hex::encode(bot), "answer").await?
    {
        return Err(personal::ACCESS_DENIED);
    }
    let binding = live
        .profile
        .groups
        .iter()
        .find(|g| g.handle == group)
        .ok_or(CANNOT_CHECK)?;
    let group_id = binding.group;
    spaces_core::wire::answer::AnswerAuthorization {
        group: group_id,
        bot,
        asker,
        channel,
        mention,
        rights_version: version,
        expires: spaces_client::now()? + 5 * 60 * 1000,
        device: binding.public_key(),
    }
    .signed_with(binding)
    .map_err(|_| CANNOT_CHECK)
}

/// `about` at most, in UTF-16 code units (the desktop's own count), and
/// skills chosen at most, unless every device of this member announced
/// `bot-text-uncapped`: older desktops refuse a longer about.
const MAX_ABOUT: usize = 2000;
const MAX_SKILLS: usize = 256;

/// The contract's `BotRightsChange & Change` for a personal bot.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct OwnerSave {
    group_id: String,
    op_id: String,
    expected_version: u64,
    bot_id: String,
    abilities: Vec<super::personal_rights::Ability>,
    roles_version: Option<u64>,
    #[serde(default)]
    about: String,
    #[serde(default)]
    skills: Vec<String>,
    #[serde(default)]
    private_answers: Option<Vec<Value>>,
}

/// `groups.rights.save` of the owner's own personal bot: the new sealed
/// record (an effect entry under its receipt), then the server's rights
/// version moves from `expectedVersion`. Confirmed by both, never by a
/// holder readback; a moved roles or rights version is stale, nothing
/// written.
pub(super) async fn owner_save(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: OwnerSave = object(input)?;
    if !commands::token(&req.op_id) {
        return Err(INVALID);
    }
    // The old limits hold unless every device announced it reads more.
    let over = req.about.encode_utf16().count() > MAX_ABOUT || req.skills.len() > MAX_SKILLS;
    if over
        && !super::abilities::uncapped_in(
            profile,
            &req.group_id,
            super::abilities::BOT_TEXT_UNCAPPED,
        )
        .await
    {
        return Err(INVALID);
    }
    let id = super::fixed::<16>(&req.bot_id)?;
    let (group, bot) = (req.group_id.clone(), req.bot_id.clone());
    let mut live = Live::open(profile, &group).await?;
    let now = live.snapshot().await?;
    if req.roles_version.ok_or(INVALID)? != now.roles_version {
        return Err(personal::STALE);
    }
    let (version, prev) = live.rights(id).await?;
    if version != req.expected_version {
        return Err(personal::STALE);
    }
    let change = super::personal_rights::Change {
        about: &req.about,
        skills: &req.skills,
        abilities: &req.abilities,
        private_answers: req.private_answers.as_deref(),
    };
    let body = super::personal_rights::next(&prev, &change, &now)?;
    let plain = super::personal_rights::record(&group, &bot, &req.op_id, version + 1, &body);
    // One intent per save opId: the same opId with other choices conflicts
    // in the owner stream; an exact retry replays.
    let intent: [u8; 32] = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for part in [
            b"mousse-groups-personal-rights-v0".as_slice(),
            group.as_bytes(),
            &id,
            req.op_id.as_bytes(),
        ] {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part);
        }
        h.finalize().into()
    };
    match live.record(&intent, &plain).await {
        Step::Done(()) => {}
        Step::Uncertain => return Err(personal::UNCERTAIN),
        // Past one owner entry: nothing was stored.
        Step::Refused(f) if f == crate::Failure("limit") => return Err(f),
        Step::Refused(_) => return Err(personal::CONFLICT),
    }
    let op = format!("pr-{}", hex::encode(&intent[..16]));
    match live.publish(&op, id, version).await {
        Step::Done(()) => {}
        Step::Uncertain => return Err(personal::UNCERTAIN),
        Step::Refused(f) => return Err(f),
    }
    owner_read(profile, &group, &bot).await
}

/// The sealed record and live roster to answer `allowed` for the owner's own
/// personal bot's mentions. `None` when the record can't be read or its
/// version isn't the server's: `allowed` is then unknown, never a guess.
pub(super) async fn allowance(
    profile: &mut Profile,
    group: &str,
    bot: Id,
) -> Option<(personal::Admission, Snapshot)> {
    let mut live = Live::open(profile, group).await.ok()?;
    let (_, body) = live.rights(bot).await.ok()?;
    let now = live.snapshot().await.ok()?;
    Some((body, now))
}

/// `groups.rights.read` with `includeRunner` (owner only, desktop version 2
/// only; the caller refuses anyone else): the owner projection plus the
/// runner's own view of the verified sealed record, after reconciling the
/// admission from the journal. A server rights version other than the
/// record's: `cannot_check`.
pub(super) async fn runner_read(profile: &mut Profile, group: &str, bot: &str) -> Result<Value> {
    let id = super::fixed::<16>(bot)?;
    let mut live = Live::open(profile, group).await?;
    let (mousse_bot, channel, op) = personal::reconcile_bot(&mut live, group, &id).await?;
    let (version, body) = live.rights(id).await?;
    let now = live.snapshot().await?;
    let roles_version = now.roles_version;
    let mut read = super::personal_rights::project(group, bot, version, &body, &now.group_owner)?;
    read["rolesVersion"] = serde_json::json!(roles_version);
    read["runner"] = serde_json::json!({"mousseBotId": mousse_bot, "channelId": channel,
        "opId": op, "admission": body});
    Ok(read)
}

/// The sealed record's pin for one calendar of the owner's own personal bot:
/// its digest and whether it is on. `None` when the ability or resource
/// isn't there.
pub(super) async fn pin(
    profile: &mut Profile,
    group: &str,
    bot: Id,
    ability: &str,
    resource: &str,
) -> Result<Option<(String, bool)>> {
    let mut live = Live::open(profile, group).await?;
    let (_, body) = live.rights(bot).await?;
    Ok(body
        .grants
        .iter()
        .find(|g| g.ability == ability)
        .and_then(|g| {
            let tool = g.tools.as_ref()?.iter().find(|t| t.id == resource)?;
            Some((
                tool.digest.clone(),
                g.scope.iter().any(|s| s == resource) && !g.off.iter().any(|o| o == resource),
            ))
        }))
}

/// The owner's yes to one role join for `bot`'s answer grant: that exact
/// join joins `agreed` in the next sealed record, and the server's rights
/// version moves to it. Idempotent: a join already agreed, or a record
/// already written whose version the server hasn't reached yet, is
/// finished. A join that isn't live any more is stale.
pub(crate) async fn agree_join(
    profile: &mut Profile,
    group: &str,
    bot: Id,
    role: &str,
    stay: &str,
    join_id: &str,
) -> Result<()> {
    let mut live = Live::open(profile, group).await?;
    if !live.mine(bot).await? {
        return Err(personal::ACCESS_DENIED);
    }
    let bot_hex = hex::encode(bot);
    let plains = live.sealed().await?;
    let (sealed, mut body) =
        super::personal_rights::latest(&plains, &bot_hex)?.ok_or(CANNOT_CHECK)?;
    let server = {
        let mut client = connect(&live.profile.groups, &live.scope).await?;
        rights_version_on(&mut client, bot).await?
    };
    let join = personal::Join {
        role: role.into(),
        stay: stay.into(),
        join_id: join_id.into(),
    };
    let op_of = |v: u64| {
        use sha2::{Digest, Sha256};
        let h = Sha256::new()
            .chain_update(b"mousse-groups-personal-agree-v0")
            .chain_update(group.as_bytes())
            .chain_update(bot)
            .chain_update(join_id.as_bytes())
            .chain_update(v.to_be_bytes())
            .finalize();
        let intent: [u8; 32] = h.into();
        (intent, format!("pa-agree-{}", hex::encode(&intent[..16])))
    };
    let agreed = |b: &personal::Admission| {
        b.grants
            .iter()
            .any(|g| g.ability == "answer" && g.agreed.contains(&join))
    };
    // Written before, its version not yet the server's: only the bump left.
    if sealed == server + 1 && agreed(&body) {
        let (_, op) = op_of(server);
        return match live.publish(&op, bot, server).await {
            Step::Done(()) => Ok(()),
            Step::Uncertain => Err(personal::UNCERTAIN),
            Step::Refused(f) => Err(f),
        };
    }
    if sealed != server {
        return Err(CANNOT_CHECK);
    }
    if agreed(&body) {
        return Ok(());
    }
    let now = live.snapshot().await?;
    let holds = now
        .roles
        .iter()
        .any(|r| r.id == role && r.joins.contains(&join));
    let Some(g) = body.grants.iter_mut().find(|g| {
        g.ability == "answer"
            && g.to
                .iter()
                .any(|s| s.get("role").and_then(Value::as_str) == Some(role))
    }) else {
        // The grant doesn't name this role: nothing to add.
        return Ok(());
    };
    if !holds {
        return Err(personal::STALE);
    }
    g.agreed.push(join);
    let (intent, op) = op_of(server);
    let plain = super::personal_rights::record(group, &bot_hex, &op, server + 1, &body);
    match live.record(&intent, &plain).await {
        Step::Done(()) => {}
        Step::Uncertain => return Err(personal::UNCERTAIN),
        Step::Refused(_) => return Err(personal::CONFLICT),
    }
    match live.publish(&op, bot, server).await {
        Step::Done(()) => Ok(()),
        Step::Uncertain => Err(personal::UNCERTAIN),
        Step::Refused(f) => Err(f),
    }
}

#[cfg(test)]
mod standing_tests {
    use super::*;
    use crate::groups::history::tests::{id, Channel};
    use personal::Member;

    const BOT: Id = [7; 16];
    /// Message `seq` of the fake channel is written by member [2; 16].
    const ASKER: Id = [2; 16];

    struct Fake {
        channel: Channel,
        /// After this many history pages the grant is revoked.
        revoke_at: Option<usize>,
        /// After this many history pages the asker has left the Group.
        leave_at: Option<usize>,
        reads: usize,
    }

    impl Standing for Fake {
        async fn author(&mut self, channel: Id, mention: Id) -> Result<Option<(Id, bool)>> {
            super::super::history::find_back(&mut self.channel, channel, |r| {
                (r.message.id == mention).then_some((r.message.member, false))
            })
            .await
        }
        async fn ask_root(&mut self, _: Id, _: Id) -> Result<Option<Id>> {
            Ok(None)
        }
        async fn standing(&mut self, _: Id) -> Result<(u64, personal::Admission, Snapshot)> {
            self.reads += 1;
            let pages = self.channel.pages;
            let revoked = self.revoke_at.is_some_and(|n| pages >= n);
            let left = self.leave_at.is_some_and(|n| pages >= n);
            let to = if revoked {
                json!([])
            } else {
                json!([{"person": hex::encode(ASKER), "stay": hex::encode(ASKER)}])
            };
            let body = serde_json::from_value(json!({
                "owner": hex::encode([1; 16]), "name": "Notes", "about": "", "skills": [],
                "grants": [{"ability": "answer", "abilityVersion": 1, "scope": [], "to": to,
                    "groupOwner": hex::encode([1; 16])}]
            }))
            .unwrap();
            let members = [[1u8; 16], ASKER]
                .iter()
                .filter(|m| !(left && **m == ASKER))
                .map(|m| Member {
                    member_id: hex::encode(m),
                    admin: false,
                })
                .collect();
            let now = Snapshot {
                group_id: "g".into(),
                roles_version: 1,
                owner: hex::encode([1; 16]),
                group_owner: hex::encode([1; 16]),
                members,
                roles: Vec::new(),
            };
            Ok((u64::try_from(self.reads).unwrap(), body, now))
        }
    }

    fn decide(revoke_at: Option<usize>, leave_at: Option<usize>) -> Result<(Id, u64)> {
        let mut f = Fake {
            channel: Channel::new(1_000),
            revoke_at,
            leave_at,
            reads: 0,
        };
        // The mention is 500 messages back: about 42 pages of search.
        let found = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(asker_standing(&mut f, BOT, [3; 16], id(500)));
        found.map(|(asker, _, version, _)| (asker, version))
    }

    #[test]
    fn a_mention_far_back_is_decided_on_rights_read_after_the_search() {
        // Unchanged: authorized, at the version read after the search.
        assert_eq!(decide(None, None), Ok((ASKER, 2)));
        // Revoked, or the asker left, while the search was on page 10.
        assert_eq!(decide(Some(10), None), Err(personal::ACCESS_DENIED));
        assert_eq!(decide(None, Some(10)), Err(personal::ACCESS_DENIED));
    }
}
