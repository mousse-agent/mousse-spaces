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
    Profile,
};
use crate::{Failure, Result, INVALID};
use mousse_net_core::identity::SoftwareKey;
use rusqlite::params;
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_core::{rights::AnswerRight, wire::Action, Id};
use zeroize::Zeroizing;

pub(super) struct Live<'p> {
    pub profile: &'p mut Profile,
    pub scope: String,
    pub me: Id,
}

impl<'p> Live<'p> {
    /// Bound to this member of a self-hosted Group that records bot kinds.
    pub(super) async fn open(profile: &'p mut Profile, scope: &str) -> Result<Self> {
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
        let me = {
            let mut client = connect(&profile.groups, scope).await?;
            if !client.supports_personal() || !client.supports_roles() {
                return Err(Failure("update_required"));
            }
            client.group_directory().await?.my_member_id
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

/// Every current role join, from the keeper log's confirmed history (D6):
/// `joinId` is `personal::join_id` over the confirmed position of the entry
/// that last added the member to the role. PENDING integration: on the
/// branch that has the verified policy source (`stage4-policy5`
/// `policy_source::NativeSource`), this is
/// `NativeSource { profile, now }.access(scope).await?.roles`, mapped
/// `RoleMembership { role, stay, join_id }` → `personal::Join`. That source
/// fails closed without the witness's fresh head (its D6 gap 1). Here no
/// verified log is available: `cannot_check`, never the server's revision.
async fn verified_joins(_profile: &mut Profile, _scope: &str) -> Result<Vec<personal::Join>> {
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
        if !client.supports_personal() || !client.supports_roles() {
            return Err(CANNOT_CHECK);
        }
        let d = client.group_directory().await?;
        if d.my_member_id != self.me {
            return Err(personal::ACCESS_DENIED);
        }
        // RELEASE BLOCKER, not a scope decision: an ordinary member who owns
        // a personal bot has no verified view of role joins to consent to.
        // The fix belongs to the limited-disclosure review (a verified
        // consent view for non-editors). Until then: cannot_check.
        if !matches!(d.role.as_str(), "owner" | "admin") {
            return Err(CANNOT_CHECK);
        }
        let list = client.roles().await?;
        let owner = d
            .members
            .iter()
            .find(|m| m.role == "owner")
            .ok_or(CANNOT_CHECK)?;
        // Joins only from the keeper log's confirmed history, never from
        // the server's revision. The server's roles must agree with it.
        let verified = verified_joins(self.profile, &self.scope).await?;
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
        // Nothing the log confirms may be missing from the server's roles.
        if verified
            .iter()
            .any(|j| !roles.iter().any(|r| r.id == j.role))
        {
            return Err(CANNOT_CHECK);
        }
        Ok(Snapshot {
            group_id: self.scope.clone(),
            roles_version: list.revision,
            owner: hex::encode(self.me),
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
        let Ok(place) = super::owner_ops::general(&mut client).await else {
            return Step::Uncertain;
        };
        let mut io = OwnerIo::new(&mut client, self.scope.clone(), seal, place, None);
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
            Step::Done(_) => Step::Done(()),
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

    async fn grant(&mut self, op: &str, bot: Id, right: &AnswerRight) -> Step<()> {
        let request =
            serde_json::json!({"kind":"personal.grant","opId":op,"botId":hex::encode(bot),
            "everyone":right.everyone,
            "roles":right.roles.iter().map(hex::encode).collect::<Vec<_>>(),
            "people":right.people.iter().map(hex::encode).collect::<Vec<_>>()})
            .to_string();
        let action = || Action::SetAnswerRight {
            bot,
            right: right.clone(),
        };
        match self.run(op, request, action, None).await {
            Step::Done(_) => Step::Done(()),
            Step::Uncertain => Step::Uncertain,
            Step::Refused(f) => Step::Refused(f),
        }
    }

    async fn mine(&mut self, bot: Id) -> Result<bool> {
        let mut client = connect(&self.profile.groups, &self.scope).await?;
        let d = client.group_directory().await?;
        Ok(d.bots
            .iter()
            .any(|b| b.id == bot && b.personal && !b.inactive && b.owner_member_id == self.me))
    }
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
    let mut live = Live::open(profile, &scope).await?;
    let bot = personal::add(&mut live, &scope, req).await?;
    Ok(json!({"botId": hex::encode(bot)}))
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
}

/// `groups.personal.phone.pending`: this binding's unresolved requests in
/// one Group, as recorded. No status is made up and nothing expires here.
pub(super) async fn phone_pending(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: PendingCall = object(input)?;
    let who = caller(&req.phone_identity, &req.binding)?;
    let live = Live::open(profile, &req.group_id).await?;
    Ok(json!({"pending": personal::phone_pending(&live.profile.db, &req.group_id, &who)?}))
}
