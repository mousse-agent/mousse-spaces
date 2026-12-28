//! D7: native admission of an owner's personal bot. PENDING architecture
//! review; draft, desktop protocol version 2 and self-hosted Groups only.
//!
//! The desktop (`src/mms/groups/runtime/nativePersonal.ts`) calls:
//! - `groups.personal.list {groupId}` → the signed roster the owner reviews
//!   ([`Snapshot::json`]), with this native's `snapshotId` over it.
//! - `groups.personal.add {groupId, channelId, mousseBotId, opId, snapshotId,
//!   rolesVersion, digest, admission}` → `{botId}`.
//! - `groups.personal.status {groupId, opId, digest}` → `{state}`: the
//!   journal lookup it makes before every add (`absent`, `pending`,
//!   `conflict`, or `committed` with `botId`).
//!
//! One add is a fixed chain, each step durable before the next:
//! 1. `registering`: `bot.register` with key 4, under `<opId>:register`, its
//!    new key journaled beside it. The server keeps the bot pending: hidden
//!    and unable to sign in.
//! 2. `recording`: one sealed `personal.admit` entry in the owner's own
//!    stream, under the add's intent.
//! 3. `approving`: the owner's own `bot.approve`. Only now is the bot visible.
//! 4. `granting`: its `answer` right: the chosen holders and always the
//!    owner (Only me when nobody else was chosen).
//! 5. `committed`.
//!
//! The add's intent binds every field but the opId: the desktop `digest`
//! (over the human choice and the desktop's own snapshot), this native's
//! `snapshotId` and `rolesVersion`, the channel, the local bot and the
//! admission exactly as consented. The request is kept as sent and a retry
//! resumes from it; nothing is rebuilt from today's roster. A changed intent
//! under the same opId is `id_conflict` and changes nothing.
//!
//! Abandonment is internal and only on proof. A registration that was never
//! sent, or whose signature expired with no receipt on a live session, never
//! existed. One that committed is retired by the owner's signed
//! `bot.withdraw`, which commits only while it was never turned on. Either
//! way the row ends `abandoned`, and nothing later turns that bot on. While
//! neither holds, the add stays pending and the bot inactive.
use crate::{Failure, Result, INVALID};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spaces_core::{rights::AnswerRight, Id};

pub(super) const STALE: Failure = Failure("stale_revision");
pub(super) const CONFLICT: Failure = Failure("id_conflict");
pub(super) const UNCERTAIN: Failure = Failure("uncertain");
pub(super) const NOT_AVAILABLE: Failure = Failure("not_available");
pub(super) const CANNOT_CHECK: Failure = Failure("cannot_check");
pub(super) const ACCESS_DENIED: Failure = Failure("access_denied");

/// PENDING architecture review: the owner stream the admission is sealed in.
pub(super) const STREAM: &str = "personal";
const INTENT_DOMAIN: &str = "mousse-groups-personal-add-v0";
const SNAPSHOT_DOMAIN: &str = "mousse-groups-personal-roster-v0";
const JOIN_DOMAIN: &str = "mousse-groups-role-join-v0";
const ABILITIES: [&str; 4] = ["answer", "free_busy", "create_event", "private_answers"];

const TABLES: &str = "
CREATE TABLE IF NOT EXISTS personal_admissions (
    scope TEXT NOT NULL, op_id TEXT NOT NULL,
    digest TEXT NOT NULL,
    intent BLOB NOT NULL CHECK(length(intent)=32),
    mousse_bot TEXT NOT NULL,
    request TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN
        ('registering','recording','approving','granting','committed','abandoned')),
    bot BLOB CHECK(bot IS NULL OR length(bot)=16),
    PRIMARY KEY(scope, op_id)
) STRICT;";

pub(super) fn tables(db: &Connection) -> Result<()> {
    db.execute_batch(TABLES)?;
    Ok(())
}

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

fn id32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
fn hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// ---- The roster the owner reviews. ----

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Join {
    pub role: String,
    pub stay: String,
    pub join_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Member {
    pub member_id: String,
    pub admin: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Role {
    pub id: String,
    pub joins: Vec<Join>,
}

/// The signed roster at one revision. A membership period ("stay") is the
/// member ID: leaving and joining again makes a new member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Snapshot {
    pub group_id: String,
    pub roles_version: u64,
    pub owner: String,
    pub group_owner: String,
    pub members: Vec<Member>,
    pub roles: Vec<Role>,
}

/// A role join's identity: the revision at which this member was last added
/// to this role, so leaving the role and coming back is a new join.
pub(super) fn join_id(group: &Id, role: &Id, member: &Id, joined: u64) -> String {
    hex::encode(sha(&[
        JOIN_DOMAIN.as_bytes(),
        group,
        role,
        member,
        &joined.to_be_bytes(),
    ]))
}

impl Snapshot {
    /// This native's `snapshotId`: everything the owner reviews of the
    /// signed roster, in a fixed order.
    pub(super) fn id(&self) -> String {
        let mut members: Vec<_> = self.members.iter().collect();
        members.sort_by(|a, b| a.member_id.cmp(&b.member_id));
        let mut roles: Vec<_> = self.roles.iter().collect();
        roles.sort_by(|a, b| a.id.cmp(&b.id));
        let canonical = json!([
            SNAPSHOT_DOMAIN,
            self.group_id,
            self.roles_version,
            self.owner,
            self.group_owner,
            members
                .iter()
                .map(|m| json!([m.member_id, m.admin]))
                .collect::<Vec<_>>(),
            roles
                .iter()
                .map(|r| {
                    let mut joins = r.joins.clone();
                    joins.sort_by(|a, b| a.stay.cmp(&b.stay));
                    json!([
                        r.id,
                        joins
                            .iter()
                            .map(|j| json!([j.stay, j.join_id]))
                            .collect::<Vec<_>>()
                    ])
                })
                .collect::<Vec<_>>(),
        ]);
        hex::encode(Sha256::digest(canonical.to_string().as_bytes()))
    }

    /// The `groups.personal.list` reply.
    pub(super) fn json(&self, joined: &[String]) -> Value {
        json!({
            "current": true,
            "groupId": self.group_id,
            "rolesVersion": self.roles_version,
            "snapshotId": self.id(),
            "owner": self.owner,
            "groupOwner": self.group_owner,
            "members": self.members.iter().map(|m| {
                let mut v = json!({"memberId": m.member_id, "stay": m.member_id});
                if m.admin {
                    v["admin"] = json!(true);
                }
                v
            }).collect::<Vec<_>>(),
            "roles": self.roles.iter().map(|r| json!({"id": r.id, "joins": r.joins}))
                .collect::<Vec<_>>(),
            "joined": joined,
        })
    }
}

// ---- What the desktop sends. ----

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Skill {
    pub id: String,
    pub text: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Tool {
    pub id: String,
    pub digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Grant {
    pub ability: String,
    pub ability_version: u64,
    pub scope: Vec<String>,
    /// `"everyone"`, `{role}` or `{person, stay}`.
    pub to: Vec<Value>,
    #[serde(default)]
    pub agreed: Vec<Join>,
    pub group_owner: String,
    #[serde(default)]
    pub alone: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<Vec<Tool>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Admission {
    pub owner: String,
    pub name: String,
    pub about: String,
    pub skills: Vec<Skill>,
    pub grants: Vec<Grant>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct AddInput {
    pub group_id: String,
    pub channel_id: String,
    pub mousse_bot_id: String,
    pub op_id: String,
    pub snapshot_id: String,
    pub roles_version: u64,
    pub digest: String,
    pub admission: Admission,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct StatusInput {
    pub group_id: String,
    pub op_id: String,
    pub digest: String,
}

fn token(s: &str) -> bool {
    super::commands::token(s)
}

impl AddInput {
    fn well_formed(&self) -> bool {
        token(&self.op_id)
            && token(&self.mousse_bot_id)
            && id32(&self.channel_id)
            && hex64(&self.snapshot_id)
            && hex64(&self.digest)
            && self.roles_version < (1 << 53)
    }

    /// Every field but the opId, as consented.
    pub(super) fn intent(&self) -> [u8; 32] {
        let mut bound = serde_json::to_value(self).unwrap_or(Value::Null);
        if let Some(map) = bound.as_object_mut() {
            map.remove("opId");
        }
        sha(&[INTENT_DOMAIN.as_bytes(), bound.to_string().as_bytes()])
    }
}

enum Subject {
    Everyone,
    Role(String),
    Person(String),
}

fn subject(v: &Value) -> Result<Subject> {
    match v {
        Value::String(s) if s == "everyone" => Ok(Subject::Everyone),
        Value::Object(m) if m.len() == 1 => match m.get("role").and_then(Value::as_str) {
            Some(r) if id32(r) => Ok(Subject::Role(r.into())),
            _ => Err(INVALID),
        },
        Value::Object(m) if m.len() == 2 => {
            match (
                m.get("person").and_then(Value::as_str),
                m.get("stay").and_then(Value::as_str),
            ) {
                (Some(p), Some(s)) if p == s && id32(p) => Ok(Subject::Person(p.into())),
                _ => Err(INVALID),
            }
        }
        _ => Err(INVALID),
    }
}

/// Check the admission against the live roster it was built on. Anything
/// that names a person, role, join or office not exactly as it is now is
/// stale: the owner reviews it again.
pub(super) fn check(a: &Admission, live: &Snapshot) -> Result<()> {
    if a.owner != live.owner || a.name.trim().is_empty() || a.name.len() > 64 {
        return Err(INVALID);
    }
    let mut seen = std::collections::BTreeSet::new();
    for g in &a.grants {
        if !ABILITIES.contains(&g.ability.as_str())
            || g.ability_version != 1
            || !seen.insert(g.ability.clone())
        {
            return Err(INVALID);
        }
        if g.group_owner != live.group_owner {
            return Err(STALE);
        }
        let calendar = matches!(g.ability.as_str(), "free_busy" | "create_event");
        match (&g.tools, calendar) {
            (None, false) => {
                if !g.scope.is_empty() {
                    return Err(INVALID);
                }
            }
            (Some(tools), true) => {
                let ok = tools.len() == g.scope.len()
                    && g.scope.iter().all(|s| tools.iter().any(|t| &t.id == s))
                    && tools.iter().all(|t| hex64(&t.digest));
                if !ok {
                    return Err(INVALID);
                }
            }
            (None, true) if g.scope.is_empty() && g.to.is_empty() => {}
            _ => return Err(INVALID),
        }
        if g.alone && g.ability != "create_event" {
            return Err(INVALID);
        }
        let mut owed: Vec<&Join> = Vec::new();
        for s in &g.to {
            match subject(s)? {
                Subject::Everyone => {}
                Subject::Person(p) => {
                    if !live.members.iter().any(|m| m.member_id == p) {
                        return Err(STALE);
                    }
                }
                Subject::Role(r) => {
                    let role = live.roles.iter().find(|x| x.id == r).ok_or(STALE)?;
                    owed.extend(role.joins.iter());
                }
            }
        }
        // Exactly the joins shown: none missing (Kim added since), none extra.
        let same = g.agreed.len() == owed.len()
            && owed.iter().all(|j| g.agreed.contains(j))
            && g.agreed.iter().all(|j| owed.contains(&j));
        if !same {
            return Err(STALE);
        }
    }
    Ok(())
}

/// The bot's `answer` right, always with its owner. A role is never given
/// to the server as a role: only the people whose joins the owner agreed to,
/// so somebody added to it later gets nothing without fresh consent, and
/// leaving the Group (a new member ID on return) ends it.
pub(super) fn answer_right(a: &Admission, owner: Id) -> Result<AnswerRight> {
    let mut right = AnswerRight::default();
    if let Some(g) = a.grants.iter().find(|g| g.ability == "answer") {
        for s in &g.to {
            match subject(s)? {
                Subject::Everyone => right.everyone = true,
                Subject::Role(r) => {
                    for j in g.agreed.iter().filter(|j| j.role == r) {
                        right.people.push(super::fixed(&j.stay)?);
                    }
                }
                Subject::Person(p) => right.people.push(super::fixed(&p)?),
            }
        }
    }
    right.people.push(owner);
    right.roles.sort_unstable();
    right.roles.dedup();
    right.people.sort_unstable();
    right.people.dedup();
    Ok(right)
}

// ---- What one step reaches. ----

pub(super) enum Step<T> {
    Done(T),
    /// Sent, outcome unknown: keep it pending.
    Uncertain,
    Refused(Failure),
}

/// The world the engine acts on. Every method is idempotent under its opId.
#[allow(async_fn_in_trait)]
pub(super) trait Ports {
    /// The live signed roster, for this member only.
    async fn snapshot(&mut self) -> Result<Snapshot>;
    /// This member's own member ID.
    fn me(&self) -> Id;
    /// Register the personal bot under `op`, or resolve the registration
    /// already journaled under it.
    async fn register(&mut self, op: &str, name: &str) -> Step<Id>;
    /// Proof that nothing under `op` committed or ever can: never
    /// journaled, or expired with no receipt on a live session.
    async fn never_registered(&mut self, op: &str) -> Result<bool>;
    /// The sealed owner record under `intent`, found or appended.
    async fn record(&mut self, intent: &[u8; 32], plain: &[u8]) -> Step<()>;
    async fn approve(&mut self, op: &str, bot: Id) -> Step<()>;
    async fn withdraw(&mut self, op: &str, bot: Id) -> Step<()>;
    async fn grant(&mut self, op: &str, bot: Id, right: &AnswerRight) -> Step<()>;
    /// Whether `bot` is now an active personal bot of this member.
    async fn mine(&mut self, bot: Id) -> Result<bool>;
}

struct Row {
    op: String,
    digest: String,
    intent: Vec<u8>,
    request: String,
    state: String,
    bot: Option<Id>,
}

fn row(db: &Connection, scope: &str, op: &str) -> Result<Option<Row>> {
    Ok(db
        .query_row(
            "SELECT op_id,digest,intent,request,state,bot FROM personal_admissions
             WHERE scope=? AND op_id=?",
            params![scope, op],
            |r| {
                Ok(Row {
                    op: r.get(0)?,
                    digest: r.get(1)?,
                    intent: r.get(2)?,
                    request: r.get(3)?,
                    state: r.get(4)?,
                    bot: r.get(5)?,
                })
            },
        )
        .optional()?)
}

fn set(db: &Connection, scope: &str, op: &str, state: &str, bot: Option<Id>) -> Result<()> {
    db.execute(
        "UPDATE personal_admissions SET state=?, bot=coalesce(?,bot) WHERE scope=? AND op_id=?",
        params![state, bot, scope, op],
    )?;
    Ok(())
}

/// The mousseBotIds this owner already admitted in `scope`.
pub(super) fn joined(db: &Connection, scope: &str) -> Result<Vec<String>> {
    tables(db)?;
    let mut q = db.prepare(
        "SELECT mousse_bot FROM personal_admissions WHERE scope=? AND state='committed'
         ORDER BY mousse_bot",
    )?;
    let rows = q.query_map([scope], |r| r.get::<_, String>(0))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

fn sub(op: &str, step: &str) -> String {
    format!("{op}:{step}")
}

fn plain(scope: &str, add: &AddInput, intent: &[u8], bot: Id) -> Vec<u8> {
    json!({
        "kind": "personal.admit", "version": 0, "groupId": scope, "opId": add.op_id,
        "botId": hex::encode(bot), "mousseBotId": add.mousse_bot_id,
        "channelId": add.channel_id, "intent": hex::encode(intent),
        "admission": add.admission,
    })
    .to_string()
    .into_bytes()
}

/// Move one admission forward as far as it can go now.
async fn resume<P: Ports>(db: &Connection, ports: &mut P, scope: &str, r: Row) -> Result<Id> {
    let add: AddInput = serde_json::from_str(&r.request).map_err(|_| CANNOT_CHECK)?;
    let mut state = r.state;
    let mut bot = r.bot;
    loop {
        match state.as_str() {
            "registering" => match ports
                .register(&sub(&r.op, "register"), &add.admission.name)
                .await
            {
                Step::Done(id) => {
                    set(db, scope, &r.op, "recording", Some(id))?;
                    (state, bot) = ("recording".into(), Some(id));
                }
                Step::Uncertain => {
                    if ports.never_registered(&sub(&r.op, "register")).await? {
                        set(db, scope, &r.op, "abandoned", None)?;
                        return Err(NOT_AVAILABLE);
                    }
                    return Err(UNCERTAIN);
                }
                Step::Refused(f) => {
                    // Refused outright, so it never ran.
                    if ports.never_registered(&sub(&r.op, "register")).await? {
                        set(db, scope, &r.op, "abandoned", None)?;
                    }
                    return Err(f);
                }
            },
            "recording" => {
                let id = bot.ok_or(CANNOT_CHECK)?;
                let intent: [u8; 32] = r.intent.as_slice().try_into().map_err(|_| CANNOT_CHECK)?;
                match ports
                    .record(&intent, &plain(scope, &add, &intent, id))
                    .await
                {
                    Step::Done(()) => {
                        set(db, scope, &r.op, "approving", None)?;
                        state = "approving".into();
                    }
                    Step::Uncertain => return Err(UNCERTAIN),
                    Step::Refused(f) => return Err(f),
                }
            }
            "approving" => {
                let id = bot.ok_or(CANNOT_CHECK)?;
                match ports.approve(&sub(&r.op, "approve"), id).await {
                    Step::Done(()) => {
                        set(db, scope, &r.op, "granting", None)?;
                        state = "granting".into();
                    }
                    Step::Uncertain => return Err(UNCERTAIN),
                    Step::Refused(_) => return Err(CANNOT_CHECK),
                }
            }
            "granting" => {
                let id = bot.ok_or(CANNOT_CHECK)?;
                let right = answer_right(&add.admission, ports.me())?;
                match ports.grant(&sub(&r.op, "grant"), id, &right).await {
                    Step::Done(()) => {
                        set(db, scope, &r.op, "committed", None)?;
                        state = "committed".into();
                    }
                    Step::Uncertain => return Err(UNCERTAIN),
                    Step::Refused(f) => return Err(f),
                }
            }
            "committed" => {
                let id = bot.ok_or(CANNOT_CHECK)?;
                // After current authorization: still this member's own.
                ports.snapshot().await.map_err(|_| ACCESS_DENIED)?;
                return if ports.mine(id).await? {
                    Ok(id)
                } else {
                    Err(NOT_AVAILABLE)
                };
            }
            _ => return Err(NOT_AVAILABLE),
        }
    }
}

/// An earlier add for the same bot under another opId: finish it, or, with
/// proof, end it, before a new one may start.
async fn settle_earlier<P: Ports>(
    db: &Connection,
    ports: &mut P,
    scope: &str,
    r: Row,
) -> Result<()> {
    let op = r.op.clone();
    match resume(db, ports, scope, r).await {
        Ok(_) => Err(NOT_AVAILABLE),  // It joined: no second bot.
        Err(NOT_AVAILABLE) => Ok(()), // Ended on proof, or gone.
        Err(_) => {
            let Some(now) = row(db, scope, &op)? else {
                return Err(UNCERTAIN);
            };
            match (now.state.as_str(), now.bot) {
                ("registering", _) => Err(UNCERTAIN),
                // Registered, maybe not yet turned on: the owner's newer
                // choice supersedes it. The signed withdrawal commits only if
                // it never was, and then no approval can ever find it.
                ("recording" | "approving", Some(bot)) => {
                    match ports.withdraw(&sub(&op, "withdraw"), bot).await {
                        Step::Done(()) => {
                            set(db, scope, &op, "abandoned", None)?;
                            Ok(())
                        }
                        _ => Err(UNCERTAIN),
                    }
                }
                _ => Err(UNCERTAIN),
            }
        }
    }
}

/// `groups.personal.add`
pub(super) async fn add<P: Ports>(
    db: &Connection,
    ports: &mut P,
    scope: &str,
    add: AddInput,
) -> Result<Id> {
    tables(db)?;
    if add.group_id != scope || !add.well_formed() {
        return Err(INVALID);
    }
    let intent = add.intent();
    if let Some(r) = row(db, scope, &add.op_id)? {
        if r.intent != intent {
            return Err(CONFLICT);
        }
        return resume(db, ports, scope, r).await;
    }
    // Earlier adds for this bot first, including after a restart.
    let earlier: Vec<String> = {
        let mut q = db.prepare(
            "SELECT op_id FROM personal_admissions WHERE scope=? AND mousse_bot=? AND state!='abandoned'",
        )?;
        let rows = q.query_map(params![scope, add.mousse_bot_id], |r| r.get::<_, String>(0))?;
        rows.collect::<std::result::Result<_, _>>()?
    };
    for op in earlier {
        if let Some(r) = row(db, scope, &op)? {
            settle_earlier(db, ports, scope, r).await?;
        }
    }
    let live = ports.snapshot().await?;
    if live.id() != add.snapshot_id || live.roles_version != add.roles_version {
        return Err(STALE);
    }
    check(&add.admission, &live)?;
    let request = serde_json::to_string(&add).map_err(|_| INVALID)?;
    db.execute(
        "INSERT INTO personal_admissions(scope,op_id,digest,intent,mousse_bot,request,state)
         VALUES(?,?,?,?,?,?,'registering')",
        params![
            scope,
            add.op_id,
            add.digest,
            intent.as_slice(),
            add.mousse_bot_id,
            request
        ],
    )?;
    let r = row(db, scope, &add.op_id)?.ok_or(CANNOT_CHECK)?;
    resume(db, ports, scope, r).await
}

/// `groups.personal.status`: reconcile, then report.
pub(super) async fn status<P: Ports>(
    db: &Connection,
    ports: &mut P,
    scope: &str,
    q: StatusInput,
) -> Result<Value> {
    tables(db)?;
    if q.group_id != scope || !token(&q.op_id) || !hex64(&q.digest) {
        return Err(INVALID);
    }
    let Some(r) = row(db, scope, &q.op_id)? else {
        return Ok(json!({"state": "absent"}));
    };
    if r.digest != q.digest {
        return Ok(json!({"state": "conflict"}));
    }
    let op = r.op.clone();
    match resume(db, ports, scope, r).await {
        Ok(bot) => Ok(json!({"state": "committed", "botId": hex::encode(bot)})),
        Err(e) => match row(db, scope, &op)?.map(|r| r.state) {
            // Ended on proof: no intent remains unresolved under this opId.
            Some(s) if s == "abandoned" => Ok(json!({"state": "absent"})),
            Some(s) if s == "committed" => Err(e),
            _ => Ok(json!({"state": "pending"})),
        },
    }
}

#[cfg(test)]
#[path = "personal_tests.rs"]
mod tests;
