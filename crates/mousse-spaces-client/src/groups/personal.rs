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
use spaces_core::Id;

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
    scope TEXT NOT NULL, origin TEXT NOT NULL, op_id TEXT NOT NULL,
    binding TEXT CHECK((origin='local')=(binding IS NULL)),
    digest TEXT NOT NULL,
    intent BLOB CHECK(intent IS NULL OR length(intent)=32),
    mousse_bot TEXT NOT NULL,
    request TEXT,
    state TEXT NOT NULL CHECK(state IN ('reserved','registering','recording',
        'approving','granting','committed','terminal')),
    reason TEXT CHECK((state='terminal')=(reason IS NOT NULL)),
    deadline INTEGER,
    bot BLOB CHECK(bot IS NULL OR length(bot)=16),
    -- The journal clock when this request's bot.approve was recorded.
    approved_at INTEGER,
    -- After commit, the bot in its bound channel: 0 not yet, 1 placed,
    -- 2 refused by the server (it can still be asked in general).
    placed INTEGER NOT NULL DEFAULT 0 CHECK(placed IN (0,1,2)),
    PRIMARY KEY(scope, origin, op_id)
) STRICT;
-- One started admission per bot at a time, whatever its origin, and one final.
CREATE UNIQUE INDEX IF NOT EXISTS personal_one_started ON personal_admissions(scope, mousse_bot)
    WHERE state IN ('registering','recording','approving','granting');
CREATE UNIQUE INDEX IF NOT EXISTS personal_one_final ON personal_admissions(scope, mousse_bot)
    WHERE state='committed';
CREATE TABLE IF NOT EXISTS personal_revoked (
    binding TEXT PRIMARY KEY,
    at INTEGER NOT NULL
) STRICT;
-- One monotonic clock for durable ordering: approvals and revocations.
CREATE TABLE IF NOT EXISTS personal_clock (n INTEGER PRIMARY KEY AUTOINCREMENT) STRICT;";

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
    /// Chosen but unticked: kept with its text so it can be ticked again.
    /// Absent means on, so an admission's bytes are unchanged.
    #[serde(default = "on", skip_serializing_if = "is_on")]
    pub on: bool,
}

fn on() -> bool {
    true
}
fn is_on(v: &bool) -> bool {
    *v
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
    /// Scope entries kept from before whose tool isn't confirmed now: off
    /// (disabled) until a later save supplies a digest again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub off: Vec<String>,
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

/// The approved default for a new personal bot: an admission whose initial
/// grants list is empty gets the ordinary `answer` ability (version 1) at
/// Only me (`to: []`, nobody but its owner), for the Group owner of `live`.
/// Any other admission is left exactly as given, and `private_answers` is
/// never made up. Only at creation: a later save that drops the ability
/// removes it, and nothing infers it from a missing grant.
pub(super) fn only_me(a: &mut Admission, live: &Snapshot) {
    if !a.grants.is_empty() {
        return;
    }
    a.grants.insert(
        0,
        Grant {
            ability: "answer".into(),
            ability_version: 1,
            scope: Vec::new(),
            to: Vec::new(),
            agreed: Vec::new(),
            group_owner: live.group_owner.clone(),
            alone: false,
            tools: None,
            off: Vec::new(),
        },
    );
}

/// Check the admission against the live roster it was built on. Anything
/// that names a person, role, join or office not exactly as it is now is
/// stale: the owner reviews it again.
/// The name has no length here: an edit keeps the stored name as it is.
pub(super) fn check(a: &Admission, live: &Snapshot) -> Result<()> {
    if a.owner != live.owner || a.name.trim().is_empty() {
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
    /// This profile's admission journal.
    fn db(&self) -> &Connection;
    /// The live signed roster, for this member only.
    async fn snapshot(&mut self) -> Result<Snapshot>;
    /// This member's own member ID.
    #[allow(dead_code)]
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
    /// Put the admitted bot in `channel` (hex) by the owner's own edit; the
    /// general channel needs nothing.
    async fn place(&mut self, op: &str, bot: Id, channel: &str) -> Step<()>;
    /// The owner's signed removal of their bot: final, never approved again.
    async fn remove(&mut self, op: &str, bot: Id) -> Step<()>;
    /// Move the server's rights version of `bot` from `expected` to the
    /// next (`personal.rights.version`), the only rights state it keeps.
    async fn publish(&mut self, op: &str, bot: Id, expected: u64) -> Step<()>;
    /// Whether `bot` is now an active personal bot of this member.
    async fn mine(&mut self, bot: Id) -> Result<bool>;
    /// Whether every device of this member enrolled now announced
    /// `bot-text-uncapped` (`abilities`). Any doubt: no.
    async fn bot_text_uncapped(&mut self) -> bool;
}

/// Who asked. Each caller's opIds live in their own space: the same opId
/// from the local window and from two phones are three different journal
/// identities, and a guessed foreign ID behaves like an absent one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Origin {
    Local,
    /// A directly paired phone with Full access, as the desktop service
    /// verified it. `identity` names the device and outlives Full access
    /// periods; `binding` names this authorization (device, original
    /// pairing, uninterrupted Full access period, computer, profile, owner
    /// login), so a regrant is a new binding for the same identity. Only
    /// their digests are kept.
    Phone {
        identity: Vec<u8>,
        binding: Vec<u8>,
    },
}

/// PENDING review: domains of the two phone digests.
pub(super) const PHONE_IDENTITY_DOMAIN: &[u8] = b"mousse-groups-phone-identity-v0";
pub(super) const PHONE_BINDING_DOMAIN: &[u8] = b"mousse-groups-phone-binding-v0";

impl Origin {
    /// The journal space: one per phone identity, so its opIds persist
    /// across regrants and never meet another phone's or the window's.
    fn key(&self) -> String {
        match self {
            Origin::Local => "local".into(),
            Origin::Phone { identity, .. } => {
                format!(
                    "phone:{}",
                    hex::encode(sha(&[PHONE_IDENTITY_DOMAIN, identity]))
                )
            }
        }
    }
    fn binding_key(&self) -> Option<String> {
        match self {
            Origin::Local => None,
            Origin::Phone { binding, .. } => {
                Some(hex::encode(sha(&[PHONE_BINDING_DOMAIN, binding])))
            }
        }
    }
}

/// A phone queues at most one request per bot in a Group; any number of
/// bots can wait at once, each until its reservation deadline.
/// A phone reservation's fixed deadline.
pub(super) const RESERVATION_MS: u64 = 10 * 60 * 1000;
const LIMIT: Failure = Failure("limit");
/// Characters in a new admission's name unless every device announced
/// `bot-text-uncapped` (writer only; see [`start`]).
const NEW_NAME: usize = 64;
const STARTED: &str = "('registering','recording','approving','granting')";

struct Row {
    origin: String,
    binding: Option<String>,
    approved_at: Option<i64>,
    placed: i64,
    op: String,
    digest: String,
    intent: Option<Vec<u8>>,
    request: Option<String>,
    state: String,
    reason: Option<String>,
    deadline: Option<u64>,
    bot: Option<Id>,
}

fn row(db: &Connection, scope: &str, origin: &str, op: &str) -> Result<Option<Row>> {
    Ok(db
        .query_row(
            "SELECT origin,op_id,digest,intent,request,state,reason,deadline,bot,binding,approved_at,placed
             FROM personal_admissions WHERE scope=? AND origin=? AND op_id=?",
            params![scope, origin, op],
            |r| {
                Ok(Row {
                    origin: r.get(0)?,
                    op: r.get(1)?,
                    digest: r.get(2)?,
                    intent: r.get(3)?,
                    request: r.get(4)?,
                    state: r.get(5)?,
                    reason: r.get(6)?,
                    deadline: r.get::<_, Option<i64>>(7)?.map(|d| d as u64),
                    bot: r.get(8)?,
                    binding: r.get(9)?,
                    approved_at: r.get(10)?,
                    placed: r.get(11)?,
                })
            },
        )
        .optional()?)
}

/// Move `r` from exactly `from` to `to`. False when something else moved it
/// first: every decision is a compare-and-set, so of two racing callers,
/// even in two processes, exactly one wins.
fn cas(
    db: &Connection,
    scope: &str,
    r: &Row,
    from: &str,
    to: &str,
    bot: Option<Id>,
) -> Result<bool> {
    let n = db.execute(
        "UPDATE personal_admissions SET state=?, bot=coalesce(?,bot)
         WHERE scope=? AND origin=? AND op_id=? AND state=?",
        params![to, bot, scope, r.origin, r.op, from],
    );
    match n {
        Ok(n) => Ok(n == 1),
        // Another admission of this bot holds the one started or committed slot.
        Err(rusqlite::Error::SqliteFailure(e, _))
            if e.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            Err(UNCERTAIN)
        }
        Err(e) => Err(e.into()),
    }
}

/// End `r` for good, from exactly `from`.
/// End every reservation of `origin` in `scope` whose deadline passed by
/// `now`, as `expired`: an abandoned one never holds its bot or stays
/// listed. Only reservations; a confirmed add has its own checks.
fn expire_overdue(db: &Connection, scope: &str, origin: &str, now: u64) -> Result<()> {
    db.execute(
        "UPDATE personal_admissions SET state='terminal', reason='expired'
         WHERE scope=? AND origin=? AND state='reserved' AND deadline IS NOT NULL AND deadline<=?",
        params![scope, origin, i64::try_from(now).map_err(|_| INVALID)?],
    )?;
    Ok(())
}

fn end(db: &Connection, scope: &str, r: &Row, from: &str, reason: &str) -> Result<bool> {
    Ok(db.execute(
        "UPDATE personal_admissions SET state='terminal', reason=?
         WHERE scope=? AND origin=? AND op_id=? AND state=?",
        params![reason, scope, r.origin, r.op, from],
    )? == 1)
}

/// When `binding` was revoked, on the journal clock.
fn revoked_at(db: &Connection, binding: &str) -> Result<Option<i64>> {
    Ok(db
        .query_row(
            "SELECT at FROM personal_revoked WHERE binding=?",
            [binding],
            |r| r.get(0),
        )
        .optional()?)
}

fn revoked(db: &Connection, binding: &str) -> Result<bool> {
    Ok(revoked_at(db, binding)?.is_some())
}

/// The next reading of the journal clock.
fn tick(db: &Connection) -> Result<i64> {
    db.execute("INSERT INTO personal_clock DEFAULT VALUES", [])?;
    Ok(db.last_insert_rowid())
}

/// Reconcile this profile's admission of `bot` from the journal (a lost
/// reply, a restart) and answer its local bot, channel and opId once it is
/// committed. Pending: its own error (`uncertain`, ...). No journal entry
/// (admitted elsewhere): `cannot_check`.
pub(super) async fn reconcile_bot<P: Ports>(
    ports: &mut P,
    scope: &str,
    bot: &Id,
) -> Result<(String, String, String)> {
    tables(ports.db())?;
    let found: Option<(String, String)> = ports
        .db()
        .query_row(
            "SELECT origin,op_id FROM personal_admissions WHERE scope=? AND bot=?
             AND state!='terminal' ORDER BY rowid DESC LIMIT 1",
            params![scope, bot],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (origin, op) = found.ok_or(CANNOT_CHECK)?;
    let r = row(ports.db(), scope, &origin, &op)?.ok_or(CANNOT_CHECK)?;
    let request = r.request.clone().ok_or(CANNOT_CHECK)?;
    let id = resume(ports, scope, r).await?;
    if &id != bot {
        return Err(CANNOT_CHECK);
    }
    let add: AddInput = serde_json::from_str(&request).map_err(|_| CANNOT_CHECK)?;
    Ok((add.mousse_bot_id, add.channel_id, add.op_id))
}

/// Whether an admitted bot is in its bound channel: `placed: true`, or
/// `placed: false` with `placement` "pending" (not yet answered; retried)
/// or "refused" (the server refused; it can still be asked in general).
pub(super) fn placement(db: &Connection, scope: &str, op: &str, out: &mut Value) -> Result<()> {
    let placed: Option<i64> = db
        .query_row(
            "SELECT placed FROM personal_admissions WHERE scope=? AND origin='local' AND op_id=?",
            params![scope, op],
            |r| r.get(0),
        )
        .optional()?;
    match placed {
        Some(1) => out["placed"] = json!(true),
        Some(2) => {
            out["placed"] = json!(false);
            out["placement"] = json!("refused");
        }
        _ => {
            out["placed"] = json!(false);
            out["placement"] = json!("pending");
        }
    }
    Ok(())
}

/// Whether this profile admitted `bot` as its own personal bot in `scope`:
/// read from the admission journal, with no network.
pub(super) fn admitted(db: &Connection, scope: &str, bot: &Id) -> Result<bool> {
    tables(db)?;
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM personal_admissions WHERE scope=? AND bot=? AND state='committed')",
        params![scope, bot],
        |r| r.get(0),
    )?)
}

/// Each personal bot this profile admitted in `scope`: (bot ID hex, its
/// mousseBotId). Read from the admission journal, with no network.
pub(super) fn admitted_bots(db: &Connection, scope: &str) -> Result<Vec<(String, String)>> {
    tables(db)?;
    let mut q = db.prepare(
        "SELECT bot,mousse_bot FROM personal_admissions
         WHERE scope=? AND state='committed' AND bot IS NOT NULL ORDER BY mousse_bot",
    )?;
    let rows = q.query_map([scope], |r| {
        Ok((hex::encode(r.get::<_, Vec<u8>>(0)?), r.get::<_, String>(1)?))
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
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

/// The commands journal's opId for one step: unique per caller and opId,
/// and a valid token whatever the caller's opId was.
fn sub(scope: &str, r: &Row, step: &str) -> String {
    step_op(scope, &r.origin, &r.op, step)
}

fn step_op(scope: &str, origin: &str, op: &str, step: &str) -> String {
    let id = sha(&[scope.as_bytes(), origin.as_bytes(), op.as_bytes()]);
    format!("pa-{}:{step}", hex::encode(&id[..16]))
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

fn terminal(reason: Option<&str>) -> Failure {
    match reason {
        Some("stale") => STALE,
        _ => NOT_AVAILABLE,
    }
}

/// Try to end a started admission on proof. `Ok(true)`: ended for good.
async fn exclude_started<P: Ports>(
    ports: &mut P,
    scope: &str,
    r: &Row,
    reason: &str,
) -> Result<bool> {
    match (r.state.as_str(), r.bot) {
        ("registering", _) => {
            if ports.never_registered(&sub(scope, r, "register")).await? {
                return end(ports.db(), scope, r, "registering", reason);
            }
            // It may have registered: resolve it, then withdraw.
            if let Step::Done(bot) = ports.register(&sub(scope, r, "register"), "").await {
                if cas(ports.db(), scope, r, "registering", "recording", Some(bot))? {
                    let now = row(ports.db(), scope, &r.origin, &r.op)?.ok_or(CANNOT_CHECK)?;
                    return Box::pin(exclude_started(ports, scope, &now, reason)).await;
                }
            }
            Ok(false)
        }
        // Registered, never turned on: the signed withdrawal commits only if
        // that still holds, and then no approval can ever find it.
        (from @ ("recording" | "approving"), Some(bot)) => {
            match ports.withdraw(&sub(scope, r, "withdraw"), bot).await {
                Step::Done(()) => end(ports.db(), scope, r, from, reason),
                _ => Ok(false),
            }
        }
        _ => Ok(false),
    }
}

/// A request under a revoked binding without proof of approval first. A
/// registration never turned on is withdrawn; one the server turned on all
/// the same (a lost reply) is retired by the owner's signed removal. Only
/// then does it end; until then it stays pending and inactive.
async fn revoked_end<P: Ports>(ports: &mut P, scope: &str, r: &Row) -> Result<Id> {
    if r.state == "reserved" {
        end(ports.db(), scope, r, "reserved", "revoked")?;
        return Err(NOT_AVAILABLE);
    }
    if exclude_started(ports, scope, r, "revoked").await? {
        return Err(NOT_AVAILABLE);
    }
    let Some(bot) = r.bot else {
        return Err(UNCERTAIN);
    };
    if matches!(r.state.as_str(), "approving" | "granting" | "committed") && ports.mine(bot).await?
    {
        if let Step::Done(()) = ports.remove(&sub(scope, r, "remove"), bot).await {
            end(ports.db(), scope, r, &r.state, "revoked")?;
            return Err(NOT_AVAILABLE);
        }
    }
    Err(UNCERTAIN)
}

/// Move one started admission forward as far as it can go now.
async fn resume<P: Ports>(ports: &mut P, scope: &str, mut r: Row) -> Result<Id> {
    if r.state == "terminal" {
        return Err(terminal(r.reason.as_deref()));
    }
    if r.state == "reserved" {
        return Err(UNCERTAIN);
    }
    // A revoked caller's unfinished work never goes forward: it ends on
    // proof, or stays pending and inactive.
    // Under a revoked binding only what the journal proves was approved
    // before the revocation was recorded goes on. Anything else never gets
    // an approval or activation: it ends on proof, or stays pending.
    let gone = match &r.binding {
        Some(b) => revoked_at(ports.db(), b)?,
        None => None,
    };
    if let Some(at) = gone {
        if r.approved_at.is_none_or(|approved| approved >= at) {
            return revoked_end(ports, scope, &r).await;
        }
    }
    let add: AddInput = serde_json::from_str(r.request.as_deref().ok_or(CANNOT_CHECK)?)
        .map_err(|_| CANNOT_CHECK)?;
    loop {
        let from = r.state.clone();
        let (to, bot) = match from.as_str() {
            "registering" => match ports
                .register(&sub(scope, &r, "register"), &add.admission.name)
                .await
            {
                Step::Done(id) => ("recording", Some(id)),
                Step::Uncertain | Step::Refused(_) => {
                    if ports.never_registered(&sub(scope, &r, "register")).await?
                        && end(ports.db(), scope, &r, "registering", "abandoned")?
                    {
                        return Err(NOT_AVAILABLE);
                    }
                    return Err(UNCERTAIN);
                }
            },
            "recording" => {
                let id = r.bot.ok_or(CANNOT_CHECK)?;
                let intent: [u8; 32] = r
                    .intent
                    .as_deref()
                    .and_then(|i| i.try_into().ok())
                    .ok_or(CANNOT_CHECK)?;
                match ports
                    .record(&intent, &plain(scope, &add, &intent, id))
                    .await
                {
                    Step::Done(()) => ("approving", None),
                    Step::Uncertain => return Err(UNCERTAIN),
                    Step::Refused(f) => return Err(f),
                }
            }
            "approving" => match ports
                .approve(&sub(scope, &r, "approve"), r.bot.ok_or(CANNOT_CHECK)?)
                .await
            {
                Step::Done(()) => ("granting", None),
                Step::Uncertain => return Err(UNCERTAIN),
                Step::Refused(_) => return Err(CANNOT_CHECK),
            },
            // The sealed record holds the rights; the server learns only that
            // they now exist, at rights version 1. No holders reach it.
            "granting" => {
                match ports
                    .publish(&sub(scope, &r, "grant"), r.bot.ok_or(CANNOT_CHECK)?, 0)
                    .await
                {
                    Step::Done(()) => ("committed", None),
                    Step::Uncertain => return Err(UNCERTAIN),
                    Step::Refused(f) => return Err(f),
                }
            }
            "committed" => {
                let id = r.bot.ok_or(CANNOT_CHECK)?;
                // After current authorization: still this member's own.
                ports.snapshot().await.map_err(|_| ACCESS_DENIED)?;
                if !ports.mine(id).await? {
                    return Err(NOT_AVAILABLE);
                }
                // Only now, admitted, does it go into its bound channel, by
                // the owner's own edit. Retried until the server answers.
                if r.placed == 0 {
                    let placed = match ports
                        .place(&sub(scope, &r, "place"), id, &add.channel_id)
                        .await
                    {
                        Step::Done(()) => Some(1),
                        Step::Refused(_) => Some(2),
                        Step::Uncertain => None,
                    };
                    if let Some(p) = placed {
                        ports.db().execute(
                            "UPDATE personal_admissions SET placed=? WHERE scope=? AND origin=? AND op_id=?",
                            params![p, scope, r.origin, r.op],
                        )?;
                    }
                }
                return Ok(id);
            }
            _ => return Err(NOT_AVAILABLE),
        };
        if !cas(ports.db(), scope, &r, &from, to, bot)? {
            // Moved by someone else meanwhile (an exclusion): read it again.
            r = row(ports.db(), scope, &r.origin, &r.op)?.ok_or(CANNOT_CHECK)?;
            return Box::pin(resume(ports, scope, r)).await;
        }
        if to == "granting" {
            let at = tick(ports.db())?;
            ports.db().execute(
                "UPDATE personal_admissions SET approved_at=? WHERE scope=? AND origin=? AND op_id=?",
                params![at, scope, r.origin, r.op],
            )?;
            r.approved_at = Some(at);
        }
        if to == "committed" {
            // Requests queued for this bot are closed, naming nobody.
            ports.db().execute(
                "UPDATE personal_admissions SET state='terminal', reason='stale'
                 WHERE scope=? AND mousse_bot=? AND state='reserved'",
                params![scope, add.mousse_bot_id],
            )?;
        }
        r.state = to.into();
        r.bot = bot.or(r.bot);
    }
}

/// Started admissions of `bot` by anyone: finish or, on proof, end each
/// before another may start. Queued phone requests don't count.
async fn settle_started<P: Ports>(ports: &mut P, scope: &str, bot: &str) -> Result<()> {
    let started: Vec<(String, String)> = {
        let mut q = ports.db().prepare(&format!(
            "SELECT origin,op_id FROM personal_admissions WHERE scope=? AND mousse_bot=?
             AND state IN {STARTED}"
        ))?;
        let rows = q.query_map(params![scope, bot], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<std::result::Result<_, _>>()?
    };
    for (origin, op) in started {
        let Some(r) = row(ports.db(), scope, &origin, &op)? else {
            continue;
        };
        match resume(ports, scope, r).await {
            Ok(_) => return Err(NOT_AVAILABLE), // It joined: no second bot.
            Err(NOT_AVAILABLE) | Err(STALE) => continue,
            Err(_) => {
                let r = row(ports.db(), scope, &origin, &op)?.ok_or(CANNOT_CHECK)?;
                if !exclude_started(ports, scope, &r, "abandoned").await? {
                    return Err(UNCERTAIN);
                }
            }
        }
    }
    let committed: bool = ports.db().query_row(
        "SELECT EXISTS(SELECT 1 FROM personal_admissions WHERE scope=? AND mousse_bot=?
         AND state='committed')",
        params![scope, bot],
        |r| r.get(0),
    )?;
    if committed {
        return Err(NOT_AVAILABLE);
    }
    Ok(())
}

/// Check the live roster, then claim the one started slot for this bot.
async fn start<P: Ports>(
    ports: &mut P,
    scope: &str,
    origin: &str,
    add: &AddInput,
    reserved: bool,
) -> Result<Id> {
    settle_started(ports, scope, &add.mousse_bot_id).await?;
    let live = ports.snapshot().await?;
    if live.id() != add.snapshot_id || live.roles_version != add.roles_version {
        return Err(STALE);
    }
    check(&add.admission, &live)?;
    // A new admission's name passes 64 characters only when every device
    // of this member announced it reads more: older desktop runners refuse
    // a longer name (`validRunner`). Asked only past the old cap.
    if add.admission.name.chars().count() > NEW_NAME && !ports.bot_text_uncapped().await {
        return Err(INVALID);
    }
    // Every new ability starts at Only me: an admission with no grants at
    // all gets `answer` at Only me in its first sealed record, written from
    // the roster just checked; any other is kept as given. Only here, when
    // the admission is first started: a replay of the same opId resumes the
    // kept request, so the first record is the same bytes. The consent
    // intent stays the request as sent, so digests and id_conflict are as
    // before.
    let mut kept = add.clone();
    only_me(&mut kept.admission, &live);
    check(&kept.admission, &live)?;
    let request = serde_json::to_string(&kept).map_err(|_| INVALID)?;
    let intent = add.intent();
    let claimed = if reserved {
        ports.db().execute(
            "UPDATE personal_admissions SET state='registering', intent=?, request=?
             WHERE scope=? AND origin=? AND op_id=? AND state='reserved' AND digest=?",
            params![
                intent.as_slice(),
                request,
                scope,
                origin,
                add.op_id,
                add.digest
            ],
        )
    } else {
        ports.db().execute(
            "INSERT INTO personal_admissions(scope,origin,op_id,digest,intent,mousse_bot,request,state)
             VALUES(?,?,?,?,?,?,?,'registering')",
            params![scope, origin, add.op_id, add.digest, intent.as_slice(), add.mousse_bot_id, request],
        )
    };
    match claimed {
        Ok(1) => {}
        Ok(_) => {
            // Ended or claimed by another caller meanwhile.
            let r = row(ports.db(), scope, origin, &add.op_id)?.ok_or(NOT_AVAILABLE)?;
            return Box::pin(resume(ports, scope, r)).await;
        }
        Err(rusqlite::Error::SqliteFailure(e, _))
            if e.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            return Err(UNCERTAIN)
        }
        Err(e) => return Err(e.into()),
    }
    let r = row(ports.db(), scope, origin, &add.op_id)?.ok_or(CANNOT_CHECK)?;
    resume(ports, scope, r).await
}

/// `groups.personal.add` from the owner's own window.
pub(super) async fn add<P: Ports>(ports: &mut P, scope: &str, add: AddInput) -> Result<Id> {
    tables(ports.db())?;
    if add.group_id != scope || !add.well_formed() {
        return Err(INVALID);
    }
    let origin = Origin::Local.key();
    let found = row(ports.db(), scope, &origin, &add.op_id)?;

    if let Some(r) = found {
        if r.intent.as_deref() != Some(add.intent().as_slice()) {
            return Err(CONFLICT);
        }
        return resume(ports, scope, r).await;
    }
    start(ports, scope, &origin, &add, false).await
}

/// `groups.personal.status` for the owner's own window: reconcile, then report.
pub(super) async fn status<P: Ports>(ports: &mut P, scope: &str, q: StatusInput) -> Result<Value> {
    tables(ports.db())?;
    if q.group_id != scope || !token(&q.op_id) || !hex64(&q.digest) {
        return Err(INVALID);
    }
    let origin = Origin::Local.key();
    let Some(r) = row(ports.db(), scope, &origin, &q.op_id)? else {
        return Ok(json!({"state": "absent"}));
    };
    if r.digest != q.digest {
        return Ok(json!({"state": "conflict"}));
    }
    match resume(ports, scope, r).await {
        Ok(bot) => {
            let mut v = json!({"state": "committed", "botId": hex::encode(bot)});
            placement(ports.db(), scope, &q.op_id, &mut v)?;
            Ok(v)
        }
        Err(e) => match row(ports.db(), scope, &origin, &q.op_id)?.map(|r| r.state) {
            // Ended on proof: nothing under this opId is unresolved. Its
            // terminal row still refuses every later add under it.
            Some(s) if s == "terminal" => Ok(json!({"state": "absent"})),
            Some(s) if s == "committed" => Err(e),
            _ => Ok(json!({"state": "pending"})),
        },
    }
}

// ---- The paired phone's route (`groups.phone.personal.*`). PENDING review. ----

/// The caller's phone identity key and binding key.
fn phone(origin: &Origin) -> Result<(String, String)> {
    match origin {
        Origin::Phone { identity, binding } if !identity.is_empty() && !binding.is_empty() => {
            Ok((origin.key(), origin.binding_key().ok_or(INVALID)?))
        }
        _ => Err(INVALID),
    }
}

/// The same phone and opId under another binding (Full access revoked and
/// granted again): never the old result, never a terminal answer. The old
/// request is reconciled privately on the computer.
fn same_binding(r: &Row, binding: &str) -> Result<()> {
    if r.binding.as_deref() == Some(binding) {
        Ok(())
    } else {
        Err(EARLIER_ACCESS)
    }
}

/// The same phone and opId under an earlier binding: nonterminal, never
/// the old result.
pub(super) const EARLIER_ACCESS: Failure = Failure("earlier_access");

/// What the phone may learn of one of its own requests.
async fn phone_state<P: Ports>(ports: &mut P, scope: &str, r: Row, now: u64) -> Result<Value> {
    let (origin, op) = (r.origin.clone(), r.op.clone());
    if r.state == "reserved" {
        if r.deadline.is_some_and(|d| now >= d)
            && end(ports.db(), scope, &r, "reserved", "expired")?
        {
            return Ok(json!({"state": "refused", "reason": "expired"}));
        }
        let found = row(ports.db(), scope, &origin, &op)?;
        if let Some(now) = found {
            if now.state == "reserved" {
                return Ok(json!({"state": "confirm_on_computer", "expires": now.deadline}));
            }
            return Box::pin(phone_state(ports, scope, now, 0)).await;
        }
    }
    let result = resume(ports, scope, r).await;
    let Ok(Some(now)) = row(ports.db(), scope, &origin, &op) else {
        return Ok(json!({"state": "unknown"}));
    };
    Ok(match (result, now.state.as_str()) {
        (Ok(bot), _) => json!({"state": "added", "botId": hex::encode(bot)}),
        (_, "terminal") => json!({"state": "refused", "reason": now.reason}),
        (Err(UNCERTAIN), _) => json!({"state": "unknown"}),
        _ => json!({"state": "adding"}),
    })
}

/// Queue a phone's request: reserve its opId and exact digest with the
/// caller binding and a fixed deadline. It admits nothing. An identical
/// retry reports the current state and never extends the deadline.
#[allow(clippy::too_many_arguments)]
pub(super) async fn phone_reserve<P: Ports>(
    ports: &mut P,
    scope: &str,
    caller: &Origin,
    op: &str,
    digest: &str,
    bot: &str,
    now: u64,
) -> Result<Value> {
    tables(ports.db())?;
    let (origin, binding) = phone(caller)?;
    if !token(op) || !token(bot) || !hex64(digest) {
        return Err(INVALID);
    }
    if revoked(ports.db(), &binding)? {
        return Err(NOT_AVAILABLE);
    }
    let found = row(ports.db(), scope, &origin, op)?;
    if let Some(r) = found {
        same_binding(&r, &binding)?;
        if r.state == "terminal" {
            return Ok(json!({"state": "refused", "reason": r.reason}));
        }
        if r.digest != digest {
            return Err(CONFLICT);
        }
        return phone_state(ports, scope, r, now).await;
    }
    let tx =
        rusqlite::Transaction::new_unchecked(ports.db(), rusqlite::TransactionBehavior::Immediate)?;
    expire_overdue(&tx, scope, &origin, now)?;
    let (mine_for_bot, joined): (bool, bool) = tx.query_row(
        "SELECT
           EXISTS(SELECT 1 FROM personal_admissions WHERE origin=?1 AND scope=?2 AND mousse_bot=?3 AND state!='terminal' AND state!='committed'),
           EXISTS(SELECT 1 FROM personal_admissions WHERE scope=?2 AND mousse_bot=?3 AND state='committed')",
        params![origin, scope, bot],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if joined {
        return Err(NOT_AVAILABLE);
    }
    if mine_for_bot {
        return Err(LIMIT);
    }
    tx.execute(
        "INSERT INTO personal_admissions(scope,origin,binding,op_id,digest,mousse_bot,state,deadline)
         VALUES(?,?,?,?,?,?,'reserved',?)",
        params![scope, origin, binding, op, digest, bot, (now + RESERVATION_MS) as i64],
    )?;
    tx.commit()?;
    // Fixed here, once: no retry or status ever moves it.
    Ok(json!({"state": "confirm_on_computer", "expires": now + RESERVATION_MS}))
}

/// The owner confirmed a phone's request on this computer: admit it, from
/// exactly the reserved digest. Late, ended, expired, revoked or regranted:
/// refused.
pub(super) async fn phone_confirm<P: Ports>(
    ports: &mut P,
    scope: &str,
    caller: &Origin,
    add: AddInput,
    now: u64,
) -> Result<Id> {
    tables(ports.db())?;
    let (origin, binding) = phone(caller)?;
    if add.group_id != scope || !add.well_formed() {
        return Err(INVALID);
    }
    // Absence proves nothing, and nothing is admitted without a reservation.
    let r = row(ports.db(), scope, &origin, &add.op_id)?.ok_or(NOT_AVAILABLE)?;
    same_binding(&r, &binding)?;
    if r.state == "terminal" {
        return Err(terminal(r.reason.as_deref()));
    }
    if r.digest != add.digest {
        return Err(CONFLICT);
    }
    match r.state.as_str() {
        "reserved" => {
            if revoked(ports.db(), &binding)? {
                end(ports.db(), scope, &r, "reserved", "revoked")?;
                return Err(NOT_AVAILABLE);
            }
            if r.deadline.is_some_and(|d| now >= d) {
                end(ports.db(), scope, &r, "reserved", "expired")?;
                return Err(NOT_AVAILABLE);
            }
            start(ports, scope, &origin, &add, true).await
        }
        _ => {
            if r.intent.is_some() && r.intent.as_deref() != Some(add.intent().as_slice()) {
                return Err(CONFLICT);
            }
            resume(ports, scope, r).await
        }
    }
}

/// End a phone's request on the computer: declined, failed system
/// confirmation, stale choices, a lost sheet. Reserved: ended at once, for
/// good. Started: ended only on proof; otherwise it stays pending and
/// inactive (`unknown`). Nothing under that opId: nothing to end.
pub(super) async fn phone_exclude<P: Ports>(
    ports: &mut P,
    scope: &str,
    caller: &Origin,
    op: &str,
    reason: &str,
    now: u64,
) -> Result<Value> {
    tables(ports.db())?;
    let (origin, binding) = phone(caller)?;
    let Some(r) = row(ports.db(), scope, &origin, op)? else {
        return Ok(json!({"state": "absent"}));
    };
    same_binding(&r, &binding)?;
    exclude_row(ports, scope, r, reason, now).await
}

async fn exclude_row<P: Ports>(
    ports: &mut P,
    scope: &str,
    r: Row,
    reason: &str,
    now: u64,
) -> Result<Value> {
    let (origin, op) = (r.origin.clone(), r.op.clone());
    if r.state == "reserved" && end(ports.db(), scope, &r, "reserved", reason)? {
        return Ok(json!({"state": "refused", "reason": reason}));
    }
    let r = row(ports.db(), scope, &origin, &op)?.ok_or(CANNOT_CHECK)?;
    if STARTED.contains(&format!("'{}'", r.state)) {
        exclude_started(ports, scope, &r, reason).await?;
    }
    let r = row(ports.db(), scope, &origin, &op)?.ok_or(CANNOT_CHECK)?;
    phone_state(ports, scope, r, now).await
}

/// A phone that may have crashed before sending asks to close its opId.
/// Only here does absence become an answer: in one transaction the journal
/// finds nothing under (this phone, opId) and records a terminal exclusion
/// under this binding, and only once that is durable is `expired` returned.
/// An add that got there first wins: its actual state is returned. Any read
/// or write failure is `unknown`, and nothing is excluded.
pub(super) async fn phone_expire<P: Ports>(
    ports: &mut P,
    scope: &str,
    caller: &Origin,
    op: &str,
    now: u64,
) -> Result<Value> {
    tables(ports.db())?;
    let (origin, binding) = phone(caller)?;
    if !token(op) {
        return Err(INVALID);
    }
    let excluded = (|| -> rusqlite::Result<bool> {
        let tx = rusqlite::Transaction::new_unchecked(
            ports.db(),
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let n = tx.execute(
            "INSERT OR IGNORE INTO personal_admissions(scope,origin,binding,op_id,digest,mousse_bot,state,reason)
             VALUES(?,?,?,?,'','','terminal','expired')",
            params![scope, origin, binding, op],
        )?;
        tx.commit()?;
        Ok(n == 1)
    })();
    match excluded {
        Ok(true) => Ok(json!({"state": "refused", "reason": "expired"})),
        Ok(false) => match row(ports.db(), scope, &origin, op) {
            Ok(Some(r)) => {
                same_binding(&r, &binding)?;
                phone_state(ports, scope, r, now).await
            }
            _ => Ok(json!({"state": "unknown"})),
        },
        Err(_) => Ok(json!({"state": "unknown"})),
    }
}

/// Full revocation of a phone's access: every request under that binding is
/// ended (on proof where it started), and the binding stays revoked, so its
/// pending confirmations never come back. A regrant is a new binding.
pub(super) async fn phone_revoke<P: Ports>(
    ports: &mut P,
    caller: &Origin,
    now: u64,
) -> Result<usize> {
    tables(ports.db())?;
    let (_, binding) = phone(caller)?;
    // Recorded once, on the journal clock: what was approved before it is
    // provably so, everything after it is not.
    if !revoked(ports.db(), &binding)? {
        let at = tick(ports.db())?;
        ports.db().execute(
            "INSERT INTO personal_revoked(binding,at) VALUES(?,?)",
            params![binding, at],
        )?;
    }
    let open: Vec<(String, String, String)> = {
        let mut q = ports.db().prepare(
            "SELECT scope,origin,op_id FROM personal_admissions WHERE binding=?
             AND state NOT IN ('terminal','committed')",
        )?;
        let rows = q.query_map([&binding], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect::<std::result::Result<_, _>>()?
    };
    let mut unresolved = 0;
    for (scope, origin, op) in open {
        let Some(r) = row(ports.db(), &scope, &origin, &op)? else {
            continue;
        };
        let v = exclude_row(ports, &scope, r, "revoked", now).await?;
        if v["state"] != "refused" {
            unresolved += 1;
        }
    }
    Ok(unresolved)
}

/// `groups.phone.personal.status`, scoped to the caller.
pub(super) async fn phone_status<P: Ports>(
    ports: &mut P,
    scope: &str,
    caller: &Origin,
    op: &str,
    now: u64,
) -> Result<Value> {
    tables(ports.db())?;
    let (origin, binding) = phone(caller)?;
    match row(ports.db(), scope, &origin, op) {
        Ok(None) => Ok(json!({"state": "absent"})),
        Ok(Some(r)) => {
            same_binding(&r, &binding)?;
            phone_state(ports, scope, r, now).await
        }
        Err(_) => Ok(json!({"state": "unknown"})),
    }
}

/// This phone's unresolved requests in `scope` under this binding, one per bot.
pub(super) fn phone_pending(
    db: &Connection,
    scope: &str,
    caller: &Origin,
    now: u64,
    after: Option<&str>,
) -> Result<Value> {
    tables(db)?;
    let (origin, binding) = phone(caller)?;
    let tx = rusqlite::Transaction::new_unchecked(db, rusqlite::TransactionBehavior::Immediate)?;
    expire_overdue(&tx, scope, &origin, now)?;
    // One page in bot order after the cursor; one more row says there is more.
    let mut q = tx.prepare(
        "SELECT op_id,mousse_bot FROM personal_admissions WHERE scope=? AND origin=? AND binding=?
         AND state NOT IN ('terminal','committed') AND mousse_bot>? ORDER BY mousse_bot,op_id LIMIT ?",
    )?;
    let rows = q.query_map(
        params![
            scope,
            origin,
            binding,
            after.unwrap_or(""),
            PENDING_PAGE + 1
        ],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
    )?;
    let mut rows = rows.collect::<std::result::Result<Vec<_>, _>>()?;
    drop(q);
    tx.commit()?;
    let more = rows.len() > PENDING_PAGE as usize;
    rows.truncate(PENDING_PAGE as usize);
    let next = more
        .then(|| rows.last().map(|(_, bot)| bot.clone()))
        .flatten();
    let pending: Vec<Value> = rows
        .into_iter()
        .map(|(op, bot)| json!({"opId": op, "mousseBotId": bot}))
        .collect();
    let mut out = json!({ "pending": pending });
    if let Some(next) = next {
        out["next"] = json!(next);
    }
    Ok(out)
}

/// Pending phone requests listed per page; `next` pages on.
pub(super) const PENDING_PAGE: i64 = 100;

#[cfg(test)]
#[path = "personal_tests.rs"]
mod tests;
