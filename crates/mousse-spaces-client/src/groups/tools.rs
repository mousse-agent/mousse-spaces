//! Owner tool approvals for a personal bot's calendar abilities (stage 4,
//! draft; not registered yet). Desktop contract: mousse
//! `src/shared/groupPermissions.ts` @ 59daef1e, save rules as corrected at
//! 3e14b9c9 (`AbilityResource.tool`, `AbilityRight.paused`,
//! `BotRightsChange.abilities[].tools`).
//!
//! Tool approvals ride on the ordinary `groups.rights.read` and
//! `groups.rights.save` of a personal bot ([`read`], [`save`] wrap
//! `roles::read` and `roles::save_rights`):
//!
//! - **Save** splits the change. Everything but `tools` goes to the Group
//!   server as today. `tools` never does: it becomes one sealed entry
//!   `tool.approve {group, bot, opId, [abilityId, abilityVersion, tools]}` in
//!   the owner's own journal (`owner.append`, stream "tools"), bound to the
//!   ability version the server returned.
//! - `tools` may be a subset of `scope`. A scope ID without a supplied digest
//!   keeps its previous approval at the expected version, exactly, but
//!   disabled: it never counts again until a later save supplies a digest.
//! - An approval counts only while its `abilityVersion` is the ability's
//!   current server version. So if the append fails after the server save,
//!   the ability simply has no approved tools (paused), with no partial
//!   effect; the same opId again completes it and then returns the first
//!   result. A first save that grants a scope and approves its tools together
//!   is valid for the same reason: the approval becomes active only once both
//!   have committed.
//! - **Read**, for the bot's owner only, merges the journal in. Anyone else,
//!   Group admins included, gets no tool data at all.
//! - **`groups.owner.tools.observe`** records the live tool of one resource
//!   on this device and durably pauses an approval it no longer matches.
//! - [`for_dispatch`] is the check `groups.wake.take` runs.
//!
//! Every entry here is an owner-only effect: it says which of the owner's own
//! tools the owner's own bot may run. It is never an approval for delivery to
//! anyone, and nothing outside this file reads it.
//!
//! The journal holds IDs and digests only. Tool names, accounts, MCP metadata
//! and schemas are never stored here or sent to the Group server; the desktop
//! fills names from its own configuration.
#![allow(dead_code)] // parts are wired once single-server (local) mode lands

/// A stored approval: ability, version and its (resource, digest, disabled) pins.
type ApprovalRow = (String, u64, Vec<(String, String, bool)>);
/// A stored pin: digest, installation and the optional profile and calendar.
type PinRow = ([u8; 32], String, Option<String>, Option<String>);

use super::{commands, owner, roles};
use crate::{object, profile::Profile, Failure, Result, DENIED, INVALID};
use mousse_net_core::cbor::{self, Fields, Value as Cbor};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spaces_core::{
    wire::owner::{named_stream, Appended},
    Id,
};

const NOT_AVAILABLE: Failure = Failure("not_available");
const STALE: Failure = Failure("stale_revision");
const CONFLICT: Failure = Failure("id_conflict");
const BUSY: Failure = Failure("busy");
/// The only abilities tools are approved for.
const ABILITIES: [&str; 2] = ["free_busy", "create_event"];
const STREAM: &str = "tools";
const INTENT_DOMAIN: &[u8] = b"mousse-groups-tool-journal-v0";
const MAX_TEXT: usize = 256;
/// Compare-and-swap attempts on the journal before answering `busy`.
const ATTEMPTS: usize = 3;

/// `tool_pending` keeps one row per opId: `plan` until the approval is in the
/// journal (`done`), then `result`, the reply a replay of that opId gets.
const TABLES: &str = "
CREATE TABLE IF NOT EXISTS tool_pending (
    op_id TEXT PRIMARY KEY, scope TEXT NOT NULL,
    bot BLOB NOT NULL CHECK(length(bot)=16),
    request BLOB NOT NULL CHECK(length(request)=32),
    plan TEXT NOT NULL,
    produced TEXT,
    result TEXT,
    done INTEGER NOT NULL DEFAULT 0 CHECK(done IN (0,1))
) STRICT;
CREATE TABLE IF NOT EXISTS tool_observed (
    scope TEXT NOT NULL, bot BLOB NOT NULL CHECK(length(bot)=16),
    ability TEXT NOT NULL, resource TEXT NOT NULL,
    digest BLOB NOT NULL CHECK(length(digest)=32),
    isolated_profile TEXT NOT NULL, installation TEXT NOT NULL,
    PRIMARY KEY(scope, bot, ability, resource)
) STRICT;";

fn prepare(db: &Connection) -> Result<()> {
    db.execute_batch(TABLES)?;
    Ok(())
}

type Folded = Vec<((Id, String), State)>;

// ---- Identities. ----

/// The calendar resource ID the desktop computes: lowercase hex SHA-256 of
/// the canonical JSON
/// `["group-calendar-v1",isolatedProfileId,installationId,providerCalendarId]`.
///
/// Canonical JSON here is a compact array of strings: no spaces, standard
/// JSON string escaping as `JSON.stringify` writes it (`\"`, `\\`, `\b`,
/// `\f`, `\n`, `\r`, `\t`, other control characters as lowercase `\u00xx`,
/// everything else, including `/` and non-ASCII, as raw UTF-8). serde_json
/// writes exactly that for strings.
pub(crate) fn resource_id(isolated_profile: &str, installation: &str, calendar: &str) -> String {
    let canonical = serde_json::to_string(&[
        "group-calendar-v1",
        isolated_profile,
        installation,
        calendar,
    ])
    .expect("strings always serialize");
    hex::encode(Sha256::digest(canonical.as_bytes()))
}

/// 64 lowercase hex characters.
fn hex64(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn digest32(raw: &str) -> Result<[u8; 32]> {
    if !hex64(raw) {
        return Err(INVALID);
    }
    let bytes = hex::decode(raw).map_err(|_| INVALID)?;
    bytes.try_into().map_err(|_| INVALID)
}

fn bot_id(raw: &str) -> Result<Id> {
    let bytes = hex::decode(raw).map_err(|_| INVALID)?;
    bytes.try_into().map_err(|_| INVALID)
}

fn text(raw: &str) -> Result<String> {
    if raw.is_empty() || raw.len() > MAX_TEXT || raw.chars().any(char::is_control) {
        return Err(INVALID);
    }
    Ok(raw.to_owned())
}

fn group_of(profile: &Profile, handle: &str) -> Result<Id> {
    profile
        .groups
        .iter()
        .find(|g| g.handle == handle)
        .map(|g| g.group)
        .ok_or(DENIED)
}

/// This profile runs the bot: it holds the bot's key and has not removed it.
pub(super) fn runs_bot(db: &Connection, scope: &str, bot: &Id) -> Result<bool> {
    Ok(db
        .query_row(
            "SELECT 1 FROM bot_keys WHERE scope=? AND bot=? AND removed=0 AND secret IS NOT NULL",
            params![scope, bot],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

// ---- The journal. ----

/// One approved tool. A disabled one is an earlier approval kept as it was
/// for a resource the owner did not approve again: it never counts.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Tool {
    id: String,
    digest: [u8; 32],
    disabled: bool,
}

/// Approved tools of one ability at one server version.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Approved {
    ability: String,
    version: u64,
    tools: Vec<Tool>,
}

impl Approved {
    fn tool(&self, id: &str) -> Option<&Tool> {
        self.tools.iter().find(|t| t.id == id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Entry {
    Approve {
        group: Id,
        bot: Id,
        op: String,
        abilities: Vec<Approved>,
    },
    Pause {
        group: Id,
        bot: Id,
        ability: String,
        resource: String,
        digest: [u8; 32],
        /// The position of the approval it pauses, so a later approval of
        /// the same digest can be paused again.
        approval: u64,
    },
}

fn approved_cbor(a: &Approved) -> Cbor {
    let tools = a
        .tools
        .iter()
        .map(|t| {
            Cbor::Array(vec![
                Cbor::Text(t.id.clone()),
                Cbor::Bytes(t.digest.to_vec()),
                Cbor::Uint(u64::from(t.disabled)),
            ])
        })
        .collect();
    Cbor::Map(vec![
        (1, Cbor::Text(a.ability.clone())),
        (2, Cbor::Uint(a.version)),
        (3, Cbor::Array(tools)),
    ])
}

impl Entry {
    fn encode(&self) -> Vec<u8> {
        let map = match self {
            Self::Approve {
                group,
                bot,
                op,
                abilities,
            } => vec![
                (1, Cbor::Text("tool.approve".into())),
                (2, Cbor::Bytes(group.to_vec())),
                (3, Cbor::Bytes(bot.to_vec())),
                (4, Cbor::Text(op.clone())),
                (
                    5,
                    Cbor::Array(abilities.iter().map(approved_cbor).collect()),
                ),
            ],
            Self::Pause {
                group,
                bot,
                ability,
                resource,
                digest,
                approval,
            } => vec![
                (1, Cbor::Text("tool.pause".into())),
                (2, Cbor::Bytes(group.to_vec())),
                (3, Cbor::Bytes(bot.to_vec())),
                (6, Cbor::Text(ability.clone())),
                (7, Cbor::Text(resource.clone())),
                (8, Cbor::Bytes(digest.to_vec())),
                (9, Cbor::Uint(*approval)),
            ],
        };
        cbor::encode(&Cbor::Map(map))
    }

    /// `None` for anything else, which is not ours to read.
    fn decode(raw: &[u8]) -> Option<Self> {
        fn tool(v: Cbor) -> Option<Tool> {
            let Cbor::Array(parts) = v else { return None };
            let mut parts = parts.into_iter();
            match (parts.next()?, parts.next()?, parts.next()?, parts.next()) {
                (Cbor::Text(id), Cbor::Bytes(d), Cbor::Uint(off @ (0 | 1)), None) if hex64(&id) => {
                    Some(Tool {
                        id,
                        digest: d.try_into().ok()?,
                        disabled: off == 1,
                    })
                }
                _ => None,
            }
        }
        fn ability(v: Cbor) -> Option<Approved> {
            let mut f = Fields::from_value(v).ok()?;
            let a = Approved {
                ability: f.text(1).ok()?,
                version: f.uint(2).ok()?,
                tools: f
                    .array(3)
                    .ok()?
                    .into_iter()
                    .map(tool)
                    .collect::<Option<_>>()?,
            };
            f.finish().ok()?;
            ABILITIES.contains(&a.ability.as_str()).then_some(a)
        }
        let mut f = Fields::decode(raw).ok()?;
        let kind = f.text(1).ok()?;
        let group = f.fixed::<16>(2).ok()?;
        let bot = f.fixed::<16>(3).ok()?;
        let entry = match kind.as_str() {
            "tool.approve" => Self::Approve {
                group,
                bot,
                op: f.text(4).ok()?,
                abilities: f
                    .array(5)
                    .ok()?
                    .into_iter()
                    .map(ability)
                    .collect::<Option<_>>()?,
            },
            "tool.pause" => Self::Pause {
                group,
                bot,
                ability: f.text(6).ok()?,
                resource: f.text(7).ok()?,
                digest: f.fixed::<32>(8).ok()?,
                approval: f.uint(9).ok()?,
            },
            _ => return None,
        };
        f.finish().ok()?;
        Some(entry)
    }

    /// What it means. An approval is named by its opId, so a retry replays
    /// the first result; a pause by everything in it, including the
    /// approval it pauses.
    fn intent(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(INTENT_DOMAIN);
        match self {
            Self::Approve { group, op, .. } => {
                h.update(b"approve");
                h.update(group);
                h.update(op.as_bytes());
            }
            Self::Pause { .. } => {
                h.update(b"pause");
                h.update(self.encode());
            }
        }
        h.finalize().into()
    }
}

/// What the journal has for one (bot, ability): the newest approval by
/// ability version, where in the journal it is, and the resources paused
/// since then.
#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    approved: Approved,
    at: u64,
    paused: Vec<(String, [u8; 32])>,
}

impl State {
    /// The digest of an enabled, unpaused approval for `id`.
    fn live(&self, id: &str) -> Option<[u8; 32]> {
        let t = self.approved.tool(id).filter(|t| !t.disabled)?;
        (!self.paused.contains(&(t.id.clone(), t.digest))).then_some(t.digest)
    }
}

/// Fold the verified journal of one Group, oldest first. An approval
/// replaces an older one only with an equal or newer ability version and
/// clears its pauses; a pause applies only to the enabled tool and the
/// approval it names.
fn fold<'a>(group: Id, entries: impl IntoIterator<Item = (u64, &'a [u8])>) -> Folded {
    let mut state: Folded = Vec::new();
    for (seq, raw) in entries {
        match Entry::decode(raw) {
            Some(Entry::Approve {
                group: g,
                bot,
                abilities,
                ..
            }) if g == group => {
                for approved in abilities {
                    let key = (bot, approved.ability.clone());
                    let next = State {
                        approved,
                        at: seq,
                        paused: Vec::new(),
                    };
                    match state.iter_mut().find(|(k, _)| *k == key) {
                        Some((_, s)) if s.approved.version <= next.approved.version => *s = next,
                        Some(_) => {}
                        None => state.push((key, next)),
                    }
                }
            }
            Some(Entry::Pause {
                group: g,
                bot,
                ability,
                resource,
                digest,
                approval,
            }) if g == group => {
                let key = (bot, ability);
                if let Some((_, s)) = state.iter_mut().find(|(k, _)| *k == key) {
                    let enabled = s
                        .approved
                        .tool(&resource)
                        .is_some_and(|t| !t.disabled && t.digest == digest);
                    if s.at == approval && enabled {
                        s.paused.push((resource, digest));
                    }
                }
            }
            _ => {}
        }
    }
    state
}

fn state_of<'a>(state: &'a [((Id, String), State)], bot: &Id, ability: &str) -> Option<&'a State> {
    state
        .iter()
        .find(|((b, a), _)| b == bot && a == ability)
        .map(|(_, s)| s)
}

async fn journal(
    profile: &mut Profile,
    scope: &str,
    group: Id,
) -> Result<(Folded, owner::Journal)> {
    let journal = owner::load(profile, scope, named_stream(group, STREAM)).await?;
    let state = fold(group, journal.entries.iter().map(|e| (e.seq, &e.plain[..])));
    Ok((state, journal))
}

/// Append `decide`'s entry after the head it was decided on, deciding again
/// on `stale`. `None`: nothing to append.
async fn append(
    profile: &mut Profile,
    scope: &str,
    group: Id,
    decide: impl Fn(&[((Id, String), State)]) -> Option<Entry>,
) -> Result<()> {
    let stream = named_stream(group, STREAM);
    for _ in 0..ATTEMPTS {
        let (state, journal) = journal(profile, scope, group).await?;
        let Some(entry) = decide(&state) else {
            return Ok(());
        };
        let sealed = entry.encode();
        match owner::append(
            profile,
            scope,
            stream,
            &journal.head,
            entry.intent(),
            &sealed,
        )
        .await?
        {
            Appended::Recorded { .. } => return Ok(()),
            Appended::Stale { .. } => continue,
            Appended::Unconfirmed => return Err(BUSY),
        }
    }
    Err(BUSY)
}

// ---- Observed tools on this device. ----

struct Observed {
    digest: [u8; 32],
    isolated_profile: String,
    installation: String,
}

fn observed(
    db: &Connection,
    scope: &str,
    bot: &Id,
    ability: &str,
    resource: &str,
) -> Result<Option<Observed>> {
    prepare(db)?;
    Ok(db
        .query_row(
            "SELECT digest,isolated_profile,installation FROM tool_observed
             WHERE scope=? AND bot=? AND ability=? AND resource=?",
            params![scope, bot, ability, resource],
            |r| {
                Ok(Observed {
                    digest: r.get(0)?,
                    isolated_profile: r.get(1)?,
                    installation: r.get(2)?,
                })
            },
        )
        .optional()?)
}

// ---- Read. ----

/// One ability of a `BotRights` reply.
fn ability_of<'a>(rights: &'a Value, ability: &str) -> Option<&'a Value> {
    rights["abilities"]
        .as_array()?
        .iter()
        .find(|a| a["abilityId"] == ability)
}

fn version_of(rights: &Value, ability: &str) -> Option<u64> {
    ability_of(rights, ability)?["version"].as_u64()
}

/// Remove every trace of tools: what anyone but the owner gets.
fn strip(rights: &mut Value) {
    let Some(abilities) = rights["abilities"].as_array_mut() else {
        return;
    };
    for a in abilities {
        if let Some(a) = a.as_object_mut() {
            a.remove("tools");
            a.remove("paused");
        }
        // `get_mut`, not `a["scope"]`: indexing would add `scope: null`.
        if let Some(scope) = a.get_mut("scope").and_then(Value::as_array_mut) {
            for r in scope.iter_mut().filter_map(Value::as_object_mut) {
                r.remove("tool");
            }
        }
    }
}

/// Merge the owner's approvals into `rights`. Each scope resource with an
/// approval at the ability's current version gets `tool: {digest}`, with
/// `changed: true` when it is disabled, durably paused, or differs from the
/// digest last observed on this device. An ability with a selected (`on`)
/// resource lacking a live approval gets `paused: "changed"`.
fn merge(
    db: &Connection,
    scope: &str,
    bot: &Id,
    state: &[((Id, String), State)],
    rights: &mut Value,
) -> Result<()> {
    strip(rights);
    let Some(abilities) = rights["abilities"].as_array_mut() else {
        return Ok(());
    };
    for a in abilities {
        let Some(ability) = a["abilityId"].as_str().map(str::to_owned) else {
            continue;
        };
        if !ABILITIES.contains(&ability.as_str()) {
            continue;
        }
        let version = a["version"].as_u64();
        // Counts only for the ability's current server version.
        let current =
            state_of(state, bot, &ability).filter(|s| Some(s.approved.version) == version);
        let mut changed = false;
        if let Some(resources) = a["scope"].as_array_mut() {
            for r in resources.iter_mut() {
                let Some(id) = r["id"].as_str().map(str::to_owned) else {
                    continue;
                };
                let on = r["on"] == true;
                let Some(tool) = current.and_then(|s| s.approved.tool(&id)) else {
                    changed |= on;
                    continue;
                };
                let live = current.and_then(|s| s.live(&id)).is_some();
                let differs = observed(db, scope, bot, &ability, &id)?
                    .is_some_and(|o| o.digest != tool.digest);
                let mut out = json!({ "digest": hex::encode(tool.digest) });
                if !live || differs {
                    out["changed"] = json!(true);
                    changed |= on;
                }
                r["tool"] = out;
            }
        }
        if changed {
            a["paused"] = json!("changed");
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Read {
    group_id: String,
    bot_id: String,
    /// Passed on to `roles::read`, which answers or refuses it.
    #[serde(default)]
    #[allow(dead_code)]
    include_runner: bool,
}

/// Whether this profile is the bot's current authenticated owner and the
/// bot is personal, from the server's own reply.
fn owns(db: &Connection, scope: &str, bot: &Id, rights: &Value) -> Result<bool> {
    Ok(rights["personal"] == true && runs_bot(db, scope, bot)?)
}

fn read_input(scope: &str, bot: &Id) -> String {
    json!({"groupId": scope, "botId": hex::encode(bot)}).to_string()
}

/// `groups.rights.read`: the server's reply, with the owner's tool approvals
/// merged in for the owner and stripped for everyone else, Group admins
/// included.
pub(crate) async fn read(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Read = object(input)?;
    let bot = bot_id(&req.bot_id)?;
    let mut rights = roles::read(profile, input).await?;
    if !owns(&profile.db, &req.group_id, &bot, &rights)? {
        strip(&mut rights);
        return Ok(rights);
    }
    // A personal bot's pins are its sealed record's alone: the owner's read
    // already carries them on each ability, exactly as stored.
    if rights["personal"] == true {
        return Ok(rights);
    }
    let group = group_of(profile, &req.group_id)?;
    // An approval a stop left pending is finished or dropped first.
    if finish_pending(profile, &req.group_id, group).await? {
        rights = roles::read(profile, input).await?;
    }
    let (state, _) = journal(profile, &req.group_id, group).await?;
    merge(&profile.db, &req.group_id, &bot, &state, &mut rights)?;
    Ok(rights)
}

// ---- Save. ----

/// One calendar ability of a change, `tools` taken off.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Asked {
    ability: String,
    /// The version the change expects (its pin).
    version: u64,
    to: Vec<Value>,
    scope: Vec<String>,
    /// Supplied digests: a subset of `scope`.
    supplied: Vec<(String, [u8; 32])>,
}

/// Take `tools` off every ability of a change and check its shape: only
/// calendar abilities may carry tools; ids are unique, in `scope`, with
/// 64-lowercase-hex digests. Returns the calendar abilities, and whether
/// any `tools` was present at all.
fn split(change: &mut Value) -> Result<(Vec<Asked>, bool)> {
    let abilities = change["abilities"].as_array_mut().ok_or(INVALID)?;
    let (mut out, mut any) = (Vec::new(), false);
    for a in abilities.iter_mut() {
        let tools = a.as_object_mut().and_then(|o| o.remove("tools"));
        any |= tools.is_some();
        let ability = a["abilityId"].as_str().ok_or(INVALID)?.to_owned();
        if !ABILITIES.contains(&ability.as_str()) {
            if tools.is_some() {
                return Err(INVALID);
            }
            continue;
        }
        let version = a["version"].as_u64().ok_or(INVALID)?;
        let to = a["to"].as_array().cloned().unwrap_or_default();
        let mut scope: Vec<String> = Vec::new();
        for s in a["scope"].as_array().map(Vec::as_slice).unwrap_or_default() {
            let s = s.as_str().filter(|s| hex64(s)).ok_or(INVALID)?;
            if scope.iter().any(|x| x == s) {
                return Err(INVALID);
            }
            scope.push(s.to_owned());
        }
        let mut supplied: Vec<(String, [u8; 32])> = Vec::new();
        for t in tools
            .as_ref()
            .map(|t| t.as_array().ok_or(INVALID))
            .transpose()?
            .into_iter()
            .flatten()
        {
            let t = t.as_object().ok_or(INVALID)?;
            if t.len() != 2 {
                return Err(INVALID);
            }
            let id = t.get("id").and_then(Value::as_str).ok_or(INVALID)?;
            let digest = digest32(t.get("digest").and_then(Value::as_str).ok_or(INVALID)?)?;
            let duplicate = supplied.iter().any(|(i, _)| i == id);
            if !scope.iter().any(|s| s == id) || duplicate {
                return Err(INVALID);
            }
            supplied.push((id.to_owned(), digest));
        }
        scope.sort();
        supplied.sort();
        out.push(Asked {
            ability,
            version,
            to,
            scope,
            supplied,
        });
    }
    Ok((out, any))
}

/// The approvals a save will write, checked against everything it pins.
/// Nothing is written unless every check holds.
///
/// - The ability's server version equals the change's (`stale_revision`).
/// - A supplied digest equals the live one observed on this device
///   (`stale_revision`): only supplied digests need a live check.
/// - A scope ID without a digest keeps its approval at the expected version,
///   exactly, disabled; with none, the save is refused (`invalid_request`).
/// - With no enabled tool left (an empty scope, or all disabled), `to` may
///   keep its holders or drop some, never gain one (`invalid_request`).
///
/// Removal and revocation need no live check: they work offline.
fn plan(
    asked: &[Asked],
    current: &Value,
    state: &[((Id, String), State)],
    bot: &Id,
    live: impl Fn(&str, &str) -> Result<Option<[u8; 32]>>,
) -> Result<Vec<Approved>> {
    let mut out = Vec::new();
    for a in asked {
        let now = ability_of(current, &a.ability);
        if now.and_then(|n| n["version"].as_u64()) != Some(a.version) {
            return Err(STALE);
        }
        let prior = state_of(state, bot, &a.ability).filter(|s| s.approved.version == a.version);
        let mut tools = Vec::new();
        for id in &a.scope {
            match a.supplied.iter().find(|(i, _)| i == id) {
                Some((_, digest)) => {
                    if live(&a.ability, id)? != Some(*digest) {
                        return Err(STALE);
                    }
                    tools.push(Tool {
                        id: id.clone(),
                        digest: *digest,
                        disabled: false,
                    });
                }
                None => {
                    let old = prior.and_then(|p| p.approved.tool(id)).ok_or(INVALID)?;
                    tools.push(Tool {
                        disabled: true,
                        ..old.clone()
                    });
                }
            }
        }
        if tools.iter().all(|t| t.disabled) {
            let held: Vec<Value> = now
                .and_then(|n| n["to"].as_array().cloned())
                .unwrap_or_default();
            let everyone = held.iter().any(|h| h["kind"] == "everyone");
            if !everyone && !a.to.iter().all(|h| held.contains(h)) {
                return Err(INVALID);
            }
        }
        out.push(Approved {
            ability: a.ability.clone(),
            version: a.version,
            tools,
        });
    }
    Ok(out)
}

/// `groups.personal.add` checks, should that op go through native: every
/// scope ID of a calendar ability needs a supplied digest.
pub(crate) fn check_personal_add(change: &mut Value) -> Result<()> {
    let (asked, _) = split(change)?;
    if asked.iter().all(|a| a.supplied.len() == a.scope.len()) {
        Ok(())
    } else {
        Err(INVALID)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveIds {
    group_id: String,
    op_id: String,
    bot_id: String,
}

/// `(ability, version)` pairs, as stored.
type Versions = Vec<(String, u64)>;

fn encode_plan(plan: &[Approved]) -> String {
    let rows: Vec<Value> = plan
        .iter()
        .map(|a| {
            json!([
                a.ability,
                a.version,
                a.tools
                    .iter()
                    .map(|t| json!([t.id, hex::encode(t.digest), t.disabled]))
                    .collect::<Vec<_>>()
            ])
        })
        .collect();
    Value::Array(rows).to_string()
}

fn parse_plan(raw: &str) -> Result<Vec<Approved>> {
    let rows: Vec<ApprovalRow> = serde_json::from_str(raw).map_err(|_| INVALID)?;
    rows.into_iter()
        .map(|(ability, version, tools)| {
            let tools = tools
                .into_iter()
                .map(|(id, d, disabled)| {
                    Ok(Tool {
                        id,
                        digest: digest32(&d)?,
                        disabled,
                    })
                })
                .collect::<Result<_>>()?;
            Ok(Approved {
                ability,
                version,
                tools,
            })
        })
        .collect()
}

/// `groups.rights.save`. For a personal bot's calendar abilities, by its
/// owner only:
/// 1. Every pin and rule at once ([`plan`]); any mismatch answers with
///    nothing written.
/// 2. The approval is stored pending locally under the opId.
/// 3. The server save under its opId, without `tools`.
/// 4. One `tool.approve` entry bound to the versions the server produced.
/// 5. The reply is kept under the opId.
///
/// The same opId again returns that reply, or finishes what a stop left
/// (step 3 is idempotent on the opId, step 4 on its intent). Until step 4,
/// the ability has no live approval for its current version: paused, never
/// partial. Anything else is exactly `roles::save_rights`.
pub(crate) async fn save(profile: &mut Profile, input: &str) -> Result<Value> {
    // A personal bot's pins go into its sealed record with the rest of the
    // change, untouched: no split, no tool journal, no pending row.
    {
        let raw: Value = object(input)?;
        let (Some(group), Some(bot)) = (raw["groupId"].as_str(), raw["botId"].as_str()) else {
            return Err(INVALID);
        };
        if roles::is_personal(profile, group, bot_id(bot)?).await? {
            return roles::save_rights(profile, input).await;
        }
    }
    let mut change: Value = object(input)?;
    let request: [u8; 32] = Sha256::digest(change.to_string().as_bytes()).into();
    let ids: SaveIds = serde_json::from_value(change.clone()).map_err(|_| INVALID)?;
    if !commands::token(&ids.op_id) {
        return Err(INVALID);
    }
    let (asked, any_tools) = split(&mut change)?;
    let group_part = change.to_string();
    let scope = ids.group_id.clone();
    let bot = bot_id(&ids.bot_id)?;
    prepare(&profile.db)?;
    let row: Option<PinRow> = profile
        .db
        .query_row(
            "SELECT request,plan,produced,result FROM tool_pending WHERE op_id=? AND scope=? AND bot=?",
            params![ids.op_id, scope, bot],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let (planned, produced) = match row {
        Some((asked_before, ..)) if asked_before != request => return Err(CONFLICT),
        Some((_, _, _, Some(result))) => return serde_json::from_str(&result).map_err(|_| INVALID),
        Some((_, plan, produced, None)) => {
            let plan = parse_plan(&plan)?;
            let produced = match produced.and_then(|p| serde_json::from_str::<Versions>(&p).ok()) {
                Some(p) => p,
                // Stopped during the server save: the same opId again.
                None => {
                    let saved = roles::save_rights(profile, &group_part).await?;
                    record_produced(&profile.db, &ids.op_id, &saved, &plan)?
                }
            };
            (plan, produced)
        }
        None => {
            if asked.is_empty() && !any_tools {
                return roles::save_rights(profile, input).await;
            }
            let current = roles::read(profile, &read_input(&scope, &bot)).await?;
            if !owns(&profile.db, &scope, &bot, &current)? {
                if any_tools {
                    return Err(DENIED);
                }
                return roles::save_rights(profile, input).await;
            }
            let group = group_of(profile, &scope)?;
            let (state, _) = journal(profile, &scope, group).await?;
            let db = &profile.db;
            let planned = plan(&asked, &current, &state, &bot, |ability, id| {
                Ok(observed(db, &scope, &bot, ability, id)?.map(|o| o.digest))
            })?;
            profile.db.execute(
                "INSERT INTO tool_pending (op_id,scope,bot,request,plan) VALUES (?,?,?,?,?)",
                params![ids.op_id, scope, bot, request, encode_plan(&planned)],
            )?;
            let saved = match roles::save_rights(profile, &group_part).await {
                Ok(saved) => saved,
                Err(e) => {
                    if e == STALE {
                        forget(&profile.db, &ids.op_id)?;
                    }
                    return Err(e);
                }
            };
            let produced = record_produced(&profile.db, &ids.op_id, &saved, &planned)?;
            (planned, produced)
        }
    };
    let group = group_of(profile, &scope)?;
    approve(profile, &scope, group, bot, &ids.op_id, &planned, &produced).await?;
    let result = read(profile, &read_input(&scope, &bot)).await?;
    profile.db.execute(
        "UPDATE tool_pending SET result=? WHERE op_id=?",
        params![result.to_string(), ids.op_id],
    )?;
    Ok(result)
}

fn record_produced(
    db: &Connection,
    op: &str,
    saved: &Value,
    plan: &[Approved],
) -> Result<Versions> {
    let produced = produced_versions(saved, plan).ok_or(STALE)?;
    db.execute(
        "UPDATE tool_pending SET produced=? WHERE op_id=?",
        params![
            serde_json::to_string(&produced).expect("plain values serialize"),
            op
        ],
    )?;
    Ok(produced)
}

fn forget(db: &Connection, op: &str) -> Result<()> {
    db.execute("DELETE FROM tool_pending WHERE op_id=?", [op])?;
    Ok(())
}

/// The version the server gave each approved ability in its reply.
fn produced_versions(saved: &Value, plan: &[Approved]) -> Option<Versions> {
    plan.iter()
        .map(|a| Some((a.ability.clone(), version_of(saved, &a.ability)?)))
        .collect()
}

/// Append the one `tool.approve` entry of an opId, each ability bound to
/// the version the server produced for it.
async fn approve(
    profile: &mut Profile,
    scope: &str,
    group: Id,
    bot: Id,
    op: &str,
    plan: &[Approved],
    produced: &[(String, u64)],
) -> Result<()> {
    let abilities = plan
        .iter()
        .map(|a| {
            let version = produced
                .iter()
                .find(|(p, _)| *p == a.ability)
                .map(|(_, v)| *v)
                .ok_or(STALE)?;
            Ok(Approved {
                version,
                ..a.clone()
            })
        })
        .collect::<Result<_>>()?;
    let entry = Entry::Approve {
        group,
        bot,
        op: op.to_owned(),
        abilities,
    };
    // The same opId replays the first result, wherever the head is now.
    append(profile, scope, group, |_| Some(entry.clone())).await
}

/// Finish or drop approvals a stop left pending in this Group. True when
/// one was finished. Never commits a server save nobody asked again for:
/// one not known to have committed is dropped.
async fn finish_pending(profile: &mut Profile, scope: &str, group: Id) -> Result<bool> {
    prepare(&profile.db)?;
    let rows: Vec<(String, Id, String, Option<String>)> = {
        let mut q = profile.db.prepare(
            "SELECT op_id,bot,plan,produced FROM tool_pending WHERE scope=? AND result IS NULL AND done=0",
        )?;
        let rows = q
            .query_map([scope], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        rows
    };
    let mut finished = false;
    for (op, bot, plan, produced) in rows {
        let Ok(plan) = parse_plan(&plan) else {
            forget(&profile.db, &op)?;
            continue;
        };
        let produced: Option<Versions> = match produced.and_then(|p| serde_json::from_str(&p).ok())
        {
            Some(p) => Some(p),
            // The receipt for this opId, if the save committed.
            None => {
                let status = json!({"groupId": scope, "opId": op}).to_string();
                match commands::status(profile, &status).await {
                    Ok(s) if s["state"] == "committed" => produced_versions(&s["result"], &plan),
                    Ok(_) => continue,
                    Err(e)
                        if matches!(e.code(), "unavailable" | "busy" | "storage_unavailable") =>
                    {
                        continue
                    }
                    Err(_) => None,
                }
            }
        };
        let current = roles::read(profile, &read_input(scope, &bot)).await?;
        let still = produced
            .as_ref()
            .is_some_and(|p| p.iter().all(|(a, v)| version_of(&current, a) == Some(*v)));
        match (still, produced) {
            (true, Some(p)) => {
                approve(profile, scope, group, bot, &op, &plan, &p).await?;
                finished = true;
                // Kept, done: a replay of the opId computes its reply.
                profile.db.execute(
                    "UPDATE tool_pending SET produced=?, done=1 WHERE op_id=?",
                    params![
                        serde_json::to_string(&p).expect("plain values serialize"),
                        op
                    ],
                )?;
            }
            _ => forget(&profile.db, &op)?,
        }
    }
    Ok(finished)
}

// ---- Observe. ----

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Observe {
    group_id: String,
    bot_id: String,
    ability_id: String,
    resource_id: String,
    digest: String,
    isolated_profile_id: String,
    installation_id: String,
    provider_calendar_id: String,
}

/// Durably pause the enabled approval in force for (bot, ability, resource)
/// unless it is paused already.
async fn pause(
    profile: &mut Profile,
    scope: &str,
    group: Id,
    bot: Id,
    ability: &str,
    resource: &str,
) -> Result<()> {
    append(profile, scope, group, |state| {
        let s = state_of(state, &bot, ability)?;
        let digest = s.live(resource)?;
        Some(Entry::Pause {
            group,
            bot,
            ability: ability.to_owned(),
            resource: resource.to_owned(),
            digest,
            approval: s.at,
        })
    })
    .await
}

/// `groups.owner.tools.observe {groupId, botId, abilityId, resourceId,
/// digest, isolatedProfileId, installationId, providerCalendarId}` →
/// `{paused}`. Records the live tool of one resource on this device. The
/// resource ID must be [`resource_id`] of the three IDs; otherwise it is
/// refused and the approval paused. A digest other than the approved one
/// pauses it. Never un-pauses.
pub(crate) async fn observe(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Observe = object(input)?;
    let group = group_of(profile, &req.group_id)?;
    let bot = bot_id(&req.bot_id)?;
    let scope = req.group_id.as_str();
    if !ABILITIES.contains(&req.ability_id.as_str()) || !hex64(&req.resource_id) {
        return Err(INVALID);
    }
    if !runs_bot(&profile.db, scope, &bot)? {
        return Err(DENIED);
    }
    let digest = digest32(&req.digest)?;
    let (isolated, installation, calendar) = (
        text(&req.isolated_profile_id)?,
        text(&req.installation_id)?,
        text(&req.provider_calendar_id)?,
    );
    if resource_id(&isolated, &installation, &calendar) != req.resource_id {
        pause(
            profile,
            scope,
            group,
            bot,
            &req.ability_id,
            &req.resource_id,
        )
        .await?;
        return Err(INVALID);
    }
    prepare(&profile.db)?;
    profile.db.execute(
        "INSERT INTO tool_observed (scope,bot,ability,resource,digest,isolated_profile,installation)
         VALUES (?,?,?,?,?,?,?)
         ON CONFLICT(scope,bot,ability,resource) DO UPDATE SET
           digest=excluded.digest, isolated_profile=excluded.isolated_profile,
           installation=excluded.installation",
        params![scope, bot, req.ability_id, req.resource_id, digest, isolated, installation],
    )?;
    // A personal bot: compared with its sealed record's pin, the only one.
    // A pin that differs, is off or is gone counts as paused; the record
    // changes only by its owner's save.
    if super::personal::admitted(&profile.db, scope, &bot)? {
        let pin =
            super::personal_io::pin(profile, scope, bot, &req.ability_id, &req.resource_id).await?;
        let paused = !matches!(pin, Some((d, true)) if d == hex::encode(digest));
        return Ok(json!({ "paused": paused }));
    }
    let (state, _) = journal(profile, scope, group).await?;
    let Some(s) = state_of(&state, &bot, &req.ability_id) else {
        return Ok(json!({ "paused": false }));
    };
    match s.live(&req.resource_id) {
        // Nothing enabled to pause; a disabled tool already does not count.
        None => Ok(json!({ "paused": s.approved.tool(&req.resource_id).is_some() })),
        Some(approved) if approved == digest => Ok(json!({ "paused": false })),
        Some(_) => {
            pause(
                profile,
                scope,
                group,
                bot,
                &req.ability_id,
                &req.resource_id,
            )
            .await?;
            Ok(json!({ "paused": true }))
        }
    }
}

// ---- Dispatch. ----

/// The check `groups.wake.take` runs before it gives anything out, for the
/// owner's own bot running the owner's own tool. The bot is personal and run
/// by this profile; the ability is granted with the resource in scope and
/// on; the approval for the ability's current server version names the
/// resource, enabled and unpaused, and its digest equals the one last
/// observed here. Returns the take response's `selection` `{resourceId,
/// digest, isolatedProfileId, installationId}`, the last two from the
/// verified observation. `not_available` otherwise; a transient failure as
/// it is. Never an approval for delivery to anyone.
pub(crate) async fn for_dispatch(
    profile: &mut Profile,
    scope: &str,
    resource: &str,
    bot: Id,
    ability: &str,
) -> Result<Value> {
    let group = group_of(profile, scope).map_err(|_| NOT_AVAILABLE)?;
    if !ABILITIES.contains(&ability) || !hex64(resource) {
        return Err(NOT_AVAILABLE);
    }
    let rights = roles::read(profile, &read_input(scope, &bot)).await?;
    if !owns(&profile.db, scope, &bot, &rights)? {
        return Err(NOT_AVAILABLE);
    }
    let granted = ability_of(&rights, ability).ok_or(NOT_AVAILABLE)?;
    let version = granted["version"].as_u64().ok_or(NOT_AVAILABLE)?;
    let in_scope = granted["scope"]
        .as_array()
        .is_some_and(|s| s.iter().any(|r| r["id"] == resource && r["on"] == true));
    if !in_scope {
        return Err(NOT_AVAILABLE);
    }
    // A personal bot: its sealed record's pin, the only one, against what
    // this device last observed.
    if super::personal::admitted(&profile.db, scope, &bot)? {
        let pin = super::personal_io::pin(profile, scope, bot, ability, resource).await?;
        let seen = observed(&profile.db, scope, &bot, ability, resource)?;
        return personal_selection(resource, pin, seen);
    }
    let (state, _) = journal(profile, scope, group).await?;
    let digest = state_of(&state, &bot, ability)
        .filter(|s| s.approved.version == version)
        .and_then(|s| s.live(resource))
        .ok_or(NOT_AVAILABLE)?;
    let seen = observed(&profile.db, scope, &bot, ability, resource)?.ok_or(NOT_AVAILABLE)?;
    if seen.digest != digest {
        return Err(NOT_AVAILABLE);
    }
    Ok(json!({
        "resourceId": resource,
        "digest": hex::encode(digest),
        "isolatedProfileId": seen.isolated_profile,
        "installationId": seen.installation,
    }))
}

/// The take response's selection for a personal bot: only when its sealed
/// pin is on and this device last observed exactly that digest.
fn personal_selection(
    resource: &str,
    pin: Option<(String, bool)>,
    seen: Option<Observed>,
) -> Result<Value> {
    let (Some((digest, true)), Some(seen)) = (pin, seen) else {
        return Err(NOT_AVAILABLE);
    };
    if hex::encode(seen.digest) != digest {
        return Err(NOT_AVAILABLE);
    }
    Ok(json!({
        "resourceId": resource,
        "digest": digest,
        "isolatedProfileId": seen.isolated_profile,
        "installationId": seen.installation,
    }))
}

#[cfg(test)]
mod personal_dispatch {
    use super::*;

    fn seen(n: u8) -> Option<Observed> {
        Some(Observed {
            digest: [n; 32],
            isolated_profile: "iso".into(),
            installation: "inst".into(),
        })
    }

    #[test]
    fn a_personal_bot_runs_only_its_sealed_pin_as_last_observed() {
        let sealed = Some((hex::encode([1; 32]), true));
        let ok = personal_selection("r", sealed.clone(), seen(1)).unwrap();
        assert_eq!(ok["digest"], json!(hex::encode([1; 32])));
        assert_eq!(ok["installationId"], "inst");
        // The tool changed since: refused.
        assert_eq!(
            personal_selection("r", sealed.clone(), seen(2)),
            Err(NOT_AVAILABLE)
        );
        // Never observed here, turned off, or not in the record: refused.
        assert_eq!(personal_selection("r", sealed, None), Err(NOT_AVAILABLE));
        let off = Some((hex::encode([1; 32]), false));
        assert_eq!(personal_selection("r", off, seen(1)), Err(NOT_AVAILABLE));
        assert_eq!(personal_selection("r", None, seen(1)), Err(NOT_AVAILABLE));
    }
}

/// Whether `groups.features` lists `ownerTools`: on the desktop runner with
/// protocol version 2 only, and only when the session negotiated the owner
/// stream with verified support. Self-hosted and hosted Groups alike (a
/// hosted Group's session reaches the owner stream the same way); never
/// the phone.
pub(crate) fn advertise(desktop_v2: bool, _hosted: bool, owner_stream: bool) -> bool {
    desktop_v2 && owner_stream
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUP: Id = [1; 16];
    const BOT: Id = [2; 16];

    fn r(n: u8) -> String {
        hex::encode([n; 32])
    }

    fn tool(n: u8, d: u8, disabled: bool) -> Tool {
        Tool {
            id: r(n),
            digest: [d; 32],
            disabled,
        }
    }

    fn approve_entry(version: u64, tools: &[Tool]) -> Vec<u8> {
        Entry::Approve {
            group: GROUP,
            bot: BOT,
            op: format!("op{version}"),
            abilities: vec![Approved {
                ability: "free_busy".into(),
                version,
                tools: tools.to_vec(),
            }],
        }
        .encode()
    }

    fn pause_entry(digest: [u8; 32], approval: u64) -> Vec<u8> {
        Entry::Pause {
            group: GROUP,
            bot: BOT,
            ability: "free_busy".into(),
            resource: r(1),
            digest,
            approval,
        }
        .encode()
    }

    fn fold_all(entries: &[Vec<u8>]) -> Folded {
        fold(
            GROUP,
            entries
                .iter()
                .zip(1u64..)
                .map(|(e, seq)| (seq, e.as_slice())),
        )
    }

    #[test]
    fn resource_id_is_sha256_of_compact_json() {
        let expected = hex::encode(Sha256::digest(
            br#"["group-calendar-v1","iso","inst","cal/\"x\"\n"]"#,
        ));
        assert_eq!(resource_id("iso", "inst", "cal/\"x\"\n"), expected);
        assert!(hex64(&expected));
        assert!(!hex64(&expected.to_uppercase()));
    }

    #[test]
    fn journal_entries_round_trip_and_stay_in_their_group() {
        let raw = approve_entry(3, &[tool(1, 7, false), tool(2, 8, true)]);
        assert_eq!(Entry::decode(&raw).map(|e| e.encode()), Some(raw.clone()));
        let other = cbor::encode(&Cbor::Map(vec![(1, Cbor::Text("approval".into()))]));
        assert_eq!(Entry::decode(&other), None);
        let mut foreign = Entry::decode(&raw).unwrap();
        if let Entry::Approve { group, .. } = &mut foreign {
            *group = [9; 16];
        }
        assert!(
            fold_all(&[foreign.encode()]).is_empty(),
            "another Group's entry"
        );
    }

    #[test]
    fn versions_pauses_and_disabled_tools() {
        let t = [tool(1, 7, false)];
        let s = fold_all(&[approve_entry(3, &t)]);
        assert_eq!(
            state_of(&s, &BOT, "free_busy").unwrap().live(&r(1)),
            Some([7; 32])
        );
        // An older approval landing later does not replace a newer one.
        let s = fold_all(&[approve_entry(4, &t), approve_entry(3, &t)]);
        assert_eq!(state_of(&s, &BOT, "free_busy").unwrap().approved.version, 4);
        // A pause names the approval it pauses.
        let s = fold_all(&[approve_entry(3, &t), pause_entry([7; 32], 1)]);
        assert_eq!(state_of(&s, &BOT, "free_busy").unwrap().live(&r(1)), None);
        let s = fold_all(&[approve_entry(3, &t), pause_entry([7; 32], 9)]);
        assert!(state_of(&s, &BOT, "free_busy")
            .unwrap()
            .live(&r(1))
            .is_some());
        // Only a new save lifts it.
        let s = fold_all(&[
            approve_entry(3, &t),
            pause_entry([7; 32], 1),
            approve_entry(4, &t),
        ]);
        assert!(state_of(&s, &BOT, "free_busy")
            .unwrap()
            .live(&r(1))
            .is_some());
        // A disabled tool never counts.
        let s = fold_all(&[approve_entry(3, &[tool(1, 7, true)])]);
        assert_eq!(state_of(&s, &BOT, "free_busy").unwrap().live(&r(1)), None);
    }

    fn change(tools: Value, scope: Value, to: Value) -> Value {
        json!({"groupId":"g1","opId":"op1","expectedVersion":1,"botId":hex::encode(BOT),
            "about":"","skills":[],
            "abilities":[{"abilityId":"free_busy","version":3,"to":to,"scope":scope,"tools":tools}]})
    }

    #[test]
    fn split_takes_tools_off_and_checks_their_shape() {
        let mut c = change(
            json!([{"id":r(1),"digest":r(7)}]),
            json!([r(1), r(2)]),
            json!([]),
        );
        let (asked, any) = split(&mut c).unwrap();
        assert!(any);
        assert_eq!(asked[0].scope, vec![r(1), r(2)]);
        assert_eq!(
            asked[0].supplied,
            vec![(r(1), [7; 32])],
            "a subset of scope"
        );
        let sent = c.to_string();
        assert!(
            !sent.contains("tools") && !sent.contains(&r(7)),
            "never to the server"
        );
        let refused =
            |tools: Value, scope: Value| split(&mut change(tools, scope, json!([]))).is_err();
        assert!(
            refused(json!([{"id":r(2),"digest":r(7)}]), json!([r(1)])),
            "outside scope"
        );
        assert!(
            refused(
                json!([{"id":r(1),"digest":r(7)},{"id":r(1),"digest":r(8)}]),
                json!([r(1)])
            ),
            "duplicate"
        );
        assert!(refused(json!([]), json!([r(1), r(1)])), "duplicate scope");
        assert!(refused(
            // Letters, so uppercase differs: `r(7)` is all digits.
            json!([{"id":r(1),"digest":r(0xab).to_uppercase()}]),
            json!([r(1)])
        ));
        assert!(refused(
            json!([{"id":r(1),"digest":r(7),"name":"x"}]),
            json!([r(1)])
        ));
        let mut answer = change(json!([]), json!([]), json!([]));
        answer["abilities"][0]["abilityId"] = json!("answer");
        assert!(
            split(&mut answer).is_err(),
            "tools only on calendar abilities"
        );
    }

    fn current(version: u64, to: Value) -> Value {
        json!({"personal":true,"abilities":[{"abilityId":"free_busy","version":version,"to":to,
            "scope":[{"id":r(1),"on":true},{"id":r(2),"on":true}]}]})
    }

    fn asked(scope: &[u8], supplied: &[(u8, u8)], to: Value) -> Vec<Asked> {
        vec![Asked {
            ability: "free_busy".into(),
            version: 3,
            to: to.as_array().cloned().unwrap(),
            scope: scope.iter().map(|n| r(*n)).collect(),
            supplied: supplied.iter().map(|(n, d)| (r(*n), [*d; 32])).collect(),
        }]
    }

    /// Live digests on this device: r(1) and r(2) are at 7 and 8.
    fn live(_: &str, id: &str) -> Result<Option<[u8; 32]>> {
        Ok(if id == r(1) {
            Some([7; 32])
        } else if id == r(2) {
            Some([8; 32])
        } else {
            None
        })
    }

    #[test]
    fn plan_keeps_unsupplied_ids_disabled_and_checks_supplied_ones_live() {
        let me = json!([{"kind":"person","memberId":"m1"}]);
        let prior = fold_all(&[approve_entry(3, &[tool(1, 7, false), tool(2, 5, false)])]);
        // r(2) not supplied: its old pin, exactly, disabled. r(1) live.
        let p = plan(
            &asked(&[1, 2], &[(1, 7)], me.clone()),
            &current(3, me.clone()),
            &prior,
            &BOT,
            live,
        )
        .unwrap();
        assert_eq!(p[0].tools, vec![tool(1, 7, false), tool(2, 5, true)]);
        // A supplied digest that is not the live one.
        assert_eq!(
            plan(
                &asked(&[1], &[(1, 9)], me.clone()),
                &current(3, me.clone()),
                &prior,
                &BOT,
                live
            ),
            Err(STALE)
        );
        // A new scope ID with no earlier approval and no digest.
        assert_eq!(
            plan(
                &asked(&[1, 4], &[(1, 7)], me.clone()),
                &current(3, me.clone()),
                &prior,
                &BOT,
                live
            ),
            Err(INVALID)
        );
        // The earlier approval is for another version: nothing to keep.
        let older = fold_all(&[approve_entry(2, &[tool(2, 5, false)])]);
        assert_eq!(
            plan(
                &asked(&[2], &[], me.clone()),
                &current(3, me.clone()),
                &older,
                &BOT,
                live
            ),
            Err(INVALID)
        );
        // Pins: the server's version moved.
        assert_eq!(
            plan(
                &asked(&[1], &[(1, 7)], me.clone()),
                &current(4, me.clone()),
                &prior,
                &BOT,
                live
            ),
            Err(STALE)
        );
    }

    /// A first save may grant a scope and approve its tools together: with no
    /// earlier approval, every scope ID is supplied, and the approval is
    /// bound to the version that save produces.
    #[test]
    fn a_first_save_grants_and_approves_together() {
        let p = plan(
            &asked(&[1, 2], &[(1, 7), (2, 8)], json!([])),
            &current(3, json!([])),
            &[],
            &BOT,
            live,
        )
        .unwrap();
        assert!(p[0].tools.iter().all(|t| !t.disabled));
    }

    #[test]
    fn a_dormant_ability_never_gains_holders() {
        let me = json!([{"kind":"person","memberId":"m1"}]);
        let more = json!([{"kind":"person","memberId":"m1"},{"kind":"role","roleId":"r1"}]);
        let prior = fold_all(&[approve_entry(3, &[tool(1, 7, false)])]);
        // All disabled: the same holders or fewer only.
        assert!(plan(
            &asked(&[1], &[], me.clone()),
            &current(3, me.clone()),
            &prior,
            &BOT,
            live
        )
        .is_ok());
        assert!(plan(
            &asked(&[1], &[], json!([])),
            &current(3, me.clone()),
            &prior,
            &BOT,
            live
        )
        .is_ok());
        assert_eq!(
            plan(
                &asked(&[1], &[], more.clone()),
                &current(3, me.clone()),
                &prior,
                &BOT,
                live
            ),
            Err(INVALID)
        );
        // Clearing the last calendar: valid with the holders it had or fewer.
        assert!(plan(
            &asked(&[], &[], me.clone()),
            &current(3, me.clone()),
            &prior,
            &BOT,
            live
        )
        .is_ok());
        assert_eq!(
            plan(
                &asked(&[], &[], more.clone()),
                &current(3, me.clone()),
                &prior,
                &BOT,
                live
            ),
            Err(INVALID)
        );
        // With a live tool, holders may grow.
        assert!(plan(
            &asked(&[1], &[(1, 7)], more),
            &current(3, me),
            &prior,
            &BOT,
            live
        )
        .is_ok());
    }

    #[test]
    fn removal_and_revocation_need_no_live_check() {
        let offline =
            |_: &str, _: &str| -> Result<Option<[u8; 32]>> { Err(Failure("unavailable")) };
        let prior = fold_all(&[approve_entry(3, &[tool(1, 7, false), tool(2, 8, false)])]);
        // Remove r(2), keep r(1) disabled: no live lookup at all.
        assert!(plan(
            &asked(&[1], &[], json!([])),
            &current(3, json!([])),
            &prior,
            &BOT,
            offline
        )
        .is_ok());
        assert!(plan(
            &asked(&[], &[], json!([])),
            &current(3, json!([])),
            &prior,
            &BOT,
            offline
        )
        .is_ok());
    }

    #[test]
    fn personal_add_needs_a_digest_for_every_scope_id() {
        let mut all = change(json!([{"id":r(1),"digest":r(7)}]), json!([r(1)]), json!([]));
        assert!(check_personal_add(&mut all).is_ok());
        let mut some = change(
            json!([{"id":r(1),"digest":r(7)}]),
            json!([r(1), r(2)]),
            json!([]),
        );
        assert_eq!(check_personal_add(&mut some), Err(INVALID));
    }

    #[test]
    fn plans_round_trip_through_storage() {
        let p = vec![Approved {
            ability: "free_busy".into(),
            version: 3,
            tools: vec![tool(1, 7, false), tool(2, 8, true)],
        }];
        assert_eq!(parse_plan(&encode_plan(&p)).unwrap(), p);
    }

    #[test]
    fn read_merges_only_live_approvals_at_the_current_version() {
        let db = Connection::open_in_memory().unwrap();
        let state = fold_all(&[approve_entry(3, &[tool(1, 7, false), tool(2, 8, true)])]);
        let mut v3 = current(3, json!([]));
        merge(&db, "g1", &BOT, &state, &mut v3).unwrap();
        let scope = &v3["abilities"][0]["scope"];
        assert_eq!(scope[0]["tool"], json!({"digest":r(7)}));
        assert_eq!(
            scope[1]["tool"],
            json!({"digest":r(8),"changed":true}),
            "disabled"
        );
        assert_eq!(v3["abilities"][0]["paused"], "changed");
        // Before the entry lands, or after the server moved on: no tools.
        let mut v4 = current(4, json!([]));
        merge(&db, "g1", &BOT, &state, &mut v4).unwrap();
        assert!(v4["abilities"][0]["scope"][0].get("tool").is_none());
        assert_eq!(v4["abilities"][0]["paused"], "changed");
    }

    /// Saved tools `[{id, digest}]` stop counting when a later save removes
    /// them, and an account replacement never inherits them: another
    /// installation or isolated profile is another resource ID, which no
    /// approval names, and observing the old resource with another digest
    /// pauses it for good.
    #[test]
    fn a_removed_or_replaced_tool_never_counts_again() {
        let first = approve_entry(3, &[tool(1, 7, false), tool(2, 8, false)]);
        let live = |entries: &[Vec<u8>], n: u8| {
            let folded = fold_all(entries);
            state_of(&folded, &BOT, "free_busy").and_then(|s| s.live(&r(n)))
        };
        assert_eq!(live(std::slice::from_ref(&first), 1), Some([7; 32]));
        assert_eq!(live(std::slice::from_ref(&first), 2), Some([8; 32]));
        // Removed by a later save: gone, the other kept.
        let removed = approve_entry(3, &[tool(1, 7, false)]);
        assert_eq!(live(&[first.clone(), removed.clone()], 2), None);
        assert_eq!(live(&[first.clone(), removed], 1), Some([7; 32]));
        // Another account: another resource ID, named by no approval.
        let old = resource_id("iso-a", "inst-a", "cal");
        assert_ne!(old, resource_id("iso-a", "inst-b", "cal"));
        assert_ne!(old, resource_id("iso-b", "inst-a", "cal"));
        // The old resource seen with another digest: paused, for good.
        let paused = pause_entry([7; 32], 1);
        assert_eq!(live(&[first.clone(), paused.clone()], 1), None);
        assert_eq!(live(&[first, paused], 2), Some([8; 32]), "only that tool");
    }

    #[test]
    fn strip_removes_all_tool_data() {
        let mut rights = json!({"abilities":[{"abilityId":"free_busy","paused":"changed","tools":[],
            "scope":[{"id":r(1),"on":true,"tool":{"digest":r(7)}}]}]});
        strip(&mut rights);
        assert_eq!(
            rights,
            json!({"abilities":[{"abilityId":"free_busy","scope":[{"id":r(1),"on":true}]}]})
        );
    }

    #[test]
    fn strip_leaves_an_ability_without_scope_as_it_was() {
        let mut rights =
            json!({"abilities":[{"abilityId":"answer","kind":"answer","to":[],"version":1}]});
        let before = rights.clone();
        strip(&mut rights);
        assert_eq!(rights, before);
    }

    #[test]
    fn owner_tools_only_on_desktop_v2_with_the_owner_stream() {
        assert!(advertise(true, false, true));
        assert!(advertise(true, true, true), "hosted too");
        assert!(!advertise(false, false, true));
        assert!(!advertise(false, true, true));
        assert!(!advertise(true, false, false));
    }
}
