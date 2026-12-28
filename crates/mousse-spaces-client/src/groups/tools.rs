//! Owner tool approvals for a personal bot's calendar abilities (stage 4,
//! draft; not registered yet). Desktop contract: mousse
//! `src/shared/groupPermissions.ts` @ 59daef1e (`AbilityResource.tool`,
//! `AbilityRight.paused`, `BotRightsChange.abilities[].tools`).
//!
//! Tool approvals ride on the ordinary `groups.rights.read` and
//! `groups.rights.save` ([`read`], [`save`] wrap `roles::read` and
//! `roles::save_rights`):
//!
//! - **Save** splits the change. Everything but `tools` goes to the Group
//!   server as today. `tools` never does: it becomes one sealed entry
//!   `tool.approve {group, bot, opId, [abilityId, abilityVersion, tools]}` in
//!   the owner's own journal (`owner.append`, stream "tools"), bound to the
//!   ability version the server returned.
//! - An approval counts only while its `abilityVersion` is the ability's
//!   current server version. So if the append fails after the server save,
//!   the ability simply has no approved tools (paused), with no partial
//!   effect; a retry with the same opId completes it. A first save that grants
//!   a scope and approves its tools together is valid for the same reason:
//!   the approval becomes active only once both have committed.
//! - **Read**, for the bot's owner only, merges the journal in: each scope
//!   resource gets `tool: {digest, changed?: true}`, and an ability whose
//!   approval is missing, outdated, or no longer matches what the desktop
//!   observed gets `paused: "changed"`. Anyone else gets no tool data at all.
//! - **`groups.owner.tools.observe`** records the live digest, isolated
//!   profile and installation of one resource on this device, after checking
//!   the resource ID against them. A mismatch durably pauses through a sealed
//!   `tool.pause` entry. Nothing but a new save lifts it.
//! - [`for_dispatch`] is the check `groups.wake.take` runs.
//!
//! The journal holds IDs and digests only. Tool names, accounts, MCP metadata
//! and schemas are never stored here or sent to the Group server; the desktop
//! fills names from its own configuration.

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

const TABLES: &str = "
CREATE TABLE IF NOT EXISTS tool_pending (
    op_id TEXT PRIMARY KEY, scope TEXT NOT NULL,
    bot BLOB NOT NULL CHECK(length(bot)=16),
    request TEXT NOT NULL,
    produced TEXT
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

/// Per ability of one save: (abilityId, version the change expects, tools).
type Tools = Vec<(String, u64, Vec<(String, [u8; 32])>)>;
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
fn runs_bot(db: &Connection, scope: &str, bot: &Id) -> Result<bool> {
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

/// Approved tools of one ability at one server version: (resource ID, digest).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Approved {
    ability: String,
    version: u64,
    tools: Vec<(String, [u8; 32])>,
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
        .map(|(id, d)| Cbor::Array(vec![Cbor::Text(id.clone()), Cbor::Bytes(d.to_vec())]))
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
        fn tool(v: Cbor) -> Option<(String, [u8; 32])> {
            let Cbor::Array(pair) = v else { return None };
            let mut pair = pair.into_iter();
            match (pair.next()?, pair.next()?, pair.next()) {
                (Cbor::Text(id), Cbor::Bytes(d), None) if hex64(&id) => {
                    Some((id, d.try_into().ok()?))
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

/// Fold the verified journal of one Group, oldest first. An approval
/// replaces an older one only with an equal or newer ability version and
/// clears its pauses; a pause applies only to the approval and digest it
/// names.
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
                    let pair = (resource, digest);
                    if s.at == approval && s.approved.tools.contains(&pair) {
                        s.paused.push(pair);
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
        if let Some(scope) = a["scope"].as_array_mut() {
            for r in scope.iter_mut().filter_map(Value::as_object_mut) {
                r.remove("tool");
            }
        }
    }
}

/// Merge the owner's approvals into `rights` (see the module docs).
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
                let approved = current.and_then(|s| {
                    s.approved
                        .tools
                        .iter()
                        .find(|(i, _)| *i == id)
                        .map(|(_, d)| *d)
                });
                let Some(digest) = approved else {
                    changed |= on;
                    continue;
                };
                let paused = current.is_some_and(|s| s.paused.contains(&(id.clone(), digest)));
                let differs =
                    observed(db, scope, bot, &ability, &id)?.is_some_and(|o| o.digest != digest);
                let mut tool = json!({ "digest": hex::encode(digest) });
                if paused || differs {
                    tool["changed"] = json!(true);
                    changed |= on;
                }
                r["tool"] = tool;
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

/// Take the tools part off one change: per ability, its tools, checked
/// against its scope. `None` when the change approves no tools.
fn split(change: &mut Value) -> Result<Option<Tools>> {
    let abilities = change["abilities"].as_array_mut().ok_or(INVALID)?;
    let mut out = Vec::new();
    for a in abilities.iter_mut() {
        let Some(tools) = a.as_object_mut().and_then(|o| o.remove("tools")) else {
            continue;
        };
        let ability = a["abilityId"].as_str().ok_or(INVALID)?.to_owned();
        if !ABILITIES.contains(&ability.as_str()) {
            return Err(INVALID);
        }
        let version = a["version"].as_u64().ok_or(INVALID)?;
        let scope: Vec<&str> = a["scope"]
            .as_array()
            .ok_or(INVALID)?
            .iter()
            .map(|s| s.as_str().filter(|s| hex64(s)).ok_or(INVALID))
            .collect::<Result<_>>()?;
        let mut approved: Vec<(String, [u8; 32])> = Vec::new();
        for t in tools.as_array().ok_or(INVALID)? {
            let t = t.as_object().ok_or(INVALID)?;
            if t.len() != 2 {
                return Err(INVALID);
            }
            let id = t.get("id").and_then(Value::as_str).ok_or(INVALID)?;
            let digest = digest32(t.get("digest").and_then(Value::as_str).ok_or(INVALID)?)?;
            if !hex64(id) || approved.iter().any(|(i, _)| i == id) {
                return Err(INVALID);
            }
            approved.push((id.to_owned(), digest));
        }
        // Exactly one tool per selected resource: nothing extra, nothing missing.
        if approved.len() != scope.len()
            || !scope.iter().all(|s| approved.iter().any(|(i, _)| i == s))
        {
            return Err(INVALID);
        }
        approved.sort();
        out.push((ability, version, approved));
    }
    Ok((!out.is_empty()).then_some(out))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveIds {
    group_id: String,
    op_id: String,
    bot_id: String,
}

fn encode_request(tools: &Tools) -> String {
    let rows: Vec<(&str, u64, Vec<(&str, String)>)> = tools
        .iter()
        .map(|(a, v, t)| {
            (
                a.as_str(),
                *v,
                t.iter()
                    .map(|(i, d)| (i.as_str(), hex::encode(d)))
                    .collect(),
            )
        })
        .collect();
    serde_json::to_string(&rows).expect("plain values serialize")
}

fn parse_request(raw: &str) -> Result<Tools> {
    let rows: Vec<(String, u64, Vec<(String, String)>)> =
        serde_json::from_str(raw).map_err(|_| INVALID)?;
    rows.into_iter()
        .map(|(a, v, t)| {
            let t = t
                .into_iter()
                .map(|(i, d)| Ok((i, digest32(&d)?)))
                .collect::<Result<_>>()?;
            Ok((a, v, t))
        })
        .collect()
}

/// `groups.rights.save`. Without `tools`, exactly `roles::save_rights`.
/// With them, for the bot's owner only:
/// 1. All pins first: every ability `version` against the server's (else
///    `stale_revision`, nothing written), and the journal must be readable.
/// 2. The approval is stored pending locally under the opId.
/// 3. The server save under its opId, without `tools`.
/// 4. One `tool.approve` entry bound to the versions the server produced.
/// 5. The pending row is cleared.
///
/// A stop between 3 and 5 leaves the approval pending: the same opId again,
/// or the next owner read, finishes it if the server still has the versions
/// that save produced, and drops it otherwise. Until then the ability has no
/// approved tools for its current version, so it is paused: no partial
/// effect.
pub(crate) async fn save(profile: &mut Profile, input: &str) -> Result<Value> {
    let mut change: Value = object(input)?;
    let ids: SaveIds = serde_json::from_value(change.clone()).map_err(|_| INVALID)?;
    if !commands::token(&ids.op_id) {
        return Err(INVALID);
    }
    let Some(tools) = split(&mut change)? else {
        return roles::save_rights(profile, input).await;
    };
    let group_part = change.to_string();
    let scope = ids.group_id.clone();
    let group = group_of(profile, &scope)?;
    let bot = bot_id(&ids.bot_id)?;
    let request = encode_request(&tools);
    prepare(&profile.db)?;
    let pending: Option<(String, Option<String>)> = profile
        .db
        .query_row(
            "SELECT request,produced FROM tool_pending WHERE op_id=? AND scope=? AND bot=?",
            params![ids.op_id, scope, bot],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if pending.as_ref().is_some_and(|(r, _)| *r != request) {
        return Err(CONFLICT);
    }
    let produced = match pending.and_then(|(_, p)| p) {
        // The server save committed earlier: only the journal is left.
        Some(produced) => {
            serde_json::from_str::<Vec<(String, u64)>>(&produced).map_err(|_| INVALID)?
        }
        None => {
            let current = roles::read(profile, &read_input(&scope, &bot)).await?;
            if !owns(&profile.db, &scope, &bot, &current)? {
                return Err(DENIED);
            }
            journal(profile, &scope, group).await?;
            // A first save may grant the scope and approve its tools at once:
            // the ability's version is pinned like any other.
            if tools
                .iter()
                .any(|(a, v, _)| version_of(&current, a) != Some(*v))
            {
                return Err(STALE);
            }
            profile.db.execute(
                "INSERT OR IGNORE INTO tool_pending (op_id,scope,bot,request) VALUES (?,?,?,?)",
                params![ids.op_id, scope, bot, request],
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
            let produced = produced_versions(&saved, &tools).ok_or(STALE)?;
            profile.db.execute(
                "UPDATE tool_pending SET produced=? WHERE op_id=?",
                params![
                    serde_json::to_string(&produced).expect("plain values serialize"),
                    ids.op_id
                ],
            )?;
            produced
        }
    };
    approve(profile, &scope, group, bot, &ids.op_id, &tools, &produced).await?;
    forget(&profile.db, &ids.op_id)?;
    read(profile, &read_input(&scope, &bot)).await
}

fn forget(db: &Connection, op: &str) -> Result<()> {
    db.execute("DELETE FROM tool_pending WHERE op_id=?", [op])?;
    Ok(())
}

/// The version the server gave each approved ability in its reply.
fn produced_versions(saved: &Value, tools: &Tools) -> Option<Vec<(String, u64)>> {
    tools
        .iter()
        .map(|(a, _, _)| Some((a.clone(), version_of(saved, a)?)))
        .collect()
}

/// Append the one `tool.approve` entry of an opId.
async fn approve(
    profile: &mut Profile,
    scope: &str,
    group: Id,
    bot: Id,
    op: &str,
    tools: &Tools,
    produced: &[(String, u64)],
) -> Result<()> {
    let abilities = tools
        .iter()
        .map(|(a, _, t)| {
            let version = produced
                .iter()
                .find(|(p, _)| p == a)
                .map(|(_, v)| *v)
                .ok_or(STALE)?;
            Ok(Approved {
                ability: a.clone(),
                version,
                tools: t.clone(),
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
/// one was finished.
async fn finish_pending(profile: &mut Profile, scope: &str, group: Id) -> Result<bool> {
    prepare(&profile.db)?;
    let rows: Vec<(String, Id, String, Option<String>)> = {
        let mut q = profile
            .db
            .prepare("SELECT op_id,bot,request,produced FROM tool_pending WHERE scope=?")?;
        let rows = q
            .query_map([scope], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        rows
    };
    let mut finished = false;
    for (op, bot, request, produced) in rows {
        let Ok(tools) = parse_request(&request) else {
            forget(&profile.db, &op)?;
            continue;
        };
        let produced = match produced.and_then(|p| serde_json::from_str(&p).ok()) {
            Some(p) => Some(p),
            // The receipt for this opId, if the save committed.
            None => {
                let status = json!({"groupId": scope, "opId": op}).to_string();
                match commands::status(profile, &status).await {
                    Ok(s) if s["state"] == "committed" => produced_versions(&s["result"], &tools),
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
        let still = produced.as_ref().is_some_and(|p: &Vec<(String, u64)>| {
            p.iter().all(|(a, v)| version_of(&current, a) == Some(*v))
        });
        if let (true, Some(p)) = (still, produced) {
            approve(profile, scope, group, bot, &op, &tools, &p).await?;
            finished = true;
        }
        forget(&profile.db, &op)?;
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

/// Durably pause the approval in force for (bot, ability, resource) unless
/// it is paused already.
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
        let (_, digest) = s.approved.tools.iter().find(|(i, _)| i == resource)?;
        if s.paused.contains(&(resource.to_owned(), *digest)) {
            return None;
        }
        Some(Entry::Pause {
            group,
            bot,
            ability: ability.to_owned(),
            resource: resource.to_owned(),
            digest: *digest,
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
    let (state, _) = journal(profile, scope, group).await?;
    let approved = state_of(&state, &bot, &req.ability_id).and_then(|s| {
        let (_, d) = s
            .approved
            .tools
            .iter()
            .find(|(i, _)| *i == req.resource_id)?;
        Some((*d, s.paused.contains(&(req.resource_id.clone(), *d))))
    });
    match approved {
        None => Ok(json!({ "paused": false })),
        Some((_, true)) => Ok(json!({ "paused": true })),
        Some((d, false)) if d == digest => Ok(json!({ "paused": false })),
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

/// The check `groups.wake.take` runs before it gives anything out. The bot
/// is personal and run by this profile; the ability is granted with the
/// resource in scope and on; the approval for the ability's current server
/// version names the resource, is not paused, and its digest equals the one
/// last observed here. Returns the take response's `selection`
/// `{resourceId, digest, isolatedProfileId, installationId}`, the last two
/// from the verified observation. `not_available` otherwise; a transient
/// failure as it is.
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
    let (state, _) = journal(profile, scope, group).await?;
    let s = state_of(&state, &bot, ability)
        .filter(|s| s.approved.version == version)
        .ok_or(NOT_AVAILABLE)?;
    let (_, digest) = s
        .approved
        .tools
        .iter()
        .find(|(i, _)| i == resource)
        .ok_or(NOT_AVAILABLE)?;
    if s.paused.contains(&(resource.to_owned(), *digest)) {
        return Err(NOT_AVAILABLE);
    }
    let seen = observed(&profile.db, scope, &bot, ability, resource)?.ok_or(NOT_AVAILABLE)?;
    if seen.digest != *digest {
        return Err(NOT_AVAILABLE);
    }
    Ok(json!({
        "resourceId": resource,
        "digest": hex::encode(digest),
        "isolatedProfileId": seen.isolated_profile,
        "installationId": seen.installation,
    }))
}

/// Whether `groups.features` lists `ownerTools`: on the desktop runner with
/// protocol version 2 only, and only when the session negotiated the owner
/// stream (`owner-stream-v0`, gate open). Never for hosted Groups or the
/// phone.
pub(crate) fn advertise(desktop_v2: bool, hosted: bool, owner_stream: bool) -> bool {
    desktop_v2 && !hosted && owner_stream
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUP: Id = [1; 16];
    const BOT: Id = [2; 16];

    fn r(n: u8) -> String {
        hex::encode([n; 32])
    }

    fn approve_entry(version: u64, tools: &[(String, [u8; 32])]) -> Vec<u8> {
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
    fn journal_entries_carry_ids_and_digests_only() {
        let raw = approve_entry(3, &[(r(1), [7; 32])]);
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
    fn approvals_follow_versions_and_pauses_need_reapproval() {
        let t = vec![(r(1), [7; 32])];
        let s = fold_all(&[approve_entry(3, &t)]);
        assert_eq!(state_of(&s, &BOT, "free_busy").unwrap().approved.version, 3);
        // An older approval landing later does not replace a newer one.
        let s = fold_all(&[approve_entry(4, &t), approve_entry(3, &t)]);
        assert_eq!(state_of(&s, &BOT, "free_busy").unwrap().approved.version, 4);
        // A pause names the approval it pauses.
        let s = fold_all(&[approve_entry(3, &t), pause_entry([7; 32], 1)]);
        assert_eq!(state_of(&s, &BOT, "free_busy").unwrap().paused, t);
        let s = fold_all(&[approve_entry(3, &t), pause_entry([7; 32], 9)]);
        assert!(state_of(&s, &BOT, "free_busy").unwrap().paused.is_empty());
        // Only a new approval (a new save) lifts it, and it can be paused again.
        let s = fold_all(&[
            approve_entry(3, &t),
            pause_entry([7; 32], 1),
            approve_entry(4, &t),
        ]);
        assert!(state_of(&s, &BOT, "free_busy").unwrap().paused.is_empty());
        assert_ne!(
            Entry::decode(&pause_entry([7; 32], 1)).unwrap().intent(),
            Entry::decode(&pause_entry([7; 32], 3)).unwrap().intent()
        );
    }

    fn change(tools: Value, scope: Value) -> Value {
        json!({"groupId":"g1","opId":"op1","expectedVersion":1,"botId":hex::encode(BOT),
            "about":"","skills":[],
            "abilities":[{"abilityId":"free_busy","version":3,"to":[],"scope":scope,"tools":tools}]})
    }

    #[test]
    fn save_splits_tools_off_and_checks_them_against_scope() {
        let mut c = change(json!([{"id":r(1),"digest":r(7)}]), json!([r(1)]));
        let tools = split(&mut c).unwrap().unwrap();
        assert_eq!(
            tools,
            vec![("free_busy".to_string(), 3, vec![(r(1), [7; 32])])]
        );
        let sent = c.to_string();
        assert!(
            !sent.contains("tools") && !sent.contains(&r(7)),
            "tools never reach the Group server"
        );
        assert_eq!(parse_request(&encode_request(&tools)).unwrap(), tools);
        let refused = |tools: Value, scope: Value| split(&mut change(tools, scope)).is_err();
        assert!(refused(json!([]), json!([r(1)])), "missing");
        assert!(
            refused(
                json!([{"id":r(1),"digest":r(7)},{"id":r(2),"digest":r(7)}]),
                json!([r(1)])
            ),
            "extra"
        );
        assert!(
            refused(
                json!([{"id":r(1),"digest":r(7)},{"id":r(1),"digest":r(7)}]),
                json!([r(1), r(1)])
            ),
            "repeated"
        );
        assert!(
            refused(
                json!([{"id":r(1),"digest":r(7).to_uppercase()}]),
                json!([r(1)])
            ),
            "not lowercase"
        );
        assert!(
            refused(json!([{"id":r(1),"digest":r(7),"name":"x"}]), json!([r(1)])),
            "no names"
        );
        let mut answer = change(json!([]), json!([]));
        answer["abilities"][0]["abilityId"] = json!("answer");
        assert!(
            split(&mut answer).is_err(),
            "tools only for calendar abilities"
        );
        let mut none = change(json!([]), json!([]));
        none["abilities"][0]
            .as_object_mut()
            .unwrap()
            .remove("tools");
        assert_eq!(split(&mut none).unwrap(), None);
    }

    /// A first save may grant a scope and approve its tools together: the
    /// approval is bound to the version that save produces and counts only
    /// once both the server save and the journal entry have committed.
    #[test]
    fn an_approval_counts_only_at_the_current_server_version() {
        let db = Connection::open_in_memory().unwrap();
        let t = vec![(r(1), [7; 32])];
        let rights = |version: u64| {
            json!({"personal":true,"abilities":[{"abilityId":"free_busy","version":version,
                "scope":[{"id":r(1),"name":"Work","on":true}]}]})
        };
        // The first save produced version 4, but its entry has not landed:
        // no tool, paused.
        let mut before = rights(4);
        merge(&db, "g1", &BOT, &[], &mut before).unwrap();
        assert!(before["abilities"][0]["scope"][0].get("tool").is_none());
        assert_eq!(before["abilities"][0]["paused"], "changed");
        // Both committed: approved.
        let state = fold_all(&[approve_entry(4, &t)]);
        let mut v4 = rights(4);
        merge(&db, "g1", &BOT, &state, &mut v4).unwrap();
        assert_eq!(
            v4["abilities"][0]["scope"][0]["tool"],
            json!({"digest":r(7)})
        );
        assert!(v4["abilities"][0].get("paused").is_none());
        // The server moved on: the approval no longer counts.
        let mut v5 = rights(5);
        merge(&db, "g1", &BOT, &state, &mut v5).unwrap();
        assert!(v5["abilities"][0]["scope"][0].get("tool").is_none());
        assert_eq!(v5["abilities"][0]["paused"], "changed");
        // Observed something else on this device: changed.
        prepare(&db).unwrap();
        db.execute(
            "INSERT INTO tool_observed VALUES ('g1',?,?,?,?,'iso','inst')",
            params![BOT, "free_busy", r(1), [8u8; 32]],
        )
        .unwrap();
        let mut seen = rights(4);
        merge(&db, "g1", &BOT, &state, &mut seen).unwrap();
        assert_eq!(seen["abilities"][0]["scope"][0]["tool"]["changed"], true);
        assert_eq!(seen["abilities"][0]["paused"], "changed");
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
    fn owner_tools_only_on_desktop_v2_with_the_owner_stream() {
        assert!(advertise(true, false, true));
        assert!(!advertise(false, false, true));
        assert!(!advertise(true, true, true));
        assert!(!advertise(true, false, false));
    }
}
