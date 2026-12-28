//! Owner tool selection (stage 4, draft; not registered yet).
//!
//! The owner of a bot chooses which local tool serves one granted resource
//! for that bot. A selection takes effect only through the owner's own sealed
//! journal (`owner.append` on the named stream "tools", compare-and-swap):
//!
//! - `tool.select {resource, bot, digest}`: this selection is in force.
//! - `tool.clear {resource, bot}`: no selection.
//! - `tool.pause {resource, bot, digest, reason}`: the selection with this
//!   digest is paused until the owner selects again. Nothing un-pauses it.
//!
//! The journal holds IDs and digests only, sealed to the owner's devices. The
//! selection itself, including provider and tool names, stays in this
//! device's `client.sqlite`, and a local row counts only when its digest is
//! the one the verified journal has in force. A row with nothing behind it in
//! the journal is ignored. No MCP name, description, schema or URL is ever
//! put on the Group wire.
//!
//! Ops, desktop runner only (version 2; not in the hosted `plus_request`
//! allowlist, not on the phone): `groups.owner.tools.list`, `.select`,
//! `.clear`, `.observe`. [`for_dispatch`] is the check `groups.wake.take`
//! runs before it gives anything out.

use super::{owner, requests};
use crate::{object, profile::Profile, Failure, Result, DENIED, INVALID, STORAGE};
use mousse_net_core::cbor::{self, Fields, Value as Cbor};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spaces_core::{
    wire::owner::{named_stream, Appended},
    Id,
};

/// The step is not served: no selection in force, paused, another ability,
/// or the grant no longer covers it.
const NOT_AVAILABLE: Failure = Failure("not_available");
const STREAM: &str = "tools";
const SELECTION_DOMAIN: &str = "mousse-groups-tool-selection-v0";
const INTENT_DOMAIN: &[u8] = b"mousse-groups-tool-journal-v0";
/// The most bytes of one text field the desktop supplies.
const MAX_TEXT: usize = 256;
/// Compare-and-swap attempts before giving up as `busy`.
const ATTEMPTS: usize = 3;

/// Reasons a selection was paused.
const CHANGED: &str = "changed";
const NARROWED: &str = "grant_narrowed";

const TABLE: &str = "CREATE TABLE IF NOT EXISTS tool_selections (
    scope TEXT NOT NULL,
    resource TEXT NOT NULL,
    bot BLOB NOT NULL CHECK(length(bot)=16),
    digest BLOB NOT NULL CHECK(length(digest)=32),
    isolated_profile TEXT NOT NULL,
    installation TEXT NOT NULL,
    config_revision INTEGER NOT NULL CHECK(config_revision>=0),
    provider TEXT NOT NULL,
    tool TEXT NOT NULL,
    input_digest BLOB NOT NULL CHECK(length(input_digest)=32),
    output_digest BLOB NOT NULL CHECK(length(output_digest)=32),
    ability TEXT NOT NULL CHECK(ability IN ('free_busy','create_event')),
    PRIMARY KEY(scope, resource, bot, digest)
) STRICT;";

/// The two abilities a tool may serve. Fixed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Ability {
    FreeBusy,
    CreateEvent,
}

impl Ability {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::FreeBusy => "free_busy",
            Self::CreateEvent => "create_event",
        }
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw {
            "free_busy" => Some(Self::FreeBusy),
            "create_event" => Some(Self::CreateEvent),
            _ => None,
        }
    }
}

/// One owner tool selection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ToolSelection {
    pub group: Id,
    /// The granted resource (ability grant) ID.
    pub resource: String,
    /// The local bot.
    pub bot: Id,
    pub isolated_profile: String,
    pub installation: String,
    pub config_revision: u64,
    pub provider: String,
    pub tool: String,
    pub input_digest: [u8; 32],
    pub output_digest: [u8; 32],
    pub ability: Ability,
}

impl ToolSelection {
    /// SHA-256 over the canonical CBOR of every field.
    pub(crate) fn digest(&self) -> [u8; 32] {
        let encoded = cbor::encode(&Cbor::Map(vec![
            (1, Cbor::Text(SELECTION_DOMAIN.into())),
            (2, Cbor::Bytes(self.group.to_vec())),
            (3, Cbor::Text(self.resource.clone())),
            (4, Cbor::Bytes(self.bot.to_vec())),
            (5, Cbor::Text(self.isolated_profile.clone())),
            (6, Cbor::Text(self.installation.clone())),
            (7, Cbor::Uint(self.config_revision)),
            (8, Cbor::Text(self.provider.clone())),
            (9, Cbor::Text(self.tool.clone())),
            (10, Cbor::Bytes(self.input_digest.to_vec())),
            (11, Cbor::Bytes(self.output_digest.to_vec())),
            (12, Cbor::Text(self.ability.as_str().into())),
        ]));
        Sha256::digest(encoded).into()
    }
}

// ---- The journal: sealed entries with IDs and digests only. ----

#[derive(Clone, Debug, PartialEq, Eq)]
enum Entry {
    Select {
        resource: String,
        bot: Id,
        digest: [u8; 32],
    },
    Clear {
        resource: String,
        bot: Id,
    },
    Pause {
        resource: String,
        bot: Id,
        digest: [u8; 32],
        reason: String,
    },
}

impl Entry {
    fn encode(&self) -> Vec<u8> {
        let (kind, resource, bot, digest, reason) = match self {
            Self::Select {
                resource,
                bot,
                digest,
            } => ("tool.select", resource, bot, Some(digest), None),
            Self::Clear { resource, bot } => ("tool.clear", resource, bot, None, None),
            Self::Pause {
                resource,
                bot,
                digest,
                reason,
            } => ("tool.pause", resource, bot, Some(digest), Some(reason)),
        };
        let mut map = vec![
            (1, Cbor::Text(kind.into())),
            (2, Cbor::Text(resource.clone())),
            (3, Cbor::Bytes(bot.to_vec())),
        ];
        if let Some(digest) = digest {
            map.push((4, Cbor::Bytes(digest.to_vec())));
        }
        if let Some(reason) = reason {
            map.push((5, Cbor::Text(reason.clone())));
        }
        cbor::encode(&Cbor::Map(map))
    }

    /// `None` for anything else in the stream, which is not ours to read.
    fn decode(raw: &[u8]) -> Option<Self> {
        let mut f = Fields::decode(raw).ok()?;
        let kind = f.text(1).ok()?;
        let resource = f.text(2).ok()?;
        let bot = f.fixed::<16>(3).ok()?;
        let entry = match kind.as_str() {
            "tool.select" => Self::Select {
                resource,
                bot,
                digest: f.fixed::<32>(4).ok()?,
            },
            "tool.clear" => Self::Clear { resource, bot },
            "tool.pause" => Self::Pause {
                resource,
                bot,
                digest: f.fixed::<32>(4).ok()?,
                reason: f.text(5).ok()?,
            },
            _ => return None,
        };
        f.finish().ok()?;
        Some(entry)
    }

    /// What this entry means. The head it was decided at is part of it, so
    /// selecting the same tool again after a pause is a new entry, while a
    /// retry of the same decision replays the first result.
    fn intent(&self, group: Id, after: u64) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(INTENT_DOMAIN);
        h.update(group);
        h.update(after.to_be_bytes());
        h.update(self.encode());
        h.finalize().into()
    }
}

/// What the journal has in force for one (resource, bot).
#[derive(Clone, Debug, PartialEq, Eq)]
struct InForce {
    digest: [u8; 32],
    paused: Option<String>,
}

/// Fold the verified journal, oldest first. A later select replaces the
/// selection and is not paused; a pause applies only to the digest it names.
fn fold<'a>(entries: impl IntoIterator<Item = &'a [u8]>) -> Vec<((String, Id), InForce)> {
    let mut state: Vec<((String, Id), InForce)> = Vec::new();
    for raw in entries {
        let Some(entry) = Entry::decode(raw) else {
            continue;
        };
        let key = match &entry {
            Entry::Select { resource, bot, .. }
            | Entry::Clear { resource, bot }
            | Entry::Pause { resource, bot, .. } => (resource.clone(), *bot),
        };
        let at = state.iter().position(|(k, _)| *k == key);
        match entry {
            Entry::Select { digest, .. } => {
                let next = InForce {
                    digest,
                    paused: None,
                };
                match at {
                    Some(i) => state[i].1 = next,
                    None => state.push((key, next)),
                }
            }
            Entry::Clear { .. } => {
                if let Some(i) = at {
                    state.remove(i);
                }
            }
            Entry::Pause { digest, reason, .. } => {
                if let Some(i) = at {
                    if state[i].1.digest == digest && state[i].1.paused.is_none() {
                        state[i].1.paused = Some(reason);
                    }
                }
            }
        }
    }
    state
}

/// The ID of the Group this profile has under `handle`.
fn group_of(profile: &Profile, handle: &str) -> Result<Id> {
    profile
        .groups
        .iter()
        .find(|g| g.handle == handle)
        .map(|g| g.group)
        .ok_or(DENIED)
}

/// Whether this profile runs `bot` in the Group: it holds the bot's key.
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

/// The journal's current state and head for one Group.
async fn journal(
    profile: &mut Profile,
    scope: &str,
    group: Id,
) -> Result<(Vec<((String, Id), InForce)>, owner::Journal)> {
    let journal = owner::load(profile, scope, named_stream(group, STREAM)).await?;
    let state = fold(journal.entries.iter().map(|e| e.plain.as_slice()));
    Ok((state, journal))
}

/// Append `entry` after the head it was decided on, deciding again on
/// `stale`. `decide` sees the folded state and returns the entry to append,
/// or `None` when nothing needs appending any more.
async fn append(
    profile: &mut Profile,
    scope: &str,
    group: Id,
    decide: impl Fn(&[((String, Id), InForce)]) -> Result<Option<Entry>>,
) -> Result<()> {
    let stream = named_stream(group, STREAM);
    for _ in 0..ATTEMPTS {
        let (state, journal) = journal(profile, scope, group).await?;
        let Some(entry) = decide(&state)? else {
            return Ok(());
        };
        let intent = entry.intent(group, journal.head.seq);
        match owner::append(
            profile,
            scope,
            stream,
            &journal.head,
            intent,
            &entry.encode(),
        )
        .await?
        {
            Appended::Recorded { .. } => return Ok(()),
            Appended::Stale { .. } => continue,
            // Not an effect entry, so the keeper is never asked; treat as busy.
            Appended::Unconfirmed => return Err(Failure("busy")),
        }
    }
    Err(Failure("busy"))
}

fn in_force<'a>(
    state: &'a [((String, Id), InForce)],
    resource: &str,
    bot: &Id,
) -> Option<&'a InForce> {
    state
        .iter()
        .find(|((r, b), _)| r == resource && b == bot)
        .map(|(_, s)| s)
}

// ---- The local cache. ----

fn prepare(db: &Connection) -> Result<()> {
    db.execute_batch(TABLE)?;
    Ok(())
}

fn store(db: &Connection, scope: &str, s: &ToolSelection, digest: &[u8; 32]) -> Result<()> {
    prepare(db)?;
    db.execute(
        "INSERT OR IGNORE INTO tool_selections (scope,resource,bot,digest,isolated_profile,
            installation,config_revision,provider,tool,input_digest,output_digest,ability)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        params![
            scope,
            s.resource,
            s.bot,
            digest,
            s.isolated_profile,
            s.installation,
            s.config_revision,
            s.provider,
            s.tool,
            s.input_digest,
            s.output_digest,
            s.ability.as_str()
        ],
    )?;
    Ok(())
}

/// The local row with this digest, checked against it.
fn row(
    db: &Connection,
    scope: &str,
    group: Id,
    resource: &str,
    bot: &Id,
    digest: &[u8; 32],
) -> Result<Option<ToolSelection>> {
    prepare(db)?;
    let found = db
        .query_row(
            "SELECT isolated_profile,installation,config_revision,provider,tool,
                input_digest,output_digest,ability
             FROM tool_selections WHERE scope=? AND resource=? AND bot=? AND digest=?",
            params![scope, resource, bot, digest],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, u64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, [u8; 32]>(5)?,
                    r.get::<_, [u8; 32]>(6)?,
                    r.get::<_, String>(7)?,
                ))
            },
        )
        .optional()?;
    let Some((isolated_profile, installation, config_revision, provider, tool, i, o, a)) = found
    else {
        return Ok(None);
    };
    let selection = ToolSelection {
        group,
        resource: resource.to_owned(),
        bot: *bot,
        isolated_profile,
        installation,
        config_revision,
        provider,
        tool,
        input_digest: i,
        output_digest: o,
        ability: Ability::parse(&a).ok_or(STORAGE)?,
    };
    // A row edited behind our back does not match its digest: ignored.
    Ok((selection.digest() == *digest).then_some(selection))
}

/// Forget local rows of (resource, bot) except the one with `keep`.
fn prune(
    db: &Connection,
    scope: &str,
    resource: &str,
    bot: &Id,
    keep: Option<&[u8; 32]>,
) -> Result<()> {
    prepare(db)?;
    match keep {
        Some(keep) => db.execute(
            "DELETE FROM tool_selections WHERE scope=? AND resource=? AND bot=? AND digest<>?",
            params![scope, resource, bot, keep],
        )?,
        None => db.execute(
            "DELETE FROM tool_selections WHERE scope=? AND resource=? AND bot=?",
            params![scope, resource, bot],
        )?,
    };
    Ok(())
}

// ---- Input checks. ----

fn text(raw: &str) -> Result<String> {
    if raw.is_empty() || raw.len() > MAX_TEXT || raw.chars().any(char::is_control) {
        return Err(INVALID);
    }
    Ok(raw.to_owned())
}

fn id(raw: &str) -> Result<Id> {
    let bytes = hex::decode(raw).map_err(|_| INVALID)?;
    bytes.try_into().map_err(|_| INVALID)
}

fn digest32(raw: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(raw).map_err(|_| INVALID)?;
    bytes.try_into().map_err(|_| INVALID)
}

fn to_json(scope: &str, s: &ToolSelection, digest: &[u8; 32], paused: &Option<String>) -> Value {
    let mut out = json!({
        "groupId": scope,
        "resourceId": s.resource,
        "botId": hex::encode(s.bot),
        "isolatedProfileId": s.isolated_profile,
        "installationId": s.installation,
        "configRevision": s.config_revision,
        "provider": s.provider,
        "tool": s.tool,
        "inputDigest": hex::encode(s.input_digest),
        "outputDigest": hex::encode(s.output_digest),
        "ability": s.ability.as_str(),
        "digest": hex::encode(digest),
        "paused": paused.is_some(),
    });
    if let Some(reason) = paused {
        out["pausedReason"] = json!(reason);
    }
    out
}

// ---- Ops. ----

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct List {
    #[serde(default)]
    group_id: Option<String>,
}

/// `groups.owner.tools.list {groupId?}` → `{selections: [...]}`, only those
/// the journal has in force.
pub(crate) async fn list(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: List = object(input)?;
    let scopes: Vec<(String, Id)> = match req.group_id {
        Some(handle) => vec![(handle.clone(), group_of(profile, &handle)?)],
        None => profile
            .groups
            .iter()
            .map(|g| (g.handle.clone(), g.group))
            .collect(),
    };
    let mut out = Vec::new();
    for (scope, group) in scopes {
        prepare(&profile.db)?;
        let any: bool = profile.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM tool_selections WHERE scope=?)",
            [&scope],
            |r| r.get(0),
        )?;
        if !any {
            continue;
        }
        let (state, _) = journal(profile, &scope, group).await?;
        for ((resource, bot), force) in &state {
            if let Some(s) = row(&profile.db, &scope, group, resource, bot, &force.digest)? {
                out.push(to_json(&scope, &s, &force.digest, &force.paused));
            }
        }
    }
    Ok(json!({ "selections": out }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Select {
    group_id: String,
    resource_id: String,
    bot_id: String,
    isolated_profile_id: String,
    installation_id: String,
    config_revision: u64,
    provider: String,
    tool: String,
    input_digest: String,
    output_digest: String,
    ability: Ability,
}

/// `groups.owner.tools.select {...}` → `{digest}`. Only for a bot this
/// profile runs and a resource currently granted to it for that ability.
pub(crate) async fn select(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Select = object(input)?;
    let group = group_of(profile, &req.group_id)?;
    let selection = ToolSelection {
        group,
        resource: text(&req.resource_id)?,
        bot: id(&req.bot_id)?,
        isolated_profile: text(&req.isolated_profile_id)?,
        installation: text(&req.installation_id)?,
        config_revision: req.config_revision,
        provider: text(&req.provider)?,
        tool: text(&req.tool)?,
        input_digest: digest32(&req.input_digest)?,
        output_digest: digest32(&req.output_digest)?,
        ability: req.ability,
    };
    let scope = req.group_id;
    if !runs_bot(&profile.db, &scope, &selection.bot)? {
        return Err(DENIED);
    }
    if !requests::grant_covers(
        profile,
        &scope,
        selection.bot,
        &selection.resource,
        selection.ability.as_str(),
    )
    .await?
    {
        return Err(DENIED);
    }
    let digest = selection.digest();
    // The row first: without its journal entry it is ignored, so a failure
    // after this point leaves the previous selection in force.
    store(&profile.db, &scope, &selection, &digest)?;
    let (resource, bot) = (selection.resource.clone(), selection.bot);
    append(profile, &scope, group, |state| {
        Ok(match in_force(state, &resource, &bot) {
            Some(f) if f.digest == digest && f.paused.is_none() => None,
            _ => Some(Entry::Select {
                resource: resource.clone(),
                bot,
                digest,
            }),
        })
    })
    .await?;
    prune(&profile.db, &scope, &resource, &bot, Some(&digest))?;
    Ok(json!({ "digest": hex::encode(digest) }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Clear {
    group_id: String,
    resource_id: String,
    bot_id: String,
}

/// `groups.owner.tools.clear {groupId, resourceId, botId}` → `{}`.
pub(crate) async fn clear(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Clear = object(input)?;
    let group = group_of(profile, &req.group_id)?;
    let (resource, bot) = (text(&req.resource_id)?, id(&req.bot_id)?);
    if !runs_bot(&profile.db, &req.group_id, &bot)? {
        return Err(DENIED);
    }
    append(profile, &req.group_id, group, |state| {
        Ok(in_force(state, &resource, &bot).map(|_| Entry::Clear {
            resource: resource.clone(),
            bot,
        }))
    })
    .await?;
    prune(&profile.db, &req.group_id, &resource, &bot, None)?;
    Ok(json!({}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Observe {
    group_id: String,
    resource_id: String,
    bot_id: String,
    installation_id: String,
    config_revision: u64,
    input_digest: String,
    output_digest: String,
}

/// Pause the selection in force for (resource, bot) if it has `digest` and
/// is not paused yet. Durable: it is a journal entry.
async fn pause(
    profile: &mut Profile,
    scope: &str,
    group: Id,
    resource: &str,
    bot: Id,
    digest: [u8; 32],
    reason: &'static str,
) -> Result<()> {
    append(profile, scope, group, |state| {
        Ok(match in_force(state, resource, &bot) {
            Some(f) if f.digest == digest && f.paused.is_none() => Some(Entry::Pause {
                resource: resource.to_owned(),
                bot,
                digest,
                reason: reason.into(),
            }),
            _ => None,
        })
    })
    .await
}

/// `groups.owner.tools.observe {...}` → `{paused}`. The desktop reports what
/// it sees now; any difference from the selection in force pauses it.
/// Never un-pauses.
pub(crate) async fn observe(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Observe = object(input)?;
    let group = group_of(profile, &req.group_id)?;
    let (resource, bot) = (text(&req.resource_id)?, id(&req.bot_id)?);
    let seen = (
        text(&req.installation_id)?,
        req.config_revision,
        digest32(&req.input_digest)?,
        digest32(&req.output_digest)?,
    );
    let scope = req.group_id;
    let (state, _) = journal(profile, &scope, group).await?;
    let Some(force) = in_force(&state, &resource, &bot).cloned() else {
        return Ok(json!({ "paused": false }));
    };
    if force.paused.is_some() {
        return Ok(json!({ "paused": true }));
    }
    let same = row(&profile.db, &scope, group, &resource, &bot, &force.digest)?.is_some_and(|s| {
        (
            s.installation.as_str(),
            s.config_revision,
            s.input_digest,
            s.output_digest,
        ) == (seen.0.as_str(), seen.1, seen.2, seen.3)
    });
    if same {
        return Ok(json!({ "paused": false }));
    }
    pause(
        profile,
        &scope,
        group,
        &resource,
        bot,
        force.digest,
        CHANGED,
    )
    .await?;
    Ok(json!({ "paused": true }))
}

/// The check `groups.wake.take` runs before it gives anything out: the
/// selection in force for (group, resource, bot) exists here, is not paused,
/// serves `ability`, and the grant still covers it. A grant that no longer
/// does pauses the selection for good. Returns the `selection` field of the
/// take response; `not_available` otherwise, or the transient failure.
pub(crate) async fn for_dispatch(
    profile: &mut Profile,
    scope: &str,
    resource: &str,
    bot: Id,
    ability: &str,
) -> Result<Value> {
    let group = group_of(profile, scope).map_err(|_| NOT_AVAILABLE)?;
    let ability = Ability::parse(ability).ok_or(NOT_AVAILABLE)?;
    let (state, _) = journal(profile, scope, group).await?;
    let force = in_force(&state, resource, &bot)
        .cloned()
        .ok_or(NOT_AVAILABLE)?;
    if force.paused.is_some() {
        return Err(NOT_AVAILABLE);
    }
    let s = row(&profile.db, scope, group, resource, &bot, &force.digest)?.ok_or(NOT_AVAILABLE)?;
    if s.ability != ability {
        return Err(NOT_AVAILABLE);
    }
    if !requests::grant_covers(profile, scope, bot, resource, ability.as_str()).await? {
        pause(profile, scope, group, resource, bot, force.digest, NARROWED).await?;
        return Err(NOT_AVAILABLE);
    }
    Ok(json!({
        "digest": hex::encode(force.digest),
        "isolatedProfileId": s.isolated_profile,
        "installationId": s.installation,
        "configRevision": s.config_revision,
        "provider": s.provider,
        "tool": s.tool,
        "inputDigest": hex::encode(s.input_digest),
        "outputDigest": hex::encode(s.output_digest),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUP: Id = [1; 16];
    const BOT: Id = [2; 16];

    fn selection() -> ToolSelection {
        ToolSelection {
            group: GROUP,
            resource: "grant-1".into(),
            bot: BOT,
            isolated_profile: "iso-1".into(),
            installation: "inst-1".into(),
            config_revision: 7,
            provider: "calendar-mcp".into(),
            tool: "freebusy".into(),
            input_digest: [3; 32],
            output_digest: [4; 32],
            ability: Ability::FreeBusy,
        }
    }

    fn select(digest: [u8; 32]) -> Vec<u8> {
        Entry::Select {
            resource: "grant-1".into(),
            bot: BOT,
            digest,
        }
        .encode()
    }

    fn pause(digest: [u8; 32]) -> Vec<u8> {
        Entry::Pause {
            resource: "grant-1".into(),
            bot: BOT,
            digest,
            reason: CHANGED.into(),
        }
        .encode()
    }

    fn state(entries: &[Vec<u8>]) -> Vec<((String, Id), InForce)> {
        fold(entries.iter().map(Vec::as_slice))
    }

    #[test]
    fn the_digest_covers_every_field() {
        let base = selection();
        let d = base.digest();
        let mut changed = vec![];
        let edits: Vec<Box<dyn Fn(&mut ToolSelection)>> = vec![
            Box::new(|s| s.group = [9; 16]),
            Box::new(|s| s.resource = "grant-2".into()),
            Box::new(|s| s.bot = [9; 16]),
            Box::new(|s| s.isolated_profile = "iso-2".into()),
            Box::new(|s| s.installation = "inst-2".into()),
            Box::new(|s| s.config_revision = 8),
            Box::new(|s| s.provider = "other".into()),
            Box::new(|s| s.tool = "other".into()),
            Box::new(|s| s.input_digest = [5; 32]),
            Box::new(|s| s.output_digest = [5; 32]),
            Box::new(|s| s.ability = Ability::CreateEvent),
        ];
        for edit in &edits {
            let mut s = base.clone();
            edit(&mut s);
            changed.push(s.digest());
        }
        assert!(changed.iter().all(|c| *c != d));
        assert_eq!(base.digest(), d, "deterministic");
    }

    #[test]
    fn journal_entries_hold_ids_and_digests_only() {
        let s = selection();
        let raw = select(s.digest());
        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains("calendar-mcp") && !text.contains("freebusy"));
        assert!(!text.contains("iso-1") && !text.contains("inst-1"));
        assert_eq!(
            Entry::decode(&raw),
            Some(Entry::Select {
                resource: "grant-1".into(),
                bot: BOT,
                digest: s.digest()
            })
        );
        assert_eq!(
            Entry::decode(&pause([1; 32])).map(|e| e.encode()),
            Some(pause([1; 32]))
        );
        let other = cbor::encode(&Cbor::Map(vec![(1, Cbor::Text("approval".into()))]));
        assert_eq!(
            Entry::decode(&other),
            None,
            "other stream content is skipped"
        );
    }

    #[test]
    fn fold_select_pause_reselect_clear() {
        let (a, b) = ([1; 32], [2; 32]);
        let key = ("grant-1".to_string(), BOT);
        assert_eq!(
            state(&[select(a)]),
            vec![(
                key.clone(),
                InForce {
                    digest: a,
                    paused: None
                }
            )]
        );
        // A pause names its digest; one for another digest does nothing.
        assert_eq!(state(&[select(a), pause(b)])[0].1.paused, None);
        assert_eq!(
            state(&[select(a), pause(a)])[0].1.paused.as_deref(),
            Some(CHANGED)
        );
        // Only a new select lifts it.
        assert_eq!(state(&[select(a), pause(a), select(a)])[0].1.paused, None);
        assert_eq!(state(&[select(a), pause(a), select(b)])[0].1.digest, b);
        let clear = Entry::Clear {
            resource: "grant-1".into(),
            bot: BOT,
        }
        .encode();
        assert!(state(&[select(a), clear]).is_empty());
        assert!(
            state(&[pause(a)]).is_empty(),
            "a pause alone selects nothing"
        );
    }

    #[test]
    fn intents_replay_a_retry_but_not_a_reselect() {
        let e = Entry::Select {
            resource: "grant-1".into(),
            bot: BOT,
            digest: [1; 32],
        };
        assert_eq!(e.intent(GROUP, 3), e.intent(GROUP, 3));
        assert_ne!(e.intent(GROUP, 3), e.intent(GROUP, 5));
        assert_ne!(e.intent(GROUP, 3), e.intent([9; 16], 3));
    }

    #[test]
    fn a_local_row_counts_only_under_its_digest() {
        let db = Connection::open_in_memory().unwrap();
        let s = selection();
        let d = s.digest();
        store(&db, "g1", &s, &d).unwrap();
        assert_eq!(
            row(&db, "g1", GROUP, "grant-1", &BOT, &d).unwrap(),
            Some(s.clone())
        );
        assert_eq!(
            row(&db, "g1", GROUP, "grant-1", &BOT, &[0; 32]).unwrap(),
            None
        );
        db.execute("UPDATE tool_selections SET isolated_profile='iso-x'", [])
            .unwrap();
        assert_eq!(
            row(&db, "g1", GROUP, "grant-1", &BOT, &d).unwrap(),
            None,
            "an edited row no longer matches its digest"
        );
        prune(&db, "g1", "grant-1", &BOT, None).unwrap();
        let left: i64 = db
            .query_row("SELECT count(*) FROM tool_selections", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 0);
    }

    #[test]
    fn inputs_are_bounded_ids_and_digests() {
        assert!(text("").is_err());
        assert!(text(&"x".repeat(MAX_TEXT + 1)).is_err());
        assert!(text("a\nb").is_err());
        assert!(id(&hex::encode([1u8; 15])).is_err());
        assert!(digest32("zz").is_err());
        assert_eq!(digest32(&hex::encode([7u8; 32])).unwrap(), [7; 32]);
        assert_eq!(Ability::parse("send_mail"), None);
    }
}
