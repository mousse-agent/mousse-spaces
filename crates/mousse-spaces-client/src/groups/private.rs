//! Private conversations (permissions plan, stage 4): the raw shapes the
//! desktop runtime (`src/mms/groups/runtime/private.ts`) and the phone read.
//!
//! Only for Groups whose server echoes `private-v0`. Words are sealed on this
//! device before anything is sent, and opened here: the server holds
//! ciphertext. The seal key of this device stays in the profile database and
//! is never part of a reply.
//!
//! Every change (start, send, people) is journaled under its opId before the
//! first transmission, with the exact signed bytes, so a retry after a lost
//! reply sends the same thing and `groups.private.status` can say what became
//! of it. Versions are the conversation's audience version, a JSON number.
//!
//! Seal keys are sealed to only when the device's proof holds; any left out
//! are named in `unsealedDevices`. REVIEW ITEM (key distribution): which
//! devices a member has is still the server's word.

use super::{commands, connect, fixed, object, Profile};
use crate::{Failure, Result, FULL, INVALID, STORAGE};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spaces_client::{
    private::{Conversation, ConversationKey, KeyRecord, Skipped},
    Client, Error, GroupDirectory,
};
use spaces_core::Id;
use std::collections::BTreeMap;

pub(super) type Session<'a> = Client<'a, crate::profile::Binding>;

/// Debug builds only, and only with `MOUSSE_SPACES_DIAG` set: which step of
/// a private change failed, and how, on stderr.
fn diag(step: &str, error: &dyn std::fmt::Debug) {
    #[cfg(debug_assertions)]
    if std::env::var_os("MOUSSE_SPACES_DIAG").is_some() {
        eprintln!("mousse-spaces diag: private {step}: {error:?}");
    }
    #[cfg(not(debug_assertions))]
    let _ = (step, error);
}

/// JSON numbers are exact up to here.
const SAFE: u64 = (1 << 53) - 1;
const UNSUPPORTED: Failure = Failure("unsupported");
const READERS_CHANGED: Failure = Failure("readers_changed");
/// The Group's owner changed since its genesis: private conversations are
/// fenced. The app shows the handover text; nothing falls back to channels.
const OWNER_CHANGED: Failure = Failure("owner_changed");
const CONFLICT: Failure = Failure("id_conflict");
/// Messages on one page, as for channels.
const PAGE: u64 = 12;
/// The most replies one explicit continuation returns.
const CONTINUATION: u64 = 64;
/// Attempts at one send when the readers changed under it but not from what
/// the person saw.
const ATTEMPTS: usize = 3;

/// The methods this client implements, offered only when the server has them.
pub const METHODS: [&str; 9] = [
    "groups.private.channels",
    "groups.private.list",
    "groups.private.start",
    "groups.private.open",
    "groups.private.history",
    "groups.private.send",
    "groups.private.people",
    "groups.private.preview",
    "groups.private.status",
];

/// The native authority for private conversations in one Group.
struct Authority {
    /// Live watches whose server echoed `private-v0` when they began.
    watches: usize,
    /// Verified now: a fresh echo with a live watch, and nothing revoked since.
    verified: bool,
    /// Bumped on every revocation; each watch of the Group hears it.
    revoked: tokio::sync::watch::Sender<u64>,
    /// Bumped when the Group's per-Group private availability flips.
    features: tokio::sync::watch::Sender<u64>,
}

/// By Group handle. Private conversations are offered and served only while
/// the Group's authority is verified (fail closed).
static AUTHORITY: std::sync::Mutex<BTreeMap<String, Authority>> =
    std::sync::Mutex::new(BTreeMap::new());

fn with<T>(f: impl FnOnce(&mut BTreeMap<String, Authority>) -> T) -> Option<T> {
    AUTHORITY.lock().ok().map(|mut map| f(&mut map))
}

/// Held by a watch whose server echoed `private-v0`: a fresh offer, which
/// verifies the Group once its owner is proven unchanged. Dropped when the
/// watch ends.
pub(super) struct Verified {
    handle: String,
    /// Changes when the Group's authority is revoked.
    pub(super) revoked: tokio::sync::watch::Receiver<u64>,
    /// Changes when the Group's private availability flips.
    pub(super) features: tokio::sync::watch::Receiver<u64>,
}

impl Verified {
    /// A watch began on a server that echoed `private-v0`. `proven`: its
    /// owner was proven unchanged since the genesis on that session, which
    /// verifies the Group now. Unproven, the watch only counts as live (as
    /// after a revocation) until [`offered`] sees the proof.
    pub(super) fn new(handle: &str, proven: bool) -> Self {
        // A watch start or resume: a new chance for the per-Group proof.
        next_proof(handle);
        let (revoked, features) = with(|map| {
            let a = map.entry(handle.to_owned()).or_insert_with(|| Authority {
                watches: 0,
                verified: false,
                revoked: tokio::sync::watch::channel(0).0,
                features: tokio::sync::watch::channel(0).0,
            });
            a.watches += 1;
            a.verified |= proven;
            (a.revoked.subscribe(), a.features.subscribe())
        })
        .unwrap_or_else(|| {
            (
                tokio::sync::watch::channel(0).1,
                tokio::sync::watch::channel(0).1,
            )
        });
        Self {
            handle: handle.to_owned(),
            revoked,
            features,
        }
    }
}

impl Drop for Verified {
    fn drop(&mut self) {
        with(|map| {
            if let Some(a) = map.get_mut(&self.handle) {
                a.watches = a.watches.saturating_sub(1);
                if a.watches == 0 {
                    map.remove(&self.handle);
                }
            }
        });
    }
}

/// Invalidate the native authority of a Group: private operations refuse
/// and features drop them until a fresh offer, and every watch of it is told.
/// Nothing is cached beyond this flag: features and conversation keys are read
/// afresh by each request. Call it BEFORE telling anyone.
pub(super) fn revoke(handle: &str) {
    // A watch event: a refused proof may be tried again.
    next_proof(handle);
    with(|map| {
        if let Some(a) = map.get_mut(handle) {
            a.verified = false;
            a.revoked.send_modify(|n| *n += 1);
        }
    });
}

/// Forget everything private this device kept for a Group it left, or for
/// an account switched away from: its seal key (bound to that membership; a
/// rejoin enrolls a new one), its journal and drafts, and the Group's native
/// authority. Nothing kept from the old membership may restore what it saw.
/// Call inside the retiring transaction.
pub(super) fn forget(db: &Connection, scope: &str) -> Result<()> {
    for table in [
        "private_seal_keys",
        "private_ops",
        "private_drafts",
        "private_asks",
        "group_asks_received",
        // Files begun and drafts' file lists (`files.rs`), with the Group.
        super::files::KEPT[0],
        super::files::KEPT[1],
    ] {
        let exists: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)",
            [table],
            |r| r.get(0),
        )?;
        if exists {
            db.execute(&format!("DELETE FROM {table} WHERE scope=?"), [scope])?;
        }
    }
    revoke(scope);
    // A rejoin makes and enrolls a new seal key.
    if let Ok(mut e) = ENROLLED.lock() {
        e.remove(scope);
    }
    Ok(())
}

/// A fresh connection echoed `private-v0`: with a live watch, that renews.
fn renew(handle: &str) {
    with(|map| {
        if let Some(a) = map.get_mut(handle) {
            a.verified = a.watches > 0;
        }
    });
}

fn verified(handle: &str) -> bool {
    with(|map| map.get(handle).is_some_and(|a| a.verified && a.watches > 0)).unwrap_or(false)
}

/// Check what a fresh connection offers against the Group's authority: lose
/// it when `private-v0` is no longer echoed or the owner changed, renew it
/// otherwise. Only a change from verified tells the watches.
fn offered(handle: &str, echoes: bool, unchanged: bool) -> Result<()> {
    if !echoes {
        if verified(handle) {
            revoke(handle);
        }
        return Err(UNSUPPORTED);
    }
    if !unchanged {
        if verified(handle) {
            revoke(handle);
        }
        return Err(OWNER_CHANGED);
    }
    renew(handle);
    if !verified(handle) {
        return Err(UNSUPPORTED);
    }
    Ok(())
}

// ——— Per-Group availability ———
//
// The session's `private-v0` echo reflects the server-wide gate. Whether
// this Group may use it is proven with an ordinary `private.list`, which the
// server answers only after its own per-Group checks (gate configuration,
// genesis permit, gate). Only a refusal is remembered, and only until the
// next watch event; success is never remembered and grants nothing: every
// private operation is still checked by the server when it runs.

/// How long one proof may take before it counts as refused.
const PROOF_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Default)]
struct Availability {
    /// Bumped on every watch start, resume or revocation.
    generation: u64,
    /// The generation at which a proof was refused.
    refused_at: Option<u64>,
    /// What features last said, to tell the watches only on a flip.
    last: Option<bool>,
}

static AVAILABILITY: std::sync::Mutex<BTreeMap<String, Availability>> =
    std::sync::Mutex::new(BTreeMap::new());

fn next_proof(handle: &str) {
    if let Ok(mut map) = AVAILABILITY.lock() {
        map.entry(handle.to_owned()).or_default().generation += 1;
    }
}

/// A refusal remembered since the last watch event.
pub(super) fn refused(handle: &str) -> bool {
    AVAILABILITY.lock().is_ok_and(|map| {
        map.get(handle)
            .is_some_and(|a| a.refused_at == Some(a.generation))
    })
}

/// Remember a proof's outcome (a refusal only) and tell the Group's watches
/// when availability flipped.
fn proven(handle: &str, ok: bool) {
    let flipped = AVAILABILITY.lock().is_ok_and(|mut map| {
        let a = map.entry(handle.to_owned()).or_default();
        a.refused_at = (!ok).then_some(a.generation);
        let flipped = a.last.is_some_and(|last| last != ok);
        a.last = Some(ok);
        flipped
    });
    if flipped {
        with(|map| {
            if let Some(a) = map.get_mut(handle) {
                a.features.send_modify(|n| *n += 1);
            }
        });
    }
}

/// Prove this Group's private availability with one `private.list`, at most
/// once per watch event when refused. Refused, unavailable or slow: false.
async fn prove(client: &mut Session<'_>, handle: &str, d: &GroupDirectory) -> bool {
    if refused(handle) {
        return false;
    }
    let ok = match d.channels.first() {
        Some(channel) => matches!(
            tokio::time::timeout(PROOF_TIMEOUT, client.private_list(channel.id)).await,
            Ok(Ok(_))
        ),
        None => false,
    };
    proven(handle, ok);
    ok
}

/// What `groups.features` adds for this Group, and its `private` answer.
///
/// Methods: all nine, only when its server echoed `private-v0` on this
/// session, a verified watch of it is running, and its owner has not changed
/// since its genesis.
///
/// `private`, for the handover warning only and never for a decision: `true`
/// exactly when the methods are offered (never without them); `false` only
/// when the server definitively did not echo it or the Group is fenced;
/// `None` when that is not known, including a refused, unavailable or slow
/// proof, or no verified watch.
pub(super) async fn features(
    client: &mut Session<'_>,
    handle: &str,
    d: Option<&GroupDirectory>,
    genesis: Option<&spaces_client::GenesisStatus>,
) -> Result<(&'static [&'static str], Option<bool>)> {
    match client.private_offer() {
        None => return Ok((&[], None)),
        Some(false) => {
            // No longer offered: the authority goes, and the watches are told.
            if verified(handle) {
                revoke(handle);
            }
            return Ok((&[], Some(false)));
        }
        Some(true) => {}
    }
    let Some(d) = d else {
        return Ok((&[], None));
    };
    if !same_owner(genesis, d) {
        // Fenced: the authority goes (watches told), and private is off.
        let _ = offered(handle, true, false);
        return Ok((&[], Some(false)));
    }
    if !prove(client, handle, d).await {
        return Ok((&[], None));
    }
    Ok(proven_offer(handle))
}

/// The owner is unchanged and the Group's proof held: the methods and
/// `private: true` together, only while a live watch verifies it (renewed
/// here); with none, neither, and `private` is not known.
fn proven_offer(handle: &str) -> (&'static [&'static str], Option<bool>) {
    match offered(handle, true, true) {
        Ok(()) => (&METHODS, Some(true)),
        Err(_) => (&[], None),
    }
}

/// Whether the Group's owner is unchanged since its genesis, by the server's
/// word (`group.info` genesis status) and by this device's own view: it is
/// the owner exactly when it is the member the genesis names. A Group with no
/// verified genesis, or one whose status cannot be read, counts as changed:
/// fail closed.
pub(super) async fn owner_unchanged(client: &mut Session<'_>, d: &GroupDirectory) -> bool {
    let genesis = client.genesis_status().await;
    same_owner(genesis.ok().flatten().as_ref(), d)
}

/// [`owner_unchanged`] by a genesis status that was read already.
fn same_owner(genesis: Option<&spaces_client::GenesisStatus>, d: &GroupDirectory) -> bool {
    match genesis {
        Some(s) => {
            if !super::authority::original_term(s) {
                // A verified change, and the directory's owner is the one
                // the transfers reach.
                super::authority::owner_verified(s)
                    && (d.role == "owner") == (s.owner == Some(d.my_member_id))
            } else {
                (d.role == "owner") == (d.my_member_id == s.record.owner_stay)
            }
        }
        _ => false,
    }
}

fn tables(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS private_seal_keys (
            scope TEXT PRIMARY KEY,
            secret BLOB NOT NULL CHECK(length(secret)=32)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS private_ops (
            scope TEXT NOT NULL,
            op_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            input TEXT NOT NULL,
            conversation BLOB NOT NULL,
            channel BLOB NOT NULL,
            message BLOB,
            epoch INTEGER,
            signed BLOB,
            record BLOB,
            seq INTEGER,
            done INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(scope, op_id)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS private_asks (
            scope TEXT NOT NULL,
            op_id TEXT NOT NULL,
            bot BLOB NOT NULL CHECK(length(bot)=16),
            slip BLOB NOT NULL,
            PRIMARY KEY(scope, op_id, bot)
         ) STRICT;
",
    )?;
    // The bots a stored message mentioned whose asks aren't recorded yet
    // (a JSON array of hex IDs); added to journals made before it.
    let has_asks: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('private_ops') WHERE name='asks')",
        [],
        |r| r.get(0),
    )?;
    if !has_asks {
        db.execute_batch("ALTER TABLE private_ops ADD COLUMN asks TEXT")?;
    }
    Ok(())
}

/// This device's seal key for one Group, made on first use.
pub(super) fn seal_key(
    db: &Connection,
    scope: &str,
) -> Result<mousse_net_core::identity::SoftwareKey> {
    tables(db)?;
    let saved: Option<zeroize::Zeroizing<Vec<u8>>> = db
        .query_row(
            "SELECT secret FROM private_seal_keys WHERE scope=?",
            [scope],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()?
        .map(zeroize::Zeroizing::new);
    if let Some(secret) = saved {
        let bytes: &[u8; 32] = secret.as_slice().try_into().map_err(|_| STORAGE)?;
        return mousse_net_core::identity::SoftwareKey::from_secret_bytes(bytes)
            .map_err(|_| STORAGE);
    }
    let key = spaces_client::private::seal_key()?;
    db.execute(
        "INSERT INTO private_seal_keys VALUES(?,?)",
        params![scope, key.secret_bytes().as_slice()],
    )?;
    Ok(key)
}

fn derived(label: &[u8], scope: &str, op: &str) -> Id {
    let digest = Sha256::new()
        .chain_update(label)
        .chain_update(scope.as_bytes())
        .chain_update([0])
        .chain_update(op.as_bytes())
        .finalize();
    digest[..16].try_into().unwrap_or([0; 16])
}

fn number(n: u64) -> Result<Value> {
    if n > SAFE {
        return Err(INVALID);
    }
    Ok(json!(n))
}

fn sequence(s: &str) -> Result<u64> {
    let ok = s == "0" || (!s.starts_with('0') && (1..=19).contains(&s.len()));
    let n: u64 = s.parse().map_err(|_| INVALID)?;
    if !ok || n > spaces_core::wire::MAX {
        return Err(INVALID);
    }
    Ok(n)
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

/// A session for private conversations, with the directory it read: only
/// while a verified watch of the Group runs, on a server with `private-v0`,
/// and never once the Group's owner has changed since its genesis.
/// Groups whose seal key this process has enrolled, by handle.
static ENROLLED: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Enroll this device's seal key for the Group on a session whose server
/// offers private conversations, once per process, so a member can be sealed
/// to before anyone starts a conversation with them. Not fatal: every
/// private operation enrolls again until it holds.
/// The database is read before the returned future starts, which holds no
/// reference to it: callers' futures stay `Send` (a `&Connection` is not).
pub(super) fn enroll<'a, 'c>(
    db: &Connection,
    handle: &'a str,
    client: &'a mut Session<'c>,
) -> impl std::future::Future<Output = ()> + use<'a, 'c> {
    let wanted = client.supports_private() && !ENROLLED.lock().is_ok_and(|e| e.contains(handle));
    let seal = if wanted {
        seal_key(db, handle).ok()
    } else {
        None
    };
    async move {
        if let Some(seal) = seal {
            enroll_with(&seal, handle, client).await;
        }
    }
}

/// [`enroll`] with the seal key already read, for callers that must stay `Send`.
pub(super) async fn enroll_with(
    seal: &mousse_net_core::identity::SoftwareKey,
    handle: &str,
    client: &mut Session<'_>,
) {
    if !client.supports_private() || ENROLLED.lock().is_ok_and(|e| e.contains(handle)) {
        return;
    }
    if client.private_enroll(seal).await.is_ok() {
        if let Ok(mut e) = ENROLLED.lock() {
            e.insert(handle.to_owned());
        }
    }
}

pub(super) async fn session<'a>(
    groups: &'a [crate::profile::Binding],
    group: &str,
) -> Result<(Session<'a>, GroupDirectory)> {
    let mut client = connect(groups, group).await?;
    let echoes = client.supports_private();
    if !echoes && !verified(group) {
        return Err(UNSUPPORTED);
    }
    let d = client.group_directory().await?;
    let unchanged = owner_unchanged(&mut client, &d).await;
    offered(group, echoes, unchanged)?;
    Ok((client, d))
}

/// Whether this device's own drafts of the Group may be read and saved.
/// They are local copies of what this device wrote, so they stay usable
/// without a watch and during a keeper or witness outage (D6); an owner
/// change once seen here locks them, and nothing falls back to channels.
pub(super) fn drafts_open(db: &Connection, group: &str) -> Result<()> {
    if super::genesis::owner_changed(db, group) {
        return Err(OWNER_CHANGED);
    }
    Ok(())
}

fn owner(d: &GroupDirectory) -> Result<Id> {
    d.members
        .iter()
        .find(|m| m.role == "owner")
        .map(|m| m.id)
        .ok_or(INVALID)
}

/// Who reads, and why, as the contract's `GroupAudience`. The first reason
/// that holds is given. Somebody both chosen and owning a bot shows as the
/// bot's owner: the server keeps no separate list of who was chosen.
pub(super) fn audience(
    d: &GroupDirectory,
    version: u64,
    starter: Id,
    readers: &[Id],
    bots: &[Id],
) -> Result<Value> {
    let me = d.my_member_id;
    let group_owner = owner(d)?;
    let mut owners: BTreeMap<Id, Id> = BTreeMap::new();
    let mut bot_rows = Vec::with_capacity(bots.len());
    for id in bots {
        let bot = d.bots.iter().find(|b| b.id == *id).ok_or(INVALID)?;
        owners.entry(bot.owner_member_id).or_insert(bot.id);
        bot_rows.push(json!({"botId":hex::encode(bot.id),"name":bot.name}));
    }
    let mut rows = Vec::with_capacity(readers.len());
    for id in readers {
        let m = d.members.iter().find(|m| m.id == *id).ok_or(INVALID)?;
        let mut row = json!({"memberId":hex::encode(id),"name":m.name});
        let why = if *id == me {
            "you"
        } else if *id == starter {
            "started"
        } else if let Some(bot) = owners.get(id) {
            row["botId"] = json!(hex::encode(bot));
            "bot_owner"
        } else if *id == group_owner {
            "group_owner"
        } else {
            "chosen"
        };
        row["why"] = json!(why);
        rows.push(row);
    }
    // The contract requires the asker and the Group owner among the readers.
    if readers.binary_search(&me).is_err() || readers.binary_search(&group_owner).is_err() {
        return Err(INVALID);
    }
    Ok(
        json!({"version":number(version)?,"everyone":false,"readers":rows,
        "bots":bot_rows,"laterReadEarlier":false}),
    )
}

/// The last sequence this reader cannot see: everything before they joined.
fn excluded(c: &Conversation) -> u64 {
    c.reads_from.saturating_sub(1)
}

/// The last sequence this reader cannot read for any reason: before they
/// joined, or purged by retention.
fn hidden(c: &Conversation) -> u64 {
    c.floor.max(excluded(c))
}

/// Who wrote the last visible reply, when the repliers say it without doubt.
/// The wire names only the member; one who also posts through a bot would be
/// ambiguous, and then nothing is said.
fn last(c: &Conversation) -> Option<Value> {
    let member = c.last?;
    let mut hits = c.repliers.iter().filter(|r| r.member == member);
    let r = hits.next()?;
    if hits.next().is_some() {
        return None;
    }
    Some(match r.bot {
        Some(bot) => json!({"memberId":hex::encode(member),"botId":hex::encode(bot)}),
        None => json!({"memberId":hex::encode(member)}),
    })
}

fn row(scope: &str, d: &GroupDirectory, c: &Conversation) -> Result<Value> {
    let floor = hidden(c);
    let repliers: Vec<Value> = c
        .repliers
        .iter()
        .map(|r| match r.bot {
            Some(bot) => json!({"memberId":hex::encode(r.member),"botId":hex::encode(bot)}),
            None => json!({"memberId":hex::encode(r.member)}),
        })
        .collect();
    let mut out = json!({
        "groupId":scope,"channelId":hex::encode(c.channel),"conversationId":hex::encode(c.id),
        "startedBy":hex::encode(c.starter),"head":c.head.to_string(),"count":number(c.count)?,
        "unread":number(c.unread)?,"repliers":repliers,
        "audience":audience(d, c.audience_version, c.starter, &c.readers, &c.bots)?,
    });
    if let Some(under) = c.under {
        out["under"] = json!(hex::encode(under));
    }
    if let Some(last) = last(c) {
        out["last"] = last;
    }
    // Always sent, "0" included: both apps read it as a decimal string.
    out["floor"] = json!(floor.to_string());
    if c.reads_from > 1 {
        out["readsFrom"] = json!({"reason":"added","at":c.reads_from.to_string()});
    }
    Ok(out)
}

/// The conversation with this ID that this member reads, in any channel.
pub(super) async fn find(
    client: &mut Session<'_>,
    d: &GroupDirectory,
    id: Id,
) -> Result<Conversation> {
    for channel in &d.channels {
        if let Some(c) = client
            .private_list(channel.id)
            .await?
            .into_iter()
            .find(|c| c.id == id)
        {
            return Ok(c);
        }
    }
    Err(Failure("not_available"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Group {
    group_id: String,
}

/// `groups.private.channels`: who this member is, who owns the Group, and
/// the channels they may hold private conversations in. Announces this
/// device's seal key, so others can seal to it from now on.
pub(super) async fn channels(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Group = object(input)?;
    let seal = seal_key(&profile.db, &req.group_id)?;
    let (mut client, d) = session(&profile.groups, &req.group_id).await?;
    client.private_enroll(&seal).await?;
    let channel_ids: Vec<String> = d.channels.iter().map(|c| hex::encode(c.id)).collect();
    Ok(
        json!({"groupId":req.group_id,"memberId":hex::encode(d.my_member_id),
        "ownerId":hex::encode(owner(&d)?),"channelIds":channel_ids}),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ListReq {
    group_id: String,
    channel_id: String,
}

/// `groups.private.list`: those of one channel, whole (no paging). The app
/// asks channel by channel, from `groups.private.channels`.
pub(super) async fn list(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: ListReq = object(input)?;
    let channel = fixed::<16>(&req.channel_id)?;
    let (mut client, d) = match session(&profile.groups, &req.group_id).await {
        // Fenced after an ownership change: no rows at all, never some.
        Err(OWNER_CHANGED) => return Ok(json!({ "conversations": [] })),
        other => other?,
    };
    enroll(&profile.db, &req.group_id, &mut client).await;
    if !d.channels.iter().any(|c| c.id == channel) {
        return Err(Failure("not_available"));
    }
    let rows = client
        .private_list(channel)
        .await?
        .iter()
        .map(|c| row(&req.group_id, &d, c))
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({ "conversations": rows }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PreviewReq {
    group_id: String,
    channel_id: String,
    member_ids: Vec<String>,
    bot_ids: Vec<String>,
    #[serde(default)]
    under: Option<String>,
}

async fn read_channel(
    client: &mut Session<'_>,
    channel: Id,
) -> spaces_client::Result<(GroupDirectory, spaces_client::ChannelInfo)> {
    let d = client.group_directory().await?;
    let info = client.channel_info(channel).await?;
    Ok((d, info))
}

/// Readers and bots of a new conversation, checked against the channel.
async fn proposed(
    client: &mut Session<'_>,
    channel: Id,
    with: &[Id],
    bots: &[Id],
) -> Result<(GroupDirectory, Vec<Id>)> {
    // The channel is read on the session that read the directory, so a change
    // between the two is `Stale`. Try once more, then report it.
    let (d, info) = match read_channel(client, channel).await {
        Err(Error::Stale) => read_channel(client, channel).await?,
        other => other?,
    };
    if info.revision != d.settings.revision
        || with.iter().any(|m| !info.member_ids.contains(m))
        || bots.iter().any(|b| !info.bot_ids.contains(b))
    {
        return Err(Failure("not_available"));
    }
    let mut readers = with.to_vec();
    readers.push(d.my_member_id);
    readers.push(owner(&d)?);
    for id in bots {
        let bot = d.bots.iter().find(|b| b.id == *id).ok_or(INVALID)?;
        if bot.inactive {
            return Err(Failure("not_available"));
        }
        readers.push(bot.owner_member_id);
    }
    readers.sort_unstable();
    readers.dedup();
    Ok((d, readers))
}

/// `groups.private.preview`: who would read a new one, before a word of it.
pub(super) async fn preview(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: PreviewReq = object(input)?;
    let channel = fixed::<16>(&req.channel_id)?;
    req.under.as_deref().map(fixed::<16>).transpose()?;
    let (with, bots) = (ids(&req.member_ids)?, ids(&req.bot_ids)?);
    let (mut client, _) = session(&profile.groups, &req.group_id).await?;
    let (d, readers) = proposed(&mut client, channel, &with, &bots).await?;
    audience(&d, 1, d.my_member_id, &readers, &bots)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct OpenReq {
    group_id: String,
    conversation_id: String,
    #[serde(default)]
    after: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct HistoryReq {
    group_id: String,
    conversation_id: String,
    before: String,
}

/// One page of replies, `{conversationId, audienceVersion, excludedThrough, page}`.
fn page(
    db: &Connection,
    scope: &str,
    c: &Conversation,
    opened: &spaces_client::private::Opened,
    before: Option<u64>,
) -> Result<Value> {
    let mut sent = db
        .prepare("SELECT op_id FROM private_ops WHERE scope=? AND message=? AND seq IS NOT NULL")?;
    let mut messages = Vec::new();
    for r in opened
        .replies
        .iter()
        .filter(|r| before.is_none_or(|b| r.seq < b))
    {
        let mut m = json!({"messageId":hex::encode(r.message.id),"sequence":r.seq.to_string(),
            "memberId":hex::encode(r.message.member),"text":r.text});
        if let Some(bot) = r.bot {
            m["botId"] = json!(hex::encode(bot));
        }
        if !r.mentions.is_empty() {
            m["mentions"] = json!(r.mentions.iter().map(hex::encode).collect::<Vec<_>>());
        }
        if let Some(op) = sent
            .query_row(params![scope, r.message.id], |row| row.get::<_, String>(0))
            .optional()?
        {
            m["clientMessageId"] = json!(op);
        }
        messages.push(m);
    }
    if let Some(cap) = before.map(|_| PAGE as usize) {
        let skip = messages.len().saturating_sub(cap);
        messages.drain(..skip);
    }
    // Replies sealed before this device was enrolled (or to other devices
    // only) are never opened here. They come before everything it can read,
    // so they move the page's floor, as an entry after them would: the app
    // shows "earlier messages were sealed before this device could read
    // them", never their words. One after a readable reply cannot happen for
    // a device still enrolled: refuse rather than show a gap.
    let readable_from = opened.replies.first().map(|r| r.seq);
    let mut device_floor = 0;
    for seq in opened
        .unreadable
        .iter()
        .filter(|seq| before.is_none_or(|b| **seq < b))
    {
        if readable_from.is_some_and(|from| *seq > from) {
            return Err(Failure("cannot_check"));
        }
        device_floor = device_floor.max(*seq);
    }
    let floor = hidden(c).max(device_floor);
    let mut out = json!({"groupId":scope,"channelId":hex::encode(c.channel),
        "head":opened.head.to_string(),"messages":messages});
    // Always sent, "0" included: both apps read it as a decimal string.
    out["floor"] = json!(floor.to_string());
    Ok(
        json!({"conversationId":hex::encode(c.id),"audienceVersion":number(c.audience_version)?,
        "excludedThrough":floor.to_string(),"page":out}),
    )
}

/// `groups.private.open`: the newest page, or every reply after `after`.
/// Marks what it returns as read on this device.
pub(super) async fn open(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: OpenReq = object(input)?;
    let id = fixed::<16>(&req.conversation_id)?;
    let after = req.after.as_deref().map(sequence).transpose()?;
    let seal = seal_key(&profile.db, &req.group_id)?;
    let (mut client, d) = session(&profile.groups, &req.group_id).await?;
    enroll(&profile.db, &req.group_id, &mut client).await;
    let c = find(&mut client, &d, id).await?;
    let from = match after {
        Some(seq) if seq > c.head => return Err(INVALID),
        Some(seq) if c.head - seq.max(hidden(&c)) > CONTINUATION => return Err(FULL),
        Some(seq) => seq.max(hidden(&c)),
        None => hidden(&c).max(c.head.saturating_sub(PAGE)),
    };
    // The server marks them read for every device of this member.
    let opened = client.private_open(id, from, &seal).await?;
    if opened.head != c.head {
        // The conversation moved between the two reads: read it again.
        return Err(Failure("stale_revision"));
    }
    let result = page(&profile.db, &req.group_id, &c, &opened, None)?;
    if serde_json::to_vec(&result).map_err(|_| FULL)?.len() + 64 > crate::FRAME {
        return Err(FULL);
    }
    Ok(result)
}

/// `groups.private.history`: the page just before `before`. Read positions
/// are unchanged.
pub(super) async fn history(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: HistoryReq = object(input)?;
    let id = fixed::<16>(&req.conversation_id)?;
    let before = sequence(&req.before)?;
    if before == 0 {
        return Err(INVALID);
    }
    let seal = seal_key(&profile.db, &req.group_id)?;
    let (mut client, d) = session(&profile.groups, &req.group_id).await?;
    let c = find(&mut client, &d, id).await?;
    if before - 1 > c.head {
        return Err(INVALID);
    }
    let from = hidden(&c).max((before - 1).saturating_sub(PAGE));
    // The wire has no upper bound: it reads to the head. Bounded by FRAME below.
    let opened = client.private_open(id, from, &seal).await?;
    let result = page(&profile.db, &req.group_id, &c, &opened, Some(before))?;
    if serde_json::to_vec(&result).map_err(|_| FULL)?.len() + 64 > crate::FRAME {
        return Err(FULL);
    }
    Ok(result)
}

// ——— Changes ———

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct StartReq {
    group_id: String,
    channel_id: String,
    member_ids: Vec<String>,
    bot_ids: Vec<String>,
    client_message_id: String,
    text: String,
    mentions: Vec<String>,
    audience_version: u64,
    #[serde(default)]
    under: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SendReq {
    group_id: String,
    conversation_id: String,
    client_message_id: String,
    text: String,
    mentions: Vec<String>,
    audience_version: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PeopleReq {
    group_id: String,
    conversation_id: String,
    member_ids: Vec<String>,
    bot_ids: Vec<String>,
    op_id: String,
    audience_version: u64,
}

/// One journaled change.
struct Op {
    kind: String,
    input: Value,
    conversation: Id,
    channel: Id,
    message: Option<Id>,
    epoch: Option<u64>,
    signed: Option<Vec<u8>>,
    record: Option<Vec<u8>>,
    seq: Option<u64>,
    done: bool,
}

fn journaled(db: &Connection, scope: &str, op: &str) -> Result<Option<Op>> {
    tables(db)?;
    db.query_row(
        "SELECT kind,input,conversation,channel,message,epoch,signed,record,seq,done
         FROM private_ops WHERE scope=? AND op_id=?",
        params![scope, op],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Id>(2)?,
                r.get::<_, Id>(3)?,
                r.get::<_, Option<Id>>(4)?,
                r.get::<_, Option<i64>>(5)?,
                r.get::<_, Option<Vec<u8>>>(6)?,
                r.get::<_, Option<Vec<u8>>>(7)?,
                r.get::<_, Option<i64>>(8)?,
                r.get::<_, bool>(9)?,
            ))
        },
    )
    .optional()?
    .map(
        |(kind, input, conversation, channel, message, epoch, signed, record, seq, done)| {
            Ok(Op {
                kind,
                input: serde_json::from_str(&input).map_err(|_| STORAGE)?,
                conversation,
                channel,
                message,
                epoch: epoch.map(|n| n as u64),
                signed,
                record,
                seq: seq.map(|n| n as u64),
                done,
            })
        },
    )
    .transpose()
}

/// The same opId with other input is another change.
fn same(op: &Op, kind: &str, input: &Value) -> Result<()> {
    if op.kind != kind || op.input != *input {
        return Err(CONFLICT);
    }
    Ok(())
}

/// The contract's `ConfirmedChange` of a finished change.
fn confirmed(scope: &str, op_id: &str, op: &Op) -> Result<Value> {
    let mut out = json!({"intent":{"kind":op.kind,"input":op.input},
        "conversationId":hex::encode(op.conversation)});
    if op.kind != "people" {
        let (Some(message), Some(seq)) = (op.message, op.seq) else {
            return Err(STORAGE);
        };
        out["receipt"] = json!({"groupId":scope,"channelId":hex::encode(op.channel),
            "clientMessageId":op_id,"messageId":hex::encode(message),"sequence":seq.to_string()});
    }
    Ok(out)
}

/// Name the devices left out of a new key because their seal-key proof
/// failed, so the person can be told who may not be able to read. Which
/// devices a member has is still the server's word (key distribution, a
/// review item).
fn unsealed(mut out: Value, skipped: &[Skipped]) -> Value {
    if !skipped.is_empty() {
        out["unsealedDevices"] = json!(skipped
            .iter()
            .map(|d| json!({"memberId":hex::encode(d.member),
                "devicePublicKey":hex::encode(d.device.as_bytes())}))
            .collect::<Vec<_>>());
    }
    out
}

fn delete_op(db: &Connection, scope: &str, op: &str) -> Result<()> {
    db.execute(
        "DELETE FROM private_ops WHERE scope=? AND op_id=? AND seq IS NULL AND done=0",
        params![scope, op],
    )?;
    // Its asks' slips go with it; a stored op keeps them.
    db.execute(
        "DELETE FROM private_asks WHERE scope=?1 AND op_id=?2
         AND NOT EXISTS(SELECT 1 FROM private_ops WHERE scope=?1 AND op_id=?2)",
        params![scope, op],
    )?;
    Ok(())
}

/// Mark a message stored. In the same write, the bots its journaled input
/// mentioned become pending asks (only when it first becomes stored), so an
/// ask lost after the send is recorded later ([`retry_asks`]).
fn finish_send(db: &Connection, scope: &str, op: &str, seq: u64) -> Result<()> {
    let seq = i64::try_from(seq).map_err(|_| STORAGE)?;
    if db.execute(
        "UPDATE private_ops SET seq=?1, done=1,
            asks = CASE WHEN seq IS NULL
                AND json_array_length(json_extract(input,'$.mentions')) > 0
                THEN json_extract(input,'$.mentions') ELSE asks END
         WHERE scope=?2 AND op_id=?3 AND (seq IS NULL OR seq=?1)",
        params![seq, scope, op],
    )? != 1
    {
        return Err(STORAGE);
    }
    Ok(())
}

fn check_text(text: &str, mentions: &[Id], bots: &[Id]) -> Result<()> {
    if text.trim().is_empty() || mentions.iter().any(|m| bots.binary_search(m).is_err()) {
        return Err(INVALID);
    }
    if text.len() > spaces_core::wire::MESSAGE {
        return Err(FULL);
    }
    Ok(())
}

/// `groups.private.start`
pub(super) async fn start(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: StartReq = object(input)?;
    let raw: Value = serde_json::from_str(input).map_err(|_| INVALID)?;
    let (scope, op_id) = (req.group_id.as_str(), req.client_message_id.as_str());
    if !commands::token(op_id) {
        return Err(INVALID);
    }
    let channel = fixed::<16>(&req.channel_id)?;
    let under = req.under.as_deref().map(fixed::<16>).transpose()?;
    let (with, bots, mentions) = (
        ids(&req.member_ids)?,
        ids(&req.bot_ids)?,
        ids(&req.mentions)?,
    );
    check_text(&req.text, &mentions, &bots)?;
    let seal = seal_key(&profile.db, scope)?;
    if let Some(op) = journaled(&profile.db, scope, op_id)? {
        same(&op, "start", &raw)?;
        if op.seq.is_none() {
            resume_start(profile, scope, op_id, &op, under, &with, &bots).await?;
        }
        let op = journaled(&profile.db, scope, op_id)?.ok_or(STORAGE)?;
        // Its first message's asks, if a lost write missed them (idempotent).
        // Never fails a stored start: a later retry records what is missing.
        let _ = start_asks(profile, scope, op_id, &op, &mentions, false).await;
        return confirmed(scope, op_id, &op);
    }
    // A new conversation starts at epoch 1.
    if req.audience_version != 1 {
        return Err(READERS_CHANGED);
    }
    let (mut client, _) = session(&profile.groups, scope).await?;
    client.private_enroll(&seal).await?;
    let (_, readers) = proposed(&mut client, channel, &with, &bots).await?;
    let conversation = derived(b"mousse private conversation v1", scope, op_id);
    let message = derived(b"mousse private message v1", scope, op_id);
    let spaces_client::private::NewKey {
        key,
        record,
        skipped,
        ..
    } = client
        .private_key(channel, conversation, 1, &readers, &bots, &seal)
        .await?;
    let created = spaces_client::now()?;
    let data = ask_data(
        &profile.db,
        &profile.groups,
        &client,
        scope,
        op_id,
        conversation,
        message,
        &mentions,
    )?;
    let signed = client.private_prepare_with(
        &key,
        conversation,
        1,
        message,
        created,
        &req.text,
        mentions.clone(),
        data.as_deref(),
    )?;
    // Committed before the first transmission; never spans a network await.
    profile.db.execute(
        "INSERT INTO private_ops(scope,op_id,kind,input,conversation,channel,message,epoch,signed,record)
         VALUES(?,?,'start',?,?,?,?,1,?,?)",
        params![scope, op_id, raw.to_string(), conversation, channel, message, signed, record.encode()],
    )?;
    // Checked again at commit: a device removed since sealing gets nothing.
    if !client.private_recipients_current(&record, channel).await? {
        drop(client);
        delete_op(&profile.db, scope, op_id)?;
        return Err(RECIPIENTS);
    }
    let outcome = client
        .private_start(conversation, channel, under, &with, &bots, &signed, &record)
        .await;
    drop(client);
    settle_send(&profile.db, scope, op_id, outcome)?;
    let op = journaled(&profile.db, scope, op_id)?.ok_or(STORAGE)?;
    // A retry with this clientMessageId records them if this fails.
    // Never fails a stored start: a retry records what is missing.
    let _ = start_asks(profile, scope, op_id, &op, &mentions, true).await;
    Ok(unsealed(confirmed(scope, op_id, &op)?, &skipped))
}

/// The asks of a started conversation's first message, once it is stored:
/// the same `record_asks` as a send, for the bots its text mentioned.
async fn start_asks(
    profile: &mut Profile,
    scope: &str,
    op_id: &str,
    op: &Op,
    mentions: &[Id],
    fresh: bool,
) -> Result<()> {
    if mentions.is_empty() || op.seq.is_none() {
        return Ok(());
    }
    let message = op.message.ok_or(STORAGE)?;
    let seal = seal_key(&profile.db, scope)?;
    let (mut client, d) = session(&profile.groups, scope).await?;
    record_asks(
        &mut profile.db,
        &profile.groups,
        seal,
        &mut client,
        &d,
        scope,
        op_id,
        op.conversation,
        message,
        mentions,
        if fresh { asks_at_once() } else { None },
    )
    .await?;
    clear_asks(&profile.db, scope, op_id)
}

/// Nothing is sealed or sent under a key record unless the devices eligible
/// now are exactly those it was sealed to (D8): a device removed since, or
/// one added, refuses with `cannot_check` and no content reaches the old set.
const RECIPIENTS: Failure = Failure("cannot_check");

/// Whether the record of `epoch` is still sealed to exactly the eligible devices.
async fn recipients_hold(
    client: &mut Session<'_>,
    conversation: Id,
    place: Id,
    epoch: u64,
) -> Result<bool> {
    let Some(record) = client.private_epoch_record(conversation, epoch).await? else {
        return Ok(false);
    };
    Ok(client.private_recipients_current(&record, place).await?)
}

/// Record a send's outcome. A refusal stored nothing: forget it, so the same
/// opId is a definitive absence.
fn settle_send(
    db: &Connection,
    scope: &str,
    op_id: &str,
    outcome: spaces_client::Result<u64>,
) -> Result<()> {
    match outcome {
        Ok(seq) => finish_send(db, scope, op_id, seq),
        Err(e @ (Error::Denied | Error::ReadersChanged)) => {
            delete_op(db, scope, op_id)?;
            Err(e.into())
        }
        Err(e) => Err(e.into()),
    }
}

/// Send a journaled start again, byte for byte.
async fn resume_start(
    profile: &mut Profile,
    scope: &str,
    op_id: &str,
    op: &Op,
    under: Option<Id>,
    with: &[Id],
    bots: &[Id],
) -> Result<()> {
    let (Some(signed), Some(record)) = (&op.signed, &op.record) else {
        return Err(STORAGE);
    };
    let record = KeyRecord::decode(record).map_err(|_| STORAGE)?;
    let (mut client, _) = session(&profile.groups, scope).await?;
    // The same bytes go again only to exactly the devices they were sealed to.
    if !client
        .private_recipients_current(&record, op.channel)
        .await?
    {
        return Err(RECIPIENTS);
    }
    let outcome = client
        .private_start(
            op.conversation,
            op.channel,
            under,
            with,
            bots,
            signed,
            &record,
        )
        .await;
    drop(client);
    settle_send(&profile.db, scope, op_id, outcome)
}

/// The key of the conversation's current epoch, making and storing its
/// record when no reader has yet, with any devices left out of a new one.
pub(super) async fn current_key(
    client: &mut Session<'_>,
    c: &Conversation,
    seal: &mousse_net_core::identity::SoftwareKey,
) -> Result<(ConversationKey, Vec<Skipped>)> {
    let mut keys = client
        .private_epoch_keys(c.id, seal)
        .await
        .inspect_err(|e| diag("epoch keys", e))?;
    if let Some(key) = keys.remove(&c.epoch) {
        // Never send under a record sealed to a device that is not exactly
        // the readers' current ones.
        client.private_check_sealed(c.id, c.epoch).await?;
        return Ok((key, Vec::new()));
    }
    let new = client
        .private_key(c.channel, c.id, c.epoch, &c.readers, &c.bots, seal)
        .await
        .inspect_err(|e| diag("new key", e))?;
    match client
        .private_rekey(c.id, &new.record)
        .await
        .inspect_err(|e| diag("rekey", e))
    {
        Ok(()) => Ok((new.key, new.skipped)),
        // Another reader stored this epoch's record first: use theirs.
        Err(Error::Conflict) => client
            .private_epoch_keys(c.id, seal)
            .await?
            .remove(&c.epoch)
            .map(|key| (key, Vec::new()))
            .ok_or(Failure("cannot_check")),
        Err(e) => Err(e.into()),
    }
}

/// `groups.private.send`
pub(super) async fn send(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: SendReq = object(input)?;
    let raw: Value = serde_json::from_str(input).map_err(|_| INVALID)?;
    let (scope, op_id) = (req.group_id.as_str(), req.client_message_id.as_str());
    if !commands::token(op_id) {
        return Err(INVALID);
    }
    let id = fixed::<16>(&req.conversation_id)?;
    let mentions = ids(&req.mentions)?;
    let seal = seal_key(&profile.db, scope)?;
    let prior = journaled(&profile.db, scope, op_id)?;
    let message = derived(b"mousse private message v1", scope, op_id);
    if let Some(op) = &prior {
        same(op, "send", &raw)?;
        if op.seq.is_some() {
            // Sent before; its requests may not have been recorded yet.
            // Never fails the stored send.
            let ask_seal = seal_key(&profile.db, scope);
            if let (Ok(ask_seal), Ok((mut client, d))) =
                (ask_seal, session(&profile.groups, scope).await)
            {
                let recorded = record_asks(
                    &mut profile.db,
                    &profile.groups,
                    ask_seal,
                    &mut client,
                    &d,
                    scope,
                    op_id,
                    id,
                    message,
                    &mentions,
                    None,
                )
                .await;
                if recorded.is_ok() {
                    let _ = clear_asks(&profile.db, scope, op_id);
                }
            }
            return confirmed(scope, op_id, op);
        }
    }
    let (mut client, d) = session(&profile.groups, scope).await?;
    // A journaled send goes again as it was, until the server says it was
    // sealed for readers that have changed.
    let mut pending = prior.and_then(|op| Some((op.epoch?, op.signed?)));
    let mut skipped = Vec::new();
    for _ in 0..ATTEMPTS {
        let fresh = pending.is_none();
        let (epoch, signed) = match pending.take() {
            Some(p) => p,
            None => {
                let c = find(&mut client, &d, id).await?;
                if c.audience_version != req.audience_version {
                    // Others read now than the person saw: nothing is sent.
                    delete_op(&profile.db, scope, op_id)?;
                    return Err(READERS_CHANGED);
                }
                check_text(&req.text, &mentions, &c.bots)?;
                let (key, left_out) = current_key(&mut client, &c, &seal).await?;
                skipped = left_out;
                // Before sealing content: the epoch's record names exactly
                // the devices eligible now.
                if !recipients_hold(&mut client, id, c.channel, c.epoch).await? {
                    return Err(RECIPIENTS);
                }
                let data = ask_data(
                    &profile.db,
                    &profile.groups,
                    &client,
                    scope,
                    op_id,
                    id,
                    message,
                    &mentions,
                )?;
                let signed = client.private_prepare_with(
                    &key,
                    id,
                    c.epoch,
                    message,
                    spaces_client::now()?,
                    &req.text,
                    mentions.clone(),
                    data.as_deref(),
                )?;
                let epoch = i64::try_from(c.epoch).map_err(|_| INVALID)?;
                profile.db.execute(
                    "INSERT INTO private_ops(scope,op_id,kind,input,conversation,channel,message,epoch,signed)
                     VALUES(?,?,'send',?,?,?,?,?,?)
                     ON CONFLICT(scope,op_id) DO UPDATE SET epoch=excluded.epoch, signed=excluded.signed
                     WHERE seq IS NULL",
                    params![scope, op_id, raw.to_string(), id, c.channel, message, epoch, signed],
                )?;
                (c.epoch, signed)
            }
        };
        // Again at commit. A journaled send whose outcome is unknown stays
        // pending; a fresh one is forgotten, as it never left.
        let place = journaled(&profile.db, scope, op_id)?
            .map(|op| op.channel)
            .ok_or(STORAGE)?;
        if !recipients_hold(&mut client, id, place, epoch).await? {
            if journaled(&profile.db, scope, op_id)?.is_some_and(|op| op.seq.is_none()) && fresh {
                delete_op(&profile.db, scope, op_id)?;
            }
            return Err(RECIPIENTS);
        }
        match client.private_send(id, epoch, &signed).await {
            Ok(seq) => {
                finish_send(&profile.db, scope, op_id, seq)?;
                // The message is stored: recording its asks never fails the
                // send. A retry with this clientMessageId records what is missing.
                let ask_seal = seal_key(&profile.db, scope);
                if let Ok(ask_seal) = ask_seal {
                    let recorded = record_asks(
                        &mut profile.db,
                        &profile.groups,
                        ask_seal,
                        &mut client,
                        &d,
                        scope,
                        op_id,
                        id,
                        message,
                        &mentions,
                        asks_at_once(),
                    )
                    .await;
                    // Recorded now, or pending for the next list or watch.
                    if recorded.is_ok() {
                        let _ = clear_asks(&profile.db, scope, op_id);
                    }
                }
                let op = journaled(&profile.db, scope, op_id)?.ok_or(STORAGE)?;
                return Ok(unsealed(confirmed(scope, op_id, &op)?, &skipped));
            }
            // Nothing was stored: reseal for the readers there are now, if
            // they are still those the person saw.
            Err(Error::ReadersChanged) => continue,
            Err(Error::Denied) => {
                delete_op(&profile.db, scope, op_id)?;
                return Err(Error::Denied.into());
            }
            Err(e) => return Err(e.into()),
        }
    }
    Err(Failure("busy"))
}

/// Every ask of this message is recorded (or can no longer be): not pending.
fn clear_asks(db: &Connection, scope: &str, op: &str) -> Result<()> {
    db.execute(
        "UPDATE private_ops SET asks=NULL WHERE scope=? AND op_id=?",
        params![scope, op],
    )?;
    Ok(())
}

/// A stored message whose asks are still pending.
struct PendingAsks {
    op: String,
    conversation: Id,
    message: Id,
    bots: Vec<Id>,
}

fn pending_asks(db: &Connection, scope: &str) -> Result<Vec<PendingAsks>> {
    tables(db)?;
    let mut q = db.prepare(
        "SELECT op_id, conversation, message, asks FROM private_ops
         WHERE scope=? AND asks IS NOT NULL AND seq IS NOT NULL AND message IS NOT NULL",
    )?;
    let rows = q.query_map([scope], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Id>(1)?,
            r.get::<_, Id>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (op, conversation, message, asks) = row?;
        let hexes: Vec<String> = serde_json::from_str(&asks).unwrap_or_default();
        let Ok(bots) = ids(&hexes) else {
            // Unreadable: nothing can be asked from it.
            clear_asks(db, scope, &op)?;
            continue;
        };
        out.push(PendingAsks {
            op,
            conversation,
            message,
            bots,
        });
    }
    Ok(out)
}

/// Of `bots`, those whose slip this send or start kept and sealed into its
/// message (`private_asks`), read before any await.
fn kept_asks(db: &Connection, scope: &str, op: &str, bots: &[Id]) -> Result<Vec<Id>> {
    tables(db)?;
    let mut out = Vec::with_capacity(bots.len());
    for bot in bots {
        let kept: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM private_asks WHERE scope=? AND op_id=? AND bot=?)",
            params![scope, op, bot],
            |r| r.get(0),
        )?;
        if kept {
            out.push(*bot);
        }
    }
    Ok(out)
}

/// Whether a failure means the asks can never be recorded from here: this
/// person or device was removed, or the conversation isn't theirs any more.
pub(super) fn asks_gone(f: Failure) -> bool {
    f == crate::DENIED || f.code() == "not_available"
}

/// Record the asks still pending in `scope` (lost after their send), checked
/// afresh: removed from the Group or the conversation, nothing is recorded
/// and the mark is dropped; a bot no longer in the conversation is skipped.
/// Repeats are harmless (derived request IDs). Never fails its caller.
pub(super) async fn retry_asks(profile: &mut Profile, scope: &str) {
    let _ = try_retry_asks(profile, scope).await;
}

async fn try_retry_asks(profile: &mut Profile, scope: &str) -> Result<()> {
    let rows = pending_asks(&profile.db, scope)?;
    if rows.is_empty() {
        return Ok(());
    }
    let (mut client, d) = match session(&profile.groups, scope).await {
        Ok(opened) => opened,
        Err(f) if asks_gone(f) => {
            for r in &rows {
                clear_asks(&profile.db, scope, &r.op)?;
            }
            return Ok(());
        }
        Err(f) => return Err(f),
    };
    for r in rows {
        // Only the slips sealed into the message itself are recorded, the
        // same signed bytes (`private_asks`); none is made anew here. An ask
        // whose slip isn't kept can't be recorded faithfully: dropped.
        let bots = kept_asks(&profile.db, scope, &r.op, &r.bots)?;
        if bots.is_empty() {
            clear_asks(&profile.db, scope, &r.op)?;
            continue;
        }
        let seal = seal_key(&profile.db, scope)?;
        let recorded = record_asks(
            &mut profile.db,
            &profile.groups,
            seal,
            &mut client,
            &d,
            scope,
            &r.op,
            r.conversation,
            r.message,
            &bots,
            None,
        )
        .await;
        match recorded {
            Ok(()) => clear_asks(&profile.db, scope, &r.op)?,
            Err(f) if asks_gone(f) => clear_asks(&profile.db, scope, &r.op)?,
            // Not reachable now: still pending for the next list or watch.
            Err(_) => {}
        }
    }
    Ok(())
}

/// Tests only (debug builds): how many asks a send or start records at once
/// before it fails as if the connection was lost.
fn asks_at_once() -> Option<usize> {
    if !cfg!(debug_assertions) {
        return None;
    }
    std::env::var("MOUSSE_SPACES_TEST_ASKS_AT_ONCE")
        .ok()?
        .parse()
        .ok()
}

/// The request a mention of `bot` in this send makes: the same on every
/// device and every retry of this clientMessageId.
pub(super) fn request_id(scope: &str, op_id: &str, bot: &Id) -> Id {
    derived(
        b"mousse request v1",
        scope,
        &format!("{op_id}:{}", hex::encode(bot)),
    )
}

/// The signed slip of this op's ask of `bot`: made once and kept, so every
/// resend seals, and every record keeps, the same signed bytes.
#[allow(clippy::too_many_arguments)]
fn ask_slip(
    db: &Connection,
    binding: &crate::profile::Binding,
    scope: &str,
    op_id: &str,
    conversation: Id,
    message: Id,
    me: Id,
    bot: &Id,
) -> Result<Vec<u8>> {
    tables(db)?;
    let kept = |db: &Connection| -> Result<Option<Vec<u8>>> {
        Ok(db
            .query_row(
                "SELECT slip FROM private_asks WHERE scope=? AND op_id=? AND bot=?",
                params![scope, op_id, bot],
                |r| r.get(0),
            )
            .optional()?)
    };
    if let Some(slip) = kept(db)? {
        return Ok(slip);
    }
    let slip = spaces_core::wire::requests::Slip {
        group: binding.group,
        request: request_id(scope, op_id, bot),
        asker: me,
        bot: *bot,
        place: conversation,
        question: message,
        at: spaces_client::now()?,
    }
    .signed_with(binding)
    .map_err(|_| Failure("cannot_check"))?;
    // Another call may have kept one first: that one stands.
    db.execute(
        "INSERT OR IGNORE INTO private_asks(scope,op_id,bot,slip) VALUES(?,?,?,?)",
        params![scope, op_id, bot, slip],
    )?;
    kept(db)?.ok_or(STORAGE)
}

/// The structured data a message mentioning bots carries: the signed slip
/// of each ask (`asks.rs`), sealed with the words to the same readers.
/// None without mentions, or where the server keeps no owner stream (no
/// request is recorded there).
#[allow(clippy::too_many_arguments)]
fn ask_data(
    db: &Connection,
    groups: &[crate::profile::Binding],
    client: &Session<'_>,
    scope: &str,
    op_id: &str,
    conversation: Id,
    message: Id,
    mentions: &[Id],
) -> Result<Option<Vec<u8>>> {
    if mentions.is_empty() || !client.supports_owner_stream() {
        return Ok(None);
    }
    let binding = groups
        .iter()
        .find(|g| g.handle == scope)
        .ok_or(crate::DENIED)?;
    let me = client.member();
    let slips = mentions
        .iter()
        .map(|bot| ask_slip(db, binding, scope, op_id, conversation, message, me, bot))
        .collect::<Result<Vec<_>>>()?;
    Ok(Some(super::asks::encode(&slips)))
}

/// Each bot this send mentioned is asked: a slip signed by this device
/// (asker, bot, the conversation, the message) is recorded, waiting, in this
/// member's own requests stream (`requests::record_asked`), once. A Group
/// whose server keeps no owner stream records nothing.
#[allow(clippy::too_many_arguments)]
async fn record_asks(
    db: &mut Connection,
    groups: &[crate::profile::Binding],
    seal: mousse_net_core::identity::SoftwareKey,
    client: &mut Session<'_>,
    d: &GroupDirectory,
    scope: &str,
    op_id: &str,
    conversation: Id,
    message: Id,
    mentions: &[Id],
    at_once: Option<usize>,
) -> Result<()> {
    use super::requests::{Actor, Plain, RequestRecord, StateKind, Status, Stored};
    if mentions.is_empty() || !client.supports_owner_stream() {
        return Ok(());
    }
    let binding = groups
        .iter()
        .find(|g| g.handle == scope)
        .ok_or(crate::DENIED)?;
    let c = find(client, d, conversation).await?;
    let me = client.member();
    let general = d
        .channels
        .iter()
        .find(|ch| ch.is_general)
        .map(|ch| ch.id)
        .ok_or(Failure("cannot_check"))?;
    let readers: Vec<String> = c.readers.iter().map(hex::encode).collect();
    let mut asks = Vec::with_capacity(mentions.len());
    // Only bots still in the conversation are asked.
    for bot in mentions.iter().filter(|b| c.bots.contains(b)) {
        let request = request_id(scope, op_id, bot);
        // The slip sealed into the message, the same signed bytes.
        let slip = ask_slip(db, binding, scope, op_id, conversation, message, me, bot)?;
        asks.push(Stored {
            record: RequestRecord {
                group_id: scope.to_owned(),
                channel_id: hex::encode(c.channel),
                conversation_id: Some(hex::encode(conversation)),
                request_id: hex::encode(request),
                version: 1,
                message_id: hex::encode(message),
                bot_id: hex::encode(bot),
                asker: Actor {
                    member_id: hex::encode(me),
                    stay: hex::encode(me),
                },
                answer_readers: readers.clone(),
                status: Status::Plain(Plain {
                    state: StateKind::Waiting,
                }),
            },
            step: None,
            slip: Some(hex::encode(slip)),
            steps: Vec::new(),
        });
    }
    let authority = super::authority::Authority::of_session(client).await;
    let mut io =
        super::owner_stream::OwnerIo::new(client, scope.to_owned(), seal, general, authority);
    for (n, stored) in asks.into_iter().enumerate() {
        if at_once.is_some_and(|limit| n >= limit) {
            return Err(UNAVAILABLE_ASKS);
        }
        super::requests::record_asked(&mut io, scope, stored).await?;
    }
    Ok(())
}

/// What a lost recording looks like to its caller: retried later.
const UNAVAILABLE_ASKS: Failure = Failure("unavailable");

/// `groups.private.people`: the chosen people become exactly `memberIds`.
/// The asker, the starter, the Group owner and the bots' owners always read.
/// Bots cannot change yet.
pub(super) async fn people(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: PeopleReq = object(input)?;
    let raw: Value = serde_json::from_str(input).map_err(|_| INVALID)?;
    let (scope, op_id) = (req.group_id.as_str(), req.op_id.as_str());
    if !commands::token(op_id) {
        return Err(INVALID);
    }
    let id = fixed::<16>(&req.conversation_id)?;
    let (chosen, bots) = (ids(&req.member_ids)?, ids(&req.bot_ids)?);
    let seal = seal_key(&profile.db, scope)?;
    let prior = journaled(&profile.db, scope, op_id)?;
    if let Some(op) = &prior {
        same(op, "people", &raw)?;
        if op.done {
            return confirmed(scope, op_id, op);
        }
    }
    let (mut client, d) = session(&profile.groups, scope)
        .await
        .inspect_err(|e| diag("session", e))?;
    let c = find(&mut client, &d, id)
        .await
        .inspect_err(|e| diag("find", e))?;
    if bots != c.bots {
        return Err(UNSUPPORTED);
    }
    // A change already begun goes on from where it is, whatever the epoch.
    if prior.is_none() {
        if c.audience_version != req.audience_version {
            return Err(READERS_CHANGED);
        }
        profile.db.execute(
            "INSERT INTO private_ops(scope,op_id,kind,input,conversation,channel) VALUES(?,?,'people',?,?,?)",
            params![scope, op_id, raw.to_string(), id, c.channel],
        )?;
    }
    let mut fixed_readers = vec![d.my_member_id, c.starter, owner(&d)?];
    for bot in &c.bots {
        let b = d.bots.iter().find(|x| x.id == *bot).ok_or(INVALID)?;
        fixed_readers.push(b.owner_member_id);
    }
    let mut changed = false;
    for member in chosen
        .iter()
        .filter(|m| c.readers.binary_search(m).is_err())
    {
        client
            .private_add(id, *member)
            .await
            .inspect_err(|e| diag("add", e))?;
        changed = true;
    }
    for member in c
        .readers
        .iter()
        .filter(|m| chosen.binary_search(m).is_err() && !fixed_readers.contains(m))
    {
        client
            .private_remove(id, *member)
            .await
            .inspect_err(|e| diag("remove", e))?;
        changed = true;
    }
    let mut skipped = Vec::new();
    if changed || prior.is_some() {
        // The new epoch needs a key that only the readers now can open.
        let now = find(&mut client, &d, id)
            .await
            .inspect_err(|e| diag("find after the change", e))?;
        skipped = current_key(&mut client, &now, &seal).await?.1;
    }
    drop(client);
    profile.db.execute(
        "UPDATE private_ops SET done=1 WHERE scope=? AND op_id=?",
        params![scope, op_id],
    )?;
    let op = journaled(&profile.db, scope, op_id)?.ok_or(STORAGE)?;
    Ok(unsealed(confirmed(scope, op_id, &op)?, &skipped))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct StatusReq {
    group_id: String,
    op_id: String,
}

/// `groups.private.status`: the `ConfirmedChange` of an opId, or `null` only
/// when nothing was ever stored under it. A send whose outcome is unknown is
/// sent again byte for byte, which the server answers with the same receipt.
pub(super) async fn status(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: StatusReq = object(input)?;
    let (scope, op_id) = (req.group_id.as_str(), req.op_id.as_str());
    if !commands::token(op_id) {
        return Err(INVALID);
    }
    let Some(op) = journaled(&profile.db, scope, op_id)? else {
        return Ok(Value::Null);
    };
    if op.done {
        return confirmed(scope, op_id, &op);
    }
    match op.kind.as_str() {
        "start" => {
            let input = op.input.to_string();
            let req: StartReq = object(&input).map_err(|_| STORAGE)?;
            let under = req.under.as_deref().map(fixed::<16>).transpose()?;
            let (with, bots) = (ids(&req.member_ids)?, ids(&req.bot_ids)?);
            match resume_start(profile, scope, op_id, &op, under, &with, &bots).await {
                Err(f) if f == READERS_CHANGED || f == crate::DENIED => return Ok(Value::Null),
                other => other?,
            }
        }
        "send" => {
            let (Some(epoch), Some(signed)) = (op.epoch, &op.signed) else {
                return Err(STORAGE);
            };
            let (mut client, _) = session(&profile.groups, scope).await?;
            // Sent again only to exactly the devices it was sealed to; else
            // its outcome stays unknown, never "absent".
            if !recipients_hold(&mut client, op.conversation, op.channel, epoch).await? {
                return Err(RECIPIENTS);
            }
            let outcome = client.private_send(op.conversation, epoch, signed).await;
            drop(client);
            match settle_send(&profile.db, scope, op_id, outcome) {
                Err(f) if f == READERS_CHANGED || f == crate::DENIED => return Ok(Value::Null),
                other => other?,
            }
        }
        // A change of people still under way is not finished yet.
        _ => return Err(Failure("unavailable")),
    }
    let op = journaled(&profile.db, scope, op_id)?.ok_or(STORAGE)?;
    confirmed(scope, op_id, &op)
}

#[cfg(test)]
mod tests {
    use super::*;
    use spaces_client::{private::Replier, Bot, GroupInfo, Member};

    fn directory() -> GroupDirectory {
        let member = |n: u8, role: &str| Member {
            id: [n; 16],
            name: format!("m{n}"),
            role: role.into(),
            picture: None,
        };
        GroupDirectory {
            group_id: [9; 16],
            my_member_id: [2; 16],
            role: "member".into(),
            settings: GroupInfo {
                name: "Atlas".into(),
                revision: 3,
                retention_days: 0,
                members_can_add_channels: true,
                members_can_invite: false,
            },
            channels: vec![],
            members: vec![
                member(1, "owner"),
                member(2, "member"),
                member(3, "member"),
                member(4, "member"),
            ],
            bots: vec![Bot {
                id: [20; 16],
                name: "b20".into(),
                owner_member_id: [4; 16],
                online: true,
                look: None,
                inactive: false,
                personal: false,
            }],
        }
    }

    fn whys(v: &Value) -> Vec<(String, String)> {
        v["readers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["name"].as_str().unwrap().into(),
                    r["why"].as_str().unwrap().into(),
                )
            })
            .collect()
    }

    #[test]
    fn audience_gives_the_first_reason_that_holds() {
        let d = directory();
        let readers = [[1; 16], [2; 16], [3; 16], [4; 16]];
        let v = audience(&d, 7, [3; 16], &readers, &[[20; 16]]).unwrap();
        assert_eq!(v["version"], 7);
        assert_eq!(v["everyone"], false);
        assert_eq!(v["laterReadEarlier"], false);
        assert_eq!(
            whys(&v),
            vec![
                ("m1".into(), "group_owner".into()),
                ("m2".into(), "you".into()),
                ("m3".into(), "started".into()),
                ("m4".into(), "bot_owner".into()),
            ]
        );
        assert_eq!(v["readers"][3]["botId"], hex::encode([20u8; 16]));
        assert_eq!(
            v["bots"],
            json!([{"botId":hex::encode([20u8;16]),"name":"b20"}])
        );
    }

    #[test]
    fn audience_without_the_asker_or_owner_or_with_strangers_is_refused() {
        let d = directory();
        assert_eq!(audience(&d, 1, [2; 16], &[[2; 16]], &[]), Err(INVALID));
        assert_eq!(audience(&d, 1, [2; 16], &[[1; 16]], &[]), Err(INVALID));
        assert_eq!(
            audience(&d, 1, [2; 16], &[[1; 16], [2; 16], [8; 16]], &[]),
            Err(INVALID)
        );
        assert_eq!(
            audience(&d, SAFE + 1, [2; 16], &[[1; 16], [2; 16]], &[]),
            Err(INVALID)
        );
    }

    fn conversation(head: u64, reads_from: u64) -> Conversation {
        purged(head, reads_from, 0)
    }

    fn purged(head: u64, reads_from: u64, floor: u64) -> Conversation {
        let count = head.saturating_sub(floor.max(reads_from - 1));
        Conversation {
            id: [5; 16],
            channel: [6; 16],
            under: Some([7; 16]),
            starter: [2; 16],
            head,
            count,
            unread: count.min(2),
            last: (count > 0).then_some([4; 16]),
            floor,
            repliers: vec![
                Replier {
                    member: [2; 16],
                    bot: None,
                },
                Replier {
                    member: [4; 16],
                    bot: Some([20; 16]),
                },
            ],
            reads_from,
            readers: vec![[1; 16], [2; 16], [4; 16]],
            bots: vec![[20; 16]],
            epoch: 2,
            audience_version: 5,
        }
    }

    #[test]
    fn a_row_carries_the_server_summary_and_says_where_a_late_reader_starts() {
        let d = directory();
        let v = row("g", &d, &conversation(9, 4)).unwrap();
        assert_eq!(v["head"], "9");
        assert_eq!(v["count"], 6);
        assert_eq!(v["unread"], 2);
        assert_eq!(v["audience"]["version"], 5);
        assert_eq!(v["floor"], "3");
        assert_eq!(v["readsFrom"], json!({"reason":"added","at":"4"}));
        assert_eq!(v["under"], hex::encode([7u8; 16]));
        assert_eq!(
            v["repliers"],
            json!([{"memberId":hex::encode([2u8;16])},
                {"memberId":hex::encode([4u8;16]),"botId":hex::encode([20u8;16])}])
        );
        assert_eq!(
            v["last"],
            json!({"memberId":hex::encode([4u8;16]),"botId":hex::encode([20u8;16])})
        );
        let v = row("g", &d, &conversation(9, 1)).unwrap();
        assert_eq!(v["floor"], "0");
        assert!(v.get("readsFrom").is_none());
        // Started from the message box: no `under`.
        let mut c = conversation(9, 1);
        c.under = None;
        assert!(row("g", &d, &c).unwrap().get("under").is_none());
    }

    #[test]
    fn last_is_said_only_without_doubt() {
        let mut c = conversation(9, 1);
        c.repliers.push(Replier {
            member: [4; 16],
            bot: None,
        });
        // Member 4 wrote both in person and through bot 20.
        assert_eq!(last(&c), None);
        c.last = Some([2; 16]);
        assert_eq!(last(&c), Some(json!({"memberId":hex::encode([2u8;16])})));
        c.last = None;
        assert_eq!(last(&c), None);
    }

    #[test]
    fn a_row_and_a_page_exclude_through_the_later_of_retention_and_the_join() {
        let db = Connection::open_in_memory().unwrap();
        tables(&db).unwrap();
        let c = purged(9, 4, 6);
        let v = row("g", &directory(), &c).unwrap();
        assert_eq!(v["count"], 3);
        assert_eq!(v["floor"], "6");
        assert_eq!(v["readsFrom"], json!({"reason":"added","at":"4"}));
        let opened = spaces_client::private::Opened {
            head: 9,
            floor: 6,
            replies: vec![],
            readers: Default::default(),
            unreadable: vec![],
        };
        let p = page(&db, "g", &c, &opened, None).unwrap();
        assert_eq!(p["excludedThrough"], "6");
        assert_eq!(p["page"]["floor"], "6");
        assert_eq!(p["audienceVersion"], 5);
        // Purged alone: a floor, but nobody joined late.
        let v = row("g", &directory(), &purged(9, 1, 2)).unwrap();
        assert_eq!(v["floor"], "2");
        assert!(v.get("readsFrom").is_none());
    }

    #[test]
    fn devices_whose_proof_failed_are_named_and_none_means_no_field() {
        let device = mousse_net_core::identity::SoftwareKey::from_secret_bytes(&[1; 32])
            .unwrap()
            .public_key();
        let out = unsealed(json!({"conversationId":"c"}), &[]);
        assert!(out.get("unsealedDevices").is_none());
        let out = unsealed(
            json!({"conversationId":"c"}),
            &[Skipped {
                member: [4; 16],
                device,
            }],
        );
        assert_eq!(
            out["unsealedDevices"],
            json!([{"memberId":hex::encode([4u8;16]),
                "devicePublicKey":hex::encode(device.as_bytes())}])
        );
    }

    #[test]
    fn a_refused_proof_is_remembered_only_until_the_next_watch_event() {
        let h = "h-proof";
        let mut w = Verified::new(h, true);
        assert!(!refused(h));
        proven(h, true);
        // Success is never remembered.
        assert!(!refused(h));
        w.features.borrow_and_update();
        proven(h, false);
        assert!(refused(h));
        // A flip tells the Group's watches.
        assert!(w.features.has_changed().unwrap());
        w.features.borrow_and_update();
        proven(h, false);
        assert!(!w.features.has_changed().unwrap());
        // The next watch event lets the proof run again.
        revoke(h);
        assert!(!refused(h));
        proven(h, false);
        let w2 = Verified::new(h, true);
        assert!(!refused(h));
        drop((w, w2));
    }

    #[test]
    fn a_refusal_at_subscribe_drops_lost_asks_but_an_outage_keeps_them() {
        // `groups::refused` clears pending asks only for a refusal for good.
        assert!(asks_gone(Error::Denied.into()));
        assert!(asks_gone(Failure("not_available")));
        for e in [Error::Transport, Error::Busy, Error::StorageUnavailable] {
            assert!(!asks_gone(e.into()));
        }
    }

    #[test]
    fn leaving_forgets_the_old_membership_and_revokes_its_authority() {
        let db = Connection::open_in_memory().unwrap();
        tables(&db).unwrap();
        db.execute_batch(
            "CREATE TABLE private_drafts(scope TEXT, op_id TEXT);
             INSERT INTO private_seal_keys VALUES('left', zeroblob(32)), ('kept', zeroblob(32));
             INSERT INTO private_ops(scope,op_id,kind,input,conversation,channel)
               VALUES('left','o','send','{}',x'00',x'00'), ('kept','o','send','{}',x'00',x'00');
             INSERT INTO private_drafts VALUES('left','d'), ('kept','d');
             INSERT INTO private_asks VALUES
               ('left','o',zeroblob(16),x'01'), ('kept','o',zeroblob(16),x'01');
             CREATE TABLE group_asks_received(scope TEXT, request BLOB);
             INSERT INTO group_asks_received VALUES('left',x'00'), ('kept',x'00');",
        )
        .unwrap();
        let w = Verified::new("left", true);
        assert!(verified("left"));
        forget(&db, "left").unwrap();
        for table in [
            "private_seal_keys",
            "private_ops",
            "private_drafts",
            "private_asks",
            "group_asks_received",
        ] {
            let count = |scope: &str| -> i64 {
                db.query_row(
                    &format!("SELECT count(*) FROM {table} WHERE scope=?"),
                    [scope],
                    |r| r.get(0),
                )
                .unwrap()
            };
            assert_eq!((count("left"), count("kept")), (0, 1), "{table}");
        }
        // Private is not offered again until a fresh offer.
        assert!(!verified("left"));
        drop(w);
        // A profile that never kept anything private forgets without error.
        forget(&Connection::open_in_memory().unwrap(), "never").unwrap();
    }

    #[test]
    fn watch_loss_hides_live_private_data_but_is_never_taken_for_an_outage() {
        let h = "h-loss";
        let w = Verified::new(h, true);
        assert!(verified(h));
        // What a watch does when it ends with an error: revoke, then let go.
        revoke(h);
        drop(w);
        // Live private data is hidden at once: no session is offered.
        assert!(!verified(h));
        // Nothing records the loss as a refused or unavailable proof: the
        // next verified watch proves availability afresh.
        assert!(!refused(h));
        let again = Verified::new(h, true);
        assert!(verified(h) && !refused(h));
        drop(again);
    }

    #[test]
    fn private_is_offered_only_while_a_verified_watch_runs() {
        let h = "h-test";
        assert!(!verified(h));
        let a = Verified::new(h, true);
        let b = Verified::new(h, true);
        assert!(verified(h));
        drop(a);
        assert!(verified(h));
        drop(b);
        assert!(!verified(h));
    }

    #[test]
    fn a_revocation_refuses_until_a_fresh_offer_and_tells_every_watch() {
        let h = "h-revoke";
        let mut w = Verified::new(h, true);
        w.revoked.borrow_and_update();
        revoke(h);
        assert!(!verified(h));
        assert!(w.revoked.has_changed().unwrap());
        // A fresh echo with the watch still live renews.
        assert_eq!(offered(h, true, true), Ok(()));
        // The server no longer echoes private-v0: lost, and told once.
        w.revoked.borrow_and_update();
        assert_eq!(offered(h, false, true), Err(UNSUPPORTED));
        assert!(w.revoked.has_changed().unwrap());
        w.revoked.borrow_and_update();
        assert_eq!(offered(h, false, true), Err(UNSUPPORTED));
        assert!(!w.revoked.has_changed().unwrap());
        // An owner change fences, whatever the echo.
        assert_eq!(offered(h, true, true), Ok(()));
        assert_eq!(offered(h, true, false), Err(OWNER_CHANGED));
        assert!(!verified(h));
        drop(w);
        // No live watch: a fresh echo alone does not verify.
        assert_eq!(offered(h, true, true), Err(UNSUPPORTED));
    }

    #[test]
    fn a_watch_begun_before_the_genesis_verifies_once_the_owner_is_proven() {
        let h = "h-early";
        // The watch began while the server held no genesis: live, unverified.
        let w = Verified::new(h, false);
        assert!(!verified(h));
        // Still no genesis (the owner counts as changed): nothing is granted.
        assert_eq!(offered(h, true, false), Err(OWNER_CHANGED));
        assert!(!verified(h));
        // No longer echoed: nothing either.
        assert_eq!(offered(h, false, true), Err(UNSUPPORTED));
        assert!(!verified(h));
        // The genesis is stored and the owner proven unchanged: verified.
        assert_eq!(proven_offer(h), (&METHODS[..], Some(true)));
        assert!(verified(h));
        // A later unproven watch takes nothing from it.
        let later = Verified::new(h, false);
        assert!(verified(h));
        drop(later);
        drop(w);
        assert!(!verified(h));
    }

    #[test]
    fn private_is_never_reported_without_its_methods() {
        let h = "h-unwatched";
        // Proven, but no live watch: neither the methods nor `private: true`.
        assert_eq!(proven_offer(h), (&[][..], None));
        assert!(!verified(h));
        let w = Verified::new(h, true);
        assert_eq!(proven_offer(h), (&METHODS[..], Some(true)));
        drop(w);
        assert_eq!(proven_offer(h), (&[][..], None));
    }

    #[test]
    fn the_same_op_id_with_other_input_conflicts_and_refusals_forget_it() {
        let db = Connection::open_in_memory().unwrap();
        tables(&db).unwrap();
        let input = json!({"groupId":"g","conversationId":"c","clientMessageId":"op1"});
        db.execute(
            "INSERT INTO private_ops(scope,op_id,kind,input,conversation,channel,message,epoch,signed)
             VALUES('g','op1','send',?,?,?,?,2,x'01')",
            params![input.to_string(), [5u8; 16], [6u8; 16], [8u8; 16]],
        )
        .unwrap();
        let op = journaled(&db, "g", "op1").unwrap().unwrap();
        assert_eq!(same(&op, "send", &input), Ok(()));
        let mut other = input.clone();
        other["text"] = json!("else");
        assert_eq!(same(&op, "send", &other), Err(CONFLICT));
        assert_eq!(same(&op, "start", &input), Err(CONFLICT));
        // Unfinished: no receipt to give.
        assert_eq!(confirmed("g", "op1", &op), Err(STORAGE));
        assert_eq!(
            settle_send(&db, "g", "op1", Err(Error::ReadersChanged)),
            Err(READERS_CHANGED)
        );
        assert!(journaled(&db, "g", "op1").unwrap().is_none());
    }

    #[test]
    fn a_stored_send_marks_its_asks_pending_in_the_same_write() {
        let db = Connection::open_in_memory().unwrap();
        tables(&db).unwrap();
        let bot = |n: u8| hex::encode([n; 16]);
        let insert = |op: &str, mentions: Value| {
            let input = json!({"groupId":"g","conversationId":"c","clientMessageId":op,
                "mentions":mentions});
            db.execute(
                "INSERT INTO private_ops(scope,op_id,kind,input,conversation,channel,message,epoch,signed)
                 VALUES('g',?,'send',?,?,?,?,2,x'01')",
                params![op, input.to_string(), [5u8; 16], [6u8; 16], [8u8; 16]],
            )
            .unwrap();
        };
        insert("asks", json!([bot(1), bot(2)]));
        insert("plain", json!([]));
        // Not stored yet: nothing pending.
        assert!(pending_asks(&db, "g").unwrap().is_empty());
        settle_send(&db, "g", "asks", Ok(3)).unwrap();
        settle_send(&db, "g", "plain", Ok(4)).unwrap();
        let pending = pending_asks(&db, "g").unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].op, "asks");
        assert_eq!(pending[0].bots, vec![[1; 16], [2; 16]]);
        assert_eq!(
            (pending[0].conversation, pending[0].message),
            ([5; 16], [8; 16])
        );
        // Recorded: cleared, and the same stored send again doesn't revive it.
        clear_asks(&db, "g", "asks").unwrap();
        finish_send(&db, "g", "asks", 3).unwrap();
        assert!(pending_asks(&db, "g").unwrap().is_empty());
        // Another Group's pending asks are its own.
        assert!(pending_asks(&db, "other").unwrap().is_empty());
    }

    #[test]
    fn a_pending_ask_is_retried_only_with_the_slip_its_message_carries() {
        let db = Connection::open_in_memory().unwrap();
        tables(&db).unwrap();
        db.execute(
            "INSERT INTO private_asks(scope,op_id,bot,slip) VALUES('g','op',?,x'0102')",
            params![[1u8; 16]],
        )
        .unwrap();
        // Bot 1's slip was sealed into the message; bot 2's never was.
        assert_eq!(
            kept_asks(&db, "g", "op", &[[1; 16], [2; 16]]).unwrap(),
            vec![[1; 16]]
        );
        // Another send, another Group: nothing kept.
        assert!(kept_asks(&db, "g", "other", &[[1; 16]]).unwrap().is_empty());
        assert!(kept_asks(&db, "h", "op", &[[1; 16]]).unwrap().is_empty());
    }

    #[test]
    fn an_old_journal_gains_the_pending_asks_column() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE private_ops (scope TEXT NOT NULL, op_id TEXT NOT NULL, kind TEXT NOT NULL,
                input TEXT NOT NULL, conversation BLOB NOT NULL, channel BLOB NOT NULL,
                message BLOB, epoch INTEGER, signed BLOB, record BLOB, seq INTEGER,
                done INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(scope, op_id)) STRICT;",
        )
        .unwrap();
        tables(&db).unwrap();
        tables(&db).unwrap();
        assert!(pending_asks(&db, "g").unwrap().is_empty());
    }

    #[test]
    fn a_finished_send_answers_with_its_receipt_again() {
        let db = Connection::open_in_memory().unwrap();
        tables(&db).unwrap();
        let input = json!({"groupId":"g","conversationId":"c","clientMessageId":"op2"});
        db.execute(
            "INSERT INTO private_ops(scope,op_id,kind,input,conversation,channel,message,epoch,signed)
             VALUES('g','op2','send',?,?,?,?,2,x'01')",
            params![input.to_string(), [5u8; 16], [6u8; 16], [8u8; 16]],
        )
        .unwrap();
        settle_send(&db, "g", "op2", Ok(11)).unwrap();
        // The same sequence again is fine; another is not.
        finish_send(&db, "g", "op2", 11).unwrap();
        assert_eq!(finish_send(&db, "g", "op2", 12), Err(STORAGE));
        let op = journaled(&db, "g", "op2").unwrap().unwrap();
        assert_eq!(
            confirmed("g", "op2", &op).unwrap(),
            json!({"intent":{"kind":"send","input":input},"conversationId":hex::encode([5u8;16]),
                "receipt":{"groupId":"g","channelId":hex::encode([6u8;16]),"clientMessageId":"op2",
                "messageId":hex::encode([8u8;16]),"sequence":"11"}})
        );
        // A refusal never forgets a finished send.
        delete_op(&db, "g", "op2").unwrap();
        assert!(journaled(&db, "g", "op2").unwrap().is_some());
    }

    #[test]
    fn sequences_are_canonical_decimal() {
        assert_eq!(sequence("0"), Ok(0));
        assert_eq!(sequence("42"), Ok(42));
        assert_eq!(sequence("042"), Err(INVALID));
        assert_eq!(sequence("-1"), Err(INVALID));
        assert_eq!(sequence("9223372036854775808"), Err(INVALID));
    }
}
