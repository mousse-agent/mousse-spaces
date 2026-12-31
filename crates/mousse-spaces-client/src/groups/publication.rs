//! The sealed transport for structured ability publications: desktop
//! `src/mms/groups/abilities/publication.ts` (`AbilityTransport`). Desktop
//! only (hello version 2), self-hosted or Plus-hosted Groups, never on the phone.
//!
//! - `groups.owner.publication.lookup {groupId, opId}` → `{opId, commitment}`
//!   | `"absent"` | `"unknown"`.
//! - `groups.owner.publication.commit {opId, commitment, fence, message,
//!   legacyOpId?}` → `{opId, commitment}` | `"stale"`.
//!
//! Nothing here touches a public Group log. A publication is one sealed
//! private reply whose structured payload is the canonical envelope
//! `{bots, commitment, epoch, fence, message, opId, owner, readers, v}`, readable
//! only by the readers of the conversation it is sealed to. The envelope
//! binds the exact readers and epoch it was sealed to, and a receipt counts
//! only while they are those of the verified key record it was sealed under
//! and the conversation's readers now. Its message ID is derived from the
//! Group and the opId alone, and the opId from `(group, requestId, step,
//! kind)`, so the store's unique message ID admits at most one publication
//! per step and kind across all of this person's devices. A second device's
//! attempt is refused as a conflict and resolved by opening the one that
//! is there and comparing its commitment.
//!
//! `"absent"` is said only when the server, under verified authority, says
//! no message carries the derived ID for this reader; anything that cannot
//! be checked is `"unknown"`, never a guess.
//!
//! The commitment is recomputed here exactly as desktop `inputs.ts`
//! `digest({fence, message})`: SHA-256, lowercase hex, of `stableStringify`
//! (`src/mms/run/json.ts`), reproduced in [`stable`]: object keys sorted by
//! UTF-16 code units, no whitespace, strings escaped as `JSON.stringify`
//! does, numbers formatted as JavaScript's `Number.prototype.toString`.

use super::{fixed, object, Profile};
use crate::{Failure, Result, DENIED, INVALID};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spaces_client::Error;
use spaces_core::Id;

const UNKNOWN: &str = "unknown";
const ABSENT: &str = "absent";
const STALE: &str = "stale";
const CONFLICT: Failure = Failure("id_conflict");
const NOT_AVAILABLE: Failure = Failure("not_available");
/// Version of the sealed envelope.
const ENVELOPE: u64 = 1;

// ——— Canonical encoding (desktop `stableStringify`) and digest ———

/// `JSON.stringify` of a string.
fn string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// JavaScript's `Number.prototype.toString` for a finite double.
fn number(n: &serde_json::Number, out: &mut String) -> Result<()> {
    if let Some(i) = n.as_i64() {
        // Beyond 2^53 a JavaScript reader already holds another number.
        if i.unsigned_abs() > (1 << 53) {
            return Err(INVALID);
        }
        out.push_str(&i.to_string());
        return Ok(());
    }
    if n.as_u64().is_some() {
        return Err(INVALID);
    }
    let f = n.as_f64().filter(|f| f.is_finite()).ok_or(INVALID)?;
    if f == 0.0 {
        out.push('0');
        return Ok(());
    }
    // Shortest round-trip digits and exponent, as `d.ddde±x`.
    let sci = format!("{:e}", f.abs());
    let (mantissa, exp) = sci.split_once('e').ok_or(INVALID)?;
    let exp: i64 = exp.parse().map_err(|_| INVALID)?;
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let k = digits.len() as i64;
    let n = exp + 1;
    if f < 0.0 {
        out.push('-');
    }
    if k <= n && n <= 21 {
        out.push_str(&digits);
        out.extend(std::iter::repeat_n('0', (n - k) as usize));
    } else if 0 < n && n <= 21 {
        out.push_str(&digits[..n as usize]);
        out.push('.');
        out.push_str(&digits[n as usize..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        out.extend(std::iter::repeat_n('0', (-n) as usize));
        out.push_str(&digits);
    } else {
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if n > 0 { '+' } else { '-' });
        out.push_str(&(n - 1).abs().to_string());
    }
    Ok(())
}

/// Desktop `stableStringify` of a JSON value.
pub(super) fn stable(v: &Value, out: &mut String) -> Result<()> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => number(n, out)?,
        Value::String(s) => string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                stable(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            // `Object.keys(value).sort()`: UTF-16 code unit order.
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                string(key, out);
                out.push(':');
                stable(&map[key.as_str()], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Desktop `digest(value)`.
pub(super) fn digest(v: &Value) -> Result<String> {
    let mut s = String::new();
    stable(v, &mut s)?;
    Ok(hex::encode(Sha256::digest(s.as_bytes())))
}

/// The opId of one step and kind: `digest(['group-ability', group, requestId, step, kind])`.
fn op_id(fence: &Fence, kind: &str) -> Result<String> {
    digest(&json!([
        "group-ability",
        fence.group,
        fence.request_id,
        fence.step,
        kind
    ]))
}

/// The message ID of a publication: the same on every device of this person.
fn message_id(group: Id, op: &str) -> Id {
    let d = Sha256::new()
        .chain_update(b"mousse group publication v1")
        .chain_update(group)
        .chain_update(op.as_bytes())
        .finalize();
    d[..16].try_into().unwrap_or([0; 16])
}

// ——— Inputs ———

/// Desktop `execute.ts` `Fence`. `route` is carried as given.
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Fence {
    group: String,
    request_id: String,
    step: String,
    audience_version: u64,
    source_version: String,
    rights_version: String,
    /// The policy's `go` route: `{do, place, readers, botIds, quote?}`.
    route: Value,
}

/// The readers and bots a fence's route names, sorted, or `None` when the
/// route does not name them as unique IDs.
fn route_ids(route: &Value) -> Option<(Vec<Id>, Vec<Id>)> {
    let ids = |v: &Value| -> Option<Vec<Id>> {
        let mut out = v
            .as_array()?
            .iter()
            .map(|x| fixed::<16>(x.as_str()?).ok())
            .collect::<Option<Vec<Id>>>()?;
        out.sort_unstable();
        let unique = out.windows(2).all(|w| w[0] != w[1]);
        unique.then_some(out)
    };
    if route["do"] != "go" {
        return None;
    }
    Some((ids(&route["readers"])?, ids(&route["botIds"])?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct LookupReq {
    group_id: String,
    op_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CommitReq {
    op_id: String,
    commitment: String,
    fence: Value,
    message: Value,
    #[serde(default)]
    legacy_op_id: Option<String>,
}

/// The message's kind, with exactly the fields that kind has.
fn kind(message: &Value) -> Result<&'static str> {
    let m = message.as_object().ok_or(INVALID)?;
    let (kind, fields): (&'static str, &[&str]) = match m.get("kind").and_then(Value::as_str) {
        Some("answer") => ("answer", &["kind", "result"]),
        Some("pass") => ("pass", &["kind", "to", "call", "confirmed"]),
        Some("result") => ("result", &["kind", "data", "item"]),
        _ => return Err(INVALID),
    };
    if m.len() != fields.len() || !fields.iter().all(|f| m.contains_key(*f)) {
        return Err(INVALID);
    }
    Ok(kind)
}

/// The words a reader's window shows for a publication. The structure is in
/// the sealed payload; the window decides how to show it.
fn words(message: &Value, kind: &str) -> String {
    match message["result"]["text"].as_str() {
        Some(t) if kind == "answer" && !t.trim().is_empty() => t.to_owned(),
        _ => kind.to_owned(),
    }
}

fn hex64(s: &str) -> Result<()> {
    if s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(INVALID)
    }
}

/// The receipt in a sealed envelope, when it is this opId's.
fn receipt_of(data: &[u8], op: &str) -> Option<Sealed> {
    let env: Value = serde_json::from_slice(data).ok()?;
    if env["v"] != ENVELOPE || env["opId"] != op {
        return None;
    }
    let ids = |v: &Value| -> Option<Vec<String>> {
        v.as_array()?
            .iter()
            .map(|x| x.as_str().map(str::to_owned))
            .collect()
    };
    Some(Sealed {
        receipt: json!({"opId":op,"commitment":env["commitment"].as_str()?}),
        epoch: env["epoch"].as_u64()?,
        readers: ids(&env["readers"])?,
        bots: ids(&env["bots"])?,
        route: route_ids(&env["fence"]["route"])?,
    })
}

/// The publishing owner a sealed envelope names, and the one this session
/// authenticated as: the member the server bound this device's login to,
/// which the verified directory must name as this reader too. Never taken
/// from the transport alone.
fn authenticated_owner(
    client: &super::private::Session<'_>,
    d: &spaces_client::GroupDirectory,
) -> Result<String> {
    if d.my_member_id != client.member() {
        return Err(Failure("cannot_check"));
    }
    Ok(hex::encode(client.member()))
}

fn envelope_owner(data: &[u8]) -> Option<String> {
    let env: Value = serde_json::from_slice(data).ok()?;
    env["owner"].as_str().map(str::to_owned)
}

/// What a sealed publication says of itself: its receipt, and the exact
/// readers and epoch it was sealed to.
#[derive(Debug, PartialEq)]
struct Sealed {
    receipt: Value,
    epoch: u64,
    readers: Vec<String>,
    bots: Vec<String>,
    /// The readers and bots its fence's route named.
    route: (Vec<Id>, Vec<Id>),
}

fn hexes(ids: &[Id]) -> Vec<String> {
    ids.iter().map(hex::encode).collect()
}

/// A receipt counts only for the readers it was delivered to: the readers
/// and bots its own envelope names must be those of the verified key
/// record it was sealed under, and the conversation's readers now. A
/// receipt for any other reader set is not a match (`cannot_check`, which
/// lookup answers as "unknown"). The fence's route must name exactly those
/// readers and bots too. An owner-only journal receipt never stands in for a
/// delivery.
fn bound(
    sealed: Sealed,
    reply_epoch: u64,
    record: Option<&(Vec<Id>, Vec<Id>)>,
    now: &spaces_client::private::Conversation,
) -> Result<Value> {
    let Some((readers, bots)) = record else {
        return Err(Failure("cannot_check"));
    };
    let same = sealed.epoch == reply_epoch
        && sealed.readers == hexes(readers)
        && sealed.bots == hexes(bots)
        && now.epoch == reply_epoch
        && now.readers == *readers
        && now.bots == *bots
        && sealed.route.0 == *readers
        && sealed.route.1 == *bots;
    if !same {
        return Err(Failure("cannot_check"));
    }
    Ok(sealed.receipt)
}

/// The Group's ID: a self-hosted Group of this profile, or a Plus-hosted
/// one only when this session sees hosted Groups (`owner_ops::route`). A
/// hosted Group's session is opened with its member pass (`connect`), so a
/// missing or refused pass is `pass_required` before anything is written.
fn group_of(profile: &Profile, handle: &str) -> Result<Id> {
    let b = profile
        .groups
        .iter()
        .find(|g| g.handle == handle)
        .ok_or(DENIED)?;
    super::owner_ops::route(b.hosted().is_some(), profile.hosted_visible).ok_or(DENIED)?;
    Ok(b.group)
}

/// The bot holding the request at step `at` (0 = the slip): the last bot
/// passed to before that step, else the bot the slip asked. A publication
/// at that step is that bot's, so only its owner may make it.
fn holder_at(chain: &spaces_core::wire::requests::Chain, at: usize) -> Id {
    use spaces_core::wire::requests::Move;
    chain
        .steps
        .iter()
        .take(at)
        .rev()
        .find_map(|s| match &s.action {
            Move::Pass { to, .. } => Some(*to),
            Move::Steer { .. } => None,
        })
        .unwrap_or(chain.slip.bot)
}

/// Whether the verified directory lists `bot` as this reader's own and
/// active: not disabled, its runner device not revoked.
fn owns(d: &spaces_client::GroupDirectory, bot: Id) -> bool {
    d.bots
        .iter()
        .any(|b| b.id == bot && b.owner_member_id == d.my_member_id && !b.inactive)
}

// ——— Lookup ———

/// Where the reply with message ID `id` is, if this reader reads it: its
/// conversation and sequence, from `private.find`, which the server answers
/// under the same release gate as `private.open`. `None` only when the
/// server says no reply this reader reads carries that ID.
async fn locate(client: &mut super::private::Session<'_>, id: Id) -> Result<Option<(Id, u64)>> {
    Ok(client.private_find(id).await?)
}

/// The verified chain of a request up to `step`, with this reader's live
/// rights and source versions (`policy_local::GroupSource`) and the request
/// conversation's live audience version. Anything unverifiable fails closed.
async fn verified_step(
    profile: &mut Profile,
    handle: &str,
    request: &str,
    step: &str,
) -> Result<super::policy::VerifiedStep> {
    use super::policy::PolicySource;
    let id = fixed::<16>(request).map_err(|_| Failure("cannot_check"))?;
    let chain = super::requests::local_chain(profile, handle, id).await?;
    // The fence names the step by its desktop ID (`slip.id` before any
    // step, then each step's link), as `handoff::step_ids` gives them.
    let at = super::handoff::step_ids(&chain)
        .iter()
        .position(|id| id == step)
        .ok_or(Failure("cannot_check"))?;
    let now = spaces_client::now()?;
    let state = {
        let mut source = super::policy_local::GroupSource {
            profile: &mut *profile,
            now,
            found: None,
            seen: Default::default(),
        };
        let a = source.access(handle).await?;
        let v = source.view(handle).await?;
        super::policy::build(handle, &a, &v, now)?
    };
    let (mut client, d) = super::private::session(&profile.groups, handle).await?;
    let c = super::private::find(&mut client, &d, chain.slip.place).await?;
    Ok(super::policy::VerifiedStep {
        chain,
        at,
        rights_version: state.rights_version,
        source_version: state.source_version,
        audience_version: c.audience_version,
    })
}

/// Where a publication is, read under verified authority: `Ok(None)` only
/// when the server says no reply carries its ID for this reader.
/// Takes the Group bindings and the seal key, never the profile: a
/// database handle held across an await would make the request not `Send`.
async fn found(
    groups: &[crate::profile::Binding],
    seal: &mousse_net_core::identity::SoftwareKey,
    handle: &str,
    group: Id,
    op: &str,
) -> Result<Option<Value>> {
    let (mut client, d) = super::private::session(groups, handle).await?;
    let id = message_id(group, op);
    let Some((conversation, seq)) = locate(&mut client, id).await? else {
        return Ok(None);
    };
    let opened = client
        .private_open(conversation, seq.saturating_sub(1), seal)
        .await?;
    let reply = opened
        .replies
        .iter()
        .find(|r| r.message.id == id)
        .ok_or(Failure("cannot_check"))?;
    let data = reply.data.as_deref().ok_or(Failure("cannot_check"))?;
    let sealed = receipt_of(data, op).ok_or(Failure("cannot_check"))?;
    // Published by this authenticated owner, or it is not this receipt.
    if envelope_owner(data) != Some(authenticated_owner(&client, &d)?) {
        return Err(Failure("cannot_check"));
    }
    let now = super::private::find(&mut client, &d, conversation).await?;
    bound(sealed, reply.epoch, opened.readers.get(&reply.epoch), &now).map(Some)
}

/// `groups.owner.publication.lookup`
pub(super) async fn lookup(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: LookupReq = object(input)?;
    hex64(&req.op_id)?;
    let group = group_of(profile, &req.group_id)?;
    let seal = super::private::seal_key(&profile.db, &req.group_id)?;
    Ok(
        match found(&profile.groups, &seal, &req.group_id, group, &req.op_id).await {
            Ok(Some(receipt)) => receipt,
            Ok(None) => json!(ABSENT),
            // A hosted Group's pass is asked for (`pass.needed`), never
            // hidden as "unknown": the desktop supplies it and retries.
            Err(e) if e == crate::profile::PASS_REQUIRED => return Err(e),
            // Authority could not be checked: never a guess.
            Err(_) => json!(UNKNOWN),
        },
    )
}

// ——— Commit ———

/// `groups.owner.publication.commit`
pub(super) async fn commit(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: CommitReq = object(input)?;
    let fence: Fence = serde_json::from_value(req.fence.clone()).map_err(|_| INVALID)?;
    let kind = kind(&req.message)?;
    hex64(&req.op_id)?;
    hex64(&req.commitment)?;
    // The opId names this step and kind; the legacy opId its old reply.
    if req.op_id != op_id(&fence, kind)? {
        return Err(INVALID);
    }
    match (&req.legacy_op_id, kind) {
        (None, "pass") => {}
        (Some(legacy), "answer" | "result") if *legacy == op_id(&fence, "reply")? => {}
        _ => return Err(INVALID),
    }
    // Recomputed from exactly what was sent.
    let commitment = digest(&json!({"fence":req.fence,"message":req.message}))?;
    if commitment != req.commitment {
        return Err(CONFLICT);
    }
    let handle = fence.group.clone();
    let group = group_of(profile, &handle)?;
    let seal = super::private::seal_key(&profile.db, &handle)?;
    let receipt = json!({"opId":req.op_id,"commitment":commitment});

    // Already there (this device or another): the same commitment or nothing.
    match found(&profile.groups, &seal, &handle, group, &req.op_id).await? {
        Some(r) if r == receipt => return Ok(receipt),
        Some(_) => return Err(CONFLICT),
        None => {}
    }
    if let Some(legacy) = &req.legacy_op_id {
        if found(&profile.groups, &seal, &handle, group, legacy)
            .await?
            .is_some()
        {
            return Ok(json!(STALE));
        }
    }

    // The signed chain and versions, as they are now. The chain carries no
    // expiry: the fence's versions and the live readers bound it instead.
    let now = spaces_client::now()?;
    let step = verified_step(profile, &handle, &fence.request_id, &fence.step).await?;
    if step.audience_version != fence.audience_version
        || step.source_version != fence.source_version
        || step.rights_version != fence.rights_version
    {
        return Ok(json!(STALE));
    }
    // Where the request was asked, which is where its answer and results go
    // back; the route binding below decides who reads it.
    let conversation = step.chain.slip.place;

    let (mut client, d) = super::private::session(&profile.groups, &handle).await?;
    let c = super::private::find(&mut client, &d, conversation).await?;
    // Sealed for exactly the readers the fence was made for.
    if c.audience_version != fence.audience_version {
        return Ok(json!(STALE));
    }
    // The route the policy chose must be exactly who reads it now.
    if route_ids(&fence.route) != Some((c.readers.clone(), c.bots.clone())) {
        return Ok(json!(STALE));
    }
    // Only the owner of the bot holding the request at this step publishes
    // for it, and only while that bot is live and reads the conversation:
    // checked here against the verified directory, never left to what a
    // Group advertises.
    let holder = holder_at(&step.chain, step.at);
    if !owns(&d, holder) || !c.bots.contains(&holder) {
        return Err(NOT_AVAILABLE);
    }
    // The authenticated owner, and the epoch of the verified key record the
    // reply is sealed under (`current_key` opens only verified records).
    let owner = authenticated_owner(&client, &d)?;
    let envelope = {
        let mut s = String::new();
        stable(
            &json!({"v":ENVELOPE,"opId":req.op_id,"commitment":commitment,
                "fence":req.fence,"message":req.message,
                // The receipt binds every reader it is delivered to.
                "epoch":c.epoch,"readers":hexes(&c.readers),"bots":hexes(&c.bots),
                "owner":owner}),
            &mut s,
        )?;
        s.into_bytes()
    };
    let (key, _) = super::private::current_key(&mut client, &c, &seal).await?;
    let id = message_id(group, &req.op_id);
    let signed = client.private_prepare_with(
        &key,
        conversation,
        c.epoch,
        id,
        now,
        &words(&req.message, kind),
        Vec::new(),
        Some(&envelope),
    )?;
    match client.private_send(conversation, c.epoch, &signed).await {
        // Stored once the keeper confirmed it (the gate's private.send).
        Ok(_) => Ok(receipt),
        Err(Error::ReadersChanged) => Ok(json!(STALE)),
        // Another device was first under this opId: theirs stands if it is
        // the same commitment.
        Err(Error::Conflict) => {
            drop(client);
            match found(&profile.groups, &seal, &handle, group, &req.op_id).await? {
                Some(r) if r == receipt => Ok(receipt),
                _ => Err(CONFLICT),
            }
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: Value) -> String {
        let mut out = String::new();
        stable(&v, &mut out).unwrap();
        out
    }

    #[test]
    fn stable_matches_desktop_stringify() {
        assert_eq!(
            s(json!({"b":1,"a":[true,null,"x\n\"y\u{1}"],"é":{}})),
            r#"{"a":[true,null,"x\n\"y\u0001"],"b":1,"é":{}}"#
        );
        // Non-ASCII and `/` stay as they are.
        assert_eq!(s(json!("a/ü😀")), "\"a/ü😀\"");
    }

    #[test]
    fn keys_sort_by_utf16_code_units() {
        // U+1F600 (a surrogate pair, 0xD83D…) sorts before U+FF5E in UTF-16,
        // though after it in UTF-8.
        assert_eq!(s(json!({"～":2,"😀":1})), "{\"😀\":1,\"～\":2}");
    }

    #[test]
    fn numbers_print_as_javascript_does() {
        for (n, js) in [
            (json!(0), "0"),
            (json!(-0.0), "0"),
            (json!(5.0), "5"),
            (json!(1.5), "1.5"),
            (json!(0.000001), "0.000001"),
            (json!(0.0000001), "1e-7"),
            (json!(1e21), "1e+21"),
            (json!(123456789012345680000.0), "123456789012345680000"),
            (json!(-2.5e-8), "-2.5e-8"),
            (json!(9007199254740992_i64), "9007199254740992"),
        ] {
            assert_eq!(s(n), js);
        }
        assert!(stable(&json!(9007199254740993_i64), &mut String::new()).is_err());
    }

    #[test]
    fn the_digest_is_sha256_hex_of_the_stable_string() {
        assert_eq!(
            digest(&json!([])).unwrap(),
            hex::encode(Sha256::digest(b"[]"))
        );
    }

    #[test]
    fn a_route_names_unique_readers_and_bots_of_a_go() {
        let (a, b) = (hex::encode([1u8; 16]), hex::encode([2u8; 16]));
        assert_eq!(
            route_ids(&json!({"do":"go","place":"p","readers":[b,a],"botIds":[]})),
            Some((vec![[1u8; 16], [2u8; 16]], vec![]))
        );
        assert_eq!(
            route_ids(&json!({"do":"go","readers":[a,a],"botIds":[]})),
            None
        );
        assert_eq!(
            route_ids(&json!({"do":"ask","readers":[],"botIds":[]})),
            None
        );
        assert_eq!(
            route_ids(&json!({"do":"go","readers":["x"],"botIds":[]})),
            None
        );
    }

    #[test]
    fn a_message_has_exactly_its_kind_fields() {
        assert_eq!(kind(&json!({"kind":"answer","result":{}})), Ok("answer"));
        assert_eq!(
            kind(&json!({"kind":"pass","to":"b","call":{},"confirmed":true})),
            Ok("pass")
        );
        assert_eq!(
            kind(&json!({"kind":"result","data":1,"item":2})),
            Ok("result")
        );
        assert_eq!(
            kind(&json!({"kind":"answer","result":{},"x":1})),
            Err(INVALID)
        );
        assert_eq!(kind(&json!({"kind":"reply","result":{}})), Err(INVALID));
    }

    #[test]
    fn a_step_is_held_by_the_bot_last_passed_to_before_it() {
        use spaces_core::wire::requests::{Chain, Move, Slip, Step};
        let (asked, next, person) = ([1; 16], [2; 16], [3; 16]);
        let step = |action| Step {
            group: [9; 16],
            request: [8; 16],
            previous: [0; 32],
            action,
        };
        let pass = Move::Pass {
            from: asked,
            to: next,
            ability: "answer".into(),
            resource: [0; 32],
            input: [0; 32],
        };
        let chain = Chain {
            slip: Slip {
                group: [9; 16],
                request: [8; 16],
                asker: person,
                bot: asked,
                place: [7; 16],
                question: [6; 16],
                at: 0,
            },
            steps: vec![step(Move::Steer { by: person }), step(pass)],
            links: vec![[0; 32]; 3],
        };
        // The slip and the steer: the bot asked; after the pass: the next.
        assert_eq!(holder_at(&chain, 0), asked);
        assert_eq!(holder_at(&chain, 1), asked);
        assert_eq!(holder_at(&chain, 2), next);
    }

    #[test]
    fn the_message_id_depends_on_group_and_op_only() {
        assert_eq!(message_id([1; 16], "a"), message_id([1; 16], "a"));
        assert_ne!(message_id([1; 16], "a"), message_id([2; 16], "a"));
        assert_ne!(message_id([1; 16], "a"), message_id([1; 16], "b"));
    }

    #[test]
    fn an_envelope_gives_its_receipt_only_for_its_op() {
        let a = hex::encode([0xaa_u8; 16]);
        let env = format!(
            r#"{{"bots":[],"commitment":"c","epoch":3,"fence":{{"route":{{"do":"go","place":"p","readers":["{a}"],"botIds":[]}}}},"message":{{}},"opId":"o","readers":["{a}"],"v":1}}"#
        );
        let env = env.as_bytes();
        assert_eq!(
            receipt_of(env, "o"),
            Some(Sealed {
                receipt: json!({"opId":"o","commitment":"c"}),
                epoch: 3,
                readers: vec![a.clone()],
                bots: vec![],
                route: (vec![[0xaa; 16]], vec![]),
            })
        );
        assert_eq!(receipt_of(env, "p"), None);
        // An envelope that names no readers binds nothing.
        assert_eq!(
            receipt_of(br#"{"commitment":"c","opId":"o","v":1}"#, "o"),
            None
        );
    }

    fn conversation(epoch: u64, readers: Vec<Id>) -> spaces_client::private::Conversation {
        spaces_client::private::Conversation {
            id: [5; 16],
            channel: [6; 16],
            under: None,
            starter: [1; 16],
            head: 1,
            count: 1,
            unread: 0,
            last: None,
            floor: 0,
            repliers: vec![],
            reads_from: 1,
            readers,
            bots: vec![],
            epoch,
            audience_version: epoch,
        }
    }

    #[test]
    fn a_receipt_matches_only_the_reader_set_it_was_sealed_to() {
        let readers = vec![[1u8; 16], [2u8; 16]];
        let sealed = || Sealed {
            receipt: json!({"opId":"o","commitment":"c"}),
            epoch: 3,
            readers: hexes(&readers),
            bots: vec![],
            route: (readers.clone(), vec![]),
        };
        let record = (readers.clone(), vec![]);
        let now = conversation(3, readers.clone());
        assert_eq!(
            bound(sealed(), 3, Some(&record), &now),
            Ok(json!({"opId":"o","commitment":"c"}))
        );
        // No verified key record for its epoch.
        assert!(bound(sealed(), 3, None, &now).is_err());
        // Sealed to other readers than the record says.
        let other = (vec![[1u8; 16]], vec![]);
        assert!(bound(sealed(), 3, Some(&other), &now).is_err());
        // The fence's route named other readers.
        let mut narrower = sealed();
        narrower.route = (vec![[1u8; 16]], vec![]);
        assert!(bound(narrower, 3, Some(&record), &now).is_err());
        // The conversation's readers changed since.
        let later = conversation(4, vec![[1u8; 16], [2u8; 16], [3u8; 16]]);
        assert!(bound(sealed(), 3, Some(&record), &later).is_err());
    }
}
