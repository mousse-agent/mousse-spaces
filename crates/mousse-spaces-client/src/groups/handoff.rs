//! The sealed bot-to-bot handoff of a delegated calendar call (stage 4,
//! draft). PENDING architecture review: the pass input contract below.
//!
//! The passing bot's runner publishes it with the existing
//! `groups.owner.publication.commit` as kind `pass` (`{kind, to, call,
//! confirmed}`): one private reply, in the request's conversation (the
//! slip's place), whose sealed envelope `{v, opId, commitment, fence,
//! message, epoch, readers, bots, owner}` names exactly the readers and bots
//! of the key record it is sealed under. The fence's route must name exactly
//! those, so the receiving bot's owner reads it only if the policy routed it
//! to them.
//!
//! The receiving bot's runner ([`find`]) reads the conversation and takes
//! the one envelope for this request and pass ([`check`]):
//! - `fence.requestId` is the request, `fence.step` the desktop ID of the
//!   step the pass was decided at (the previous step's ID, or `slip.id` for a
//!   first pass), `message.to` this bot;
//! - its commitment and opId recompute from what it carries;
//! - it was written by the member whose bot signed the pass (the reply's
//!   signed author), and that member is its `owner`;
//! - the call is the pass's ability, `resource(call.resource)` is the pass's
//!   resource, and **the pass's signed input digest is SHA-256 of the
//!   canonical call** (desktop `inputs.ts` `digest(call)`; `Values` has no
//!   text, so it can't carry a title or invitees). Every confirmation it
//!   carries names this request, step, bot, ability, exact resource and
//!   input. Any mismatch for this pass is `cannot_check`; no envelope yet is
//!   `unavailable` (retry).
//!
//! Step IDs are the desktop's (`policyTypes.ts` `Step`): `slip.id` is the
//! request ID, each step's ID is its signed link, and each step's `previous`
//! is the ID before it (`slip.id` first). A pass step carries the exact
//! `call.resource`, `input: digest(call)` and its `confirmed` array, so it
//! needs its handoff: a chain with a pass whose handoff isn't known here is
//! `cannot_check`.
//!
//! What the receiver dispatches is re-made with its own Group handle, the
//! pass's own link as the step and its own live rights and source versions;
//! the route (place, readers, bots) and audience version are the sealed
//! ones, which must equal the conversation's live readers.
use super::publication::digest;
use crate::{Failure, Result};
use serde_json::{json, Value};
use spaces_core::wire::requests as wire;
use spaces_core::wire::requests::{Chain, Move};
use spaces_core::wire::Hash;
use spaces_core::Id;

const CANNOT_CHECK: Failure = Failure("cannot_check");
const ENVELOPE: u64 = 1;
/// PENDING review: how long a delegated step holds without a confirmation
/// that sets its own expiry, from the asker's signed slip time.
pub(crate) const STEP_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;

/// A conversation read from this reader's visibility boundary to the head
/// its first page named. Replies past that head are not part of this read
/// and are never processed. Each page must move past the last one,
/// counting the replies this device can't open (`unreadable`) as well as
/// the ones it can, so a stretch sealed to an epoch it holds no key for
/// never ends the read early. Nothing at or below the retention floor is
/// ever served, so a conversation retained away entirely (floor at the
/// head) is read out with no reply, while a page that brings nothing
/// before the head above the floor is a missing page: `cannot_check`.
struct Forward {
    after: u64,
    head: Option<u64>,
}

impl Forward {
    /// From `boundary`: nothing at or below it is visible to this reader
    /// (retention floor, or before the reader was added).
    fn from(boundary: u64) -> Self {
        Self {
            after: boundary,
            head: None,
        }
    }

    /// The boundary of the conversation as this reader sees it.
    fn of(c: &spaces_client::private::Conversation) -> Self {
        Self::from(c.floor.max(c.reads_from.saturating_sub(1)))
    }

    /// Where the next page starts.
    fn after(&self) -> u64 {
        self.after
    }

    /// Whether `seq` is part of this read: at or below the fixed head.
    fn within(&self, seq: u64) -> bool {
        self.head.is_some_and(|h| seq <= h)
    }

    /// Account for one page: its head, retention floor and the sequences it
    /// held. True while more remain before the fixed head.
    fn step(&mut self, head: u64, floor: u64, seqs: impl Iterator<Item = u64>) -> Result<bool> {
        let end = *self.head.get_or_insert(head);
        self.after = self.after.max(floor.min(end));
        match seqs.filter(|s| *s <= end).max() {
            Some(last) if last > self.after => self.after = last,
            Some(_) => return Err(CANNOT_CHECK),
            None if self.after >= end => return Ok(false),
            None => return Err(CANNOT_CHECK),
        }
        Ok(self.after < end)
    }
}

fn ensure(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(CANNOT_CHECK)
    }
}

/// The pass's signed input for a calendar call: SHA-256 of the canonical call.
pub(crate) fn pass_input(call: &Value) -> Result<Hash> {
    let d = hex::decode(digest(call)?).map_err(|_| CANNOT_CHECK)?;
    d.try_into().map_err(|_| CANNOT_CHECK)
}

/// The desktop IDs of a chain: `[slip.id, step 0, step 1, ...]`. Step `i`'s
/// `previous` is `ids[i]` and its own ID `ids[i + 1]`.
pub(crate) fn step_ids(chain: &Chain) -> Vec<String> {
    let mut ids = vec![hex::encode(chain.slip.request)];
    ids.extend(chain.links.iter().skip(1).map(hex::encode));
    ids
}

/// The last pass of a chain: its link, ability, resource, input and target bot.
pub(crate) type LastPass = (Hash, String, Hash, Hash, Id);

/// The pass a chain ends with, to `bot`: its predecessor link and fields.
pub(crate) fn last_pass(chain: &Chain, bot: Id) -> Option<LastPass> {
    let step = chain.steps.last()?;
    match &step.action {
        Move::Pass {
            from,
            to,
            ability,
            resource,
            input,
        } if *to == bot => Some((step.previous, ability.clone(), *resource, *input, *from)),
        _ => None,
    }
}

/// What a checked handoff gives the receiver.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Handoff {
    pub fence: Value,
    pub call: Value,
    pub confirmed: Value,
    pub epoch: u64,
    pub readers: Vec<String>,
    pub bots: Vec<String>,
}

/// One sealed reply's envelope, checked against the pass. `Ok(None)`: not a
/// handoff for this request and pass. `Err`: it is, and it doesn't bind.
/// `author` is the reply's signed author; `from_owner` the member whose bot
/// signed the pass.
pub(crate) fn check(
    data: &[u8],
    author: Id,
    from_owner: Id,
    request: Id,
    previous: &str,
    bot: Id,
    pass: (&str, &Hash, &Hash),
) -> Result<Option<Handoff>> {
    let Ok(env) = serde_json::from_slice::<Value>(data) else {
        return Ok(None);
    };
    let (fence, message) = (&env["fence"], &env["message"]);
    let mine = env["v"] == ENVELOPE
        && message["kind"] == "pass"
        && fence["requestId"] == hex::encode(request)
        && fence["step"] == previous
        && message["to"] == hex::encode(bot);
    if !mine {
        return Ok(None);
    }
    // From here on it claims to be this pass's handoff: it binds or fails.
    let m = message.as_object().ok_or(CANNOT_CHECK)?;
    ensure(m.len() == 4 && m.contains_key("call") && m.contains_key("confirmed"))?;
    let commitment = digest(&json!({"fence": fence, "message": message}))?;
    ensure(env["commitment"] == commitment)?;
    let op = digest(&json!([
        "group-ability",
        fence["group"],
        fence["requestId"],
        fence["step"],
        "pass"
    ]))?;
    ensure(env["opId"] == op)?;
    ensure(author == from_owner && env["owner"] == hex::encode(author))?;
    let call = &message["call"];
    let (ability, resource, input) = pass;
    ensure(call["ability"] == ability && matches!(ability, "free_busy" | "create_event"))?;
    let name = call["resource"].as_str().ok_or(CANNOT_CHECK)?;
    ensure(wire::resource(name) == *resource)?;
    ensure(pass_input(call)? == *input)?;
    // Each confirmation is the asker's yes to exactly this pass.
    let input = digest(call)?;
    for c in message["confirmed"].as_array().ok_or(CANNOT_CHECK)? {
        ensure(
            c["do"] == "pass"
                && c["request"] == hex::encode(request)
                && c["step"] == previous
                && c["bot"] == hex::encode(bot)
                && c["ability"] == ability
                && c["resource"] == name
                && c["input"] == input.as_str(),
        )?;
    }
    let ids = |v: &Value| -> Result<Vec<String>> {
        v.as_array()
            .ok_or(CANNOT_CHECK)?
            .iter()
            .map(|x| x.as_str().map(str::to_owned).ok_or(CANNOT_CHECK))
            .collect()
    };
    let readers = ids(&env["readers"])?;
    let bots = ids(&env["bots"])?;
    // The route names exactly who it was sealed to.
    let mut route_readers = ids(&fence["route"]["readers"])?;
    let mut route_bots = ids(&fence["route"]["botIds"])?;
    route_readers.sort();
    route_bots.sort();
    ensure(fence["route"]["do"] == "go" && route_readers == readers && route_bots == bots)?;
    Ok(Some(Handoff {
        fence: fence.clone(),
        call: call.clone(),
        confirmed: message["confirmed"].clone(),
        epoch: env["epoch"].as_u64().ok_or(CANNOT_CHECK)?,
        readers,
        bots,
    }))
}

/// Until when the step holds: the earliest confirmation's expiry, else the
/// slip's time plus [`STEP_LIFETIME_MS`].
pub(crate) fn expires(chain: &Chain, h: &Handoff) -> Result<u64> {
    let mut at = chain
        .slip
        .at
        .checked_add(STEP_LIFETIME_MS)
        .ok_or(CANNOT_CHECK)?;
    for c in h.confirmed.as_array().ok_or(CANNOT_CHECK)? {
        at = at.min(c["expires"].as_u64().ok_or(CANNOT_CHECK)?);
    }
    Ok(at)
}

/// The desktop `Step`s of a chain's first `upto` steps. A pass needs its
/// handoff (`calls`, by step index) for its exact resource, input digest and
/// confirmations; without it, `cannot_check`.
pub(crate) fn steps_json(
    chain: &Chain,
    upto: usize,
    calls: &[(usize, &Handoff)],
) -> Result<Vec<Value>> {
    let ids = step_ids(chain);
    let mut out = Vec::with_capacity(upto);
    for (i, step) in chain.steps.iter().take(upto).enumerate() {
        let (id, previous) = (&ids[i + 1], &ids[i]);
        out.push(match &step.action {
            Move::Steer { by } => json!({"id":id,"previous":previous,"kind":"steer",
                "by":hex::encode(by)}),
            Move::Pass { to, ability, .. } => {
                let (_, h) = calls.iter().find(|(at, _)| *at == i).ok_or(CANNOT_CHECK)?;
                ensure(h.call["ability"] == ability.as_str())?;
                json!({"id":id,"previous":previous,"kind":"pass","to":hex::encode(to),
                    "ability":ability,"resource":h.call["resource"],"input":digest(&h.call)?,
                    "confirmed":h.confirmed})
            }
        });
    }
    Ok(out)
}

/// The desktop `PolicyRequest` of a verified chain's first `upto` steps,
/// under this profile's handle for the Group. People are their member IDs
/// (stays). `read` is the one item the request read: the asker's signed
/// question, read by the request conversation's live verified readers.
pub(crate) fn request_json(
    chain: &Chain,
    handle: &str,
    audience: u64,
    readers: &[Id],
    upto: usize,
    calls: &[(usize, &Handoff)],
) -> Result<Value> {
    let s = &chain.slip;
    Ok(json!({"verified":true,"session":"group",
        "slip":{"id":hex::encode(s.request),"group":handle,"asker":hex::encode(s.asker),
            "bot":hex::encode(s.bot),"place":hex::encode(s.place),"question":hex::encode(s.question)},
        "steps":steps_json(chain, upto, calls)?,
        "read":[{"id":hex::encode(s.question),"group":handle,"place":hex::encode(s.place),
            "readers":readers.iter().map(hex::encode).collect::<Vec<_>>(),"from":[],
            "wordsBy":hex::encode(s.asker)}],
        "audienceVersion":audience}))
}

/// The receiver's fence: its handle, the pass's own link, its live versions,
/// and the sealed route, which must go back to the slip's place.
pub(crate) fn fence_json(
    chain: &Chain,
    handle: &str,
    h: &Handoff,
    versions: (&str, &str),
) -> Result<Value> {
    let route = &h.fence["route"];
    ensure(route["place"] == hex::encode(chain.slip.place))?;
    let audience = h.fence["audienceVersion"].as_u64().ok_or(CANNOT_CHECK)?;
    Ok(
        json!({"group":handle,"requestId":hex::encode(chain.slip.request),
        "step":hex::encode(chain.head()),"audienceVersion":audience,
        "rightsVersion":versions.0,"sourceVersion":versions.1,"route":route}),
    )
}

/// Find this pass's handoff in the request's conversation, read under this
/// member's verified key records. `Ok(None)`: not published yet.
pub(crate) async fn find(
    profile: &mut super::Profile,
    handle: &str,
    chain: &Chain,
    bot: Id,
) -> Result<Option<(Handoff, spaces_client::private::Conversation)>> {
    let (_, ability, resource, input, from) =
        last_pass(chain, bot).ok_or(Failure("not_available"))?;
    let previous = step_ids(chain)[chain.steps.len() - 1].clone();
    let seal = super::private::seal_key(&profile.db, handle)?;
    let (mut client, d) = super::private::session(&profile.groups, handle).await?;
    let from_owner = d
        .bots
        .iter()
        .find(|b| b.id == from)
        .map(|b| b.owner_member_id)
        .ok_or(CANNOT_CHECK)?;
    let conversation = chain.slip.place;
    let now = super::private::find(&mut client, &d, conversation).await?;
    let mut pages = Forward::of(&now);
    let mut found: Option<Handoff> = None;
    loop {
        let opened = client
            .private_open(conversation, pages.after(), &seal)
            .await?;
        let more = pages.step(
            opened.head,
            opened.floor,
            opened
                .replies
                .iter()
                .map(|r| r.seq)
                .chain(opened.unreadable.iter().copied()),
        )?;
        for r in opened.replies.iter().filter(|r| pages.within(r.seq)) {
            let Some(data) = r.data.as_deref() else {
                continue;
            };
            let pass = (ability.as_str(), &resource, &input);
            if let Some(h) = check(
                data,
                r.message.member,
                from_owner,
                chain.slip.request,
                &previous,
                bot,
                pass,
            )? {
                // Sealed under a verified key record naming exactly these.
                let (readers, bots) = opened.readers.get(&r.epoch).ok_or(CANNOT_CHECK)?;
                let hexes = |v: &[Id]| v.iter().map(hex::encode).collect::<Vec<_>>();
                ensure(h.epoch == r.epoch && h.readers == hexes(readers) && h.bots == hexes(bots))?;
                // Two different handoffs for one pass: neither is trusted.
                if found.as_ref().is_some_and(|f| *f != h) {
                    return Err(CANNOT_CHECK);
                }
                found = Some(h);
            }
        }
        if !more {
            break;
        }
    }
    Ok(found.map(|h| (h, now)))
}

// ——— Receive: the returned result ———

/// A checked result: its output, epoch, readers and bots.
pub(crate) type CheckedResult = (Value, u64, Vec<String>, Vec<String>);

/// One sealed reply's envelope checked as the `result` for this request and
/// step (the pass from this profile's bot). `Ok(None)`: not it. `Err`: it
/// claims to be and doesn't bind. `to_owner` owns the bot passed to;
/// `fence` is the caller's, whose route and audience must be the sealed ones.
pub(crate) fn check_result(
    data: &[u8],
    author: Id,
    to_owner: Id,
    request: Id,
    step: &Hash,
    fence: &Value,
) -> Result<Option<CheckedResult>> {
    let Some((sealed, out, epoch, readers, bots)) =
        parse_result(data, author, to_owner, request, step)?
    else {
        return Ok(None);
    };
    ensure(
        sealed["route"] == fence["route"] && sealed["audienceVersion"] == fence["audienceVersion"],
    )?;
    Ok(Some((out, epoch, readers, bots)))
}

/// The `result` envelope for this request and step, bound to its author,
/// commitment, opId and route: `(sealed fence, {data, item}, epoch, readers,
/// bots)`. `Ok(None)`: not it.
#[allow(clippy::type_complexity)]
pub(crate) fn parse_result(
    data: &[u8],
    author: Id,
    to_owner: Id,
    request: Id,
    step: &Hash,
) -> Result<Option<(Value, Value, u64, Vec<String>, Vec<String>)>> {
    let Ok(env) = serde_json::from_slice::<Value>(data) else {
        return Ok(None);
    };
    let (sealed, message) = (&env["fence"], &env["message"]);
    let mine = env["v"] == ENVELOPE
        && message["kind"] == "result"
        && sealed["requestId"] == hex::encode(request)
        && sealed["step"] == hex::encode(step);
    if !mine {
        return Ok(None);
    }
    let m = message.as_object().ok_or(CANNOT_CHECK)?;
    ensure(m.len() == 3 && m.contains_key("data") && m.contains_key("item"))?;
    ensure(env["commitment"] == digest(&json!({"fence": sealed, "message": message}))?)?;
    let op = digest(&json!([
        "group-ability",
        sealed["group"],
        sealed["requestId"],
        sealed["step"],
        "result"
    ]))?;
    ensure(env["opId"] == op)?;
    ensure(author == to_owner && env["owner"] == hex::encode(author))?;
    let ids = |v: &Value| -> Result<Vec<String>> {
        let mut out = v
            .as_array()
            .ok_or(CANNOT_CHECK)?
            .iter()
            .map(|x| x.as_str().map(str::to_owned).ok_or(CANNOT_CHECK))
            .collect::<Result<Vec<_>>>()?;
        out.sort();
        Ok(out)
    };
    let (readers, bots) = (ids(&env["readers"])?, ids(&env["bots"])?);
    ensure(
        sealed["route"]["do"] == "go"
            && ids(&sealed["route"]["readers"])? == readers
            && ids(&sealed["route"]["botIds"])? == bots,
    )?;
    let epoch = env["epoch"].as_u64().ok_or(CANNOT_CHECK)?;
    Ok(Some((
        sealed.clone(),
        json!({"data": message["data"], "item": message["item"]}),
        epoch,
        readers,
        bots,
    )))
}

/// What the original bot's runner receives back: its own pass handoff (the
/// call and the fence it passed under), and the result's item and content
/// (`digest(data)`), the data itself opened only by `groups.wake.open`.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Returned {
    pub mine: Handoff,
    pub item: Value,
    pub content: String,
}

/// The desktop `ReturnedAbility.verified` header: every step, the call
/// passed, the returned item and the content digest.
pub(crate) fn header_json(chain: &Chain, r: &Returned) -> Result<Value> {
    let last = chain.steps.len().checked_sub(1).ok_or(CANNOT_CHECK)?;
    Ok(
        json!({"steps":steps_json(chain, chain.steps.len(), &[(last, &r.mine)])?,
        "call":r.mine.call,"item":r.item,"content":r.content}),
    )
}

/// For a chain asked of `bot` (this profile's) that `bot` then passed on:
/// this member's own pass handoff and the result the bot passed to sealed
/// back to the conversation's live readers. `Ok(None)`: no result yet.
pub(crate) async fn find_returned(
    profile: &mut super::Profile,
    handle: &str,
    chain: &Chain,
    bot: Id,
) -> Result<Option<(Returned, spaces_client::private::Conversation)>> {
    let last = chain
        .steps
        .len()
        .checked_sub(1)
        .ok_or(Failure("not_available"))?;
    let step = &chain.steps[last];
    let Move::Pass {
        from,
        to,
        ability,
        resource,
        input,
    } = &step.action
    else {
        return Err(Failure("not_available"));
    };
    // Only the one pass from the asked bot; before it, steering only.
    ensure(chain.slip.bot == bot && *from == bot)?;
    ensure(
        chain.steps[..last]
            .iter()
            .all(|s| matches!(s.action, Move::Steer { .. })),
    )?;
    let previous = step_ids(chain)[last].clone();
    let link = chain.head();
    let seal = super::private::seal_key(&profile.db, handle)?;
    let (mut client, d) = super::private::session(&profile.groups, handle).await?;
    let me = client.member();
    let to_owner = d
        .bots
        .iter()
        .find(|b| b.id == *to)
        .map(|b| b.owner_member_id)
        .ok_or(CANNOT_CHECK)?;
    let conversation = chain.slip.place;
    let now = super::private::find(&mut client, &d, conversation).await?;
    let hexes = |v: &[Id]| {
        let mut out = v.iter().map(hex::encode).collect::<Vec<_>>();
        out.sort();
        out
    };
    let mut pages = Forward::of(&now);
    let (mut mine, mut result) = (None::<Handoff>, None::<Value>);
    loop {
        let opened = client
            .private_open(conversation, pages.after(), &seal)
            .await?;
        let more = pages.step(
            opened.head,
            opened.floor,
            opened
                .replies
                .iter()
                .map(|r| r.seq)
                .chain(opened.unreadable.iter().copied()),
        )?;
        for r in opened.replies.iter().filter(|r| pages.within(r.seq)) {
            let Some(data) = r.data.as_deref() else {
                continue;
            };
            let (kr, kb) = match opened.readers.get(&r.epoch) {
                Some(k) => (hexes(&k.0), hexes(&k.1)),
                None => continue,
            };
            let pass = (ability.as_str(), resource, input);
            if let Some(h) = check(
                data,
                r.message.member,
                me,
                chain.slip.request,
                &previous,
                *to,
                pass,
            )? {
                let (mut hr, mut hb) = (h.readers.clone(), h.bots.clone());
                hr.sort();
                hb.sort();
                ensure(h.epoch == r.epoch && hr == kr && hb == kb)?;
                if mine.as_ref().is_some_and(|m| *m != h) {
                    return Err(CANNOT_CHECK);
                }
                mine = Some(h);
            }
            if let Some((_, out, epoch, readers, bots)) =
                parse_result(data, r.message.member, to_owner, chain.slip.request, &link)?
            {
                ensure(epoch == r.epoch && readers == kr && bots == kb)?;
                ensure(readers == hexes(&now.readers) && bots == hexes(&now.bots))?;
                if result.as_ref().is_some_and(|x| *x != out) {
                    return Err(CANNOT_CHECK);
                }
                result = Some(out);
            }
        }
        if !more {
            break;
        }
    }
    let (Some(mine), Some(out)) = (mine, result) else {
        return Ok(None);
    };
    Ok(Some((
        Returned {
            mine,
            item: out["item"].clone(),
            content: digest(&out["data"])?,
        },
        now,
    )))
}

/// Open the result for `step` of `request`: the step must be a verified
/// pass from a bot of this member's to another member's bot, and the
/// result that bot's owner sealed back to exactly the conversation's live
/// readers. Not published yet is `unavailable`.
pub(crate) async fn open_result(
    profile: &mut super::Profile,
    handle: &str,
    request: Id,
    step: &Hash,
    fence: &Value,
) -> Result<Value> {
    let chain = super::requests::local_chain(profile, handle, request).await?;
    let at = chain
        .links
        .iter()
        .position(|l| l == step)
        .ok_or(CANNOT_CHECK)?;
    let pass = at
        .checked_sub(1)
        .and_then(|i| chain.steps.get(i))
        .ok_or(CANNOT_CHECK)?;
    let Move::Pass { from, to, .. } = &pass.action else {
        return Err(CANNOT_CHECK);
    };
    let seal = super::private::seal_key(&profile.db, handle)?;
    let (mut client, d) = super::private::session(&profile.groups, handle).await?;
    let owner = |bot: &Id| {
        d.bots
            .iter()
            .find(|b| b.id == *bot)
            .map(|b| b.owner_member_id)
    };
    ensure(owner(from) == Some(client.member()))?;
    let to_owner = owner(to).ok_or(CANNOT_CHECK)?;
    let conversation = chain.slip.place;
    let now = super::private::find(&mut client, &d, conversation).await?;
    let hexes = |v: &[Id]| {
        let mut out = v.iter().map(hex::encode).collect::<Vec<_>>();
        out.sort();
        out
    };
    let (mut pages, mut found) = (Forward::of(&now), None::<Value>);
    loop {
        let opened = client
            .private_open(conversation, pages.after(), &seal)
            .await?;
        let more = pages.step(
            opened.head,
            opened.floor,
            opened
                .replies
                .iter()
                .map(|r| r.seq)
                .chain(opened.unreadable.iter().copied()),
        )?;
        for r in opened.replies.iter().filter(|r| pages.within(r.seq)) {
            let Some(data) = r.data.as_deref() else {
                continue;
            };
            if let Some((out, epoch, readers, bots)) =
                check_result(data, r.message.member, to_owner, request, step, fence)?
            {
                let (kr, kb) = opened.readers.get(&r.epoch).ok_or(CANNOT_CHECK)?;
                ensure(epoch == r.epoch && readers == hexes(kr) && bots == hexes(kb))?;
                // Still exactly who reads the conversation now.
                ensure(readers == hexes(&now.readers) && bots == hexes(&now.bots))?;
                if found.as_ref().is_some_and(|f| *f != out) {
                    return Err(CANNOT_CHECK);
                }
                found = Some(out);
            }
        }
        if !more {
            break;
        }
    }
    found.ok_or(crate::UNAVAILABLE)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pages of `(head, floor, sequences)` read from `boundary` as the
    /// loops read them: where each page was asked from, and the sequences
    /// processed.
    fn read(boundary: u64, pages: &[(u64, u64, Vec<u64>)]) -> Result<(Vec<u64>, Vec<u64>)> {
        let mut f = Forward::from(boundary);
        let (mut asked, mut done) = (Vec::new(), Vec::new());
        for (head, floor, seqs) in pages {
            asked.push(f.after());
            let more = f.step(*head, *floor, seqs.iter().copied())?;
            done.extend(seqs.iter().copied().filter(|s| f.within(*s)));
            if !more {
                return Ok((asked, done));
            }
        }
        Err(Failure("not_done"))
    }

    fn asked(boundary: u64, pages: &[(u64, u64, Vec<u64>)]) -> Result<Vec<u64>> {
        read(boundary, pages).map(|(a, _)| a)
    }

    #[test]
    fn a_page_of_only_unreadable_replies_never_ends_the_read() {
        // Replies 4-6 are sealed to an epoch this device holds no key for;
        // the handoff at 9 is still reached.
        let pages = [
            (10, 0, vec![1, 2, 3]),
            (10, 0, vec![4, 5, 6]),
            (10, 0, vec![7, 8, 9, 10]),
        ];
        assert_eq!(asked(0, &pages), Ok(vec![0, 3, 6]));
        // An empty conversation reads one page.
        assert_eq!(asked(0, &[(0, 0, vec![])]), Ok(vec![0]));
    }

    #[test]
    fn a_reply_past_the_fixed_head_is_never_processed() {
        // Head 6 when the read began; a conflicting handoff lands at 7
        // while it runs, on the last page. Only 1-6 are processed, so the
        // one handoff at 5 is found and nothing conflicts with it.
        let growing = [(6, 0, vec![1, 2, 3]), (20, 0, vec![4, 5, 6, 7])];
        let (asked, done) = read(0, &growing).unwrap();
        assert_eq!((asked, done.clone()), (vec![0, 3], vec![1, 2, 3, 4, 5, 6]));
        let handoffs = [(5, "A"), (7, "B")];
        let mut found = None;
        for (seq, h) in handoffs {
            if done.contains(&seq) {
                assert!(found.is_none_or(|f| f == h), "conflict at {seq}");
                found = Some(h);
            }
        }
        assert_eq!(found, Some("A"));
    }

    #[test]
    fn a_conversation_retained_away_or_before_this_reader_reads_out_empty() {
        // Head = floor = 10: every reply was removed by retention.
        assert_eq!(read(10, &[(10, 10, vec![])]), Ok((vec![10], vec![])));
        // Retention passed the head after the conversation was listed.
        assert_eq!(read(4, &[(10, 10, vec![])]), Ok((vec![4], vec![])));
        // Added after the last reply: nothing before this reader is visible.
        assert_eq!(read(7, &[(7, 0, vec![])]), Ok((vec![7], vec![])));
        // Replies after the floor are still all read.
        let tail = [(12, 8, vec![9, 10]), (12, 8, vec![11, 12])];
        assert_eq!(read(8, &tail), Ok((vec![8, 10], vec![9, 10, 11, 12])));
    }

    #[test]
    fn a_page_without_progress_before_the_head_is_cannot_check() {
        let stuck = [(10, 0, vec![1, 2]), (10, 0, vec![])];
        assert_eq!(asked(0, &stuck), Err(CANNOT_CHECK));
        let repeat = [(10, 0, vec![1, 2]), (10, 0, vec![2])];
        assert_eq!(asked(0, &repeat), Err(CANNOT_CHECK));
        // Above the floor, an empty page before the head is a missing page.
        assert_eq!(asked(3, &[(10, 3, vec![])]), Err(CANNOT_CHECK));
    }

    const REQUEST: Id = [2; 16];
    const BOT: Id = [7; 16];
    const ANA: Id = [1; 16];
    const KIM: Id = [3; 16];
    const PREV: Hash = [9; 32];

    fn call() -> Value {
        json!({"ability":"create_event","resource":"work",
            "input":{"start":1,"end":2,"title":"Plan","invitees":["a@x.test"]}})
    }

    /// The envelope `publication.commit` seals for a pass, as Ana sends it.
    /// A first pass is decided at the slip: its step is `slip.id`.
    fn prev() -> String {
        hex::encode(REQUEST)
    }

    fn envelope(call: Value, readers: &[Id], route_readers: &[Id]) -> Vec<u8> {
        envelope_with(call, readers, route_readers, json!([]))
    }

    fn envelope_with(
        call: Value,
        readers: &[Id],
        route_readers: &[Id],
        confirmed: Value,
    ) -> Vec<u8> {
        let hexes = |v: &[Id]| v.iter().map(hex::encode).collect::<Vec<_>>();
        let fence = json!({"group":"ana-handle","requestId":hex::encode(REQUEST),
            "step":prev(),"audienceVersion":4,"sourceVersion":"s",
            "rightsVersion":"r","route":{"do":"go","place":hex::encode([5u8; 16]),
            "readers":hexes(route_readers),"botIds":[hex::encode(BOT)]}});
        let message =
            json!({"kind":"pass","to":hex::encode(BOT),"call":call,"confirmed":confirmed});
        let commitment = digest(&json!({"fence":fence,"message":message})).unwrap();
        let op = digest(&json!([
            "group-ability",
            "ana-handle",
            hex::encode(REQUEST),
            prev(),
            "pass"
        ]))
        .unwrap();
        serde_json::to_vec(
            &json!({"v":1,"opId":op,"commitment":commitment,"fence":fence,
            "message":message,"epoch":2,"readers":hexes(readers),
            "bots":[hex::encode(BOT)],"owner":hex::encode(ANA)}),
        )
        .unwrap()
    }

    fn checked(data: &[u8], author: Id, input: &Hash) -> Result<Option<Handoff>> {
        let res = wire::resource("work");
        check(
            data,
            author,
            ANA,
            REQUEST,
            &prev(),
            BOT,
            ("create_event", &res, input),
        )
    }

    /// Shared with desktop: the same call and hex there (`inputs.ts`
    /// `digest(call)`, SHA-256 of `run/json.ts` `stableStringify`), computed
    /// with that exact code. Non-ASCII text stays as is, as `JSON.stringify`
    /// leaves it.
    #[test]
    fn pass_input_is_the_desktop_digest_of_the_call() {
        let create = json!({"ability":"create_event","resource":"Work calendar",
            "input":{"start":1767225600000u64,"end":1767229200000u64,
                "title":"Plan \u{201c}Q1\u{201d} \u{2013} caf\u{e9}",
                "invitees":["ana@example.test","kim@example.test"]}});
        assert_eq!(
            hex::encode(pass_input(&create).unwrap()),
            "a0f160fa160bd4365b870d1dead25418a2e649cabb53b5a9e37c1c143d25534f"
        );
        let free = json!({"ability":"free_busy","resource":"Work calendar",
            "input":{"start":1767225600000u64,"end":1767830400000u64}});
        assert_eq!(
            hex::encode(pass_input(&free).unwrap()),
            "a72ae1672133ead091c0ca006a078c7d37edb9cb4f20c4f4ddd94de40e22298b"
        );
    }

    #[test]
    fn the_handoff_for_this_pass_binds_its_exact_call() {
        let input = pass_input(&call()).unwrap();
        let h = checked(&envelope(call(), &[ANA, KIM], &[ANA, KIM]), ANA, &input)
            .unwrap()
            .expect("this pass's handoff");
        assert_eq!(h.call, call());
        assert_eq!(h.epoch, 2);
    }

    #[test]
    fn a_changed_call_is_cannot_check_not_a_retry() {
        // The pass signed one call; the handoff carries another title.
        let input = pass_input(&call()).unwrap();
        let mut other = call();
        other["input"]["title"] = json!("Other");
        assert_eq!(
            checked(&envelope(other, &[ANA, KIM], &[ANA, KIM]), ANA, &input).err(),
            Some(CANNOT_CHECK)
        );
        // Another calendar than the pass's resource.
        let mut moved = call();
        moved["resource"] = json!("home");
        let input = pass_input(&moved).unwrap();
        assert_eq!(
            checked(&envelope(moved, &[ANA, KIM], &[ANA, KIM]), ANA, &input).err(),
            Some(CANNOT_CHECK)
        );
    }

    #[test]
    fn only_the_passing_bots_owner_hands_off_to_the_routed_readers() {
        let input = pass_input(&call()).unwrap();
        // Written by someone else than the bot that signed the pass.
        let data = envelope(call(), &[ANA, KIM], &[ANA, KIM]);
        assert_eq!(checked(&data, KIM, &input).err(), Some(CANNOT_CHECK));
        // Sealed to readers the route didn't choose.
        let data = envelope(call(), &[ANA, KIM], &[ANA]);
        assert_eq!(checked(&data, ANA, &input).err(), Some(CANNOT_CHECK));
        // A tampered commitment.
        let mut env: Value = serde_json::from_slice(&envelope(call(), &[ANA], &[ANA])).unwrap();
        env["commitment"] = json!("00");
        let data = serde_json::to_vec(&env).unwrap();
        assert_eq!(checked(&data, ANA, &input).err(), Some(CANNOT_CHECK));
    }

    #[test]
    fn another_request_or_step_is_not_this_handoff() {
        let input = pass_input(&call()).unwrap();
        let data = envelope(call(), &[ANA], &[ANA]);
        let res = wire::resource("work");
        let pass = ("create_event", &res, &input);
        assert_eq!(
            check(&data, ANA, ANA, [8; 16], &prev(), BOT, pass),
            Ok(None)
        );
        assert_eq!(check(&data, ANA, ANA, REQUEST, "0000", BOT, pass), Ok(None));
        assert_eq!(
            check(&data, ANA, ANA, REQUEST, &prev(), [6; 16], pass),
            Ok(None)
        );
        assert_eq!(
            check(b"not json", ANA, ANA, REQUEST, &prev(), BOT, pass),
            Ok(None)
        );
    }

    fn confirmation(input: &str) -> Value {
        json!({"by":hex::encode(ANA),"request":hex::encode(REQUEST),"step":prev(),
            "do":"pass","bot":hex::encode(BOT),"ability":"create_event","resource":"work",
            "input":input,"receivers":[hex::encode(ANA)],"audienceVersion":4,
            "rightsVersion":"r","sourceVersion":"s","expires":99})
    }

    #[test]
    fn each_confirmation_names_exactly_this_pass() {
        let input = pass_input(&call()).unwrap();
        let good = confirmation(&digest(&call()).unwrap());
        let data = envelope_with(call(), &[ANA], &[ANA], json!([good]));
        let h = checked(&data, ANA, &input).unwrap().expect("binds");
        assert_eq!(h.confirmed, json!([good]));
        // A confirmation of another input (or step) doesn't carry over.
        let data = envelope_with(call(), &[ANA], &[ANA], json!([confirmation("00")]));
        assert_eq!(checked(&data, ANA, &input).err(), Some(CANNOT_CHECK));
        let mut other = good.clone();
        other["step"] = json!("ff");
        let data = envelope_with(call(), &[ANA], &[ANA], json!([other]));
        assert_eq!(checked(&data, ANA, &input).err(), Some(CANNOT_CHECK));
    }

    fn chain() -> Chain {
        let res = wire::resource("work");
        Chain {
            slip: wire::Slip {
                group: [4; 16],
                request: REQUEST,
                asker: ANA,
                bot: [6; 16],
                place: [5; 16],
                question: [8; 16],
                at: 1,
            },
            steps: vec![wire::Step {
                group: [4; 16],
                request: REQUEST,
                previous: [1; 32],
                action: Move::Pass {
                    from: [6; 16],
                    to: BOT,
                    ability: "create_event".into(),
                    resource: res,
                    input: pass_input(&call()).unwrap(),
                },
            }],
            links: vec![[1; 32], [2; 32]],
        }
    }

    fn handoff(confirmed: Value) -> Handoff {
        Handoff {
            fence: json!({}),
            call: call(),
            confirmed,
            epoch: 2,
            readers: vec![],
            bots: vec![],
        }
    }

    #[test]
    fn steps_have_the_desktop_ids_resource_input_and_confirmations() {
        let c = chain();
        let h = handoff(json!([confirmation("x")]));
        let steps = steps_json(&c, 1, &[(0, &h)]).unwrap();
        assert_eq!(
            steps,
            vec![
                json!({"id":hex::encode([2u8; 32]),"previous":hex::encode(REQUEST),
                "kind":"pass","to":hex::encode(BOT),"ability":"create_event",
                "resource":"work","input":digest(&call()).unwrap(),
                "confirmed":[confirmation("x")]})
            ]
        );
        // A pass whose handoff isn't known here can't be projected.
        assert_eq!(steps_json(&c, 1, &[]).err(), Some(CANNOT_CHECK));
        // Before the pass: no steps, nothing needed.
        assert_eq!(steps_json(&c, 0, &[]).unwrap(), Vec::<Value>::new());
    }

    #[test]
    fn the_receive_header_carries_every_step_the_call_item_and_content() {
        let c = chain();
        let r = Returned {
            mine: handoff(json!([])),
            item: json!({"id":"i1"}),
            content: "c1".into(),
        };
        let header = header_json(&c, &r).unwrap();
        assert_eq!(
            header["steps"],
            json!(steps_json(&c, 1, &[(0, &r.mine)]).unwrap())
        );
        assert_eq!(header["call"], call());
        assert_eq!(header["item"], json!({"id":"i1"}));
        assert_eq!(header["content"], "c1");
        let request = request_json(&c, "h", 4, &[ANA], 0, &[]).unwrap();
        assert_eq!(request["steps"], json!([]));
        assert_eq!(request["slip"]["id"], hex::encode(REQUEST));
        assert_eq!(request["read"][0]["wordsBy"], hex::encode(ANA));
    }

    fn result_envelope(author: Id, route_readers: &[Id], readers: &[Id]) -> (Vec<u8>, Value) {
        let hexes = |v: &[Id]| v.iter().map(hex::encode).collect::<Vec<_>>();
        let route = json!({"do":"go","place":hex::encode([5u8; 16]),
            "readers":hexes(route_readers),"botIds":[hex::encode(BOT)]});
        let fence = json!({"group":"kim-handle","requestId":hex::encode(REQUEST),
            "step":hex::encode(PREV),"audienceVersion":4,"sourceVersion":"s",
            "rightsVersion":"r","route":route});
        let message = json!({"kind":"result","data":{"slots":[]},"item":{"id":"i1"}});
        let commitment = digest(&json!({"fence":fence,"message":message})).unwrap();
        let op = digest(&json!([
            "group-ability",
            "kim-handle",
            hex::encode(REQUEST),
            hex::encode(PREV),
            "result"
        ]))
        .unwrap();
        let env = json!({"v":1,"opId":op,"commitment":commitment,"fence":fence,
            "message":message,"epoch":2,"readers":hexes(readers),
            "bots":[hex::encode(BOT)],"owner":hex::encode(author)});
        // The caller's own fence: its handle and versions, the same route.
        let mine = json!({"group":"ana-handle","requestId":hex::encode(REQUEST),
            "step":hex::encode(PREV),"audienceVersion":4,"route":route});
        (serde_json::to_vec(&env).unwrap(), mine)
    }

    #[test]
    fn a_returned_result_opens_only_from_the_bot_passed_to() {
        let (data, fence) = result_envelope(KIM, &[ANA, KIM], &[ANA, KIM]);
        let (out, epoch, _, _) = check_result(&data, KIM, KIM, REQUEST, &PREV, &fence)
            .unwrap()
            .expect("the result");
        assert_eq!(out, json!({"data":{"slots":[]},"item":{"id":"i1"}}));
        assert_eq!(epoch, 2);
        // Written by someone else than the owner of the bot passed to.
        assert_eq!(
            check_result(&data, ANA, KIM, REQUEST, &PREV, &fence).err(),
            Some(CANNOT_CHECK)
        );
        // Sealed to readers the route didn't name.
        let (data, fence) = result_envelope(KIM, &[ANA], &[ANA, KIM]);
        assert_eq!(
            check_result(&data, KIM, KIM, REQUEST, &PREV, &fence).err(),
            Some(CANNOT_CHECK)
        );
    }

    #[test]
    fn a_result_for_another_route_or_step_is_not_opened() {
        let (data, mut fence) = result_envelope(KIM, &[ANA, KIM], &[ANA, KIM]);
        // Another step or request: not this result at all.
        assert_eq!(
            check_result(&data, KIM, KIM, REQUEST, &[1; 32], &fence),
            Ok(None)
        );
        assert_eq!(
            check_result(&data, KIM, KIM, [8; 16], &PREV, &fence),
            Ok(None)
        );
        // The caller's fence moved on (another audience): it doesn't bind.
        fence["audienceVersion"] = json!(5);
        assert_eq!(
            check_result(&data, KIM, KIM, REQUEST, &PREV, &fence).err(),
            Some(CANNOT_CHECK)
        );
    }
}
