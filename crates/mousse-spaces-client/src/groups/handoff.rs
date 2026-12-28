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
//! - `fence.requestId` is the request, `fence.step` the pass's predecessor
//!   link (the step the pass was decided at), `message.to` this bot;
//! - its commitment and opId recompute from what it carries;
//! - it was written by the member whose bot signed the pass (the reply's
//!   signed author), and that member is its `owner`;
//! - the call is the pass's ability, `resource(call.resource)` is the pass's
//!   resource, and **the pass's signed input digest is SHA-256 of the
//!   canonical call** (desktop `inputs.ts` `digest(call)`; `Values` has no
//!   text, so it can't carry a title or invitees). Any mismatch for this
//!   pass is `cannot_check`; no envelope yet is `unavailable` (retry).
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
use spaces_core::Id;

const CANNOT_CHECK: Failure = Failure("cannot_check");
const ENVELOPE: u64 = 1;
/// PENDING review: how long a delegated step holds without a confirmation
/// that sets its own expiry, from the asker's signed slip time.
pub(crate) const STEP_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;
/// Replies read from one conversation while looking for a handoff.
const MAX_READ: usize = 4096;

fn ensure(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(CANNOT_CHECK)
    }
}

/// The pass's signed input for a calendar call: SHA-256 of the canonical call.
pub(crate) fn pass_input(call: &Value) -> Result<wire::Hash> {
    let d = hex::decode(digest(call)?).map_err(|_| CANNOT_CHECK)?;
    d.try_into().map_err(|_| CANNOT_CHECK)
}

/// The pass a chain ends with, to `bot`: its predecessor link and fields.
pub(crate) fn last_pass(
    chain: &Chain,
    bot: Id,
) -> Option<(wire::Hash, String, wire::Hash, wire::Hash, Id)> {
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
    previous: &wire::Hash,
    bot: Id,
    pass: (&str, &wire::Hash, &wire::Hash),
) -> Result<Option<Handoff>> {
    let Ok(env) = serde_json::from_slice::<Value>(data) else {
        return Ok(None);
    };
    let (fence, message) = (&env["fence"], &env["message"]);
    let mine = env["v"] == ENVELOPE
        && message["kind"] == "pass"
        && fence["requestId"] == hex::encode(request)
        && fence["step"] == hex::encode(previous)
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

/// The desktop `PolicyRequest` of a verified chain, under this profile's
/// handle for the Group. People are their member IDs (stays).
/// `read` is the one item the request read: the asker's signed question,
/// read by the request conversation's live verified readers.
pub(crate) fn request_json(chain: &Chain, handle: &str, audience: u64, readers: &[Id]) -> Value {
    let s = &chain.slip;
    let steps: Vec<Value> = chain
        .steps
        .iter()
        .enumerate()
        .map(|(i, step)| {
            let id = hex::encode(chain.links[i + 1]);
            let previous = hex::encode(step.previous);
            match &step.action {
                Move::Steer { by } => json!({"id":id,"previous":previous,"kind":"steer",
                    "by":hex::encode(by)}),
                Move::Pass {
                    to,
                    ability,
                    resource,
                    input,
                    ..
                } => json!({"id":id,"previous":previous,"kind":"pass","to":hex::encode(to),
                    "ability":ability,"resource":hex::encode(resource),"input":hex::encode(input)}),
            }
        })
        .collect();
    json!({"verified":true,"session":"group",
        "slip":{"id":hex::encode(s.request),"group":handle,"asker":hex::encode(s.asker),
            "bot":hex::encode(s.bot),"place":hex::encode(s.place),"question":hex::encode(s.question)},
        "steps":steps,
        "read":[{"id":hex::encode(s.question),"group":handle,"place":hex::encode(s.place),
            "readers":readers.iter().map(hex::encode).collect::<Vec<_>>(),"from":[],
            "wordsBy":hex::encode(s.asker)}],
        "audienceVersion":audience})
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
    let (previous, ability, resource, input, from) =
        last_pass(chain, bot).ok_or(Failure("not_available"))?;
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
    let mut after = 0;
    let mut read = 0usize;
    let mut found: Option<Handoff> = None;
    loop {
        let opened = client.private_open(conversation, after, &seal).await?;
        if opened.replies.is_empty() {
            break;
        }
        for r in &opened.replies {
            after = after.max(r.seq);
            read += 1;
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
        ensure(read <= MAX_READ)?;
    }
    Ok(found.map(|h| (h, now)))
}

// ——— Receive: the returned result ———

/// One sealed reply's envelope checked as the `result` for this request and
/// step (the pass from this profile's bot). `Ok(None)`: not it. `Err`: it
/// claims to be and doesn't bind. `to_owner` owns the bot passed to;
/// `fence` is the caller's, whose route and audience must be the sealed ones.
pub(crate) fn check_result(
    data: &[u8],
    author: Id,
    to_owner: Id,
    request: Id,
    step: &wire::Hash,
    fence: &Value,
) -> Result<Option<(Value, u64, Vec<String>, Vec<String>)>> {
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
    ensure(
        sealed["route"] == fence["route"] && sealed["audienceVersion"] == fence["audienceVersion"],
    )?;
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
        json!({"data": message["data"], "item": message["item"]}),
        epoch,
        readers,
        bots,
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
    step: &wire::Hash,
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
    let (mut after, mut read, mut found) = (0, 0usize, None::<Value>);
    loop {
        let opened = client.private_open(conversation, after, &seal).await?;
        if opened.replies.is_empty() {
            break;
        }
        for r in &opened.replies {
            after = after.max(r.seq);
            read += 1;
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
        ensure(read <= MAX_READ)?;
    }
    found.ok_or(crate::UNAVAILABLE)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST: Id = [2; 16];
    const BOT: Id = [7; 16];
    const ANA: Id = [1; 16];
    const KIM: Id = [3; 16];
    const PREV: wire::Hash = [9; 32];

    fn call() -> Value {
        json!({"ability":"create_event","resource":"work",
            "input":{"start":1,"end":2,"title":"Plan","invitees":["a@x.test"]}})
    }

    /// The envelope `publication.commit` seals for a pass, as Ana sends it.
    fn envelope(call: Value, readers: &[Id], route_readers: &[Id]) -> Vec<u8> {
        let hexes = |v: &[Id]| v.iter().map(hex::encode).collect::<Vec<_>>();
        let fence = json!({"group":"ana-handle","requestId":hex::encode(REQUEST),
            "step":hex::encode(PREV),"audienceVersion":4,"sourceVersion":"s",
            "rightsVersion":"r","route":{"do":"go","place":hex::encode([5u8; 16]),
            "readers":hexes(route_readers),"botIds":[hex::encode(BOT)]}});
        let message = json!({"kind":"pass","to":hex::encode(BOT),"call":call,"confirmed":[]});
        let commitment = digest(&json!({"fence":fence,"message":message})).unwrap();
        let op = digest(&json!([
            "group-ability",
            "ana-handle",
            hex::encode(REQUEST),
            hex::encode(PREV),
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

    fn checked(data: &[u8], author: Id, input: &wire::Hash) -> Result<Option<Handoff>> {
        let res = wire::resource("work");
        check(
            data,
            author,
            ANA,
            REQUEST,
            &PREV,
            BOT,
            ("create_event", &res, input),
        )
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
        assert_eq!(check(&data, ANA, ANA, [8; 16], &PREV, BOT, pass), Ok(None));
        assert_eq!(
            check(&data, ANA, ANA, REQUEST, &[1; 32], BOT, pass),
            Ok(None)
        );
        assert_eq!(
            check(&data, ANA, ANA, REQUEST, &PREV, [6; 16], pass),
            Ok(None)
        );
        assert_eq!(
            check(b"not json", ANA, ANA, REQUEST, &PREV, BOT, pass),
            Ok(None)
        );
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
