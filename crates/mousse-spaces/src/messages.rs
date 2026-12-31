//! A person's requests about messages: send one, change one, react to one,
//! and read them whole, as they stand now (`wire::messages`).
use crate::dispatch::Features;
use spaces_core::wire::{
    change::Change,
    ensure,
    files::RECORD,
    messages::{self, Get, List, Outcome, Place, ROOM},
    optional_bytes, optional_id,
    reactions::React,
    Fields, Invalid,
    Value::{Array, Bytes},
};
use spaces_store::{Extra, NewWords, RemoteSession};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Answer one of these requests. `None`: `kind` is another one. Kept out of
/// line so the dispatch frame stays small.
#[inline(never)]
pub(crate) fn respond(
    session: &RemoteSession<'_>,
    kind: &str,
    body: &[u8],
    features: &Features,
    now: u64,
) -> Result<Option<Vec<u8>>> {
    Ok(Some(match kind {
        "send" => send(session, body, features, now)?,
        messages::LIST => session.listing(&List::decode(body)?, ROOM, now)?.encode(),
        messages::GET => {
            let ask = Get::decode(body)?;
            let got = session.messages(ask.channel, &ask.messages, ROOM, now)?;
            got.encode()
        }
        messages::REACTIONS => {
            let (channel, message, after) = messages::decode_reactions(body)?;
            let part = session.reactions(channel, message, after, ROOM, now)?;
            part.encode()
        }
        messages::CHANGE => {
            let (signed, words, upload) = messages::decode_change(body)?;
            let words = match (&words, upload) {
                (Some(text), _) => Some(NewWords::Text(text)),
                (None, upload) => upload.map(NewWords::Upload),
            };
            let outcome = session.change(&signed, words, now)?;
            let (change, _) = Change::verify(&signed)?;
            became(outcome, session.place(change.channel)?)
        }
        "react" => {
            let r = React::decode(body)?;
            let outcome = session.react(r.channel, r.message, &r.emoji, r.on, now)?;
            became(outcome, session.place(r.channel)?)
        }
        _ => return Ok(None),
    }))
}

/// The message comes with it, as much of it as there is room for.
fn became(mut outcome: Outcome, place: Place) -> Vec<u8> {
    if let Outcome::Saved(m) | Outcome::Changed(m) = &mut outcome {
        m.trim(ROOM);
    }
    outcome.encode(place)
}

/// 1 the signed message, 2 its annotation, 3 the signed file record with 4
/// its upload IDs in record order, 5 the mentions extension, 6 the record of
/// a long body with 7 its upload ID, 8 the context.
fn send(
    session: &RemoteSession<'_>,
    body: &[u8],
    features: &Features,
    now: u64,
) -> Result<Vec<u8>> {
    let mut f = Fields::decode(body)?;
    let signed = f.bytes(1)?;
    let meta = optional_bytes(&mut f, 2)?;
    // No count cap: the frame bounds the IDs.
    let files = match (optional_bytes(&mut f, 3)?, f.optional(4)) {
        (None, None) => None,
        (Some(record), Some(Array(ids))) => {
            let ids = ids.into_iter().map(|id| match id {
                Bytes(raw) => raw.try_into().map_err(|_| Invalid),
                _ => Err(Invalid),
            });
            Some((record, ids.collect::<std::result::Result<Vec<_>, _>>()?))
        }
        _ => return Err(Invalid.into()),
    };
    let extension = optional_bytes(&mut f, 5)?;
    let long = match (optional_bytes(&mut f, 6)?, optional_id(&mut f, 7)?) {
        (None, None) => None,
        (Some(record), Some(upload)) => Some((record, upload)),
        _ => return Err(Invalid.into()),
    };
    let context = optional_bytes(&mut f, 8)?;
    f.finish()?;
    // Only from a connection that agreed on them.
    ensure(extension.is_none() || features.unbounded)?;
    ensure(long.is_none() || features.parts)?;
    if files.is_some() && !features.files {
        return Err(spaces_store::Error::Request.into());
    }
    // The format bound, and the only `limit` for files.
    if files.as_ref().is_some_and(|(r, _)| r.len() > RECORD) {
        return Err(spaces_store::Error::from(spaces_core::Error::Limit).into());
    }
    let extra = Extra {
        extension: extension.as_deref(),
        context: context.as_deref(),
        files: files
            .as_ref()
            .map(|(r, ids)| (r.as_slice(), ids.as_slice())),
        body: long.as_ref().map(|(r, upload)| (r.as_slice(), *upload)),
    };
    let ack = session.send_records(&signed, meta.as_deref(), extra, now)?;
    Ok(crate::bot::ack_body(&ack))
}
