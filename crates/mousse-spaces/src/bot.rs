//! Requests on an authenticated `bot` socket. A bot lists and reads its
//! channels, reads who asks it, and replies. Nothing else.
use crate::gate::GateAnswers;
use spaces_core::wire::{
    self, bots, bytes, directory, ensure,
    messages::{self, Get, List, ROOM},
    optional_bytes, pack, text, Fields, Frame,
    Value::*,
};
use spaces_store::{BotSession, Extra};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The `ok` body for a bot login: bot ID, owner member, revision and mode.
pub(crate) fn opened(session: &BotSession<'_>) -> Result<Vec<u8>> {
    let me = session.identity()?;
    Ok(pack(vec![
        (1, bytes(&me.bot)),
        (2, bytes(&me.owner)),
        (6, Uint(me.revision)),
        (7, text("bot")),
    ]))
}

/// Answer one request on a bot socket. Kept out of line so the dispatch
/// frame stays small in debug builds.
#[inline(never)]
pub(crate) fn respond(
    session: BotSession<'_>,
    kind: &str,
    r: &Frame,
    now: u64,
    features: &crate::dispatch::Features,
) -> Result<Vec<u8>> {
    // A Group bot in a keeper-named Group: its right counts only as confirmed
    // at the gate's verified head (D5), asked at commit. A personal bot: its
    // owner's authorization (D2/D3).
    let rights = || {
        crate::gate_config::ensure_bot(&session);
        GateAnswers {
            group: session.group(),
        }
    };
    Ok(match kind {
        "channel.list" => {
            let (list, after, limit) = directory::List::parse(kind, &r.body)?;
            ensure(list == directory::List::Channels)?;
            let mut page = session.channel_list(after, limit)?;
            for item in &mut page.items {
                features.shown(&mut item.name);
            }
            features.fit(&mut page, wire::CONTROL);
            page.encode()
        }
        messages::LIST => session
            .listing(&List::decode(&r.body)?, ROOM, now)?
            .encode(),
        messages::GET => {
            let ask = Get::decode(&r.body)?;
            let got = session.messages(ask.channel, &ask.messages, ROOM, now)?;
            got.encode()
        }
        bots::FEED => session
            .feed(&bots::Ask::decode(&r.body)?, ROOM, now)?
            .encode(),
        bots::CHECK => {
            let (channel, reply) = bots::decode_check(&r.body)?;
            session.check(channel, &reply, Some(&mut rights()), now)?;
            pack(vec![])
        }
        // A bot reads the long bodies of messages it can read (`parts-v1`).
        "body.read" if features.parts => {
            crate::body::read(&r.body, |c, m, o| Ok(session.body_read(c, m, o, now)?))?
        }
        // A bot reads the files of a mention of it (`files-v1`), and never uploads.
        "file.read" if features.files => {
            crate::files::read(
                &r.body,
                |c, m, i, o| Ok(session.file_read(c, m, i, o, now)?),
            )?
        }
        "send" => {
            let mut f = Fields::decode(&r.body)?;
            let (signed, meta) = (f.bytes(1)?, f.bytes(2)?);
            let reply = bots::Reply::read(&mut f)?;
            let extension = optional_bytes(&mut f, 5)?;
            let context = optional_bytes(&mut f, 8)?;
            f.finish()?;
            // The mentions extension, only from a connection that agreed on it.
            ensure(extension.is_none() || features.unbounded)?;
            let extra = Extra {
                extension: extension.as_deref(),
                context: context.as_deref(),
                ..Extra::default()
            };
            let ack = session.send(&signed, &meta, extra, &reply, Some(&mut rights()), now)?;
            ack_body(&ack)
        }
        // Resolve a lost acknowledgement by message ID; never sends. An
        // unknown ID gets an empty reply, so the same draft may be sent again.
        "send.status" => {
            let mut f = Fields::decode(&r.body)?;
            let id = f.fixed(1)?;
            f.finish()?;
            match session.sent(id)? {
                Some(sent) => {
                    let mut body = ack_fields(&sent.ack);
                    // Retention removed the reply after it committed.
                    body.push((5, Uint(u64::from(sent.purged))));
                    pack(body)
                }
                None => pack(vec![]),
            }
        }
        _ => return Err(wire::Invalid.into()),
    })
}

fn ack_fields(ack: &spaces_store::Ack) -> Vec<(u64, wire::Value)> {
    vec![
        (1, bytes(&ack.id)),
        (2, Uint(ack.seq)),
        (3, Uint(ack.seq)),
        (4, Uint(ack.committed)),
    ]
}

pub(crate) fn ack_body(ack: &spaces_store::Ack) -> Vec<u8> {
    pack(ack_fields(ack))
}
