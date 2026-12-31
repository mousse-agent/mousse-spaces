//! `message.watch`: what is new in each watched channel, from where the device
//! left it. A poll reads on from the last event that was sent, so catching up
//! and live are one stream (`Session::news`).
use super::{
    live::{told, Events, Mark, Subscription},
    Engine, ResetRequired, Result, State,
};
use spaces_core::{
    wire::{
        self, bytes, ensure,
        messages::{self, Place, ROOM},
        pack, text, Frame,
        Value::*,
    },
    Error::Denied,
    Id,
};
use spaces_store::RemoteSession;
use std::{
    collections::{BTreeSet, HashSet},
    time::{SystemTime, UNIX_EPOCH},
};

/// Encoded bytes in one poll before the rest waits for the next.
const BATCH: usize = 1 << 20;

/// One channel of a watch, as its device was told of it.
pub(crate) struct Watching {
    pub(super) channel: Id,
    pub(super) place: Place,
    pub(super) floor: u64,
}

impl Engine {
    /// The subscription starts with the last part of a watch.
    pub(super) fn try_watch(
        &self,
        state: &mut State,
        r: &Frame,
    ) -> Result<(Vec<u8>, Option<Subscription>)> {
        let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        let group = r.group.ok_or(wire::Invalid)?;
        ensure(state.group() == Some(group))?;
        let (asked, last, more) = messages::decode_watch(&r.body)?;
        let session = self.live_session(state, now)?;
        // The changes of the Group since its last revision are told again,
        // unless the server has none that old, or never got that far.
        let revision = session.revision()?;
        let last = last.unwrap_or(revision);
        if last > revision || last < session.visibility_floor()? {
            return Err(ResetRequired.into());
        }
        let watched = asked
            .into_iter()
            .map(|(channel, place)| Ok(session.watch(channel, place, now)?))
            .collect::<Result<Vec<_>>>()?;
        let (member_id, private) = (session.read_positions(&[])?.0, told(&session)?);
        let body = messages::watching(revision, &watched);
        let State::Active { watching, .. } = state else {
            return Err(wire::Invalid.into());
        };
        watching.extend(watched.into_iter().map(|w| Watching {
            channel: w.channel,
            place: w.place,
            floor: w.floor,
        }));
        let mut seen = HashSet::with_capacity(watching.len());
        ensure(watching.iter().all(|w| seen.insert(w.channel)))?;
        if more {
            return Ok((body, None));
        }
        let sub = Subscription {
            request: r.id,
            group,
            channels: Vec::new(),
            revision: last,
            member_id,
            last_reads: Vec::new(),
            read_sync: true,
            watch_resume: true,
            stream: std::mem::take(watching),
            next_channel: 0,
            visible_channels: None,
            log: Some(None),
            private: Some(private),
            reactions: None,
        };
        Ok((body, Some(sub)))
    }
}

/// Add what the watched channels have to say. `true`: there is more.
pub(super) fn events(
    session: &RemoteSession<'_>,
    sub: &mut Subscription,
    gone: &BTreeSet<Id>,
    out: &mut Events,
    now: u64,
) -> Result<bool> {
    let (request, group) = (sub.request, sub.group);
    let mut used = 0;
    let mut push = |body, mark| {
        let event = Frame {
            kind: "event".into(),
            id: request,
            group: Some(group),
            body,
        }
        .encode();
        used += event.len();
        out.push((event, mark));
        used
    };
    let mut more = false;
    let start = sub.next_channel % sub.stream.len();
    for i in (start..sub.stream.len()).chain(0..start) {
        let Watching {
            channel,
            place,
            floor,
        } = sub.stream[i];
        if gone.contains(&channel) {
            continue;
        }
        let news = match session.news(channel, place, ROOM, now) {
            Ok(Some(news)) => news,
            // The Group's file was replaced by an older one meanwhile.
            Ok(None) => return Err(ResetRequired.into()),
            // Lost this channel since the Group's revision was read. The next
            // poll says so.
            Err(spaces_store::Error::Policy(Denied)) if session.revision().is_ok() => continue,
            Err(e) => return Err(e.into()),
        };
        let mut full = 0;
        if news.floor > floor {
            let expired = pack(vec![
                (1, text("floor")),
                (2, bytes(&channel)),
                (3, Uint(news.floor)),
                (4, Bytes(place.encode())),
            ]);
            full = push(expired, Mark::Floor(channel, news.floor));
        }
        more |= news.more;
        if let Some(changes) = news.changes {
            full = push(changes.encode(channel), Mark::Place(channel, changes.place));
        }
        for read in news.reads {
            full = push(read.encode(), Mark::Place(channel, read.place));
        }
        if full >= BATCH {
            // The others come first in the next poll.
            sub.next_channel = i + 1;
            return Ok(true);
        }
    }
    Ok(more)
}
