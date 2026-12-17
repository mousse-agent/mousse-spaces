//! Live delivery: a subscribed socket receives new messages and change notices.
//!
//! Every poll re-authorizes the session the same way a request does, so a
//! removed member, revoked device or narrowed channel gets nothing committed
//! after the barrier. Delivery resumes from a per-channel cursor: catch-up and
//! live events come from the same ascending query, so there are no gaps and
//! no duplicates.
use super::{failure, Backend, Engine, Live, Result, State};
use spaces_core::{
    wire::{self, bytes, ensure, pack, text, Fields, Frame, Login, Value::*},
    Id,
};
use spaces_store::RemoteSession;
use std::time::{SystemTime, UNIX_EPOCH};

/// Channels per subscription.
pub(crate) const CHANNELS: usize = 8;
/// Messages per channel in one poll; a full batch polls again.
const BATCH: u64 = 12;

pub(crate) struct Subscription {
    request: Id,
    group: Id,
    channels: Vec<(Id, u64)>,
    revision: u64,
}

impl Engine {
    /// Authorize the session the same way `dispatch` does for every request.
    fn live_session(&mut self, state: &State, now: u64) -> Result<RemoteSession<'_>> {
        let State::Active { proof, grant, .. } = state else {
            return Err(wire::Invalid.into());
        };
        match (&mut self.backend, grant.as_deref().copied()) {
            (
                Backend::Managed(m),
                Some(Live {
                    grant,
                    history_days,
                }),
            ) => {
                let a = m
                    .assignments
                    .current(grant.receipt.space_id, grant.receipt.epoch, now)?;
                ensure(a.limits == grant.limits && a.history_days == history_days)?;
                Ok(m.store.authorized(grant)?)
            }
            (Backend::Standalone { store, .. }, None)
                if !matches!(proof.login(), Login::Creator) =>
            {
                Ok(store.remote(proof)?)
            }
            _ => Err(wire::Invalid.into()),
        }
    }

    /// Handle `subscribe`. On success the socket carries only events from now on.
    pub fn subscribe(&mut self, state: &mut State, r: Frame) -> (Frame, Option<Subscription>) {
        let established =
            matches!(&*state, State::Active { proof, .. } if proof.group() == r.group);
        let (kind, body, sub) = match self.try_subscribe(state, &r) {
            Ok((body, sub)) => ("ok", body, Some(sub)),
            Err(err) => {
                let (code, retry) = failure(err.downcast_ref::<spaces_store::Error>(), established);
                *state = State::Closed;
                ("error", pack(vec![(1, text(code)), (2, Uint(retry))]), None)
            }
        };
        let reply = Frame {
            id: r.id,
            group: r.group,
            kind: kind.into(),
            body,
        };
        (reply, sub)
    }

    fn try_subscribe(&mut self, state: &State, r: &Frame) -> Result<(Vec<u8>, Subscription)> {
        let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        let group = r.group.ok_or(wire::Invalid)?;
        ensure(matches!(state, State::Active { proof, .. } if proof.group() == Some(group)))?;
        let mut f = Fields::decode(&r.body)?;
        let list = f.array(1)?;
        f.finish()?;
        ensure((1..=CHANNELS).contains(&list.len()))?;
        let mut channels: Vec<(Id, u64)> = Vec::new();
        for item in list {
            let mut c = Fields::from_value(item)?;
            let id = c.fixed(1)?;
            let after = wire::count(&mut c, 2)?;
            c.finish()?;
            ensure(channels.iter().all(|(seen, _)| *seen != id))?;
            channels.push((id, after));
        }
        let session = self.live_session(state, now)?;
        let mut heads = Vec::new();
        for (id, after) in &channels {
            // Checks access and that the cursor is not ahead of the channel.
            let head = session.since(*id, *after, 1)?.head;
            ensure(*after <= head)?;
            heads.push(Map(vec![(1, bytes(id)), (2, Uint(head))]));
        }
        let revision = session.revision()?;
        let body = pack(vec![(1, Uint(revision)), (2, Array(heads))]);
        Ok((
            body,
            Subscription {
                request: r.id,
                group,
                channels,
                revision,
            },
        ))
    }

    /// Collect pending events. `Err` means access ended: close the socket.
    /// The flag asks for another poll because a batch was full.
    pub fn events(&mut self, state: &State, sub: &mut Subscription) -> Result<(Vec<Frame>, bool)> {
        let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        let session = self.live_session(state, now)?;
        let mut out = Vec::new();
        let mut more = false;
        let frame = |body| Frame {
            kind: "event".into(),
            id: sub.request,
            group: Some(sub.group),
            body,
        };
        let revision = session.revision()?;
        if revision != sub.revision {
            sub.revision = revision;
            out.push(frame(pack(vec![(1, text("changed")), (6, Uint(revision))])));
        }
        for (channel, after) in &mut sub.channels {
            let page = session.since(*channel, *after, BATCH)?;
            more |= page.rows.len() as u64 == BATCH;
            for row in page.rows {
                ensure(row.seq == *after + 1)?;
                *after = row.seq;
                out.push(frame(pack(vec![
                    (1, text("message")),
                    (2, bytes(channel)),
                    (3, Uint(row.seq)),
                    (4, Uint(row.committed)),
                    (5, Bytes(row.signed)),
                ])));
            }
        }
        Ok((out, more))
    }
}
