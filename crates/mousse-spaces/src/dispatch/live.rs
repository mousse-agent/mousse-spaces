//! Live delivery: a watching socket receives new and changed messages and
//! change notices.
//!
//! Every poll re-authorizes the session the same way a request does, so a
//! removed member, revoked device or narrowed channel gets nothing committed
//! after the barrier. Each channel goes on from its place (`stream.rs`), so
//! there are no gaps.
use super::{failure, stream, stream::Watching, Backend, Engine, ResetRequired, Result, State};
use spaces_core::{
    wire::{self, bytes, ensure, messages::Place, pack, text, Frame, Login, Value::*},
    Id,
};
use spaces_store::RemoteSession;
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Encoded event bytes in one poll; the rest follows on the next poll.
pub(super) const BATCH: usize = 1 << 20;

/// What a sent event moves forward on the subscription.
pub(crate) enum Mark {
    Changed {
        revision: u64,
        removed: Vec<Id>,
    },
    /// One page of the changes up to `revision`, before the last: the
    /// acknowledged revision stays, and the next page starts after `after`.
    ChangedPage {
        revision: u64,
        after: Id,
        removed: Vec<Id>,
    },
    /// A private conversation as this reader was told of it.
    Private(Id, (u64, u64)),
    /// How far a device that watches a channel got.
    Place(Id, Place),
    /// The last expired number it was told.
    Floor(Id, u64),
}

/// Encoded event frames with what each moves forward once sent.
pub(crate) type Events = Vec<(Vec<u8>, Mark)>;

pub(crate) struct Subscription {
    pub(super) request: Id,
    pub(super) group: Id,
    pub(super) revision: u64,
    pub(super) member_id: Option<Id>,
    /// The watched channels, each from where its device left it.
    pub(super) stream: Vec<Watching>,
    /// When the next message of these channels expires (Unix ms).
    pub(super) expires: Option<u64>,
    /// Round-robin cursor so a busy channel cannot starve later channels.
    pub(super) next_channel: usize,
    /// While the changes up to a revision take more than one page: that
    /// revision and the last channel sent.
    pub(super) paging: Option<(u64, Id)>,
    /// Each private conversation this reader was told of, at (epoch, head).
    pub(super) private: BTreeMap<Id, (u64, u64)>,
}

/// The private conversations this reader knows of: those read through their
/// head. Any with an unread reply, also one sent while this watch was gone, is
/// told on the first poll, so a resumed watch misses none.
pub(super) fn told(session: &RemoteSession<'_>) -> Result<BTreeMap<Id, (u64, u64)>> {
    let marks = session.private_marks()?.into_iter();
    Ok(marks
        .filter(|m| m.read >= m.head)
        .map(|m| (m.conversation, (m.epoch, m.head)))
        .collect())
}

impl State {
    /// The Group of an established session.
    pub fn group(&self) -> Option<Id> {
        match self {
            State::Active { proof, .. } => proof.group(),
            _ => None,
        }
    }
}

impl Subscription {
    pub fn group(&self) -> Id {
        self.group
    }
    pub fn member_id(&self) -> Option<Id> {
        self.member_id
    }
    /// How long until a watched channel has lost a message by its age.
    pub fn expires_in(&self) -> Option<Duration> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        Some(Duration::from_millis(self.expires?).saturating_sub(now))
    }
    fn watching(&mut self, channel: Id) -> Option<&mut Watching> {
        self.stream.iter_mut().find(|w| w.channel == channel)
    }
    /// Record an event as sent. Unsent events are read again on the next poll.
    pub fn delivered(&mut self, mark: Mark) {
        match mark {
            Mark::ChangedPage {
                revision,
                after,
                removed,
            } => {
                self.paging = Some((revision, after));
                self.stream.retain(|w| !removed.contains(&w.channel));
            }
            Mark::Changed { revision, removed } => {
                (self.revision, self.paging) = (revision, None);
                self.stream.retain(|w| !removed.contains(&w.channel));
            }
            Mark::Private(conversation, at) => {
                self.private.insert(conversation, at);
            }
            Mark::Place(channel, place) => {
                if let Some(w) = self.watching(channel) {
                    w.place = place;
                }
            }
            Mark::Floor(channel, floor) => {
                if let Some(w) = self.watching(channel) {
                    w.floor = floor;
                }
            }
        }
    }
}

impl Engine {
    /// Authorize the session the same way `dispatch` does for every request.
    pub(super) fn live_session(&self, state: &State, now: u64) -> Result<RemoteSession<'_>> {
        let State::Active { proof, grant, .. } = state else {
            return Err(wire::Invalid.into());
        };
        match (&self.backend, grant.as_deref().copied()) {
            (Backend::Managed(m), Some(live)) => {
                ensure(!m.denials.denied_since(&live.endpoint_ref, live.denial_seq))?;
                let a = m.assignments.current(
                    live.grant.receipt.space_id,
                    live.grant.receipt.epoch,
                    now,
                )?;
                ensure(a.limits == live.grant.limits && a.history_days == live.history_days)?;
                let grant = live.effective_grant(&a, now, std::time::Instant::now());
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

    /// Handle `message.watch`. With a subscription the socket carries only
    /// events from now on. Without one, more parts of the watch follow, or
    /// `state` is closed.
    pub fn subscribe(&self, state: &mut State, r: Frame) -> (Frame, Option<Subscription>) {
        let established =
            matches!(&*state, State::Active { proof, .. } if proof.group() == r.group);
        let (kind, body, sub) = match self.try_watch(state, &r) {
            Ok((body, sub)) => ("ok", body, sub),
            Err(err) => {
                let (code, retry) = if err.is::<ResetRequired>() {
                    ("reset_required", 0)
                } else {
                    failure(
                        err.downcast_ref::<spaces_store::Error>(),
                        established,
                        false,
                    )
                };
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

    /// Collect pending events. `Err` means access ended: close the socket.
    /// The flag asks for another poll because a batch was full.
    pub fn events(&self, state: &State, sub: &mut Subscription) -> Result<(Events, bool)> {
        let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        let session = self.live_session(state, now)?;
        let mut out = Vec::new();
        let mut more = false;
        // Encoded event frames: the budget counts what goes on the wire.
        let (request, group) = (sub.request, sub.group);
        let frame = |body| {
            Frame {
                kind: "event".into(),
                id: request,
                group: Some(group),
                body,
            }
            .encode()
        };
        let revision = session.revision()?;
        if revision < sub.revision {
            return Err(ResetRequired.into());
        }
        let mut gone = Vec::new();
        if revision != sub.revision || sub.paging.is_some() {
            // From the visibility log, a page at a time: every page but the
            // last says more follow (field 9) and keeps the revision.
            let (upto, after) = sub.paging.unzip();
            let Some(page) = session.visibility_changes(sub.revision, upto, after)? else {
                return Err(ResetRequired.into());
            };
            let seen = page.channels.iter().partition(|(_, visible)| *visible);
            let (added, removed): (Vec<_>, Vec<_>) = seen;
            gone = removed.iter().map(|(id, _)| *id).collect();
            let mut fields = vec![(1, text("changed")), (6, Uint(page.revision))];
            for (field, channels) in [(7, added), (8, removed)] {
                if !channels.is_empty() {
                    let ids = channels.iter().map(|(id, _)| bytes(id)).collect();
                    fields.push((field, Array(ids)));
                }
            }
            let (revision, removed) = (page.revision, gone.clone());
            let mark = match page.next {
                Some(after) => {
                    fields.push((9, Uint(1)));
                    more = true;
                    Mark::ChangedPage {
                        revision,
                        after,
                        removed,
                    }
                }
                None => Mark::Changed { revision, removed },
            };
            out.push((frame(pack(fields)), mark));
        }
        more |= stream::events(&session, sub, &gone, &mut out, now)?;
        // Private conversations of this reader that changed since it was
        // told: a start, a reply, or a change of readers. The channel and the
        // conversation only, never words. A reader removed, and everyone
        // else, is never told: they are not readers of it now.
        let mut used: usize = out.iter().map(|(event, _)| event.len()).sum();
        let now = session.private_marks()?;
        sub.private
            .retain(|id, _| now.iter().any(|m| m.conversation == *id));
        for m in now {
            let at = (m.epoch, m.head);
            if sub.private.get(&m.conversation) == Some(&at) {
                continue;
            }
            let encoded = frame(pack(vec![
                (1, text("private")),
                (2, bytes(&m.channel)),
                (3, bytes(&m.conversation)),
            ]));
            used += encoded.len();
            if used > BATCH && !out.is_empty() {
                more = true;
                break;
            }
            out.push((encoded, Mark::Private(m.conversation, at)));
        }
        Ok((out, more))
    }
}
