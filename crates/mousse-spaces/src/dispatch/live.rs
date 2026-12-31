//! Live delivery: a subscribed socket receives new messages and change notices.
//!
//! Every poll re-authorizes the session the same way a request does, so a
//! removed member, revoked device or narrowed channel gets nothing committed
//! after the barrier. Delivery resumes from a per-channel cursor: catch-up and
//! live events come from the same ascending query, so there are no gaps and
//! no duplicates.
use super::{failure, stream, stream::Watching, Backend, Engine, Result, State};
use spaces_core::{
    wire::{self, bytes, ensure, messages::Place, pack, text, Fields, Frame, Login, Value::*},
    Id,
};
use spaces_store::RemoteSession;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{SystemTime, UNIX_EPOCH},
};

/// Messages per channel in one poll; a full batch polls again.
const BATCH: u64 = 12;
/// Encoded event bytes in one poll; the rest follows on the next poll.
const BATCH_BYTES: usize = 1 << 20;

/// What a sent event moves forward on the subscription.
pub(crate) enum Mark {
    Message(Id, u64),
    Changed {
        revision: u64,
        added: Vec<Id>,
        removed: Vec<Id>,
    },
    /// One page of the changes up to `revision`, before the last: the
    /// acknowledged revision stays, and the next page starts after `after`.
    ChangedPage {
        revision: u64,
        after: Id,
        added: Vec<Id>,
        removed: Vec<Id>,
    },
    Read(Id, u64),
    /// A private conversation as this reader was told of it.
    Private(Id, (u64, u64)),
    /// The Group's reaction change sequence this reader was told up to.
    Reaction(u64),
    /// How far a device that watches a channel got.
    Place(Id, Place),
    /// The last expired number it was told.
    Floor(Id, u64),
}

/// Visible channel IDs a `watch-resume` subscription keeps to tell changes.
/// Added and removed together are at most twice this, 17 bytes each, well
/// inside one event frame. Keeping more per watch would not scale.
pub(crate) const TRACKED: usize = 1024;

/// Encoded event frames with what each moves forward once sent.
pub(crate) type Events = Vec<(Vec<u8>, Mark)>;

pub(crate) struct Subscription {
    pub(super) request: Id,
    pub(super) group: Id,
    pub(super) channels: Vec<(Id, u64)>,
    pub(super) revision: u64,
    pub(super) member_id: Option<Id>,
    pub(super) last_reads: Vec<u64>,
    pub(super) read_sync: bool,
    pub(super) watch_resume: bool,
    /// The channels of a `message.watch`, each from where its device left it
    /// (`stream.rs`). `channels` is empty then.
    pub(super) stream: Vec<Watching>,
    /// Round-robin cursor so a busy channel cannot starve later channels.
    pub(super) next_channel: usize,
    /// Channels visible to this principal at the last acknowledged revision,
    /// for a `watch-resume` subscription to tell what was added or removed.
    /// `None` when there are more than [`TRACKED`]: such a watch is reset on
    /// the next change instead, and the client lists its channels again.
    /// Also `None` for a `watch-changes` watch, which needs no set.
    pub(super) visible_channels: Option<BTreeSet<Id>>,
    /// For a `watch-changes` subscription: the Group's visibility log tells
    /// what changed, and no channel set is kept. While the changes up to a
    /// revision take more than one page: that revision and the last channel
    /// sent.
    pub(super) log: Option<Option<(u64, Id)>>,
    /// For a client that reads `private` events: each private conversation
    /// this reader was told of, at (epoch, head). `None` for older clients.
    pub(super) private: Option<BTreeMap<Id, (u64, u64)>>,
    /// For a client that declared `reactions-v1`: the reaction change
    /// sequence told up to. Starts at the subscription; a gap is not replayed.
    pub(super) reactions: Option<u64>,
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
        self.read_sync.then_some(self.member_id).flatten()
    }
    fn watching(&mut self, channel: Id) -> Option<&mut Watching> {
        self.stream.iter_mut().find(|w| w.channel == channel)
    }
    /// Channels the client was told it gained or lost sight of.
    fn seen(&mut self, added: Vec<Id>, removed: Vec<Id>) {
        if let Some(visible) = self.visible_channels.as_mut() {
            visible.extend(added);
            for id in &removed {
                visible.remove(id);
            }
        }
        self.stream.retain(|w| !removed.contains(&w.channel));
        for id in &removed {
            if let Some(pos) = self.channels.iter().position(|(c, _)| c == id) {
                self.channels.remove(pos);
                if pos < self.last_reads.len() {
                    self.last_reads.remove(pos);
                }
            }
        }
    }

    /// Record an event as sent. Unsent events are read again on the next poll.
    pub fn delivered(&mut self, mark: Mark) {
        match mark {
            Mark::Message(channel, seq) => {
                if let Some((_, cur)) = self.channels.iter_mut().find(|(id, _)| *id == channel) {
                    *cur = seq;
                }
            }
            Mark::ChangedPage {
                revision,
                after,
                added,
                removed,
            } => {
                self.log = Some(Some((revision, after)));
                self.seen(added, removed);
            }
            Mark::Changed {
                revision,
                added,
                removed,
            } => {
                self.revision = revision;
                if self.log.is_some() {
                    self.log = Some(None);
                }
                self.seen(added, removed);
            }
            Mark::Read(channel, seq) => {
                if let Some(pos) = self.channels.iter().position(|(id, _)| *id == channel) {
                    if let Some(last) = self.last_reads.get_mut(pos) {
                        *last = (*last).max(seq);
                    }
                }
            }
            Mark::Private(conversation, at) => {
                if let Some(told) = self.private.as_mut() {
                    told.insert(conversation, at);
                }
            }
            Mark::Reaction(seq) => {
                if let Some(told) = self.reactions.as_mut() {
                    *told = (*told).max(seq);
                }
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

    /// Handle `subscribe` or `message.watch`. With a subscription the socket carries only events from
    /// now on. Without one, more parts of the watch follow, or `state` is closed.
    pub fn subscribe(&self, state: &mut State, r: Frame) -> (Frame, Option<Subscription>) {
        let established =
            matches!(&*state, State::Active { proof, .. } if proof.group() == r.group);
        let started = if r.kind == wire::messages::WATCH {
            self.try_watch(state, &r)
        } else {
            self.try_subscribe(state, &r)
                .map(|(body, sub)| (body, Some(sub)))
        };
        let (kind, body, sub) = match started {
            Ok((body, sub)) => ("ok", body, sub),
            Err(err) => {
                let (code, retry) = if err.is::<super::ResetRequired>() {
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

    fn try_subscribe(&self, state: &State, r: &Frame) -> Result<(Vec<u8>, Subscription)> {
        let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        let group = r.group.ok_or(wire::Invalid)?;
        let (read_sync, watch_resume, private, watch_changes, reactions) = match state {
            State::Active {
                proof, features, ..
            } if proof.group() == Some(group) => (
                features.read_sync,
                features.watch_resume,
                features.private,
                features.watch_resume && features.watch_changes,
                features.reactions,
            ),
            _ => return Err(wire::Invalid.into()),
        };
        let mut f = Fields::decode(&r.body)?;
        let list = f.array(1)?;
        let last_revision = if watch_resume {
            match f.optional(2) {
                None => None,
                Some(Uint(v)) if v <= wire::MAX => Some(v),
                _ => return Err(wire::Invalid.into()),
            }
        } else {
            None
        };
        f.finish()?;
        ensure(!list.is_empty())?;
        let mut requested: Vec<(Id, Option<u64>, Option<u64>)> = Vec::with_capacity(list.len());
        let mut seen = std::collections::HashSet::with_capacity(list.len());
        for item in list {
            let mut c = Fields::from_value(item)?;
            let id = c.fixed(1)?;
            let after = if watch_resume {
                match c.optional(2) {
                    None => None,
                    Some(Uint(v)) if v <= wire::MAX => Some(v),
                    _ => return Err(wire::Invalid.into()),
                }
            } else {
                Some(wire::count(&mut c, 2)?)
            };
            let last_read = if watch_resume {
                match c.optional(3) {
                    None => None,
                    Some(Uint(v)) if v <= wire::MAX => Some(v),
                    _ => return Err(wire::Invalid.into()),
                }
            } else {
                None
            };
            c.finish()?;
            ensure(seen.insert(id))?;
            requested.push((id, after, last_read));
        }
        let session = self.live_session(state, now)?;
        let revision = session.revision()?;
        if let Some(last_rev) = last_revision {
            if last_rev > revision {
                return Err(super::ResetRequired.into());
            }
        }
        let channel_ids: Vec<Id> = requested.iter().map(|(id, _, _)| *id).collect();
        let (member_id, last_reads) = if read_sync {
            session.read_positions(&channel_ids)?
        } else {
            (None, vec![0; requested.len()])
        };
        let mut channels = Vec::with_capacity(requested.len());
        let mut heads = Vec::with_capacity(requested.len());
        for (i, (id, after, last_read)) in requested.into_iter().enumerate() {
            // Checks access and reads the current head and retention floor.
            let page = session.since(id, after.unwrap_or(0), 1)?;
            if let Some(seq) = after {
                if seq > page.head {
                    return if watch_resume {
                        Err(super::ResetRequired.into())
                    } else {
                        Err(wire::Invalid.into())
                    };
                }
            }
            if read_sync {
                if let Some(lr) = last_read {
                    if lr > last_reads[i] {
                        return Err(super::ResetRequired.into());
                    }
                }
            }
            let start_after = after.unwrap_or(page.head);
            channels.push((id, start_after));
            let mut item = vec![(1, bytes(&id)), (2, Uint(page.head))];
            if watch_resume && read_sync && member_id.is_some() {
                item.push((3, Uint(last_reads[i])));
            }
            if watch_resume && page.floor > 0 {
                item.push((4, Uint(page.floor)));
            }
            heads.push(Map(item));
        }
        // With the log, changes are read from it, from the client's
        // revision when the log still has it, so changes it was not yet told
        // of (also a change cut off between pages) are told again. Older
        // than the log: start over. No channel set is kept.
        let (log, since) = if watch_changes {
            let floor = session.visibility_floor()?;
            let since = match last_revision {
                Some(r) if r < floor => return Err(super::ResetRequired.into()),
                Some(r) => r,
                None => revision,
            };
            (Some(None), since)
        } else {
            (None, revision)
        };
        let visible_channels = if log.is_some() {
            None
        } else if !watch_resume {
            Some(BTreeSet::new())
        } else {
            session
                .visible_channel_ids(TRACKED)?
                .map(|ids| ids.into_iter().collect())
        };
        let private = private.then(|| told(&session)).transpose()?;
        let reactions = if reactions {
            Some(session.reaction_head()?)
        } else {
            None
        };
        let body = pack(vec![(1, Uint(revision)), (2, Array(heads))]);
        Ok((
            body,
            Subscription {
                request: r.id,
                group,
                channels,
                revision: since,
                member_id,
                last_reads,
                read_sync,
                watch_resume,
                stream: Vec::new(),
                next_channel: 0,
                visible_channels,
                log,
                private,
                reactions,
            },
        ))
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
        if sub.watch_resume && revision < sub.revision {
            return Err(super::ResetRequired.into());
        }
        let mut removed_now: BTreeSet<Id> = BTreeSet::new();
        if let Some(paging) = sub
            .log
            .filter(|_| revision != sub.revision || sub.log.flatten().is_some())
        {
            // From the visibility log, a page at a time: every page but the
            // last says more follow (field 9) and keeps the revision.
            let (upto, after) = match paging {
                Some((upto, after)) => (Some(upto), Some(after)),
                None => (None, None),
            };
            let Some(page) = session.visibility_changes(sub.revision, upto, after)? else {
                return Err(super::ResetRequired.into());
            };
            let added: Vec<Id> = page.channels.iter().filter(|c| c.1).map(|c| c.0).collect();
            let removed: Vec<Id> = page.channels.iter().filter(|c| !c.1).map(|c| c.0).collect();
            removed_now.extend(removed.iter().copied());
            let mut fields = vec![(1, text("changed")), (6, Uint(page.revision))];
            if !added.is_empty() {
                fields.push((7, Array(added.iter().map(|id| bytes(id)).collect())));
            }
            if !removed.is_empty() {
                fields.push((8, Array(removed.iter().map(|id| bytes(id)).collect())));
            }
            let mark = match page.next {
                Some(after) => {
                    fields.push((9, Uint(1)));
                    more = true;
                    Mark::ChangedPage {
                        revision: page.revision,
                        after,
                        added,
                        removed,
                    }
                }
                None => Mark::Changed {
                    revision: page.revision,
                    added,
                    removed,
                },
            };
            out.push((frame(pack(fields)), mark));
        } else if revision != sub.revision {
            let (added, removed) = if sub.watch_resume {
                // More channels than one event can name: start over.
                let (Some(before), Some(now)) = (
                    sub.visible_channels.as_ref(),
                    session.visible_channel_ids(TRACKED)?,
                ) else {
                    return Err(super::ResetRequired.into());
                };
                let visible_now: BTreeSet<Id> = now.into_iter().collect();
                let added: Vec<Id> = visible_now.difference(before).copied().collect();
                let removed: Vec<Id> = before.difference(&visible_now).copied().collect();
                for id in &removed {
                    removed_now.insert(*id);
                }
                (added, removed)
            } else {
                (Vec::new(), Vec::new())
            };
            let mut fields = vec![(1, text("changed")), (6, Uint(revision))];
            if !added.is_empty() {
                fields.push((7, Array(added.iter().map(|id| bytes(id)).collect())));
            }
            if !removed.is_empty() {
                fields.push((8, Array(removed.iter().map(|id| bytes(id)).collect())));
            }
            out.push((
                frame(pack(fields)),
                Mark::Changed {
                    revision,
                    added,
                    removed,
                },
            ));
        }
        let mut bytes_out: usize = out.iter().map(|(f, _)| f.len()).sum();
        let (floor_ok, annotations_ok, unbounded, parts_ok) = match state {
            State::Active { features, .. } => (
                features.floor,
                features.live_annotations,
                features.unbounded,
                features.parts,
            ),
            _ => (false, false, false, false),
        };
        let count = sub.channels.len();
        let start = if count == 0 {
            0
        } else {
            sub.next_channel % count
        };
        'channels: for offset in 0..count {
            let i = (start + offset) % count;
            let (channel, after) = sub.channels[i];
            if removed_now.contains(&channel) {
                sub.next_channel = (i + 1) % count;
                continue;
            }
            let page = match session.since(channel, after, BATCH) {
                Ok(page) => page,
                Err(spaces_store::Error::Policy(spaces_core::Error::Denied))
                    if sub.watch_resume && session.revision().is_ok() =>
                {
                    // Lost access to one channel while staying in the Group.
                    removed_now.insert(channel);
                    if out.is_empty() {
                        out.push((
                            frame(pack(vec![
                                (1, text("changed")),
                                (6, Uint(revision)),
                                (8, Array(vec![bytes(&channel)])),
                            ])),
                            Mark::Changed {
                                revision,
                                added: Vec::new(),
                                removed: vec![channel],
                            },
                        ));
                    }
                    sub.next_channel = (i + 1) % count;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            if sub.watch_resume && page.head < after {
                return Err(super::ResetRequired.into());
            }
            more |= page.rows.len() as u64 == BATCH;
            let mut last = after;
            // Retention purged messages after this cursor: move it past them.
            // Only a client that declared the floor feature understands this.
            if page.floor > last {
                if !floor_ok {
                    return Err(super::UpdateRequired.into());
                }
                let encoded = frame(pack(vec![
                    (1, text("floor")),
                    (2, bytes(&channel)),
                    (3, Uint(page.floor)),
                ]));
                bytes_out += encoded.len();
                last = page.floor;
                out.push((encoded, Mark::Message(channel, last)));
            }
            for row in page.rows {
                ensure(row.seq == last + 1)?;
                let seq = row.seq;
                let mut fields = vec![
                    (1, text("message")),
                    (2, bytes(&channel)),
                    (3, Uint(row.seq)),
                    (4, Uint(row.committed)),
                    (5, Bytes(row.signed)),
                ];
                if annotations_ok {
                    if let Some(meta) = row.meta {
                        fields.push((6, Bytes(meta)));
                    }
                }
                // The mentions extension only to a reader of it (Stage W).
                if let (true, Some(extension)) = (unbounded, row.extension) {
                    fields.push((7, Bytes(extension)));
                }
                // A long body's record only to a reader of it (Stage L).
                if let (true, Some(body)) = (parts_ok, row.body) {
                    fields.push((8, Bytes(body)));
                }
                let encoded = frame(pack(fields));
                if bytes_out + encoded.len() > BATCH_BYTES && !out.is_empty() {
                    more = true;
                    sub.next_channel = i;
                    break 'channels;
                }
                bytes_out += encoded.len();
                last = seq;
                out.push((encoded, Mark::Message(channel, seq)));
            }
            sub.next_channel = (i + 1) % count;
        }
        if sub.read_sync && sub.member_id.is_some() {
            let active: Vec<(Id, u64)> = sub
                .channels
                .iter()
                .zip(sub.last_reads.iter())
                .filter(|((id, _), _)| !removed_now.contains(id))
                .map(|((id, _), &prev)| (*id, prev))
                .collect();
            let ids: Vec<Id> = active.iter().map(|(id, _)| *id).collect();
            if !ids.is_empty() {
                if let Ok((_, reads)) = session.read_positions(&ids) {
                    for ((channel, prev), curr) in active.into_iter().zip(reads) {
                        if curr > prev {
                            let encoded = frame(pack(vec![
                                (1, text("read")),
                                (2, bytes(&channel)),
                                (3, Uint(curr)),
                            ]));
                            if bytes_out + encoded.len() <= BATCH_BYTES {
                                bytes_out += encoded.len();
                                out.push((encoded, Mark::Read(channel, curr)));
                            }
                        }
                    }
                }
            }
        }
        if !sub.stream.is_empty() {
            more |= stream::events(&session, sub, &removed_now, &mut out, now)?;
        }
        // Messages in the watched channels whose reactions changed: which
        // message and its version only, never emojis or people.
        if let Some(after) = sub.reactions {
            let watched: Vec<Id> = sub
                .channels
                .iter()
                .map(|(id, _)| *id)
                .filter(|id| !removed_now.contains(id))
                .collect();
            let changes = session.reaction_changes(&watched, after, BATCH)?;
            more |= changes.len() as u64 == BATCH;
            for (channel, message, version, seq) in changes {
                let event = wire::reactions::Event {
                    channel,
                    message,
                    version,
                };
                let encoded = frame(event.encode());
                if bytes_out + encoded.len() > BATCH_BYTES && !out.is_empty() {
                    more = true;
                    break;
                }
                bytes_out += encoded.len();
                out.push((encoded, Mark::Reaction(seq)));
            }
        }
        // Private conversations of this reader that changed since it was
        // told: a start, a reply, or a change of readers. The channel and the
        // conversation only, never words. A reader removed, and everyone
        // else, is never told: they are not readers of it now.
        if let Some(told) = sub.private.as_mut() {
            let now = session.private_marks()?;
            told.retain(|id, _| now.iter().any(|m| m.conversation == *id));
            for m in now {
                let at = (m.epoch, m.head);
                if told.get(&m.conversation) == Some(&at) {
                    continue;
                }
                let encoded = frame(pack(vec![
                    (1, text("private")),
                    (2, bytes(&m.channel)),
                    (3, bytes(&m.conversation)),
                ]));
                if bytes_out + encoded.len() > BATCH_BYTES && !out.is_empty() {
                    more = true;
                    break;
                }
                bytes_out += encoded.len();
                out.push((encoded, Mark::Private(m.conversation, at)));
            }
        }
        Ok((out, more))
    }
}
