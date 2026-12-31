//! Live delivery for an open Group session.
use crate::{
    count, messages::Post, random, renew, transport::LiveFrame, Client, Error, Extension, Result,
    Transport,
};
use spaces_core::{
    wire::{
        bytes,
        messages::{self, Place},
        pack, Fields, Message, Meta, SpaceSigner,
        Value::*,
    },
    Id,
};
use std::collections::VecDeque;

/// One pushed event.
pub enum Event {
    /// A new message. `seq` is always one past the previous one for the channel.
    Message {
        channel: Id,
        seq: u64,
        committed: u64,
        message: Message,
        meta: Option<Box<Meta>>,
        /// Mentions beyond the annotation's (Stage W).
        extension: Option<Box<Extension>>,
        /// A long message's body record (`parts-v1`): `message` is its lead-in.
        body: Option<Box<spaces_core::wire::body::Body>>,
    },
    /// The roster, channels, permissions or Group settings changed. Re-read
    /// what you show.
    Changed { revision: u64 },
    /// Another device of the same member advanced its synced read position.
    Read { channel: Id, max_read: u64 },
}

/// Channels a server without `watch-resume` takes in one subscription. It
/// refuses a longer list as a whole.
const OLD_SERVER_CHANNELS: usize = 8;

fn watched<T>(channels: &[T], watch_resume: bool) -> &[T] {
    if watch_resume {
        channels
    } else {
        &channels[..channels.len().min(OLD_SERVER_CHANNELS)]
    }
}

/// Options for [`Client::subscribe_with`].
pub struct SubscribeOptions<'a> {
    /// Channels to watch: `(channel_id, after)`. `after: None` starts at the
    /// server's current head (single round-trip on `watch-resume` servers).
    /// Put the most important first: an older server watches only the first
    /// eight, and [`SubscribeAck::not_live`] names the others.
    pub channels: &'a [(Id, Option<u64>)],
    /// Last seen Group revision, if resuming.
    pub revision: Option<u64>,
    /// Last seen per-channel synced read positions, if resuming.
    pub read_marks: &'a [(Id, u64)],
}

/// Per-channel state reported in the `subscribe` acknowledgement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelAck {
    pub id: Id,
    pub head: u64,
    pub max_read: Option<u64>,
    pub floor: u64,
}

/// Full acknowledgement returned by [`Client::subscribe_with`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscribeAck {
    pub revision: u64,
    pub channels: Vec<ChannelAck>,
    /// Channels asked for that nothing is heard from: this server, without
    /// `watch-resume`, takes eight in one subscription. Show them as not live
    /// until the server is updated. Empty on every current server.
    pub not_live: Vec<Id>,
}

/// Richer event returned by [`Subscription::next_live`], including explicit
/// retention floor jumps.
pub enum LiveEvent {
    Message {
        channel: Id,
        seq: u64,
        committed: u64,
        message: Message,
        meta: Option<Box<Meta>>,
        /// Mentions beyond the annotation's (Stage W).
        extension: Option<Box<Extension>>,
        /// A long message's body record (`parts-v1`): `message` is its lead-in.
        body: Option<Box<spaces_core::wire::body::Body>>,
    },
    Changed {
        revision: u64,
        channels_added: Vec<Id>,
        channels_removed: Vec<Id>,
    },
    /// Something private this reader can see changed. Only servers with
    /// `private-v0` send it, and never with words: a new reply names its
    /// channel and conversation (sent to that conversation's readers only), a
    /// read advance names only the channel, and a general invalidation neither.
    Private {
        channel: Option<Id>,
        conversation: Option<Id>,
    },
    Read {
        channel: Id,
        max_read: u64,
    },
    /// Retention purged messages through `floor`; the subscription cursor
    /// moved to `floor`, and later messages follow it.
    Floor {
        channel: Id,
        floor: u64,
    },
    /// The reactions of `message` changed to `version`. Only servers with
    /// `reactions-v1` send it, and never with emojis or people: read them
    /// with [`Client::reactions`]. Changes while no watch ran are not sent.
    Reaction {
        channel: Id,
        message: Id,
        version: u64,
    },
    /// Of a [`Client::watch`]: new and changed messages, each once, whole. Keep
    /// them before `place`. With `more` others are on their way: until an
    /// event without it, a list can miss a message in between.
    Messages {
        channel: Id,
        place: Place,
        posts: Vec<Post>,
        more: bool,
    },
    /// Of a [`Client::watch`]: messages up to `floor` expired.
    Expired {
        channel: Id,
        floor: u64,
        place: Place,
    },
    /// Of a [`Client::watch`]: this member's place in a list moved, maybe on
    /// another device.
    Moved(messages::Read),
}

/// The pages of one `changed` event so far: the revision they run up to and
/// the channels gained and lost. Each page names other channels.
struct Paged {
    revision: u64,
    added: Vec<Id>,
    removed: Vec<Id>,
}

/// A socket dedicated to events. Send and read on another session.
pub struct Subscription {
    transport: Transport,
    request: Id,
    pub(crate) group: Id,
    cursors: Vec<(Id, u64)>,
    read_marks: Vec<(Id, u64)>,
    revision: u64,
    /// Pass `(expires, due)` in Unix milliseconds for managed sessions.
    pass_schedule: Option<(u64, u64)>,
    /// Events received while waiting for an in-place `reauth` reply.
    buffered: VecDeque<LiveEvent>,
    /// Channels gained and lost in the pages of a `changed` event so far,
    /// from a server with `watch-changes`. Told as one event after the last.
    paged: Option<Paged>,
    /// Of a [`Client::watch`]: how far it heard of each channel.
    places: Option<Vec<(Id, Place)>>,
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// Subscribe to channels, each from the last sequence already received (0
    /// for all). Missed messages arrive first, then live ones, with no gaps or
    /// duplicates. Returns each channel's head. Older servers without
    /// `watch-resume` enforce an 8-channel cap.
    pub async fn subscribe(self, channels: &[(Id, u64)]) -> Result<(Subscription, Vec<u64>)> {
        let opts: Vec<(Id, Option<u64>)> =
            channels.iter().map(|(id, seq)| (*id, Some(*seq))).collect();
        let (sub, ack) = self
            .subscribe_with(SubscribeOptions {
                channels: &opts,
                revision: None,
                read_marks: &[],
            })
            .await?;
        if !ack.not_live.is_empty() {
            return Err(Error::Invalid);
        }
        let heads = ack.channels.into_iter().map(|c| c.head).collect();
        Ok((sub, heads))
    }

    /// Subscribe with optional start cursors (`None` = start at current head),
    /// revision baseline, and read-mark baselines. On `watch-resume` servers
    /// this takes a single round-trip and returns `Error::ResetRequired` when
    /// any supplied cursor, revision, or read mark is ahead of the server.
    pub async fn subscribe_with(
        mut self,
        opts: SubscribeOptions<'_>,
    ) -> Result<(Subscription, SubscribeAck)> {
        if opts.channels.is_empty() {
            return Err(Error::Invalid);
        }
        let watch_resume = self.transport.server_watch_resume;
        let not_live: Vec<Id> = opts.channels[watched(opts.channels, watch_resume).len()..]
            .iter()
            .map(|(id, _)| *id)
            .collect();
        if !not_live.is_empty() {
            // The server never sees these. One this member may not read is
            // refused like any other, not taken for one it can't watch.
            let visible = self
                .collect_pages::<spaces_core::wire::directory::ChannelSummary>()
                .await?;
            for id in &not_live {
                if !visible.iter().any(|c| c.id == *id) {
                    self.channel_state(*id).await?;
                }
            }
        }
        // On older servers, resolve `None` cursors via `channel_state` first.
        let mut resolved: Vec<(Id, Option<u64>, Option<u64>)> =
            Vec::with_capacity(opts.channels.len());
        for (id, after) in watched(opts.channels, watch_resume) {
            let after = match (after, watch_resume) {
                (Some(seq), _) => Some(*seq),
                (None, true) => None,
                (None, false) => Some(self.channel_state(*id).await?.summary.head),
            };
            let read_mark = opts
                .read_marks
                .iter()
                .find(|(cid, _)| cid == id)
                .map(|(_, m)| *m);
            resolved.push((*id, after, read_mark));
        }
        // What the member may read was listed at this revision.
        let listed = self.revision;
        let mut transport = self.transport.into_inner();
        let request = random()?;
        let list = resolved
            .iter()
            .map(|(id, after, read_mark)| {
                let mut entry = vec![(1, bytes(id))];
                if let Some(seq) = after {
                    entry.push((2, Uint(*seq)));
                }
                if watch_resume {
                    if let Some(mark) = read_mark {
                        entry.push((3, Uint(*mark)));
                    }
                }
                Map(entry)
            })
            .collect();
        let mut body = vec![(1, Array(list))];
        if watch_resume {
            if let Some(rev) = opts.revision {
                body.push((2, Uint(rev)));
            }
        }
        transport.write("subscribe", request, pack(body)).await?;
        let mut f = transport.read(request, "ok").await?;
        let revision = count(&mut f, 1)?;
        if opts.revision.is_some_and(|r| r > revision) {
            return Err(Error::ResetRequired);
        }
        // A `watch-changes` server resumes from the baseline: the changes
        // since it follow as events, so the watch is at the baseline now.
        let at = match opts.revision {
            Some(r) if watch_resume && transport.server_watch_changes => r,
            _ => revision,
        };
        // The server checked access only to the channels it watches. Something
        // changed since the others were listed, maybe access to one of them.
        if !not_live.is_empty() && revision != listed {
            return Err(Error::Stale);
        }
        let heads = f.array(2)?;
        if heads.len() != resolved.len() {
            return Err(Error::Invalid);
        }
        let mut ack_channels = Vec::with_capacity(resolved.len());
        let mut cursors = Vec::with_capacity(resolved.len());
        let mut read_marks = Vec::with_capacity(resolved.len());
        for ((id, after, last_read), head_val) in resolved.iter().zip(heads) {
            let mut h = Fields::from_value(head_val)?;
            let head = count(&mut h, 2)?;
            if h.fixed::<16>(1)? != *id {
                return Err(Error::Invalid);
            }
            let max_read = if watch_resume {
                match h.optional(3) {
                    None => None,
                    Some(Uint(v)) if v <= spaces_core::wire::MAX => Some(v),
                    _ => return Err(Error::Invalid),
                }
            } else {
                None
            };
            let floor = if watch_resume {
                match h.optional(4) {
                    None => 0,
                    Some(Uint(v)) if v <= spaces_core::wire::MAX => v,
                    _ => return Err(Error::Invalid),
                }
            } else {
                0
            };
            if let Some(seq) = after {
                if head < *seq {
                    return Err(Error::Invalid);
                }
            }
            if let (Some(lr), Some(mr)) = (last_read, max_read) {
                if *lr > mr {
                    return Err(Error::ResetRequired);
                }
            }
            cursors.push((*id, after.unwrap_or(head)));
            read_marks.push((*id, max_read.unwrap_or(0)));
            ack_channels.push(ChannelAck {
                id: *id,
                head,
                max_read,
                floor,
            });
        }
        Ok((
            Subscription {
                transport,
                request,
                group: self.group,
                cursors,
                read_marks,
                revision: at,
                pass_schedule: self.pass_schedule,
                buffered: VecDeque::new(),
                paged: None,
                places: None,
            },
            // The checkpoint a caller may save: what this watch was told,
            // never further than the changes it has yet to be told.
            SubscribeAck {
                revision: at,
                channels: ack_channels,
                not_live,
            },
        ))
    }
}

impl Subscription {
    pub(crate) fn watching(
        transport: Transport,
        request: Id,
        group: Id,
        places: Vec<(Id, Place)>,
        revision: u64,
        pass_schedule: Option<(u64, u64)>,
    ) -> Self {
        Self {
            transport,
            request,
            group,
            cursors: Vec::new(),
            read_marks: Vec::new(),
            revision,
            pass_schedule,
            buffered: VecDeque::new(),
            paged: None,
            places: Some(places),
        }
    }

    /// How far this watch heard of a channel.
    pub(crate) fn place(&mut self, channel: Id) -> Result<&mut Place> {
        let mut places = self.places.iter_mut().flatten();
        let found = places.find(|(id, _)| *id == channel);
        found.map(|(_, place)| place).ok_or(Error::Invalid)
    }

    /// An event of a [`Client::watch`] about one channel.
    fn channel_event(&mut self, kind: &str, mut f: Fields) -> Result<LiveEvent> {
        Ok(match kind {
            messages::EVENT => return self.messages(f),
            "read" => {
                let read = messages::Read::decode(f)?;
                *self.place(read.channel)? = read.place;
                LiveEvent::Moved(read)
            }
            _ => {
                let channel = f.fixed(2)?;
                let floor = count(&mut f, 3)?;
                let place = Place::decode(&f.bytes(4)?)?;
                f.finish()?;
                if *self.place(channel)? != place {
                    return Err(Error::Invalid);
                }
                LiveEvent::Expired {
                    channel,
                    floor,
                    place,
                }
            }
        })
    }

    /// Whether the server negotiated in-place `reauth` on subscribed sockets.
    pub fn can_reauth(&self) -> bool {
        self.transport.server_live_reauth
    }

    /// When a managed subscription should renew its pass (Unix milliseconds).
    pub fn renew_at(&self) -> Option<u64> {
        self.pass_schedule.map(|(_, due)| due)
    }

    /// Expiry of the pass currently backing this managed subscription (Unix ms).
    pub fn pass_expires(&self) -> Option<u64> {
        self.pass_schedule.map(|(expires, _)| expires)
    }

    /// Whether the server negotiated `watch-resume`.
    pub fn watch_resume(&self) -> bool {
        self.transport.server_watch_resume
    }

    /// Last acknowledged Group revision.
    /// Decode exactly one event frame: `None` for a page of a change that
    /// more pages follow. For tests that stop a watch between pages.
    #[cfg(feature = "test-hooks")]
    pub async fn next_frame(&mut self) -> Result<Option<LiveEvent>> {
        let f = self.transport.event(self.request).await?;
        self.decode_live(f)
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Last acknowledged per-channel synced read positions.
    pub fn read_marks(&self) -> &[(Id, u64)] {
        &self.read_marks
    }

    /// Renew a managed subscription in place with a fresh pass without closing
    /// the socket. Any events pushed while waiting for the reply are buffered
    /// and yielded by subsequent [`Subscription::next`] / [`Subscription::next_live`] calls in order.
    pub async fn reauth(&mut self, pass: Vec<u8>) -> Result<u64> {
        if !self.transport.server_live_reauth {
            return Err(Error::UpdateRequired);
        }
        let next_schedule = renew::schedule(&pass)?;
        let req_id = random()?;
        self.transport
            .write("reauth", req_id, pack(vec![(1, Bytes(pass))]))
            .await?;
        loop {
            match self.transport.event_or_reply(self.request, req_id).await? {
                LiveFrame::Event(f) => {
                    if let Some(ev) = self.decode_live(f)? {
                        self.buffered.push_back(ev);
                    }
                }
                LiveFrame::Reply(mut f) => {
                    let end = count(&mut f, 1)?;
                    f.finish().map_err(|_| Error::Invalid)?;
                    self.pass_schedule = Some(next_schedule);
                    return Ok(end);
                }
            }
        }
    }

    /// The next event, including explicit retention floor jumps.
    pub async fn next_live(&mut self) -> Result<LiveEvent> {
        if let Some(ev) = self.buffered.pop_front() {
            return Ok(ev);
        }
        loop {
            let f = self.transport.event(self.request).await?;
            if let Some(ev) = self.decode_live(f)? {
                return Ok(ev);
            }
        }
    }

    /// The next event. Waits without a time limit. [`Error::Denied`] means
    /// access ended. [`Error::Transport`] means the connection dropped, for
    /// example because this subscriber fell behind: open a new session and
    /// subscribe again with [`Subscription::cursors`].
    pub async fn next(&mut self) -> Result<Event> {
        loop {
            match self.next_live().await? {
                LiveEvent::Floor { .. }
                | LiveEvent::Private { .. }
                | LiveEvent::Reaction { .. }
                | LiveEvent::Messages { .. }
                | LiveEvent::Expired { .. }
                | LiveEvent::Moved(_) => continue,
                LiveEvent::Message {
                    channel,
                    seq,
                    committed,
                    message,
                    meta,
                    extension,
                    body,
                } => {
                    return Ok(Event::Message {
                        channel,
                        seq,
                        committed,
                        message,
                        meta,
                        extension,
                        body,
                    });
                }
                LiveEvent::Changed { revision, .. } => return Ok(Event::Changed { revision }),
                LiveEvent::Read { channel, max_read } => {
                    return Ok(Event::Read { channel, max_read });
                }
            }
        }
    }

    /// `None` for a page of a `changed` event that more pages follow.
    fn decode_live(&mut self, mut f: Fields) -> Result<Option<LiveEvent>> {
        // Retention purged messages: the next one follows this sequence.
        let kind = f.text(1)?;
        if self.places.is_some() && matches!(kind.as_str(), "floor" | "read" | messages::EVENT) {
            return self.channel_event(&kind, f).map(Some);
        }
        if kind == "floor" {
            let channel: Id = f.fixed(2)?;
            let floor = count(&mut f, 3)?;
            f.finish()?;
            let cursor = self
                .cursors
                .iter_mut()
                .find(|(id, _)| *id == channel)
                .ok_or(Error::Invalid)?;
            if floor <= cursor.1 {
                return Err(Error::Invalid);
            }
            cursor.1 = floor;
            return Ok(Some(LiveEvent::Floor { channel, floor }));
        }
        if kind == "changed" {
            return self.changed(f);
        }
        self.event_live(&kind, f).map(Some)
    }

    /// A `changed` event, or `None` for a page that more pages follow.
    fn changed(&mut self, mut f: Fields) -> Result<Option<LiveEvent>> {
        let revision = count(&mut f, 6)?;
        let parse_ids = |val: Option<spaces_core::wire::Value>| -> Result<Vec<Id>> {
            match val {
                None => Ok(Vec::new()),
                Some(Array(items)) => items
                    .into_iter()
                    .map(|v| match v {
                        Bytes(b) => b.try_into().map_err(|_| Error::Invalid),
                        _ => Err(Error::Invalid),
                    })
                    .collect(),
                _ => Err(Error::Invalid),
            }
        };
        let channels_added = parse_ids(f.optional(7))?;
        let channels_removed = parse_ids(f.optional(8))?;
        let more = match f.optional(9) {
            None => false,
            Some(Uint(1)) => true,
            _ => return Err(Error::Invalid),
        };
        f.finish()?;
        if revision == self.revision {
            return Err(Error::Invalid);
        }
        for id in &channels_removed {
            self.cursors.retain(|(c, _)| c != id);
            self.read_marks.retain(|(c, _)| c != id);
            self.places
                .iter_mut()
                .for_each(|p| p.retain(|(c, _)| c != id));
        }
        // Every page of one change runs up to the same revision.
        let mut paged = match self.paged.take() {
            Some(p) if p.revision != revision => return Err(Error::Invalid),
            Some(p) => p,
            None => Paged {
                revision,
                added: Vec::new(),
                removed: Vec::new(),
            },
        };
        paged.added.extend(channels_added);
        paged.removed.extend(channels_removed);
        if more {
            self.paged = Some(paged);
            return Ok(None);
        }
        self.revision = revision;
        Ok(Some(LiveEvent::Changed {
            revision,
            channels_added: paged.added,
            channels_removed: paged.removed,
        }))
    }

    fn event_live(&mut self, kind: &str, mut f: Fields) -> Result<LiveEvent> {
        match kind {
            "message" => {
                let (channel, seq, committed, message, meta, extension, body) = decode_message(f)?;
                let cursor = self
                    .cursors
                    .iter_mut()
                    .find(|(id, _)| *id == channel)
                    .ok_or(Error::Invalid)?;
                if seq != cursor.1 + 1 || message.group != self.group || message.channel != channel
                {
                    return Err(Error::Invalid);
                }
                cursor.1 = seq;
                Ok(LiveEvent::Message {
                    channel,
                    seq,
                    committed,
                    message,
                    meta: meta.map(Box::new),
                    extension: extension.map(Box::new),
                    body,
                })
            }
            "private" => {
                let channel = spaces_core::wire::optional_id(&mut f, 2)?;
                let conversation = spaces_core::wire::optional_id(&mut f, 3)?;
                f.finish()?;
                if conversation.is_some() && channel.is_none() {
                    return Err(Error::Invalid);
                }
                Ok(LiveEvent::Private {
                    channel,
                    conversation,
                })
            }
            spaces_core::wire::reactions::EVENT if self.transport.server_reactions => {
                let event = spaces_core::wire::reactions::Event::decode(f)?;
                if !self.cursors.iter().any(|(id, _)| *id == event.channel) {
                    return Err(Error::Invalid);
                }
                Ok(LiveEvent::Reaction {
                    channel: event.channel,
                    message: event.message,
                    version: event.version,
                })
            }
            "read" => {
                let channel: Id = f.fixed(2)?;
                let max_read = count(&mut f, 3)?;
                f.finish()?;
                if let Some(mark) = self.read_marks.iter_mut().find(|(id, _)| *id == channel) {
                    mark.1 = mark.1.max(max_read);
                }
                Ok(LiveEvent::Read { channel, max_read })
            }
            _ => Err(Error::Invalid),
        }
    }

    /// The last sequence received per channel, to resume after a reconnect.
    pub fn cursors(&self) -> &[(Id, u64)] {
        &self.cursors
    }
}

/// A live message: channel, sequence, commit time, message, annotation,
/// mentions extension and long body record.
type Decoded = (
    Id,
    u64,
    u64,
    Message,
    Option<Meta>,
    Option<Extension>,
    Option<Box<spaces_core::wire::body::Body>>,
);

fn decode_message(mut f: Fields) -> Result<Decoded> {
    let channel: Id = f.fixed(2)?;
    let seq = count(&mut f, 3)?;
    let committed = count(&mut f, 4)?;
    let raw_meta = spaces_core::wire::optional_bytes(&mut f, 6)?;
    let extension = spaces_core::wire::optional_bytes(&mut f, 7)?;
    let record = spaces_core::wire::optional_bytes(&mut f, 8)?;
    let signed = f.bytes(5)?;
    let body = crate::body::verified_body(&signed, record)?;
    let (message, meta, extension) = crate::verified_extended(&signed, raw_meta, extension)?;
    f.finish()?;
    Ok((channel, seq, committed, message, meta, extension, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::identity::SoftwareKey;
    use spaces_core::wire::text;

    #[test]
    fn an_older_server_is_asked_for_the_first_eight_channels_only() {
        let all: Vec<u8> = (0..12).collect();
        assert_eq!(watched(&all, true), &all[..]);
        assert_eq!(watched(&all, false), &all[..8]);
        assert_eq!(watched(&all[..3], false), &all[..3]);
    }

    #[test]
    fn live_message_verifies_optional_annotation_and_rejects_tampered_ones() {
        let key = SoftwareKey::from_secret_bytes(&[7; 32]).unwrap();
        let other = SoftwareKey::from_secret_bytes(&[8; 32]).unwrap();
        let group = [1; 16];
        let channel = [2; 16];
        let bot = [3; 16];
        let msg = Message {
            group,
            channel,
            id: [4; 16],
            member: [5; 16],
            author: key.public_key(),
            created: 1_700_000_000_000,
            text: "Build, check this".into(),
        };
        let signed = msg.signed(&key).unwrap();
        let meta = Meta::for_message(&signed, vec![bot], None).unwrap();
        let annotation = meta.signed_with(&key).unwrap();

        let encode = |extra: Option<spaces_core::wire::Value>| {
            let mut fields = vec![
                (1, text("message")),
                (2, bytes(&channel)),
                (3, Uint(1)),
                (4, Uint(1_700_000_000_100)),
                (5, Bytes(signed.clone())),
            ];
            if let Some(v) = extra {
                fields.push((6, v));
            }
            let mut f = Fields::decode(&pack(fields)).unwrap();
            assert_eq!(f.text(1).unwrap(), "message");
            f
        };

        // Absent annotation is accepted.
        let (_, seq, _, decoded, got_meta, _, _) = decode_message(encode(None)).unwrap();
        assert_eq!((seq, decoded.text.as_str()), (1, "Build, check this"));
        assert!(got_meta.is_none());

        // Valid signed annotation is accepted and verified.
        let (_, _, _, _, got_meta, _, _) =
            decode_message(encode(Some(Bytes(annotation.clone())))).unwrap();
        assert_eq!(got_meta, Some(meta));

        // Corrupted annotation bytes are rejected.
        let mut tampered = annotation.clone();
        *tampered.last_mut().unwrap() ^= 0xff;
        assert_eq!(
            decode_message(encode(Some(Bytes(tampered)))).err(),
            Some(Error::Invalid)
        );

        // Annotation signed for another message / by another key is rejected.
        let other_msg = Message {
            id: [9; 16],
            author: other.public_key(),
            ..msg
        };
        let other_signed = other_msg.signed(&other).unwrap();
        let other_meta = Meta::for_message(&other_signed, vec![bot], None)
            .unwrap()
            .signed_with(&other)
            .unwrap();
        assert_eq!(
            decode_message(encode(Some(Bytes(other_meta)))).err(),
            Some(Error::Invalid)
        );

        // Wrong CBOR type for field 6 is rejected.
        assert_eq!(
            decode_message(encode(Some(Uint(1)))).err(),
            Some(Error::Invalid)
        );
    }

    /// An annotation with `mentions`, signed as `Meta::signed_with` signs one
    /// but without the writer's bound of 32: what a newer server may serve.
    fn wide_annotation(key: &SoftwareKey, signed: &[u8], mentions: Vec<Id>) -> Vec<u8> {
        use mousse_net_core::relay_hosted::records::SignedEnvelope;
        let (m, digest) = Message::verify(signed).unwrap();
        let ids = mentions.iter().map(|id| Bytes(id.to_vec())).collect();
        let record = pack(vec![
            (1, text("mousse-spaces-message-meta-v1")),
            (2, Uint(1)),
            (3, bytes(&m.group)),
            (4, bytes(&m.channel)),
            (5, bytes(&m.id)),
            (6, bytes(&digest)),
            (7, spaces_core::wire::key(m.author)),
            (8, Array(ids)),
        ]);
        let signature = key.sign_raw(&record);
        SignedEnvelope { record, signature }.encode()
    }
    fn ids(count: u16) -> Vec<Id> {
        (0..count)
            .map(|n| {
                let mut id = [0x33; 16];
                id[..2].copy_from_slice(&n.to_be_bytes());
                id
            })
            .collect()
    }
    fn wide_message(key: &SoftwareKey, seq: u8) -> (Message, Vec<u8>) {
        let m = Message {
            group: [1; 16],
            channel: [2; 16],
            id: [seq; 16],
            member: [5; 16],
            author: key.public_key(),
            created: 1_700_000_000_000,
            text: format!("Message {seq}"),
        };
        let signed = m.signed(key).unwrap();
        (m, signed)
    }

    #[test]
    fn live_events_and_history_rows_with_more_than_32_mentions_decode() {
        use spaces_core::wire::Frame;
        let key = SoftwareKey::from_secret_bytes(&[7; 32]).unwrap();
        let event = |signed: &[u8], meta: Vec<u8>| {
            let body = pack(vec![
                (1, text("message")),
                (2, bytes(&[2; 16])),
                (3, Uint(1)),
                (4, Uint(1_700_000_000_100)),
                (5, Bytes(signed.to_vec())),
                (6, Bytes(meta)),
            ]);
            // The event frame the annotation arrives in is its only bound.
            let frame = Frame {
                kind: "event".into(),
                id: [9; 16],
                group: Some([1; 16]),
                body,
            }
            .encode();
            let frame = Frame::decode(&frame).unwrap();
            let mut f = Fields::decode(&frame.body).unwrap();
            assert_eq!(f.text(1).unwrap(), "message");
            decode_message(f)
        };
        // Old cap + 1 and 10 times the old cap.
        for count in [33, 320] {
            let (m, signed) = wide_message(&key, 1);
            let meta = wide_annotation(&key, &signed, ids(count));
            let (_, _, _, message, got, _, _) = event(&signed, meta).unwrap();
            assert_eq!((message.id, message.text), (m.id, m.text));
            assert_eq!(got.unwrap().mentions, ids(count));
        }
        // A history page with such rows decodes whole.
        let history = |rows: Vec<(Vec<u8>, Vec<u8>)>| {
            let head = rows.len() as u64;
            let data = rows
                .into_iter()
                .enumerate()
                .map(|(n, (signed, meta))| {
                    Map(vec![
                        (1, Uint(head - n as u64)),
                        (2, Uint(1)),
                        (3, Bytes(signed)),
                        (4, Bytes(meta)),
                    ])
                })
                .collect();
            let page = pack(vec![(1, Array(data)), (3, Uint(head)), (4, Uint(1))]);
            crate::decode_history(
                Fields::decode(&page).unwrap(),
                [1; 16],
                [2; 16],
                None,
                false,
            )
        };
        let rows = |counts: &[u16]| {
            counts
                .iter()
                .enumerate()
                .map(|(n, &count)| {
                    let (_, signed) = wide_message(&key, n as u8 + 1);
                    let meta = wide_annotation(&key, &signed, ids(count));
                    (signed, meta)
                })
                .collect::<Vec<_>>()
        };
        let page = history(rows(&[1, 32, 33, 320])).unwrap();
        let counts: Vec<usize> = page
            .rows
            .iter()
            .map(|r| r.meta.as_ref().unwrap().mentions.len())
            .collect();
        assert_eq!(counts, [1, 32, 33, 320]);
        // Malformed annotations still fail the event and the whole page.
        let (_, signed) = wide_message(&key, 1);
        let mut unsorted = ids(40);
        unsorted.swap(3, 4);
        let mut duplicate = ids(40);
        duplicate[5] = duplicate[4];
        for bad in [unsorted, duplicate] {
            let meta = wide_annotation(&key, &signed, bad);
            assert_eq!(event(&signed, meta.clone()).err(), Some(Error::Invalid));
            let mut page = rows(&[33]);
            page[0].1 = meta;
            assert!(history(page).is_err());
        }
        let other = SoftwareKey::from_secret_bytes(&[8; 32]).unwrap();
        let forged = wide_annotation(&other, &signed, ids(320));
        assert_eq!(event(&signed, forged).err(), Some(Error::Invalid));
    }
}
