//! Live delivery for an open Group session.
use crate::{count, messages::Post, random, renew, transport::LiveFrame, Error, Result, Transport};
use spaces_core::{
    wire::{
        messages::{self, Place},
        optional_id, pack, Fields, Value,
        Value::*,
    },
    Id,
};
use std::collections::VecDeque;

/// One pushed event of a [`Client::watch`](crate::Client::watch).
pub enum LiveEvent {
    /// The roster, channels, permissions or Group settings changed. Re-read
    /// what you show.
    Changed {
        revision: u64,
        channels_added: Vec<Id>,
        channels_removed: Vec<Id>,
    },
    /// Something private this reader can see changed, never with words: a new
    /// reply names its channel and conversation (sent to that conversation's
    /// readers only), a read advance names only the channel, and a general
    /// invalidation neither.
    Private {
        channel: Option<Id>,
        conversation: Option<Id>,
    },
    /// New and changed messages, each once, whole. Keep them before `place`.
    /// With `more` others are on their way: until an event without it, a list
    /// can miss a message in between.
    Messages {
        channel: Id,
        place: Place,
        posts: Vec<Post>,
        more: bool,
    },
    /// Messages up to `floor` expired.
    Expired {
        channel: Id,
        floor: u64,
        place: Place,
    },
    /// This member's place in a list moved, maybe on another device.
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
    revision: u64,
    /// Pass `(expires, due)` in Unix milliseconds for managed sessions.
    pass_schedule: Option<(u64, u64)>,
    /// Events received while waiting for an in-place `reauth` reply.
    buffered: VecDeque<LiveEvent>,
    /// Channels gained and lost in the pages of a `changed` event so far.
    /// Told as one event after the last.
    paged: Option<Paged>,
    /// How far it heard of each channel.
    places: Vec<(Id, Place)>,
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
            revision,
            pass_schedule,
            buffered: VecDeque::new(),
            paged: None,
            places,
        }
    }

    /// How far this watch heard of a channel.
    pub(crate) fn place(&mut self, channel: Id) -> Result<&mut Place> {
        let found = self.places.iter_mut().find(|(id, _)| *id == channel);
        found.map(|(_, place)| place).ok_or(Error::Invalid)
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

    /// Decode exactly one event frame: `None` for a page of a change that
    /// more pages follow. For tests that stop a watch between pages.
    #[cfg(feature = "test-hooks")]
    pub async fn next_frame(&mut self) -> Result<Option<LiveEvent>> {
        let f = self.transport.event(self.request).await?;
        self.decode_live(f)
    }

    /// Last acknowledged Group revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Renew a managed subscription in place with a fresh pass without closing
    /// the socket. Any events pushed while waiting for the reply are buffered
    /// and yielded by subsequent [`Subscription::next_live`] calls in order.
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

    /// The next event. Waits without a time limit. [`Error::Denied`] means
    /// access ended. [`Error::Transport`] means the connection dropped, for
    /// example because this subscriber fell behind: open a new session and
    /// watch again from the last places.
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

    /// `None` for a page of a `changed` event that more pages follow.
    fn decode_live(&mut self, mut f: Fields) -> Result<Option<LiveEvent>> {
        Ok(Some(match f.text(1)?.as_str() {
            "changed" => return self.changed(f),
            messages::EVENT => self.messages(f)?,
            "read" => {
                let read = messages::Read::decode(f)?;
                *self.place(read.channel)? = read.place;
                LiveEvent::Moved(read)
            }
            // Retention purged messages.
            "floor" => {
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
            "private" => {
                let channel = optional_id(&mut f, 2)?;
                let conversation = optional_id(&mut f, 3)?;
                f.finish()?;
                if conversation.is_some() && channel.is_none() {
                    return Err(Error::Invalid);
                }
                LiveEvent::Private {
                    channel,
                    conversation,
                }
            }
            _ => return Err(Error::Invalid),
        }))
    }

    /// A `changed` event, or `None` for a page that more pages follow.
    fn changed(&mut self, mut f: Fields) -> Result<Option<LiveEvent>> {
        let revision = count(&mut f, 6)?;
        let parse_ids = |val: Option<Value>| -> Result<Vec<Id>> {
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
        self.places.retain(|(c, _)| !channels_removed.contains(c));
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
}
