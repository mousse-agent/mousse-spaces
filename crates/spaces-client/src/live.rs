//! Live delivery for an open Group session.
use crate::{count, random, Client, Error, Result, Transport};
use spaces_core::{
    wire::{bytes, pack, Fields, Message, SpaceSigner, Value::*},
    Id,
};

/// Channels per subscription.
pub const CHANNELS: usize = 8;

/// One pushed event.
pub enum Event {
    /// A new message. `seq` is always one past the previous one for the channel.
    Message {
        channel: Id,
        seq: u64,
        committed: u64,
        message: Message,
    },
    /// The roster, channels, permissions or Group settings changed. Re-read
    /// what you show.
    Changed { revision: u64 },
}

/// A socket dedicated to events. Send and read on another session.
pub struct Subscription {
    transport: Transport,
    request: Id,
    group: Id,
    cursors: Vec<(Id, u64)>,
    revision: u64,
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// Subscribe to up to [`CHANNELS`] channels, each from the last sequence
    /// already received (0 for all). Missed messages arrive first, then live
    /// ones, with no gaps or duplicates. Returns each channel's head.
    pub async fn subscribe(self, channels: &[(Id, u64)]) -> Result<(Subscription, Vec<u64>)> {
        if !(1..=CHANNELS).contains(&channels.len()) {
            return Err(Error::Invalid);
        }
        let mut transport = self.transport;
        let request = random()?;
        let list = channels
            .iter()
            .map(|(id, after)| Map(vec![(1, bytes(id)), (2, Uint(*after))]))
            .collect();
        transport
            .write("subscribe", request, pack(vec![(1, Array(list))]))
            .await?;
        let mut f = transport.read(request, "ok").await?;
        let revision = count(&mut f, 1)?;
        let heads = f.array(2)?;
        if heads.len() != channels.len() {
            return Err(Error::Invalid);
        }
        let mut out = Vec::new();
        for ((id, after), head) in channels.iter().zip(heads) {
            let mut h = Fields::from_value(head)?;
            let head = count(&mut h, 2)?;
            if h.fixed::<16>(1)? != *id || head < *after {
                return Err(Error::Invalid);
            }
            out.push(head);
        }
        Ok((
            Subscription {
                transport,
                request,
                group: self.group,
                cursors: channels.to_vec(),
                revision,
            },
            out,
        ))
    }
}

impl Subscription {
    /// The next event. Waits without a time limit. [`Error::Denied`] means
    /// access ended. [`Error::Transport`] means the connection dropped, for
    /// example because this subscriber fell behind: open a new session and
    /// subscribe again with [`Subscription::cursors`].
    pub async fn next(&mut self) -> Result<Event> {
        loop {
            let mut f = self.transport.event(self.request).await?;
            // Retention purged messages: the next one follows this sequence.
            let kind = f.text(1)?;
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
                continue;
            }
            return self.event(&kind, f);
        }
    }

    fn event(&mut self, kind: &str, mut f: Fields) -> Result<Event> {
        match kind {
            "message" => {
                let channel: Id = f.fixed(2)?;
                let seq = count(&mut f, 3)?;
                let committed = count(&mut f, 4)?;
                let (message, _) = Message::verify(&f.bytes(5)?)?;
                f.finish()?;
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
                Ok(Event::Message {
                    channel,
                    seq,
                    committed,
                    message,
                })
            }
            "changed" => {
                let revision = count(&mut f, 6)?;
                f.finish()?;
                if revision == self.revision {
                    return Err(Error::Invalid);
                }
                self.revision = revision;
                Ok(Event::Changed { revision })
            }
            _ => Err(Error::Invalid),
        }
    }

    /// The last sequence received per channel, to resume after a reconnect.
    pub fn cursors(&self) -> &[(Id, u64)] {
        &self.cursors
    }
}
