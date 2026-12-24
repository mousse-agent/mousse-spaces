//! Live delivery for an open Group session.
use crate::{count, random, renew, transport::LiveFrame, Client, Error, Result, Transport};
use spaces_core::{
    wire::{bytes, pack, Fields, Message, Meta, SpaceSigner, Value::*},
    Id,
};
use std::collections::VecDeque;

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
        meta: Option<Box<Meta>>,
    },
    /// The roster, channels, permissions or Group settings changed. Re-read
    /// what you show.
    Changed { revision: u64 },
    /// Another device of the same member advanced its synced read position.
    Read { channel: Id, max_read: u64 },
}

/// A socket dedicated to events. Send and read on another session.
pub struct Subscription {
    transport: Transport,
    request: Id,
    group: Id,
    cursors: Vec<(Id, u64)>,
    revision: u64,
    /// Pass `(expires, due)` in Unix milliseconds for managed sessions.
    pass_schedule: Option<(u64, u64)>,
    /// Events received while waiting for an in-place `reauth` reply.
    buffered: VecDeque<Event>,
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
                pass_schedule: self.pass_schedule,
                buffered: VecDeque::new(),
            },
            out,
        ))
    }
}

impl Subscription {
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

    /// Renew a managed subscription in place with a fresh pass without closing
    /// the socket. Any events pushed while waiting for the reply are buffered
    /// and yielded by subsequent [`Subscription::next`] calls in order.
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
                    if let Some(ev) = self.decode_event(f)? {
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
    /// subscribe again with [`Subscription::cursors`].
    pub async fn next(&mut self) -> Result<Event> {
        if let Some(ev) = self.buffered.pop_front() {
            return Ok(ev);
        }
        loop {
            let f = self.transport.event(self.request).await?;
            if let Some(ev) = self.decode_event(f)? {
                return Ok(ev);
            }
        }
    }

    fn decode_event(&mut self, mut f: Fields) -> Result<Option<Event>> {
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
            return Ok(None);
        }
        self.event(&kind, f).map(Some)
    }

    fn event(&mut self, kind: &str, mut f: Fields) -> Result<Event> {
        match kind {
            "message" => {
                let (channel, seq, committed, message, meta) = decode_message(f)?;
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
                    meta: meta.map(Box::new),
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
            "read" => {
                let channel: Id = f.fixed(2)?;
                let max_read = count(&mut f, 3)?;
                f.finish()?;
                Ok(Event::Read { channel, max_read })
            }
            _ => Err(Error::Invalid),
        }
    }

    /// The last sequence received per channel, to resume after a reconnect.
    pub fn cursors(&self) -> &[(Id, u64)] {
        &self.cursors
    }
}

fn decode_message(mut f: Fields) -> Result<(Id, u64, u64, Message, Option<Meta>)> {
    let channel: Id = f.fixed(2)?;
    let seq = count(&mut f, 3)?;
    let committed = count(&mut f, 4)?;
    let raw_meta = match f.optional(6) {
        None => None,
        Some(Bytes(raw)) => Some(raw),
        Some(_) => return Err(Error::Invalid),
    };
    let (message, meta) = crate::verified(&f.bytes(5)?, raw_meta)?;
    f.finish()?;
    Ok((channel, seq, committed, message, meta))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::identity::SoftwareKey;
    use spaces_core::wire::text;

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
        let (_, seq, _, decoded, got_meta) = decode_message(encode(None)).unwrap();
        assert_eq!((seq, decoded.text.as_str()), (1, "Build, check this"));
        assert!(got_meta.is_none());

        // Valid signed annotation is accepted and verified.
        let (_, _, _, _, got_meta) =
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
}
