//! A registered bot's connection: its channels, mentions of it and replies.
use crate::{
    decode_history, history_request, outline, random, transport::Transport, Ack, Draft, Endpoint,
    Error, History, InFlight, Outline, Result, Row,
};
use mousse_net_core::identity::SoftwareKey;
use spaces_core::{
    wire::{
        bytes, count,
        directory::{ChannelSummary, Item, Page, PAGE_LIMIT},
        pack, Fields, Login, Message,
        Value::*,
    },
    Id, PublicKey,
};

enum BotKey<'a> {
    Borrowed(&'a SoftwareKey),
    Owned(SoftwareKey),
}

impl BotKey<'_> {
    fn as_ref(&self) -> &SoftwareKey {
        match self {
            BotKey::Borrowed(key) => key,
            BotKey::Owned(key) => key,
        }
    }
}

pub struct BotClient<'a> {
    transport: Transport,
    key: BotKey<'a>,
    group: Id,
    bot: Id,
    owner: Id,
    server: PublicKey,
}

/// A mention of this bot. Pass `cursor` back to read later ones.
pub struct Mention {
    pub cursor: u64,
    pub row: Row,
    /// From a server with roles: whether its author may ask this bot now.
    /// For a bot's mention: whether its root's author and the calling bot's
    /// owner both may.
    pub allowed: Option<bool>,
    /// Set for a mention in another bot's reply
    /// ([`BotClient::mentions_with`]).
    pub ask: Option<Ask>,
}

/// Where a bot's mention of this bot comes from.
pub struct Ask {
    /// The bot whose reply mentions this one.
    pub caller: Id,
    /// The person's message the chain started from, verified: in this
    /// Group and channel, signed, and not a bot's.
    pub root: Message,
}

/// One page of mentions and the newest mention cursor in the Group.
pub struct Mentions {
    pub rows: Vec<Mention>,
    pub head: u64,
}

/// What happened to a reply whose acknowledgement was lost.
#[derive(Debug, PartialEq)]
pub enum ReplyStatus {
    /// It never committed; the same draft may be sent again.
    NotCommitted,
    Committed(Ack),
    /// It committed and retention has since removed it. Do not send again.
    Purged(Ack),
}

impl Endpoint {
    /// Open a bot session with the bot's own registered key.
    pub async fn open_bot<'a>(&self, key: &'a SoftwareKey, group: Id) -> Result<BotClient<'a>> {
        self.bot_login(BotKey::Borrowed(key), group, Login::Bot)
            .await
    }

    /// Open a bot session owning the bot's key.
    pub async fn open_bot_owned(&self, key: SoftwareKey, group: Id) -> Result<BotClient<'static>> {
        self.bot_login(BotKey::Owned(key), group, Login::Bot).await
    }

    /// Open a hosted bot session with a Plus `bot` pass naming this key.
    /// The session ends at the pass deadline; open a new one with a fresh pass.
    pub async fn open_managed_bot<'a>(
        &self,
        key: &'a SoftwareKey,
        group: Id,
        pass: Vec<u8>,
    ) -> Result<BotClient<'a>> {
        self.bot_login(BotKey::Borrowed(key), group, Login::ManagedBot { pass })
            .await
    }

    /// Open a hosted bot session owning the bot's key, so the session can be
    /// kept across requests and renewed in place with [`BotClient::reauth`].
    pub async fn open_managed_bot_owned(
        &self,
        key: SoftwareKey,
        group: Id,
        pass: Vec<u8>,
    ) -> Result<BotClient<'static>> {
        self.bot_login(BotKey::Owned(key), group, Login::ManagedBot { pass })
            .await
    }

    async fn bot_login<'a>(
        &self,
        key: BotKey<'a>,
        group: Id,
        login: Login,
    ) -> Result<BotClient<'a>> {
        let (transport, mut f) =
            Transport::authenticate(self, key.as_ref(), Some(group), login).await?;
        if f.text(7)? != "bot" {
            return Err(Error::Invalid);
        }
        let client = BotClient {
            transport,
            key,
            group,
            bot: f.fixed(1)?,
            owner: f.fixed(2)?,
            server: self.server,
        };
        count(&mut f, 6)?;
        f.finish()?;
        Ok(client)
    }
}

impl BotClient<'_> {
    /// Publish an approved card's reply through this bot's own session.
    pub async fn approval_publish(
        &mut self,
        p: &spaces_core::wire::approvals::Publication,
    ) -> Result<spaces_core::wire::approvals::Published> {
        crate::owner::approval_publish(&mut self.transport, self.bot, self.owner, p).await
    }

    pub fn bot(&self) -> Id {
        self.bot
    }
    pub fn owner(&self) -> Id {
        self.owner
    }

    /// Renew a hosted bot session in place with a fresh `bot` pass. Returns
    /// the new session end (Unix milliseconds). The server refuses and closes
    /// the socket if the bot is no longer registered and active.
    pub async fn reauth(&mut self, pass: Vec<u8>) -> Result<u64> {
        let mut f = self
            .transport
            .exchange("reauth", pack(vec![(1, Bytes(pass))]), "ok")
            .await?;
        let end = count(&mut f, 1)?;
        f.finish()?;
        Ok(end)
    }

    /// The channels this bot was given, including general.
    pub async fn channel_list(
        &mut self,
        after: Option<Id>,
        limit: u64,
    ) -> Result<Page<ChannelSummary>> {
        if !(1..=PAGE_LIMIT).contains(&limit) {
            return Err(Error::Limit);
        }
        let list = ChannelSummary::LIST;
        let f = self
            .transport
            .exchange(list.verb(), list.request(after, limit), "ok")
            .await?;
        Ok(Page::decode(f, after, limit)?)
    }

    pub async fn history(&mut self, channel: Id, before: Option<u64>) -> Result<History> {
        let f = self
            .transport
            .exchange("history", history_request(channel, before), "ok")
            .await?;
        let files = self.transport.server_files;
        decode_history(f, self.group, channel, before, files)
    }

    /// The newest mention cursor. A runner starting for the first time reads
    /// it before anything else, persists it, and invokes only on mentions
    /// after it. Earlier mentions are catch-up context, never invocations.
    pub async fn mention_head(&mut self) -> Result<u64> {
        Ok(self.mentions(Some(spaces_core::wire::MAX)).await?.head)
    }

    /// People's mentions of this bot after `after`, oldest first. A bot's
    /// mention never appears here ([`Self::mentions_with`] reads those).
    ///
    /// Runners invoke only on live mentions: after the head they recorded at
    /// first start, and from senders they have authorized locally. The feed
    /// is replayable: the same mention comes back for any earlier cursor,
    /// including after a reconnect. Persist the last handled cursor and
    /// dedupe by cursor and message ID before invoking, so one mention never
    /// runs twice.
    pub async fn mentions(&mut self, after: Option<u64>) -> Result<Mentions> {
        self.mentions_with(after, false).await
    }

    /// Whether [`Self::mentions_with`] can return bots' mentions: the server
    /// echoed `bot-asks-v1`.
    pub fn bot_asks(&self) -> bool {
        self.transport.server_bot_asks
    }

    /// [`Self::mentions`], and with `bots`, on a server that has them
    /// ([`Self::bot_asks`]), also other bots' mentions of this bot, each with
    /// the person's message it descends from ([`Ask`]). Elsewhere it reads
    /// people's mentions only.
    pub async fn mentions_with(&mut self, after: Option<u64>, bots: bool) -> Result<Mentions> {
        let bots = bots && self.transport.server_bot_asks;
        let mut body = vec![(2, Uint(12))];
        if let Some(cursor) = after {
            body.push((1, Uint(cursor)))
        }
        if bots {
            body.push((3, Uint(1)));
        }
        let mut f = self
            .transport
            .exchange("mentions", pack(body), "ok")
            .await?;
        let data = f.array(1)?;
        let head = count(&mut f, 3)?;
        if data.len() > 12 {
            return Err(Error::Invalid);
        }
        let mut last = after.unwrap_or(0);
        let mut out = Vec::with_capacity(data.len());
        for item in data {
            let mut row = Fields::from_value(item)?;
            let cursor = count(&mut row, 1)?;
            let channel: Id = row.fixed(2)?;
            let seq = count(&mut row, 3)?;
            let committed = count(&mut row, 4)?;
            let signed = row.bytes(5)?;
            let allowed = match row.optional(7) {
                None => None,
                Some(Uint(n)) if n <= 1 => Some(n == 1),
                Some(_) => return Err(Error::Invalid),
            };
            let extension = crate::optional_bytes(&mut row, 8)?;
            let (message, meta, extension) =
                crate::verified_extended(&signed, Some(row.bytes(6)?), extension)?;
            let root = match row.optional(9) {
                None => None,
                Some(value) if bots => {
                    let mut f = Fields::from_value(value)?;
                    let (root, root_meta, _) =
                        crate::verified_extended(&f.bytes(1)?, Some(f.bytes(2)?), None)?;
                    f.finish()?;
                    Some((root, root_meta))
                }
                Some(_) => return Err(Error::Invalid),
            };
            // The mention's file record (`files-v1`), read with `file_read`.
            let record = match (self.transport.server_files, row.optional(10)) {
                (_, None) => None,
                (true, Some(Bytes(raw))) => Some(raw),
                _ => return Err(Error::Invalid),
            };
            let files = crate::files::verified_files(&signed, record)?;
            // A long message's body record (`parts-v1`), read with `long_text`.
            let body = crate::body::verified_body(&signed, crate::optional_bytes(&mut row, 11)?)?;
            row.finish()?;
            // Named in the annotation or the extension.
            let named = meta.as_ref().is_some_and(|m| {
                spaces_core::wire::mentions::merged(m, extension.as_ref()).contains(&self.bot)
            });
            let by = meta.as_ref().and_then(|m| m.bot);
            let ask = match (by, root) {
                (None, None) => None,
                // A bot's mention descends from a person's message in this
                // channel, and a bot never invokes itself.
                (Some(caller), Some((root, root_meta)))
                    if caller != self.bot
                        && root.group == self.group
                        && root.channel == channel
                        && root.id != message.id
                        && root_meta.as_ref().is_some_and(|m| m.bot.is_none()) =>
                {
                    Some(Ask { caller, root })
                }
                _ => return Err(Error::Invalid),
            };
            if cursor <= last
                || seq == 0
                || message.group != self.group
                || message.channel != channel
                || !named
            {
                return Err(Error::Invalid);
            }
            if cursor > head {
                return Err(Error::Invalid);
            }
            last = cursor;
            out.push(Mention {
                cursor,
                allowed,
                ask,
                row: Row {
                    message,
                    meta,
                    extension,
                    files,
                    body,
                    seq,
                    committed,
                },
            });
        }
        Ok(Mentions { rows: out, head })
    }

    /// The whole long body (`parts-v1`) of a message this bot read, in a
    /// mention or its history, checked against its record and lead-in.
    pub async fn long_text(&mut self, row: &Row) -> Result<String> {
        if row.body.is_some() && !(self.transport.server_parts && self.transport.server_files) {
            return Err(Error::UpdateRequired);
        }
        crate::body::read_long(&mut self.transport, row).await
    }

    /// Sign a reply as this bot. On a server with [`Self::bot_asks`], each
    /// bot it names is invoked once under the person's message the answered
    /// mention descends from; elsewhere its mentions are only kept.
    pub fn prepare_reply(&self, channel: Id, text: &str, mut mentions: Vec<Id>) -> Result<Draft> {
        mentions.sort_unstable();
        mentions.dedup();
        let key = self.key.as_ref();
        let message = Message {
            group: self.group,
            channel,
            id: random()?,
            member: self.owner,
            author: key.public_key(),
            created: crate::now()?,
            text: text.into(),
        };
        let signed = message.signed(key)?;
        Draft::sign(self.server, message, signed, mentions, Some(self.bot), key)
    }

    fn check(&self, draft: &Draft) -> Result<()> {
        let m = &draft.message;
        if draft.server != self.server
            || m.group != self.group
            || m.author != self.key.as_ref().public_key()
            || draft.meta.as_ref().map(|(meta, _)| meta.bot) != Some(Some(self.bot))
        {
            return Err(Error::Denied);
        }
        Ok(())
    }

    /// Recover a reply this bot prepared, from its private record
    /// ([`Draft::record`]), to read its status or send it again. The record
    /// must be this bot's, for the same channel and text.
    pub fn restore_reply(&self, record: &[u8], channel: Id, text: &str) -> Result<Draft> {
        let (server, signed, meta, extension) = crate::decode_record(record, crate::RECORD)?;
        let draft = Draft::open(server, signed, meta, extension)?;
        self.check(&draft)?;
        if draft.message.channel != channel || draft.message.text != text {
            return Err(Error::Conflict);
        }
        Ok(draft)
    }

    /// A reply this bot prepared again, from its [`Outline`] and its text.
    pub fn rebuild_reply(&self, outline: Outline, channel: Id, text: &str) -> Result<Draft> {
        if outline.channel != channel {
            return Err(Error::Conflict);
        }
        outline.rebuild(
            outline::Author {
                server: self.server,
                group: self.group,
                member: self.owner,
                bot: Some(self.bot),
                key: self.key.as_ref(),
            },
            text,
        )
    }

    /// Send a reply. If the acknowledgement is lost, reconnect with `open_bot`
    /// and call `reply_status` before sending the same draft again.
    pub async fn transmit(&mut self, draft: &Draft) -> Result<InFlight<'_>> {
        self.transmit_reply(draft, None).await
    }

    /// Send a reply naming the mention it answers. A server with roles
    /// commits it only if that mention's author may ask this bot now.
    pub async fn transmit_reply(
        &mut self,
        draft: &Draft,
        reply_to: Option<Id>,
    ) -> Result<InFlight<'_>> {
        self.transmit_authorized(draft, reply_to, None).await
    }

    /// Send a reply naming the mention it answers, with the bot owner's
    /// answer authorization (`spaces_core::wire::answer`, PENDING REVIEW),
    /// which a personal bot's reply needs: send field 4.
    pub async fn transmit_authorized(
        &mut self,
        draft: &Draft,
        reply_to: Option<Id>,
        authorization: Option<&[u8]>,
    ) -> Result<InFlight<'_>> {
        self.transmit_guarded(draft, reply_to, authorization, None)
            .await
    }

    /// [`Self::transmit_authorized`] that commits only while the Group is at
    /// the `expected` revision (send field 8): else `Stale`, and nothing
    /// committed. `Unsupported` before anything is sent when the server did
    /// not echo `guarded-send-v1` ([`Self::guarded`]).
    pub async fn transmit_guarded(
        &mut self,
        draft: &Draft,
        reply_to: Option<Id>,
        authorization: Option<&[u8]>,
        expected: Option<u64>,
    ) -> Result<InFlight<'_>> {
        let body = self.reply_body(draft, reply_to, authorization, expected)?;
        let request = random()?;
        self.transport.write("send", request, body).await?;
        Ok(InFlight {
            transport: &mut self.transport,
            request,
            id: draft.id(),
        })
    }

    /// Whether [`Self::transmit_authorized`] would send this reply: every
    /// check it makes before writing, and nothing sent. `update_required`
    /// when the reply needs the mentions extension and the server did not
    /// echo `unbounded-v1`, `limit` when its frame would pass the session's
    /// `send` bound.
    pub fn ready_reply(
        &self,
        draft: &Draft,
        reply_to: Option<Id>,
        authorization: Option<&[u8]>,
    ) -> Result<()> {
        self.ready_guarded(draft, reply_to, authorization, None)
    }

    /// Whether [`Self::transmit_guarded`] would send this reply, as
    /// [`Self::ready_reply`]; also `Unsupported` for an `expected` revision
    /// the server can't enforce.
    pub fn ready_guarded(
        &self,
        draft: &Draft,
        reply_to: Option<Id>,
        authorization: Option<&[u8]>,
        expected: Option<u64>,
    ) -> Result<()> {
        self.reply_body(draft, reply_to, authorization, expected)
            .map(|_| ())
    }

    /// Whether a reply may name the revision it commits at: the server
    /// echoed `guarded-send-v1`.
    pub fn guarded(&self) -> bool {
        self.transport.server_guarded
    }

    /// The `send` body of a reply, after every local check.
    fn reply_body(
        &self,
        draft: &Draft,
        reply_to: Option<Id>,
        authorization: Option<&[u8]>,
        expected: Option<u64>,
    ) -> Result<Vec<u8>> {
        self.check(draft)?;
        crate::check_unbounded(&self.transport, draft)?;
        if authorization.is_some_and(|a| a.len() > spaces_core::wire::answer::MAX) {
            return Err(Error::Invalid);
        }
        // Never sent where it would not be enforced: the reply is not sent.
        if expected.is_some() && !self.transport.server_guarded {
            return Err(Error::Unsupported);
        }
        if expected.is_some_and(|rev| rev > spaces_core::wire::MAX) {
            return Err(Error::Invalid);
        }
        let body = match (reply_to, authorization) {
            // An authorization, or a revision, always comes with the mention
            // the reply answers.
            (None, None) if expected.is_none() => draft.send_body(),
            (None, _) => return Err(Error::Invalid),
            (Some(id), authorization) => {
                // A server without roles would refuse the extra field.
                if !self.transport.server_roles {
                    return Err(Error::UpdateRequired);
                }
                let mut f = Fields::decode(&draft.send_body())?;
                let mut fields = vec![(1, bytes(&f.bytes(1)?))];
                if let Some(Bytes(raw)) = f.optional(2) {
                    fields.push((2, bytes(&raw)));
                }
                fields.push((3, bytes(&id)));
                if let Some(a) = authorization {
                    fields.push((4, bytes(a)));
                }
                if let Some(Bytes(raw)) = f.optional(5) {
                    fields.push((5, bytes(&raw)));
                }
                if let Some(rev) = expected {
                    fields.push((8, Uint(rev)));
                }
                pack(fields)
            }
        };
        crate::check_send_frame(self.group, &body, false)?;
        Ok(body)
    }

    /// Whether a reply committed, by its message ID. Never sends it. Only
    /// `NotCommitted` allows transmitting the same draft again.
    pub async fn reply_status(&mut self, draft: &Draft) -> Result<ReplyStatus> {
        self.check(draft)?;
        self.status_of(draft.id()).await
    }

    /// [`reply_status`](Self::reply_status) of a reply of this bot whose text is not at hand.
    pub async fn status_of(&mut self, id: Id) -> Result<ReplyStatus> {
        let mut f = self
            .transport
            .exchange("send.status", pack(vec![(1, bytes(&id))]), "ok")
            .await?;
        let found = match f.optional(1) {
            None => ReplyStatus::NotCommitted,
            Some(Bytes(raw)) if raw.as_slice() == id.as_slice() => {
                let seq = count(&mut f, 2)?;
                if seq == 0 || count(&mut f, 3)? != seq {
                    return Err(Error::Invalid);
                }
                let ack = Ack {
                    id,
                    seq,
                    committed: count(&mut f, 4)?,
                };
                if wire_flag(&mut f)? {
                    ReplyStatus::Purged(ack)
                } else {
                    ReplyStatus::Committed(ack)
                }
            }
            Some(_) => return Err(Error::Invalid),
        };
        f.finish()?;
        Ok(found)
    }
}

fn wire_flag(f: &mut Fields) -> Result<bool> {
    Ok(spaces_core::wire::flag(f, 5)?)
}

impl BotClient<'_> {
    /// Bytes of file `index` of a message that mentions this bot. The server
    /// serves no other message's files to a bot.
    pub async fn file_read(
        &mut self,
        channel: Id,
        message: Id,
        index: u64,
        offset: u64,
    ) -> Result<crate::FileBytes> {
        if !self.transport.server_files {
            return Err(Error::UpdateRequired);
        }
        let body = crate::files::read_request(channel, message, index, offset);
        let f = self.transport.exchange("file.read", body, "ok").await?;
        crate::files::read_answer(f, offset)
    }
}
