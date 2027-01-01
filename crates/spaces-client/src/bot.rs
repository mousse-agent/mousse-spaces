//! A registered bot's connection: its channels, who asks it, and its replies.
use crate::{
    messages::{self, Page, Post},
    outline, random,
    transport::Transport,
    Ack, Draft, Endpoint, Error, InFlight, Outline, Result,
};
use mousse_net_core::identity::SoftwareKey;
use spaces_core::{
    wire::{
        bots::{self, Ask, Asked, Feed, Place, Reply},
        bytes, count,
        directory::{self, ChannelSummary, Item, PAGE_LIMIT},
        ensure, flag,
        messages::List,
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

/// A question to this bot. Pass `cursor` back to read later ones.
#[derive(Clone, Debug, PartialEq)]
pub struct Mention {
    pub cursor: u64,
    /// The question as it stands now.
    pub post: Post,
    /// Whether everybody who asks may ask this bot now.
    pub allowed: bool,
    /// The bot replied to it already.
    pub answered: bool,
    /// For another bot's question, the person's message the chain began with.
    pub root: Option<Post>,
}

impl Mention {
    /// The version of the words this bot must not have missed: a person's.
    /// What a bot wrote never changes.
    pub fn version(&self) -> Option<Id> {
        self.root.as_ref().unwrap_or(&self.post).version()
    }
}

/// One page of mentions, and where the Group's list of them is now.
pub struct Mentions {
    pub rows: Vec<Mention>,
    pub head: Place,
    /// The server was restored from a copy that is older than the place asked
    /// for. The numbers go on where that copy ends.
    pub reset: bool,
}

impl Mentions {
    /// Where to go on once `mention` is handled.
    pub fn place(&self, mention: &Mention) -> Place {
        Place {
            cursor: mention.cursor,
            runs: self.head.runs.clone(),
        }
    }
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
        // An older server would take an answer to words that changed.
        if !transport.server_changes {
            return Err(Error::ServerUpdateRequired);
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

impl messages::Reader for BotClient<'_> {
    fn group(&self) -> Id {
        self.group
    }
    async fn ask(&mut self, kind: &str, body: Vec<u8>) -> Result<Fields> {
        self.transport.exchange(kind, body, "ok").await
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
    ) -> Result<directory::Page<ChannelSummary>> {
        if !(1..=PAGE_LIMIT).contains(&limit) {
            return Err(Error::Limit);
        }
        let list = ChannelSummary::LIST;
        let f = self
            .transport
            .exchange(list.verb(), list.request(after, limit), "ok")
            .await?;
        Ok(directory::Page::decode(f, after, limit)?)
    }

    /// A page of a list of messages.
    pub async fn history(&mut self, ask: &List) -> Result<Page> {
        messages::page(self, ask).await
    }

    /// Where the list of mentions is now. A runner starting for the first time
    /// reads it before anything else, persists it, and invokes only on mentions
    /// after it. Earlier mentions are catch-up context, never invocations.
    pub async fn mention_head(&mut self) -> Result<Place> {
        Ok(self.feed(Place::default(), None, 0, false).await?.head)
    }

    async fn feed(
        &mut self,
        after: Place,
        start: Option<Place>,
        limit: u64,
        bots: bool,
    ) -> Result<Feed> {
        let ask = Ask {
            after,
            limit,
            bots,
            start,
        };
        let feed = self.transport.exchange(bots::FEED, ask.encode(), "ok");
        Ok(Feed::decode(feed.await?, &ask)?)
    }

    /// Who asks this bot after the place `after`, oldest first: people, and
    /// with `bots` other bots too, each with the person's message its chain
    /// began with.
    ///
    /// Runners invoke only on live mentions: after `start`, the head they
    /// recorded at first start, and from senders they have authorized locally.
    /// A server that was restored from a copy finds both in its own list. The
    /// feed is replayable: the same mention comes back for any earlier place,
    /// including after a reconnect, always with the words of now, until its
    /// message is removed or no longer names this bot. Persist the place of
    /// the last handled one ([`Mentions::place`]).
    pub async fn mentions(
        &mut self,
        after: impl Into<Place>,
        start: Option<Place>,
        bots: bool,
    ) -> Result<Mentions> {
        let feed = self.feed(after.into(), start, bots::MOST, bots).await?;
        let mut rows = Vec::with_capacity(feed.rows.len());
        for row in feed.rows {
            let root = match row.root {
                None => None,
                Some(id) => {
                    let (_, mut found) = messages::by_id(self, row.channel, &[id]).await?;
                    match found.pop() {
                        Some(root) if root.said.is_ok() => Some(root),
                        // It went since the feed was read, and the question
                        // with it.
                        _ => continue,
                    }
                }
            };
            rows.push(self.mention(row, root)?);
        }
        Ok(Mentions {
            rows,
            head: feed.head,
            reset: feed.reset,
        })
    }

    fn mention(&self, row: Asked, root: Option<Post>) -> Result<Mention> {
        let post = Post::verify(self.group, row.channel, row.question)?;
        let named = post.said.as_ref().is_ok_and(|s| s.bots.contains(&self.bot));
        // A bot's question comes from a person's message in this channel, and
        // a bot never asks itself.
        let caller = post.wrote.bot;
        ensure(
            named
                && caller.is_some() == root.is_some()
                && caller != Some(self.bot)
                && root.as_ref().is_none_or(|r| r.wrote.bot.is_none()),
        )?;
        Ok(Mention {
            cursor: row.cursor,
            post,
            allowed: row.allowed,
            answered: row.answered,
            root,
        })
    }

    /// The words of a message that are too long to come with it.
    pub async fn long_words(&mut self, post: &Post) -> Result<String> {
        messages::words(&mut self.transport, post).await
    }

    /// Sign a reply as this bot, under the message `parent` if it was asked
    /// there. Each bot it names is asked once under the person's message the
    /// chain began with.
    pub fn prepare_reply(
        &self,
        channel: Id,
        text: &str,
        mut mentions: Vec<Id>,
        parent: Option<Id>,
    ) -> Result<Draft> {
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
        Draft::sign(self.server, message, signed, mentions, Some(self.bot), key)?.within(
            parent,
            false,
            vec![],
            None,
            key,
        )
    }

    fn own(&self, draft: &Draft) -> Result<()> {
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

    /// Send a reply to the question `to` names. If the acknowledgement is
    /// lost, reconnect with `open_bot` and call `reply_status` before sending
    /// the same draft again. Where `to` names a revision, `Stale` when the
    /// Group is at another, and `Unsupported`, with nothing sent, where the
    /// server did not echo `guarded-send-v1`.
    pub async fn transmit(&mut self, draft: &Draft, to: &Reply) -> Result<InFlight<'_>> {
        let body = self.reply_body(draft, to)?;
        let request = random()?;
        self.transport.write("send", request, body).await?;
        Ok(InFlight {
            transport: &mut self.transport,
            request,
            id: draft.id(),
        })
    }

    /// Whether [`Self::transmit`] would send this reply: every check it makes
    /// before writing, and nothing sent. `limit` when its frame would pass
    /// the session's `send` bound.
    pub fn ready_reply(&self, draft: &Draft, to: &Reply) -> Result<()> {
        self.reply_body(draft, to).map(|_| ())
    }

    fn reply_body(&self, draft: &Draft, to: &Reply) -> Result<Vec<u8>> {
        self.own(draft)?;
        // Never sent where it would not be enforced.
        if to.expected.is_some() && !self.transport.server_guarded {
            return Err(Error::Unsupported);
        }
        let mut fields = draft.send_fields();
        fields.extend(to.fields());
        let body = pack(fields);
        crate::check_send_frame(self.group, &body, false)?;
        Ok(body)
    }

    /// Ask right before an act outside whether the question still stands as
    /// this bot read it, and whether it may answer it. The answer to these
    /// words is taken from here on, also when they change.
    pub async fn check(&mut self, channel: Id, on: &Reply) -> Result<()> {
        let body = bots::check(channel, on);
        let f = self.transport.exchange(bots::CHECK, body, "ok").await?;
        Ok(f.finish()?)
    }

    /// Whether a reply committed, by its message ID. Never sends it. Only
    /// `NotCommitted` allows transmitting the same draft again.
    pub async fn reply_status(&mut self, draft: &Draft) -> Result<ReplyStatus> {
        self.own(draft)?;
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
                if flag(&mut f, 5)? {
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
        let body = crate::files::read_request(channel, message, index, offset);
        let f = self.transport.exchange("file.read", body, "ok").await?;
        crate::files::read_answer(f, offset)
    }
}
