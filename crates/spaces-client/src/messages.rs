//! Messages as they stand now, whole: a page of a list, messages by their
//! IDs, changes, and the watch that tells of new and changed ones
//! (`wire::messages`). Each is checked against what its writer signed.
use crate::{
    body, check_send_frame, count, live::Subscription, pack, random, transport::Transport, Client,
    Draft, Error, Result,
};
use spaces_core::{
    wire::{
        bytes,
        change::{Change, Reference, State, Target},
        context::{Context, Everyone},
        directory::ID_PAGE,
        ensure,
        files::MessageFiles,
        mentions,
        messages::{
            self as wire, At, Content, Current, Get, Got, List, Listing, Partial, Place, Question,
            Replies, Since, Watched, MAX_IDS, WATCH_PART,
        },
        reactions::valid_emoji,
        Fields, Hash, SpaceSigner,
        Value::Uint,
        MESSAGE,
    },
    Id,
};

/// The words of a message.
#[derive(Clone, Debug, PartialEq)]
pub enum Text {
    Whole(String),
    /// They are long: read them with [`Client::long_words`]. `lead` is how
    /// they begin, for a message that was sent with them.
    Long {
        lead: Option<String>,
        length: u64,
        sha256: Hash,
    },
}

/// What a message says.
#[derive(Clone, Debug, PartialEq)]
pub struct Said {
    pub text: Text,
    /// The change that made these words, and when the server took it. `None`:
    /// they are the first.
    pub edited: Option<(Id, u64)>,
    /// The bots, people and groups of people the words name.
    pub bots: Vec<Id>,
    pub people: Vec<Id>,
    pub everyone: Option<Everyone>,
    pub files: Option<MessageFiles>,
}

/// The last choice of an answer under a question.
#[derive(Clone, Debug, PartialEq)]
pub struct Answer {
    /// Which choice this is, who made it, and when.
    pub version: Id,
    pub by: Id,
    pub at: u64,
    /// The reply chosen, with the version of its words. `None`: the choice
    /// was taken back.
    pub chosen: Option<Reference>,
    /// That reply as it stands now, without its own replies and answer.
    pub reply: Option<Box<Post>>,
}

/// A message as it stands now.
#[derive(Clone, Debug, PartialEq)]
pub struct Post {
    pub channel: Id,
    /// Who wrote it, and when. A change of it names all of this.
    pub wrote: Target,
    pub seq: u64,
    pub committed: u64,
    pub clock: u64,
    /// The message it replies to, and whether it stands in the main list too.
    pub parent: Option<Id>,
    pub also: bool,
    /// `Err`: the member who removed it, and when.
    pub said: std::result::Result<Said, (Id, u64)>,
    pub reactions: Vec<(String, Vec<Id>)>,
    pub replies: Option<Replies>,
    pub answer: Option<Answer>,
    /// In a bot's message: the question it answers.
    pub question: Option<Question>,
    /// What a live event or a bot's page had no room for. [`Client::posts`]
    /// has it.
    pub partial: Partial,
}

impl Post {
    pub fn id(&self) -> Id {
        self.wrote.message
    }

    /// The version of its words.
    pub fn version(&self) -> Option<Id> {
        self.said.as_ref().ok()?.edited.map(|(version, _)| version)
    }

    pub(crate) fn verify(group: Id, channel: Id, m: Current) -> Result<Self> {
        let place = |raw: Option<Vec<u8>>, message: &_, digest| -> Result<_> {
            let context = raw.map(|raw| Context::verify(&raw, message, digest));
            let context = context.transpose()?;
            // What it replies to is the writer's word, not the server's.
            let said = context
                .as_ref()
                .map_or((None, false), |c| (c.parent, c.also));
            ensure(said == (m.parent, m.also))?;
            Ok(context)
        };
        let change = |signed: &[u8]| -> Result<Change> {
            let (c, _) = Change::verify(signed)?;
            ensure(c.group == group && c.channel == channel)?;
            Ok(c)
        };
        let (wrote, said) = match m.content {
            Content::Sent { signed, body } => {
                let long = body::verified_body(&signed, body)?;
                let (message, annotation, extension) =
                    crate::verified_extended(&signed, m.meta, m.extension)?;
                ensure(message.group == group && message.channel == channel)?;
                let digest = spaces_core::wire::Message::verify(&signed)?.1;
                let context = place(m.context, &message, digest)?;
                let files = m
                    .files
                    .map(|raw| MessageFiles::verify(&raw, &message, digest));
                let bot = annotation.as_ref().and_then(|a| a.bot);
                let said = Said {
                    edited: None,
                    bots: annotation
                        .as_ref()
                        .map_or_else(Vec::new, |a| mentions::merged(a, extension.as_ref())),
                    people: context.as_ref().map_or_else(Vec::new, |c| c.people.clone()),
                    everyone: context.and_then(|c| c.everyone),
                    files: files.transpose()?,
                    text: Text::Whole(String::new()),
                };
                let wrote = Target::of(&message, digest, bot);
                let text = match long {
                    None => Text::Whole(message.text),
                    Some(long) => Text::Long {
                        lead: Some(message.text),
                        length: long.length,
                        sha256: long.sha256,
                    },
                };
                (wrote, Ok(Said { text, ..said }))
            }
            Content::Edited {
                change: stated,
                words,
            } => {
                let c = change(&stated.signed)?;
                let State::Words(w) = &c.state else {
                    return Err(Error::Invalid);
                };
                // Words are only ever their writer's.
                ensure(c.member == c.target.member && c.target.bot.is_none())?;
                let text = match words {
                    Some(words) => Text::Whole(w.check(&words)?),
                    None => Text::Long {
                        lead: None,
                        length: w.length,
                        sha256: w.sha256,
                    },
                };
                // The files and the context were signed with the first words.
                let (message, digest) = (c.message(String::new()), c.target.digest);
                place(m.context, &message, digest)?;
                let files = m.files.map(|raw| MessageFiles::of(&raw, &message, digest));
                let mut files = files.transpose()?;
                if let Some(files) = &mut files {
                    files.fallback = false;
                }
                let said = Said {
                    text,
                    edited: Some((c.id, stated.committed)),
                    bots: w.bots.clone(),
                    people: w.people.clone(),
                    everyone: w.everyone,
                    files,
                };
                (c.target, Ok(said))
            }
            Content::Removed(stated) => {
                let c = change(&stated.signed)?;
                ensure(c.state == State::Removed)?;
                (c.target, Err((c.member, stated.committed)))
            }
        };
        ensure(wrote.message == m.id && m.reactions.iter().all(|(e, _)| valid_emoji(e)))?;
        let answer = m.answer.map(|a| {
            let c = change(&a.change.signed)?;
            let State::Answer { reply: chosen, .. } = c.state else {
                return Err(Error::Invalid);
            };
            let reply = a.reply.map(|reply| Self::verify(group, channel, *reply));
            let reply = reply.transpose()?;
            ensure(c.target.message == m.id)?;
            ensure(
                reply
                    .as_ref()
                    .is_none_or(|r| chosen.is_some_and(|c| c.message == r.id())),
            )?;
            Ok(Answer {
                version: c.id,
                by: c.member,
                at: a.change.committed,
                chosen,
                reply: reply.map(Box::new),
            })
        });
        Ok(Self {
            channel,
            wrote,
            seq: m.seq,
            committed: m.committed,
            clock: m.clock,
            parent: m.parent,
            also: m.also,
            said,
            reactions: m.reactions,
            replies: m.replies,
            answer: answer.transpose()?,
            question: m.question,
            partial: m.partial,
        })
    }
}

/// A page of a channel's main list, or of the replies to one message.
#[derive(Clone, Debug, PartialEq)]
pub struct Page {
    /// The message whose replies these are.
    pub parent: Option<Id>,
    /// Where the channel is with everything here in it.
    pub place: Place,
    pub head: u64,
    pub floor: u64,
    /// Every message of this list with a number in `from..=to` is here.
    pub from: u64,
    pub to: u64,
    /// More of this list lies before `from`, or after `to`.
    pub older: bool,
    pub newer: bool,
    /// The reader's place in this list.
    pub read: Option<u64>,
    pub posts: Vec<Post>,
    /// What the replies among them answer, where it isn't one of them.
    /// `None`: it is no longer kept.
    pub parents: Vec<(Id, Option<Post>)>,
    /// With the newest page of the main list: where replies are unread for
    /// the reader, newest reply first, at most 8.
    pub unread: Vec<Id>,
}

/// What became of a change. None of it is an error.
#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    /// It is in, now or since an earlier try. The message as it stands now.
    Saved(Box<Post>),
    /// Somebody was faster. Nothing was written; this is the newest state.
    Changed(Box<Post>),
    /// This message, the target or the chosen reply, is removed or no longer
    /// kept. Nothing was written.
    Gone { message: Id, removed: bool },
}

/// How far a member has read a list ([`Client::read_to`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Read {
    pub at: u64,
    /// How much is unread there, if that list counts for them.
    pub unread: Option<u64>,
    /// Where the channel is with everything read in it.
    pub place: Place,
}

impl Draft {
    /// Bind what it replies to and the people it names.
    pub(crate) fn within(
        self,
        parent: Option<Id>,
        also: bool,
        mut people: Vec<Id>,
        everyone: Option<Everyone>,
        key: &(impl SpaceSigner + ?Sized),
    ) -> Result<Self> {
        people.sort_unstable();
        people.dedup();
        let context = Context {
            parent,
            also,
            people,
            everyone,
            ..Context::for_message(&self.signed)?
        };
        let context = match context.is_empty() {
            true => None,
            false => Some(context.signed_with(key)?),
        };
        Ok(Self { context, ..self })
    }
}

/// Where messages are read: the connection of a device, or of a bot.
pub(crate) trait Reader {
    fn group(&self) -> Id;
    async fn ask(&mut self, kind: &str, body: Vec<u8>) -> Result<Fields>;
}

impl<K: SpaceSigner + ?Sized> Reader for Client<'_, K> {
    fn group(&self) -> Id {
        self.group
    }
    async fn ask(&mut self, kind: &str, body: Vec<u8>) -> Result<Fields> {
        Client::ask(self, kind, body).await
    }
}

/// A page of a list, with every message its replies answer.
pub(crate) async fn page(on: &mut impl Reader, ask: &List) -> Result<Page> {
    let page = Listing::decode(on.ask(wire::LIST, ask.encode()).await?)?;
    let (group, channel) = (on.group(), ask.channel);
    ensure(page.parent == ask.parent || matches!(ask.at, At::Around(_)))?;
    let mut posts = Vec::with_capacity(page.messages.len());
    for m in page.messages {
        let post = Post::verify(group, channel, m)?;
        ensure(post.parent == page.parent || (page.parent.is_none() && post.also))?;
        posts.push(post);
    }
    let mut parents = Vec::with_capacity(page.parents.len());
    for (id, parent) in page.parents {
        let parent = parent
            .map(|m| Post::verify(group, channel, m))
            .transpose()?;
        ensure(parent.as_ref().is_none_or(|p| p.id() == id))?;
        parents.push((id, parent));
    }
    let mut missing: Vec<Id> = posts.iter().filter_map(|p| p.parent).collect();
    missing.extend(page.parent);
    missing.retain(|id| {
        parents.iter().all(|(known, _)| known != id) && posts.iter().all(|p| p.id() != *id)
    });
    missing.sort_unstable();
    missing.dedup();
    for ids in missing.chunks(MAX_IDS) {
        let (_, mut found) = by_id(on, channel, ids).await?;
        for id in ids {
            let at = found.iter().position(|p| p.id() == *id);
            parents.push((*id, at.map(|at| found.swap_remove(at))));
        }
    }
    Ok(Page {
        parent: page.parent,
        place: page.place,
        head: page.head,
        floor: page.floor,
        from: page.from,
        to: page.to,
        older: page.older,
        newer: page.newer,
        read: page.read,
        posts,
        parents,
        unread: page.unread,
    })
}

/// Messages by their IDs, as far as each fits, and where the channel was
/// before them.
pub(crate) async fn by_id(
    on: &mut impl Reader,
    channel: Id,
    ids: &[Id],
) -> Result<(Place, Vec<Post>)> {
    if ids.is_empty() || ids.len() > MAX_IDS {
        return Err(Error::Limit);
    }
    let mut place = None;
    let mut posts = Vec::with_capacity(ids.len());
    let mut left = ids;
    loop {
        let ask = Get {
            channel,
            messages: left.to_vec(),
        };
        let got = Got::decode(on.ask(wire::GET, ask.encode()).await?)?;
        let place = *place.get_or_insert(got.place);
        for m in got.messages {
            let at = left.iter().position(|id| *id == m.id);
            left = &left[at.ok_or(Error::Invalid)? + 1..];
            posts.push(Post::verify(on.group(), channel, m)?);
        }
        if !got.more || left.is_empty() {
            return Ok((place, posts));
        }
    }
}

/// Most parts read of one message's reactions, also when it changes meanwhile.
const PARTS: usize = 1024;

/// The words of a message, read over `t` if they are long.
pub(crate) async fn words(t: &mut Transport, post: &Post) -> Result<String> {
    let Ok(said) = &post.said else {
        return Err(Error::Gone);
    };
    match &said.text {
        Text::Whole(text) => Ok(text.clone()),
        Text::Long { length, sha256, .. } => {
            body::read_whole(t, post.channel, post.id(), *length, *sha256).await
        }
    }
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// An older server would show words that were changed or removed.
    pub(crate) fn whole_messages(&self) -> Result<()> {
        if self.transport.server_changes {
            Ok(())
        } else {
            Err(Error::ServerUpdateRequired)
        }
    }

    /// Reply to `parent`, in the main list too with `also`, and name people.
    /// Call it before the first try of the draft.
    pub fn in_context(
        &self,
        draft: Draft,
        parent: Option<Id>,
        also: bool,
        people: Vec<Id>,
        everyone: Option<Everyone>,
    ) -> Result<Draft> {
        draft.within(parent, also, people, everyone, self.device)
    }

    /// A page of a list. What the server had no room for is read too.
    pub async fn list(&mut self, ask: &List) -> Result<Page> {
        self.whole_messages()?;
        let mut page = page(self, ask).await?;
        for post in page
            .posts
            .iter_mut()
            .chain(page.parents.iter_mut().filter_map(|(_, p)| p.as_mut()))
        {
            self.complete(post).await?;
        }
        Ok(page)
    }

    /// Messages of `channel` by their IDs (1 to [`MAX_IDS`]), in the order
    /// asked, and where the channel was before them. One that is left out is no
    /// longer kept, or never was in this channel.
    pub async fn posts(&mut self, channel: Id, ids: &[Id]) -> Result<(Place, Vec<Post>)> {
        self.whole_messages()?;
        let (place, mut posts) = by_id(self, channel, ids).await?;
        for post in &mut posts {
            self.complete(post).await?;
        }
        Ok((place, posts))
    }

    /// Read what a message is missing.
    async fn complete(&mut self, post: &mut Post) -> Result<()> {
        let channel = post.channel;
        let chosen = post.answer.as_ref().and_then(|a| a.chosen);
        if let (true, Some(chosen)) = (post.partial.answer, chosen) {
            let mut reply = by_id(self, channel, &[chosen.message]).await?.1.pop();
            if let Some(reply) = &mut reply {
                (reply.replies, reply.answer) = (None, None);
                reply.partial.answer = false;
                self.read_reactions(reply).await?;
            }
            if let Some(answer) = &mut post.answer {
                answer.reply = reply.map(Box::new);
            }
        }
        post.partial.answer = false;
        self.read_reactions(post).await
    }

    /// Who reacted to a message, however many. A message that changes between
    /// two parts is read again from the start.
    async fn reactions(&mut self, channel: Id, message: Id) -> Result<wire::Reactions> {
        let (mut all, mut clock) = (wire::Reactions::new(), None);
        for _ in 0..PARTS {
            let known = all.iter().map(|(_, who)| who.len() as u64).sum();
            let ask = wire::reactions(channel, message, known);
            let part = wire::Reacted::decode(self.ask(wire::REACTIONS, ask).await?)?;
            if clock.replace(part.clock).is_some_and(|c| c != part.clock) {
                (all, clock) = (Vec::new(), None);
                continue;
            }
            for (emoji, who) in part.reactions {
                ensure(valid_emoji(&emoji))?;
                match all.last_mut() {
                    Some((last, people)) if *last == emoji => people.extend(who),
                    _ => all.push((emoji, who)),
                }
            }
            if !part.more {
                return Ok(all);
            }
        }
        Err(Error::Busy)
    }

    async fn read_reactions(&mut self, post: &mut Post) -> Result<()> {
        if post.partial.reactions {
            post.reactions = self.reactions(post.channel, post.id()).await?;
            post.partial.reactions = false;
        }
        Ok(())
    }

    /// The words of a message that are too long to come with it.
    pub async fn long_words(&mut self, post: &Post) -> Result<String> {
        words(self.ready().await?, post).await
    }

    /// Sign the new `state` of a message, as the change `id` of the time
    /// `created`. `text` has the new words, if it is an edit; this binds them.
    /// The same input is the same change to the server, so one whose answer
    /// was lost may be sent again.
    pub fn sign_change(
        &self,
        channel: Id,
        id: Id,
        created: u64,
        target: Target,
        state: State,
        text: &str,
    ) -> Result<Vec<u8>> {
        let state = match state {
            State::Words(words) => State::Words(words.of(text)),
            other => other,
        };
        let change = Change {
            group: self.group,
            channel,
            id,
            member: self.member,
            device: self.device.public_key(),
            created,
            target,
            state,
        };
        Ok(change.signed_with(self.device)?)
    }

    /// Send a change ([`Self::sign_change`]), with the new words of an edit.
    /// What became of it, and where the channel is since.
    pub async fn change(&mut self, signed: &[u8], text: &str) -> Result<(Outcome, Place)> {
        self.whole_messages()?;
        let (change, _) = Change::verify(signed)?;
        let (channel, message) = (change.channel, change.target.message);
        let edit = matches!(change.state, State::Words(_));
        let long = edit && text.len() > MESSAGE;
        let upload = match long {
            true => Some(self.upload_text(channel, text).await?),
            false => None,
        };
        let words = (edit && !long).then_some(text.as_bytes());
        let body = wire::change(signed, words, upload);
        check_send_frame(self.group, &body, true)?;
        let answer = self.ask(wire::CHANGE, body).await?;
        self.became(channel, message, answer).await
    }

    /// What the server says became of a change of `message`.
    pub(crate) async fn became(
        &mut self,
        channel: Id,
        message: Id,
        answer: Fields,
    ) -> Result<(Outcome, Place)> {
        let whole = |m: Box<Current>| -> Result<_> {
            ensure(m.id == message)?;
            Ok(Box::new(Post::verify(self.group, channel, *m)?))
        };
        let (outcome, place) = wire::Outcome::decode(answer)?;
        let mut outcome = match outcome {
            wire::Outcome::Saved(m) => Outcome::Saved(whole(m)?),
            wire::Outcome::Changed(m) => Outcome::Changed(whole(m)?),
            wire::Outcome::Gone { message, removed } => Outcome::Gone { message, removed },
        };
        if let Outcome::Saved(post) | Outcome::Changed(post) = &mut outcome {
            self.complete(post).await?;
        }
        Ok((outcome, place))
    }

    /// Move this member's place in the main list of `channel`, or in the
    /// replies to `parent`, forward to `seq`.
    pub async fn read_to(&mut self, channel: Id, parent: Option<Id>, seq: u64) -> Result<Read> {
        self.whole_messages()?;
        let mut fields = vec![(1, bytes(&channel)), (2, Uint(seq))];
        fields.extend(parent.map(|parent| (3, bytes(&parent))));
        let mut f = self.ask("read.advance", pack(fields)).await?;
        let at = count(&mut f, 1)?;
        let unread = f.optional(2).map(|n| match n {
            Uint(n) => Ok(n),
            _ => Err(Error::Invalid),
        });
        let read = Read {
            at,
            unread: unread.transpose()?,
            place: Place::decode(&f.bytes(3)?)?,
        };
        f.finish()?;
        Ok(read)
    }

    /// Watch channels, each from a place this device kept, or from now. The
    /// Group's changes since `revision` are told again. With `reset` a channel
    /// starts now too: the server is not where the device left it.
    pub async fn watch(
        self,
        channels: &[impl Into<Since> + Clone],
        revision: Option<u64>,
    ) -> Result<(Subscription, Vec<Watched>)> {
        self.whole_messages()?;
        let channels: Vec<Since> = channels.iter().cloned().map(Into::into).collect();
        let mut transport = self.transport.into_inner();
        let mut request = Id::default();
        let mut from = revision;
        let mut watched: Vec<Watched> = Vec::with_capacity(channels.len());
        let parts = channels.chunks(WATCH_PART);
        let last = parts.len().checked_sub(1).ok_or(Error::Invalid)?;
        for (n, part) in parts.enumerate() {
            request = random()?;
            let body = wire::watch(part, from, n < last);
            transport.write(wire::WATCH, request, body).await?;
            let (now, found) = wire::decode_watching(transport.read(request, "ok").await?)?;
            let asked = part.iter().map(|since| &since.channel);
            ensure(found.iter().map(|w| &w.channel).eq(asked) && from.is_none_or(|r| r <= now))?;
            // What changes between two parts is told again.
            from = from.or(Some(now));
            watched.extend(found);
        }
        let places = watched.iter().map(|w| (w.channel, w.place)).collect();
        let revision = from.ok_or(Error::Invalid)?;
        let sub = Subscription::watching(
            transport,
            request,
            self.group,
            places,
            revision,
            self.pass_schedule,
        );
        Ok((sub, watched))
    }

    /// Whether this server is new enough for everything about messages.
    pub fn supports_changes(&self) -> bool {
        self.transport.server_changes
    }

    /// For each `(channel, after)`: how much is unread for this member in the
    /// main list above that number. A channel they cannot see counts 0. At
    /// most `ID_PAGE` at once.
    pub async fn unread_counts(&mut self, asked: &[(Id, u64)]) -> Result<Vec<u64>> {
        use spaces_core::wire::unread;
        self.whole_messages()?;
        if asked.is_empty() || asked.len() > ID_PAGE as usize {
            return Err(Error::Limit);
        }
        let fields = self.ask(unread::KIND, unread::request(asked)).await?;
        unread::counts(fields, asked.len()).map_err(Into::into)
    }
}

impl Subscription {
    /// New and changed messages of a watched channel, in the order of the
    /// channel's clock. The place moves with them.
    pub(crate) fn messages(&mut self, f: spaces_core::wire::Fields) -> Result<crate::LiveEvent> {
        let (channel, changes) = wire::Changes::decode(f)?;
        let group = self.group;
        let place = self.place(channel)?;
        let mut clock = place.clock;
        for m in &changes.messages {
            ensure(m.clock > clock)?;
            clock = m.clock;
        }
        ensure(changes.place.clock == clock && !changes.messages.is_empty())?;
        *place = changes.place;
        let posts = changes.messages.into_iter();
        Ok(crate::LiveEvent::Messages {
            channel,
            place: changes.place,
            posts: posts
                .map(|m| Post::verify(group, channel, m))
                .collect::<Result<_>>()?,
            more: changes.more,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::identity::SoftwareKey;
    use spaces_core::wire::{
        change::Words,
        messages::{Partial, Stated},
        Message,
    };

    /// The server says something else about a message than who wrote it.
    #[test]
    fn only_what_its_writer_signed_is_taken() {
        let key = |n| SoftwareKey::from_secret_bytes(&[n; 32]).unwrap();
        let (jo, mina) = (key(7), key(8));
        let (group, channel, parent) = ([1; 16], [2; 16], Some([9; 16]));
        let message = Message {
            group,
            channel,
            id: [4; 16],
            member: [5; 16],
            author: jo.public_key(),
            created: 1_700_000_000_000,
            text: "At noon".into(),
        };
        let signed = message.signed(&jo).unwrap();
        let context = Context::for_message(&signed).unwrap();
        let context = Context { parent, ..context }.signed_with(&jo).unwrap();
        let sent = Current {
            id: message.id,
            seq: 3,
            committed: 1,
            clock: 1,
            parent,
            also: false,
            content: Content::Sent { signed, body: None },
            meta: None,
            extension: None,
            context: Some(context),
            files: None,
            reactions: Vec::new(),
            replies: None,
            answer: None,
            question: None,
            partial: Partial::default(),
        };
        let read = |m: Current| Post::verify(group, channel, m);
        let wrote = read(sent.clone()).unwrap().wrote;
        // It stands somewhere else.
        let main = Current {
            parent: None,
            ..sent.clone()
        };
        assert!(read(main).is_err());
        let both = Current {
            also: true,
            ..sent.clone()
        };
        assert!(read(both).is_err());

        let change = |by: &SoftwareKey, member: u8, state: State| Stated {
            signed: Change {
                group,
                channel,
                id: [6; 16],
                member: [member; 16],
                device: by.public_key(),
                created: 1_700_000_000_001,
                target: wrote.clone(),
                state,
            }
            .signed_with(by)
            .unwrap(),
            committed: 2,
        };
        let one = || State::Words(Words::default().of("At one"));
        let edited = |change: Stated, words: &str| {
            let words = Some(words.as_bytes().to_vec());
            read(Current {
                content: Content::Edited { change, words },
                ..sent.clone()
            })
        };
        let said = edited(change(&jo, 5, one()), "At one")
            .unwrap()
            .said
            .unwrap();
        assert_eq!(said.text, Text::Whole("At one".into()));
        // Other words, words of somebody else, and an edit out of a removal.
        assert!(edited(change(&jo, 5, one()), "At two").is_err());
        assert!(edited(change(&mina, 3, one()), "At one").is_err());
        assert!(edited(change(&jo, 5, State::Removed), "At one").is_err());
        let removed = |change| {
            read(Current {
                content: Content::Removed(change),
                ..sent.clone()
            })
        };
        let by_mina = removed(change(&mina, 3, State::Removed)).unwrap();
        assert_eq!(by_mina.said, Err(([3; 16], 2)));
        assert!(removed(change(&jo, 5, one())).is_err());
    }
}
