//! Emoji reactions on channel messages, for servers that echo
//! `reactions-v1`. Without it both calls answer [`Error::UpdateRequired`].
use crate::{Client, Error, Result};
use spaces_core::wire::reactions::{self as wr, Entry};
use spaces_core::wire::SpaceSigner;
use spaces_core::Id;

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// Whether this Group's server keeps reactions.
    pub fn supports_reactions(&self) -> bool {
        self.transport.server_reactions
    }

    /// The reactions of each message in `messages` (1 to 64, no repeats)
    /// that is still readable in `channel`, in the order asked, each whole.
    /// One left out is gone or no longer readable. Pages as the server
    /// needs, and reads a message again if it changed between pages.
    pub async fn reactions(&mut self, channel: Id, messages: &[Id]) -> Result<Vec<Entry>> {
        let mut joiner = Joiner::new(channel, messages);
        // The same checks the server makes, before anything is sent.
        wr::Read::decode(&joiner.request().encode())?;
        if !self.transport.server_reactions {
            return Err(Error::UpdateRequired);
        }
        loop {
            let body = joiner.request().encode();
            let f = self
                .ready()
                .await?
                .exchange("reactions", body, "ok")
                .await?;
            if joiner.take(wr::Page::decode(f)?)? {
                return Ok(joiner.done);
            }
        }
    }

    /// Set this member's reaction on `message` to `emoji`, or remove it with
    /// `None`. Repeating a write changes nothing. [`Error::Gone`] when the
    /// message expired or does not exist.
    pub async fn react(&mut self, channel: Id, message: Id, emoji: Option<&str>) -> Result<Entry> {
        if emoji.is_some_and(|e| !wr::valid_emoji(e)) {
            return Err(Error::Invalid);
        }
        if !self.transport.server_reactions {
            return Err(Error::UpdateRequired);
        }
        let body = wr::React {
            channel,
            message,
            emoji: emoji.map(str::to_owned),
        }
        .encode();
        let f = self.ready().await?.exchange("react", body, "ok").await?;
        let (entry, incomplete) = Entry::decode_react(f)?;
        if entry.message != message {
            return Err(Error::Invalid);
        }
        if !incomplete {
            return Ok(entry);
        }
        // Too many people for one frame: read them by pages, as they are now.
        let now = self.reactions(channel, &[message]).await?.pop();
        let now = now.ok_or(Error::Gone)?;
        if now.version < entry.version {
            return Err(Error::Invalid);
        }
        Ok(now)
    }
}

/// Times one read starts a message again because it changed between pages.
const RESTARTS: u32 = 16;

/// Joins `reactions` pages into whole entries, in the order asked.
struct Joiner {
    channel: Id,
    /// Messages still to read, in order.
    left: Vec<Id>,
    /// Rows of `left[0]` already read, kept in `partial`.
    skip: u64,
    partial: Option<Entry>,
    done: Vec<Entry>,
    restarts: u32,
}

impl Joiner {
    fn new(channel: Id, messages: &[Id]) -> Self {
        Self {
            channel,
            left: messages.to_vec(),
            skip: 0,
            partial: None,
            done: Vec::new(),
            restarts: 0,
        }
    }

    fn request(&self) -> wr::Read {
        wr::Read {
            channel: self.channel,
            messages: self.left.clone(),
            skip: self.skip,
        }
    }

    /// Take the reply to [`Joiner::request`]. True once every message is read.
    fn take(&mut self, page: wr::Page) -> Result<bool> {
        let (before, partial) = (self.skip, self.partial.take());
        let mut fresh: Vec<Entry> = Vec::with_capacity(page.entries.len());
        let mut pos = 0;
        for entry in page.entries {
            // Only messages asked about, in the order asked.
            let at = pos
                + self.left[pos..]
                    .iter()
                    .position(|m| *m == entry.message)
                    .ok_or(Error::Invalid)?;
            let entry = match &partial {
                Some(p) if at == 0 => {
                    if p.version != entry.version {
                        // It changed between pages: read it again whole.
                        self.restarts += 1;
                        if self.restarts > RESTARTS {
                            return Err(Error::Busy);
                        }
                        self.skip = 0;
                        return Ok(false);
                    }
                    join(p.clone(), entry)
                }
                _ => entry,
            };
            pos = at + 1;
            fresh.push(entry);
        }
        // A partial message missing from this page is gone: it is dropped.
        let Some((message, skip)) = page.next else {
            self.done.extend(fresh);
            self.left.clear();
            return Ok(true);
        };
        let at = self
            .left
            .iter()
            .position(|m| *m == message)
            .ok_or(Error::Invalid)?;
        // Every page moves on: past a message, or further into one.
        if at == 0 && skip <= before {
            return Err(Error::Invalid);
        }
        if skip > 0 {
            let last = fresh.pop().ok_or(Error::Invalid)?;
            if last.message != message {
                return Err(Error::Invalid);
            }
            self.partial = Some(last);
        }
        if fresh.iter().any(|e| !self.left[..at].contains(&e.message)) {
            return Err(Error::Invalid);
        }
        self.done.extend(fresh);
        self.left.drain(..at);
        self.skip = skip;
        Ok(false)
    }
}

/// `b` continues `a`: an emoji split between them is one group.
fn join(mut a: Entry, b: Entry) -> Entry {
    for (emoji, members) in b.reactions {
        match a.reactions.last_mut() {
            Some((last, people)) if *last == emoji => people.extend(members),
            _ => a.reactions.push((emoji, members)),
        }
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(message: u8, version: u64, reactions: &[(&str, &[u8])]) -> Entry {
        Entry {
            message: [message; 16],
            version,
            reactions: reactions
                .iter()
                .map(|(e, people)| (e.to_string(), people.iter().map(|p| [*p; 16]).collect()))
                .collect(),
        }
    }

    fn page(entries: Vec<Entry>, next: Option<(u8, u64)>) -> wr::Page {
        wr::Page {
            entries,
            next: next.map(|(m, skip)| ([m; 16], skip)),
        }
    }

    #[test]
    fn a_message_split_over_pages_comes_back_whole() {
        let mut j = Joiner::new([0; 16], &[[1; 16], [2; 16], [3; 16]]);
        // Message 1 whole, message 2 cut after two people.
        let first = page(
            vec![
                entry(1, 1, &[("👍", &[9])]),
                entry(2, 5, &[("👍", &[7, 8])]),
            ],
            Some((2, 2)),
        );
        assert!(!j.take(first).unwrap());
        let ask = j.request();
        assert_eq!((ask.messages, ask.skip), (vec![[2; 16], [3; 16]], 2));
        // Then the rest of message 2, and message 3 starts the next page.
        let second = page(
            vec![entry(2, 5, &[("👍", &[6]), ("🎉", &[5])])],
            Some((3, 0)),
        );
        assert!(!j.take(second).unwrap());
        assert_eq!(j.request().skip, 0);
        assert!(j.take(page(vec![entry(3, 0, &[])], None)).unwrap());
        assert_eq!(
            j.done,
            vec![
                entry(1, 1, &[("👍", &[9])]),
                entry(2, 5, &[("👍", &[7, 8, 6]), ("🎉", &[5])]),
                entry(3, 0, &[]),
            ]
        );
    }

    #[test]
    fn a_version_change_between_pages_reads_the_message_again() {
        let mut j = Joiner::new([0; 16], &[[2; 16]]);
        assert!(!j
            .take(page(vec![entry(2, 5, &[("👍", &[7, 8])])], Some((2, 2))))
            .unwrap());
        // Someone reacted meanwhile: what was read is dropped.
        assert!(!j
            .take(page(vec![entry(2, 6, &[("👍", &[6])])], None))
            .unwrap());
        assert_eq!(j.request().skip, 0);
        assert!(j
            .take(page(vec![entry(2, 6, &[("👍", &[7, 8, 4])])], None))
            .unwrap());
        assert_eq!(j.done, vec![entry(2, 6, &[("👍", &[7, 8, 4])])]);
    }

    #[test]
    fn a_message_gone_between_pages_is_left_out_and_every_page_moves_on() {
        let mut j = Joiner::new([0; 16], &[[2; 16], [3; 16]]);
        assert!(!j
            .take(page(vec![entry(2, 5, &[("👍", &[7])])], Some((2, 1))))
            .unwrap());
        assert!(j
            .take(page(vec![entry(3, 1, &[("👀", &[7])])], None))
            .unwrap());
        assert_eq!(j.done, vec![entry(3, 1, &[("👀", &[7])])]);

        // No progress, an unasked message, or reads out of order are refused.
        let mut stuck = Joiner::new([0; 16], &[[2; 16]]);
        assert!(stuck.take(page(vec![], Some((2, 0)))).is_err());
        let mut odd = Joiner::new([0; 16], &[[2; 16]]);
        assert!(odd
            .take(page(vec![entry(4, 1, &[("👍", &[1])])], None))
            .is_err());
        let mut order = Joiner::new([0; 16], &[[2; 16], [3; 16]]);
        let swapped = vec![entry(3, 0, &[]), entry(2, 0, &[])];
        assert!(order.take(page(swapped, None)).is_err());
    }

    #[test]
    fn too_many_restarts_give_up_as_busy() {
        let mut j = Joiner::new([0; 16], &[[2; 16]]);
        for version in 1..=RESTARTS as u64 + 1 {
            assert!(!j
                .take(page(vec![entry(2, version, &[("👍", &[7])])], Some((2, 1))))
                .unwrap());
            let changed = j.take(page(vec![entry(2, version + 100, &[])], None));
            if version as u32 > RESTARTS {
                assert!(matches!(changed, Err(Error::Busy)));
            } else {
                assert!(!changed.unwrap());
            }
        }
    }
}
