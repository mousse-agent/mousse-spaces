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
    /// that is still readable in `channel`, in the order asked. One left out
    /// is gone or no longer readable.
    pub async fn reactions(&mut self, channel: Id, messages: &[Id]) -> Result<Vec<Entry>> {
        let read = wr::Read {
            channel,
            messages: messages.to_vec(),
        };
        let body = read.encode();
        // The same checks the server makes, before anything is sent.
        wr::Read::decode(&body)?;
        if !self.transport.server_reactions {
            return Err(Error::UpdateRequired);
        }
        let f = self
            .ready()
            .await?
            .exchange("reactions", body, "ok")
            .await?;
        let entries = wr::decode_entries(f)?;
        // Only messages asked about, in the order asked.
        let mut asked = messages.iter();
        for entry in &entries {
            if !asked.any(|m| *m == entry.message) {
                return Err(Error::Invalid);
            }
        }
        Ok(entries)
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
        let entry = Entry::decode(f)?;
        if entry.message != message {
            return Err(Error::Invalid);
        }
        Ok(entry)
    }
}
