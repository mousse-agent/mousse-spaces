//! Emoji reactions on channel messages.
use crate::{
    messages::{Outcome, Post},
    Client, Error, Result,
};
use spaces_core::wire::reactions as wr;
use spaces_core::wire::SpaceSigner;
use spaces_core::Id;

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// Put `emoji` of this member on `message`, or take it off. Their other
    /// emojis stay, and one that is there or gone already changes nothing.
    /// The message as it stands now; [`Error::Gone`] when it expired, was
    /// removed or does not exist.
    pub async fn react(&mut self, channel: Id, message: Id, emoji: &str, on: bool) -> Result<Post> {
        self.whole_messages()?;
        if !wr::valid_emoji(emoji) {
            return Err(Error::Invalid);
        }
        let emoji = emoji.to_owned();
        let react = wr::React {
            channel,
            message,
            emoji,
            on,
        };
        let answer = self.ask("react", react.encode()).await?;
        match self.became(channel, message, answer).await?.0 {
            Outcome::Saved(post) => Ok(*post),
            Outcome::Gone { .. } => Err(Error::Gone),
            Outcome::Changed(_) => Err(Error::Invalid),
        }
    }
}
