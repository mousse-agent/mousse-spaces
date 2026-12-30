use crate::{Client, Error, Id, Result};
use spaces_core::wire::{directory::ID_PAGE, unread};

impl<K: crate::SpaceSigner + ?Sized> Client<'_, K> {
    /// Whether this server counts unread messages without the member's own
    /// from any of its devices (`channel.unread`).
    pub fn counts_unread(&self) -> bool {
        self.transport.unread_own
    }

    /// For each `(channel, after)`, the messages after it, and after the
    /// retention floor, that this member did not write as a person. A channel
    /// it cannot see counts 0. At most `ID_PAGE` channels at once.
    pub async fn unread_counts(&mut self, asked: &[(Id, u64)]) -> Result<Vec<u64>> {
        if !self.transport.unread_own {
            return Err(Error::UpdateRequired);
        }
        if asked.is_empty() || asked.len() > ID_PAGE as usize {
            return Err(Error::Limit);
        }
        let fields = self
            .ready()
            .await?
            .exchange(unread::KIND, unread::request(asked), "ok")
            .await?;
        unread::counts(fields, asked.len()).map_err(Into::into)
    }
}
