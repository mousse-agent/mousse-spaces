//! Pictures of people (`spaces_core::wire::pictures`).
use crate::{Client, Error, PreparedCommand, Result, SpaceSigner};
use spaces_core::{
    wire::{pictures, Hash},
    Id,
};

impl PreparedCommand {
    /// Send this picture's bytes beside the command that sets it. They are
    /// not part of its record: a saved command can only be asked about.
    pub fn with_picture(self, picture: Vec<u8>) -> Self {
        Self {
            picture: Some(picture),
            ..self
        }
    }
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// The bytes of `member`'s picture with this fingerprint. [`Error::Gone`]
    /// when they have another one by now, none, or left.
    pub async fn picture(&mut self, member: Id, fingerprint: Hash) -> Result<Vec<u8>> {
        let mut f = self
            .ask(pictures::READ, pictures::request(member, fingerprint))
            .await?;
        let raw = f.bytes(1)?;
        f.finish()?;
        if pictures::fingerprint(&raw) != fingerprint || !pictures::takes(&raw) {
            return Err(Error::Invalid);
        }
        Ok(raw)
    }
}
