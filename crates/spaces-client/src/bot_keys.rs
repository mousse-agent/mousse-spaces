//! Other members' bot public keys, for checking signed request chains in a
//! Group whose verified genesis names no keepers (local mode).
//!
//! A bot's runner device signs a binding of the Group, its owner, the bot's
//! assigned ID and public key and itself (`bot.bind`), once it knows the
//! ID. A reader (`bot.keys`) keeps a key only when that binding verifies,
//! its runner is one of the owner's devices `private.devices` vouches for
//! now, and the directory lists the bot active under that owner. The
//! server's bot table alone never makes a key count.
use crate::{Client, Error, Result};
use spaces_core::wire::bot_keys as wb;
use spaces_core::wire::SpaceSigner;
use spaces_core::{Id, PublicKey};

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// Bind `bot`, which this device runs for this member, to `bot_key`.
    /// The same binding again changes nothing.
    pub async fn bind_bot_key(&mut self, bot: Id, bot_key: PublicKey) -> Result<()> {
        if !self.transport.server_private {
            return Err(Error::UpdateRequired);
        }
        let proof = wb::sign_binding(self.device, self.group, self.member, bot, bot_key)?;
        let body = wb::Bind { bot, proof }.encode();
        self.ready()
            .await?
            .exchange("bot.bind", body, "ok")
            .await?
            .finish()?;
        Ok(())
    }

    /// The keys of `bots` (sorted, no repeats) seen in `place` that verify
    /// ([`wb::accept`]): `live` is the directory's active bots with their
    /// owners, `devices` the owners' vouched devices from
    /// [`Client::member_device_keys`]. A bot left out has no usable key.
    pub async fn bot_keys(
        &mut self,
        bots: &[Id],
        place: Id,
        live: &[(Id, Id)],
        devices: &[(Id, PublicKey)],
    ) -> Result<Vec<(Id, PublicKey)>> {
        if bots.windows(2).any(|w| w[0] >= w[1]) {
            return Err(Error::Invalid);
        }
        if bots.is_empty() {
            return Ok(Vec::new());
        }
        if !self.transport.server_private {
            return Err(Error::UpdateRequired);
        }
        let body = wb::Lookup {
            bots: bots.to_vec(),
            place,
        }
        .encode();
        let f = self.ready().await?.exchange("bot.keys", body, "ok").await?;
        let entries = wb::BotKeys::decode(f)?.bots;
        // A binding of a bot not asked about fails the whole read.
        if entries.iter().any(|e| bots.binary_search(&e.bot).is_err()) {
            return Err(Error::Invalid);
        }
        Ok(wb::accept(self.group, bots, &entries, live, devices))
    }
}
