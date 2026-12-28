//! A new Group's genesis, signed by the device that created it (Groups
//! stage 4). Sign once with [`Client::prepare_genesis`] and keep the bytes:
//! a platform key may sign the same record differently each time, and the
//! server takes only the first bytes it stored, then the same bytes again.
use crate::{Client, Result};
use spaces_core::wire::{genesis, genesis::GenesisRecord, SpaceSigner};

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// Sign this Group's genesis as this device and member, naming the
    /// server's pinned signing key as the log's writer.
    pub fn prepare_genesis(&self, created_at: u64) -> Result<Vec<u8>> {
        let record = GenesisRecord {
            group: self.group,
            owner_device: self.device.public_key(),
            owner_stay: self.member,
            writer: self.server.fingerprint(),
            created_at,
        };
        Ok(record.signed_with(self.device)?)
    }

    /// Send prepared genesis bytes. `Ok` also when the server already holds
    /// these same bytes.
    pub async fn send_genesis(&mut self, signed: &[u8]) -> Result<()> {
        self.ready()
            .await?
            .exchange("group.genesis", genesis::request(signed), "ok")
            .await?;
        Ok(())
    }
}
