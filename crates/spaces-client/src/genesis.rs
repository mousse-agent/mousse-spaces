//! A Group's genesis, signed at creation by the device that created it
//! (Groups stage 4). Sign once with [`Client::prepare_genesis`] and keep the bytes:
//! a platform key may sign the same record differently each time, and the
//! server takes only the first bytes it stored, then the same bytes again.
use crate::{Client, Error, Result};
use spaces_core::wire::{genesis, genesis::GenesisRecord, pack, Fields, SpaceSigner, Value};

/// What the server holds for this Group's genesis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisStatus {
    /// The stored record, verified here against the key it names and
    /// checked to be this Group's.
    pub record: GenesisRecord,
    /// The server saw the owner or the creating device change since.
    pub owner_changed: bool,
}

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
            // Naming the keeper and witness here is client work still to land.
            keepers: None,
            local: false,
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

    /// The Group's genesis as the server holds it, from `group.info` field
    /// 6. `None` when the server holds none: the Group has no verified
    /// authority, and the caller denies private work, as on `owner_changed`.
    pub async fn genesis_status(&mut self) -> Result<Option<GenesisStatus>> {
        let mut f = self
            .ready()
            .await?
            .exchange("group.info", pack(vec![]), "ok")
            .await?;
        let raw = match f.optional(6) {
            None => return Ok(None),
            Some(Value::Bytes(raw)) => raw,
            Some(_) => return Err(Error::Invalid),
        };
        let mut g = Fields::decode(&raw)?;
        let record = GenesisRecord::verify_stored(&g.bytes(1)?)?;
        let owner_changed = spaces_core::wire::flag(&mut g, 2)?;
        if record.group != self.group {
            return Err(Error::Invalid);
        }
        Ok(Some(GenesisStatus {
            record,
            owner_changed,
        }))
    }
}
