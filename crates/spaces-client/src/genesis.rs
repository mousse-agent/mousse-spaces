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
    /// The store revision the current owner's term began at (`group.info`
    /// field 7, pending review): 0 for the creating owner, `None` when the
    /// server doesn't send it. Read from the same answer as the record.
    pub owner_term: Option<u64>,
    /// The store's authenticated ownership transfers, oldest first
    /// (field 6 key 3): what a client checks itself before it accepts a
    /// Local Group's owner change (spec/local-owner-transfer.md).
    pub transfers: Vec<OwnerTransfer>,
    /// The active owner, as the server names it (field 6 key 4).
    pub owner: Option<spaces_core::Id>,
}

/// One authenticated ownership transfer, as the store recorded it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerTransfer {
    /// The store revision it committed at: the new owner's term.
    pub revision: u64,
    pub op: spaces_core::Id,
    pub previous: spaces_core::Id,
    pub successor: spaces_core::Id,
    /// The successor's signed `wire::Acceptance`.
    pub acceptance: Vec<u8>,
    /// The successor's device key (SEC1) that signed it.
    pub accepting_device: Vec<u8>,
}

/// A new Group's genesis: this server as writer and LOCAL authority, so a
/// single-server Group gets private conversations, approvals, requests and
/// personal bots with no keeper or witness. No keeper is configured here;
/// a keeper-named Group needs its keepers signed in explicitly.
pub fn new_record(
    group: spaces_core::Id,
    owner_device: spaces_core::PublicKey,
    owner_stay: spaces_core::Id,
    server: &spaces_core::PublicKey,
    created_at: u64,
) -> GenesisRecord {
    GenesisRecord {
        group,
        owner_device,
        owner_stay,
        writer: server.fingerprint(),
        created_at,
        keepers: None,
        local: true,
    }
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// Sign this Group's genesis as this device and member, naming the
    /// server's pinned signing key as the log's writer.
    pub fn prepare_genesis(&self, created_at: u64) -> Result<Vec<u8>> {
        let record = new_record(
            self.group,
            self.device.public_key(),
            self.member,
            &self.server,
            created_at,
        );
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
        let mut transfers = Vec::new();
        match g.optional(3) {
            None => {}
            Some(Value::Array(items)) => {
                for item in items {
                    let mut t = Fields::from_value(item)?;
                    transfers.push(OwnerTransfer {
                        revision: t.uint(1)?,
                        op: t.fixed(2)?,
                        previous: t.fixed(3)?,
                        successor: t.fixed(4)?,
                        acceptance: t.bytes(5)?,
                        accepting_device: t.bytes(6)?,
                    });
                    t.finish()?;
                }
            }
            Some(_) => return Err(Error::Invalid),
        }
        let owner = match g.optional(4) {
            None => None,
            Some(Value::Bytes(b)) => Some(b.try_into().map_err(|_| Error::Invalid)?),
            Some(_) => return Err(Error::Invalid),
        };
        let owner_term = match f.optional(7) {
            None => None,
            Some(Value::Uint(n)) => Some(n),
            Some(_) => return Err(Error::Invalid),
        };
        Ok(Some(GenesisStatus {
            record,
            owner_changed,
            owner_term,
            transfers,
            owner,
        }))
    }

    /// The store revision the current owner's term began at, from
    /// `group.info` field 7 (pending review): 0 for the creating owner.
    /// `None` when the server doesn't send it.
    pub async fn owner_term(&mut self) -> Result<Option<u64>> {
        let mut f = self
            .ready()
            .await?
            .exchange("group.info", pack(vec![]), "ok")
            .await?;
        match f.optional(7) {
            None => Ok(None),
            Some(Value::Uint(n)) => Ok(Some(n)),
            Some(_) => Err(Error::Invalid),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::identity::SoftwareKey;
    use spaces_core::wire::genesis::Authority;

    #[test]
    fn a_new_groups_genesis_is_local_and_names_this_server() {
        let device = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let server = SoftwareKey::from_secret_bytes(&[2; 32])
            .unwrap()
            .public_key();
        let r = new_record([3; 16], device.public_key(), [4; 16], &server, 5);
        assert_eq!(r.authority(), Authority::Local);
        assert_eq!(r.writer, server.fingerprint());
        // It signs and reads back as local.
        let signed = r.signed_with(&device).unwrap();
        let back = GenesisRecord::verify_stored(&signed).unwrap();
        assert_eq!(back.authority(), Authority::Local);
    }
}
