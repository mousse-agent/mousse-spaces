//! Other members' device signing keys, for checking signed request chains
//! in a Group whose verified genesis names no keepers (local mode).
//!
//! Read with `private.devices`, the same frame private conversations seal
//! with. Each key is kept only when its device's binding proof for this
//! Group holds; which devices a member has is the server's word, as for
//! sealing (local mode trusts the server's live reads).
use crate::{Client, Error, Result};
use spaces_core::wire::private as wp;
use spaces_core::wire::SpaceSigner;
use spaces_core::{Id, PublicKey};

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// The device keys of `members` (sorted, no repeats) who can read
    /// `place`, each with its member. A device of anyone not asked about
    /// fails the whole read.
    pub async fn member_device_keys(
        &mut self,
        members: &[Id],
        place: Id,
    ) -> Result<Vec<(Id, PublicKey)>> {
        if members.windows(2).any(|w| w[0] >= w[1]) {
            return Err(Error::Invalid);
        }
        if !self.transport.server_private {
            return Err(Error::UpdateRequired);
        }
        let body = wp::Devices {
            members: members.to_vec(),
            place,
        }
        .encode();
        let f = self
            .ready()
            .await?
            .exchange("private.devices", body, "ok")
            .await?;
        let mut out = Vec::new();
        for d in wp::DeviceKeys::decode(f)?.devices {
            if members.binary_search(&d.member).is_err() {
                return Err(Error::Invalid);
            }
            if d.verify(self.group).is_ok() && !out.contains(&(d.member, d.device)) {
                out.push((d.member, d.device));
            }
        }
        Ok(out)
    }
}
