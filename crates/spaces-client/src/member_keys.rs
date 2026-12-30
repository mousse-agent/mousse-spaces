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

/// The most members one `private.devices` request names. A request travels
/// in a control frame (16 KiB, 17 bytes a member ID), which holds fewer than
/// the 1,024 a server takes; 900 leave room for the rest of the request and
/// its cursor. A longer list is read a chunk at a time.
pub(crate) const MEMBER_CHUNK: usize = 900;

/// One `private.devices` read for at most [`MEMBER_CHUNK`] members (sorted):
/// what a live client asks its server, or a test's fake.
pub(crate) trait DevicePages {
    async fn devices_of(&mut self, place: Id, members: Vec<Id>) -> Result<Vec<wp::DeviceKey>>;
}

impl<K: SpaceSigner + ?Sized> DevicePages for Client<'_, K> {
    async fn devices_of(&mut self, place: Id, members: Vec<Id>) -> Result<Vec<wp::DeviceKey>> {
        let request = wp::Devices { members, place };
        Ok(self.device_keys_once(request).await?.devices)
    }
}

/// Every device of `members` at `place`, [`MEMBER_CHUNK`] members a
/// request, ordered by member then device. Each chunk gets its server's
/// checks, and any chunk refused fails the whole read: a partial list is
/// never given as the whole. A device of someone outside its chunk, or out
/// of order, is refused.
pub(crate) async fn chunked<P: DevicePages>(
    reader: &mut P,
    place: Id,
    members: &[Id],
) -> Result<Vec<wp::DeviceKey>> {
    let mut members = members.to_vec();
    members.sort_unstable();
    members.dedup();
    let mut devices: Vec<wp::DeviceKey> = Vec::new();
    for chunk in members.chunks(MEMBER_CHUNK) {
        for d in reader.devices_of(place, chunk.to_vec()).await? {
            let after = devices.last().map(|l| (l.member, l.device));
            let outside = chunk.binary_search(&d.member).is_err();
            if outside || after.is_some_and(|a| a >= (d.member, d.device)) {
                return Err(Error::Invalid);
            }
            devices.push(d);
        }
    }
    Ok(devices)
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// Every device `private.devices` lists for `request`, however many
    /// members it names: [`chunked`], each chunk read as
    /// [`Self::device_keys_once`] reads it.
    pub(crate) async fn device_keys(&mut self, request: wp::Devices) -> Result<wp::DeviceKeys> {
        let devices = chunked(self, request.place, &request.members).await?;
        Ok(wp::DeviceKeys { devices })
    }

    /// Every device `private.devices` lists for `request` (at most
    /// [`MEMBER_CHUNK`] members): page after page past the last device read
    /// where the server echoed `private-pages`, else in one reply as before.
    async fn device_keys_once(&mut self, request: wp::Devices) -> Result<wp::DeviceKeys> {
        if !self.transport.server_private_pages {
            let f = self
                .ready()
                .await?
                .exchange("private.devices", request.encode(), "ok")
                .await?;
            return Ok(wp::DeviceKeys::decode(f)?);
        }
        let mut devices: Vec<wp::DeviceKey> = Vec::new();
        loop {
            let after = devices.last().map(|d| (d.member, d.device));
            let page = wp::DevicesPage {
                request: request.clone(),
                after,
                limit: wp::DEVICE_PAGE,
            };
            let f = self
                .ready()
                .await?
                .exchange("private.devices", page.encode(), "ok")
                .await?;
            let (listed, more) = wp::DeviceKeys::decode_page(f, after, wp::DEVICE_PAGE)?;
            devices.extend(listed.devices);
            if !more {
                return Ok(wp::DeviceKeys { devices });
            }
        }
    }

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
        let request = wp::Devices {
            members: members.to_vec(),
            place,
        };
        let mut out = Vec::new();
        for d in self.device_keys(request).await?.devices {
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

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::identity::SoftwareKey;

    fn pk(n: u8) -> PublicKey {
        SoftwareKey::from_secret_bytes(&[n; 32])
            .unwrap()
            .public_key()
    }

    fn member(n: u16) -> Id {
        let mut id = [0; 16];
        id[..2].copy_from_slice(&n.to_be_bytes());
        id
    }

    /// A fake server: two devices for each member asked about, or a
    /// refusal for the chunk naming `refuse`; with `stray`, one device of
    /// someone not asked about. It keeps each chunk it was asked.
    struct Fake {
        keys: Vec<PublicKey>,
        refuse: Option<Id>,
        stray: bool,
        asked: Vec<Vec<Id>>,
    }

    impl Fake {
        fn new() -> Self {
            let mut keys = vec![pk(1), pk(2)];
            keys.sort_unstable();
            Self {
                keys,
                refuse: None,
                stray: false,
                asked: Vec::new(),
            }
        }
    }

    impl DevicePages for Fake {
        async fn devices_of(&mut self, _: Id, members: Vec<Id>) -> Result<Vec<wp::DeviceKey>> {
            self.asked.push(members.clone());
            if self.refuse.is_some_and(|m| members.contains(&m)) {
                return Err(Error::Denied);
            }
            let mut whose = members;
            if self.stray {
                whose.push([0xff; 16]);
            }
            let mut out = Vec::new();
            for m in whose {
                for device in &self.keys {
                    out.push(wp::DeviceKey {
                        member: m,
                        device: *device,
                        seal: *device,
                        proof: vec![1],
                        abilities: None,
                    });
                }
            }
            Ok(out)
        }
    }

    /// 2,500 members, given out of order: asked in sorted chunks of at most
    /// 900 that cover each once, and every device read once, in order.
    #[tokio::test]
    async fn many_members_are_read_a_chunk_at_a_time_each_once_in_order() {
        let all: Vec<Id> = (0..2500u16).map(member).collect();
        let mut given = all.clone();
        given.reverse();
        let mut fake = Fake::new();
        let devices = chunked(&mut fake, [9; 16], &given).await.unwrap();
        let sizes: Vec<usize> = fake.asked.iter().map(Vec::len).collect();
        assert_eq!(sizes, [900, 900, 700]);
        assert_eq!(fake.asked.concat(), all);
        assert_eq!(devices.len(), 5000);
        let read: Vec<Id> = devices.iter().map(|d| d.member).collect();
        let twice: Vec<Id> = all.iter().flat_map(|m| [*m, *m]).collect();
        assert_eq!(read, twice);
        assert!(devices
            .windows(2)
            .all(|w| (w[0].member, w[0].device) < (w[1].member, w[1].device)));
    }

    /// A full chunk, with the longest cursor, fits the control frame a
    /// request travels in.
    #[test]
    fn a_full_chunk_fits_one_request_frame() {
        let members: Vec<Id> = (0..MEMBER_CHUNK as u16).map(member).collect();
        let page = wp::DevicesPage {
            request: wp::Devices {
                members,
                place: [9; 16],
            },
            after: Some(([0xff; 16], pk(1))),
            limit: wp::DEVICE_PAGE,
        };
        let frame = spaces_core::wire::Frame {
            kind: "private.devices".into(),
            id: [7; 16],
            group: Some([8; 16]),
            body: page.encode(),
        };
        let raw = frame.encode();
        assert!(raw.len() <= spaces_core::wire::CONTROL, "{}", raw.len());
        assert!(spaces_core::wire::Frame::decode(&raw).is_ok());
    }

    /// A chunk refused fails the whole read: nothing partial comes back, and
    /// no later chunk is asked.
    #[tokio::test]
    async fn a_refused_chunk_fails_the_whole_read() {
        let all: Vec<Id> = (0..2500u16).map(member).collect();
        let mut fake = Fake::new();
        fake.refuse = Some(member(1500));
        let read = chunked(&mut fake, [9; 16], &all).await;
        assert_eq!(read, Err(Error::Denied));
        assert_eq!(fake.asked.len(), 2);
    }

    /// A device of someone the chunk did not name is refused.
    #[tokio::test]
    async fn a_device_of_someone_not_asked_about_fails_the_read() {
        let mut fake = Fake::new();
        fake.stray = true;
        let read = chunked(&mut fake, [9; 16], &[member(1), member(2)]).await;
        assert_eq!(read, Err(Error::Invalid));
    }
}
