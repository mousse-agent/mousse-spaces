//! `owner.*` frames: this member's own sealed stream (permissions plan,
//! stages 6–9), in the encoding of `spaces_core::wire::owner`. Draft.
//!
//! The server holds ciphertext only. These calls move frames and check
//! what can be checked without opening anything: every page links to the
//! head this device already holds (`wire::owner::verify_page`), and an
//! effect entry carries a receipt. Opening, the author's signature and the
//! keeper's signature are the caller's (they need the device's seal key
//! and the keeper's key). Also `private.devices` for this member's own
//! enrolled seal keys, each with its enrollment proof checked.
use crate::{Client, Error, Result};
use mousse_net_core::identity::SoftwareKey;
use spaces_core::wire::{
    approvals::{LookupPublication, Publication, Published, Sent},
    owner::{
        verify_page, Append, Appended, Current, Entry, Found, Head, Load, Lookup, Page, GENESIS,
        MAX_ENTRIES,
    },
    pack,
    private::{enrolled_member, DeviceKey, DeviceKeys, Devices},
    Fields, Hash, SpaceSigner,
};
use spaces_core::Id;

/// The reply's fields again as bytes, for decoders that take bytes. Only
/// keys up to `max` are taken; any other key makes it invalid.
fn raw(mut f: Fields, max: u64) -> Result<Vec<u8>> {
    let mut items = Vec::new();
    for k in 1..=max {
        if let Some(v) = f.optional(k) {
            items.push((k, v));
        }
    }
    f.finish()?;
    Ok(pack(items))
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// Whether this session's server offered the owner stream: it echoed
    /// `owner-stream-v0` together with `private-v0`.
    /// The server key this session pinned and verified at login.
    pub fn server_key(&self) -> spaces_core::PublicKey {
        self.server
    }

    pub fn supports_owner_stream(&self) -> bool {
        self.transport.server_owner_stream
    }

    /// `owner.load`: one page after `after`.
    pub async fn owner_load(&mut self, stream: Id, after: u64) -> Result<Page> {
        let body = Load {
            owner: self.member,
            stream,
            after,
        }
        .encode();
        let f = self
            .ready()
            .await?
            .exchange("owner.load", body, "ok")
            .await?;
        Ok(Page::decode(&raw(f, 4)?)?)
    }

    /// Every entry of one stream, each page checked to follow on from the
    /// one before, from the empty head. Returns the head and the entries.
    pub async fn owner_entries(&mut self, stream: Id) -> Result<(Head, Vec<Entry>)> {
        let mut at = (0, GENESIS);
        let mut entries = Vec::new();
        loop {
            let page = self.owner_load(stream, at.0).await?;
            at = verify_page(self.group, self.member, stream, at, &page)?;
            let more = page.more;
            if more && page.entries.is_empty() {
                return Err(Error::Invalid);
            }
            entries.extend(page.entries);
            if entries.len() as u64 > MAX_ENTRIES {
                return Err(Error::Invalid);
            }
            if !more {
                return Ok((
                    Head {
                        seq: at.0,
                        head: at.1,
                    },
                    entries,
                ));
            }
        }
    }

    /// `owner.append`: add after `expected`. An effect entry comes back
    /// recorded only with a receipt, which the caller must verify.
    pub async fn owner_append(&mut self, append: &Append) -> Result<Appended> {
        let f = self
            .ready()
            .await?
            .exchange("owner.append", append.encode(), "ok")
            .await?;
        let out = Appended::decode(&raw(f, 5)?)?;
        if let Appended::Recorded { receipt, .. } = &out {
            if append.effect != receipt.is_some() {
                return Err(Error::Invalid);
            }
        }
        Ok(out)
    }

    /// `owner.current`: the head of one stream.
    pub async fn owner_current(&mut self, stream: Id) -> Result<Head> {
        let body = Current {
            owner: self.member,
            stream,
        }
        .encode();
        let f = self
            .ready()
            .await?
            .exchange("owner.current", body, "ok")
            .await?;
        Ok(Head::decode(&raw(f, 2)?)?)
    }

    /// `owner.lookup`: what is recorded under `intent`, after a lost answer.
    pub async fn owner_lookup(&mut self, intent: &Hash) -> Result<Option<Found>> {
        let body = Lookup {
            owner: self.member,
            intent: *intent,
        }
        .encode();
        let f = self
            .ready()
            .await?
            .exchange("owner.lookup", body, "ok")
            .await?;
        Ok(Found::decode(&raw(f, 6)?)?)
    }

    /// This member's own enrolled devices and seal keys, read for `place`
    /// (a channel this member reads). Each proof must be that device's
    /// signature binding that seal key to this member in this Group.
    pub async fn own_seal_devices(&mut self, place: Id) -> Result<Vec<DeviceKey>> {
        let body = Devices {
            members: vec![self.member],
            place,
        }
        .encode();
        let f = self
            .ready()
            .await?
            .exchange("private.devices", body, "ok")
            .await?;
        let listed = DeviceKeys::decode(f)?;
        let mut out = Vec::with_capacity(listed.devices.len());
        for d in listed.devices {
            if d.member != self.member
                || enrolled_member(&d.proof, self.group, d.device, d.seal)? != self.member
            {
                return Err(Error::Invalid);
            }
            out.push(d);
        }
        Ok(out)
    }
}

/// Seal and sign one allowed reply as a bot, for `approval.publish`: the
/// text under the conversation's epoch key, the message under the bot's
/// key (`bot_key`), the bot's owner as its member.
#[allow(clippy::too_many_arguments)]
pub fn approval_message(
    bot_key: &SoftwareKey,
    group: Id,
    owner: Id,
    key: &spaces_seal::ConversationKey,
    conversation: Id,
    epoch: u64,
    id: Id,
    created: u64,
    text: &str,
) -> Result<Vec<u8>> {
    use data_encoding::BASE64;
    let body = crate::private::payload(text, Vec::new())?;
    let sealed = spaces_seal::encrypt(key, group, conversation, id, epoch, &body)
        .map_err(|_| Error::Invalid)?;
    let message = spaces_core::wire::Message {
        group,
        member: owner,
        author: bot_key.public_key(),
        id,
        channel: conversation,
        text: BASE64.encode(&sealed),
        created,
    };
    Ok(message.signed(bot_key)?)
}

/// `approval.publish` over a bot's transport: only that bot's own
/// publication. `BotClient::approval_publish` calls this.
pub(crate) async fn approval_publish(
    transport: &mut crate::transport::Transport,
    bot: Id,
    owner: Id,
    p: &Publication,
) -> Result<Published> {
    if p.bot != bot || p.owner != owner {
        return Err(Error::Denied);
    }
    let f = transport
        .exchange("approval.publish", p.encode(), "ok")
        .await?;
    Ok(Published::decode(&raw(f, 3)?)?)
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// `approval.lookup`: whether this member's publication `id` went out.
    pub async fn approval_lookup(&mut self, id: Id) -> Result<Option<Sent>> {
        let body = LookupPublication {
            id,
            owner: self.member,
        }
        .encode();
        let f = self
            .ready()
            .await?
            .exchange("approval.lookup", body, "ok")
            .await?;
        Ok(Sent::decode_lookup(&raw(f, 3)?)?)
    }
}
