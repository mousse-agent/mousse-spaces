//! Private conversations under a channel (permissions plan, stage 4).
//!
//! Only for servers that echo `private-v0`. The words never leave this device
//! in the clear: each reply is sealed with the conversation's key before it is
//! signed, and the key travels only inside a [`KeyRecord`] sealed to the seal
//! key of every device of every reader. The server sees ciphertext, sequence
//! numbers and who reads.
//!
//! A device's seal key is separate from its signing key, which may be held in
//! hardware and can only sign. It is announced with [`Client::private_enroll`]
//! together with a proof: the device's own signature binding the seal key to
//! that device, its Group and its member. Every proof is checked here before
//! anything is sealed to that key.
//!
//! REVIEW ITEM (key distribution): clients still trust the server for WHICH
//! devices a member has. A proof shows that a seal key belongs to a device
//! the server named, not that the server named all of the member's devices
//! or only theirs: a server could add a device it controls to a member, or
//! leave one out. Closing this needs member-signed device lists.
use crate::{random, Client, Error, Result};
use data_encoding::BASE64;
use mousse_net_core::identity::SoftwareKey;
use spaces_core::{
    wire::{self, pack, private as wp, Fields, Message, SpaceSigner, Value::*},
    Id, PublicKey,
};
pub use spaces_seal::{ConversationKey, KeyRecord};
use std::collections::BTreeMap;
pub use wp::{Conversation, Replier};

/// The most mentions this device writes into one private reply. Readers take
/// any number (S1, `docs/groups-wire-caps.md` 8.1): a newer writer puts more
/// only into an epoch whose every device declared `sealed-unbounded-v1`.
const MENTIONS: usize = wire::MAX_MENTIONS;
/// The longest sealed payload whose base64 still fits one message, with room
/// for the AEAD tag and nonce.
const PAYLOAD: usize = wire::MESSAGE / 4 * 3 - 64;

/// A new seal key for this device in one Group. Keep it on the device only.
pub fn seal_key() -> Result<SoftwareKey> {
    // Nearly every 32 random bytes are a valid scalar.
    for _ in 0..8 {
        if let Ok(key) = SoftwareKey::from_secret_bytes(&random()?) {
            return Ok(key);
        }
    }
    Err(Error::Invalid)
}

/// One reply, opened on this device.
pub struct Reply {
    pub seq: u64,
    pub epoch: u64,
    /// As signed: its `text` is the ciphertext, its `channel` the conversation.
    pub message: Message,
    /// The bot that wrote it for its owner, `message.member`.
    pub bot: Option<Id>,
    pub text: String,
    pub mentions: Vec<Id>,
    /// Structured data sealed with the words, when the writer put any.
    pub data: Option<Vec<u8>>,
}

/// A device whose seal key was not sealed to, because its proof failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skipped {
    pub member: Id,
    pub device: PublicKey,
}

/// The abilities a private reply past the old count caps needs (S1): more
/// than 32 mentions.
pub const UNBOUNDED: &[&str] = &[wp::SEALED_UNBOUNDED];

/// A new conversation key, its record, and the devices left out of it.
pub struct NewKey {
    pub key: ConversationKey,
    pub record: KeyRecord,
    pub skipped: Vec<Skipped>,
    /// The epoch abilities record, signed by the record's author, when the
    /// key was made for content that needs abilities
    /// ([`Client::private_key_needing`]).
    pub abilities: Option<Vec<u8>>,
}

/// Whether every verified device in `devices` reads everything `required`
/// names: its declaration and its effective abilities both list each.
fn read_by_all(devices: &[wp::DeviceKey], group: Id, required: &[&str]) -> bool {
    devices.iter().all(|d| d.reads(group, required))
}

/// The epoch abilities record for `record`, signed by `seal` (the record's
/// author), naming `required` and the seal keys it is sealed to.
fn epoch_record(seal: &SoftwareKey, record: &KeyRecord, required: &[&str]) -> Result<Vec<u8>> {
    let mut names: Vec<String> = required.iter().map(|r| (*r).to_owned()).collect();
    names.sort_unstable();
    names.dedup();
    let devices: Vec<Vec<u8>> = record
        .sealed
        .iter()
        .map(|(d, _)| d.as_bytes().to_vec())
        .collect();
    wp::sign_epoch(
        seal,
        record.group,
        record.conversation,
        record.epoch,
        &record.encode(),
        &names,
        &devices,
    )
    .map_err(Error::from)
}

/// The abilities `epoch`'s content may need, from the key records and epoch
/// abilities records a reader got: those of a record signed by the key
/// record's author for exactly that record and its devices. Empty for a
/// legacy epoch; a record that does not match counts for nothing.
fn epoch_needs(
    group: Id,
    id: Id,
    epoch: u64,
    records: &[Vec<u8>],
    abilities: &[Vec<u8>],
) -> Result<Vec<String>> {
    for raw in records {
        let record = KeyRecord::decode(raw).map_err(sealing)?;
        record.verify().map_err(sealing)?;
        if record.group != group || record.conversation != id {
            return Err(Error::Invalid);
        }
        if record.epoch != epoch {
            continue;
        }
        let devices: Vec<Vec<u8>> = record
            .sealed
            .iter()
            .map(|(d, _)| d.as_bytes().to_vec())
            .collect();
        for signed in abilities {
            let Ok(e) = wp::epoch_abilities(signed, group, record.author) else {
                continue;
            };
            if e.matches(id, epoch, raw, &devices) {
                return Ok(e.abilities);
            }
        }
        return Ok(Vec::new());
    }
    Ok(Vec::new())
}

/// Replies after a position, opened, and the conversation's head.
pub struct Opened {
    pub head: u64,
    /// Replies up to this sequence were removed by retention: never served.
    pub floor: u64,
    pub replies: Vec<Reply>,
    /// Sequences sealed under an epoch this device holds no key for: sent
    /// before this device was enrolled, or to devices other than this one.
    /// They are never opened here.
    pub unreadable: Vec<u64>,
    /// The readers and bots of each epoch's verified key record, by epoch.
    pub readers: BTreeMap<u64, (Vec<Id>, Vec<Id>)>,
}

/// Whether `record` names exactly these readers and bots, and is sealed to
/// exactly these devices, each once.
pub fn exact_recipients(
    record: &KeyRecord,
    readers: &[Id],
    bots: &[Id],
    devices: &[PublicKey],
) -> bool {
    let mut sealed: Vec<&[u8]> = record
        .sealed
        .iter()
        .map(|(d, _)| d.as_bytes().as_slice())
        .collect();
    let mut wanted: Vec<&[u8]> = devices.iter().map(|d| d.as_bytes().as_slice()).collect();
    sealed.sort_unstable();
    wanted.sort_unstable();
    wanted.dedup();
    let unique = sealed.windows(2).all(|w| w[0] != w[1]);
    unique && sealed == wanted && record.readers == readers && record.bots == bots
}

fn sealing(_: spaces_seal::Error) -> Error {
    Error::Invalid
}

/// What is sealed: the words and the bots they mention.
pub(crate) fn payload(text: &str, mentions: Vec<Id>) -> Result<Vec<u8>> {
    payload_with(text, mentions, None, MENTIONS)
}

/// The same with optional structured data (field 3), sealed with the words,
/// and at most `most` mentions.
fn payload_with(
    text: &str,
    mut mentions: Vec<Id>,
    data: Option<&[u8]>,
    most: usize,
) -> Result<Vec<u8>> {
    mentions.sort_unstable();
    mentions.dedup();
    if text.trim().is_empty() || mentions.len() > most {
        return Err(Error::Invalid);
    }
    let ids = mentions.iter().map(|id| Bytes(id.to_vec())).collect();
    let mut fields = vec![(1, Text(text.into())), (2, Array(ids))];
    if let Some(data) = data {
        fields.push((3, Bytes(data.to_vec())));
    }
    let body = pack(fields);
    if body.len() > PAYLOAD {
        return Err(Error::Limit);
    }
    Ok(body)
}

type Unsealed = (String, Vec<Id>, Option<Vec<u8>>);

fn unpayload(body: &[u8]) -> Result<Unsealed> {
    let mut f = Fields::decode(body)?;
    let text = f.text(1)?;
    let mut mentions = Vec::new();
    for item in f.array(2)? {
        let Bytes(raw) = item else {
            return Err(Error::Invalid);
        };
        mentions.push(Id::try_from(raw.as_slice()).map_err(|_| Error::Invalid)?);
    }
    let data = match f.optional(3) {
        None => None,
        Some(Bytes(raw)) => Some(raw),
        Some(_) => return Err(Error::Invalid),
    };
    f.finish()?;
    // Any number, sorted and without repeats: the write cap is
    // [`payload_with`]'s.
    if mentions.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Error::Invalid);
    }
    Ok((text, mentions, data))
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// Whether this Group's server keeps private conversations (`private-v0`).
    pub fn supports_private(&self) -> bool {
        self.transport.server_private
    }

    /// What this session's server answered about `private-v0`: `None` when
    /// the session never asked, so nothing is known.
    pub fn private_offer(&self) -> Option<bool> {
        self.transport
            .features_asked
            .then_some(self.transport.server_private)
    }

    async fn private_exchange(&mut self, kind: &str, body: Vec<u8>) -> Result<Fields> {
        if !self.transport.server_private {
            return Err(Error::UpdateRequired);
        }
        self.ready().await?.exchange(kind, body, "ok").await
    }

    /// `private.find`: the conversation and seq of the reply with message ID
    /// `message`, if this member reads it. `None` is the server's verified
    /// answer that no reply this member reads carries that ID.
    pub async fn private_find(&mut self, message: Id) -> Result<Option<(Id, u64)>> {
        let f = self
            .private_exchange("private.find", wp::Find { message }.encode())
            .await?;
        Ok(wp::Located::decode(f)?.at)
    }

    /// Announce this device's seal key with its proof, so readers can seal
    /// keys to it. The same key again changes nothing.
    pub async fn private_enroll(&mut self, seal: &SoftwareKey) -> Result<()> {
        let body = wp::Enroll {
            key: seal.public_key(),
            proof: wp::sign_enrollment(self.device, self.group, self.member, seal.public_key())?,
        }
        .encode();
        self.private_exchange("private.enroll", body)
            .await?
            .finish()?;
        Ok(())
    }

    /// Whether this Group's server takes device abilities declarations and
    /// epoch abilities records (`sealed-unbounded-v1`).
    pub fn supports_sealed(&self) -> bool {
        self.transport.server_sealed
    }

    /// `private.abilities`: declare the sealed content this device reads
    /// (sorted names), for its enrolled seal key `seal`, at `counter`. The
    /// counter must rise with every declaration this device signs in this
    /// Group: the same or a lower one is [`Error::Stale`] and changes
    /// nothing. An empty list withdraws every ability.
    pub async fn private_declare(
        &mut self,
        seal: &SoftwareKey,
        abilities: &[String],
        counter: u64,
    ) -> Result<()> {
        if !self.transport.server_sealed {
            return Err(Error::UpdateRequired);
        }
        let declaration = wp::sign_abilities(
            self.device,
            self.group,
            self.member,
            seal.public_key(),
            abilities,
            counter,
        )?;
        let body = wp::Declare { declaration }.encode();
        self.private_exchange("private.abilities", body).await?;
        Ok(())
    }

    /// The conversations in `channel` this member reads, each as they see it.
    pub async fn private_list(&mut self, channel: Id) -> Result<Vec<Conversation>> {
        let f = self
            .private_exchange("private.list", wp::List { channel }.encode())
            .await?;
        let list = wp::Listing::decode(f)?;
        for c in &list.conversations {
            // Replies after both the retention floor and the reader's start.
            let visible = c
                .head
                .saturating_sub(c.floor.max(c.reads_from.saturating_sub(1)));
            if c.channel != channel
                || c.reads_from == 0
                || c.floor > c.head
                || c.epoch == 0
                || c.count != visible
                || c.unread > c.count
                || (c.last.is_some() && c.count == 0)
                || c.repliers.len() as u64 > c.count
                || c.readers.binary_search(&self.member).is_err()
            {
                return Err(Error::Invalid);
            }
        }
        Ok(list.conversations)
    }

    /// The seal keys of every active device of these members, who must all
    /// be able to read `place` (the channel).
    ///
    /// Returns the seal keys whose proof holds, and the devices skipped
    /// because theirs did not. Which devices each member has is still the
    /// server's word (see the module's review item).
    async fn private_devices(
        &mut self,
        members: &[Id],
        place: Id,
    ) -> Result<(Vec<PublicKey>, Vec<Skipped>, Vec<Id>)> {
        let (seals, skipped, ready, _) = self.private_device_keys(members, place).await?;
        Ok((seals, skipped, ready))
    }

    /// [`Client::private_devices`], with every device whose proof holds.
    #[allow(clippy::type_complexity)]
    async fn private_device_keys(
        &mut self,
        members: &[Id],
        place: Id,
    ) -> Result<(Vec<PublicKey>, Vec<Skipped>, Vec<Id>, Vec<wp::DeviceKey>)> {
        let body = wp::Devices {
            members: members.to_vec(),
            place,
        }
        .encode();
        let f = self.private_exchange("private.devices", body).await?;
        let mut seals = Vec::new();
        let mut skipped = Vec::new();
        let mut verified = Vec::new();
        // The members with at least one device whose proof holds.
        let mut ready: Vec<Id> = Vec::new();
        for d in wp::DeviceKeys::decode(f)?.devices {
            // A device of somebody not asked about is never sealed to.
            if members.binary_search(&d.member).is_err() {
                return Err(Error::Invalid);
            }
            if d.verify(self.group).is_ok() {
                if !seals.contains(&d.seal) {
                    seals.push(d.seal);
                }
                if !ready.contains(&d.member) {
                    ready.push(d.member);
                }
                verified.push(d);
            } else {
                skipped.push(Skipped {
                    member: d.member,
                    device: d.device,
                });
            }
        }
        Ok((seals, skipped, ready, verified))
    }

    /// A new key for `epoch` and its record, sealed to every device of every
    /// reader. A bot reads on its owner's devices, and its owner is a reader.
    #[allow(clippy::too_many_arguments)]
    pub async fn private_key(
        &mut self,
        place: Id,
        conversation: Id,
        epoch: u64,
        readers: &[Id],
        bots: &[Id],
        seal: &SoftwareKey,
    ) -> Result<NewKey> {
        self.private_key_needing(place, conversation, epoch, readers, bots, seal, &[])
            .await
    }

    /// [`Client::private_key`] for content that needs `required` abilities
    /// (such as [`UNBOUNDED`]): every device sealed to must have declared each
    /// one and still have it in effect, and the server must take epoch
    /// records (`sealed-unbounded-v1`). Otherwise [`Error::UpdateRequired`]
    /// (a reader's device must update) and nothing is made. The signed epoch
    /// abilities record goes in [`NewKey::abilities`].
    #[allow(clippy::too_many_arguments)]
    pub async fn private_key_needing(
        &mut self,
        place: Id,
        conversation: Id,
        epoch: u64,
        readers: &[Id],
        bots: &[Id],
        seal: &SoftwareKey,
        required: &[&str],
    ) -> Result<NewKey> {
        if readers.binary_search(&self.member).is_err() {
            return Err(Error::Denied);
        }
        if !required.is_empty() && !self.transport.server_sealed {
            return Err(Error::UpdateRequired);
        }
        let (devices, skipped, ready, verified) = self.private_device_keys(readers, place).await?;
        if !read_by_all(&verified, self.group, required) {
            return Err(Error::UpdateRequired);
        }
        // Never seal for a reader who has no device that could open it: they
        // would be named a reader and left unable to read.
        if readers.iter().any(|r| !ready.contains(r)) {
            return Err(Error::ReadersNotReady);
        }
        if !devices.contains(&seal.public_key()) {
            // Without its own key this device could not read what it sends.
            return Err(Error::Invalid);
        }
        let key = ConversationKey::generate().map_err(sealing)?;
        let record = spaces_seal::seal(
            &key,
            self.group,
            conversation,
            epoch,
            readers,
            bots,
            &devices,
            seal,
        )
        .map_err(sealing)?;
        // The signed record must name exactly the readers, bots and verified
        // devices it was made for: nobody more, nobody less.
        if !exact_recipients(&record, readers, bots, &devices) {
            return Err(Error::Invalid);
        }
        let abilities = if required.is_empty() {
            None
        } else {
            Some(epoch_record(seal, &record, required)?)
        };
        Ok(NewKey {
            key,
            record,
            skipped,
            abilities,
        })
    }

    /// Check, before sending under `epoch`, that its stored key record is
    /// sealed to exactly the readers' current enrolled, unrevoked devices:
    /// none missing, none extra, none revoked. Otherwise
    /// [`Error::ReadersChanged`], and nothing should be sent under it.
    pub async fn private_check_sealed(&mut self, id: Id, epoch: u64) -> Result<()> {
        let opened = self.private_read(id, wire::MAX - 1).await?;
        let mut current = None;
        for raw in &opened.records {
            let record = KeyRecord::decode(raw).map_err(sealing)?;
            record.verify().map_err(sealing)?;
            if record.group == self.group && record.conversation == id && record.epoch == epoch {
                current = Some(record);
            }
        }
        let record = current.ok_or(Error::ReadersChanged)?;
        // The conversation's own readers, asked by one of them.
        let (devices, skipped, _) = self.private_devices(&record.readers, id).await?;
        if !skipped.is_empty() || !record.sealed_to_exactly(&devices) {
            return Err(Error::ReadersChanged);
        }
        Ok(())
    }

    /// Whether the devices eligible now, freshly fetched and verified, are
    /// exactly those `record` was sealed to. Check it before sealing content
    /// under a record and again right before sending it: a device removed in
    /// between must not receive what it could open. Which devices a member
    /// has is still the server's word.
    pub async fn private_recipients_current(
        &mut self,
        record: &KeyRecord,
        place: Id,
    ) -> Result<bool> {
        let (devices, _, _) = self.private_devices(&record.readers, place).await?;
        Ok(exact_recipients(
            record,
            &record.readers,
            &record.bots,
            &devices,
        ))
    }

    /// The verified key record of `epoch`, if this member may use it.
    pub async fn private_epoch_record(&mut self, id: Id, epoch: u64) -> Result<Option<KeyRecord>> {
        let opened = self.private_read(id, wire::MAX - 1).await?;
        for raw in &opened.records {
            let record = KeyRecord::decode(raw).map_err(sealing)?;
            record.verify().map_err(sealing)?;
            if record.group != self.group || record.conversation != id {
                return Err(Error::Invalid);
            }
            if record.epoch == epoch {
                return Ok(Some(record));
            }
        }
        Ok(None)
    }

    /// The abilities `epoch`'s content may need: those its epoch abilities
    /// record names, when the key record's author signed it for exactly that
    /// record and its devices. Empty for a legacy epoch, or on a server
    /// without `sealed-unbounded-v1`. Content past the old caps goes only
    /// into an epoch whose abilities cover it.
    pub async fn private_epoch_abilities(&mut self, id: Id, epoch: u64) -> Result<Vec<String>> {
        if !self.transport.server_sealed {
            return Ok(Vec::new());
        }
        let opened = self.private_read(id, wire::MAX - 1).await?;
        epoch_needs(self.group, id, epoch, &opened.records, &opened.abilities)
    }

    /// Seal and sign one reply. Equal input is not equal output: keep the
    /// signed bytes of a send whose outcome is unknown and send those again.
    #[allow(clippy::too_many_arguments)]
    pub fn private_prepare(
        &self,
        key: &ConversationKey,
        conversation: Id,
        epoch: u64,
        id: Id,
        created: u64,
        text: &str,
        mentions: Vec<Id>,
    ) -> Result<Vec<u8>> {
        self.private_prepare_with(key, conversation, epoch, id, created, text, mentions, None)
    }

    /// [`Client::private_prepare`] with structured data sealed with the words.
    #[allow(clippy::too_many_arguments)]
    pub fn private_prepare_with(
        &self,
        key: &ConversationKey,
        conversation: Id,
        epoch: u64,
        id: Id,
        created: u64,
        text: &str,
        mentions: Vec<Id>,
        data: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        self.private_seal(
            key,
            conversation,
            epoch,
            id,
            created,
            text,
            mentions,
            data,
            MENTIONS,
        )
    }

    /// [`Client::private_prepare_with`] with any number of mentions. Only for
    /// an epoch whose content may need [`UNBOUNDED`]
    /// ([`Client::private_epoch_abilities`]): every device sealed to it reads
    /// more than 32.
    #[allow(clippy::too_many_arguments)]
    pub fn private_prepare_unbounded(
        &self,
        key: &ConversationKey,
        conversation: Id,
        epoch: u64,
        id: Id,
        created: u64,
        text: &str,
        mentions: Vec<Id>,
        data: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        self.private_seal(
            key,
            conversation,
            epoch,
            id,
            created,
            text,
            mentions,
            data,
            usize::MAX,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn private_seal(
        &self,
        key: &ConversationKey,
        conversation: Id,
        epoch: u64,
        id: Id,
        created: u64,
        text: &str,
        mentions: Vec<Id>,
        data: Option<&[u8]>,
        most: usize,
    ) -> Result<Vec<u8>> {
        let body = payload_with(text, mentions, data, most)?;
        let sealed = spaces_seal::encrypt(key, self.group, conversation, id, epoch, &body)
            .map_err(sealing)?;
        let message = Message {
            group: self.group,
            member: self.member,
            author: self.device.public_key(),
            id,
            channel: conversation,
            text: BASE64.encode(&sealed),
            created,
        };
        Ok(message.signed_with(self.device)?)
    }

    /// Start a conversation with its first reply, sealed at epoch 1 under
    /// `record`. A retry of the same start answers with the same sequence.
    #[allow(clippy::too_many_arguments)]
    pub async fn private_start(
        &mut self,
        id: Id,
        channel: Id,
        under: Option<Id>,
        with: &[Id],
        bots: &[Id],
        first: &[u8],
        record: &KeyRecord,
    ) -> Result<u64> {
        self.private_start_with(id, channel, under, with, bots, first, record, None)
            .await
    }

    /// [`Client::private_start`] with epoch 1's abilities record
    /// ([`NewKey::abilities`]), for a first reply past the old caps.
    #[allow(clippy::too_many_arguments)]
    pub async fn private_start_with(
        &mut self,
        id: Id,
        channel: Id,
        under: Option<Id>,
        with: &[Id],
        bots: &[Id],
        first: &[u8],
        record: &KeyRecord,
        abilities: Option<&[u8]>,
    ) -> Result<u64> {
        if record.epoch != 1 || record.conversation != id || record.group != self.group {
            return Err(Error::Invalid);
        }
        if abilities.is_some() && !self.transport.server_sealed {
            return Err(Error::UpdateRequired);
        }
        let body = wp::Start {
            id,
            channel,
            under,
            with: with.to_vec(),
            bots: bots.to_vec(),
            first: first.to_vec(),
            epoch: record.epoch,
            record: record.encode(),
            abilities: abilities.map(<[u8]>::to_vec),
        }
        .encode();
        let f = self.private_exchange("private.start", body).await?;
        Ok(wp::Sent::decode(f)?.seq)
    }

    /// Send a sealed reply under `epoch`. `ReadersChanged` when the readers
    /// changed since: nothing was stored.
    pub async fn private_send(&mut self, id: Id, epoch: u64, signed: &[u8]) -> Result<u64> {
        let body = wp::Send {
            id,
            epoch,
            signed: signed.to_vec(),
        }
        .encode();
        let f = self.private_exchange("private.send", body).await?;
        Ok(wp::Sent::decode(f)?.seq)
    }

    /// Add a person who can read the channel; they read from now on. The
    /// new epoch needs a key: see [`Client::private_rekey`].
    pub async fn private_add(&mut self, id: Id, member: Id) -> Result<u64> {
        let f = self
            .private_exchange("private.add", wp::Add { id, member }.encode())
            .await?;
        Ok(wp::Changed::decode(f)?.epoch)
    }

    /// Remove a reader. The new epoch needs a key the removed cannot open.
    pub async fn private_remove(&mut self, id: Id, member: Id) -> Result<u64> {
        let f = self
            .private_exchange("private.remove", wp::Remove { id, member }.encode())
            .await?;
        Ok(wp::Changed::decode(f)?.epoch)
    }

    /// Store the key record of the current epoch. `Conflict` when another
    /// reader stored one first: use theirs.
    pub async fn private_rekey(&mut self, id: Id, record: &KeyRecord) -> Result<()> {
        self.private_rekey_with(id, record, None).await
    }

    /// [`Client::private_rekey`] with the epoch's abilities record
    /// ([`NewKey::abilities`]). The server keeps it only when every device
    /// sealed to has its abilities in effect; otherwise `ReadersChanged`.
    pub async fn private_rekey_with(
        &mut self,
        id: Id,
        record: &KeyRecord,
        abilities: Option<&[u8]>,
    ) -> Result<()> {
        if record.conversation != id || record.group != self.group {
            return Err(Error::Invalid);
        }
        if abilities.is_some() && !self.transport.server_sealed {
            return Err(Error::UpdateRequired);
        }
        let body = wp::Rekey {
            id,
            epoch: record.epoch,
            record: record.encode(),
            abilities: abilities.map(<[u8]>::to_vec),
        }
        .encode();
        // The server answers with the epoch it stored the record under.
        let f = self.private_exchange("private.rekey", body).await?;
        if wp::Changed::decode(f)?.epoch != record.epoch {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    async fn private_read(&mut self, id: Id, after: u64) -> Result<wp::Opened> {
        let f = self
            .private_exchange("private.open", wp::Open { id, after }.encode())
            .await?;
        Ok(wp::Opened::decode(f)?)
    }

    /// The keys this device can open, by epoch, from the records it may use,
    /// and the readers and bots each verified record names.
    #[allow(clippy::type_complexity)]
    fn private_keys(
        &self,
        id: Id,
        records: &[Vec<u8>],
        seal: &SoftwareKey,
    ) -> Result<(
        BTreeMap<u64, ConversationKey>,
        BTreeMap<u64, (Vec<Id>, Vec<Id>)>,
    )> {
        let mut keys = BTreeMap::new();
        let mut readers = BTreeMap::new();
        for raw in records {
            let record = KeyRecord::decode(raw).map_err(sealing)?;
            record.verify().map_err(sealing)?;
            if record.group != self.group
                || record.conversation != id
                || record.readers.binary_search(&self.member).is_err()
            {
                return Err(Error::Invalid);
            }
            if readers
                .insert(record.epoch, (record.readers.clone(), record.bots.clone()))
                .is_some()
            {
                return Err(Error::Invalid);
            }
            // A record sealed before this device enrolled has nothing for it.
            if let Ok(key) = spaces_seal::open(&record, seal) {
                if keys.insert(record.epoch, key).is_some() {
                    return Err(Error::Invalid);
                }
            }
        }
        Ok((keys, readers))
    }

    /// The key of every epoch this device can open, without any reply.
    pub async fn private_epoch_keys(
        &mut self,
        id: Id,
        seal: &SoftwareKey,
    ) -> Result<BTreeMap<u64, ConversationKey>> {
        // After the last sequence there can be: no replies, every key record.
        let opened = self.private_read(id, wire::MAX - 1).await?;
        if !opened.entries.is_empty() {
            return Err(Error::Invalid);
        }
        Ok(self.private_keys(id, &opened.records, seal)?.0)
    }

    /// Replies after `after` this member may read, opened, oldest first.
    /// The server cuts a long page to one frame: while the last sequence is
    /// below `head`, ask again after it. Opening marks nothing read.
    pub async fn private_open(&mut self, id: Id, after: u64, seal: &SoftwareKey) -> Result<Opened> {
        let opened = self.private_read(id, after).await?;
        let (keys, readers) = self.private_keys(id, &opened.records, seal)?;
        let mut replies = Vec::with_capacity(opened.entries.len());
        let mut unreadable = Vec::new();
        let mut seen = false;
        let mut expected = after.saturating_add(1);
        for entry in opened.entries {
            let (message, _) = Message::verify(&entry.signed)?;
            // Sequences are contiguous from where this reader starts.
            if entry.seq < expected
                || entry.seq > opened.head
                || (seen && entry.seq != expected)
                || message.group != self.group
                || message.channel != id
            {
                return Err(Error::Invalid);
            }
            expected = entry.seq + 1;
            seen = true;
            // A verified record of this epoch with nothing for this device.
            if !keys.contains_key(&entry.epoch) && readers.contains_key(&entry.epoch) {
                unreadable.push(entry.seq);
                continue;
            }
            let key = keys.get(&entry.epoch).ok_or(Error::Invalid)?;
            let sealed = BASE64
                .decode(message.text.as_bytes())
                .map_err(|_| Error::Invalid)?;
            let body = spaces_seal::decrypt(key, self.group, id, message.id, entry.epoch, &sealed)
                .map_err(sealing)?;
            let (text, mentions, data) = unpayload(&body)?;
            replies.push(Reply {
                seq: entry.seq,
                epoch: entry.epoch,
                message,
                // The wire's entries do not say which bot wrote a reply.
                bot: None,
                text,
                mentions,
                data,
            });
        }

        Ok(Opened {
            head: opened.head,
            floor: opened.floor,
            replies,
            readers,
            unreadable,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    #[test]
    fn a_record_names_exactly_its_devices_and_a_removed_one_is_no_recipient() {
        let (phone, laptop, author) = (device(1), device(2), device(3));
        let both = [phone.public_key(), laptop.public_key()];
        let readers = [[7u8; 16]];
        let key = ConversationKey::generate().unwrap();
        let record =
            spaces_seal::seal(&key, [1; 16], [2; 16], 1, &readers, &[], &both, &author).unwrap();
        assert!(exact_recipients(&record, &readers, &[], &both));
        // The order the devices came in does not matter, repeats do not count.
        let reversed = [laptop.public_key(), phone.public_key(), phone.public_key()];
        assert!(exact_recipients(&record, &readers, &[], &reversed));
        // The phone was removed after sealing: the record is no longer exact,
        // and content must not be sealed under it.
        assert!(!exact_recipients(
            &record,
            &readers,
            &[],
            &[laptop.public_key()]
        ));
        // A device the record lacks, other readers or bots: not exact either.
        let third = [
            phone.public_key(),
            laptop.public_key(),
            device(4).public_key(),
        ];
        assert!(!exact_recipients(&record, &readers, &[], &third));
        assert!(!exact_recipients(&record, &[[8u8; 16]], &[], &both));
        assert!(!exact_recipients(&record, &readers, &[[9u8; 16]], &both));
    }

    /// A listed device of member 7 with seal key `seal`, declaring
    /// `declared` with `effective` still in effect.
    fn listed(n: u8, seal: u8, declared: &[&str], effective: &[&str]) -> wp::DeviceKey {
        let (group, member) = ([1; 16], [7; 16]);
        let names = |l: &[&str]| l.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        let seal = device(seal).public_key();
        let declaration =
            wp::sign_abilities(&device(n), group, member, seal, &names(declared), 1).unwrap();
        wp::DeviceKey {
            member,
            device: device(n).public_key(),
            seal,
            proof: wp::sign_enrollment(&device(n), group, member, seal).unwrap(),
            abilities: Some(wp::DeviceAbilities {
                declaration,
                effective: names(effective),
            }),
        }
    }

    #[test]
    fn content_past_the_caps_is_sealed_only_when_every_device_reads_it() {
        let group = [1; 16];
        let both = [
            listed(1, 11, UNBOUNDED, UNBOUNDED),
            listed(2, 12, UNBOUNDED, UNBOUNDED),
        ];
        assert!(read_by_all(&both, group, UNBOUNDED));
        // Ordinary content needs nothing, from any device.
        let mut old = listed(3, 13, &[], &[]);
        old.abilities = None;
        assert!(read_by_all(std::slice::from_ref(&old), group, &[]));
        // A device that never declared, or withdrew it, or claims it without
        // having declared it: not every device reads it.
        let withdrawn = listed(2, 12, UNBOUNDED, &[]);
        let claimed = listed(2, 12, &[], UNBOUNDED);
        for third in [old, withdrawn, claimed] {
            let devices = [both[0].clone(), third];
            assert!(!read_by_all(&devices, group, UNBOUNDED));
        }
    }

    #[test]
    fn an_epoch_record_is_read_back_only_for_its_own_key_record() {
        let (group, conv) = ([1; 16], [2; 16]);
        let (author, other) = (device(3), device(4));
        let seals = [device(11).public_key(), device(12).public_key()];
        let seal_epoch = |epoch: u64| {
            let key = ConversationKey::generate().unwrap();
            spaces_seal::seal(&key, group, conv, epoch, &[[7; 16]], &[], &seals, &author).unwrap()
        };
        let (one, two) = (seal_epoch(1), seal_epoch(2));
        let records = [one.encode(), two.encode()];
        let mark = epoch_record(&author, &two, UNBOUNDED).unwrap();
        let wanted = vec![wp::SEALED_UNBOUNDED.to_owned()];
        assert_eq!(
            epoch_needs(group, conv, 2, &records, std::slice::from_ref(&mark)).unwrap(),
            wanted
        );
        // A legacy epoch, or a record for another epoch's key record.
        assert!(
            epoch_needs(group, conv, 1, &records, std::slice::from_ref(&mark))
                .unwrap()
                .is_empty()
        );
        assert!(epoch_needs(group, conv, 2, &records, &[])
            .unwrap()
            .is_empty());
        // Signed by someone other than the key record's author: ignored.
        let forged = epoch_record(&other, &two, UNBOUNDED).unwrap();
        assert!(epoch_needs(group, conv, 2, &records, &[forged])
            .unwrap()
            .is_empty());
        // A key record of another conversation is refused outright.
        assert!(epoch_needs(group, [9; 16], 2, &records, &[mark]).is_err());
    }

    #[test]
    fn an_unbounded_payload_carries_any_number_of_mentions() {
        let many: Vec<Id> = (0..33u8).map(|i| [i; 16]).collect();
        assert_eq!(
            payload_with("hi", many.clone(), None, MENTIONS),
            Err(Error::Invalid)
        );
        assert!(payload_with("hi", many, None, usize::MAX).is_ok());
    }

    #[test]
    fn payload_reads_back_with_sorted_unique_mentions() {
        let body = payload("hello", vec![[3; 16], [1; 16], [3; 16]]).unwrap();
        assert_eq!(
            unpayload(&body).unwrap(),
            ("hello".into(), vec![[1; 16], [3; 16]], None)
        );
    }

    /// A payload as a newer writer seals it, with `n` mentions.
    fn wide(n: u16) -> Vec<u8> {
        let ids = (0..n)
            .map(|i| {
                let mut id = [0u8; 16];
                id[..2].copy_from_slice(&i.to_be_bytes());
                Bytes(id.to_vec())
            })
            .collect();
        pack(vec![(1, Text("hi".into())), (2, Array(ids))])
    }

    #[test]
    fn a_reply_with_more_mentions_than_this_device_writes_is_read() {
        // This device still writes at most 32.
        let many: Vec<Id> = (0..33u8).map(|i| [i; 16]).collect();
        assert_eq!(payload("hi", many), Err(Error::Invalid));
        // A newer writer's 33 or 320 are read, in order.
        for n in [33, 320] {
            let (_, mentions, _) = unpayload(&wide(n)).unwrap();
            assert_eq!(mentions.len(), usize::from(n));
        }
        // Out of order or repeated is still refused.
        let mut repeated = Fields::decode(&wide(2)).unwrap();
        let mut ids = repeated.array(2).unwrap();
        ids.push(ids[0].clone());
        let body = pack(vec![(1, Text("hi".into())), (2, Array(ids))]);
        assert_eq!(unpayload(&body), Err(Error::Invalid));
    }

    #[test]
    fn structured_data_is_sealed_with_the_words() {
        let body = payload_with("done", vec![], Some(b"{}"), MENTIONS).unwrap();
        assert_eq!(
            unpayload(&body).unwrap(),
            ("done".into(), vec![], Some(b"{}".to_vec()))
        );
    }

    #[test]
    fn payload_refuses_blank_and_oversized_text() {
        assert_eq!(payload("  ", vec![]), Err(Error::Invalid));
        assert_eq!(payload(&"x".repeat(PAYLOAD), vec![]), Err(Error::Limit));
    }

    #[test]
    fn the_largest_payload_still_fits_one_message_once_sealed() {
        // base64 of the payload plus a 16-byte tag and a 12-byte nonce.
        let sealed = PAYLOAD + 28;
        assert!(sealed.div_ceil(3) * 4 <= wire::MESSAGE);
    }
}
