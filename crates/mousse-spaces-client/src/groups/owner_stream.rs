//! The owner stream on this device (permissions plan, stages 6–9): one
//! adapter for every engine that keeps records there (`requests`,
//! `approvals`).
//!
//! Reading: every page is checked to follow on from the empty head
//! (`Client::owner_entries`). Each entry's key record must be signed by one
//! of this member's own enrolled seal keys (each bound to this member by
//! its device's enrollment proof), name this Group, this stream, epoch 1
//! and this member as the only reader, and open with this device's seal
//! key. An effect entry counts only when the receipt the Group's authority
//! gives verifies (`authority.rs`: the keeper, or the genesis writer in a
//! Group without keepers), for exactly
//! this entry; without that key or with a bad receipt it is not committed
//! and is left out.
//!
//! Writing: a fresh conversation key per entry, sealed to this member's
//! enrolled devices only, appended at exactly the head it was read at. The
//! sealed bytes of an intent are kept for this adapter's life, so a retry
//! sends the same bytes and replays instead of conflicting.
//!
//! Plaintext stays in this process: nothing here returns it to an app, and
//! the engines return only their filtered shapes.
#![allow(dead_code)] // parts are wired once single-server (local) mode lands
use super::requests::{Actor, Appended as Outcome, OwnerStreams};
use crate::{Failure, Result};
use mousse_net_core::identity::{PublicKey, SoftwareKey};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spaces_client::Client;
use spaces_core::{
    wire::{
        approvals::{repeat_of, Publication, Published, NO_FILES},
        owner::{
            commit_content, entry_hash, entry_id, named_stream, Append, Appended, Entry,
            SealedEntry, ENTRY,
        },
        Hash,
    },
    Id,
};
use std::collections::HashMap;

const CHECK: Failure = Failure("cannot_check");

/// The stream approval cards live in: `named_stream(group, APPROVALS)`.
pub(crate) const APPROVALS: &str = "approvals";

pub(crate) struct OwnerIo<'a, 'b> {
    client: &'a mut Client<'b, crate::profile::Binding>,
    handle: String,
    /// This device's enrolled seal key.
    seal: SoftwareKey,
    /// A channel this member reads, to list their own seal keys.
    place: Id,
    /// Who confirms effects here, from the verified genesis: the keeper, the
    /// genesis writer (local mode), or nobody (no effect counts or is written).
    pub(crate) authority: super::authority::Authority,
    authors: Option<Vec<PublicKey>>,
    sealed: HashMap<Hash, Vec<u8>>,
    heads: HashMap<Id, Hash>,
    changed: bool,
}

/// What confirms one owner-stream effect entry: its entry ID and content,
/// this owner alone, no bot and no epoch.
pub(crate) fn entry_expect(
    group: Id,
    owner: Id,
    stream: Id,
    intent: &Hash,
    sealed: &[u8],
) -> super::authority::Expect {
    super::authority::Expect {
        group,
        message: entry_id(group, owner, stream, intent),
        content: commit_content(group, owner, stream, intent, sealed, true),
        readers: vec![owner],
        bots: Vec::new(),
        epoch: 0,
    }
}

/// What confirms one approval publication: its ID and intent, every reader
/// it goes to, its bot and its epoch.
pub(crate) fn publication_expect(group: Id, p: &Publication) -> super::authority::Expect {
    super::authority::Expect {
        group,
        message: p.id,
        content: p.intent(),
        readers: p.readers.clone(),
        bots: vec![p.bot],
        epoch: p.epoch,
    }
}

fn check<T, E>(r: std::result::Result<T, E>) -> Result<T> {
    r.map_err(|_| CHECK)
}

impl<'a, 'b> OwnerIo<'a, 'b> {
    pub(crate) fn new(
        client: &'a mut Client<'b, crate::profile::Binding>,
        handle: String,
        seal: SoftwareKey,
        place: Id,
        authority: super::authority::Authority,
    ) -> Self {
        Self {
            client,
            handle,
            seal,
            place,
            authority,
            authors: None,
            sealed: HashMap::new(),
            heads: HashMap::new(),
            changed: false,
        }
    }

    /// Whether anything was appended: the caller tells this member's own
    /// windows `groups.changed`, with the watch's ID.
    pub(crate) fn touched(&self) -> bool {
        self.changed
    }

    fn group(&self) -> Id {
        self.client.group()
    }
    fn owner(&self) -> Id {
        self.client.member()
    }

    fn bound(&self, group: &str) -> Result<()> {
        if group == self.handle {
            Ok(())
        } else {
            Err(CHECK)
        }
    }

    /// This member's enrolled seal keys; this device's must be among them.
    async fn authors(&mut self) -> Result<Vec<PublicKey>> {
        if let Some(a) = &self.authors {
            return Ok(a.clone());
        }
        let devices = check(self.client.own_seal_devices(self.place).await)?;
        let keys: Vec<PublicKey> = devices.into_iter().map(|d| d.seal).collect();
        if keys.is_empty() || !keys.contains(&self.seal.public_key()) {
            return Err(CHECK);
        }
        self.authors = Some(keys.clone());
        Ok(keys)
    }

    /// The receipt the Group's authority gives for exactly this entry.
    fn confirmed(&self, stream: Id, intent: &Hash, sealed: &[u8], receipt: &[u8]) -> bool {
        let expect = entry_expect(self.group(), self.owner(), stream, intent, sealed);
        super::authority::confirms(&self.authority, receipt, &expect)
    }

    /// Open one entry. `None`: an effect that is not confirmed.
    fn open(&self, stream: Id, e: &Entry, authors: &[PublicKey]) -> Result<Option<Vec<u8>>> {
        if e.effect {
            let ok = e
                .receipt
                .as_deref()
                .is_some_and(|r| self.confirmed(stream, &e.intent, &e.sealed, r));
            if !ok {
                return Ok(None);
            }
        }
        let (group, owner) = (self.group(), self.owner());
        let entry = check(SealedEntry::decode(&e.sealed))?;
        let record = check(spaces_seal::KeyRecord::decode(&entry.record))?;
        check(record.verify())?;
        if record.group != group
            || record.conversation != stream
            || record.epoch != 1
            || record.readers != [owner]
            || !record.bots.is_empty()
            || !authors.contains(&record.author)
        {
            return Err(CHECK);
        }
        let key = check(spaces_seal::open(&record, &self.seal))?;
        let message = entry_id(group, owner, stream, &e.intent);
        Ok(Some(check(spaces_seal::decrypt(
            &key,
            group,
            stream,
            message,
            1,
            &entry.ciphertext,
        ))?))
    }

    /// Seal `plain` under `intent`, or the bytes sealed for it before.
    async fn seal(&mut self, stream: Id, intent: &Hash, plain: &[u8]) -> Result<Vec<u8>> {
        if let Some(b) = self.sealed.get(intent) {
            return Ok(b.clone());
        }
        let devices = self.authors().await?;
        let (group, owner) = (self.group(), self.owner());
        let key = check(spaces_seal::ConversationKey::generate())?;
        let record = check(spaces_seal::seal(
            &key,
            group,
            stream,
            1,
            &[owner],
            &[],
            &devices,
            &self.seal,
        ))?;
        let message = entry_id(group, owner, stream, intent);
        let ciphertext = check(spaces_seal::encrypt(&key, group, stream, message, 1, plain))?;
        let sealed = SealedEntry {
            record: record.encode(),
            ciphertext,
        }
        .encode();
        if sealed.len() > ENTRY {
            return Err(Failure("limit"));
        }
        self.sealed.insert(*intent, sealed.clone());
        Ok(sealed)
    }

    /// Every committed plaintext of a named stream, oldest first, and its head.
    pub(crate) async fn read(&mut self, name: &str) -> Result<(Hash, Vec<Vec<u8>>)> {
        let stream = named_stream(self.group(), name);
        let (head, entries) = self.read_stream(stream).await?;
        Ok((head, entries.into_iter().map(|(_, p)| p).collect()))
    }

    /// Every committed plaintext of a stream with its position, and its head.
    pub(crate) async fn read_stream(&mut self, stream: Id) -> Result<(Hash, Vec<(u64, Vec<u8>)>)> {
        let mut out = Vec::new();
        let head = self
            .fold_stream(stream, |seq, plain| {
                out.push((seq, plain));
                Ok(())
            })
            .await?;
        Ok((head, out))
    }

    /// Ask for the devices and the first page of a stream together, when the
    /// devices are not read yet.
    async fn ask_stream(&mut self, stream: Id) {
        if self.authors.is_none() {
            let own = spaces_client::Ahead::OwnStream(self.place, stream);
            self.client.read_ahead(&[own]).await;
        }
    }

    /// Every committed plaintext of a stream, oldest first, handed to `f`
    /// as each page is checked and opened; no sealed entry is kept. The
    /// head is returned, and remembered, only once the whole stream was
    /// checked: whatever `f` folded is the caller's to use only on `Ok`.
    pub(crate) async fn fold_stream(
        &mut self,
        stream: Id,
        mut f: impl FnMut(u64, Vec<u8>) -> Result<()>,
    ) -> Result<Hash> {
        self.ask_stream(stream).await;
        let authors = self.authors().await?;
        let mut pages = spaces_client::OwnerPages::new(self.group(), self.owner(), stream);
        loop {
            let (entries, head) = check(self.client.owner_page(&mut pages).await)?;
            for e in &entries {
                if let Some(plain) = self.open(stream, e, &authors)? {
                    f(e.seq, plain)?;
                }
            }
            if let Some(head) = head {
                self.heads.insert(stream, head.head);
                return Ok(head.head);
            }
        }
    }

    /// Every committed entry of a named stream with the device that sealed
    /// it and the devices it was sealed to, and its plaintext when this
    /// device can open it. An entry whose author is not enrolled now, one
    /// this device cannot open (sealed before it enrolled) and an effect
    /// entry have none; only a stream that does not follow on fails. With
    /// the devices enrolled now, and its head.
    pub(crate) async fn read_attributed(
        &mut self,
        name: &str,
    ) -> Result<(Hash, Vec<PublicKey>, Vec<super::abilities::Entry>)> {
        let stream = named_stream(self.group(), name);
        self.ask_stream(stream).await;
        let authors = self.authors().await?;
        let mut pages = spaces_client::OwnerPages::new(self.group(), self.owner(), stream);
        let mut out = Vec::new();
        loop {
            let (entries, head) = check(self.client.owner_page(&mut pages).await)?;
            for e in &entries {
                let Ok(entry) = SealedEntry::decode(&e.sealed) else {
                    continue;
                };
                let Ok(record) = spaces_seal::KeyRecord::decode(&entry.record) else {
                    continue;
                };
                if record.verify().is_err() {
                    continue;
                }
                let plain = if e.effect || !authors.contains(&record.author) {
                    None
                } else {
                    self.open(stream, e, &authors).ok().flatten()
                };
                out.push(super::abilities::Entry {
                    seq: e.seq,
                    author: record.author,
                    recipients: record.sealed.iter().map(|(d, _)| *d).collect(),
                    plain,
                });
            }
            if let Some(head) = head {
                self.heads.insert(stream, head.head);
                return Ok((head.head, authors, out));
            }
        }
    }

    /// The seal key this device seals and opens with.
    pub(crate) fn seal_public(&self) -> PublicKey {
        self.seal.public_key()
    }

    /// The committed plaintext under `intent`, in any of this member's streams.
    pub(crate) async fn find(&mut self, intent: &Hash) -> Result<Option<Vec<u8>>> {
        let Some(found) = check(self.client.owner_lookup(intent).await)? else {
            return Ok(None);
        };
        if found.seq == 0 {
            return Err(CHECK);
        }
        let page = check(self.client.owner_load(found.stream, found.seq - 1).await)?;
        let Some(e) = page.entries.first() else {
            return Err(CHECK);
        };
        let (group, owner) = (self.group(), self.owner());
        let link = entry_hash(
            group,
            owner,
            found.stream,
            e.seq,
            &e.prev,
            &e.intent,
            &e.sealed,
            e.effect,
        );
        if e.seq != found.seq || e.hash != found.hash || e.intent != *intent || link != e.hash {
            return Err(CHECK);
        }
        let authors = self.authors().await?;
        self.open(found.stream, e, &authors)
    }

    /// Seal and append at exactly `expected`.
    pub(crate) async fn write(
        &mut self,
        name: &str,
        expected: &Hash,
        intent: &Hash,
        plain: &[u8],
        effect: bool,
    ) -> Outcome {
        if effect && !self.authority.known() {
            return Outcome::Unconfirmed;
        }
        let stream = named_stream(self.group(), name);
        self.write_stream(stream, expected, intent, plain, effect)
            .await
    }

    /// Seal and append to a stream at exactly `expected`.
    pub(crate) async fn write_stream(
        &mut self,
        stream: Id,
        expected: &Hash,
        intent: &Hash,
        plain: &[u8],
        effect: bool,
    ) -> Outcome {
        if effect && !self.authority.known() {
            return Outcome::Unconfirmed;
        }
        let sealed = match self.seal(stream, intent, plain).await {
            Ok(sealed) => sealed,
            // Past one owner entry: nothing was sent.
            Err(Failure("limit")) => return Outcome::Limit,
            Err(_) => return Outcome::Unknown,
        };
        let append = Append {
            owner: self.owner(),
            stream,
            expected: *expected,
            intent: *intent,
            sealed: sealed.clone(),
            effect,
        };
        match self.client.owner_append(&append).await {
            Ok(Appended::Recorded { hash, receipt, .. }) => {
                if effect
                    && !receipt
                        .as_deref()
                        .is_some_and(|r| self.confirmed(stream, intent, &sealed, r))
                {
                    return Outcome::Unconfirmed;
                }
                self.heads.insert(stream, hash);
                self.changed = true;
                Outcome::Recorded
            }
            Ok(Appended::Stale { .. }) => Outcome::Stale,
            Ok(Appended::Unconfirmed) => Outcome::Unconfirmed,
            Err(spaces_client::Error::Conflict) => Outcome::Conflict,
            // Refused before anything was stored: the server's cap.
            Err(spaces_client::Error::Limit) => Outcome::Limit,
            Err(_) => Outcome::Unknown,
        }
    }
}

impl OwnerStreams for OwnerIo<'_, '_> {
    async fn actor(&mut self, group: &str) -> Result<(Actor, Id)> {
        self.bound(group)?;
        // A membership is the member ID in the log (genesis `owner_stay`).
        let me = hex::encode(self.owner());
        Ok((
            Actor {
                member_id: me.clone(),
                stay: me,
            },
            self.group(),
        ))
    }
    async fn load(&mut self, group: &str, name: &str) -> Result<(Hash, Vec<Vec<u8>>)> {
        self.bound(group)?;
        self.read(name).await
    }
    async fn fold(
        &mut self,
        group: &str,
        name: &str,
        f: &mut (dyn FnMut(&[u8]) -> Result<()> + Send),
    ) -> Result<Hash> {
        self.bound(group)?;
        let stream = named_stream(self.group(), name);
        self.fold_stream(stream, |_, plain| f(&plain)).await
    }
    async fn lookup(&mut self, group: &str, intent: &Hash) -> Result<Option<Vec<u8>>> {
        self.bound(group)?;
        self.find(intent).await
    }
    async fn append(
        &mut self,
        group: &str,
        name: &str,
        expected: &Hash,
        intent: &Hash,
        plain: &[u8],
        effect: bool,
    ) -> Outcome {
        if self.bound(group).is_err() {
            return Outcome::Unknown;
        }
        self.write(name, expected, intent, plain, effect).await
    }
    fn changed(&mut self, _group: &str) {
        self.changed = true;
    }
}

// ——— Approval cards (stage4-approvals `Ports::load` / `Ports::append`) ———

/// One card row as sealed, with the digest of the publication its effect
/// allows (the keeper confirms the entry, and so these exact bytes).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Card<T> {
    row: T,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    allows: Option<String>,
}

fn sha_hex(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    hex::encode(h.finalize())
}

impl OwnerIo<'_, '_> {
    /// The latest row per `key`, at the verified head of [`APPROVALS`].
    pub(crate) async fn load_rows<T: DeserializeOwned>(
        &mut self,
        key: impl Fn(&T) -> String,
    ) -> Result<Vec<T>> {
        let (_, plains) = self.read(APPROVALS).await?;
        let mut out: Vec<(String, T)> = Vec::new();
        for p in plains {
            let card: Card<T> = check(serde_json::from_slice(&p))?;
            let k = key(&card.row);
            match out.iter_mut().find(|(o, _)| *o == k) {
                Some(slot) => slot.1 = card.row,
                None => out.push((k, card.row)),
            }
        }
        Ok(out.into_iter().map(|(_, r)| r).collect())
    }

    /// Append `row` after the head [`Self::load_rows`] read; false when it
    /// moved. `allows`: the publication the effect allows. `key` and
    /// `revision` name the change, so a retry of it replays.
    pub(crate) async fn append_row<T: Serialize>(
        &mut self,
        row: &T,
        key: &str,
        revision: u64,
        allows: Option<&[u8]>,
    ) -> Result<bool> {
        let stream = named_stream(self.group(), APPROVALS);
        let Some(expected) = self.heads.get(&stream).copied() else {
            return Err(CHECK);
        };
        let card = Card {
            row,
            allows: allows.map(|p| sha_hex(&[b"mousse approval publication v1", p])),
        };
        let plain = check(serde_json::to_vec(&card))?;
        // An entry that allows a publication is recorded under exactly the
        // intent the server looks for before it publishes
        // (`wire::approvals::Publication::intent`), and only for this owner.
        let intent: Hash = match allows {
            Some(raw) => {
                let p = check(Publication::decode(raw))?;
                if p.owner != self.owner() {
                    return Err(CHECK);
                }
                p.intent()
            }
            None => {
                let mut h = Sha256::new();
                for p in [
                    b"mousse approval row v1".as_slice(),
                    &self.group(),
                    key.as_bytes(),
                    &revision.to_be_bytes(),
                ] {
                    h.update((p.len() as u64).to_be_bytes());
                    h.update(p);
                }
                h.finalize().into()
            }
        };
        match self
            .write(APPROVALS, &expected, &intent, &plain, allows.is_some())
            .await
        {
            Outcome::Recorded => Ok(true),
            Outcome::Stale => Ok(false),
            Outcome::Conflict => Err(Failure("id_conflict")),
            Outcome::Limit => Err(Failure("limit")),
            Outcome::Unconfirmed | Outcome::Unknown => Err(CHECK),
        }
    }
}

// ——— The approvals engine's `Ports` ———

/// A personal bot of this owner on this device: its key and its session.
pub(crate) struct BotSeat {
    pub key: SoftwareKey,
    pub client: spaces_client::BotClient<'static>,
}

/// `approvals::Ports` for one Group of this profile. The bot's draft is not
/// made here: the engine asks the owner's desktop for it
/// (`groups.approvals.draft.*`), and this says which bot this device runs.
pub(crate) struct ApprovalIo<'a, 'b> {
    io: OwnerIo<'a, 'b>,
    owner_hex: String,
    bots: Vec<BotSeat>,
    /// This device's offset from UTC now, in milliseconds, from the desktop.
    /// `None`: no local midnight, so no Today.
    utc_offset_ms: Option<i64>,
    /// The Group's verified policy state (`GroupSource`), read for this
    /// call. `None`: it could not be verified, so no card is drawn or
    /// refreshed and nothing waits (`cannot_check`).
    policy: Option<super::policy::PolicyState>,
    /// This owner's committed personal admissions here: (bot ID hex, Mousse
    /// bot ID), read from the admission journal before the call.
    admitted: Vec<(String, String)>,
}

impl<'a, 'b> ApprovalIo<'a, 'b> {
    /// The personal bots this profile admitted, for a draft's runner.
    pub(crate) fn with_admitted(mut self, admitted: Vec<(String, String)>) -> Self {
        self.admitted = admitted;
        self
    }

    pub(crate) fn new(
        io: OwnerIo<'a, 'b>,
        bots: Vec<BotSeat>,
        utc_offset_ms: Option<i64>,
        policy: Option<super::policy::PolicyState>,
    ) -> Self {
        let owner_hex = hex::encode(io.owner());
        Self {
            io,
            owner_hex,
            bots,
            utc_offset_ms,
            policy,
            admitted: Vec::new(),
        }
    }
    pub(crate) fn touched(&self) -> bool {
        self.io.touched()
    }

    fn id16(s: &str) -> Result<Id> {
        check(hex::decode(s))?.try_into().map_err(|_| CHECK)
    }

    /// The receipt the Group's authority gives for exactly this
    /// publication: every reader it goes to, its bot and its epoch.
    fn sent(&self, p: &Publication, receipt: &[u8]) -> bool {
        super::authority::confirms(
            &self.io.authority,
            receipt,
            &publication_expect(self.io.group(), p),
        )
    }
}

fn unix_ms() -> Result<u64> {
    let d = check(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH))?;
    u64::try_from(d.as_millis()).map_err(|_| CHECK)
}

impl super::approvals::Ports for ApprovalIo<'_, '_> {
    fn owner(&self) -> &str {
        &self.owner_hex
    }
    fn now(&self) -> Result<u64> {
        unix_ms()
    }
    fn next_midnight(&self, at: u64) -> Result<u64> {
        const DAY: i64 = 86_400_000;
        let offset = self.utc_offset_ms.ok_or(CHECK)?;
        if offset.abs() > DAY {
            return Err(CHECK);
        }
        let local = i64::try_from(at).map_err(|_| CHECK)? + offset;
        let next = (local.div_euclid(DAY) + 1) * DAY - offset;
        u64::try_from(next).map_err(|_| CHECK)
    }
    async fn load(&mut self) -> Result<Vec<super::approvals::Record>> {
        let rows = self
            .io
            .load_rows(|r: &super::approvals::Record| r.context.request_id.clone())
            .await?;
        // This Group's stream holds this Group's cards only.
        if rows.iter().any(|r| r.context.group_id != self.io.handle) {
            return Err(CHECK);
        }
        Ok(rows)
    }
    async fn append(
        &mut self,
        row: &super::approvals::Record,
        effect: Option<&[u8]>,
    ) -> Result<bool> {
        if row.context.group_id != self.io.handle {
            return Err(CHECK);
        }
        self.io
            .append_row(row, &row.context.request_id, row.revision, effect)
            .await
    }
    async fn agreements(&mut self) -> Result<Vec<serde_json::Value>> {
        let state = self.policy.as_ref().ok_or(CHECK)?;
        super::approval_source::agreements(state, &self.owner_hex)
    }
    async fn current(
        &mut self,
        request: &str,
        selection: &super::approvals::Selection,
        repeat: Option<&str>,
    ) -> Result<Option<super::approvals::Context>> {
        let state = self.policy.clone().ok_or(CHECK)?;
        let handle = self.io.handle.clone();
        let io = &mut self.io;
        let Some(context) =
            super::approval_source::context(&mut *io.client, &io.seal, &handle, &state, request)
                .await?
        else {
            return Ok(None);
        };
        // A narrower set of readers would need another conversation; the
        // readers of this one cannot be chosen here.
        if let Some(chosen) = &selection.member_ids {
            let mut chosen = chosen.clone();
            chosen.sort();
            let mut now = context.stays.clone();
            now.sort();
            if chosen != now {
                return Err(CHECK);
            }
        }
        // A repeat: the new request must ask the same bot in the same place
        // now; the original binding is what is returned.
        if let Some(new) = repeat {
            let Some(again) =
                super::approval_source::context(&mut *io.client, &io.seal, &handle, &state, new)
                    .await?
            else {
                return Ok(None);
            };
            if again.conversation_id != context.conversation_id || again.bot_id != context.bot_id {
                return Ok(None);
            }
        }
        Ok(Some(context))
    }
    async fn uncapped(&mut self) -> bool {
        super::abilities::uncapped(&mut self.io, super::abilities::APPROVALS_UNCAPPED).await
    }
    async fn runner(&mut self, bot: &str) -> Result<Option<serde_json::Value>> {
        let Ok(id) = Self::id16(bot) else {
            return Ok(None);
        };
        // This owner's personal bot, its key held here, its session open as
        // that bot for this owner, and admitted by this profile.
        let Some(seat) = self
            .bots
            .iter()
            .find(|s| s.client.bot() == id && s.client.owner() == self.io.owner())
        else {
            return Ok(None);
        };
        let Some((_, mousse)) = self.admitted.iter().find(|(b, _)| b == bot) else {
            return Ok(None);
        };
        let key = hex::encode(Sha256::digest(seat.key.public_key().as_bytes()));
        Ok(Some(serde_json::json!({
            "botId": bot, "mousseBotId": mousse, "keyHash": key,
            "runnerDeviceId": hex::encode(self.io.client.device_id()),
        })))
    }
    async fn prepare(&mut self, d: &super::approvals::Delivery) -> Result<Vec<u8>> {
        let c = &d.context;
        if c.group_id != self.io.handle || c.owner_id != self.owner_hex {
            return Err(CHECK);
        }
        // Files are not carried by `approval.publish` yet.
        if !d.files.is_empty() {
            return Err(Failure("limit"));
        }
        let conversation = Self::id16(c.conversation_id.as_deref().ok_or(CHECK)?)?;
        let bot = Self::id16(&c.bot_id)?;
        let id = Self::id16(&d.id)?;
        let consent: Hash = check(hex::decode(&d.digest))?
            .try_into()
            .map_err(|_| CHECK)?;
        let mut readers = c
            .audience
            .readers
            .iter()
            .map(|r| Self::id16(&r.member_id))
            .collect::<Result<Vec<Id>>>()?;
        readers.sort_unstable();
        readers.dedup();
        // The newest epoch this device can open: the readers the owner saw
        // must be that epoch's, or the server answers stale.
        let io = &mut self.io;
        let keys = check(io.client.private_epoch_keys(conversation, &io.seal).await)?;
        let (epoch, key) = keys.iter().next_back().ok_or(CHECK)?;
        let seat = self
            .bots
            .iter()
            .find(|s| s.client.bot() == bot && s.client.owner() == self.io.owner())
            .ok_or(CHECK)?;
        // Words past one message are `limit`: the card closes at too long.
        let signed = spaces_client::owner::approval_message(
            &seat.key,
            self.io.group(),
            self.io.owner(),
            key,
            conversation,
            *epoch,
            id,
            d.issued,
            &d.text,
        )
        .map_err(|e| match e {
            spaces_client::Error::Limit => Failure("limit"),
            _ => CHECK,
        })?;
        let p = Publication {
            id,
            owner: self.io.owner(),
            bot,
            conversation,
            epoch: *epoch,
            readers,
            signed,
            files: NO_FILES,
            consent,
            issued: d.issued,
            expires: d.expires,
            repeat: d.repeat.as_deref().map(repeat_of),
        };
        let raw = p.encode();
        // What goes out must read back exactly.
        if check(Publication::decode(&raw))? != p {
            return Err(CHECK);
        }
        Ok(raw)
    }
    async fn lookup(&mut self, id: &str) -> Result<super::approvals::Looked> {
        let id16 = Self::id16(id)?;
        let Some(sent) = check(self.io.client.approval_lookup(id16).await)? else {
            return Ok(super::approvals::Looked::Absent);
        };
        // Sent only with the authority's receipt for the exact publication,
        // which this owner's own record holds.
        let rows = self
            .io
            .load_rows(|r: &super::approvals::Record| r.context.request_id.clone())
            .await?;
        let raw = rows
            .iter()
            .filter_map(|r| r.pending.as_ref())
            .find(|p| p.id == id)
            .and_then(|p| p.publication.as_deref())
            .ok_or(CHECK)?;
        let p = check(Publication::decode(&check(hex::decode(raw))?))?;
        if p.id != id16 || !self.sent(&p, &sent.receipt) {
            return Err(CHECK);
        }
        Ok(super::approvals::Looked::Sent(hex::encode(id16)))
    }
    async fn publish(&mut self, raw: &[u8]) -> Result<super::approvals::Delivered> {
        let p = check(Publication::decode(raw))?;
        if p.owner != self.io.owner() {
            return Err(CHECK);
        }
        let seat = self
            .bots
            .iter_mut()
            .find(|s| s.client.bot() == p.bot)
            .ok_or(CHECK)?;
        match check(seat.client.approval_publish(&p).await)? {
            Published::Sent(s) if self.sent(&p, &s.receipt) => {
                Ok(super::approvals::Delivered::Sent(hex::encode(p.id)))
            }
            Published::Sent(_) | Published::Unconfirmed => Err(CHECK),
            Published::Stale => Ok(super::approvals::Delivered::Stale),
            Published::Expired => Err(Failure("expired")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::authority::{
        confirms,
        tests::{key, local},
        Authority,
    };
    use super::*;

    const G: Id = [1; 16];
    const OWNER: Id = [2; 16];

    fn publication() -> Publication {
        Publication {
            id: [3; 16],
            owner: OWNER,
            bot: [4; 16],
            conversation: [5; 16],
            epoch: 2,
            readers: vec![OWNER, [6; 16]],
            signed: vec![1],
            files: NO_FILES,
            consent: [7; 32],
            issued: 1,
            expires: 2,
            repeat: None,
        }
    }

    #[test]
    fn a_local_mode_yes_and_publication_count_with_the_writers_local_receipt() {
        let server = key(30);
        let local_mode = Authority::Local(server.public_key().fingerprint());
        let stream = named_stream(G, APPROVALS);
        let entry = entry_expect(G, OWNER, stream, &[8; 32], b"sealed");
        assert!(confirms(&local_mode, &local(&server, &entry, 0), &entry));
        let p = publication();
        let sent = publication_expect(G, &p);
        assert!(confirms(&local_mode, &local(&server, &sent, 2), &sent));
        // A receipt for another entry's bytes, or the previous epoch: no.
        let other = entry_expect(G, OWNER, stream, &[8; 32], b"other");
        assert!(!confirms(&local_mode, &local(&server, &entry, 0), &other));
        assert!(!confirms(&local_mode, &local(&server, &sent, 1), &sent));
        // The same local receipt in a Group that names keepers: no.
        let keeper_mode = Authority::Keeper(key(31).public_key());
        assert!(!confirms(&keeper_mode, &local(&server, &entry, 0), &entry));
        // Signed by a key that is not the genesis writer: no.
        assert!(!confirms(&local_mode, &local(&key(32), &sent, 2), &sent));
    }
}
