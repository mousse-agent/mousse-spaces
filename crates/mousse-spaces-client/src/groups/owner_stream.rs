//! The owner stream on this device (permissions plan, stages 6–9): one
//! adapter for every engine that keeps records there (`requests`,
//! `approvals`). Draft, not activated.
//!
//! Reading: every page is checked to follow on from the empty head
//! (`Client::owner_entries`). Each entry's key record must be signed by one
//! of this member's own enrolled seal keys (each bound to this member by
//! its device's enrollment proof), name this Group, this stream, epoch 1
//! and this member as the only reader, and open with this device's seal
//! key. An effect entry counts only when its keeper receipt verifies
//! against the keeper key the caller got from verified state, for exactly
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
use super::requests::{Actor, Appended as Outcome, OwnerStreams};
use crate::{Failure, Result};
use groups_log::keeper::{SendIntent, SendReceipt};
use mousse_net_core::identity::{PublicKey, RawSignature, SoftwareKey};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spaces_client::Client;
use spaces_core::{
    wire::{
        owner::{
            commit_content, entry_hash, entry_id, named_stream, Append, Appended, Entry,
            KeeperReceipt, SealedEntry, ENTRY,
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
    /// The Group's keeper key, from verified state. `None`: no effect
    /// entry counts and none is written.
    keeper: Option<PublicKey>,
    authors: Option<Vec<PublicKey>>,
    sealed: HashMap<Hash, Vec<u8>>,
    heads: HashMap<Id, Hash>,
    changed: bool,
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
        keeper: Option<PublicKey>,
    ) -> Self {
        Self {
            client,
            handle,
            seal,
            place,
            keeper,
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

    /// The keeper's receipt, for exactly this entry.
    fn confirmed(&self, stream: Id, intent: &Hash, sealed: &[u8], receipt: &[u8]) -> bool {
        let Some(keeper) = &self.keeper else {
            return false;
        };
        let (group, owner) = (self.group(), self.owner());
        let Ok(r) = KeeperReceipt::decode(receipt) else {
            return false;
        };
        let Ok(signature) = RawSignature::from_slice(&r.signature) else {
            return false;
        };
        if r.group != group
            || r.message != entry_id(group, owner, stream, intent)
            || r.content != commit_content(group, owner, stream, intent, sealed, true)
            || r.readers != [owner]
        {
            return false;
        }
        SendReceipt {
            intent: SendIntent {
                group: r.group,
                message: r.message,
                content: r.content,
                readers: r.readers,
                head: r.head,
                generation: r.generation,
            },
            position: r.position,
            signature,
        }
        .verify(keeper)
        .is_ok()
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
        let (head, entries) = check(self.client.owner_entries(stream).await)?;
        let authors = self.authors().await?;
        let mut out = Vec::with_capacity(entries.len());
        for e in &entries {
            if let Some(plain) = self.open(stream, e, &authors)? {
                out.push(plain);
            }
        }
        self.heads.insert(stream, head.head);
        Ok((head.head, out))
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
        if effect && self.keeper.is_none() {
            return Outcome::Unconfirmed;
        }
        let stream = named_stream(self.group(), name);
        let Ok(sealed) = self.seal(stream, intent, plain).await else {
            return Outcome::Unknown;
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
        let intent: Hash = {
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
        };
        match self
            .write(APPROVALS, &expected, &intent, &plain, allows.is_some())
            .await
        {
            Outcome::Recorded => Ok(true),
            Outcome::Stale => Ok(false),
            Outcome::Conflict => Err(Failure("id_conflict")),
            Outcome::Unconfirmed | Outcome::Unknown => Err(CHECK),
        }
    }
}
