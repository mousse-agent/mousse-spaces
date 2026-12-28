//! The owner stream (permissions plan, stages 6–9): one member's own record
//! of approvals, agreements, requests and receipts, kept by the server for
//! that member's devices only.
//!
//! The server stores opaque entries: each one is a [`SealedEntry`], a
//! spaces-seal `KeyRecord` with `readers = [owner]` sealed to the owner's own
//! devices, and the content encrypted under it. The server orders entries in
//! a hash chain per (owner, stream) and appends only after the predecessor the
//! writer saw (compare-and-swap). An intent digest names what an entry means:
//! the same intent again answers with the first result; other content under
//! the same intent conflicts.
//!
//! An entry that gives an approval effect is stored only after the keeper
//! confirmed it ([`KeeperReceipt`]). Other entries are stored, not confirmed.
//!
//! Sealing convention (client side; the server never checks it): a fresh
//! `ConversationKey` per entry, `seal(key, group, stream, 1, &[owner], &[],
//! owner_devices, device)`, then `encrypt(key, group, stream, entry_id(..),
//! 1, plain)`. The position is not in the AAD, so after `stale` the same
//! sealed bytes can be appended again under the same intent.
//!
//! Frames, only when the server echoes [`FEATURE_OWNER_STREAM`]:
//! `owner.load` ([`Load`] → [`Page`]), `owner.append` ([`Append`] →
//! [`Appended`]), `owner.current` ([`Current`] → [`Head`]), `owner.lookup`
//! ([`Lookup`] → [`Found`]). Anyone but the owner gets `access_denied`,
//! whether or not the stream exists.
use super::{bytes, count, ensure, flag, pack, Fields, Hash, Invalid, Result, Value};
use crate::Id;
use sha2::{Digest, Sha256};
use Value::*;

pub const FEATURE_OWNER_STREAM: &str = "owner-stream-v0";
/// Bytes of one sealed entry (key record and ciphertext).
pub const ENTRY: usize = 32 * 1024;
/// Entries in one stream. Approvals and agreements of one request are few.
pub const MAX_ENTRIES: u64 = 4096;
/// Entries in one `owner.load` page, and their sealed bytes together.
pub const PAGE: usize = 64;
pub const PAGE_BYTES: usize = 192 * 1024;
/// The head of an empty stream.
pub const GENESIS: Hash = [0; 32];
/// Keeper receipt readers. An owner-journal receipt names the owner alone;
/// a release of a private reply or an approval publication names every
/// reader of its epoch, so a receipt carries up to a publication's readers.
pub const MAX_RECEIPT_READERS: usize = super::approvals::MAX_READERS;

/// SHA-256 over a domain tag and length-prefixed parts.
fn digest(domain: &[u8], parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    h.update((domain.len() as u64).to_be_bytes());
    h.update(domain);
    for part in parts {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

fn short(hash: Hash) -> Id {
    let mut id = [0; 16];
    id.copy_from_slice(&hash[..16]);
    id
}

/// The stream of one request (approvals and agreements about it).
pub fn request_stream(group: Id, request: Id) -> Id {
    short(digest(
        b"mousse owner stream request v1",
        &[&group, &request],
    ))
}

/// A named stream, such as the owner's receipts.
pub fn named_stream(group: Id, name: &str) -> Id {
    short(digest(
        b"mousse owner stream named v1",
        &[&group, name.as_bytes()],
    ))
}

/// The ID an entry has everywhere: the keeper's message ID and the seal's
/// message ID. It depends only on what the entry means, not on its position.
pub fn entry_id(group: Id, owner: Id, stream: Id, intent: &Hash) -> Id {
    short(digest(
        b"mousse owner stream entry id v1",
        &[&group, &owner, &stream, intent],
    ))
}

/// What the keeper confirms: the exact sealed bytes under one intent,
/// independent of the position, so a confirmation survives `stale`.
pub fn commit_content(
    group: Id,
    owner: Id,
    stream: Id,
    intent: &Hash,
    sealed: &[u8],
    effect: bool,
) -> Hash {
    digest(
        b"mousse owner stream content v1",
        &[&group, &owner, &stream, intent, sealed, &[u8::from(effect)]],
    )
}

/// The chain link of the entry at `seq` after `prev`.
#[allow(clippy::too_many_arguments)]
pub fn entry_hash(
    group: Id,
    owner: Id,
    stream: Id,
    seq: u64,
    prev: &Hash,
    intent: &Hash,
    sealed: &[u8],
    effect: bool,
) -> Hash {
    let content = commit_content(group, owner, stream, intent, sealed, effect);
    digest(
        b"mousse owner stream link v1",
        &[&group, &owner, &stream, &seq.to_be_bytes(), prev, &content],
    )
}

/// Check a page against the head a device already holds: positions follow
/// on, each entry links to the one before, and the page ends at its head.
/// Returns the new head. It proves order within what the server showed, not
/// that the server showed everything: that takes keeper confirmation.
pub fn verify_page(
    group: Id,
    owner: Id,
    stream: Id,
    (mut seq, mut head): (u64, Hash),
    page: &Page,
) -> Result<(u64, Hash)> {
    for e in &page.entries {
        ensure(e.seq == seq + 1 && e.prev == head)?;
        let link = entry_hash(
            group, owner, stream, e.seq, &e.prev, &e.intent, &e.sealed, e.effect,
        );
        ensure(link == e.hash)?;
        ensure(e.effect == e.receipt.is_some())?;
        seq = e.seq;
        head = e.hash;
    }
    if !page.more {
        ensure(seq == page.seq && head == page.head)?;
    }
    Ok((seq, head))
}

fn sealed(f: &mut Fields, n: u64) -> Result<Vec<u8>> {
    let b = f.bytes(n)?;
    ensure(!b.is_empty() && b.len() <= ENTRY)?;
    Ok(b)
}

fn optional_bytes(f: &mut Fields, n: u64) -> Result<Option<Vec<u8>>> {
    match f.optional(n) {
        None => Ok(None),
        Some(Bytes(b)) => Ok(Some(b)),
        Some(_) => Err(Invalid),
    }
}

/// What the server stores: the key record and the ciphertext, both opaque to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedEntry {
    /// spaces-seal `KeyRecord::encode`, readers = [owner].
    pub record: Vec<u8>,
    /// spaces-seal `encrypt` output.
    pub ciphertext: Vec<u8>,
}

impl SealedEntry {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, bytes(&self.record)), (2, bytes(&self.ciphertext))])
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        ensure(raw.len() <= ENTRY)?;
        let mut f = Fields::decode(raw)?;
        let entry = Self {
            record: f.bytes(1)?,
            ciphertext: f.bytes(2)?,
        };
        f.finish()?;
        Ok(entry)
    }
}

/// `owner.load`: entries after `after`, oldest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Load {
    pub owner: Id,
    pub stream: Id,
    pub after: u64,
}

impl Load {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            (1, bytes(&self.owner)),
            (2, bytes(&self.stream)),
            (3, Uint(self.after)),
        ])
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let load = Self {
            owner: f.fixed(1)?,
            stream: f.fixed(2)?,
            after: count(&mut f, 3)?,
        };
        f.finish()?;
        Ok(load)
    }
}

/// `owner.append`: add `sealed` after `expected`, the head the writer saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Append {
    pub owner: Id,
    pub stream: Id,
    pub expected: Hash,
    pub intent: Hash,
    /// [`SealedEntry::encode`].
    pub sealed: Vec<u8>,
    /// It gives an approval effect: stored only once the keeper confirmed it.
    pub effect: bool,
}

impl Append {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            (1, bytes(&self.owner)),
            (2, bytes(&self.stream)),
            (3, bytes(&self.expected)),
            (4, bytes(&self.intent)),
            (5, bytes(&self.sealed)),
            (6, Uint(u64::from(self.effect))),
        ])
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let append = Self {
            owner: f.fixed(1)?,
            stream: f.fixed(2)?,
            expected: f.fixed(3)?,
            intent: f.fixed(4)?,
            sealed: sealed(&mut f, 5)?,
            effect: flag(&mut f, 6)?,
        };
        f.finish()?;
        Ok(append)
    }
}

/// `owner.current`: the head of one stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Current {
    pub owner: Id,
    pub stream: Id,
}

impl Current {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, bytes(&self.owner)), (2, bytes(&self.stream))])
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let current = Self {
            owner: f.fixed(1)?,
            stream: f.fixed(2)?,
        };
        f.finish()?;
        Ok(current)
    }
}

/// `owner.lookup`: the entry recorded under an intent, after a lost answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lookup {
    pub owner: Id,
    pub intent: Hash,
}

impl Lookup {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, bytes(&self.owner)), (2, bytes(&self.intent))])
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let lookup = Self {
            owner: f.fixed(1)?,
            intent: f.fixed(2)?,
        };
        f.finish()?;
        Ok(lookup)
    }
}

/// The head of a stream: `seq` entries, the last one's hash ([`GENESIS`] if none).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub seq: u64,
    pub head: Hash,
}

impl Head {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, Uint(self.seq)), (2, bytes(&self.head))])
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let head = Self {
            seq: count(&mut f, 1)?,
            head: f.fixed(2)?,
        };
        f.finish()?;
        Ok(head)
    }
}

/// One stored entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub seq: u64,
    pub prev: Hash,
    pub intent: Hash,
    pub sealed: Vec<u8>,
    pub hash: Hash,
    pub effect: bool,
    /// [`KeeperReceipt::encode`], exactly when `effect`.
    pub receipt: Option<Vec<u8>>,
}

impl Entry {
    fn value(&self) -> Value {
        let mut fields = vec![
            (1, Uint(self.seq)),
            (2, bytes(&self.prev)),
            (3, bytes(&self.intent)),
            (4, bytes(&self.sealed)),
            (5, bytes(&self.hash)),
            (6, Uint(u64::from(self.effect))),
        ];
        if let Some(r) = &self.receipt {
            fields.push((7, bytes(r)));
        }
        Map(fields)
    }
    fn from_value(v: Value) -> Result<Self> {
        let mut f = Fields::from_value(v)?;
        let entry = Self {
            seq: count(&mut f, 1)?,
            prev: f.fixed(2)?,
            intent: f.fixed(3)?,
            sealed: sealed(&mut f, 4)?,
            hash: f.fixed(5)?,
            effect: flag(&mut f, 6)?,
            receipt: optional_bytes(&mut f, 7)?,
        };
        f.finish()?;
        ensure(entry.seq > 0 && entry.effect == entry.receipt.is_some())?;
        Ok(entry)
    }
}

/// A page of `owner.load`, with the stream's head when it was read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    pub seq: u64,
    pub head: Hash,
    pub entries: Vec<Entry>,
    /// More entries follow the last one here.
    pub more: bool,
}

impl Page {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            (1, Uint(self.seq)),
            (2, bytes(&self.head)),
            (3, Array(self.entries.iter().map(Entry::value).collect())),
            (4, Uint(u64::from(self.more))),
        ])
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let seq = count(&mut f, 1)?;
        let head = f.fixed(2)?;
        let items = f.array(3)?;
        ensure(items.len() <= PAGE)?;
        let entries = items
            .into_iter()
            .map(Entry::from_value)
            .collect::<Result<Vec<_>>>()?;
        let more = flag(&mut f, 4)?;
        f.finish()?;
        ensure(entries.windows(2).all(|w| w[1].seq == w[0].seq + 1))?;
        ensure(entries.last().is_none_or(|e| e.seq <= seq))?;
        Ok(Self {
            seq,
            head,
            entries,
            more,
        })
    }
}

/// What `owner.append` did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Appended {
    /// Stored at `seq` with link `hash`. `replay`: this intent was stored
    /// before and this is that first result, wherever the head is now.
    Recorded {
        seq: u64,
        hash: Hash,
        receipt: Option<Vec<u8>>,
        replay: bool,
    },
    /// The head moved on: nothing stored. Load from `seq`, decide again.
    Stale { seq: u64, head: Hash },
    /// It gives an approval effect and the keeper did not confirm it:
    /// nothing stored. Try again later with the same bytes.
    Unconfirmed,
}

impl Appended {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Recorded {
                seq,
                hash,
                receipt,
                replay,
            } => {
                let mut fields = vec![
                    (1, Uint(0)),
                    (2, Uint(*seq)),
                    (3, bytes(hash)),
                    (5, Uint(u64::from(*replay))),
                ];
                if let Some(r) = receipt {
                    fields.push((4, bytes(r)));
                }
                pack(fields)
            }
            Self::Stale { seq, head } => {
                pack(vec![(1, Uint(1)), (2, Uint(*seq)), (3, bytes(head))])
            }
            Self::Unconfirmed => pack(vec![(1, Uint(2))]),
        }
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let out = match f.uint(1)? {
            0 => Self::Recorded {
                seq: count(&mut f, 2)?,
                hash: f.fixed(3)?,
                receipt: optional_bytes(&mut f, 4)?,
                replay: flag(&mut f, 5)?,
            },
            1 => Self::Stale {
                seq: count(&mut f, 2)?,
                head: f.fixed(3)?,
            },
            2 => Self::Unconfirmed,
            _ => return Err(Invalid),
        };
        f.finish()?;
        Ok(out)
    }
}

/// What `owner.lookup` found: the entry under that intent, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub stream: Id,
    pub seq: u64,
    pub hash: Hash,
    pub effect: bool,
    pub receipt: Option<Vec<u8>>,
}

impl Found {
    pub fn encode(found: &Option<Self>) -> Vec<u8> {
        let Some(found) = found else {
            return pack(vec![(1, Uint(0))]);
        };
        let mut fields = vec![
            (1, Uint(1)),
            (2, bytes(&found.stream)),
            (3, Uint(found.seq)),
            (4, bytes(&found.hash)),
            (5, Uint(u64::from(found.effect))),
        ];
        if let Some(r) = &found.receipt {
            fields.push((6, bytes(r)));
        }
        pack(fields)
    }
    pub fn decode(raw: &[u8]) -> Result<Option<Self>> {
        let mut f = Fields::decode(raw)?;
        if !flag(&mut f, 1)? {
            f.finish()?;
            return Ok(None);
        }
        let found = Self {
            stream: f.fixed(2)?,
            seq: count(&mut f, 3)?,
            hash: f.fixed(4)?,
            effect: flag(&mut f, 5)?,
            receipt: optional_bytes(&mut f, 6)?,
        };
        f.finish()?;
        ensure(found.effect == found.receipt.is_some())?;
        Ok(Some(found))
    }
}

/// A groups-log `SendReceipt` as carried here, field for field, so a device
/// can rebuild it and check the keeper's signature with `SendReceipt::verify`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeeperReceipt {
    pub group: Id,
    /// [`entry_id`].
    pub message: Id,
    /// [`commit_content`].
    pub content: Hash,
    /// The owner's membership in the keeper's log.
    pub readers: Vec<Id>,
    pub head: Hash,
    pub generation: u64,
    pub position: u64,
    /// 64 raw bytes.
    pub signature: Vec<u8>,
}

impl KeeperReceipt {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            (1, bytes(&self.group)),
            (2, bytes(&self.message)),
            (3, bytes(&self.content)),
            (4, Array(self.readers.iter().map(|r| bytes(r)).collect())),
            (5, bytes(&self.head)),
            (6, Uint(self.generation)),
            (7, Uint(self.position)),
            (8, bytes(&self.signature)),
        ])
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let group = f.fixed(1)?;
        let message = f.fixed(2)?;
        let content = f.fixed(3)?;
        let items = f.array(4)?;
        ensure(!items.is_empty() && items.len() <= MAX_RECEIPT_READERS)?;
        let mut readers: Vec<Id> = Vec::with_capacity(items.len());
        for item in items {
            let Bytes(raw) = item else {
                return Err(Invalid);
            };
            let id: Id = raw.try_into().map_err(|_| Invalid)?;
            ensure(readers.last().is_none_or(|last| *last < id))?;
            readers.push(id);
        }
        let receipt = Self {
            group,
            message,
            content,
            readers,
            head: f.fixed(5)?,
            generation: count(&mut f, 6)?,
            position: count(&mut f, 7)?,
            signature: f.bytes(8)?,
        };
        f.finish()?;
        ensure(receipt.signature.len() == 64)?;
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(seq: u64, prev: Hash, effect: bool) -> Entry {
        let (g, o, s, i) = ([1; 16], [2; 16], [3; 16], [seq as u8; 32]);
        let sealed = vec![9; 10];
        Entry {
            seq,
            prev,
            intent: i,
            hash: entry_hash(g, o, s, seq, &prev, &i, &sealed, effect),
            sealed,
            effect,
            receipt: effect.then(|| vec![7]),
        }
    }

    #[test]
    fn frames_read_back_and_pages_check_their_chain() {
        let a = Append {
            owner: [2; 16],
            stream: request_stream([1; 16], [5; 16]),
            expected: GENESIS,
            intent: [4; 32],
            sealed: SealedEntry {
                record: vec![1],
                ciphertext: vec![2],
            }
            .encode(),
            effect: true,
        };
        assert_eq!(Append::decode(&a.encode()).unwrap(), a);
        let first = entry(1, GENESIS, false);
        let second = entry(2, first.hash, true);
        let page = Page {
            seq: 2,
            head: second.hash,
            entries: vec![first.clone(), second.clone()],
            more: false,
        };
        let back = Page::decode(&page.encode()).unwrap();
        assert_eq!(back, page);
        let s = ([1; 16], [2; 16], [3; 16]);
        assert_eq!(
            verify_page(s.0, s.1, s.2, (0, GENESIS), &page).unwrap(),
            (2, second.hash)
        );
        // A reordered or cut chain is refused.
        let mut swapped = page.clone();
        swapped.entries[1].prev = GENESIS;
        assert!(verify_page(s.0, s.1, s.2, (0, GENESIS), &swapped).is_err());
        let mut short = page.clone();
        short.entries.pop();
        assert!(verify_page(s.0, s.1, s.2, (0, GENESIS), &short).is_err());
        for out in [
            Appended::Recorded {
                seq: 3,
                hash: [6; 32],
                receipt: Some(vec![1]),
                replay: true,
            },
            Appended::Stale {
                seq: 2,
                head: [5; 32],
            },
            Appended::Unconfirmed,
        ] {
            assert_eq!(Appended::decode(&out.encode()).unwrap(), out);
        }
        assert_eq!(Found::decode(&Found::encode(&None)).unwrap(), None);
        // An effect without a receipt is not a valid entry.
        let mut bare = second;
        bare.receipt = None;
        assert!(Entry::from_value(bare.value()).is_err());
        // Streams of different Groups or requests differ.
        assert_ne!(
            request_stream([1; 16], [5; 16]),
            request_stream([2; 16], [5; 16])
        );
        assert_ne!(
            request_stream([1; 16], [5; 16]),
            named_stream([1; 16], "receipts")
        );
    }
}
