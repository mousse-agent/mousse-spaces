//! Private conversations (stage 4 draft), for servers that echo
//! [`super::FEATURE_PRIVATE`].
//!
//! The server never sees plaintext: `first` and `signed` are signed messages
//! whose text is ciphertext, and `record` is an encoded key record. Both are
//! opaque here.
//!
//! Requests have `encode` (client) and `decode(body)` (server); replies have
//! `encode` (server) and `decode(Fields)` (client). Every one refuses unknown
//! fields.
use super::{
    count, ensure, key, optional_id, pack, public, read_ids, sorted_ids, text, Fields, Invalid,
    Purpose, Result, SpaceSigner, Value,
};
use crate::rights::MAX_NAMED;
use crate::{Id, PublicKey};
use sha2::{Digest, Sha256};
use Value::*;

/// People or bots named in one conversation.
pub const MAX_PEOPLE: usize = MAX_NAMED;
/// Device keys in one `private.devices` reply.
pub const MAX_DEVICES: usize = 16 * MAX_PEOPLE;
/// The most device keys one `private.devices` page asks for.
pub const DEVICE_PAGE: u64 = 1024;
/// The most epochs one `private.keys` page looks at.
pub const KEY_PAGE: u64 = 256;

fn id(i: &Id) -> Value {
    Bytes(i.to_vec())
}

fn blob(f: &mut Fields, n: u64) -> Result<Vec<u8>> {
    let b = f.bytes(n)?;
    ensure(!b.is_empty())?;
    Ok(b)
}

fn optional_blob(f: &mut Fields, n: u64) -> Result<Option<Vec<u8>>> {
    match f.optional(n) {
        None => Ok(None),
        Some(Bytes(b)) if !b.is_empty() => Ok(Some(b)),
        Some(_) => Err(Invalid),
    }
}

fn items(f: &mut Fields, n: u64) -> Result<Vec<Fields>> {
    f.array(n)?
        .into_iter()
        .map(|v| Fields::from_value(v).map_err(|_| Invalid))
        .collect()
}

fn positive(f: &mut Fields, n: u64) -> Result<u64> {
    let v = count(f, n)?;
    ensure(v >= 1)?;
    Ok(v)
}

/// `private.list`: 1 channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List {
    pub channel: Id,
}

impl List {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, id(&self.channel))])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let channel = f.fixed(1)?;
        f.finish()?;
        Ok(Self { channel })
    }
}

/// `private.start`: 1 id, 2 channel, 3 under (absent when started from the
/// message box, with no parent), 4 with (sorted), 5 bots (sorted), 6 first
/// (signed message), 7 record (key record), 8 epoch of that record, and 9
/// that epoch's abilities record ([`sign_epoch`]) for a capable epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Start {
    pub id: Id,
    pub channel: Id,
    pub under: Option<Id>,
    pub with: Vec<Id>,
    pub bots: Vec<Id>,
    pub first: Vec<u8>,
    pub epoch: u64,
    pub record: Vec<u8>,
    pub abilities: Option<Vec<u8>>,
}

impl Start {
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = vec![
            (1, id(&self.id)),
            (2, id(&self.channel)),
            (4, sorted_ids(&self.with)),
            (5, sorted_ids(&self.bots)),
            (6, Bytes(self.first.clone())),
            (7, Bytes(self.record.clone())),
            (8, Uint(self.epoch)),
        ];
        if let Some(under) = &self.under {
            fields.push((3, id(under)));
        }
        if let Some(abilities) = &self.abilities {
            fields.push((9, Bytes(abilities.clone())));
        }
        pack(fields)
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let s = Self {
            id: f.fixed(1)?,
            channel: f.fixed(2)?,
            under: optional_id(&mut f, 3)?,
            with: read_ids(&mut f, 4, MAX_PEOPLE)?,
            bots: read_ids(&mut f, 5, MAX_PEOPLE)?,
            first: blob(&mut f, 6)?,
            record: blob(&mut f, 7)?,
            epoch: positive(&mut f, 8)?,
            abilities: optional_blob(&mut f, 9)?,
        };
        f.finish()?;
        Ok(s)
    }
}

/// `private.send`: 1 id, 2 epoch, 3 signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Send {
    pub id: Id,
    pub epoch: u64,
    pub signed: Vec<u8>,
}

impl Send {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            (1, id(&self.id)),
            (2, Uint(self.epoch)),
            (3, Bytes(self.signed.clone())),
        ])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let s = Self {
            id: f.fixed(1)?,
            epoch: positive(&mut f, 2)?,
            signed: blob(&mut f, 3)?,
        };
        f.finish()?;
        Ok(s)
    }
}

/// `private.open`: 1 id, 2 after (0 for the start).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Open {
    pub id: Id,
    pub after: u64,
}

impl Open {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, id(&self.id)), (2, Uint(self.after))])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let s = Self {
            id: f.fixed(1)?,
            after: count(&mut f, 2)?,
        };
        f.finish()?;
        Ok(s)
    }
}

fn change(id: &Id, member: &Id) -> Vec<u8> {
    pack(vec![(1, self::id(id)), (2, self::id(member))])
}

fn read_change(body: &[u8]) -> Result<(Id, Id)> {
    let mut f = Fields::decode(body)?;
    let c = (f.fixed(1)?, f.fixed(2)?);
    f.finish()?;
    Ok(c)
}

/// `private.add`: 1 id, 2 member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Add {
    pub id: Id,
    pub member: Id,
}

impl Add {
    pub fn encode(&self) -> Vec<u8> {
        change(&self.id, &self.member)
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let (id, member) = read_change(body)?;
        Ok(Self { id, member })
    }
}

/// `private.remove`: 1 id, 2 member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Remove {
    pub id: Id,
    pub member: Id,
}

impl Remove {
    pub fn encode(&self) -> Vec<u8> {
        change(&self.id, &self.member)
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let (id, member) = read_change(body)?;
        Ok(Self { id, member })
    }
}

/// `private.rekey`: 1 id, 2 epoch, 3 record, and 4 that epoch's abilities
/// record ([`sign_epoch`]) for a capable epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rekey {
    pub id: Id,
    pub epoch: u64,
    pub record: Vec<u8>,
    pub abilities: Option<Vec<u8>>,
}

impl Rekey {
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = vec![
            (1, id(&self.id)),
            (2, Uint(self.epoch)),
            (3, Bytes(self.record.clone())),
        ];
        if let Some(abilities) = &self.abilities {
            fields.push((4, Bytes(abilities.clone())));
        }
        pack(fields)
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let s = Self {
            id: f.fixed(1)?,
            epoch: positive(&mut f, 2)?,
            record: blob(&mut f, 3)?,
            abilities: optional_blob(&mut f, 4)?,
        };
        f.finish()?;
        Ok(s)
    }
}

/// `private.devices`: 1 place (a channel, or a conversation the caller
/// reads), 2 members (sorted; bots resolve to their owner's devices).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Devices {
    pub members: Vec<Id>,
    pub place: Id,
}

impl Devices {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, id(&self.place)), (2, sorted_ids(&self.members))])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let s = Self {
            place: f.fixed(1)?,
            members: read_ids(&mut f, 2, MAX_PEOPLE)?,
        };
        ensure(!s.members.is_empty())?;
        f.finish()?;
        Ok(s)
    }
}

/// A device's place in `private.devices` order: its member, then its key.
pub type DeviceCursor = (Id, PublicKey);

/// What a `private.devices` request asks for beyond [`Devices`]: `None` for
/// the whole list, else the cursor (absent for the first page) and limit.
pub type DevicesPaging = Option<(Option<DeviceCursor>, u64)>;

/// One page of `private.devices`, from a client whose server echoed
/// [`super::FEATURE_PRIVATE_PAGES`]: the devices of [`Devices`] past `after`,
/// at most `limit`, 3 after member, 4 after device, 5 limit. The reply is a
/// [`DeviceKeys`] page ([`DeviceKeys::decode_page`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevicesPage {
    pub request: Devices,
    pub after: Option<DeviceCursor>,
    pub limit: u64,
}

impl DevicesPage {
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = vec![
            (1, id(&self.request.place)),
            (2, sorted_ids(&self.request.members)),
            (5, Uint(self.limit)),
        ];
        if let Some((member, device)) = self.after {
            fields.push((3, id(&member)));
            fields.push((4, key(device)));
        }
        pack(fields)
    }

    /// The request, and the cursor and limit when it asks for a page; an
    /// older client asks for the whole list ([`Devices`]).
    pub fn parse(body: &[u8]) -> Result<(Devices, DevicesPaging)> {
        let mut f = Fields::decode(body)?;
        let request = Devices {
            place: f.fixed(1)?,
            members: read_ids(&mut f, 2, MAX_PEOPLE)?,
        };
        ensure(!request.members.is_empty())?;
        let member = optional_id(&mut f, 3)?;
        let device = match f.optional(4) {
            None => None,
            Some(Bytes(raw)) => Some(PublicKey::from_sec1(&raw).map_err(|_| Invalid)?),
            Some(_) => return Err(Invalid),
        };
        let page = match (member, device, f.optional(5)) {
            (None, None, None) => None,
            (member, device, Some(Uint(limit))) => {
                ensure(member.is_some() == device.is_some())?;
                ensure((1..=DEVICE_PAGE).contains(&limit))?;
                Some((member.zip(device), limit))
            }
            _ => return Err(Invalid),
        };
        f.finish()?;
        Ok((request, page))
    }
}

/// Who wrote a reply: 1 member, 2 bot (absent for a person).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Replier {
    pub member: Id,
    pub bot: Option<Id>,
}

/// One conversation as one reader sees it: 1 id, 2 channel, 3 under
/// (optional), 4 count, 5 repliers, 6 reads from, 7 readers (sorted), 8 bots
/// (sorted), 9 epoch, 10 starter, 11 head, 12 floor, 13 unread, 14 last
/// (optional), 15 audience version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conversation {
    pub id: Id,
    pub channel: Id,
    /// The channel message it is under; `None` when started from the message box.
    pub under: Option<Id>,
    pub starter: Id,
    /// The newest reply's sequence.
    pub head: u64,
    /// Replies before this sequence were removed by retention.
    pub floor: u64,
    /// Replies this reader can read.
    pub count: u64,
    pub unread: u64,
    /// The last message this reader can see.
    pub last: Option<Id>,
    /// Authors of those replies, in the order of their first one, without repeats.
    pub repliers: Vec<Replier>,
    pub reads_from: u64,
    pub readers: Vec<Id>,
    pub bots: Vec<Id>,
    /// The current key epoch; a send names it.
    pub epoch: u64,
    pub audience_version: u64,
}

impl Conversation {
    fn value(&self) -> Value {
        let repliers = self
            .repliers
            .iter()
            .map(|r| {
                let mut m = vec![(1, id(&r.member))];
                if let Some(bot) = &r.bot {
                    m.push((2, id(bot)));
                }
                Map(m)
            })
            .collect();
        let mut m = vec![
            (1, id(&self.id)),
            (2, id(&self.channel)),
            (4, Uint(self.count)),
            (5, Array(repliers)),
            (6, Uint(self.reads_from)),
            (7, sorted_ids(&self.readers)),
            (8, sorted_ids(&self.bots)),
            (9, Uint(self.epoch)),
            (10, id(&self.starter)),
            (11, Uint(self.head)),
            (12, Uint(self.floor)),
            (13, Uint(self.unread)),
            (15, Uint(self.audience_version)),
        ];
        if let Some(under) = &self.under {
            m.push((3, id(under)));
        }
        if let Some(last) = &self.last {
            m.push((14, id(last)));
        }
        m.sort_unstable_by_key(|p| p.0);
        Map(m)
    }

    fn read(mut f: Fields) -> Result<Self> {
        let listed = items(&mut f, 5)?;
        ensure(listed.len() <= 2 * MAX_PEOPLE)?;
        let mut repliers: Vec<Replier> = Vec::with_capacity(listed.len());
        for mut r in listed {
            let replier = Replier {
                member: r.fixed(1)?,
                bot: optional_id(&mut r, 2)?,
            };
            r.finish()?;
            ensure(!repliers.contains(&replier))?;
            repliers.push(replier);
        }
        let c = Self {
            id: f.fixed(1)?,
            channel: f.fixed(2)?,
            under: optional_id(&mut f, 3)?,
            count: count(&mut f, 4)?,
            repliers,
            reads_from: positive(&mut f, 6)?,
            readers: read_ids(&mut f, 7, MAX_PEOPLE)?,
            bots: read_ids(&mut f, 8, MAX_PEOPLE)?,
            epoch: positive(&mut f, 9)?,
            starter: f.fixed(10)?,
            head: count(&mut f, 11)?,
            floor: count(&mut f, 12)?,
            unread: count(&mut f, 13)?,
            last: optional_id(&mut f, 14)?,
            audience_version: count(&mut f, 15)?,
        };
        ensure(c.count <= c.head && c.unread <= c.count)?;
        f.finish()?;
        Ok(c)
    }
}

/// The `private.list` reply: 1 conversations, ordered by ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listing {
    pub conversations: Vec<Conversation>,
}

impl Listing {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(
            1,
            Array(self.conversations.iter().map(Conversation::value).collect()),
        )])
    }

    pub fn decode(fields: Fields) -> Result<Self> {
        let mut f = fields;
        let mut conversations: Vec<Conversation> = Vec::new();
        for c in items(&mut f, 1)? {
            let c = Conversation::read(c)?;
            ensure(conversations.last().is_none_or(|last| last.id < c.id))?;
            conversations.push(c);
        }
        f.finish()?;
        Ok(Self { conversations })
    }
}

/// The `private.start` and `private.send` reply: 1 seq of the stored reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sent {
    pub seq: u64,
}

impl Sent {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, Uint(self.seq))])
    }

    pub fn decode(fields: Fields) -> Result<Self> {
        let mut f = fields;
        let seq = positive(&mut f, 1)?;
        f.finish()?;
        Ok(Self { seq })
    }
}

/// The `private.add`, `private.remove` and `private.rekey` reply: 1 the
/// current epoch, which needs a key record when it is new.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Changed {
    pub epoch: u64,
}

impl Changed {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, Uint(self.epoch))])
    }

    pub fn decode(fields: Fields) -> Result<Self> {
        let mut f = fields;
        let epoch = positive(&mut f, 1)?;
        f.finish()?;
        Ok(Self { epoch })
    }
}

/// A stored reply: 1 seq, 2 signed, 3 the epoch it was sealed under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub seq: u64,
    pub signed: Vec<u8>,
    pub epoch: u64,
}

/// The `private.open` reply: 1 entries (ascending seq), 2 records (the key
/// records this reader may use, oldest epoch first), 3 head, 4 floor, and
/// for a connection that declared [`SEALED_UNBOUNDED`], 5 the abilities
/// records of those epochs that have one (absent when none do).
/// Entries may be cut to fit one frame: while the last seq is below `head`,
/// ask again after it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    pub entries: Vec<Entry>,
    pub records: Vec<Vec<u8>>,
    pub head: u64,
    pub floor: u64,
    pub abilities: Vec<Vec<u8>>,
}

impl Opened {
    pub fn encode(&self) -> Vec<u8> {
        let entries = self
            .entries
            .iter()
            .map(|e| {
                Map(vec![
                    (1, Uint(e.seq)),
                    (2, Bytes(e.signed.clone())),
                    (3, Uint(e.epoch)),
                ])
            })
            .collect();
        let records = self.records.iter().map(|r| Bytes(r.clone())).collect();
        let mut fields = vec![
            (1, Array(entries)),
            (2, Array(records)),
            (3, Uint(self.head)),
            (4, Uint(self.floor)),
        ];
        if !self.abilities.is_empty() {
            let abilities = self.abilities.iter().map(|r| Bytes(r.clone())).collect();
            fields.push((5, Array(abilities)));
        }
        pack(fields)
    }

    pub fn decode(fields: Fields) -> Result<Self> {
        let mut f = fields;
        let mut entries: Vec<Entry> = Vec::new();
        for mut e in items(&mut f, 1)? {
            let entry = Entry {
                seq: positive(&mut e, 1)?,
                signed: blob(&mut e, 2)?,
                epoch: positive(&mut e, 3)?,
            };
            e.finish()?;
            ensure(entries.last().is_none_or(|last| last.seq < entry.seq))?;
            entries.push(entry);
        }
        let mut records = Vec::new();
        for r in f.array(2)? {
            let Bytes(r) = r else {
                return Err(Invalid);
            };
            ensure(!r.is_empty())?;
            records.push(r);
        }
        let head = count(&mut f, 3)?;
        let floor = count(&mut f, 4)?;
        ensure(entries.last().is_none_or(|last| last.seq <= head))?;
        let mut abilities = Vec::new();
        if let Some(listed) = f.optional(5) {
            let Array(listed) = listed else {
                return Err(Invalid);
            };
            for r in listed {
                let Bytes(r) = r else {
                    return Err(Invalid);
                };
                ensure(!r.is_empty())?;
                abilities.push(r);
            }
            ensure(!abilities.is_empty())?;
        }
        f.finish()?;
        Ok(Self {
            entries,
            records,
            head,
            floor,
            abilities,
        })
    }
}

/// Domain of the record that binds a seal key to a device.
pub const ENROLL_DOMAIN: &str = "mousse.spaces.private.enroll.v0";

/// The canonical record a device signs to enroll `seal` as its key for
/// private conversations: 1 domain, 2 group, 3 member, 4 device, 5 seal.
pub fn enrollment(group: Id, member: Id, device: PublicKey, seal: PublicKey) -> Vec<u8> {
    pack(vec![
        (1, text(ENROLL_DOMAIN)),
        (2, id(&group)),
        (3, id(&member)),
        (4, key(device)),
        (5, key(seal)),
    ])
}

/// The enrollment proof: the device's signed envelope over [`enrollment`].
pub fn sign_enrollment(
    signer: &(impl SpaceSigner + ?Sized),
    group: Id,
    member: Id,
    seal: PublicKey,
) -> Result<Vec<u8>> {
    let device = signer.public_key();
    let record = enrollment(group, member, device, seal);
    super::signer::envelope(signer, device, group, Purpose::Enroll, record)
}

/// Check `proof` is `device`'s signature binding `seal` in `group`, and
/// return the member it names. The caller checks that member.
pub fn enrolled_member(proof: &[u8], group: Id, device: PublicKey, seal: PublicKey) -> Result<Id> {
    let record = super::checked(proof, device)?;
    let mut f = Fields::decode(&record)?;
    ensure(f.text(1)? == ENROLL_DOMAIN)?;
    let member: Id = f.fixed(3)?;
    ensure(record == enrollment(group, member, device, seal))?;
    Ok(member)
}

/// `private.enroll`: 1 key (the seal key), 2 proof (from [`sign_enrollment`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enroll {
    pub key: PublicKey,
    pub proof: Vec<u8>,
}

impl Enroll {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, key(self.key)), (2, Bytes(self.proof.clone()))])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let s = Self {
            key: public(&mut f, 1)?,
            proof: blob(&mut f, 2)?,
        };
        f.finish()?;
        Ok(s)
    }
}

/// The `private.enroll` reply carries no fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Enrolled;

impl Enrolled {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![])
    }

    pub fn decode(fields: Fields) -> Result<Self> {
        fields.finish()?;
        Ok(Self)
    }
}

/// Domain of the record in which a device declares which sealed content it
/// reads (`docs/groups-wire-caps.md` 8.1).
pub const ABILITIES_DOMAIN: &str = "mousse.spaces.private.abilities.v1";
/// The device ability, and the `hello` feature, for sealed content past the
/// old count caps (S1). A server echoes it to a client that declares it: it
/// takes `private.abilities` and epoch abilities records there, and lists
/// device abilities on `private.devices`.
pub const SEALED_UNBOUNDED: &str = "sealed-unbounded-v1";
/// The device ability for sealed bodies larger than one frame (S2).
pub const SEALED_LONG: &str = "sealed-long-v1";

fn ability_name(s: &str) -> bool {
    let allowed = |b: u8| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-');
    !s.is_empty() && s.bytes().all(allowed)
}

/// Whether `names` are ability names (lowercase letters, digits, `.` and
/// `-`), sorted, without repeats. Names a reader does not know still count
/// as names: they never match what it needs.
pub fn ability_names(names: &[String]) -> bool {
    names.iter().all(|n| ability_name(n)) && names.windows(2).all(|w| w[0] < w[1])
}

fn names(f: &mut Fields, n: u64) -> Result<Vec<String>> {
    let out = f
        .array(n)?
        .into_iter()
        .map(|v| match v {
            Text(t) => Ok(t),
            _ => Err(Invalid),
        })
        .collect::<Result<Vec<_>>>()?;
    ensure(ability_names(&out))?;
    Ok(out)
}

/// The canonical record in which a device declares the sealed content it
/// reads: 1 domain, 2 group, 3 member, 4 device, 5 seal, 6 abilities
/// (sorted names), 7 counter. The counter rises with every declaration the
/// device signs, so an older one can never be replayed over a newer one.
pub fn abilities_record(
    group: Id,
    member: Id,
    device: PublicKey,
    seal: PublicKey,
    abilities: &[String],
    counter: u64,
) -> Vec<u8> {
    pack(vec![
        (1, text(ABILITIES_DOMAIN)),
        (2, id(&group)),
        (3, id(&member)),
        (4, key(device)),
        (5, key(seal)),
        (
            6,
            Array(abilities.iter().map(|a| Text(a.clone())).collect()),
        ),
        (7, Uint(counter)),
    ])
}

/// The device's signed declaration over [`abilities_record`].
pub fn sign_abilities(
    signer: &(impl SpaceSigner + ?Sized),
    group: Id,
    member: Id,
    seal: PublicKey,
    abilities: &[String],
    counter: u64,
) -> Result<Vec<u8>> {
    ensure(ability_names(abilities) && counter <= super::MAX)?;
    let device = signer.public_key();
    let record = abilities_record(group, member, device, seal, abilities, counter);
    super::signer::envelope(signer, device, group, Purpose::Enroll, record)
}

/// A checked abilities declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Declaration {
    pub member: Id,
    pub seal: PublicKey,
    pub abilities: Vec<String>,
    pub counter: u64,
}

/// Check `declaration` is `device`'s signed, canonical abilities record in
/// `group`, and return what it says. The caller checks the member and seal.
pub fn declared(declaration: &[u8], group: Id, device: PublicKey) -> Result<Declaration> {
    let record = super::checked(declaration, device)?;
    let mut f = Fields::decode(&record)?;
    ensure(f.text(1)? == ABILITIES_DOMAIN)?;
    let member: Id = f.fixed(3)?;
    let seal = public(&mut f, 5)?;
    let abilities = names(&mut f, 6)?;
    let counter = count(&mut f, 7)?;
    let canonical = abilities_record(group, member, device, seal, &abilities, counter);
    ensure(record == canonical)?;
    Ok(Declaration {
        member,
        seal,
        abilities,
        counter,
    })
}

/// `private.advance`: 1 id, 2 the epoch the caller saw as current, 3 the
/// abilities (sorted names, at least one) the next send needs. Moves a
/// conversation whose sealed current epoch lacks them to a new epoch, once
/// every reader's device has them in effect (8.1, on demand). Answered with
/// [`Changed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Advance {
    pub id: Id,
    pub epoch: u64,
    pub abilities: Vec<String>,
}

impl Advance {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            (1, id(&self.id)),
            (2, Uint(self.epoch)),
            (
                3,
                Array(self.abilities.iter().map(|a| Text(a.clone())).collect()),
            ),
        ])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let s = Self {
            id: f.fixed(1)?,
            epoch: positive(&mut f, 2)?,
            abilities: names(&mut f, 3)?,
        };
        ensure(!s.abilities.is_empty())?;
        f.finish()?;
        Ok(s)
    }
}

/// `private.abilities`: 1 declaration (from [`sign_abilities`]) for the
/// caller's own device and its enrolled seal key. Answered with [`Enrolled`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Declare {
    pub declaration: Vec<u8>,
}

impl Declare {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, Bytes(self.declaration.clone()))])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let s = Self {
            declaration: blob(&mut f, 1)?,
        };
        f.finish()?;
        Ok(s)
    }
}

/// Domain of the record that binds an epoch's key record to the abilities
/// its content needs (`docs/groups-wire-caps.md` 8.1).
pub const EPOCH_DOMAIN: &str = "mousse.spaces.private.epoch.v1";

/// SHA-256 of the seal keys a key record is sealed to, sorted, each with
/// its length: what an epoch record names as field 7.
pub fn devices_digest(devices: &[Vec<u8>]) -> super::Hash {
    let mut sorted: Vec<&Vec<u8>> = devices.iter().collect();
    sorted.sort();
    let mut h = Sha256::new();
    for d in sorted {
        h.update((d.len() as u64).to_be_bytes());
        h.update(d);
    }
    h.finalize().into()
}

/// The canonical epoch abilities record: 1 domain, 2 group, 3
/// conversation, 4 epoch, 5 SHA-256 of the key record, 6 abilities (the
/// whole set the epoch's content needs, sorted), 7 [`devices_digest`] of the
/// seal keys it is sealed to.
pub fn epoch_record(
    group: Id,
    conversation: Id,
    epoch: u64,
    record: &super::Hash,
    abilities: &[String],
    devices: &super::Hash,
) -> Vec<u8> {
    pack(vec![
        (1, text(EPOCH_DOMAIN)),
        (2, id(&group)),
        (3, id(&conversation)),
        (4, Uint(epoch)),
        (5, Bytes(record.to_vec())),
        (
            6,
            Array(abilities.iter().map(|a| Text(a.clone())).collect()),
        ),
        (7, Bytes(devices.to_vec())),
    ])
}

/// What a checked epoch abilities record says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochAbilities {
    pub conversation: Id,
    pub epoch: u64,
    /// SHA-256 of the key record.
    pub record: super::Hash,
    pub abilities: Vec<String>,
    /// [`devices_digest`] of the seal keys.
    pub devices: super::Hash,
}

/// The key record's author signs the epoch record for `record` (the
/// encoded key record of `epoch` in `conversation`), sealed to `devices`,
/// whose content needs `abilities`.
pub fn sign_epoch(
    signer: &(impl SpaceSigner + ?Sized),
    group: Id,
    conversation: Id,
    epoch: u64,
    record: &[u8],
    abilities: &[String],
    devices: &[Vec<u8>],
) -> Result<Vec<u8>> {
    let ok = ability_names(abilities) && !abilities.is_empty() && epoch <= super::MAX;
    ensure(ok)?;
    let digest: super::Hash = Sha256::digest(record).into();
    let canonical = epoch_record(
        group,
        conversation,
        epoch,
        &digest,
        abilities,
        &devices_digest(devices),
    );
    let author = signer.public_key();
    super::signer::envelope(signer, author, group, Purpose::Enroll, canonical)
}

/// Check `signed` is `author`'s canonical epoch abilities record in
/// `group`, and return what it says. The caller checks the conversation,
/// epoch and both digests against the key record it goes with.
pub fn epoch_abilities(signed: &[u8], group: Id, author: PublicKey) -> Result<EpochAbilities> {
    let record = super::checked(signed, author)?;
    let mut f = Fields::decode(&record)?;
    ensure(f.text(1)? == EPOCH_DOMAIN)?;
    let conversation: Id = f.fixed(3)?;
    let epoch = positive(&mut f, 4)?;
    let key: super::Hash = f.fixed(5)?;
    let abilities = names(&mut f, 6)?;
    ensure(!abilities.is_empty())?;
    let devices: super::Hash = f.fixed(7)?;
    let canonical = epoch_record(group, conversation, epoch, &key, &abilities, &devices);
    ensure(record == canonical)?;
    Ok(EpochAbilities {
        conversation,
        epoch,
        record: key,
        abilities,
        devices,
    })
}

impl EpochAbilities {
    /// Whether this record goes with `key_record` (encoded), sealed to
    /// exactly `devices`, for `epoch` of `conversation`.
    pub fn matches(
        &self,
        conversation: Id,
        epoch: u64,
        key_record: &[u8],
        devices: &[Vec<u8>],
    ) -> bool {
        let digest: super::Hash = Sha256::digest(key_record).into();
        self.conversation == conversation
            && self.epoch == epoch
            && self.record == digest
            && self.devices == devices_digest(devices)
    }
}

/// What a listed device declared it reads: its signed declaration, and the
/// names of it the server still counts (`effective`, sorted). A name is
/// withdrawn when the device connects without it and comes back only with a
/// newer declaration. A writer counts a name only when both list it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceAbilities {
    pub declaration: Vec<u8>,
    pub effective: Vec<String>,
}

/// One enrolled device: 1 member, 2 device, 3 seal, 4 proof, and for a
/// connection that declared [`SEALED_UNBOUNDED`], 5 declaration and 6
/// effective abilities when the device declared any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceKey {
    pub member: Id,
    pub device: PublicKey,
    pub seal: PublicKey,
    pub proof: Vec<u8>,
    pub abilities: Option<DeviceAbilities>,
}

impl DeviceKey {
    /// Whether the device really bound this seal key for this member in
    /// `group`, and declared its abilities for that member and seal key. A
    /// client seals only to keys that pass.
    pub fn verify(&self, group: Id) -> Result<()> {
        let member = enrolled_member(&self.proof, group, self.device, self.seal)?;
        ensure(member == self.member)?;
        if let Some(a) = &self.abilities {
            let d = declared(&a.declaration, group, self.device)?;
            ensure(d.member == self.member && d.seal == self.seal)?;
        }
        Ok(())
    }

    /// Whether this checked device reads everything in `required`: both its
    /// declaration and its effective abilities list every name.
    pub fn reads(&self, group: Id, required: &[&str]) -> bool {
        let Some(a) = &self.abilities else {
            return required.is_empty();
        };
        let Ok(d) = declared(&a.declaration, group, self.device) else {
            return false;
        };
        let has = |names: &[String], r: &str| names.iter().any(|n| n == r);
        required
            .iter()
            .all(|r| has(&d.abilities, r) && has(&a.effective, r))
    }
}

/// The `private.devices` reply: 1 devices, ordered by member then device,
/// one entry per device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceKeys {
    pub devices: Vec<DeviceKey>,
}

impl DeviceKeys {
    pub fn encode(&self) -> Vec<u8> {
        let mut devices: Vec<&DeviceKey> = self.devices.iter().collect();
        devices.sort_unstable_by_key(|d| (d.member, d.device));
        devices.dedup_by_key(|d| (d.member, d.device));
        let items = devices.into_iter().map(device_item).collect();
        pack(vec![(1, Array(items))])
    }

    pub fn decode(fields: Fields) -> Result<Self> {
        let mut f = fields;
        let listed = items(&mut f, 1)?;
        ensure(listed.len() <= MAX_DEVICES)?;
        let devices = read_devices(listed, None)?;
        f.finish()?;
        Ok(Self { devices })
    }

    /// A page that answers [`DevicesPage`] past `after`, at most `limit`
    /// devices, and whether more follow its last one.
    pub fn decode_page(
        fields: Fields,
        after: Option<(Id, PublicKey)>,
        limit: u64,
    ) -> Result<(Self, bool)> {
        let mut f = fields;
        let listed = items(&mut f, 1)?;
        ensure(listed.len() as u64 <= limit)?;
        let devices = read_devices(listed, after)?;
        let more = match f.optional(2) {
            None => false,
            Some(Uint(1)) => true,
            Some(_) => return Err(Invalid),
        };
        f.finish()?;
        // A page with more after it brings a device to go on from.
        ensure(!more || !devices.is_empty())?;
        Ok((Self { devices }, more))
    }
}

/// One device as `private.devices` carries it.
pub fn device_item(d: &DeviceKey) -> Value {
    let mut item = vec![
        (1, id(&d.member)),
        (2, key(d.device)),
        (3, key(d.seal)),
        (4, Bytes(d.proof.clone())),
    ];
    if let Some(a) = &d.abilities {
        item.push((5, Bytes(a.declaration.clone())));
        let effective = a.effective.iter().map(|n| Text(n.clone())).collect();
        item.push((6, Array(effective)));
    }
    Map(item)
}

/// Devices ordered by member then device, without repeats, each past
/// `after` when given.
fn read_devices(listed: Vec<Fields>, after: Option<(Id, PublicKey)>) -> Result<Vec<DeviceKey>> {
    let mut devices: Vec<DeviceKey> = Vec::with_capacity(listed.len());
    for mut d in listed {
        let (member, device, seal, proof) = (
            d.fixed(1)?,
            public(&mut d, 2)?,
            public(&mut d, 3)?,
            blob(&mut d, 4)?,
        );
        let abilities = match d.optional(5) {
            None => None,
            Some(Bytes(declaration)) if !declaration.is_empty() => Some(DeviceAbilities {
                declaration,
                effective: names(&mut d, 6)?,
            }),
            Some(_) => return Err(Invalid),
        };
        let device = DeviceKey {
            member,
            device,
            seal,
            proof,
            abilities,
        };
        d.finish()?;
        ensure(
            devices
                .last()
                .map(|last| (last.member, last.device))
                .or(after)
                .is_none_or(|before| before < (device.member, device.device)),
        )?;
        devices.push(device);
    }
    Ok(devices)
}

/// `private.keys`, to a server that echoed [`super::FEATURE_PRIVATE_KEYS`]:
/// the key records of conversation 1 this reader may use, for the epochs
/// past 2 (absent: from the first), looking at most at 3 epochs. The reply
/// is a [`KeysPage`]. Its reader checks are those of `private.open`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keys {
    pub id: Id,
    pub after: Option<u64>,
    pub limit: u64,
}

impl Keys {
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = vec![(1, id(&self.id)), (3, Uint(self.limit))];
        if let Some(after) = self.after {
            fields.push((2, Uint(after)));
        }
        pack(fields)
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let id = f.fixed(1)?;
        let after = match f.optional(2) {
            None => None,
            Some(Uint(n)) if n <= super::MAX => Some(n),
            Some(_) => return Err(Invalid),
        };
        let limit = f.uint(3)?;
        ensure((1..=KEY_PAGE).contains(&limit))?;
        f.finish()?;
        Ok(Self { id, after, limit })
    }
}

/// One epoch's key record: 1 epoch, 2 record, and for a connection that
/// declared [`SEALED_UNBOUNDED`], 3 the epoch's abilities record when it
/// has one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochRecord {
    pub epoch: u64,
    pub record: Vec<u8>,
    pub abilities: Option<Vec<u8>>,
}

/// One `private.keys` item.
pub fn key_item(r: &EpochRecord) -> Value {
    let mut item = vec![(1, Uint(r.epoch)), (2, Bytes(r.record.clone()))];
    if let Some(a) = &r.abilities {
        item.push((3, Bytes(a.clone())));
    }
    Map(item)
}

/// The `private.keys` reply: 1 records, by epoch, past the asked epoch;
/// 2 the epoch to ask past next, while more may follow. A page may hold
/// fewer records than it looked at: epochs this reader was not sealed to
/// are left out, so a page may even be empty and still say where to go on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeysPage {
    pub records: Vec<EpochRecord>,
    pub next: Option<u64>,
}

impl KeysPage {
    pub fn encode(&self) -> Vec<u8> {
        let records = self.records.iter().map(key_item).collect();
        let mut fields = vec![(1, Array(records))];
        if let Some(next) = self.next {
            fields.push((2, Uint(next)));
        }
        pack(fields)
    }

    /// A page that answers [`Keys`] past `after` (0: from the first), with
    /// at most `limit` records.
    pub fn decode(fields: Fields, after: u64, limit: u64) -> Result<Self> {
        let mut f = fields;
        let listed = items(&mut f, 1)?;
        ensure(listed.len() as u64 <= limit)?;
        let mut records: Vec<EpochRecord> = Vec::with_capacity(listed.len());
        for mut r in listed {
            let record = EpochRecord {
                epoch: positive(&mut r, 1)?,
                record: blob(&mut r, 2)?,
                abilities: optional_blob(&mut r, 3)?,
            };
            r.finish()?;
            let before = records.last().map_or(after, |last| last.epoch);
            ensure(record.epoch > before)?;
            records.push(record);
        }
        let next = match f.optional(2) {
            None => None,
            Some(Uint(n)) if n <= super::MAX => Some(n),
            Some(_) => return Err(Invalid),
        };
        f.finish()?;
        // Going on moves forward, and never back before a record given.
        if let Some(next) = next {
            ensure(next > after && records.last().is_none_or(|r| r.epoch <= next))?;
        }
        Ok(Self { records, next })
    }
}

/// `private.find`: 1 message ID. Where a reply with that ID is, among the
/// conversations the caller reads, from where they read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Find {
    pub message: Id,
}

impl Find {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, id(&self.message))])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let s = Self {
            message: f.fixed(1)?,
        };
        f.finish()?;
        Ok(s)
    }
}

/// The `private.find` reply: 1 found (0 or 1); when found, 2 conversation
/// and 3 seq. Not found also when the reply is in a conversation the caller
/// does not read, or before where they read: the same answer either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Located {
    pub at: Option<(Id, u64)>,
}

impl Located {
    pub fn encode(&self) -> Vec<u8> {
        match self.at {
            None => pack(vec![(1, Uint(0))]),
            Some((conversation, seq)) => {
                pack(vec![(1, Uint(1)), (2, id(&conversation)), (3, Uint(seq))])
            }
        }
    }

    pub fn decode(fields: Fields) -> Result<Self> {
        let mut f = fields;
        let at = match f.uint(1)? {
            0 => None,
            1 => Some((f.fixed(2)?, positive(&mut f, 3)?)),
            _ => return Err(Invalid),
        };
        f.finish()?;
        Ok(Self { at })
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

    fn fields(body: &[u8]) -> Fields {
        Fields::decode(body).unwrap()
    }

    fn conversation(id: u8) -> Conversation {
        Conversation {
            id: [id; 16],
            channel: [2; 16],
            under: Some([3; 16]),
            starter: [4; 16],
            head: 7,
            floor: 1,
            count: 2,
            unread: 1,
            last: Some([8; 16]),
            repliers: vec![
                Replier {
                    member: [4; 16],
                    bot: None,
                },
                Replier {
                    member: [4; 16],
                    bot: Some([5; 16]),
                },
            ],
            reads_from: 1,
            readers: vec![[4; 16], [6; 16]],
            bots: vec![[5; 16]],
            epoch: 3,
            audience_version: 2,
        }
    }

    fn start(under: Option<Id>) -> Start {
        Start {
            id: [1; 16],
            channel: [2; 16],
            under,
            with: vec![[6; 16], [4; 16]],
            bots: vec![[5; 16]],
            first: vec![1, 2],
            epoch: 1,
            record: vec![3],
            abilities: None,
        }
    }

    #[test]
    fn requests_read_back() {
        let list = List { channel: [1; 16] };
        assert_eq!(List::decode(&list.encode()).unwrap(), list);
        for under in [Some([3; 16]), None] {
            let back = Start::decode(&start(under).encode()).unwrap();
            assert_eq!(back.under, under);
            // People are sent sorted.
            assert_eq!(back.with, vec![[4; 16], [6; 16]]);
            assert_eq!((back.epoch, back.record), (1, vec![3]));
        }
        let send = Send {
            id: [1; 16],
            epoch: 2,
            signed: vec![9],
        };
        assert_eq!(Send::decode(&send.encode()).unwrap(), send);
        let open = Open {
            id: [1; 16],
            after: 0,
        };
        assert_eq!(Open::decode(&open.encode()).unwrap(), open);
        let add = Add {
            id: [1; 16],
            member: [4; 16],
        };
        assert_eq!(Add::decode(&add.encode()).unwrap(), add);
        let remove = Remove {
            id: [1; 16],
            member: [4; 16],
        };
        assert_eq!(Remove::decode(&remove.encode()).unwrap(), remove);
        let mut rekey = Rekey {
            id: [1; 16],
            epoch: 4,
            record: vec![7],
            abilities: None,
        };
        assert_eq!(Rekey::decode(&rekey.encode()).unwrap(), rekey);
        rekey.abilities = Some(vec![8]);
        assert_eq!(Rekey::decode(&rekey.encode()).unwrap(), rekey);
        let mut capable = start(None);
        capable.abilities = Some(vec![9]);
        // People are sent sorted: compare with the canonical form.
        capable.with.sort();
        assert_eq!(Start::decode(&capable.encode()).unwrap(), capable);
        let devices = Devices {
            members: vec![[4; 16], [6; 16]],
            place: [2; 16],
        };
        assert_eq!(Devices::decode(&devices.encode()).unwrap(), devices);
    }

    #[test]
    fn replies_read_back() {
        let mut boxed = conversation(2);
        boxed.under = None;
        boxed.last = None;
        let listing = Listing {
            conversations: vec![conversation(1), boxed],
        };
        assert_eq!(Listing::decode(fields(&listing.encode())).unwrap(), listing);
        let sent = Sent { seq: 5 };
        assert_eq!(Sent::decode(fields(&sent.encode())).unwrap(), sent);
        let changed = Changed { epoch: 2 };
        assert_eq!(Changed::decode(fields(&changed.encode())).unwrap(), changed);
        let opened = Opened {
            entries: vec![
                Entry {
                    seq: 2,
                    signed: vec![1],
                    epoch: 1,
                },
                Entry {
                    seq: 3,
                    signed: vec![2],
                    epoch: 2,
                },
            ],
            records: vec![vec![3], vec![4]],
            head: 5,
            floor: 1,
            abilities: vec![],
        };
        assert_eq!(Opened::decode(fields(&opened.encode())).unwrap(), opened);
        let group = [7; 16];
        let k1 = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let k2 = SoftwareKey::from_secret_bytes(&[2; 32]).unwrap();
        let entry = |member: Id, k: &SoftwareKey, seal: u8| DeviceKey {
            member,
            device: k.public_key(),
            seal: pk(seal),
            proof: sign_enrollment(k, group, member, pk(seal)).unwrap(),
            abilities: None,
        };
        let keys = DeviceKeys {
            devices: vec![
                entry([6; 16], &k1, 3),
                entry([4; 16], &k2, 4),
                entry([4; 16], &k1, 5),
            ],
        };
        let back = DeviceKeys::decode(fields(&keys.encode())).unwrap();
        // Sent ordered by member, then device; every proof checks.
        let order: Vec<(Id, PublicKey)> =
            back.devices.iter().map(|d| (d.member, d.device)).collect();
        let mut sorted = order.clone();
        sorted.sort_unstable();
        assert_eq!(order, sorted);
        assert_eq!(back.devices.len(), 3);
        for d in &back.devices {
            d.verify(group).unwrap();
        }
        let enroll = Enroll {
            key: pk(3),
            proof: vec![1],
        };
        assert_eq!(Enroll::decode(&enroll.encode()).unwrap(), enroll);
        Enrolled::decode(fields(&Enrolled.encode())).unwrap();
    }

    #[test]
    fn enrollment_binds_group_member_device_and_seal() {
        let group = [7; 16];
        let me = [4; 16];
        let device = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let other = SoftwareKey::from_secret_bytes(&[2; 32]).unwrap();
        let proof = sign_enrollment(&device, group, me, pk(3)).unwrap();
        assert_eq!(
            enrolled_member(&proof, group, device.public_key(), pk(3)).unwrap(),
            me
        );
        // Another Group, device or seal key, or a signature by someone else.
        assert!(enrolled_member(&proof, [8; 16], device.public_key(), pk(3)).is_err());
        assert!(enrolled_member(&proof, group, other.public_key(), pk(3)).is_err());
        assert!(enrolled_member(&proof, group, device.public_key(), pk(5)).is_err());
        let forged = sign_enrollment(&other, group, me, pk(3)).unwrap();
        assert!(enrolled_member(&forged, group, device.public_key(), pk(3)).is_err());
        // A listed device claiming another member fails its check.
        let listed = DeviceKey {
            member: [9; 16],
            device: device.public_key(),
            seal: pk(3),
            proof,
            abilities: None,
        };
        assert!(listed.verify(group).is_err());
    }

    fn list(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn a_declaration_binds_group_member_device_seal_and_counter() {
        let group = [7; 16];
        let me = [4; 16];
        let device = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let other = SoftwareKey::from_secret_bytes(&[2; 32]).unwrap();
        let both = list(&[SEALED_LONG, SEALED_UNBOUNDED]);
        let signed = sign_abilities(&device, group, me, pk(3), &both, 5).unwrap();
        assert_eq!(
            declared(&signed, group, device.public_key()).unwrap(),
            Declaration {
                member: me,
                seal: pk(3),
                abilities: both.clone(),
                counter: 5,
            }
        );
        // Another Group or device, or a signature by someone else.
        assert!(declared(&signed, [8; 16], device.public_key()).is_err());
        assert!(declared(&signed, group, other.public_key()).is_err());
        let forged = sign_abilities(&other, group, me, pk(3), &both, 5).unwrap();
        assert!(declared(&forged, group, device.public_key()).is_err());
        // An enrollment proof is not a declaration, nor the reverse.
        let proof = sign_enrollment(&device, group, me, pk(3)).unwrap();
        assert!(declared(&proof, group, device.public_key()).is_err());
        assert!(enrolled_member(&signed, group, device.public_key(), pk(3)).is_err());
        // Names out of order, repeated or not names are never signed.
        for bad in [
            list(&[SEALED_UNBOUNDED, SEALED_LONG]),
            list(&[SEALED_LONG, SEALED_LONG]),
            list(&["Sealed"]),
            list(&[""]),
        ] {
            assert!(sign_abilities(&device, group, me, pk(3), &bad, 1).is_err());
        }
        // An empty declaration withdraws everything, and is still one.
        let none = sign_abilities(&device, group, me, pk(3), &[], 6).unwrap();
        assert!(declared(&none, group, device.public_key())
            .unwrap()
            .abilities
            .is_empty());
        let declare = Declare {
            declaration: signed,
        };
        assert_eq!(Declare::decode(&declare.encode()).unwrap(), declare);
        assert!(Declare::decode(&pack(vec![(1, Bytes(vec![]))])).is_err());
        assert!(Declare::decode(&pack(vec![(1, Bytes(vec![1])), (2, Uint(0))])).is_err());
    }

    #[test]
    fn an_epoch_record_binds_its_key_record_devices_and_abilities() {
        let group = [7; 16];
        let conv = [3; 16];
        let author = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let other = SoftwareKey::from_secret_bytes(&[2; 32]).unwrap();
        let devices = vec![vec![5; 65], vec![4; 65]];
        let need = list(&[SEALED_UNBOUNDED]);
        let signed = sign_epoch(&author, group, conv, 2, &[9, 9], &need, &devices).unwrap();
        let e = epoch_abilities(&signed, group, author.public_key()).unwrap();
        assert_eq!(
            (e.conversation, e.epoch, e.abilities.clone()),
            (conv, 2, need.clone())
        );
        // The devices in any order give the same digest.
        let swapped = vec![vec![4; 65], vec![5; 65]];
        assert!(e.matches(conv, 2, &[9, 9], &swapped));
        // Another key record, device list, epoch or conversation does not.
        assert!(!e.matches(conv, 2, &[9, 8], &devices));
        assert!(!e.matches(conv, 2, &[9, 9], &devices[..1]));
        assert!(!e.matches(conv, 3, &[9, 9], &devices));
        assert!(!e.matches([4; 16], 2, &[9, 9], &devices));
        // Another Group, another author, or a declaration in its place.
        assert!(epoch_abilities(&signed, [8; 16], author.public_key()).is_err());
        assert!(epoch_abilities(&signed, group, other.public_key()).is_err());
        let declaration = sign_abilities(&author, group, [4; 16], pk(3), &need, 1).unwrap();
        assert!(epoch_abilities(&declaration, group, author.public_key()).is_err());
        assert!(declared(&signed, group, author.public_key()).is_err());
        // An epoch needs at least one ability, as sorted names.
        assert!(sign_epoch(&author, group, conv, 2, &[9], &[], &devices).is_err());
        let unsorted = list(&[SEALED_UNBOUNDED, SEALED_LONG]);
        assert!(sign_epoch(&author, group, conv, 2, &[9], &unsorted, &devices).is_err());
        // Opened carries the records only when there are some.
        let opened = |abilities: Vec<Vec<u8>>| Opened {
            entries: vec![],
            records: vec![vec![1]],
            head: 0,
            floor: 0,
            abilities,
        };
        for o in [opened(vec![]), opened(vec![signed.clone()])] {
            assert_eq!(Opened::decode(fields(&o.encode())).unwrap(), o);
        }
        let mut empty = fields(&opened(vec![]).encode());
        assert!(empty.optional(5).is_none());
    }

    #[test]
    fn device_pages_read_past_their_cursor_and_end_where_more_follow() {
        let device = |member: u8, n: u8| DeviceKey {
            member: [member; 16],
            device: pk(n),
            seal: pk(100 + n),
            proof: vec![n],
            abilities: None,
        };
        // Ordered by member, then device key.
        let mut all = [device(1, 1), device(1, 2), device(2, 3), device(2, 4)];
        all.sort_by_key(|d| (d.member, d.device));
        let at = |d: &DeviceKey| (d.member, d.device);
        let page = |rows: &[DeviceKey], more: bool| {
            let mut out = vec![(1, Array(rows.iter().map(device_item).collect()))];
            if more {
                out.push((2, Uint(1)));
            }
            pack(out)
        };
        let read = |raw: Vec<u8>, after, limit| DeviceKeys::decode_page(fields(&raw), after, limit);
        let (first, more) = read(page(&all[..2], true), None, 2).unwrap();
        assert_eq!((first.devices, more), (all[..2].to_vec(), true));
        let cursor1 = Some(at(&all[1]));
        let (rest, more) = read(page(&all[2..], false), cursor1, 2).unwrap();
        assert_eq!((rest.devices, more), (all[2..].to_vec(), false));
        // Short is fine; past the limit, at or before the cursor, out of
        // order, or more with nothing to go on from is refused.
        assert!(read(page(&all[..1], true), None, 5).is_ok());
        assert!(read(page(&all[..3], false), None, 2).is_err());
        assert!(read(page(&all[1..2], false), cursor1, 5).is_err());
        let swapped = [all[1].clone(), all[0].clone()];
        assert!(read(page(&swapped, false), None, 5).is_err());
        assert!(read(page(&[], true), None, 5).is_err());
        assert!(read(page(&[], false), Some(at(&all[3])), 5).is_ok());

        // Requests: the old body is the whole list; a page names its limit
        // and, past the first, both halves of its cursor.
        let request = Devices {
            place: [9; 16],
            members: vec![[1; 16], [2; 16]],
        };
        let (old, paged) = DevicesPage::parse(&request.encode()).unwrap();
        assert_eq!((old, paged), (request.clone(), None));
        let ask = |after, limit| {
            DevicesPage {
                request: request.clone(),
                after,
                limit,
            }
            .encode()
        };
        let cursor = Some(at(&all[1]));
        assert_eq!(
            DevicesPage::parse(&ask(cursor, 7)).unwrap(),
            (request.clone(), Some((cursor, 7)))
        );
        for bad in [0, DEVICE_PAGE + 1] {
            assert!(DevicesPage::parse(&ask(None, bad)).is_err());
        }
        let half = pack(vec![
            (1, id(&request.place)),
            (2, sorted_ids(&request.members)),
            (3, id(&[1; 16])),
            (5, Uint(3)),
        ]);
        assert!(DevicesPage::parse(&half).is_err());
        let no_limit = pack(vec![
            (1, id(&request.place)),
            (2, sorted_ids(&request.members)),
            (3, id(&[1; 16])),
            (4, key(pk(1))),
        ]);
        assert!(DevicesPage::parse(&no_limit).is_err());
    }

    #[test]
    fn key_pages_go_on_past_their_cursor_and_may_skip_epochs() {
        let record = |epoch: u64| EpochRecord {
            epoch,
            record: vec![epoch as u8],
            abilities: (epoch == 3).then(|| vec![9]),
        };
        let page = |records: Vec<EpochRecord>, next: Option<u64>| KeysPage { records, next };
        let read = |p: &KeysPage, after, limit| KeysPage::decode(fields(&p.encode()), after, limit);
        let first = page(vec![record(1), record(3)], Some(4));
        assert_eq!(read(&first, 0, 4).unwrap(), first);
        // Epochs this reader was not sealed to leave a page short or empty,
        // and the cursor still moves on.
        let empty = page(vec![], Some(8));
        assert_eq!(read(&empty, 4, 4).unwrap(), empty);
        let last = page(vec![record(9)], None);
        assert_eq!(read(&last, 8, 4).unwrap(), last);
        // At or before the cursor, out of order, past the limit, or a
        // cursor that goes back is refused.
        assert!(read(&page(vec![record(4)], None), 4, 4).is_err());
        assert!(read(&page(vec![record(3), record(2)], None), 0, 4).is_err());
        assert!(read(&page(vec![record(1), record(2)], None), 0, 1).is_err());
        assert!(read(&page(vec![record(5)], Some(4)), 0, 4).is_err());
        assert!(read(&page(vec![], Some(4)), 4, 4).is_err());
        // Requests: a limit in range, the cursor optional.
        let ask = Keys {
            id: [3; 16],
            after: Some(7),
            limit: 2,
        };
        assert_eq!(Keys::decode(&ask.encode()).unwrap(), ask);
        let from_first = Keys { after: None, ..ask };
        assert_eq!(Keys::decode(&from_first.encode()).unwrap(), from_first);
        for limit in [0, KEY_PAGE + 1] {
            assert!(Keys::decode(&Keys { limit, ..ask }.encode()).is_err());
        }
    }

    #[test]
    fn listed_devices_carry_their_declaration_only_when_given() {
        let group = [7; 16];
        let me = [4; 16];
        let k = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let declared_all = list(&[SEALED_LONG, SEALED_UNBOUNDED]);
        let declaration = sign_abilities(&k, group, me, pk(3), &declared_all, 2).unwrap();
        let device = |effective: &[&str]| DeviceKey {
            member: me,
            device: k.public_key(),
            seal: pk(3),
            proof: sign_enrollment(&k, group, me, pk(3)).unwrap(),
            abilities: Some(DeviceAbilities {
                declaration: declaration.clone(),
                effective: list(effective),
            }),
        };
        // Withdrawn from the effective set: no longer read, though declared.
        let withdrawn = device(&[SEALED_UNBOUNDED]);
        let keys = DeviceKeys {
            devices: vec![withdrawn.clone()],
        };
        let back = DeviceKeys::decode(fields(&keys.encode())).unwrap();
        assert_eq!(back, keys);
        back.devices[0].verify(group).unwrap();
        assert!(back.devices[0].reads(group, &[SEALED_UNBOUNDED]));
        assert!(!back.devices[0].reads(group, &[SEALED_UNBOUNDED, SEALED_LONG]));
        assert!(device(&[SEALED_LONG, SEALED_UNBOUNDED]).reads(group, &[SEALED_LONG]));
        // Effective names the device never declared don't count.
        let mut lying = device(&["other-v1"]);
        assert!(!lying.reads(group, &["other-v1"]));
        // No declaration: the old item exactly, and nothing is read.
        lying.abilities = None;
        assert!(!lying.reads(group, &[SEALED_UNBOUNDED]));
        assert!(lying.reads(group, &[]));
        let old = DeviceKeys {
            devices: vec![lying],
        };
        let item = |n: u64| {
            let mut f = fields(&old.encode());
            let mut d = items(&mut f, 1).unwrap().remove(0);
            d.optional(n).is_some()
        };
        assert!(!item(5) && !item(6));
        // A declaration for another seal key fails the check.
        let mut moved = withdrawn;
        moved.seal = pk(9);
        moved.proof = sign_enrollment(&k, group, me, pk(9)).unwrap();
        assert!(moved.verify(group).is_err());
        // Effective names out of order are refused.
        let mut unsorted = device(&[]);
        unsorted.abilities.as_mut().unwrap().effective = list(&[SEALED_UNBOUNDED, SEALED_LONG]);
        let raw = DeviceKeys {
            devices: vec![unsorted],
        };
        assert!(DeviceKeys::decode(fields(&raw.encode())).is_err());
    }

    #[test]
    fn an_advance_names_the_epoch_seen_and_the_abilities_needed() {
        let advance = Advance {
            id: [1; 16],
            epoch: 3,
            abilities: list(&[SEALED_UNBOUNDED]),
        };
        assert_eq!(Advance::decode(&advance.encode()).unwrap(), advance);
        // No abilities, unsorted ones, epoch 0 or an unknown field: refused.
        for bad in [
            Advance {
                abilities: vec![],
                ..advance.clone()
            },
            Advance {
                abilities: list(&[SEALED_UNBOUNDED, SEALED_LONG]),
                ..advance.clone()
            },
            Advance {
                epoch: 0,
                ..advance.clone()
            },
        ] {
            assert!(Advance::decode(&bad.encode()).is_err());
        }
        let mut extra = Fields::decode(&advance.encode()).unwrap();
        let mut items = vec![
            (1, extra.optional(1).unwrap()),
            (2, extra.optional(2).unwrap()),
            (3, extra.optional(3).unwrap()),
        ];
        items.push((9, Uint(0)));
        assert!(Advance::decode(&pack(items)).is_err());
    }

    #[test]
    fn unknown_fields_are_refused() {
        let extra = |mut all: Vec<(u64, Value)>| {
            all.push((99, Uint(0)));
            pack(all)
        };
        let one = || vec![(1, id(&[1; 16]))];
        let two = || vec![(1, id(&[1; 16])), (2, id(&[2; 16]))];
        let three = || vec![(1, id(&[1; 16])), (2, Uint(1)), (3, Bytes(vec![1]))];
        assert!(List::decode(&extra(one())).is_err());
        assert!(Open::decode(&extra(vec![(1, id(&[1; 16])), (2, Uint(0))])).is_err());
        assert!(Add::decode(&extra(two())).is_err());
        assert!(Remove::decode(&extra(two())).is_err());
        assert!(Send::decode(&extra(three())).is_err());
        assert!(Rekey::decode(&extra(three())).is_err());
        assert!(Devices::decode(&extra(vec![
            (1, id(&[1; 16])),
            (2, Array(vec![id(&[2; 16])]))
        ]))
        .is_err());
        assert!(Start::decode(&extra(vec![
            (1, id(&[1; 16])),
            (2, id(&[2; 16])),
            (4, Array(vec![])),
            (5, Array(vec![])),
            (6, Bytes(vec![1])),
            (7, Bytes(vec![1])),
            (8, Uint(1)),
        ]))
        .is_err());
        assert!(Enroll::decode(&extra(vec![(1, key(pk(1))), (2, Bytes(vec![1]))])).is_err());
        assert!(Enrolled::decode(fields(&extra(vec![]))).is_err());
        assert!(Sent::decode(fields(&extra(vec![(1, Uint(1))]))).is_err());
        assert!(Changed::decode(fields(&extra(vec![(1, Uint(1))]))).is_err());
        // Inside a listed conversation too.
        let Map(mut c) = conversation(1).value() else {
            unreachable!()
        };
        c.push((99, Uint(0)));
        assert!(Listing::decode(fields(&pack(vec![(1, Array(vec![Map(c)]))]))).is_err());
    }

    #[test]
    fn malformed_values_are_refused() {
        // Epoch 0 and empty ciphertext.
        let send = |epoch: u64, signed: Vec<u8>| {
            pack(vec![
                (1, id(&[1; 16])),
                (2, Uint(epoch)),
                (3, Bytes(signed)),
            ])
        };
        assert!(Send::decode(&send(0, vec![1])).is_err());
        assert!(Send::decode(&send(1, vec![])).is_err());
        let mut zero = start(None);
        zero.epoch = 0;
        assert!(Start::decode(&zero.encode()).is_err());
        // Unsorted people, short IDs, no members.
        let unsorted = pack(vec![
            (1, id(&[1; 16])),
            (2, id(&[2; 16])),
            (4, Array(vec![id(&[6; 16]), id(&[4; 16])])),
            (5, Array(vec![])),
            (6, Bytes(vec![1])),
            (7, Bytes(vec![1])),
            (8, Uint(1)),
        ]);
        assert!(Start::decode(&unsorted).is_err());
        assert!(List::decode(&pack(vec![(1, Bytes(vec![1; 15]))])).is_err());
        let nobody = Devices {
            members: vec![],
            place: [2; 16],
        };
        assert!(Devices::decode(&nobody.encode()).is_err());
        // Conversations out of order, a repeated replier, more unread than readable.
        let listing = Listing {
            conversations: vec![conversation(2), conversation(1)],
        };
        assert!(Listing::decode(fields(&listing.encode())).is_err());
        let mut twice = conversation(1);
        twice.repliers.push(twice.repliers[0]);
        let listing = Listing {
            conversations: vec![twice],
        };
        assert!(Listing::decode(fields(&listing.encode())).is_err());
        let mut unread = conversation(1);
        unread.unread = 3;
        let listing = Listing {
            conversations: vec![unread],
        };
        assert!(Listing::decode(fields(&listing.encode())).is_err());
        // An entry past the head.
        let opened = Opened {
            entries: vec![Entry {
                seq: 6,
                signed: vec![1],
                epoch: 1,
            }],
            records: vec![],
            head: 5,
            floor: 1,
            abilities: vec![],
        };
        assert!(Opened::decode(fields(&opened.encode())).is_err());
        // Devices out of order.
        let device = |member: u8| {
            Map(vec![
                (1, id(&[member; 16])),
                (2, key(pk(1))),
                (3, key(pk(2))),
                (4, Bytes(vec![1])),
            ])
        };
        let unordered = pack(vec![(1, Array(vec![device(6), device(4)]))]);
        assert!(DeviceKeys::decode(fields(&unordered)).is_err());
    }
}
