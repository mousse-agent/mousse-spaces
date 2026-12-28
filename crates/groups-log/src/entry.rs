//! Signed changes of access and their canonical bytes.

use crate::{digest, DeviceId, Error, GroupId, Hash, OpId, RightId, RoleId, Stay};
use mousse_net_core::cbor::{encode, Value};
use mousse_net_core::identity::{PublicKey, RawSignature, SoftwareKey};

const ENTRY: &[u8] = b"mousse groups-log entry v1";

/// Who a right is given to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Subject {
    Everyone,
    Role(RoleId),
    Person(Stay),
}

/// Permission for its subjects to use one ability of one bot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Right {
    pub id: RightId,
    pub version: u32,
    pub bot: [u8; 16],
    pub ability: String,
    /// Group bots follow their roles as they change (permissions plan,
    /// "Roles that grow"). Personal bots keep the people their owner agreed
    /// to; those rights live in the owner's stream, not here.
    pub to: Vec<Subject>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// A membership starts (`present`) or ends. Ending it removes the person
    /// from every role and every right that names them.
    Member {
        stay: Stay,
        present: bool,
    },
    /// A device may sign changes as an admin, or no longer. Owner only.
    Admin {
        device: DeviceId,
        present: bool,
    },
    Role {
        role: RoleId,
        version: u32,
        members: Vec<Stay>,
    },
    RoleRemoved {
        role: RoleId,
        version: u32,
    },
    Right(Right),
    RightRevoked {
        right: RightId,
        version: u32,
    },
    /// A device of member `stay` may act for them (`present`), or no longer.
    /// Signed by one of that member's own confirmed devices, or by the owner
    /// or an admin. Nothing private is released to a device until the
    /// keeper's head carries it, and nothing after its removal.
    Device {
        stay: Stay,
        device: DeviceId,
        present: bool,
    },
    /// The next writer generation, and the one device that writes under it.
    /// Appends under the old generation fail after it, and a server whose
    /// device isn't `writer` never opens again.
    Fence {
        generation: u64,
        writer: DeviceId,
    },
}

/// The confirmed position and head an author saw. Both are signed, so an
/// entry can't be moved to another place in the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    pub position: u64,
    pub head: Hash,
}

fn seen_value(s: &Seen) -> Value {
    Value::Array(vec![Value::Uint(s.position), b(&s.head)])
}

/// One signed change, made against the head its author saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub group: GroupId,
    pub op: OpId,
    /// Where the author saw the log. The keeper appends it only there.
    pub seen: Seen,
    pub author: PublicKey,
    pub change: Change,
    pub signature: RawSignature,
}

fn b(bytes: &[u8]) -> Value {
    Value::Bytes(bytes.to_vec())
}

fn subject(s: &Subject) -> Value {
    match s {
        Subject::Everyone => Value::Map(vec![(1, Value::Uint(0))]),
        Subject::Role(r) => Value::Map(vec![(1, Value::Uint(1)), (2, b(r))]),
        Subject::Person(p) => Value::Map(vec![(1, Value::Uint(2)), (2, b(p))]),
    }
}

fn change(c: &Change) -> Value {
    let (kind, mut fields): (u64, Vec<(u64, Value)>) = match c {
        Change::Member { stay, present } => {
            (1, vec![(2, b(stay)), (3, Value::Uint((*present).into()))])
        }
        Change::Admin { device, present } => {
            (2, vec![(2, b(device)), (3, Value::Uint((*present).into()))])
        }
        Change::Role {
            role,
            version,
            members,
        } => {
            let mut sorted = members.clone();
            sorted.sort();
            (
                3,
                vec![
                    (2, b(role)),
                    (3, Value::Uint((*version).into())),
                    (4, Value::Array(sorted.iter().map(|m| b(m)).collect())),
                ],
            )
        }
        Change::RoleRemoved { role, version } => {
            (4, vec![(2, b(role)), (3, Value::Uint((*version).into()))])
        }
        Change::Right(r) => {
            let mut to = r.to.clone();
            to.sort();
            (
                5,
                vec![
                    (2, b(&r.id)),
                    (3, Value::Uint(r.version.into())),
                    (4, b(&r.bot)),
                    (5, Value::Text(r.ability.clone())),
                    (6, Value::Array(to.iter().map(subject).collect())),
                ],
            )
        }
        Change::RightRevoked { right, version } => {
            (6, vec![(2, b(right)), (3, Value::Uint((*version).into()))])
        }
        Change::Fence { generation, writer } => {
            (7, vec![(2, Value::Uint(*generation)), (3, b(writer))])
        }
        Change::Device {
            stay,
            device,
            present,
        } => device_format::encode(stay, device, *present),
    };
    fields.insert(0, (1, Value::Uint(kind)));
    Value::Map(fields)
}

/// PENDING INDEPENDENT REVIEW: the encoding of [`Change::Device`], kept in
/// this one place so the review (or a change it asks for) touches nothing
/// else. `{1: 8, 2: stay (16 bytes), 3: device fingerprint (32 bytes),
/// 4: present 0|1}`, strict like every other change.
mod device_format {
    use super::{b, read, Change, DeviceId, Error, Stay, Value};

    pub(super) const KIND: u64 = 8;

    pub(super) fn encode(
        stay: &Stay,
        device: &DeviceId,
        present: bool,
    ) -> (u64, Vec<(u64, Value)>) {
        (
            KIND,
            vec![
                (2, b(stay)),
                (3, b(device)),
                (4, Value::Uint(present.into())),
            ],
        )
    }

    pub(super) fn decode(v: Value) -> Result<Change, Error> {
        let [_, s, d, p] = read::fields(v, [1, 2, 3, 4])?;
        Ok(Change::Device {
            stay: read::fixed(s)?,
            device: read::fixed(d)?,
            present: read::flag(p)?,
        })
    }
}

/// Reads back what [`change`] and [`Entry::encode`] wrote. Anything else,
/// including unknown or missing keys, is invalid.
mod read {
    use super::*;

    pub(super) fn map(v: Value) -> Result<Vec<(u64, Value)>, Error> {
        match v {
            Value::Map(m) => Ok(m),
            _ => Err(Error::Invalid),
        }
    }

    /// The values of `keys`, in order, with no other key present.
    pub(super) fn fields<const N: usize>(v: Value, keys: [u64; N]) -> Result<[Value; N], Error> {
        let m = map(v)?;
        if m.len() != N || m.iter().zip(keys).any(|((k, _), want)| *k != want) {
            return Err(Error::Invalid);
        }
        let values: Vec<Value> = m.into_iter().map(|(_, v)| v).collect();
        values.try_into().map_err(|_| Error::Invalid)
    }

    pub(super) fn fixed<const N: usize>(v: Value) -> Result<[u8; N], Error> {
        match v {
            Value::Bytes(b) => b.try_into().map_err(|_| Error::Invalid),
            _ => Err(Error::Invalid),
        }
    }

    pub(super) fn uint(v: Value) -> Result<u64, Error> {
        match v {
            Value::Uint(n) => Ok(n),
            _ => Err(Error::Invalid),
        }
    }

    pub(super) fn small(v: Value) -> Result<u32, Error> {
        u32::try_from(uint(v)?).map_err(|_| Error::Invalid)
    }

    pub(super) fn flag(v: Value) -> Result<bool, Error> {
        match uint(v)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Invalid),
        }
    }

    pub(super) fn list(v: Value) -> Result<Vec<Value>, Error> {
        match v {
            Value::Array(a) => Ok(a),
            _ => Err(Error::Invalid),
        }
    }

    pub(super) fn seen(v: Value) -> Result<Seen, Error> {
        let mut parts = list(v)?.into_iter();
        match (parts.next(), parts.next(), parts.next()) {
            (Some(p), Some(h), None) => Ok(Seen {
                position: uint(p)?,
                head: fixed(h)?,
            }),
            _ => Err(Error::Invalid),
        }
    }

    pub(super) fn subject(v: Value) -> Result<Subject, Error> {
        let m = map(v)?;
        match m.as_slice() {
            [(1, Value::Uint(0))] => Ok(Subject::Everyone),
            [(1, Value::Uint(1)), (2, id)] => Ok(Subject::Role(fixed(id.clone())?)),
            [(1, Value::Uint(2)), (2, id)] => Ok(Subject::Person(fixed(id.clone())?)),
            _ => Err(Error::Invalid),
        }
    }

    pub(super) fn change(v: Value) -> Result<Change, Error> {
        let m = map(v)?;
        let kind = match m.first() {
            Some((1, Value::Uint(k))) => *k,
            _ => return Err(Error::Invalid),
        };
        let v = Value::Map(m);
        Ok(match kind {
            1 => {
                let [_, s, p] = fields(v, [1, 2, 3])?;
                Change::Member {
                    stay: fixed(s)?,
                    present: flag(p)?,
                }
            }
            2 => {
                let [_, d, p] = fields(v, [1, 2, 3])?;
                Change::Admin {
                    device: fixed(d)?,
                    present: flag(p)?,
                }
            }
            3 => {
                let [_, r, ver, ms] = fields(v, [1, 2, 3, 4])?;
                let members = list(ms)?.into_iter().map(fixed).collect::<Result<_, _>>()?;
                Change::Role {
                    role: fixed(r)?,
                    version: small(ver)?,
                    members,
                }
            }
            4 => {
                let [_, r, ver] = fields(v, [1, 2, 3])?;
                Change::RoleRemoved {
                    role: fixed(r)?,
                    version: small(ver)?,
                }
            }
            5 => {
                let [_, id, ver, bot, ability, to] = fields(v, [1, 2, 3, 4, 5, 6])?;
                let ability = match ability {
                    Value::Text(t) => t,
                    _ => return Err(Error::Invalid),
                };
                let to = list(to)?
                    .into_iter()
                    .map(subject)
                    .collect::<Result<_, _>>()?;
                Change::Right(Right {
                    id: fixed(id)?,
                    version: small(ver)?,
                    bot: fixed(bot)?,
                    ability,
                    to,
                })
            }
            6 => {
                let [_, r, ver] = fields(v, [1, 2, 3])?;
                Change::RightRevoked {
                    right: fixed(r)?,
                    version: small(ver)?,
                }
            }
            7 => {
                let [_, g, w] = fields(v, [1, 2, 3])?;
                Change::Fence {
                    generation: uint(g)?,
                    writer: fixed(w)?,
                }
            }
            device_format::KIND => device_format::decode(v)?,
            _ => return Err(Error::Invalid),
        })
    }
}

impl Entry {
    /// The whole entry, signature included, for storage and the wire.
    pub fn encode(&self) -> Vec<u8> {
        encode(&Value::Map(vec![
            (1, b(&self.group)),
            (2, b(&self.op)),
            (3, seen_value(&self.seen)),
            (4, b(self.author.as_bytes())),
            (5, change(&self.change)),
            (6, b(self.signature.as_bytes())),
        ]))
    }

    /// Read an encoded entry and check its signature.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let v = mousse_net_core::cbor::decode(bytes).map_err(|_| Error::Invalid)?;
        let [group, op, seen, author, c, sig] = read::fields(v, [1, 2, 3, 4, 5, 6])?;
        let author: [u8; 65] = read::fixed(author)?;
        let sig: [u8; 64] = read::fixed(sig)?;
        let entry = Self {
            group: read::fixed(group)?,
            op: read::fixed(op)?,
            seen: read::seen(seen)?,
            author: PublicKey::from_sec1(&author).map_err(|_| Error::Invalid)?,
            change: read::change(c)?,
            signature: RawSignature::from_slice(&sig).map_err(|_| Error::Invalid)?,
        };
        entry.verify()?;
        // One encoding only: what was read must be what would be written.
        if entry.encode() != bytes {
            return Err(Error::Invalid);
        }
        Ok(entry)
    }

    /// The bytes the author signs: everything but the signature.
    fn signed_bytes(
        group: &GroupId,
        op: &OpId,
        seen: &Seen,
        author: &PublicKey,
        c: &Change,
    ) -> Vec<u8> {
        encode(&Value::Map(vec![
            (1, b(group)),
            (2, b(op)),
            (3, seen_value(seen)),
            (4, b(author.as_bytes())),
            (5, change(c)),
        ]))
    }

    pub fn sign(
        key: &SoftwareKey,
        group: GroupId,
        op: OpId,
        seen: Seen,
        mut change: Change,
    ) -> Self {
        // Lists are kept in their encoded order, so a decoded entry equals this one.
        match &mut change {
            Change::Role { members, .. } => members.sort(),
            Change::Right(r) => r.to.sort(),
            _ => {}
        }
        let author = key.public_key();
        let bytes = Self::signed_bytes(&group, &op, &seen, &author, &change);
        let signature = key.sign_raw(&digest(ENTRY, &bytes));
        Self {
            group,
            op,
            seen,
            author,
            change,
            signature,
        }
    }

    pub fn verify(&self) -> Result<(), Error> {
        let bytes = Self::signed_bytes(
            &self.group,
            &self.op,
            &self.seen,
            &self.author,
            &self.change,
        );
        self.author
            .verify(&digest(ENTRY, &bytes), &self.signature)
            .map_err(|_| Error::Invalid)
    }

    /// The entry's identity: the canonical bytes its author signed. The
    /// signature is checked but is not part of it, so another valid encoding
    /// of the same signature can't make a second entry.
    pub fn hash(&self) -> Hash {
        let bytes = Self::signed_bytes(
            &self.group,
            &self.op,
            &self.seen,
            &self.author,
            &self.change,
        );
        digest(ENTRY, &bytes)
    }

    pub fn author_id(&self) -> DeviceId {
        self.author.fingerprint()
    }
}
