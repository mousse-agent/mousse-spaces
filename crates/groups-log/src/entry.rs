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
    /// The next writer generation. Appends under the old one fail after it.
    Fence {
        generation: u64,
    },
}

/// One signed change, made against the head its author saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub group: GroupId,
    pub op: OpId,
    /// The confirmed head the author saw. The keeper appends it only there.
    pub seen: Hash,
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
        Change::Fence { generation } => (7, vec![(2, Value::Uint(*generation))]),
    };
    fields.insert(0, (1, Value::Uint(kind)));
    Value::Map(fields)
}

impl Entry {
    /// The bytes the author signs: everything but the signature.
    fn signed_bytes(
        group: &GroupId,
        op: &OpId,
        seen: &Hash,
        author: &PublicKey,
        c: &Change,
    ) -> Vec<u8> {
        encode(&Value::Map(vec![
            (1, b(group)),
            (2, b(op)),
            (3, b(seen)),
            (4, b(author.as_bytes())),
            (5, change(c)),
        ]))
    }

    pub fn sign(key: &SoftwareKey, group: GroupId, op: OpId, seen: Hash, change: Change) -> Self {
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

    /// The entry's identity: its signed bytes and signature.
    pub fn hash(&self) -> Hash {
        let mut bytes = Self::signed_bytes(
            &self.group,
            &self.op,
            &self.seen,
            &self.author,
            &self.change,
        );
        bytes.extend_from_slice(self.signature.as_bytes());
        digest(ENTRY, &bytes)
    }

    pub fn author_id(&self) -> DeviceId {
        self.author.fingerprint()
    }
}
