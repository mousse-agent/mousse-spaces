//! A keeper or witness in another place, over TLS WebSocket.
//!
//! The same transport as Spaces: TLS 1.3 (aws-lc-rs) with a provisioned CA
//! and a pinned leaf SPKI, a WebSocket subprotocol, one canonical CBOR map
//! per binary message. `mousse-keeper` serves the other end.
//!
//! The server authenticates with its signing key: the service sends a nonce
//! and its own public key, the server signs both with its key, and only the
//! one key the service allows gets in. Every request then names its Group;
//! the first on each connection opens that Group's log with its genesis.
//!
//! **Only the writer submits.** Every append and send carries the writer's
//! signature ([`Signed`]). The keeper takes it only if that key's
//! fingerprint is the current `AccessState::writer`, and answers `Fenced`
//! otherwise, so a fenced or impostor server holding a channel can't submit.
//!
//! **Nothing a remote says is taken on trust.** Every receipt and head proof
//! is checked with the keeper's or witness's public key, against what was
//! asked (Group, op, message, nonce, content, readers), and confirmed entries
//! must follow one another. An answer that doesn't check out is
//! `Refused(Invalid)` and the connection is dropped, as an unanswered call is
//! `Unavailable`: in both cases nothing is confirmed. A witness confirms an
//! acknowledgement with a head proof at exactly the receipt's position and
//! head, bound to a fresh nonce, so an acknowledgement can't be made up
//! either.
//!
//! **Blocking.** [`Keeper`] and [`Witness`] are synchronous. Each remote owns a
//! dedicated current-thread Tokio runtime and blocks on it, one call at a
//! time. Call it from a blocking thread (`spawn_blocking`, a store thread),
//! never from inside an async task: `block_on` there panics.
//!
//! **Stale answers.** Every request has an ID the answer echoes. A late answer
//! to a call that timed out can't be read as another's: a call that times out
//! drops its connection, and a mismatched ID drops it too. Requests are
//! idempotent by op and message, so the caller retries.

use crate::entry::Entry;
use crate::fold::next_head;
use crate::keeper::{same_send, HeadProof, Keeper, KeeperError, Receipt, SendIntent, SendReceipt};
use crate::witness::Witness;
use crate::{digest, DeviceId, Error, GroupId, Hash, MessageId, OpId, Stay};
use mousse_net_core::cbor::{encode, Fields, Value};
use mousse_net_core::identity::{PublicKey, RawSignature, SoftwareKey};

/// WebSocket subprotocol.
pub const PROTOCOL: &str = "mousse.keeper.v0";
/// WebSocket path.
pub const PATH: &str = "/keeper/v0";
/// Largest message either side sends or accepts.
pub const FRAME: usize = 4 * 1024 * 1024;
/// Most confirmed entries in one answer.
pub const PAGE: usize = 256;
const HELLO: &[u8] = b"mousse keeper hello v0";
const SUBMIT: &[u8] = b"mousse keeper submission v0";
const SEND_ACK: &[u8] = b"mousse keeper send acknowledgement v0";

// Handshake kinds.
const CHALLENGE: u64 = 1;
const HELLO_KIND: u64 = 2;
const READY: u64 = 3;
// Request kinds.
const OPEN: u64 = 10;
const APPEND: u64 = 11;
const RECEIPT: u64 = 12;
const HEAD: u64 = 13;
const COMMIT_SEND: u64 = 14;
const SENT: u64 = 15;
const SINCE: u64 = 16;
const ACKNOWLEDGE: u64 = 20;
const WITNESS_HEAD: u64 = 21;
const WITNESS_SINCE: u64 = 22;
const ACKNOWLEDGE_SEND: u64 = 23;
// Answer kinds.
const OPENED: u64 = 50;
const A_RECEIPT: u64 = 51;
const A_MAYBE_RECEIPT: u64 = 52;
const A_HEAD: u64 = 53;
const A_SEND: u64 = 54;
const A_MAYBE_SEND: u64 = 55;
const A_ENTRIES: u64 = 56;
const A_ACKNOWLEDGED: u64 = 57;
const A_SEND_ACKNOWLEDGED: u64 = 58;
const A_FAILED: u64 = 59;

/// What a Group's log starts from. The service opens or creates the log with
/// it, and refuses a file made for another genesis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Genesis {
    pub group: GroupId,
    pub owner: PublicKey,
    pub owner_stay: Stay,
    pub writer: DeviceId,
}

/// Handshake frames, before any request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Handshake {
    /// Service to server: sign this nonce together with my key.
    Challenge { nonce: [u8; 32], service: PublicKey },
    /// Server to service.
    Hello {
        server: PublicKey,
        signature: RawSignature,
    },
    /// Service to server: requests may follow.
    Ready,
}

/// The bytes a server signs to authenticate to `service`.
fn hello_bytes(nonce: &[u8; 32], service: &PublicKey, server: &PublicKey) -> Hash {
    let mut b = nonce.to_vec();
    b.extend_from_slice(service.as_bytes());
    b.extend_from_slice(server.as_bytes());
    digest(HELLO, &b)
}

/// The server's answer to a challenge.
pub fn hello(key: &SoftwareKey, nonce: &[u8; 32], service: &PublicKey) -> Handshake {
    let server = key.public_key();
    Handshake::Hello {
        server,
        signature: key.sign_raw(&hello_bytes(nonce, service, &server)),
    }
}

/// Whether `hello` comes from `allowed`, for the challenge `nonce` of `service`.
pub fn check_hello(
    hello: &Handshake,
    nonce: &[u8; 32],
    service: &PublicKey,
    allowed: &PublicKey,
) -> Result<(), Error> {
    let Handshake::Hello { server, signature } = hello else {
        return Err(Error::Invalid);
    };
    if server != allowed {
        return Err(Error::NotAllowed);
    }
    server
        .verify(&hello_bytes(nonce, service, server), signature)
        .map_err(|_| Error::Invalid)
}

/// A submission signed by the writer that makes it. A keeper takes an
/// append or a send only from the current writer: the key's fingerprint
/// must be `AccessState::writer`. Holding an authenticated channel is not
/// enough, so a fenced or impostor server can't submit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signed {
    pub writer: PublicKey,
    pub signature: RawSignature,
}

fn append_bytes(entry: &Entry, generation: u64) -> Hash {
    let mut b = APPEND.to_be_bytes().to_vec();
    b.extend_from_slice(&entry.group);
    b.extend_from_slice(&entry.op);
    b.extend_from_slice(&entry.hash());
    b.extend_from_slice(&generation.to_be_bytes());
    digest(SUBMIT, &b)
}

fn send_bytes(intent: &SendIntent) -> Hash {
    let mut b = COMMIT_SEND.to_be_bytes().to_vec();
    b.extend_from_slice(&encode(&intent_value(intent)));
    digest(SUBMIT, &b)
}

impl Signed {
    pub fn append(writer: &SoftwareKey, entry: &Entry, generation: u64) -> Self {
        Self {
            writer: writer.public_key(),
            signature: writer.sign_raw(&append_bytes(entry, generation)),
        }
    }

    pub fn send(writer: &SoftwareKey, intent: &SendIntent) -> Self {
        Self {
            writer: writer.public_key(),
            signature: writer.sign_raw(&send_bytes(intent)),
        }
    }

    fn check(&self, bytes: &Hash) -> Result<DeviceId, Error> {
        self.writer
            .verify(bytes, &self.signature)
            .map_err(|_| Error::Invalid)?;
        Ok(self.writer.fingerprint())
    }

    /// The device that signed this append, if the signature holds.
    pub fn check_append(&self, entry: &Entry, generation: u64) -> Result<DeviceId, Error> {
        self.check(&append_bytes(entry, generation))
    }

    /// The device that signed this send, if the signature holds.
    pub fn check_send(&self, intent: &SendIntent) -> Result<DeviceId, Error> {
        self.check(&send_bytes(intent))
    }
}

fn send_ack_bytes(receipt: &SendReceipt, nonce: &[u8; 32]) -> Hash {
    let mut b = encode(&send_value(receipt));
    b.extend_from_slice(nonce);
    digest(SEND_ACK, &b)
}

/// A witness's confirmation that it durably holds `receipt`, bound to the
/// asker's nonce, under the witness's own key.
pub fn sign_send_ack(
    witness: &SoftwareKey,
    receipt: &SendReceipt,
    nonce: &[u8; 32],
) -> RawSignature {
    witness.sign_raw(&send_ack_bytes(receipt, nonce))
}

pub fn check_send_ack(
    witness: &PublicKey,
    receipt: &SendReceipt,
    nonce: &[u8; 32],
    signature: &RawSignature,
) -> Result<(), Error> {
    witness
        .verify(&send_ack_bytes(receipt, nonce), signature)
        .map_err(|_| Error::Invalid)
}

/// A call to a keeper (`Open` to `Since`) or a witness (`Open`, then the rest).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Open(Genesis),
    Append {
        entry: Entry,
        generation: u64,
        by: Signed,
    },
    Receipt {
        group: GroupId,
        op: OpId,
    },
    Head {
        group: GroupId,
        nonce: [u8; 32],
    },
    CommitSend {
        intent: SendIntent,
        by: Signed,
    },
    Sent {
        group: GroupId,
        message: MessageId,
    },
    Since {
        group: GroupId,
        position: u64,
    },
    /// Acknowledge, then prove the head at `nonce`.
    Acknowledge {
        entry: Entry,
        receipt: Receipt,
        nonce: [u8; 32],
    },
    WitnessHead {
        group: GroupId,
        nonce: [u8; 32],
    },
    WitnessSince {
        group: GroupId,
        position: u64,
    },
    /// Hold a committed send, then sign it with `nonce`.
    AcknowledgeSend {
        receipt: SendReceipt,
        nonce: [u8; 32],
    },
}

impl Request {
    pub fn group(&self) -> GroupId {
        match self {
            Request::Open(g) => g.group,
            Request::Append { entry, .. } => entry.group,
            Request::CommitSend { intent, .. } => intent.group,
            Request::Acknowledge { receipt, .. } => receipt.group,
            Request::AcknowledgeSend { receipt, .. } => receipt.intent.group,
            Request::Receipt { group, .. }
            | Request::Head { group, .. }
            | Request::Sent { group, .. }
            | Request::Since { group, .. }
            | Request::WitnessHead { group, .. }
            | Request::WitnessSince { group, .. } => *group,
        }
    }
}

/// What a service answers. Checked by the caller before use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Opened,
    Receipt(Receipt),
    MaybeReceipt(Option<Receipt>),
    Head(HeadProof),
    Send(SendReceipt),
    MaybeSend(Option<SendReceipt>),
    /// Confirmed entries; `more` when the page was cut short.
    Entries {
        entries: Vec<(Entry, Receipt)>,
        more: bool,
    },
    /// The witness's head proof right after it acknowledged.
    Acknowledged(HeadProof),
    /// The witness's signature over the send receipt and the nonce.
    SendAcknowledged(RawSignature),
    Failed(KeeperError),
}

fn invalid<E>(_: E) -> Error {
    Error::Invalid
}

fn b(bytes: &[u8]) -> Value {
    Value::Bytes(bytes.to_vec())
}

fn key(f: &mut Fields, k: u64) -> Result<PublicKey, Error> {
    PublicKey::from_sec1(&f.fixed::<65>(k).map_err(invalid)?).map_err(invalid)
}

fn signature(f: &mut Fields, k: u64) -> Result<RawSignature, Error> {
    RawSignature::from_slice(&f.fixed::<64>(k).map_err(invalid)?).map_err(invalid)
}

fn fixed<const N: usize>(v: Value) -> Result<[u8; N], Error> {
    match v {
        Value::Bytes(b) => b.try_into().map_err(invalid),
        _ => Err(Error::Invalid),
    }
}

fn entry(f: &mut Fields, k: u64) -> Result<Entry, Error> {
    Entry::decode(&f.bytes(k).map_err(invalid)?)
}

fn flag(n: u64) -> Result<bool, Error> {
    match n {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::Invalid),
    }
}

fn receipt_value(r: &Receipt) -> Value {
    Value::Map(vec![
        (1, b(&r.group)),
        (2, b(&r.op)),
        (3, Value::Uint(r.position)),
        (4, b(&r.prev)),
        (5, b(&r.entry)),
        (6, b(&r.head)),
        (7, Value::Uint(r.generation)),
        (8, b(r.signature.as_bytes())),
    ])
}

fn receipt_from(v: Value) -> Result<Receipt, Error> {
    let mut f = Fields::from_value(v).map_err(invalid)?;
    let r = Receipt {
        group: f.fixed(1).map_err(invalid)?,
        op: f.fixed(2).map_err(invalid)?,
        position: f.uint(3).map_err(invalid)?,
        prev: f.fixed(4).map_err(invalid)?,
        entry: f.fixed(5).map_err(invalid)?,
        head: f.fixed(6).map_err(invalid)?,
        generation: f.uint(7).map_err(invalid)?,
        signature: signature(&mut f, 8)?,
    };
    f.finish().map_err(invalid)?;
    Ok(r)
}

fn proof_value(p: &HeadProof) -> Value {
    Value::Map(vec![
        (1, b(&p.group)),
        (2, Value::Uint(p.position)),
        (3, b(&p.head)),
        (4, Value::Uint(p.generation)),
        (5, b(&p.nonce)),
        (6, b(p.signature.as_bytes())),
    ])
}

fn proof_from(v: Value) -> Result<HeadProof, Error> {
    let mut f = Fields::from_value(v).map_err(invalid)?;
    let p = HeadProof {
        group: f.fixed(1).map_err(invalid)?,
        position: f.uint(2).map_err(invalid)?,
        head: f.fixed(3).map_err(invalid)?,
        generation: f.uint(4).map_err(invalid)?,
        nonce: f.fixed(5).map_err(invalid)?,
        signature: signature(&mut f, 6)?,
    };
    f.finish().map_err(invalid)?;
    Ok(p)
}

fn intent_value(i: &SendIntent) -> Value {
    Value::Map(vec![
        (1, b(&i.group)),
        (2, b(&i.message)),
        (3, b(&i.content)),
        (4, Value::Array(i.readers.iter().map(|r| b(r)).collect())),
        (5, b(&i.head)),
        (6, Value::Uint(i.generation)),
    ])
}

fn intent_from(v: Value) -> Result<SendIntent, Error> {
    let mut f = Fields::from_value(v).map_err(invalid)?;
    let i = SendIntent {
        group: f.fixed(1).map_err(invalid)?,
        message: f.fixed(2).map_err(invalid)?,
        content: f.fixed(3).map_err(invalid)?,
        readers: f
            .array(4)
            .map_err(invalid)?
            .into_iter()
            .map(fixed)
            .collect::<Result<_, _>>()?,
        head: f.fixed(5).map_err(invalid)?,
        generation: f.uint(6).map_err(invalid)?,
    };
    f.finish().map_err(invalid)?;
    Ok(i)
}

fn send_value(s: &SendReceipt) -> Value {
    Value::Map(vec![
        (1, intent_value(&s.intent)),
        (2, Value::Uint(s.position)),
        (3, b(s.signature.as_bytes())),
    ])
}

fn send_from(v: Value) -> Result<SendReceipt, Error> {
    let mut f = Fields::from_value(v).map_err(invalid)?;
    let s = SendReceipt {
        intent: intent_from(f.required(1).map_err(invalid)?)?,
        position: f.uint(2).map_err(invalid)?,
        signature: signature(&mut f, 3)?,
    };
    f.finish().map_err(invalid)?;
    Ok(s)
}

fn entries_value(entries: &[(Entry, Receipt)]) -> Value {
    Value::Array(
        entries
            .iter()
            .map(|(e, r)| Value::Map(vec![(1, b(&e.encode())), (2, receipt_value(r))]))
            .collect(),
    )
}

fn entries_from(v: Value) -> Result<Vec<(Entry, Receipt)>, Error> {
    let Value::Array(items) = v else {
        return Err(Error::Invalid);
    };
    items
        .into_iter()
        .map(|item| {
            let mut f = Fields::from_value(item).map_err(invalid)?;
            let e = entry(&mut f, 1)?;
            let r = receipt_from(f.required(2).map_err(invalid)?)?;
            f.finish().map_err(invalid)?;
            Ok((e, r))
        })
        .collect()
}

fn error_code(e: &Error) -> u64 {
    match e {
        Error::Invalid => 1,
        Error::OutOfOrder => 2,
        Error::NotAllowed => 3,
        Error::StaleVersion => 4,
        Error::Unconfirmed => 5,
    }
}

fn error_from(n: u64) -> Result<Error, Error> {
    Ok(match n {
        1 => Error::Invalid,
        2 => Error::OutOfOrder,
        3 => Error::NotAllowed,
        4 => Error::StaleVersion,
        5 => Error::Unconfirmed,
        _ => return Err(Error::Invalid),
    })
}

impl Handshake {
    pub fn encode(&self) -> Vec<u8> {
        encode(&Value::Map(match self {
            Handshake::Challenge { nonce, service } => vec![
                (0, Value::Uint(CHALLENGE)),
                (1, b(nonce)),
                (2, b(service.as_bytes())),
            ],
            Handshake::Hello { server, signature } => vec![
                (0, Value::Uint(HELLO_KIND)),
                (1, b(server.as_bytes())),
                (2, b(signature.as_bytes())),
            ],
            Handshake::Ready => vec![(0, Value::Uint(READY))],
        }))
    }

    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::decode(raw).map_err(invalid)?;
        let h = match f.uint(0).map_err(invalid)? {
            CHALLENGE => Handshake::Challenge {
                nonce: f.fixed(1).map_err(invalid)?,
                service: key(&mut f, 2)?,
            },
            HELLO_KIND => Handshake::Hello {
                server: key(&mut f, 1)?,
                signature: signature(&mut f, 2)?,
            },
            READY => Handshake::Ready,
            _ => return Err(Error::Invalid),
        };
        f.finish().map_err(invalid)?;
        Ok(h)
    }
}

/// `{0: kind, 1: id, 2: group, 3..: fields}`.
pub fn encode_request(id: u64, request: &Request) -> Vec<u8> {
    let (kind, rest): (u64, Vec<Value>) = match request {
        Request::Open(g) => (
            OPEN,
            vec![b(g.owner.as_bytes()), b(&g.owner_stay), b(&g.writer)],
        ),
        Request::Append {
            entry,
            generation,
            by,
        } => (
            APPEND,
            vec![
                b(&entry.encode()),
                Value::Uint(*generation),
                b(by.writer.as_bytes()),
                b(by.signature.as_bytes()),
            ],
        ),
        Request::Receipt { op, .. } => (RECEIPT, vec![b(op)]),
        Request::Head { nonce, .. } => (HEAD, vec![b(nonce)]),
        Request::CommitSend { intent, by } => (
            COMMIT_SEND,
            vec![
                intent_value(intent),
                b(by.writer.as_bytes()),
                b(by.signature.as_bytes()),
            ],
        ),
        Request::Sent { message, .. } => (SENT, vec![b(message)]),
        Request::Since { position, .. } => (SINCE, vec![Value::Uint(*position)]),
        Request::Acknowledge {
            entry,
            receipt,
            nonce,
        } => (
            ACKNOWLEDGE,
            vec![b(&entry.encode()), receipt_value(receipt), b(nonce)],
        ),
        Request::WitnessHead { nonce, .. } => (WITNESS_HEAD, vec![b(nonce)]),
        Request::WitnessSince { position, .. } => (WITNESS_SINCE, vec![Value::Uint(*position)]),
        Request::AcknowledgeSend { receipt, nonce } => {
            (ACKNOWLEDGE_SEND, vec![send_value(receipt), b(nonce)])
        }
    };
    let mut map = vec![
        (0, Value::Uint(kind)),
        (1, Value::Uint(id)),
        (2, b(&request.group())),
    ];
    map.extend((3..).zip(rest));
    encode(&Value::Map(map))
}

/// Read a request strictly: every field present, none unknown, and the Group
/// of nested records equal to the one named.
pub fn decode_request(raw: &[u8]) -> Result<(u64, Request), Error> {
    let mut f = Fields::decode(raw).map_err(invalid)?;
    let kind = f.uint(0).map_err(invalid)?;
    let id = f.uint(1).map_err(invalid)?;
    let group: GroupId = f.fixed(2).map_err(invalid)?;
    let request = match kind {
        OPEN => Request::Open(Genesis {
            group,
            owner: key(&mut f, 3)?,
            owner_stay: f.fixed(4).map_err(invalid)?,
            writer: f.fixed(5).map_err(invalid)?,
        }),
        APPEND => Request::Append {
            entry: entry(&mut f, 3)?,
            generation: f.uint(4).map_err(invalid)?,
            by: Signed {
                writer: key(&mut f, 5)?,
                signature: signature(&mut f, 6)?,
            },
        },
        RECEIPT => Request::Receipt {
            group,
            op: f.fixed(3).map_err(invalid)?,
        },
        HEAD => Request::Head {
            group,
            nonce: f.fixed(3).map_err(invalid)?,
        },
        COMMIT_SEND => Request::CommitSend {
            intent: intent_from(f.required(3).map_err(invalid)?)?,
            by: Signed {
                writer: key(&mut f, 4)?,
                signature: signature(&mut f, 5)?,
            },
        },
        SENT => Request::Sent {
            group,
            message: f.fixed(3).map_err(invalid)?,
        },
        SINCE => Request::Since {
            group,
            position: f.uint(3).map_err(invalid)?,
        },
        ACKNOWLEDGE => {
            let entry = entry(&mut f, 3)?;
            let receipt = receipt_from(f.required(4).map_err(invalid)?)?;
            if entry.group != group {
                return Err(Error::Invalid);
            }
            Request::Acknowledge {
                entry,
                receipt,
                nonce: f.fixed(5).map_err(invalid)?,
            }
        }
        WITNESS_HEAD => Request::WitnessHead {
            group,
            nonce: f.fixed(3).map_err(invalid)?,
        },
        WITNESS_SINCE => Request::WitnessSince {
            group,
            position: f.uint(3).map_err(invalid)?,
        },
        ACKNOWLEDGE_SEND => Request::AcknowledgeSend {
            receipt: send_from(f.required(3).map_err(invalid)?)?,
            nonce: f.fixed(4).map_err(invalid)?,
        },
        _ => return Err(Error::Invalid),
    };
    f.finish().map_err(invalid)?;
    if request.group() != group {
        return Err(Error::Invalid);
    }
    Ok((id, request))
}

/// `{0: kind, 1: id, 2..: fields}`.
pub fn encode_answer(id: u64, answer: &Answer) -> Vec<u8> {
    let mut map = vec![(1, Value::Uint(id))];
    let kind = match answer {
        Answer::Opened => OPENED,
        Answer::Receipt(r) => {
            map.push((2, receipt_value(r)));
            A_RECEIPT
        }
        Answer::MaybeReceipt(r) => {
            map.extend(r.as_ref().map(|r| (2, receipt_value(r))));
            A_MAYBE_RECEIPT
        }
        Answer::Head(p) => {
            map.push((2, proof_value(p)));
            A_HEAD
        }
        Answer::Send(s) => {
            map.push((2, send_value(s)));
            A_SEND
        }
        Answer::MaybeSend(s) => {
            map.extend(s.as_ref().map(|s| (2, send_value(s))));
            A_MAYBE_SEND
        }
        Answer::Entries { entries, more } => {
            map.push((2, entries_value(entries)));
            map.push((3, Value::Uint(u64::from(*more))));
            A_ENTRIES
        }
        Answer::Acknowledged(p) => {
            map.push((2, proof_value(p)));
            A_ACKNOWLEDGED
        }
        Answer::SendAcknowledged(sig) => {
            map.push((2, b(sig.as_bytes())));
            A_SEND_ACKNOWLEDGED
        }
        Answer::Failed(e) => {
            let code = match e {
                KeeperError::Stale { head, generation } => {
                    map.push((3, b(head)));
                    map.push((4, Value::Uint(*generation)));
                    1
                }
                KeeperError::Fenced { generation } => {
                    map.push((4, Value::Uint(*generation)));
                    2
                }
                KeeperError::Conflict => 3,
                KeeperError::RolledBack => 4,
                KeeperError::Refused(reason) => {
                    map.push((5, Value::Uint(error_code(reason))));
                    5
                }
                KeeperError::Unavailable => 6,
            };
            map.insert(1, (2, Value::Uint(code)));
            A_FAILED
        }
    };
    map.insert(0, (0, Value::Uint(kind)));
    encode(&Value::Map(map))
}

pub fn decode_answer(raw: &[u8]) -> Result<(u64, Answer), Error> {
    let mut f = Fields::decode(raw).map_err(invalid)?;
    let kind = f.uint(0).map_err(invalid)?;
    let id = f.uint(1).map_err(invalid)?;
    let answer = match kind {
        OPENED => Answer::Opened,
        A_RECEIPT => Answer::Receipt(receipt_from(f.required(2).map_err(invalid)?)?),
        A_MAYBE_RECEIPT => Answer::MaybeReceipt(f.optional(2).map(receipt_from).transpose()?),
        A_HEAD => Answer::Head(proof_from(f.required(2).map_err(invalid)?)?),
        A_SEND => Answer::Send(send_from(f.required(2).map_err(invalid)?)?),
        A_MAYBE_SEND => Answer::MaybeSend(f.optional(2).map(send_from).transpose()?),
        A_ENTRIES => Answer::Entries {
            entries: entries_from(f.required(2).map_err(invalid)?)?,
            more: flag(f.uint(3).map_err(invalid)?)?,
        },
        A_ACKNOWLEDGED => Answer::Acknowledged(proof_from(f.required(2).map_err(invalid)?)?),
        A_SEND_ACKNOWLEDGED => Answer::SendAcknowledged(signature(&mut f, 2)?),
        A_FAILED => Answer::Failed(match f.uint(2).map_err(invalid)? {
            1 => KeeperError::Stale {
                head: f.fixed(3).map_err(invalid)?,
                generation: f.uint(4).map_err(invalid)?,
            },
            2 => KeeperError::Fenced {
                generation: f.uint(4).map_err(invalid)?,
            },
            3 => KeeperError::Conflict,
            4 => KeeperError::RolledBack,
            5 => KeeperError::Refused(error_from(f.uint(5).map_err(invalid)?)?),
            6 => KeeperError::Unavailable,
            _ => return Err(Error::Invalid),
        }),
        _ => return Err(Error::Invalid),
    };
    f.finish().map_err(invalid)?;
    Ok((id, answer))
}

// ---------------------------------------------------------------------------
// Checking answers. Each returns `Refused(Invalid)` on anything off.

fn refuse<E>(_: E) -> KeeperError {
    KeeperError::Refused(Error::Invalid)
}

fn ensure(ok: bool) -> Result<(), KeeperError> {
    if ok {
        Ok(())
    } else {
        Err(KeeperError::Refused(Error::Invalid))
    }
}

/// A keeper receipt for `op` in `group`, signed by `keeper`, with its head
/// following from its `prev` and entry hash.
fn check_receipt(
    r: &Receipt,
    keeper: &PublicKey,
    group: &GroupId,
    op: &OpId,
) -> Result<(), KeeperError> {
    r.verify(keeper).map_err(refuse)?;
    ensure(&r.group == group && &r.op == op && r.head == next_head(&r.prev, &r.entry))
}

/// The receipt of this exact entry.
fn check_entry_receipt(
    entry: &Entry,
    r: &Receipt,
    keeper: &PublicKey,
    group: &GroupId,
) -> Result<(), KeeperError> {
    ensure(entry.group == *group && r.entry == entry.hash())?;
    check_receipt(r, keeper, group, &entry.op)
}

fn check_proof(
    p: &HeadProof,
    signer: &PublicKey,
    group: &GroupId,
    nonce: &[u8; 32],
) -> Result<(), KeeperError> {
    p.verify(signer).map_err(refuse)?;
    ensure(&p.group == group && &p.nonce == nonce)
}

fn check_send(
    s: &SendReceipt,
    keeper: &PublicKey,
    group: &GroupId,
    message: &MessageId,
) -> Result<(), KeeperError> {
    s.verify(keeper).map_err(refuse)?;
    ensure(&s.intent.group == group && &s.intent.message == message)
}

/// Confirmed entries right after `position`, each with its keeper's receipt,
/// one following the other.
fn check_page(
    entries: &[(Entry, Receipt)],
    keeper: &PublicKey,
    group: &GroupId,
    position: u64,
    prev: Option<Hash>,
) -> Result<(), KeeperError> {
    let mut prev = prev;
    for (n, (entry, r)) in (1u64..).zip(entries) {
        check_entry_receipt(entry, r, keeper, group)?;
        ensure(
            r.position
                == position
                    .checked_add(n)
                    .ok_or(KeeperError::Refused(Error::Invalid))?,
        )?;
        if let Some(p) = prev {
            ensure(r.prev == p)?;
        }
        prev = Some(r.head);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The client link.

mod link {
    use super::{
        decode_answer, encode_request, Answer, Genesis, Handshake, Request, FRAME, PATH, PROTOCOL,
    };
    use crate::keeper::KeeperError;
    use futures_util::{SinkExt, StreamExt};
    use mousse_net_core::identity::{PublicKey, SoftwareKey};
    use sha2::{Digest, Sha256};
    use std::{io, net::SocketAddr, sync::Arc, sync::Mutex, time::Duration};
    use tokio::{
        net::{lookup_host, TcpStream},
        time::timeout,
    };
    use tokio_rustls::{
        client::TlsStream,
        rustls::{
            self,
            pki_types::{CertificateDer, ServerName},
        },
        TlsConnector,
    };
    use tokio_tungstenite::{
        client_async_with_config,
        tungstenite::{client::IntoClientRequest, protocol::WebSocketConfig, Message},
        WebSocketStream,
    };

    /// How long one connection or one call may take.
    const TIMEOUT: Duration = Duration::from_secs(10);

    type Socket = WebSocketStream<TlsStream<TcpStream>>;

    /// Where a keeper or witness is, and how to know it: a provisioned CA
    /// certificate (DER) and the SHA-256 of its leaf's SubjectPublicKeyInfo,
    /// as `Trust::Pinned` in spaces-client.
    #[derive(Clone, Debug)]
    pub struct Endpoint {
        /// A DNS name or an IP address.
        pub host: String,
        pub port: u16,
        pub ca: Vec<u8>,
        pub spki: [u8; 32],
    }

    fn unavailable<E>(_: E) -> KeeperError {
        KeeperError::Unavailable
    }

    fn pin(certificate: &[u8]) -> Option<[u8; 32]> {
        let der = CertificateDer::from(certificate);
        let cert = webpki::EndEntityCert::try_from(&der).ok()?;
        Some(Sha256::digest(cert.subject_public_key_info().as_ref()).into())
    }

    struct Live {
        socket: Option<Socket>,
        next: u64,
    }

    /// One authenticated connection, opened when needed and dropped on any
    /// failure.
    pub(super) struct Link {
        endpoint: Endpoint,
        /// The key the service must announce.
        service: PublicKey,
        signer: SoftwareKey,
        genesis: Genesis,
        runtime: tokio::runtime::Runtime,
        live: Mutex<Live>,
    }

    impl Link {
        pub(super) fn new(
            endpoint: Endpoint,
            service: PublicKey,
            signer: SoftwareKey,
            genesis: Genesis,
        ) -> io::Result<Self> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            Ok(Self {
                endpoint,
                service,
                signer,
                genesis,
                runtime,
                live: Mutex::new(Live {
                    socket: None,
                    next: 0,
                }),
            })
        }

        /// One request and its answer. A `Failed` answer keeps the
        /// connection; anything else that goes wrong drops it.
        pub(super) fn call(&self, request: &Request) -> Result<Answer, KeeperError> {
            let mut live = self.live.lock().unwrap_or_else(|e| e.into_inner());
            let live = &mut *live;
            let out = self.runtime.block_on(async {
                if live.socket.is_none() {
                    let socket = timeout(TIMEOUT, self.connect(&mut live.next))
                        .await
                        .map_err(unavailable)??;
                    live.socket = Some(socket);
                }
                let Some(socket) = live.socket.as_mut() else {
                    return Err(KeeperError::Unavailable);
                };
                live.next += 1;
                timeout(TIMEOUT, exchange(socket, live.next, request))
                    .await
                    .map_err(unavailable)?
            });
            match out {
                Ok(Answer::Failed(e)) => Err(e),
                Ok(answer) => Ok(answer),
                Err(e) => {
                    live.socket = None;
                    Err(e)
                }
            }
        }

        async fn connect(&self, next: &mut u64) -> Result<Socket, KeeperError> {
            let mut socket = self.dial().await?;
            let Handshake::Challenge { nonce, service } =
                Handshake::decode(&recv(&mut socket).await?).map_err(super::refuse)?
            else {
                return Err(KeeperError::Refused(crate::Error::Invalid));
            };
            if service != self.service {
                return Err(KeeperError::Refused(crate::Error::Invalid));
            }
            let hello = super::hello(&self.signer, &nonce, &service);
            send(&mut socket, hello.encode()).await?;
            match Handshake::decode(&recv(&mut socket).await?) {
                Ok(Handshake::Ready) => {}
                _ => return Err(KeeperError::Unavailable),
            }
            *next += 1;
            match exchange(&mut socket, *next, &Request::Open(self.genesis)).await? {
                Answer::Opened => Ok(socket),
                Answer::Failed(e) => Err(e),
                _ => Err(KeeperError::Refused(crate::Error::Invalid)),
            }
        }

        /// TCP, pinned TLS 1.3 and the WebSocket upgrade, as spaces-client.
        async fn dial(&self) -> Result<Socket, KeeperError> {
            let Endpoint {
                host,
                port,
                ca,
                spki,
            } = &self.endpoint;
            let name = ServerName::try_from(host.clone()).map_err(unavailable)?;
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(CertificateDer::from(ca.clone()))
                .map_err(unavailable)?;
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(unavailable)?
            .with_root_certificates(roots)
            .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(config));
            let addrs: Vec<SocketAddr> = lookup_host((host.as_str(), *port))
                .await
                .map_err(unavailable)?
                .collect();
            let authority = match host.parse::<std::net::Ipv6Addr>() {
                Ok(_) => format!("[{host}]:{port}"),
                Err(_) => format!("{host}:{port}"),
            };
            let mut last = KeeperError::Unavailable;
            for addr in addrs {
                let Ok(stream) = TcpStream::connect(addr).await else {
                    continue;
                };
                let Ok(tls) = connector.connect(name.clone(), stream).await else {
                    continue;
                };
                let leaf = tls
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|chain| chain.first());
                if leaf.and_then(|der| pin(der.as_ref())) != Some(*spki) {
                    last = KeeperError::Refused(crate::Error::Invalid);
                    continue;
                }
                let mut request = format!("wss://{authority}{PATH}")
                    .into_client_request()
                    .map_err(unavailable)?;
                request.headers_mut().insert(
                    "sec-websocket-protocol",
                    PROTOCOL.parse().expect("fixed token"),
                );
                let config = WebSocketConfig::default()
                    .max_frame_size(Some(FRAME))
                    .max_message_size(Some(FRAME))
                    .max_write_buffer_size(2 * FRAME);
                let Ok((socket, response)) =
                    client_async_with_config(request, tls, Some(config)).await
                else {
                    continue;
                };
                if response
                    .headers()
                    .get("sec-websocket-protocol")
                    .map(|v| v.as_bytes())
                    != Some(PROTOCOL.as_bytes())
                    || response.headers().contains_key("sec-websocket-extensions")
                {
                    last = KeeperError::Refused(crate::Error::Invalid);
                    continue;
                }
                return Ok(socket);
            }
            Err(last)
        }
    }

    async fn send(socket: &mut Socket, raw: Vec<u8>) -> Result<(), KeeperError> {
        socket
            .send(Message::Binary(raw.into()))
            .await
            .map_err(unavailable)
    }

    /// The next binary message. Pings are answered by the socket itself.
    async fn recv(socket: &mut Socket) -> Result<Vec<u8>, KeeperError> {
        loop {
            match socket.next().await {
                Some(Ok(Message::Binary(raw))) => return Ok(raw.to_vec()),
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                _ => return Err(KeeperError::Unavailable),
            }
        }
    }

    /// Send `request` as `id` and read its answer. Any other ID is a stale
    /// answer: the caller drops the connection.
    async fn exchange(
        socket: &mut Socket,
        id: u64,
        request: &Request,
    ) -> Result<Answer, KeeperError> {
        send(socket, encode_request(id, request)).await?;
        let (answered, answer) = decode_answer(&recv(socket).await?).map_err(super::refuse)?;
        if answered != id {
            return Err(KeeperError::Unavailable);
        }
        Ok(answer)
    }
}

pub use link::Endpoint;

fn wrong<T>() -> Result<T, KeeperError> {
    Err(KeeperError::Refused(Error::Invalid))
}

/// Confirmed entries after `position`, page by page, each page checked.
fn since(
    link: &link::Link,
    keeper: &PublicKey,
    group: GroupId,
    position: u64,
    witness: bool,
) -> Result<Vec<(Entry, Receipt)>, KeeperError> {
    let mut all: Vec<(Entry, Receipt)> = Vec::new();
    loop {
        let at = position
            .checked_add(all.len() as u64)
            .ok_or(KeeperError::Refused(Error::Invalid))?;
        let request = if witness {
            Request::WitnessSince {
                group,
                position: at,
            }
        } else {
            Request::Since {
                group,
                position: at,
            }
        };
        let Answer::Entries { entries, more } = link.call(&request)? else {
            return wrong();
        };
        let prev = all.last().map(|(_, r)| r.head);
        check_page(&entries, keeper, &group, at, prev)?;
        // A page cut short must still move forward.
        ensure(!more || !entries.is_empty())?;
        all.extend(entries);
        if !more {
            return Ok(all);
        }
    }
}

/// A keeper in another place. Every answer is checked with `keeper`'s key.
pub struct RemoteKeeper {
    link: link::Link,
    keeper: PublicKey,
    group: GroupId,
    /// Signs every append and send. Its fingerprint must be the current
    /// writer, or the keeper answers `Fenced`.
    writer: SoftwareKey,
}

impl RemoteKeeper {
    /// Nothing is dialed yet: the first call connects, authenticates as
    /// `server` and opens the Group's log with `genesis`. Appends and sends
    /// are signed with `writer`, which may be the same key as `server`.
    pub fn new(
        endpoint: Endpoint,
        keeper: PublicKey,
        server: SoftwareKey,
        writer: SoftwareKey,
        genesis: Genesis,
    ) -> std::io::Result<Self> {
        Ok(Self {
            link: link::Link::new(endpoint, keeper, server, genesis)?,
            keeper,
            group: genesis.group,
            writer,
        })
    }

    pub fn public_key(&self) -> PublicKey {
        self.keeper
    }
}

impl Keeper for RemoteKeeper {
    fn append(&mut self, entry: &Entry, generation: u64) -> Result<Receipt, KeeperError> {
        ensure(entry.group == self.group)?;
        let request = Request::Append {
            entry: entry.clone(),
            generation,
            by: Signed::append(&self.writer, entry, generation),
        };
        let Answer::Receipt(r) = self.link.call(&request)? else {
            return wrong();
        };
        check_entry_receipt(entry, &r, &self.keeper, &self.group)?;
        Ok(r)
    }

    fn receipt(&self, op: &OpId) -> Result<Option<Receipt>, KeeperError> {
        let request = Request::Receipt {
            group: self.group,
            op: *op,
        };
        let Answer::MaybeReceipt(r) = self.link.call(&request)? else {
            return wrong();
        };
        if let Some(r) = &r {
            check_receipt(r, &self.keeper, &self.group, op)?;
        }
        Ok(r)
    }

    fn head(&self, nonce: [u8; 32]) -> Result<HeadProof, KeeperError> {
        let request = Request::Head {
            group: self.group,
            nonce,
        };
        let Answer::Head(p) = self.link.call(&request)? else {
            return wrong();
        };
        check_proof(&p, &self.keeper, &self.group, &nonce)?;
        Ok(p)
    }

    fn commit_send(&mut self, intent: &SendIntent) -> Result<SendReceipt, KeeperError> {
        ensure(intent.group == self.group)?;
        let request = Request::CommitSend {
            intent: intent.clone(),
            by: Signed::send(&self.writer, intent),
        };
        let Answer::Send(s) = self.link.call(&request)? else {
            return wrong();
        };
        check_send(&s, &self.keeper, &self.group, &intent.message)?;
        // A replay may name an older head, never other content or readers.
        ensure(same_send(&s.intent, intent))?;
        Ok(s)
    }

    fn sent(&self, message: &MessageId) -> Result<Option<SendReceipt>, KeeperError> {
        let request = Request::Sent {
            group: self.group,
            message: *message,
        };
        let Answer::MaybeSend(s) = self.link.call(&request)? else {
            return wrong();
        };
        if let Some(s) = &s {
            check_send(s, &self.keeper, &self.group, message)?;
        }
        Ok(s)
    }

    fn since(&self, position: u64) -> Result<Vec<(Entry, Receipt)>, KeeperError> {
        since(&self.link, &self.keeper, self.group, position, false)
    }
}

/// A witness in another place. Its head proofs are checked with `witness`'s
/// key; the entries it holds carry the keeper's receipts, checked with
/// `keeper`'s.
pub struct RemoteWitness {
    link: link::Link,
    witness: PublicKey,
    keeper: PublicKey,
    group: GroupId,
}

impl RemoteWitness {
    pub fn new(
        endpoint: Endpoint,
        witness: PublicKey,
        keeper: PublicKey,
        server: SoftwareKey,
        genesis: Genesis,
    ) -> std::io::Result<Self> {
        Ok(Self {
            link: link::Link::new(endpoint, witness, server, genesis)?,
            witness,
            keeper,
            group: genesis.group,
        })
    }
}

impl Witness for RemoteWitness {
    /// Confirmed only by the witness's own head proof at exactly this
    /// receipt's position and head, bound to a fresh nonce.
    fn acknowledge(&mut self, entry: &Entry, receipt: &Receipt) -> Result<(), KeeperError> {
        check_entry_receipt(entry, receipt, &self.keeper, &self.group)?;
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|_| KeeperError::Unavailable)?;
        let request = Request::Acknowledge {
            entry: entry.clone(),
            receipt: receipt.clone(),
            nonce,
        };
        let Answer::Acknowledged(p) = self.link.call(&request)? else {
            return wrong();
        };
        check_proof(&p, &self.witness, &self.group, &nonce)?;
        ensure(p.position == receipt.position && p.head == receipt.head)
    }

    /// Confirmed only by the witness's signature over this exact receipt
    /// and a fresh nonce.
    fn acknowledge_send(&mut self, receipt: &SendReceipt) -> Result<(), KeeperError> {
        check_send(receipt, &self.keeper, &self.group, &receipt.intent.message)?;
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|_| KeeperError::Unavailable)?;
        let request = Request::AcknowledgeSend {
            receipt: receipt.clone(),
            nonce,
        };
        let Answer::SendAcknowledged(signature) = self.link.call(&request)? else {
            return wrong();
        };
        check_send_ack(&self.witness, receipt, &nonce, &signature).map_err(refuse)
    }

    fn head(&self, nonce: [u8; 32]) -> Result<HeadProof, KeeperError> {
        let request = Request::WitnessHead {
            group: self.group,
            nonce,
        };
        let Answer::Head(p) = self.link.call(&request)? else {
            return wrong();
        };
        check_proof(&p, &self.witness, &self.group, &nonce)?;
        Ok(p)
    }

    fn public_key(&self) -> PublicKey {
        self.witness
    }

    fn since(&self, position: u64) -> Result<Vec<(Entry, Receipt)>, KeeperError> {
        since(&self.link, &self.keeper, self.group, position, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::Change;
    use crate::fold::AccessState;
    use crate::keeper::MemoryKeeper;
    use mousse_net_core::cbor::decode;

    const G: GroupId = [9; 16];
    const ANA: Stay = [1; 16];
    const PRIYA: Stay = [2; 16];
    const SERVER: DeviceId = [60; 32];

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    fn genesis() -> Genesis {
        Genesis {
            group: G,
            owner: key(1).public_key(),
            owner_stay: ANA,
            writer: SERVER,
        }
    }

    /// A keeper with one confirmed entry, the entry and its receipt.
    fn confirmed() -> (MemoryKeeper, Entry, Receipt) {
        let state = AccessState::genesis(G, &key(1).public_key(), ANA, SERVER);
        let mut keeper = MemoryKeeper::new(key(99), state.clone());
        let entry = Entry::sign(
            &key(1),
            G,
            [7; 16],
            state.seen(),
            Change::Member {
                stay: PRIYA,
                present: true,
            },
        );
        let receipt = keeper.append(&entry, state.generation).unwrap();
        (keeper, entry, receipt)
    }

    fn intent(keeper: &MemoryKeeper) -> SendIntent {
        let s = keeper.state();
        SendIntent {
            group: G,
            message: [5; 16],
            content: [6; 32],
            readers: vec![ANA, PRIYA],
            head: s.head,
            generation: s.generation,
        }
    }

    fn requests() -> Vec<Request> {
        let (mut keeper, entry, receipt) = confirmed();
        let sending = intent(&keeper);
        let send = keeper.commit_send(&sending).unwrap();
        vec![
            Request::Open(genesis()),
            Request::Append {
                entry: entry.clone(),
                generation: 3,
                by: Signed::append(&key(60), &entry, 3),
            },
            Request::Receipt {
                group: G,
                op: [7; 16],
            },
            Request::Head {
                group: G,
                nonce: [4; 32],
            },
            Request::CommitSend {
                by: Signed::send(&key(60), &sending),
                intent: sending,
            },
            Request::Sent {
                group: G,
                message: [5; 16],
            },
            Request::Since {
                group: G,
                position: 2,
            },
            Request::Acknowledge {
                entry,
                receipt,
                nonce: [8; 32],
            },
            Request::WitnessHead {
                group: G,
                nonce: [4; 32],
            },
            Request::WitnessSince {
                group: G,
                position: 0,
            },
            Request::AcknowledgeSend {
                receipt: send,
                nonce: [8; 32],
            },
        ]
    }

    fn answers() -> Vec<Answer> {
        let (mut keeper, entry, receipt) = confirmed();
        let proof = keeper.head([4; 32]).unwrap();
        let send = keeper.commit_send(&intent(&keeper)).unwrap();
        vec![
            Answer::Opened,
            Answer::Receipt(receipt.clone()),
            Answer::MaybeReceipt(Some(receipt.clone())),
            Answer::MaybeReceipt(None),
            Answer::Head(proof.clone()),
            Answer::Send(send.clone()),
            Answer::MaybeSend(Some(send)),
            Answer::MaybeSend(None),
            Answer::Entries {
                entries: vec![(entry, receipt)],
                more: true,
            },
            Answer::Entries {
                entries: vec![],
                more: false,
            },
            Answer::Acknowledged(proof),
            Answer::SendAcknowledged(key(70).sign_raw(&[1; 32])),
            Answer::Failed(KeeperError::Stale {
                head: [3; 32],
                generation: 2,
            }),
            Answer::Failed(KeeperError::Fenced { generation: 4 }),
            Answer::Failed(KeeperError::Conflict),
            Answer::Failed(KeeperError::RolledBack),
            Answer::Failed(KeeperError::Refused(Error::NotAllowed)),
            Answer::Failed(KeeperError::Refused(Error::Unconfirmed)),
            Answer::Failed(KeeperError::Unavailable),
        ]
    }

    /// Re-encode a frame with one field added.
    fn with_extra(raw: &[u8], k: u64) -> Vec<u8> {
        let Value::Map(mut map) = decode(raw).unwrap() else {
            panic!("not a map")
        };
        map.push((k, Value::Uint(0)));
        encode(&Value::Map(map))
    }

    /// Re-encode a frame without one field.
    fn without(raw: &[u8], k: u64) -> Vec<u8> {
        let Value::Map(mut map) = decode(raw).unwrap() else {
            panic!("not a map")
        };
        map.retain(|(key, _)| *key != k);
        encode(&Value::Map(map))
    }

    #[test]
    fn every_request_round_trips_and_extra_or_missing_fields_are_refused() {
        for request in requests() {
            let raw = encode_request(42, &request);
            assert_eq!(decode_request(&raw), Ok((42, request.clone())));
            assert_eq!(decode_request(&with_extra(&raw, 99)), Err(Error::Invalid));
            assert_eq!(decode_request(&without(&raw, 2)), Err(Error::Invalid));
            assert_eq!(decode_request(&without(&raw, 3)), Err(Error::Invalid));
        }
    }

    #[test]
    fn every_answer_round_trips_and_extra_fields_are_refused() {
        for answer in answers() {
            let raw = encode_answer(7, &answer);
            assert_eq!(decode_answer(&raw), Ok((7, answer.clone())));
            assert_eq!(decode_answer(&with_extra(&raw, 99)), Err(Error::Invalid));
            assert_eq!(decode_answer(&without(&raw, 1)), Err(Error::Invalid));
        }
    }

    #[test]
    fn a_request_naming_another_group_than_its_record_is_refused() {
        let (keeper, entry, _) = confirmed();
        let sending = intent(&keeper);
        for request in [
            Request::CommitSend {
                by: Signed::send(&key(60), &sending),
                intent: sending,
            },
            Request::Append {
                by: Signed::append(&key(60), &entry, 0),
                entry,
                generation: 0,
            },
        ] {
            let Value::Map(mut map) = decode(&encode_request(1, &request)).unwrap() else {
                panic!("not a map")
            };
            map[2] = (2, b(&[8; 16]));
            assert_eq!(
                decode_request(&encode(&Value::Map(map))),
                Err(Error::Invalid)
            );
        }
    }

    #[test]
    fn a_submission_names_the_writer_only_for_what_it_signed() {
        let (mut keeper, entry, _) = confirmed();
        let writer = key(60).public_key().fingerprint();
        let by = Signed::append(&key(60), &entry, 1);
        assert_eq!(by.check_append(&entry, 1), Ok(writer));
        // Another generation, or a signature moved to another key.
        assert_eq!(by.check_append(&entry, 2), Err(Error::Invalid));
        let moved = Signed {
            writer: key(61).public_key(),
            signature: by.signature,
        };
        assert_eq!(moved.check_append(&entry, 1), Err(Error::Invalid));

        let sending = intent(&keeper);
        let by = Signed::send(&key(60), &sending);
        assert_eq!(by.check_send(&sending), Ok(writer));
        let mut other = sending.clone();
        other.readers = vec![ANA];
        assert_eq!(by.check_send(&other), Err(Error::Invalid));

        // A witness's send acknowledgement holds for one receipt and nonce.
        let send = keeper.commit_send(&sending).unwrap();
        let ack = sign_send_ack(&key(70), &send, &[3; 32]);
        let witness = key(70).public_key();
        assert_eq!(check_send_ack(&witness, &send, &[3; 32], &ack), Ok(()));
        assert_eq!(
            check_send_ack(&witness, &send, &[4; 32], &ack),
            Err(Error::Invalid)
        );
        assert_eq!(
            check_send_ack(&key(71).public_key(), &send, &[3; 32], &ack),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn an_unknown_kind_or_error_code_is_refused() {
        let raw = encode(&Value::Map(vec![
            (0, Value::Uint(77)),
            (1, Value::Uint(1)),
            (2, b(&G)),
        ]));
        assert_eq!(decode_request(&raw), Err(Error::Invalid));
        let raw = encode(&Value::Map(vec![
            (0, Value::Uint(A_FAILED)),
            (1, Value::Uint(1)),
            (2, Value::Uint(9)),
        ]));
        assert_eq!(decode_answer(&raw), Err(Error::Invalid));
        let raw = encode_answer(
            1,
            &Answer::Entries {
                entries: vec![],
                more: false,
            },
        );
        let Value::Map(mut map) = decode(&raw).unwrap() else {
            panic!("not a map")
        };
        map[3] = (3, Value::Uint(2));
        assert_eq!(
            decode_answer(&encode(&Value::Map(map))),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn handshake_round_trips_and_only_the_allowed_server_gets_in() {
        let service = key(99).public_key();
        let nonce = [3; 32];
        let challenge = Handshake::Challenge { nonce, service };
        assert_eq!(Handshake::decode(&challenge.encode()), Ok(challenge));
        assert_eq!(
            Handshake::decode(&Handshake::Ready.encode()),
            Ok(Handshake::Ready)
        );
        let h = hello(&key(5), &nonce, &service);
        assert_eq!(Handshake::decode(&h.encode()), Ok(h.clone()));
        let allowed = key(5).public_key();
        assert_eq!(check_hello(&h, &nonce, &service, &allowed), Ok(()));
        // Another nonce, another service, another server.
        assert_eq!(
            check_hello(&h, &[4; 32], &service, &allowed),
            Err(Error::Invalid)
        );
        assert_eq!(
            check_hello(&h, &nonce, &key(98).public_key(), &allowed),
            Err(Error::Invalid)
        );
        assert_eq!(
            check_hello(&h, &nonce, &service, &key(6).public_key()),
            Err(Error::NotAllowed)
        );
        // A hello signed by one key claiming another.
        let Handshake::Hello { signature, .. } = hello(&key(6), &nonce, &service) else {
            panic!("not a hello")
        };
        let forged = Handshake::Hello {
            server: allowed,
            signature,
        };
        assert_eq!(
            check_hello(&forged, &nonce, &service, &allowed),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn answers_are_checked_against_the_key_and_the_question() {
        let (mut keeper, entry, receipt) = confirmed();
        let k = keeper.public_key();
        assert_eq!(check_entry_receipt(&entry, &receipt, &k, &G), Ok(()));
        let refused = Err(KeeperError::Refused(Error::Invalid));
        // Another key, another Group, another op, a tampered field.
        assert_eq!(
            check_entry_receipt(&entry, &receipt, &key(98).public_key(), &G),
            refused
        );
        assert_eq!(check_receipt(&receipt, &k, &[8; 16], &entry.op), refused);
        assert_eq!(check_receipt(&receipt, &k, &G, &[1; 16]), refused);
        let mut moved = receipt.clone();
        moved.position += 1;
        assert_eq!(check_receipt(&moved, &k, &G, &entry.op), refused);

        let proof = keeper.head([4; 32]).unwrap();
        assert_eq!(check_proof(&proof, &k, &G, &[4; 32]), Ok(()));
        // A proof for another nonce is a replay.
        assert_eq!(check_proof(&proof, &k, &G, &[5; 32]), refused);

        let send = keeper.commit_send(&intent(&keeper)).unwrap();
        assert_eq!(check_send(&send, &k, &G, &[5; 16]), Ok(()));
        assert_eq!(check_send(&send, &k, &G, &[6; 16]), refused);
    }

    #[test]
    fn a_page_must_follow_on_from_where_it_was_asked() {
        let (keeper, entry, receipt) = confirmed();
        let k = keeper.public_key();
        let page = vec![(entry, receipt.clone())];
        assert_eq!(check_page(&page, &k, &G, 0, None), Ok(()));
        let refused = Err(KeeperError::Refused(Error::Invalid));
        // Asked after 1, or after a head it doesn't follow.
        assert_eq!(check_page(&page, &k, &G, 1, None), refused);
        assert_eq!(check_page(&page, &k, &G, 0, Some([1; 32])), refused);
        assert_eq!(check_page(&page, &k, &G, 0, Some(receipt.prev)), Ok(()));
    }
}
