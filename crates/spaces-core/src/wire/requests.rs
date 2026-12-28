//! Requests and bot-to-bot passing (permissions plan §5, §6, §8). Draft.
//!
//! A request starts as a [`Slip`] signed by the asker's device: who asks,
//! which bot, where, when, and the message that asked. It carries no words
//! and names one request only. Every later move is a [`Step`] signed by the
//! one who made it and naming the previous record's [`link`]: a person who
//! steers it, or a bot that passes it on.
//!
//! A pass carries no content either: its input is a digest of structured
//! [`Values`] (times, numbers, states, IDs). The values themselves travel
//! sealed between the bots ([`Handoff`], [`Return`]); there is no text value,
//! so free text cannot be passed or returned at all, and a text field is
//! refused when read.
//!
//! [`verify_chain`] checks what needs no Group state: signatures, links, at
//! most [`MAX_PASSES`] passes, and never the same bot twice. Rights, whether
//! an ability is passable, and the asker's [`Confirmation`] for a restricted
//! origin are checked against the Group's current state (spaces-store
//! `requests`), on the receiving side, before anything is done.
//!
//! Frames, only when the server echoes [`FEATURE_REQUESTS`]:
//! `requests.check` ([`Check`] → empty map, or `access_denied`).
use super::{
    bytes, checked, count, ensure, pack, read_ids, signer, sorted_ids, text, Fields, Hash, Invalid,
    Purpose, Result, SpaceSigner, Value,
};
use crate::{Id, PublicKey};
use sha2::{Digest, Sha256};
use Value::*;

pub const FEATURE_REQUESTS: &str = "requests-v0";
/// Passes in one request: the first bot and at most two more.
pub const MAX_PASSES: usize = 2;
/// Steps in one chain, steers included.
pub const MAX_STEPS: usize = 8;
/// Values in one input or result.
pub const MAX_VALUES: usize = 32;
/// People who receive one pass: the target bot's owner and the Group owner.
pub const MAX_RECEIVERS: usize = 8;
/// Bytes of an ability name (`free_busy`, `create_event`).
pub const MAX_ABILITY: usize = 32;
/// Confirmations sent with one check.
pub const MAX_CONFIRMATIONS: usize = MAX_PASSES;

const SLIP: &str = "mousse-spaces-request-slip-v1";
const STEP: &str = "mousse-spaces-request-step-v1";
const CONFIRM: &str = "mousse-spaces-request-confirm-v1";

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

/// What the next step names as `previous`: the exact signed bytes of a slip
/// or step.
pub fn link(signed: &[u8]) -> Hash {
    digest(b"mousse request link v1", &[signed])
}

/// A digest of a resource's local name (a calendar). The name stays with
/// the bots; the chain and the server see only this.
pub fn resource(name: &str) -> Hash {
    digest(b"mousse request resource v1", &[name.as_bytes()])
}

/// An owner stream intent for one request operation: the same `op` again is
/// the same change, wherever the stream's head is.
pub fn intent(group: Id, request: Id, kind: &str, op: &str) -> Hash {
    digest(
        b"mousse request intent v1",
        &[&group, &request, kind.as_bytes(), op.as_bytes()],
    )
}

fn ability(f: &mut Fields, n: u64) -> Result<String> {
    let a = f.text(n)?;
    ensure(valid_ability(&a))?;
    Ok(a)
}

/// An ability is a fixed identifier, never words: `[a-z0-9_]`, 1–32 bytes.
pub fn valid_ability(a: &str) -> bool {
    !a.is_empty()
        && a.len() <= MAX_ABILITY
        && a.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// One structured value. There is no text variant, on purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Datum {
    /// Milliseconds since the Unix epoch.
    Time(u64),
    Number(i64),
    /// A fixed state from the ability's own list (free, busy, done...).
    State(u8),
    Id(Id),
}

/// One slot of an input or result: `slot` is the ability's own field number
/// (start, end, invitee...), never a label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field {
    pub slot: u16,
    pub datum: Datum,
}

/// An input or result: fields in slot order (a slot may repeat).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Values(pub Vec<Field>);

impl Field {
    fn value(&self) -> Value {
        let (kind, v) = match self.datum {
            Datum::Time(t) => (0, Uint(t)),
            Datum::Number(n) if n >= 0 => (1, Uint(n as u64)),
            Datum::Number(n) => (2, Uint(n.unsigned_abs() - 1)),
            Datum::State(s) => (3, Uint(u64::from(s))),
            Datum::Id(id) => (4, bytes(&id)),
        };
        Map(vec![
            (1, Uint(u64::from(self.slot))),
            (2, Uint(kind)),
            (3, v),
        ])
    }
    fn from_value(v: Value) -> Result<Self> {
        let mut f = Fields::from_value(v)?;
        let slot = u16::try_from(f.uint(1)?).map_err(|_| Invalid)?;
        let datum = match f.uint(2)? {
            0 => Datum::Time(count(&mut f, 3)?),
            1 => Datum::Number(i64::try_from(f.uint(3)?).map_err(|_| Invalid)?),
            // -1 - m: covers i64::MIN exactly.
            2 => Datum::Number(-1 - i64::try_from(f.uint(3)?).map_err(|_| Invalid)?),
            3 => Datum::State(u8::try_from(f.uint(3)?).map_err(|_| Invalid)?),
            4 => Datum::Id(f.fixed(3)?),
            _ => return Err(Invalid),
        };
        f.finish()?;
        Ok(Self { slot, datum })
    }
}

impl Values {
    fn value(&self) -> Value {
        Array(self.0.iter().map(Field::value).collect())
    }
    fn read(f: &mut Fields, n: u64) -> Result<Self> {
        let items = f.array(n)?;
        ensure(items.len() <= MAX_VALUES)?;
        let fields = items
            .into_iter()
            .map(Field::from_value)
            .collect::<Result<Vec<_>>>()?;
        ensure(fields.windows(2).all(|w| w[0].slot <= w[1].slot))?;
        Ok(Self(fields))
    }
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, self.value())])
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let v = Self::read(&mut f, 1)?;
        f.finish()?;
        Ok(v)
    }
    /// What a pass step and a confirmation name instead of the values.
    pub fn digest(&self, group: Id, request: Id, ability: &str, resource: &Hash) -> Hash {
        digest(
            b"mousse request input v1",
            &[
                &group,
                &request,
                ability.as_bytes(),
                resource,
                &self.encode(),
            ],
        )
    }
}

fn sign(signer: &(impl SpaceSigner + ?Sized), group: Id, record: Vec<u8>) -> Result<Vec<u8>> {
    signer::envelope(signer, signer.public_key(), group, Purpose::Command, record)
}

/// The asker's signed request. No words: the question is a message ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slip {
    pub group: Id,
    pub request: Id,
    pub asker: Id,
    pub bot: Id,
    /// The channel or private conversation it was asked in.
    pub place: Id,
    /// The message that asked.
    pub question: Id,
    /// Milliseconds since the Unix epoch.
    pub at: u64,
}

impl Slip {
    fn record(&self) -> Vec<u8> {
        pack(vec![
            (1, text(SLIP)),
            (2, bytes(&self.group)),
            (3, bytes(&self.request)),
            (4, bytes(&self.asker)),
            (5, bytes(&self.bot)),
            (6, bytes(&self.place)),
            (7, bytes(&self.question)),
            (8, Uint(self.at)),
        ])
    }
    /// Signed by one of the asker's devices.
    pub fn signed_with(&self, k: &(impl SpaceSigner + ?Sized)) -> Result<Vec<u8>> {
        sign(k, self.group, self.record())
    }
    pub fn verify(raw: &[u8], k: PublicKey) -> Result<Self> {
        let mut f = Fields::decode(&checked(raw, k)?)?;
        ensure(f.text(1)? == SLIP)?;
        let s = Self {
            group: f.fixed(2)?,
            request: f.fixed(3)?,
            asker: f.fixed(4)?,
            bot: f.fixed(5)?,
            place: f.fixed(6)?,
            question: f.fixed(7)?,
            at: count(&mut f, 8)?,
        };
        f.finish()?;
        Ok(s)
    }
}

/// What a step does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Move {
    /// A person in the place steered the request. Signed by their device.
    Steer { by: Id },
    /// The current bot passes it on. Signed by the passing bot `from`.
    Pass {
        from: Id,
        to: Id,
        ability: String,
        resource: Hash,
        /// [`Values::digest`] of the exact input.
        input: Hash,
    },
}

/// One signed step after the slip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub group: Id,
    pub request: Id,
    /// [`link`] of the slip or step before it.
    pub previous: Hash,
    pub action: Move,
}

impl Step {
    fn record(&self) -> Vec<u8> {
        let mut fields = vec![
            (1, text(STEP)),
            (2, bytes(&self.group)),
            (3, bytes(&self.request)),
            (4, bytes(&self.previous)),
        ];
        match &self.action {
            Move::Steer { by } => {
                fields.push((5, Uint(0)));
                fields.push((6, bytes(by)));
            }
            Move::Pass {
                from,
                to,
                ability,
                resource,
                input,
            } => {
                fields.push((5, Uint(1)));
                fields.push((6, bytes(from)));
                fields.push((7, bytes(to)));
                fields.push((8, text(ability)));
                fields.push((9, bytes(resource)));
                fields.push((10, bytes(input)));
            }
        }
        pack(fields)
    }
    pub fn signed_with(&self, k: &(impl SpaceSigner + ?Sized)) -> Result<Vec<u8>> {
        if let Move::Pass { ability, .. } = &self.action {
            ensure(valid_ability(ability))?;
        }
        sign(k, self.group, self.record())
    }
    /// Who must have signed it: a person's member ID, or a bot ID.
    pub fn signer(&self) -> Signer {
        match &self.action {
            Move::Steer { by } => Signer::Person(*by),
            Move::Pass { from, .. } => Signer::Bot(*from),
        }
    }
    pub fn verify(raw: &[u8], k: PublicKey) -> Result<Self> {
        Self::read(&checked(raw, k)?)
    }
    fn read(record: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(record)?;
        ensure(f.text(1)? == STEP)?;
        let group = f.fixed(2)?;
        let request = f.fixed(3)?;
        let previous = f.fixed(4)?;
        let action = match f.uint(5)? {
            0 => Move::Steer { by: f.fixed(6)? },
            1 => Move::Pass {
                from: f.fixed(6)?,
                to: f.fixed(7)?,
                ability: ability(&mut f, 8)?,
                resource: f.fixed(9)?,
                input: f.fixed(10)?,
            },
            _ => return Err(Invalid),
        };
        f.finish()?;
        Ok(Self {
            group,
            request,
            previous,
            action,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signer {
    Person(Id),
    Bot(Id),
}

/// Public keys the verifier accepts for a signer, as the Group holds them now.
pub trait Keys {
    /// The current (unrevoked) device keys of an active member.
    fn person(&self, member: Id) -> Vec<PublicKey>;
    /// The key of an active bot.
    fn bot(&self, bot: Id) -> Option<PublicKey>;
}

fn signed_by<T>(
    raw: &[u8],
    keys: Vec<PublicKey>,
    verify: impl Fn(&[u8], PublicKey) -> Result<T>,
) -> Result<T> {
    keys.into_iter()
        .find_map(|k| verify(raw, k).ok())
        .ok_or(Invalid)
}

/// A verified chain: the slip, its steps, and each record's link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chain {
    pub slip: Slip,
    pub steps: Vec<Step>,
    /// `links[0]` is the slip's, `links[i + 1]` step `i`'s.
    pub links: Vec<Hash>,
}

impl Chain {
    /// The bot holding the request after every pass.
    pub fn current_bot(&self) -> Id {
        self.steps
            .iter()
            .rev()
            .find_map(|s| match &s.action {
                Move::Pass { to, .. } => Some(*to),
                Move::Steer { .. } => None,
            })
            .unwrap_or(self.slip.bot)
    }
    /// The last link: what the next step names as `previous`.
    pub fn head(&self) -> Hash {
        *self.links.last().unwrap_or(&[0; 32])
    }
}

/// Check signatures, links, hops and repeats. `raw_steps` oldest first.
pub fn verify_chain(raw_slip: &[u8], raw_steps: &[Vec<u8>], keys: &dyn Keys) -> Result<Chain> {
    ensure(raw_steps.len() <= MAX_STEPS)?;
    // The slip names the asker; only then is it checked against their keys.
    let unsigned = super::SignedEnvelope::decode(raw_slip).map_err(|_| Invalid)?;
    let mut peek = Fields::decode(&unsigned.record)?;
    ensure(peek.text(1)? == SLIP)?;
    let asker: Id = peek.fixed(4)?;
    let slip = signed_by(raw_slip, keys.person(asker), Slip::verify)?;
    ensure(slip.asker == asker)?;
    let mut links = vec![link(raw_slip)];
    let mut steps = Vec::with_capacity(raw_steps.len());
    let mut current = slip.bot;
    let mut visited = vec![slip.bot];
    let mut passes = 0usize;
    for raw in raw_steps {
        let env = super::SignedEnvelope::decode(raw).map_err(|_| Invalid)?;
        let claimed = Step::read(&env.record)?;
        let candidates = match claimed.signer() {
            Signer::Person(m) => keys.person(m),
            Signer::Bot(b) => keys.bot(b).into_iter().collect(),
        };
        let step = signed_by(raw, candidates, Step::verify)?;
        ensure(step == claimed)?;
        ensure(step.group == slip.group && step.request == slip.request)?;
        ensure(step.previous == *links.last().ok_or(Invalid)?)?;
        if let Move::Pass { from, to, .. } = &step.action {
            passes += 1;
            ensure(passes <= MAX_PASSES)?;
            // Only the bot holding the request passes it, never back or on
            // to a bot it has already been with.
            ensure(*from == current && !visited.contains(to))?;
            visited.push(*to);
            current = *to;
        }
        links.push(link(raw));
        steps.push(step);
    }
    Ok(Chain { slip, steps, links })
}

/// The asker's yes to one exact pass from a restricted origin: this input,
/// to this bot, seen by exactly these receivers, until `expires`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Confirmation {
    pub group: Id,
    pub request: Id,
    /// The link the pass follows (its `previous`).
    pub step: Hash,
    pub bot: Id,
    pub ability: String,
    pub resource: Hash,
    pub input: Hash,
    /// Member IDs, sorted.
    pub receivers: Vec<Id>,
    /// Milliseconds since the Unix epoch.
    pub expires: u64,
}

impl Confirmation {
    fn record(&self) -> Vec<u8> {
        pack(vec![
            (1, text(CONFIRM)),
            (2, bytes(&self.group)),
            (3, bytes(&self.request)),
            (4, bytes(&self.step)),
            (5, bytes(&self.bot)),
            (6, text(&self.ability)),
            (7, bytes(&self.resource)),
            (8, bytes(&self.input)),
            (9, sorted_ids(&self.receivers)),
            (10, Uint(self.expires)),
        ])
    }
    /// What the window shows as `confirm.digest` and the answer names.
    pub fn digest(&self) -> Hash {
        digest(b"mousse request confirm digest v1", &[&self.record()])
    }
    /// Signed by one of the asker's devices.
    pub fn signed_with(&self, k: &(impl SpaceSigner + ?Sized)) -> Result<Vec<u8>> {
        ensure(valid_ability(&self.ability) && self.receivers.len() <= MAX_RECEIVERS)?;
        sign(k, self.group, self.record())
    }
    pub fn verify(raw: &[u8], k: PublicKey) -> Result<Self> {
        let mut f = Fields::decode(&checked(raw, k)?)?;
        ensure(f.text(1)? == CONFIRM)?;
        let c = Self {
            group: f.fixed(2)?,
            request: f.fixed(3)?,
            step: f.fixed(4)?,
            bot: f.fixed(5)?,
            ability: ability(&mut f, 6)?,
            resource: f.fixed(7)?,
            input: f.fixed(8)?,
            receivers: read_ids(&mut f, 9, MAX_RECEIVERS)?,
            expires: count(&mut f, 10)?,
        };
        f.finish()?;
        Ok(c)
    }
    /// Whether it covers pass step `index` of `chain` exactly, for these
    /// receivers, at `now`.
    pub fn covers(&self, chain: &Chain, index: usize, receivers: &[Id], now: u64) -> bool {
        let Some(Step {
            previous,
            action:
                Move::Pass {
                    to,
                    ability,
                    resource,
                    input,
                    ..
                },
            ..
        }) = chain.steps.get(index)
        else {
            return false;
        };
        self.group == chain.slip.group
            && self.request == chain.slip.request
            && self.step == *previous
            && self.bot == *to
            && self.ability == *ability
            && self.resource == *resource
            && self.input == *input
            && self.receivers == receivers
            && now < self.expires
    }
}

/// `requests.check`: may the chain go on as it stands? Sent by the asker or
/// a bot on it. Content-free: links, IDs and digests only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub slip: Vec<u8>,
    pub steps: Vec<Vec<u8>>,
    /// Signed [`Confirmation`]s from the asker, at most one per pass.
    pub confirmations: Vec<Vec<u8>>,
}

fn blobs(f: &mut Fields, n: u64, limit: usize) -> Result<Vec<Vec<u8>>> {
    let items = f.array(n)?;
    ensure(items.len() <= limit)?;
    items
        .into_iter()
        .map(|v| match v {
            Bytes(b) if !b.is_empty() => Ok(b),
            _ => Err(Invalid),
        })
        .collect()
}

fn blob_array(list: &[Vec<u8>]) -> Value {
    Array(list.iter().map(|b| bytes(b)).collect())
}

impl Check {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            (1, bytes(&self.slip)),
            (2, blob_array(&self.steps)),
            (3, blob_array(&self.confirmations)),
        ])
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let c = Self {
            slip: f.bytes(1)?,
            steps: blobs(&mut f, 2, MAX_STEPS)?,
            confirmations: blobs(&mut f, 3, MAX_CONFIRMATIONS)?,
        };
        f.finish()?;
        Ok(c)
    }
}

/// What a passing bot sends the next one, sealed between them: the chain,
/// the exact input, and the asker's confirmation if one was needed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handoff {
    pub slip: Vec<u8>,
    pub steps: Vec<Vec<u8>>,
    pub input: Values,
    pub confirmation: Option<Vec<u8>>,
}

impl Handoff {
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = vec![
            (1, bytes(&self.slip)),
            (2, blob_array(&self.steps)),
            (3, self.input.value()),
        ];
        if let Some(c) = &self.confirmation {
            fields.push((4, bytes(c)));
        }
        pack(fields)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let h = Self {
            slip: f.bytes(1)?,
            steps: blobs(&mut f, 2, MAX_STEPS)?,
            input: Values::read(&mut f, 3)?,
            confirmation: match f.optional(4) {
                None => None,
                Some(Bytes(b)) if !b.is_empty() => Some(b),
                Some(_) => return Err(Invalid),
            },
        };
        f.finish()?;
        Ok(h)
    }
    /// The input is the one the last pass step names.
    pub fn matches(&self, chain: &Chain) -> bool {
        match chain.steps.last().map(|s| &s.action) {
            Some(Move::Pass {
                ability,
                resource,
                input,
                ..
            }) => {
                self.input
                    .digest(chain.slip.group, chain.slip.request, ability, resource)
                    == *input
            }
            _ => false,
        }
    }
}

/// A passed bot's structured result, back to the bot that passed to it
/// only. `step` is the link of the pass it answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Return {
    pub request: Id,
    pub step: Hash,
    pub result: Values,
}

impl Return {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            (1, bytes(&self.request)),
            (2, bytes(&self.step)),
            (3, self.result.value()),
        ])
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(raw)?;
        let r = Self {
            request: f.fixed(1)?,
            step: f.fixed(2)?,
            result: Values::read(&mut f, 3)?,
        };
        f.finish()?;
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::identity::SoftwareKey;
    use std::collections::HashMap;

    struct Book {
        people: HashMap<Id, PublicKey>,
        bots: HashMap<Id, PublicKey>,
    }
    impl Keys for Book {
        fn person(&self, m: Id) -> Vec<PublicKey> {
            self.people.get(&m).copied().into_iter().collect()
        }
        fn bot(&self, b: Id) -> Option<PublicKey> {
            self.bots.get(&b).copied()
        }
    }

    const G: Id = [1; 16];
    const R: Id = [2; 16];
    const ASKER: Id = [3; 16];
    const STEERER: Id = [4; 16];

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }
    fn bot(n: u8) -> Id {
        [0x40 + n; 16]
    }

    fn book() -> Book {
        Book {
            people: [(ASKER, key(1).public_key()), (STEERER, key(2).public_key())].into(),
            bots: (1..=4)
                .map(|n| (bot(n), key(10 + n).public_key()))
                .collect(),
        }
    }

    fn slip() -> Vec<u8> {
        Slip {
            group: G,
            request: R,
            asker: ASKER,
            bot: bot(1),
            place: [5; 16],
            question: [6; 16],
            at: 1_000,
        }
        .signed_with(&key(1))
        .unwrap()
    }

    fn input() -> Values {
        Values(vec![
            Field {
                slot: 1,
                datum: Datum::Time(10),
            },
            Field {
                slot: 2,
                datum: Datum::Time(20),
            },
        ])
    }

    fn pass(prev: &[u8], from: u8, to: u8) -> Vec<u8> {
        let res = resource("calendar");
        Step {
            group: G,
            request: R,
            previous: link(prev),
            action: Move::Pass {
                from: bot(from),
                to: bot(to),
                ability: "free_busy".into(),
                resource: res,
                input: input().digest(G, R, "free_busy", &res),
            },
        }
        .signed_with(&key(10 + from))
        .unwrap()
    }

    #[test]
    fn a_chain_of_two_passes_verifies_and_a_third_hop_is_refused() {
        let s = slip();
        let p1 = pass(&s, 1, 2);
        let p2 = pass(&p1, 2, 3);
        let chain = verify_chain(&s, &[p1.clone(), p2.clone()], &book()).unwrap();
        assert_eq!(chain.current_bot(), bot(3));
        assert_eq!(chain.links.len(), 3);
        let p3 = pass(&p2, 3, 4);
        assert!(verify_chain(&s, &[p1, p2, p3], &book()).is_err());
    }

    #[test]
    fn the_same_bot_twice_is_refused() {
        let s = slip();
        let p1 = pass(&s, 1, 2);
        let back = pass(&p1, 2, 1);
        assert!(verify_chain(&s, &[p1.clone(), back], &book()).is_err());
        // Nor can a bot pass to itself.
        assert!(verify_chain(&s, &[pass(&s, 1, 1)], &book()).is_err());
        // Nor pass a request it does not hold.
        assert!(verify_chain(&s, &[pass(&s, 2, 3)], &book()).is_err());
    }

    #[test]
    fn a_broken_link_or_a_wrong_signer_is_refused() {
        let s = slip();
        let p1 = pass(&s, 1, 2);
        let skipped = pass(&s, 2, 3); // names the slip, not p1
        assert!(verify_chain(&s, &[p1, skipped], &book()).is_err());
        let forged = Step {
            group: G,
            request: R,
            previous: link(&s),
            action: Move::Steer { by: STEERER },
        }
        .signed_with(&key(1))
        .unwrap();
        assert!(verify_chain(&s, &[forged], &book()).is_err());
        let steer = Step {
            group: G,
            request: R,
            previous: link(&s),
            action: Move::Steer { by: STEERER },
        }
        .signed_with(&key(2))
        .unwrap();
        assert!(verify_chain(&s, &[steer], &book()).is_ok());
    }

    #[test]
    fn free_text_is_refused_in_values() {
        let text_field = pack(vec![(
            1,
            Array(vec![Map(vec![
                (1, Uint(1)),
                (2, Uint(0)),
                (3, Text("call me at noon".into())),
            ])]),
        )]);
        assert!(Values::decode(&text_field).is_err());
        let extra = pack(vec![(
            1,
            Array(vec![Map(vec![
                (1, Uint(1)),
                (2, Uint(1)),
                (3, Uint(5)),
                (4, Text("note".into())),
            ])]),
        )]);
        assert!(Values::decode(&extra).is_err());
        // Numbers of both signs read back exactly.
        let v = Values(vec![
            Field {
                slot: 1,
                datum: Datum::Number(i64::MIN),
            },
            Field {
                slot: 1,
                datum: Datum::Number(-1),
            },
            Field {
                slot: 2,
                datum: Datum::State(3),
            },
            Field {
                slot: 3,
                datum: Datum::Id([9; 16]),
            },
        ]);
        assert_eq!(Values::decode(&v.encode()).unwrap(), v);
        // An ability name is an identifier, not words.
        assert!(!valid_ability("tell them hi"));
    }

    #[test]
    fn a_confirmation_covers_only_its_exact_pass() {
        let s = slip();
        let p1 = pass(&s, 1, 2);
        let chain = verify_chain(&s, &[p1], &book()).unwrap();
        let Move::Pass {
            resource, input, ..
        } = chain.steps[0].action.clone()
        else {
            unreachable!()
        };
        let receivers = vec![ASKER, STEERER];
        let c = Confirmation {
            group: G,
            request: R,
            step: chain.links[0],
            bot: bot(2),
            ability: "free_busy".into(),
            resource,
            input,
            receivers: receivers.clone(),
            expires: 5_000,
        };
        let raw = c.signed_with(&key(1)).unwrap();
        let back = Confirmation::verify(&raw, key(1).public_key()).unwrap();
        assert!(back.covers(&chain, 0, &receivers, 4_999));
        assert!(!back.covers(&chain, 0, &receivers, 5_000));
        assert!(!back.covers(&chain, 0, &[ASKER], 1));
        let mut other = c.clone();
        other.input = Values(vec![]).digest(G, R, "free_busy", &resource);
        assert!(!other.covers(&chain, 0, &receivers, 1));
        assert_ne!(other.digest(), c.digest());
    }

    #[test]
    fn frames_read_back() {
        let s = slip();
        let p1 = pass(&s, 1, 2);
        let check = Check {
            slip: s.clone(),
            steps: vec![p1.clone()],
            confirmations: vec![],
        };
        assert_eq!(Check::decode(&check.encode()).unwrap(), check);
        let h = Handoff {
            slip: s.clone(),
            steps: vec![p1.clone()],
            input: input(),
            confirmation: None,
        };
        let back = Handoff::decode(&h.encode()).unwrap();
        assert_eq!(back, h);
        let chain = verify_chain(&s, &[p1], &book()).unwrap();
        assert!(back.matches(&chain));
        let r = Return {
            request: R,
            step: chain.head(),
            result: input(),
        };
        assert_eq!(Return::decode(&r.encode()).unwrap(), r);
    }
}
