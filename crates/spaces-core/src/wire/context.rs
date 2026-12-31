//! Where a message stands and whom it names: `mousse-spaces-message-context-v1`.
//!
//! One more record beside a message, signed by its author and bound to the
//! message digest like the annotation: the message it replies to, whether the
//! reply stands in the main list too, the people its words name, and whether
//! they say `@channel` or `@here`. A message with none of these has no context,
//! so its identity stays what it was ([`super::identity`]).
use super::{ensure, key, optional_id, pack, public, read_ids, signer, text, Fields, Hash};
use super::{Invalid, Message, Purpose, Result, SpaceSigner, Value};
use crate::{Id, PublicKey};
use mousse_net_core::{cbor::Value::Uint, relay_hosted::records::SignedEnvelope};

const DOMAIN: &str = "mousse-spaces-message-context-v1";

/// The words call everybody in the channel, or everybody who is there now.
/// The server only keeps it; the apps decide whom it alerts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Everyone {
    Channel,
    Here,
}
impl Everyone {
    pub(super) fn field(self, n: u64) -> (u64, Value) {
        (n, Uint(1 + u64::from(self == Self::Here)))
    }
    pub(super) fn read(f: &mut Fields, n: u64) -> Result<Option<Self>> {
        match f.optional(n) {
            None => Ok(None),
            Some(Uint(1)) => Ok(Some(Self::Channel)),
            Some(Uint(2)) => Ok(Some(Self::Here)),
            Some(_) => Err(Invalid),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Context {
    pub group: Id,
    pub channel: Id,
    pub message: Id,
    /// SHA-256 of the message record.
    pub digest: Hash,
    pub author: PublicKey,
    /// The message this one replies to, in the same channel.
    pub parent: Option<Id>,
    /// The reply stands in the main list too.
    pub also: bool,
    /// Members the words name, strictly increasing.
    pub people: Vec<Id>,
    pub everyone: Option<Everyone>,
}

impl Context {
    /// The context of a signed message, empty until its fields are set.
    pub fn for_message(signed: &[u8]) -> Result<Self> {
        let (m, digest) = Message::verify(signed)?;
        Ok(Self {
            group: m.group,
            channel: m.channel,
            message: m.id,
            digest,
            author: m.author,
            parent: None,
            also: false,
            people: Vec::new(),
            everyone: None,
        })
    }

    /// Whether it says anything: a message without a context has none.
    pub fn is_empty(&self) -> bool {
        self.parent.is_none() && self.people.is_empty() && self.everyone.is_none()
    }

    fn check(&self) -> Result<()> {
        ensure(
            !self.is_empty()
                && (!self.also || self.parent.is_some())
                && self.parent != Some(self.message)
                && self.people.windows(2).all(|w| w[0] < w[1]),
        )
    }

    pub fn signed_with(&self, k: &(impl SpaceSigner + ?Sized)) -> Result<Vec<u8>> {
        self.check()?;
        ensure(self.author == k.public_key())?;
        let mut fields = vec![
            (1, text(DOMAIN)),
            (2, Uint(1)),
            (3, super::bytes(&self.group)),
            (4, super::bytes(&self.channel)),
            (5, super::bytes(&self.message)),
            (6, super::bytes(&self.digest)),
            (7, key(self.author)),
        ];
        fields.extend(self.parent.map(|id| (8, super::bytes(&id))));
        fields.extend(self.also.then_some((9, Uint(1))));
        if !self.people.is_empty() {
            fields.push((10, crate::ids(&self.people)));
        }
        fields.extend(self.everyone.map(|e| e.field(11)));
        signer::envelope(k, self.author, self.group, Purpose::Message, pack(fields))
    }

    /// What a context says, of a message whose text isn't at hand.
    pub fn read(raw: &[u8]) -> Result<Self> {
        let env = SignedEnvelope::decode(raw).map_err(|_| Invalid)?;
        let mut f = Fields::decode(&env.record)?;
        ensure(f.text(1)? == DOMAIN && f.uint(2)? == 1)?;
        let context = Self {
            group: f.fixed(3)?,
            channel: f.fixed(4)?,
            message: f.fixed(5)?,
            digest: f.fixed(6)?,
            author: public(&mut f, 7)?,
            parent: optional_id(&mut f, 8)?,
            also: match f.optional(9) {
                None => false,
                Some(Uint(1)) => true,
                Some(_) => return Err(Invalid),
            },
            people: optional_ids(&mut f, 10)?,
            everyone: Everyone::read(&mut f, 11)?,
        };
        f.finish()?;
        context.check()?;
        ensure(env.verify(&context.author).is_ok())?;
        Ok(context)
    }

    /// Verify a context against the message it claims to describe.
    pub fn verify(raw: &[u8], message: &Message, digest: Hash) -> Result<Self> {
        let context = Self::read(raw)?;
        ensure(
            context.group == message.group
                && context.channel == message.channel
                && context.message == message.id
                && context.digest == digest
                && context.author == message.author,
        )?;
        Ok(context)
    }
}

/// A list of IDs that is left out when it is empty, and only then.
pub(super) fn optional_ids(f: &mut Fields, n: u64) -> Result<Vec<Id>> {
    let mut one = match f.optional(n) {
        None => return Ok(Vec::new()),
        Some(list) => Fields::from_value(Value::Map(vec![(n, list)]))?,
    };
    let ids = read_ids(&mut one, n, usize::MAX)?;
    ensure(!ids.is_empty())?;
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::identity::SoftwareKey;

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    fn message(id: u8) -> (Vec<u8>, Message, Hash) {
        let raw = Message {
            group: [1; 16],
            channel: [2; 16],
            id: [id; 16],
            member: [5; 16],
            author: key(4).public_key(),
            created: 1,
            text: "Hello".into(),
        }
        .signed(&key(4))
        .unwrap();
        let (m, digest) = Message::verify(&raw).unwrap();
        (raw, m, digest)
    }

    #[test]
    fn a_context_reads_back_and_belongs_to_one_message() {
        let (raw, m, digest) = message(3);
        let empty = Context::for_message(&raw).unwrap();
        let full = Context {
            parent: Some([8; 16]),
            also: true,
            people: vec![[6; 16], [7; 16]],
            everyone: Some(Everyone::Here),
            ..empty.clone()
        };
        let signed = full.signed_with(&key(4)).unwrap();
        assert_eq!(Context::verify(&signed, &m, digest).unwrap(), full);
        let (_, other, other_digest) = message(4);
        assert!(Context::verify(&signed, &other, other_digest).is_err());
        assert!(Context::verify(&signed, &m, [0; 32]).is_err());
        assert!(full.signed_with(&key(9)).is_err());

        // Nothing to say, a main-list mark without a parent, a message that
        // answers itself, and people twice.
        let bad = [
            empty.clone(),
            Context {
                also: true,
                people: vec![[6; 16]],
                ..empty.clone()
            },
            Context {
                parent: Some([3; 16]),
                ..empty.clone()
            },
            Context {
                people: vec![[6; 16], [6; 16]],
                ..empty
            },
        ];
        for context in bad {
            assert!(context.signed_with(&key(4)).is_err());
        }
    }
}
