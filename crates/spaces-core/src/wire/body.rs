//! Long message bodies, Stage L (`docs/groups-wire-caps.md`, sections 3 and 6;
//! #208): `mousse-spaces-message-body-v1`.
//!
//! A body of at most [`MESSAGE`] bytes is an ordinary message. A longer one is
//! sent as a lead-in message, which every reader verifies, and this signed
//! record, which names the whole body by length and SHA-256. The body's bytes
//! travel apart from the `send` frame (files' uploads, `parts-v1`), so a frame
//! never carries them inline.
//!
//! The lead-in is canonical ([`lead_in`]): the longest prefix of the body
//! that ends on a character boundary and fits [`MESSAGE`] with
//! [`CONTINUATION`]. The server and every reader recompute and compare it, so a
//! lead-in can never say something the body does not.
use super::{ensure, key, pack, public, signer, text, Fields, Hash, Invalid, Message, Purpose};
use super::{Result, SpaceSigner, MESSAGE};
use crate::{Id, PublicKey};
use mousse_net_core::{cbor::Value::Uint, relay_hosted::records::SignedEnvelope};
use sha2::{Digest, Sha256};

const DOMAIN: &str = "mousse-spaces-message-body-v1";

/// The fixed last line of every lead-in: what an older reader shows instead
/// of the rest of the body.
pub const CONTINUATION: &str = "\n\n… continued: update Mousse to read the rest.";

/// The lead-in of `body`, or `None` when the body fits one message.
pub fn lead_in(body: &str) -> Option<String> {
    if body.len() <= MESSAGE {
        return None;
    }
    let mut cut = MESSAGE - CONTINUATION.len();
    while !body.is_char_boundary(cut) {
        cut -= 1;
    }
    Some(format!("{}{CONTINUATION}", &body[..cut]))
}

#[derive(Clone, Debug, PartialEq)]
pub struct Body {
    pub group: Id,
    pub channel: Id,
    pub message: Id,
    /// SHA-256 of the lead-in's message record.
    pub lead_in: Hash,
    pub author: PublicKey,
    /// Length of the body's UTF-8 bytes; more than [`MESSAGE`].
    pub length: u64,
    /// SHA-256 of the body's UTF-8 bytes.
    pub sha256: Hash,
}

impl Body {
    /// The body record for a signed lead-in message and its whole body. The
    /// lead-in's text must be the body's canonical [`lead_in`].
    pub fn for_message(signed: &[u8], body: &str) -> Result<Self> {
        let (m, digest) = Message::verify(signed)?;
        ensure(lead_in(body).as_deref() == Some(m.text.as_str()))?;
        Ok(Self {
            group: m.group,
            channel: m.channel,
            message: m.id,
            lead_in: digest,
            author: m.author,
            length: body.len() as u64,
            sha256: Sha256::digest(body.as_bytes()).into(),
        })
    }

    pub fn signed_with(&self, k: &(impl SpaceSigner + ?Sized)) -> Result<Vec<u8>> {
        ensure(self.author == k.public_key() && self.length > MESSAGE as u64)?;
        let fields = vec![
            (1, text(DOMAIN)),
            (2, Uint(1)),
            (3, super::bytes(&self.group)),
            (4, super::bytes(&self.channel)),
            (5, super::bytes(&self.message)),
            (6, super::bytes(&self.lead_in)),
            (7, key(self.author)),
            (8, Uint(self.length)),
            (9, super::bytes(&self.sha256)),
        ];
        signer::envelope(k, self.author, self.group, Purpose::Message, pack(fields))
    }

    /// Verify a body record against the lead-in message it belongs to.
    pub fn verify(raw: &[u8], message: &Message, digest: Hash) -> Result<Self> {
        let env = SignedEnvelope::decode(raw).map_err(|_| Invalid)?;
        let mut f = Fields::decode(&env.record)?;
        ensure(f.text(1)? == DOMAIN && f.uint(2)? == 1)?;
        let body = Self {
            group: f.fixed(3)?,
            channel: f.fixed(4)?,
            message: f.fixed(5)?,
            lead_in: f.fixed(6)?,
            author: public(&mut f, 7)?,
            length: f.uint(8)?,
            sha256: f.fixed(9)?,
        };
        f.finish()?;
        ensure(
            body.group == message.group
                && body.channel == message.channel
                && body.message == message.id
                && body.lead_in == digest
                && body.author == message.author
                && body.length > MESSAGE as u64
                && message.text.ends_with(CONTINUATION)
                && env.verify(&body.author).is_ok(),
        )?;
        Ok(body)
    }

    /// Check the whole body a reader assembled, and that the lead-in it
    /// verified is that body's canonical one.
    pub fn check(&self, lead_in_text: &str, body: &[u8]) -> Result<String> {
        ensure(body.len() as u64 == self.length)?;
        ensure(<[u8; 32]>::from(Sha256::digest(body)) == self.sha256)?;
        let body = std::str::from_utf8(body).map_err(|_| Invalid)?;
        ensure(lead_in(body).as_deref() == Some(lead_in_text))?;
        Ok(body.to_owned())
    }
}

