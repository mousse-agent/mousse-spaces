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

    /// The length and SHA-256 of a body record a server already verified
    /// and stored, without its message.
    pub fn stored(raw: &[u8]) -> Result<(u64, Hash)> {
        let env = SignedEnvelope::decode(raw).map_err(|_| Invalid)?;
        let mut f = Fields::decode(&env.record)?;
        ensure(f.text(1)? == DOMAIN && f.uint(2)? == 1)?;
        for n in 3..=6 {
            f.bytes(n)?;
        }
        public(&mut f, 7)?;
        let length = f.uint(8)?;
        let sha256 = f.fixed(9)?;
        f.finish()?;
        Ok((length, sha256))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{identity, send_bound, send_fits, Meta};
    use mousse_net_core::identity::SoftwareKey;

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    /// A body of `n` bytes mixing one-, two- and four-byte characters, so a
    /// cut at a fixed byte offset would often split one.
    fn body(n: usize) -> String {
        let mut s = String::new();
        let mut i = 0;
        while s.len() < n {
            s.push(['a', 'é', '😀', ' '][i % 4]);
            i += 1;
        }
        s
    }

    fn lead(k: &SoftwareKey, body: &str) -> Vec<u8> {
        Message {
            group: [1; 16],
            channel: [2; 16],
            id: [3; 16],
            member: [5; 16],
            author: k.public_key(),
            created: 1,
            text: lead_in(body).unwrap(),
        }
        .signed(k)
        .unwrap()
    }

    /// The frozen check of a reader from before Stage L: an ordinary message
    /// of at most `MESSAGE` text bytes.
    fn old_reader_shows(raw: &[u8]) -> Option<String> {
        let (m, _) = Message::verify(raw).ok()?;
        (raw.len() <= MESSAGE + 512 && m.text.len() <= MESSAGE).then_some(m.text)
    }

    #[test]
    fn a_short_body_is_an_ordinary_message() {
        assert_eq!(lead_in(&"x".repeat(MESSAGE)), None);
        assert!(lead_in(&"x".repeat(MESSAGE + 1)).is_some());
    }

    #[test]
    fn the_lead_in_is_a_canonical_bounded_prefix() {
        for n in [MESSAGE + 1, MESSAGE + 3, 40_000, 1 << 20] {
            let b = body(n);
            let l = lead_in(&b).unwrap();
            assert!(l.len() <= MESSAGE, "{n}");
            assert!(l.ends_with(CONTINUATION));
            let prefix = &l[..l.len() - CONTINUATION.len()];
            assert!(b.starts_with(prefix));
            // Longest: one more character would not fit.
            let next = b[prefix.len()..].chars().next().unwrap();
            assert!(prefix.len() + next.len_utf8() + CONTINUATION.len() > MESSAGE);
        }
    }

    /// A long body round-trips between new peers: the reader verifies the
    /// record against the lead-in and the assembled bytes against the record.
    /// An older reader verifies the same lead-in and shows the bounded form.
    #[test]
    fn a_long_body_round_trips_and_an_old_reader_gets_the_lead_in() {
        let k = key(4);
        let b = body(100_000);
        let raw = lead(&k, &b);
        let record = Body::for_message(&raw, &b)
            .unwrap()
            .signed_with(&k)
            .unwrap();

        let (m, digest) = Message::verify(&raw).unwrap();
        let got = Body::verify(&record, &m, digest).unwrap();
        assert_eq!(got.check(&m.text, b.as_bytes()).unwrap(), b);

        let shown = old_reader_shows(&raw).unwrap();
        assert!(
            shown.ends_with(CONTINUATION)
                && b.starts_with(&shown[..shown.len() - CONTINUATION.len()])
        );
    }

    #[test]
    fn a_record_or_body_that_does_not_match_is_refused() {
        let k = key(4);
        let b = body(40_000);
        let raw = lead(&k, &b);
        let (m, digest) = Message::verify(&raw).unwrap();
        let rec = Body::for_message(&raw, &b).unwrap();
        // A lead-in that is not this body's.
        let other = body(50_000).replace('a', "b");
        assert!(Body::for_message(&raw, &other).is_err());
        // Another signer, another message digest.
        let stranger = key(8);
        let forged = Body {
            author: stranger.public_key(),
            ..rec.clone()
        }
        .signed_with(&stranger)
        .unwrap();
        assert!(Body::verify(&forged, &m, digest).is_err());
        let signed = rec.signed_with(&k).unwrap();
        assert!(Body::verify(&signed, &m, [0; 32]).is_err());
        // Assembled bytes that are short, changed or not this lead-in's body.
        let got = Body::verify(&signed, &m, digest).unwrap();
        assert!(got.check(&m.text, &b.as_bytes()[1..]).is_err());
        let mut changed = b.clone().into_bytes();
        *changed.last_mut().unwrap() ^= 1;
        assert!(got.check(&m.text, &changed).is_err());
        // No record for a body that fits one message.
        let short = Body {
            length: MESSAGE as u64,
            ..rec
        };
        assert!(short.signed_with(&k).is_err());
    }

    /// A retry signs the same records again: the identity is the same, so the
    /// server commits once. Another body is another identity.
    #[test]
    fn a_retry_keeps_the_identity_and_another_body_does_not() {
        let k = key(4);
        let b = body(40_000);
        let raw = lead(&k, &b);
        let (_, digest) = Message::verify(&raw).unwrap();
        let record = Body::for_message(&raw, &b)
            .unwrap()
            .signed_with(&k)
            .unwrap();
        let id = |rec: &[u8]| {
            identity::identity(
                &digest,
                &identity::Records::of(None, None, Some(rec), None).unwrap(),
            )
        };
        // The same content under another signature (a platform signer).
        let mut env = SignedEnvelope::decode(&record).unwrap();
        env.signature = k.sign_raw(b"another signature");
        assert_eq!(id(&env.encode()), id(&record));
        let other = Body {
            sha256: [9; 32],
            ..Body::for_message(&raw, &b).unwrap()
        }
        .signed_with(&k)
        .unwrap();
        assert_ne!(id(&other), id(&record));
        assert!(identity::Records::of(None, None, Some(&record), None)
            .unwrap()
            .extended());
    }

    /// The `send` frame carries the lead-in, an annotation and the body record,
    /// and fits the default bound; the body itself would not, so it never rides
    /// inline and an oversized frame is still refused.
    #[test]
    fn the_send_frame_fits_and_the_body_inline_would_not() {
        let k = key(4);
        let b = body(1 << 20);
        let raw = lead(&k, &b);
        let meta = Meta::for_message(&raw, vec![[6; 16]], None)
            .unwrap()
            .signed_with(&k)
            .unwrap();
        let record = Body::for_message(&raw, &b)
            .unwrap()
            .signed_with(&k)
            .unwrap();
        let frame = pack(vec![
            (1, super::super::bytes(&raw)),
            (2, super::super::bytes(&meta)),
            (6, super::super::bytes(&record)),
            (7, super::super::bytes(&[1; 32])),
        ]);
        assert!(send_fits([1; 16], &frame, send_bound(false)));
        let inline = pack(vec![
            (1, super::super::bytes(&raw)),
            (6, super::super::bytes(b.as_bytes())),
        ]);
        assert!(!send_fits([1; 16], &inline, send_bound(false)));
        assert!(!send_fits([1; 16], &inline, send_bound(true)));
    }
}
