//! Messages with bot fields must stay readable by clients built before bots.
//! `old_verify` is a frozen copy of `Message::verify` from before bot support.
//! `old_meta` is a frozen copy of `Meta::verify` from before readers accepted
//! more than 32 mentions (`docs/groups-wire-caps.md`, Stage R).
use mousse_net_core::{cbor::Fields, identity::PublicKey, relay_hosted::records::SignedEnvelope};

/// Returns the message text if a pre-bot client accepts these bytes.
pub fn old_verify(raw: &[u8]) -> Option<String> {
    const MESSAGE: usize = 16 * 1024;
    if raw.len() > MESSAGE + 512 {
        return None;
    }
    let env = SignedEnvelope::decode(raw).ok()?;
    let mut f = Fields::decode(&env.record).ok()?;
    let ok = f.text(1).ok()? == "mousse-spaces-message-v1"
        && f.uint(2).ok()? == 1
        && f.text(9).ok()? == "text"
        && f.array(11).ok()?.is_empty();
    if !ok {
        return None;
    }
    let _group: [u8; 16] = f.fixed(3).ok()?;
    let _channel: [u8; 16] = f.fixed(4).ok()?;
    let _id: [u8; 16] = f.fixed(5).ok()?;
    let _member: [u8; 16] = f.fixed(6).ok()?;
    let author = PublicKey::from_sec1(&f.bytes(7).ok()?).ok()?;
    let created = f.uint(8).ok()?;
    let text = f.text(10).ok()?;
    f.finish().ok()?;
    (created <= i64::MAX as u64
        && !text.trim().is_empty()
        && text.len() <= MESSAGE
        && env.verify(&author).is_ok())
    .then_some(text)
}

/// A message's group, channel, ID and author.
pub type OldMessage = ([u8; 16], [u8; 16], [u8; 16], PublicKey);
/// An annotation's mentions and bot ID.
pub type OldMeta = (Vec<[u8; 16]>, Option<[u8; 16]>);

/// Returns the mentions and bot ID if a client from before Stage R accepts
/// this annotation for a message with these fields and record digest.
pub fn old_meta(raw: &[u8], message: OldMessage, digest: [u8; 32]) -> Option<OldMeta> {
    use mousse_net_core::cbor::Value::Bytes;
    const META: usize = 1024;
    const MAX_MENTIONS: usize = 32;
    if raw.len() > META {
        return None;
    }
    let env = SignedEnvelope::decode(raw).ok()?;
    let mut f = Fields::decode(&env.record).ok()?;
    if f.text(1).ok()? != "mousse-spaces-message-meta-v1" || f.uint(2).ok()? != 1 {
        return None;
    }
    let group: [u8; 16] = f.fixed(3).ok()?;
    let channel: [u8; 16] = f.fixed(4).ok()?;
    let id: [u8; 16] = f.fixed(5).ok()?;
    let signed_digest: [u8; 32] = f.fixed(6).ok()?;
    let author = PublicKey::from_sec1(&f.bytes(7).ok()?).ok()?;
    let values = f.array(8).ok()?;
    if values.len() > MAX_MENTIONS {
        return None;
    }
    let mut mentions: Vec<[u8; 16]> = Vec::with_capacity(values.len());
    for value in values {
        let Bytes(raw) = value else {
            return None;
        };
        let id: [u8; 16] = raw.try_into().ok()?;
        if mentions.last().is_some_and(|last| *last >= id) {
            return None;
        }
        mentions.push(id);
    }
    let bot = match f.optional(9) {
        None => None,
        Some(Bytes(b)) => Some(b.try_into().ok()?),
        Some(_) => return None,
    };
    f.finish().ok()?;
    ((group, channel, id, author) == message
        && signed_digest == digest
        && env.verify(&author).is_ok())
    .then_some((mentions, bot))
}
