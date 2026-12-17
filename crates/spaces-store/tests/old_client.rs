//! Messages with bot fields must stay readable by clients built before bots.
//! `old_verify` is a frozen copy of `Message::verify` from before bot support.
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
