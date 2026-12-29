//! Frozen admission checks: what a server accepted before readers were
//! relaxed (`docs/groups-wire-caps.md`, Stage R0).
//!
//! Decoders such as [`Meta::verify`] are bounded only by the frame they
//! arrived in, so a newer reader accepts more than an older one. Every server
//! and store path that *accepts* data calls the matching check here first, so
//! a relaxed decoder never widens what a server stores or serves. Older
//! readers therefore still decode everything a server returns. These
//! constants never change; Stage W bypasses a check only toward a connection
//! that declared the matching feature.
use super::{ensure, Hash, Message, Meta, Result};

/// Most mentions an annotation could carry before Stage R.
pub const MENTIONS: usize = 32;
/// Largest signed annotation before Stage R.
pub const META: usize = 1024;

/// Admit an annotation exactly as before Stage R: the decoder's checks plus
/// the old size and mention bounds, all refused with the same error.
pub fn meta(raw: &[u8], message: &Message, digest: Hash) -> Result<Meta> {
    ensure(raw.len() <= META)?;
    let meta = Meta::verify(raw, message, digest)?;
    ensure(meta.mentions.len() <= MENTIONS)?;
    Ok(meta)
}
