//! `requests.*` frames (permissions plan §5, §6, §8): may a signed request
//! chain go on now? The store decides; this file only parses frames.
//!
//! Not activated: served only once the server echoes
//! `wire::requests::FEATURE_REQUESTS`, which it must do only when
//! `gate::enabled()`. The frame carries links, IDs and digests, never an
//! input, a result or words. Nothing is stored.
use spaces_core::wire::{pack, requests::Check};
use spaces_store::RemoteSession;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Frame kinds for the allowlist and dispatch.
pub(crate) const KINDS: [&str; 1] = ["requests.check"];

/// Answer one `requests.*` request: an empty map, or `access_denied`.
pub(crate) fn handle(session: &RemoteSession<'_>, kind: &str, body: &[u8]) -> Result<Vec<u8>> {
    match kind {
        "requests.check" => {
            let r = Check::decode(body)?;
            session.requests_check(&r, now_ms())?;
            Ok(pack(Vec::new()))
        }
        _ => Err(spaces_core::wire::Invalid.into()),
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(u64::MAX, |d| {
            u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
        })
}
