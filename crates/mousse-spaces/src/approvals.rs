//! `approval.*` frames: receipt-backed publication of an approval card
//! (permissions plan §3, §7). The store decides; this file only parses
//! frames. The keeper commits each publication through the same owner-stream
//! `Confirm` hook as approval effects: dispatch passes
//! `gate::confirm_for(group)`.
//!
//! Not activated: served only once the server echoes
//! `wire::approvals::FEATURE_APPROVALS`, which needs the owner stream and
//! `gate::enabled()`. Without a keeper every publication is `Unconfirmed` and
//! nothing is sent.
use spaces_core::wire::approvals::{LookupPublication, Publication, Sent};
use spaces_store::{Confirm, RemoteSession};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Frame kinds for the allowlist and dispatch.
pub(crate) const KINDS: [&str; 2] = ["approval.publish", "approval.lookup"];

/// Answer one `approval.*` request at `now` (Unix milliseconds). `confirm`
/// is this Group's keeper, if one is configured.
pub(crate) fn handle(
    session: &RemoteSession<'_>,
    kind: &str,
    body: &[u8],
    confirm: Option<&mut dyn Confirm>,
    now: u64,
) -> Result<Vec<u8>> {
    Ok(match kind {
        "approval.publish" => {
            let p = Publication::decode(body)?;
            session.approval_publish(&p, confirm, now)?.encode()
        }
        "approval.lookup" => {
            let r = LookupPublication::decode(body)?;
            Sent::encode_lookup(&session.approval_lookup(r.id, r.owner)?)
        }
        _ => return Err(spaces_core::wire::Invalid.into()),
    })
}
