//! `approval.*` frames: receipt-backed publication of an approval card
//! (permissions plan §3, §7). The store decides; this file only parses
//! frames. The keeper releases each publication as a restricted send to every
//! reader of the conversation at its epoch ([`Releaser`]), never through the
//! owner's journal confirmation: dispatch passes `gate::confirm_for(group)`.
//!
//! Not activated: served only once the server echoes
//! `wire::approvals::FEATURE_APPROVALS`, which needs the owner stream and
//! `gate::enabled()`. Without a keeper every publication is `Unconfirmed` and
//! nothing is sent.
use spaces_core::wire::approvals::{LookupPublication, Publication, Sent};
use spaces_store::{BotSession, Releaser, RemoteSession};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Frame kinds for the allowlist and dispatch.
pub(crate) const KINDS: [&str; 2] = ["approval.publish", "approval.lookup"];

/// Answer one `approval.*` request at `now` (Unix milliseconds). `releaser`
/// is this Group's keeper, if one is configured.
pub(crate) fn handle(
    session: &RemoteSession<'_>,
    kind: &str,
    body: &[u8],
    releaser: Option<&mut dyn Releaser>,
    now: u64,
) -> Result<Vec<u8>> {
    Ok(match kind {
        "approval.publish" => {
            let p = Publication::decode(body)?;
            session.approval_publish(&p, releaser, now)?.encode()
        }
        "approval.lookup" => {
            let r = LookupPublication::decode(body)?;
            Sent::encode_lookup(&session.approval_lookup(r.id, r.owner)?)
        }
        _ => return Err(spaces_core::wire::Invalid.into()),
    })
}

/// Answer one `approval.*` request on a bot socket: an owner's personal bot
/// publishes the reply its owner allowed, and asks whether it went out. The
/// releaser is chosen as for the owner's session: this server's key for a
/// local-authority Group, else the keeper gate (refused while it is shut).
pub(crate) fn handle_bot(
    session: &BotSession<'_>,
    kind: &str,
    body: &[u8],
    signing: &spaces_store::SoftwareKey,
    now: u64,
) -> Result<Vec<u8>> {
    let mode = crate::local::of(session.authority(), signing);
    if !matches!(mode, crate::local::Mode::Local(_)) && !crate::gate::enabled() {
        return Err(spaces_store::Error::from(spaces_core::Error::Denied).into());
    }
    crate::private::releasing(mode, session.group(), |releaser| -> Result<Vec<u8>> {
        Ok(match kind {
            "approval.publish" => {
                let p = Publication::decode(body)?;
                session.approval_publish(&p, releaser, now)?.encode()
            }
            "approval.lookup" => {
                let r = LookupPublication::decode(body)?;
                Sent::encode_lookup(&session.approval_lookup(r.id, r.owner)?)
            }
            _ => return Err(spaces_core::wire::Invalid.into()),
        })
    })
}
