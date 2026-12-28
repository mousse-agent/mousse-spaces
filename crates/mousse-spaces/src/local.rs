//! Local authority mode: a Group whose owner-signed genesis chose local
//! authority (no keeper) runs its private conversations, owner stream,
//! approvals and request checks on this one server, with no keeper or
//! witness and no `MOUSSE_SPACES_PRIVATE`.
//!
//! The store decides each release and confirmation inside its committing
//! transaction, from live state: the caller's membership and device as the
//! session resolves them, no removal recorded, the conversation's current
//! epoch and its exact readers and bots. Only then does [`LocalAuthority`]
//! sign a local receipt (`spaces_core::wire::local`) with this server's
//! signing key, the writer the genesis names, binding that decision and the
//! store revision. It is live authority for this server's own decisions,
//! never a recovery or keeper proof: nothing survives a restore from an old
//! backup, which is unsupported in this mode.
//!
//! A Group whose genesis names keepers keeps requiring the keeper gate
//! exactly as before, and never falls back to local, whatever the keeper
//! configuration. A Group without a verified genesis, or with one that
//! names neither, gets neither.

use spaces_core::wire::local::LocalReceipt;
use spaces_store::{
    Authority, Commit, Confirm, ConfirmError, Release, Releaser, RemoteSession, SoftwareKey,
};

/// How a Group's private work is vouched for on this server.
#[derive(Clone, Copy)]
pub(crate) enum Mode<'a> {
    /// The keeper gate decides, as before: keeper-named Groups, and every
    /// Group that isn't local (which the gate then refuses).
    Keeper,
    /// This server decides, signing with its key.
    Local(&'a SoftwareKey),
}

/// The session's Group's [`Mode`]: local only when its verified genesis
/// chose local authority and names this server's key as the writer.
pub(crate) fn mode<'a>(session: &RemoteSession<'_>, signing: &'a SoftwareKey) -> Mode<'a> {
    match session.authority() {
        Ok((Authority::Local { writer }, _)) if writer == signing.public_key().fingerprint() => {
            Mode::Local(signing)
        }
        _ => Mode::Keeper,
    }
}

/// Signs local receipts for what the store decided inside its transaction.
pub(crate) struct LocalAuthority<'a> {
    pub signing: &'a SoftwareKey,
}

impl LocalAuthority<'_> {
    #[allow(clippy::too_many_arguments)]
    fn sign(
        &self,
        group: spaces_core::Id,
        message: spaces_core::Id,
        content: spaces_core::wire::Hash,
        readers: Vec<spaces_core::Id>,
        bots: Vec<spaces_core::Id>,
        epoch: u64,
        revision: u64,
    ) -> Result<Vec<u8>, ConfirmError> {
        LocalReceipt {
            group,
            message,
            content,
            readers,
            bots,
            epoch,
            revision,
            writer: self.signing.public_key(),
        }
        .sign(self.signing)
        .map_err(|_| ConfirmError::Unavailable)
    }
}

impl Releaser for LocalAuthority<'_> {
    fn release(&mut self, r: &Release) -> Result<Vec<u8>, ConfirmError> {
        self.sign(
            r.group,
            r.message,
            r.content,
            r.readers.clone(),
            r.bots.clone(),
            r.epoch,
            r.revision,
        )
    }
}

impl Confirm for LocalAuthority<'_> {
    /// The owner's own entry: its one reader is the owner, no bots, epoch 0.
    fn confirm(&mut self, c: &Commit) -> Result<Vec<u8>, ConfirmError> {
        self.sign(
            c.group,
            c.entry,
            c.content,
            vec![c.owner],
            vec![],
            0,
            c.revision,
        )
    }
}
