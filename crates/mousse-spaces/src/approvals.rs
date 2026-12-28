//! `approval.*` frames: receipt-backed publication of an approval card
//! (permissions plan §3, §7). The store decides; this file parses frames and
//! commits publications with the keeper.
//!
//! Not activated: served only once the server echoes
//! `wire::approvals::FEATURE_APPROVALS`, which needs the owner stream and
//! `gate::enabled()`. Without a keeper every publication is `Unconfirmed` and
//! nothing is sent.
use groups_log::keeper::{Keeper, KeeperError, SendIntent, SendReceipt};
use groups_log::Stay;
use spaces_core::{
    wire::{
        approvals::{LookupPublication, Publication, Sent},
        owner::KeeperReceipt,
        Hash,
    },
    PublicKey,
};
use spaces_store::{ConfirmError, Release, RemoteSession};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Frame kinds for the allowlist and dispatch.
pub(crate) const KINDS: [&str; 2] = ["approval.publish", "approval.lookup"];

/// Answer one `approval.*` request at `now` (Unix milliseconds). `release`
/// is the keeper for this Group, if one is configured.
pub(crate) fn handle(
    session: &RemoteSession<'_>,
    kind: &str,
    body: &[u8],
    release: Option<&mut dyn Release>,
    now: u64,
) -> Result<Vec<u8>> {
    Ok(match kind {
        "approval.publish" => {
            let p = Publication::decode(body)?;
            session.approval_publish(&p, release, now)?.encode()
        }
        "approval.lookup" => {
            let r = LookupPublication::decode(body)?;
            Sent::encode_lookup(&session.approval_lookup(r.id, r.owner)?)
        }
        _ => return Err(spaces_core::wire::Invalid.into()),
    })
}

/// Commits a publication with the Group's keeper as a restricted send: its
/// ID as the message, its intent as the content, its readers' memberships as
/// the readers, at the keeper's current head.
pub(crate) struct KeeperRelease<'a> {
    pub keeper: &'a mut dyn Keeper,
    /// The Group the session is for: a head of another is no release.
    pub group: [u8; 16],
    /// The keeper's key: a receipt that does not check is no release.
    pub key: PublicKey,
    /// The publication's readers' memberships in the keeper's log, sorted.
    /// Resolved by the caller from the same member IDs; none may be missing.
    pub stays: Vec<Stay>,
}

/// A head moved between reading it and committing: read it again, once.
const TRIES: usize = 2;

impl Release for KeeperRelease<'_> {
    fn commit(
        &mut self,
        p: &Publication,
        intent: &Hash,
    ) -> std::result::Result<Vec<u8>, ConfirmError> {
        let sorted = self.stays.windows(2).all(|w| w[0] < w[1]);
        if !sorted || self.stays.len() != p.readers.len() {
            return Err(ConfirmError::Unavailable);
        }
        for _ in 0..TRIES {
            let mut nonce = [0; 32];
            getrandom::fill(&mut nonce).map_err(|_| ConfirmError::Unavailable)?;
            let proof = self
                .keeper
                .head(nonce)
                .map_err(|_| ConfirmError::Unavailable)?;
            if proof.verify(&self.key).is_err() || proof.nonce != nonce || proof.group != self.group
            {
                return Err(ConfirmError::Unavailable);
            }
            let asked = SendIntent {
                group: self.group,
                message: p.id,
                content: *intent,
                readers: self.stays.clone(),
                head: proof.head,
                generation: proof.generation,
            };
            // The same ID with the same content and readers returns the
            // first receipt, wherever the head is now.
            match self.keeper.commit_send(&asked) {
                Ok(receipt) => return checked(&receipt, &asked, &self.key),
                Err(KeeperError::Stale { .. }) => continue,
                Err(KeeperError::Conflict) => return Err(ConfirmError::Conflict),
                Err(_) => return Err(ConfirmError::Unavailable),
            }
        }
        Err(ConfirmError::Unavailable)
    }
}

/// The receipt is the keeper's, for exactly this publication.
fn checked(
    r: &SendReceipt,
    asked: &SendIntent,
    key: &PublicKey,
) -> std::result::Result<Vec<u8>, ConfirmError> {
    let same = r.intent.group == asked.group
        && r.intent.message == asked.message
        && r.intent.content == asked.content
        && r.intent.readers == asked.readers;
    if !same || r.verify(key).is_err() {
        return Err(ConfirmError::Unavailable);
    }
    Ok(KeeperReceipt {
        group: r.intent.group,
        message: r.intent.message,
        content: r.intent.content,
        readers: r.intent.readers.clone(),
        head: r.intent.head,
        generation: r.intent.generation,
        position: r.position,
        signature: r.signature.as_bytes().to_vec(),
    }
    .encode())
}

#[cfg(test)]
mod tests {
    use super::*;
    use groups_log::fold::AccessState;
    use groups_log::keeper::MemoryKeeper;
    use spaces_core::wire::approvals::{DAY_MS, NO_FILES};
    use spaces_store::SoftwareKey;

    fn keeper(group: [u8; 16], stay: Stay) -> (MemoryKeeper, PublicKey) {
        let key = SoftwareKey::from_secret_bytes(&[7; 32]).unwrap();
        let owner = SoftwareKey::from_secret_bytes(&[8; 32]).unwrap();
        let writer = owner.public_key().fingerprint();
        let genesis = AccessState::genesis(group, &owner.public_key(), stay, writer);
        let k = MemoryKeeper::new(key, genesis);
        let public = k.public_key();
        (k, public)
    }

    fn publication(signed: u8) -> Publication {
        Publication {
            id: [1; 16],
            owner: [2; 16],
            bot: [3; 16],
            conversation: [4; 16],
            epoch: 1,
            readers: vec![[2; 16]],
            signed: vec![signed; 40],
            files: NO_FILES,
            consent: [6; 32],
            issued: 1_000,
            expires: 1_000 + DAY_MS,
            repeat: None,
        }
    }

    #[test]
    fn the_keeper_commits_a_publication_once() {
        let stay = [5; 16];
        let (mut k, key) = keeper([1; 16], stay);
        let p = publication(9);
        let release = |k: &mut MemoryKeeper, p: &Publication| {
            KeeperRelease {
                keeper: k,
                group: [1; 16],
                key,
                stays: vec![stay],
            }
            .commit(p, &p.intent())
        };
        let first = release(&mut k, &p).unwrap();
        let r = KeeperReceipt::decode(&first).unwrap();
        assert_eq!((r.message, r.content), (p.id, p.intent()));
        // A lost answer: the same receipt, not a second send.
        assert_eq!(release(&mut k, &p).unwrap(), first);
        // Other bytes under the same ID conflict.
        assert_eq!(
            release(&mut k, &publication(8)),
            Err(ConfirmError::Conflict)
        );
        // A reader the keeper cannot place: nothing is committed.
        let missing = KeeperRelease {
            keeper: &mut k,
            group: [1; 16],
            key,
            stays: vec![],
        }
        .commit(&p, &p.intent());
        assert_eq!(missing, Err(ConfirmError::Unavailable));
    }
}
