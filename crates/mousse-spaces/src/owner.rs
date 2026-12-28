//! `owner.*` frames: a member's own sealed stream (permissions plan, stages
//! 6–9). The store decides who may read and append; this file only parses
//! frames and confirms approval effects with the keeper.
//!
//! Not activated: the frames are served only once the server echoes
//! `wire::owner::FEATURE_OWNER_STREAM`, which it must do only when
//! `gate::enabled()` and a keeper are configured. Without a keeper an effect
//! entry is answered `Unconfirmed` and nothing is stored; nothing here
//! pretends to confirm.
use groups_log::keeper::{Keeper, KeeperError, SendIntent, SendReceipt};
use groups_log::Stay;
use spaces_core::{
    wire::owner::{Append, Current, Found, KeeperReceipt, Load, Lookup},
    PublicKey,
};
use spaces_store::{Commit, Confirm, ConfirmError, RemoteSession};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Frame kinds for the allowlist and dispatch.
pub(crate) const KINDS: [&str; 4] = [
    "owner.load",
    "owner.append",
    "owner.current",
    "owner.lookup",
];

/// Answer one `owner.*` request. `confirm` is the keeper for this Group, if
/// one is configured.
pub(crate) fn handle(
    session: &RemoteSession<'_>,
    kind: &str,
    body: &[u8],
    confirm: Option<&mut dyn Confirm>,
) -> Result<Vec<u8>> {
    Ok(match kind {
        "owner.load" => {
            let r = Load::decode(body)?;
            session.owner_load(r.owner, r.stream, r.after)?.encode()
        }
        "owner.append" => {
            let r = Append::decode(body)?;
            session.owner_append(&r, confirm)?.encode()
        }
        "owner.current" => {
            let r = Current::decode(body)?;
            session.owner_current(r.owner, r.stream)?.encode()
        }
        "owner.lookup" => {
            let r = Lookup::decode(body)?;
            Found::encode(&session.owner_lookup(r.owner, &r.intent)?)
        }
        _ => return Err(spaces_core::wire::Invalid.into()),
    })
}

/// Confirms effect entries with the Group's keeper as committed sends: the
/// entry ID as the message, its content digest, the owner's membership as
/// the only reader, at the keeper's current head.
pub(crate) struct KeeperConfirm<'a> {
    pub keeper: &'a mut dyn Keeper,
    /// The keeper's key: a receipt that does not check is no confirmation.
    pub key: PublicKey,
    /// The owner's membership in the keeper's log.
    pub stay: Stay,
    /// The head and generation the gate just verified against this server's
    /// folded state. A commit happens only there: a newer head this server
    /// hasn't examined stops publication until it catches up and checks again.
    pub at: (groups_log::Hash, u64),
}

impl Confirm for KeeperConfirm<'_> {
    fn confirm(&mut self, c: &Commit) -> std::result::Result<Vec<u8>, ConfirmError> {
        commit_send_at(
            &mut *self.keeper,
            &self.key,
            self.at,
            SendTo {
                group: c.group,
                message: c.entry,
                content: c.content,
                readers: vec![self.stay],
            },
        )
    }
}

/// A restricted send for the keeper to commit: `readers` are memberships in
/// its log, sorted, without repeats.
pub(crate) struct SendTo {
    pub group: spaces_core::Id,
    pub message: spaces_core::Id,
    pub content: groups_log::Hash,
    pub readers: Vec<Stay>,
}

/// Commit `to` with `keeper` at `at`, the head and generation the gate just
/// verified, and return the receipt checked against `key`. The same message
/// and content to the same readers returns the first receipt, whatever the
/// head is now. Never retried on a newer, unexamined head.
pub(crate) fn commit_send_at(
    keeper: &mut dyn Keeper,
    key: &PublicKey,
    at: (groups_log::Hash, u64),
    to: SendTo,
) -> std::result::Result<Vec<u8>, ConfirmError> {
    if to.readers.is_empty() || !to.readers.windows(2).all(|w| w[0] < w[1]) {
        return Err(ConfirmError::Unavailable);
    }
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(|_| ConfirmError::Unavailable)?;
    let proof = keeper.head(nonce).map_err(|_| ConfirmError::Unavailable)?;
    if proof.verify(key).is_err() || proof.nonce != nonce || proof.group != to.group {
        return Err(ConfirmError::Unavailable);
    }
    if (proof.head, proof.generation) != at {
        return Err(ConfirmError::Unavailable);
    }
    let intent = SendIntent {
        group: to.group,
        message: to.message,
        content: to.content,
        readers: to.readers,
        head: proof.head,
        generation: proof.generation,
    };
    match keeper.commit_send(&intent) {
        Ok(receipt) => checked(&receipt, &intent, key),
        Err(KeeperError::Conflict) => Err(ConfirmError::Conflict),
        Err(_) => Err(ConfirmError::Unavailable),
    }
}

/// The receipt is the keeper's, for exactly this entry.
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
    use spaces_core::wire::owner::{commit_content, entry_id};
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

    fn commit(group: [u8; 16], sealed: &[u8]) -> Commit {
        let (owner, stream, intent) = ([2; 16], [3; 16], [4; 32]);
        Commit {
            group,
            owner,
            stream,
            intent,
            entry: entry_id(group, owner, stream, &intent),
            content: commit_content(group, owner, stream, &intent, sealed, true),
            revision: 1,
        }
    }

    #[test]
    fn the_keeper_confirms_once_replays_and_refuses_other_content() {
        let (group, stay) = ([1; 16], [5; 16]);
        let (mut k, key) = keeper(group, stay);
        let k_at = (k.state().head, k.state().generation);
        let c = commit(group, b"sealed");
        let first = KeeperConfirm {
            keeper: &mut k,
            key,
            stay,
            at: (k_at.0, k_at.1),
        }
        .confirm(&c)
        .unwrap();
        let r = KeeperReceipt::decode(&first).unwrap();
        assert_eq!(
            (r.message, r.content, r.readers.clone()),
            (c.entry, c.content, vec![stay])
        );
        // A lost store commit, retried: the same receipt.
        let again = KeeperConfirm {
            keeper: &mut k,
            key,
            stay,
            at: (k_at.0, k_at.1),
        }
        .confirm(&c)
        .unwrap();
        assert_eq!(again, first);
        // Other bytes under the same entry ID conflict.
        let other = commit(group, b"other");
        assert_eq!(
            KeeperConfirm {
                keeper: &mut k,
                key,
                stay,
                at: (k_at.0, k_at.1),
            }
            .confirm(&other),
            Err(ConfirmError::Conflict)
        );
        // A head this server hasn't examined is no place to commit.
        assert_eq!(
            KeeperConfirm {
                keeper: &mut k,
                key,
                stay,
                at: ([7; 32], k_at.1),
            }
            .confirm(&Commit {
                entry: [8; 16],
                ..commit(group, b"y")
            }),
            Err(ConfirmError::Unavailable)
        );
        // A keeper that does not answer confirms nothing.
        k.down = true;
        let fresh = Commit {
            entry: [9; 16],
            ..commit(group, b"x")
        };
        assert_eq!(
            KeeperConfirm {
                keeper: &mut k,
                key,
                stay,
                at: (k_at.0, k_at.1),
            }
            .confirm(&fresh),
            Err(ConfirmError::Unavailable)
        );
    }

    #[test]
    fn a_receipt_under_another_key_is_no_confirmation() {
        let (group, stay) = ([1; 16], [5; 16]);
        let (mut k, _) = keeper(group, stay);
        let k_at = (k.state().head, k.state().generation);
        let wrong = SoftwareKey::from_secret_bytes(&[9; 32])
            .unwrap()
            .public_key();
        assert_eq!(
            KeeperConfirm {
                keeper: &mut k,
                key: wrong,
                stay,
                at: (k_at.0, k_at.1),
            }
            .confirm(&commit(group, b"s")),
            Err(ConfirmError::Unavailable)
        );
    }
}
