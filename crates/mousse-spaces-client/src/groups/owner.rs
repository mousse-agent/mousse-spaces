//! An owner-only journal by stream ID (`tools.rs`): the profile's own sealed
//! owner stream, read and appended through [`OwnerIo`] exactly as requests
//! and approvals are. Entries here carry no approval effect, so they never
//! need the keeper.
use super::{connect, owner_stream::OwnerIo, requests::Appended as Outcome, Profile};
use crate::{Failure, Result};
use spaces_core::{
    wire::{owner::Appended, Hash},
    Id,
};

const CANNOT_CHECK: Failure = Failure("cannot_check");

pub(crate) struct JournalEntry {
    pub seq: u64,
    pub plain: Vec<u8>,
}

/// A stream's committed entries and the head they were read at.
pub(crate) struct Journal {
    pub head: Hash,
    pub entries: Vec<JournalEntry>,
}

async fn general(client: &mut spaces_client::Client<'_, crate::profile::Binding>) -> Result<Id> {
    client
        .group_directory()
        .await?
        .channels
        .iter()
        .find(|c| c.is_general)
        .map(|c| c.id)
        .ok_or(CANNOT_CHECK)
}

pub(crate) async fn load(profile: &mut Profile, scope: &str, stream: Id) -> Result<Journal> {
    let seal = super::private::seal_key(&profile.db, scope)?;
    let mut client = connect(&profile.groups, scope).await?;
    let place = general(&mut client).await?;
    let mut io = OwnerIo::new(
        &mut client,
        scope.to_owned(),
        seal,
        place,
        super::authority::Authority::Unknown,
    );
    let (head, entries) = io.read_stream(stream).await?;
    Ok(Journal {
        head,
        entries: entries
            .into_iter()
            .map(|(seq, plain)| JournalEntry { seq, plain })
            .collect(),
    })
}

/// Seal `plain` and append it after exactly `head`. A moved head is
/// `Stale`; other bytes under the same intent are `id_conflict`; an answer
/// that never came is `cannot_check`, never a guess.
pub(crate) async fn append(
    profile: &mut Profile,
    scope: &str,
    stream: Id,
    head: &Hash,
    intent: Hash,
    plain: &[u8],
) -> Result<Appended> {
    let seal = super::private::seal_key(&profile.db, scope)?;
    let mut client = connect(&profile.groups, scope).await?;
    let place = general(&mut client).await?;
    let mut io = OwnerIo::new(
        &mut client,
        scope.to_owned(),
        seal,
        place,
        super::authority::Authority::Unknown,
    );
    match io.write_stream(stream, head, &intent, plain, false).await {
        Outcome::Recorded => Ok(Appended::Recorded {
            seq: 0,
            hash: *head,
            receipt: None,
            replay: false,
        }),
        Outcome::Stale => {
            let (now, _) = io.read_stream(stream).await?;
            Ok(Appended::Stale { seq: 0, head: now })
        }
        Outcome::Unconfirmed => Ok(Appended::Unconfirmed),
        Outcome::Conflict => Err(Failure("id_conflict")),
        Outcome::Limit => Err(Failure("limit")),
        Outcome::Unknown => Err(CANNOT_CHECK),
    }
}
