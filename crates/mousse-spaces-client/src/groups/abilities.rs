//! Owner device abilities (`docs/groups-wire-caps.md`, 8.1a): what each of
//! this member's enrolled devices says it reads, so a writer passes an old
//! cap in this member's own sealed data only when every device can read it.
//!
//! Each device appends a record to the owner stream [`STREAM`], sealed like
//! every owner entry. The record names the device's seal key, which must be
//! the key that signed the entry's key record: no device speaks for
//! another. A device's latest readable record is what it says now; a newer
//! one with fewer abilities withdraws them.
//!
//! An ability counts only when every device enrolled now (revoked devices
//! are no longer listed) has a latest record listing it. A device with no
//! record, a record this device cannot open (sealed before it enrolled), a
//! record from an earlier seal key, or a stream that cannot be read: not
//! announcing. Every doubt keeps the old caps.
use super::{owner_stream::OwnerIo, requests::Appended as Outcome, Profile};
use crate::profile::Binding;
use crate::{Failure, Result};
use mousse_net_core::identity::PublicKey;
use mousse_net_core::identity::SoftwareKey;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spaces_core::wire::Hash;
use std::collections::{BTreeMap, BTreeSet};

/// The owner stream the records go in. Older builds never open it.
pub(crate) const STREAM: &str = "devices.abilities";
/// Approval cards past 4,000 characters and 10 files.
pub(crate) const APPROVALS_UNCAPPED: &str = "approvals-uncapped";
/// Personal bot names past 64 characters, about past 2,000 UTF-16 units,
/// and more than 256 skills chosen.
pub(crate) const BOT_TEXT_UNCAPPED: &str = "bot-text-uncapped";
/// Bot receipts with more than 256 readers or more than 3 bot IDs.
pub(crate) const RECEIPTS_UNCAPPED: &str = "receipts-uncapped";
/// Every ability a device may announce.
pub(crate) const KNOWN: [&str; 3] = [APPROVALS_UNCAPPED, BOT_TEXT_UNCAPPED, RECEIPTS_UNCAPPED];

const KIND: &str = "device.abilities";

/// The sealed plaintext of one record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Record {
    pub kind: String,
    pub version: u32,
    /// The announcing device's seal key, hex.
    pub seal: String,
    /// Sorted, no repeats, known names only.
    pub abilities: Vec<String>,
}

impl Record {
    pub(crate) fn new(seal: &PublicKey, abilities: &BTreeSet<String>) -> Self {
        Self {
            kind: KIND.into(),
            version: 1,
            seal: hex::encode(seal.as_bytes()),
            abilities: abilities.iter().cloned().collect(),
        }
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// The record `author` sealed, or `None` when it is not one: another
    /// kind or version, another device's key, or abilities out of order.
    fn decode(plain: &[u8], author: &PublicKey) -> Option<BTreeSet<String>> {
        let r: Record = serde_json::from_slice(plain).ok()?;
        let sorted = r.abilities.windows(2).all(|w| w[0] < w[1]);
        let ok =
            r.kind == KIND && r.version == 1 && r.seal == hex::encode(author.as_bytes()) && sorted;
        // Names this build does not know are kept: they never match.
        ok.then(|| r.abilities.into_iter().collect())
    }
}

/// One committed entry of [`STREAM`], as the owner stream read it.
pub(crate) struct Entry {
    pub seq: u64,
    /// The seal key that signed the entry's key record.
    pub author: PublicKey,
    /// The devices it was sealed to.
    pub recipients: BTreeSet<PublicKey>,
    /// `None`: this device cannot open it, or its author is not enrolled now.
    pub plain: Option<Vec<u8>>,
}

/// A device's latest record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Latest {
    pub abilities: BTreeSet<String>,
    pub recipients: BTreeSet<PublicKey>,
}

/// What this member's devices announced, as read now.
#[derive(Debug, Default)]
pub(crate) struct Announced {
    devices: BTreeSet<PublicKey>,
    latest: BTreeMap<PublicKey, Option<Latest>>,
}

impl Announced {
    /// The latest record of each device enrolled now (`devices`). A later
    /// entry of a device replaces its earlier one, even when this device
    /// cannot open the later one: what it says now is unknown then.
    pub(crate) fn read(devices: &[PublicKey], entries: Vec<Entry>) -> Self {
        let devices: BTreeSet<PublicKey> = devices.iter().copied().collect();
        let mut entries = entries;
        entries.sort_by_key(|e| e.seq);
        let mut latest = BTreeMap::new();
        for e in entries {
            if !devices.contains(&e.author) {
                continue;
            }
            let read = e
                .plain
                .as_deref()
                .and_then(|p| Record::decode(p, &e.author))
                .map(|abilities| Latest {
                    abilities,
                    recipients: e.recipients,
                });
            latest.insert(e.author, read);
        }
        Self { devices, latest }
    }

    /// Whether every device enrolled now announces `ability`.
    pub(crate) fn all(&self, ability: &str) -> bool {
        !self.devices.is_empty()
            && self.devices.iter().all(|d| {
                self.latest
                    .get(d)
                    .and_then(Option::as_ref)
                    .is_some_and(|l| l.abilities.contains(ability))
            })
    }

    /// Whether `me` should append a record announcing `wanted`: it has none
    /// it can read, says something else, or was sealed to other devices
    /// than the ones enrolled now (a device added since cannot open it).
    /// Nothing is written for a device that never announced anything.
    pub(crate) fn needs(&self, me: &PublicKey, wanted: &BTreeSet<String>) -> bool {
        match self.latest.get(me) {
            None => !wanted.is_empty(),
            Some(None) => true,
            Some(Some(l)) => l.abilities != *wanted || l.recipients != self.devices,
        }
    }
}

/// The abilities `declared` names that this build knows, sorted.
pub(crate) fn known(declared: &[String]) -> BTreeSet<String> {
    declared
        .iter()
        .filter(|d| KNOWN.contains(&d.as_str()))
        .cloned()
        .collect()
}

// ——— Reading and writing through the owner stream ———

/// What this member's devices announced in `io`'s Group. A stream that
/// cannot be read announces nothing: the old caps hold.
pub(crate) async fn announced(io: &mut OwnerIo<'_, '_>) -> Announced {
    match io.read_attributed(STREAM).await {
        Ok((_, devices, entries)) => Announced::read(&devices, entries),
        Err(_) => Announced::default(),
    }
}

/// Whether every device of this member in `io`'s Group announces `ability`.
pub(crate) async fn uncapped(io: &mut OwnerIo<'_, '_>, ability: &str) -> bool {
    announced(io).await.all(ability)
}

/// Append this device's record announcing `wanted`, when what it says or
/// who can read it changed. `Ok(true)`: a record was written. The intent
/// names the head it follows, so a retry replays and a later record of the
/// same words is a new entry.
pub(crate) async fn publish(io: &mut OwnerIo<'_, '_>, wanted: &BTreeSet<String>) -> Result<bool> {
    let (head, devices, entries) = io.read_attributed(STREAM).await?;
    let me = io.seal_public();
    if !Announced::read(&devices, entries).needs(&me, wanted) {
        return Ok(false);
    }
    let plain = Record::new(&me, wanted).encode();
    let intent: Hash = {
        let mut h = Sha256::new();
        for part in [
            b"mousse device abilities v1".as_slice(),
            STREAM.as_bytes(),
            me.as_bytes(),
            &head,
            &plain,
        ] {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part);
        }
        h.finalize().into()
    };
    match io.write(STREAM, &head, &intent, &plain, false).await {
        Outcome::Recorded => Ok(true),
        Outcome::Limit => Err(Failure("limit")),
        _ => Err(Failure("cannot_check")),
    }
}

// ——— Publishing on start ———

/// On a Group's first verified watch for this profile: publish this
/// device's record announcing `wanted` (what the host declared,
/// [`crate::Profile::declare_abilities`]). Not fatal; `true` once written
/// or already current, so the caller asks no more in this session. The
/// database is read before the returned future starts, which holds no
/// reference to it (as [`super::private::enroll`]).
pub(super) fn on_start<'a>(
    db: &Connection,
    groups: &'a [Binding],
    handle: &'a str,
    wanted: BTreeSet<String>,
) -> impl std::future::Future<Output = bool> + use<'a> {
    let seal = super::private::seal_key(db, handle).ok();
    async move {
        let Some(seal) = seal else {
            return false;
        };
        publish_with(seal, groups, handle, &wanted).await.is_ok()
    }
}

/// [`publish`] in the Group `handle` of `profile`, on a session of its own.
#[cfg(test)]
pub(super) async fn publish_in(
    profile: &mut Profile,
    handle: &str,
    wanted: &BTreeSet<String>,
) -> Result<bool> {
    let seal = super::private::seal_key(&profile.db, handle)?;
    publish_with(seal, &profile.groups, handle, wanted).await
}

async fn publish_with(
    seal: SoftwareKey,
    groups: &[Binding],
    handle: &str,
    wanted: &BTreeSet<String>,
) -> Result<bool> {
    let mut client = super::connect(groups, handle).await?;
    let place = super::owner_ops::general(&mut client).await?;
    let mut io = OwnerIo::new(
        &mut client,
        handle.to_owned(),
        seal,
        place,
        super::authority::Authority::Unknown,
    );
    publish(&mut io, wanted).await
}

/// Both gates in `handle`, read once: (approvals, bot text). Any failure:
/// neither. The database is read before the returned future starts.
pub(super) fn state<'a>(
    db: &Connection,
    groups: &'a [Binding],
    handle: &'a str,
) -> impl std::future::Future<Output = (bool, bool)> + use<'a> {
    let seal = super::private::seal_key(db, handle).ok();
    async move {
        let Some(seal) = seal else {
            return (false, false);
        };
        let Ok(mut client) = super::connect(groups, handle).await else {
            return (false, false);
        };
        let Ok(place) = super::owner_ops::general(&mut client).await else {
            return (false, false);
        };
        let mut io = OwnerIo::new(
            &mut client,
            handle.to_owned(),
            seal,
            place,
            super::authority::Authority::Unknown,
        );
        let a = announced(&mut io).await;
        (a.all(APPROVALS_UNCAPPED), a.all(BOT_TEXT_UNCAPPED))
    }
}

/// Whether every device of `profile`'s member in `handle` announces
/// `ability`. Any failure: no.
pub(super) async fn uncapped_in(profile: &mut Profile, handle: &str, ability: &str) -> bool {
    let Ok(seal) = super::private::seal_key(&profile.db, handle) else {
        return false;
    };
    let Ok(mut client) = super::connect(&profile.groups, handle).await else {
        return false;
    };
    let Ok(place) = super::owner_ops::general(&mut client).await else {
        return false;
    };
    let mut io = OwnerIo::new(
        &mut client,
        handle.to_owned(),
        seal,
        place,
        super::authority::Authority::Unknown,
    );
    uncapped(&mut io, ability).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::identity::SoftwareKey;

    fn key(n: u8) -> PublicKey {
        SoftwareKey::from_secret_bytes(&[n; 32])
            .unwrap()
            .public_key()
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    fn devices(ns: &[u8]) -> Vec<PublicKey> {
        ns.iter().map(|n| key(*n)).collect()
    }

    /// `author` announces `names`, sealed to `to`.
    fn entry(seq: u64, author: u8, names: &[&str], to: &[u8]) -> Entry {
        Entry {
            seq,
            author: key(author),
            recipients: devices(to).into_iter().collect(),
            plain: Some(Record::new(&key(author), &set(names)).encode()),
        }
    }

    const A: &str = APPROVALS_UNCAPPED;
    const B: &str = BOT_TEXT_UNCAPPED;

    #[test]
    fn every_enrolled_device_announcing_lifts_and_one_without_keeps_the_caps() {
        let all = Announced::read(
            &devices(&[1, 2]),
            vec![entry(1, 1, &[A, B], &[1, 2]), entry(2, 2, &[A], &[1, 2])],
        );
        assert!(all.all(A));
        // Device 2 does not announce bot text.
        assert!(!all.all(B));
        // One device with no record at all.
        let one = Announced::read(&devices(&[1, 2]), vec![entry(1, 1, &[A], &[1, 2])]);
        assert!(!one.all(A));
        // No devices: never.
        assert!(!Announced::read(&[], vec![]).all(A));
    }

    #[test]
    fn a_device_added_without_it_pulls_back_and_revoking_it_restores() {
        let entries = || vec![entry(1, 1, &[A], &[1, 2]), entry(2, 2, &[A], &[1, 2])];
        assert!(Announced::read(&devices(&[1, 2]), entries()).all(A));
        // Device 3 enrolls and has said nothing.
        assert!(!Announced::read(&devices(&[1, 2, 3]), entries()).all(A));
        // Device 3 is revoked: it is no longer listed, so no longer counts.
        assert!(Announced::read(&devices(&[1, 2]), entries()).all(A));
        // A revoked device's records count for nothing either.
        let mut with_revoked = entries();
        with_revoked.push(entry(3, 9, &[], &[1, 2, 9]));
        assert!(Announced::read(&devices(&[1, 2]), with_revoked).all(A));
    }

    #[test]
    fn stale_or_unreadable_records_count_as_not_announcing() {
        // A newer record withdraws it.
        let withdrawn = Announced::read(
            &devices(&[1]),
            vec![entry(1, 1, &[A], &[1]), entry(2, 1, &[], &[1])],
        );
        assert!(!withdrawn.all(A));
        // Out of order in the page: the higher position still wins.
        let reordered = Announced::read(
            &devices(&[1]),
            vec![entry(2, 1, &[], &[1]), entry(1, 1, &[A], &[1])],
        );
        assert!(!reordered.all(A));
        // A later record this device cannot open hides the earlier one.
        let mut sealed_away = vec![entry(1, 1, &[A], &[1, 2]), entry(2, 2, &[A], &[1, 2])];
        sealed_away.push(Entry {
            plain: None,
            ..entry(3, 1, &[A], &[1])
        });
        assert!(!Announced::read(&devices(&[1, 2]), sealed_away).all(A));
        // A record naming another device's key, or out of order, or of
        // another version, is not one.
        let mut forged = entry(1, 1, &[A], &[1]);
        forged.plain = Some(Record::new(&key(2), &set(&[A])).encode());
        assert!(!Announced::read(&devices(&[1]), vec![forged]).all(A));
        let mut unsorted = entry(1, 1, &[], &[1]);
        let mut r = Record::new(&key(1), &set(&[]));
        r.abilities = vec![B.into(), A.into()];
        unsorted.plain = Some(r.encode());
        assert!(!Announced::read(&devices(&[1]), vec![unsorted]).all(A));
        let mut newer = entry(1, 1, &[], &[1]);
        let mut r = Record::new(&key(1), &set(&[A]));
        r.version = 2;
        newer.plain = Some(r.encode());
        assert!(!Announced::read(&devices(&[1]), vec![newer]).all(A));
        // A device that enrolled again under a new seal key: its old
        // record names the old key, which is not enrolled now.
        let rekeyed = Announced::read(&devices(&[3]), vec![entry(1, 1, &[A], &[1])]);
        assert!(!rekeyed.all(A));
    }

    #[test]
    fn receipts_past_the_caps_need_every_device_and_are_lost_with_one() {
        const R: &str = RECEIPTS_UNCAPPED;
        assert!(known(&[R.into()]).contains(R));
        let both = || vec![entry(1, 1, &[R], &[1, 2]), entry(2, 2, &[R], &[1, 2])];
        assert!(Announced::read(&devices(&[1, 2]), both()).all(R));
        // Device 2 announces it, then withdraws it.
        let mut withdrawn = both();
        withdrawn.push(entry(3, 2, &[], &[1, 2]));
        assert!(!Announced::read(&devices(&[1, 2]), withdrawn).all(R));
        // A new device that has not announced it.
        assert!(!Announced::read(&devices(&[1, 2, 3]), both()).all(R));
    }

    #[test]
    fn a_device_writes_again_only_when_what_it_says_or_who_can_read_it_changed() {
        let me = key(1);
        let wanted = set(&[A]);
        // Never announced anything and wants nothing: no record.
        assert!(!Announced::read(&devices(&[1]), vec![]).needs(&me, &set(&[])));
        assert!(Announced::read(&devices(&[1]), vec![]).needs(&me, &wanted));
        let current = vec![entry(1, 1, &[A], &[1, 2])];
        assert!(!Announced::read(&devices(&[1, 2]), current).needs(&me, &wanted));
        // Fewer abilities now: withdrawn by a new record.
        let current = vec![entry(1, 1, &[A], &[1, 2])];
        assert!(Announced::read(&devices(&[1, 2]), current).needs(&me, &set(&[])));
        // A device added since cannot open it: sealed again for everyone.
        let current = vec![entry(1, 1, &[A], &[1, 2])];
        assert!(Announced::read(&devices(&[1, 2, 3]), current).needs(&me, &wanted));
        // Its own latest cannot be read: written again.
        let unreadable = vec![Entry {
            plain: None,
            ..entry(1, 1, &[A], &[1])
        }];
        assert!(Announced::read(&devices(&[1]), unreadable).needs(&me, &wanted));
    }

    #[test]
    fn only_known_abilities_are_announced() {
        let declared = vec![B.to_string(), "later-v9".into(), A.into(), A.into()];
        assert_eq!(known(&declared), set(&[A, B]));
    }
}
