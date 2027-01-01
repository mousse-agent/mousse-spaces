//! Send a Group's genesis, made at creation, from the device that created
//! it (Groups stage 4).
//!
//! A create journals the Group here; the genesis goes out right after a
//! create on a private server, and otherwise on the next `groups.list` that
//! reached the Group (a hosted Group needs an `open` pass, which a create
//! does not have, and asking for one here would raise `pass.needed`). Only
//! this profile's device for that Group ever sends it, and only for a Group
//! it just created: nothing is sent for any other. A failure never fails
//! the create.
//!
//! The signed bytes are kept once made, so a retry after a lost reply sends
//! the same bytes, which the server answers with `ok`. A definitive refusal
//! (no creation mark, another device, a conflict) ends it; so do
//! [`ATTEMPTS`] attempts without an answer, so a server without
//! `group.genesis` is not asked forever.
//!
//! Every `groups.list` that reaches a Group also reads its genesis status
//! and keeps a local fence ([`private_fenced`], [`owner_changed`]): private
//! work is denied unless a verified record is held and the owner is
//! unchanged, by the server's word and by what this device sees. Once an
//! owner change is seen it stays denied. There is no other state: a Group
//! without a verified authority is simply denied, like any other.
#![allow(dead_code)] // parts are wired once single-server (local) mode lands
use super::{connect_to_any, Profile};
use crate::{profile::Binding, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use spaces_client::{Client, GenesisStatus, GroupDirectory};
use std::time::Duration;

/// Attempts before giving up on a server that never answers.
const ATTEMPTS: i64 = 8;
/// How long one attempt may take, login included.
const WAIT: Duration = Duration::from_secs(10);

fn table(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS genesis_outbox (
            scope TEXT PRIMARY KEY,
            signed BLOB,
            attempts INTEGER NOT NULL DEFAULT 0
         ) STRICT;",
    )?;
    Ok(())
}

/// Journal a Group this device just created, by its handle.
pub(super) fn journal(db: &Connection, handle: &str) -> Result<()> {
    table(db)?;
    db.execute(
        "INSERT OR IGNORE INTO genesis_outbox(scope) VALUES(?)",
        [handle],
    )?;
    Ok(())
}

/// Right after a successful create, whose result names the Group as
/// `groupId`: journal it and, on a private server, send its genesis now.
/// Never fails the create.
pub(super) async fn submit_after_create(profile: &mut Profile, created: &Value) {
    let Some(handle) = created["groupId"].as_str() else {
        return;
    };
    if journal(&profile.db, handle).is_err() {
        return;
    }
    let private = profile
        .groups
        .iter()
        .any(|b| b.handle == handle && b.hosted().is_none());
    if private {
        let _ = send(profile, handle).await;
    }
}

/// After `groups.list` reached the Group: send a genesis still journaled.
pub(super) async fn retry(profile: &mut Profile, handle: &str) {
    let _ = send(profile, handle).await;
}

async fn send(profile: &mut Profile, handle: &str) -> Result<()> {
    let journaled: bool = profile.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='genesis_outbox')",
        [],
        |r| r.get(0),
    )?;
    if !journaled {
        return Ok(());
    }
    let Some((saved, attempts)) = profile
        .db
        .query_row(
            "SELECT signed,attempts FROM genesis_outbox WHERE scope=?",
            [handle],
            |r| Ok((r.get::<_, Option<Vec<u8>>>(0)?, r.get::<_, i64>(1)?)),
        )
        .optional()?
    else {
        return Ok(());
    };
    let done = |db: &Connection| -> Result<()> {
        db.execute("DELETE FROM genesis_outbox WHERE scope=?", [handle])?;
        Ok(())
    };
    if attempts >= ATTEMPTS {
        return done(&profile.db);
    }
    profile.db.execute(
        "UPDATE genesis_outbox SET attempts=attempts+1 WHERE scope=?",
        [handle],
    )?;
    let connected = tokio::time::timeout(WAIT, connect_to_any(&profile.groups, handle)).await;
    let Ok(Ok(mut client)) = connected else {
        return Ok(());
    };
    let signed = match saved {
        Some(signed) => signed,
        None => {
            let signed = client.prepare_genesis(spaces_client::now()?)?;
            profile.db.execute(
                "UPDATE genesis_outbox SET signed=? WHERE scope=?",
                params![signed, handle],
            )?;
            signed
        }
    };
    let answer = tokio::time::timeout(WAIT, client.send_genesis(&signed)).await;
    if finished(answer.ok().as_ref()) {
        done(&profile.db)?;
    }
    Ok(())
}

/// Whether a send's answer ends the journal entry: stored, or refused for
/// good (no creation mark, not the creating device, other bytes already
/// stored, a bad record). No answer, busy or a lost connection: the next
/// list tries again.
fn finished(answer: Option<&spaces_client::Result<()>>) -> bool {
    use spaces_client::Error::*;
    matches!(answer, Some(Ok(()) | Err(Denied | Conflict | Invalid)))
}

/// What one `groups.list` learned about a Group's genesis.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Seen {
    /// The status read failed: keep what was known.
    Unknown,
    /// No record: no verified authority.
    Absent,
    Held(Box<GenesisStatus>),
}

/// Read the genesis status on a session about to read the directory.
pub(super) async fn status<'a>(
    opened: spaces_client::Result<Client<'a, Binding>>,
) -> (spaces_client::Result<Client<'a, Binding>>, Seen) {
    let mut client = match opened {
        Ok(client) => client,
        Err(e) => return (Err(e), Seen::Unknown),
    };
    let seen = match client.genesis_status().await {
        Ok(None) => Seen::Absent,
        Ok(Some(status)) => Seen::Held(Box::new(status)),
        Err(_) => Seen::Unknown,
    };
    (Ok(client), seen)
}

fn fence_table(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS genesis_fence (
            scope TEXT PRIMARY KEY,
            verified INTEGER NOT NULL CHECK(verified IN (0,1)),
            owner_changed INTEGER NOT NULL CHECK(owner_changed IN (0,1))
         ) STRICT;",
    )?;
    Ok(())
}

/// Record what a list saw. The owner counts as changed when the server
/// says so, or when this device's own view disagrees with the record: it
/// is the owner but not the member the record names, or the other way
/// round. A change once seen is kept.
/// Whether a Group the server holds no genesis for should get one from this
/// device: only when the server said so (`Absent`, never on an unknown or
/// failed read) and this profile's member is the Group's owner. Which owner
/// device may submit is the server's: it takes a genesis only from the
/// device that created the Group under its creation mark, once, so a Group
/// from before the mark, or another device, is refused and never enrolled.
pub(super) fn wants_genesis(seen: &Seen, d: &GroupDirectory) -> bool {
    matches!(seen, Seen::Absent) && d.role == "owner"
}

pub(super) fn observe(db: &Connection, handle: &str, d: &GroupDirectory, seen: &Seen) {
    // A Group created elsewhere (the server's own tool) that its owner now
    // reaches: journal it, and the list's retry signs and sends it.
    if wants_genesis(seen, d) {
        let _ = journal(db, handle);
    }
    let (verified, changed) = match seen {
        Seen::Unknown => return,
        Seen::Absent => (false, false),
        Seen::Held(s) => {
            let mine = d.my_member_id == s.record.owner_stay;
            // A verified owner change (`authority::owner_verified`) is no
            // fence; any other change, or a directory that disagrees with
            // the creating owner while none is reported, is.
            let changed = if !super::authority::original_term(s) {
                // Verified, and this device's own view agrees on who owns it.
                !super::authority::owner_verified(s)
                    || (d.role == "owner") != (s.owner == Some(d.my_member_id))
            } else {
                (d.role == "owner") != mine
            };
            (true, changed)
        }
    };
    let _ = fence_table(db).and_then(|()| {
        db.execute(
            "INSERT INTO genesis_fence VALUES(?,?,?) ON CONFLICT(scope) DO UPDATE
             SET verified=excluded.verified,
                 owner_changed=max(owner_changed,excluded.owner_changed)",
            params![handle, i64::from(verified), i64::from(changed)],
        )?;
        Ok(())
    });
}

fn fence(db: &Connection, handle: &str) -> Option<(bool, bool)> {
    let exists: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='genesis_fence')",
            [],
            |r| r.get(0),
        )
        .ok()?;
    if !exists {
        return None;
    }
    db.query_row(
        "SELECT verified,owner_changed FROM genesis_fence WHERE scope=?",
        [handle],
        |r| Ok((r.get::<_, i64>(0)? == 1, r.get::<_, i64>(1)? == 1)),
    )
    .ok()
}

/// Whether private work in the Group is fenced on this device: true unless
/// the last list saw a verified genesis and no owner change was ever seen.
/// Fails closed. Private ops check it first: no reads, sends or drafts,
/// no rows listed, and no fallback to the channel.
pub(crate) fn private_fenced(db: &Connection, handle: &str) -> bool {
    !matches!(fence(db, handle), Some((true, false)))
}

/// Whether this device saw the Group's owner change since its genesis, to
/// tell why private work is denied.
pub(crate) fn owner_changed(db: &Connection, handle: &str) -> bool {
    matches!(fence(db, handle), Some((_, true)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use spaces_core::wire::genesis::GenesisRecord;

    fn dir(me: u8, role: &str) -> GroupDirectory {
        GroupDirectory {
            group_id: [1; 16],
            my_member_id: [me; 16],
            role: role.into(),
            settings: spaces_client::GroupInfo {
                name: "Atlas".into(),
                revision: 1,
                retention_days: 0,
                members_can_add_channels: false,
                members_can_invite: false,
            },
            channels: vec![],
            members: vec![],
            bots: vec![],
        }
    }

    fn held(owner: u8, changed: bool) -> Seen {
        let key = mousse_net_core::identity::SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        Seen::Held(Box::new(GenesisStatus {
            record: GenesisRecord {
                group: [1; 16],
                owner_device: key.public_key(),
                owner_stay: [owner; 16],
                writer: [9; 32],
                created_at: 1,
                keepers: None,
                local: false,
            },
            owner_changed: changed,
            owner_term: None,
            transfers: Vec::new(),
            owner: None,
        }))
    }

    #[test]
    fn denied_until_verified_and_for_good_after_an_owner_change() {
        let db = Connection::open_in_memory().unwrap();
        assert!(private_fenced(&db, "g"));
        observe(&db, "g", &dir(2, "owner"), &Seen::Absent);
        assert!(private_fenced(&db, "g"));
        observe(&db, "g", &dir(2, "owner"), &held(2, false));
        assert!(!private_fenced(&db, "g"));
        // A failed read changes nothing.
        observe(&db, "g", &dir(2, "owner"), &Seen::Unknown);
        assert!(!private_fenced(&db, "g"));
        // The server reports a change.
        observe(&db, "g", &dir(2, "owner"), &held(2, true));
        assert!(private_fenced(&db, "g") && owner_changed(&db, "g"));
        // It stays fenced even if a later read looks fine.
        observe(&db, "g", &dir(2, "owner"), &held(2, false));
        assert!(private_fenced(&db, "g"));
    }

    #[test]
    fn this_devices_own_view_fences_too() {
        let db = Connection::open_in_memory().unwrap();
        // I became the owner, but the record names someone else.
        observe(&db, "a", &dir(3, "owner"), &held(2, false));
        assert!(owner_changed(&db, "a"));
        // I am the member it names, but no longer the owner.
        observe(&db, "b", &dir(2, "member"), &held(2, false));
        assert!(owner_changed(&db, "b"));
        // Another member, the owner unchanged.
        observe(&db, "c", &dir(4, "member"), &held(2, false));
        assert!(!private_fenced(&db, "c"));
    }

    #[test]
    fn a_verified_owner_change_is_no_fence_and_an_unverified_one_is() {
        // Handed from [2] to [3] at revision 9 through the store's transfer;
        // `term` is what the server reports, `chain` whether it sends the
        // transfer.
        let handed = |term: Option<u64>, chain: bool| {
            let Seen::Held(mut s) = held(2, true) else {
                unreachable!()
            };
            s.record.local = true;
            s.owner_term = term;
            s.owner = Some([3; 16]);
            if chain {
                let device =
                    mousse_net_core::identity::SoftwareKey::from_secret_bytes(&[40; 32]).unwrap();
                let acceptance = spaces_core::wire::Acceptance {
                    group: [1; 16],
                    op: [7; 16],
                    successor: [3; 16],
                    revision: 8,
                    expires: 1_000,
                }
                .signed(&device);
                s.transfers = vec![spaces_client::OwnerTransfer {
                    revision: 9,
                    op: [7; 16],
                    previous: [2; 16],
                    successor: [3; 16],
                    acceptance,
                    accepting_device: device.public_key().as_bytes().to_vec(),
                }];
            }
            Seen::Held(s)
        };
        let db = Connection::open_in_memory().unwrap();
        // Local authority, the transfer shown: the former owner (now a
        // member) and the new owner both keep private work.
        observe(&db, "a", &dir(2, "member"), &handed(Some(9), true));
        assert!(!private_fenced(&db, "a") && !owner_changed(&db, "a"));
        observe(&db, "b", &dir(3, "owner"), &handed(Some(9), true));
        assert!(!private_fenced(&db, "b"));
        // A directory that disagrees with the chain's owner: fenced.
        observe(&db, "e", &dir(4, "owner"), &handed(Some(9), true));
        assert!(private_fenced(&db, "e"));
        // A term alone (no transfer shown), or none: fenced, for good.
        observe(&db, "c", &dir(2, "member"), &handed(Some(9), false));
        assert!(private_fenced(&db, "c") && owner_changed(&db, "c"));
        observe(&db, "c", &dir(2, "member"), &handed(Some(9), true));
        assert!(private_fenced(&db, "c"));
        observe(&db, "f", &dir(2, "member"), &handed(None, true));
        assert!(private_fenced(&db, "f"));
        // A non-local record: fenced.
        observe(&db, "d", &dir(2, "member"), &held(2, true));
        assert!(private_fenced(&db, "d"));
    }

    #[test]
    fn a_founder_device_revoked_in_term_0_fences_private_work() {
        // The server reports the record changed in term 0, with no
        // transfer: D8, fenced for good, whoever this device is.
        let revoked = {
            let Seen::Held(mut s) = held(2, true) else {
                unreachable!()
            };
            s.record.local = true;
            s.owner_term = Some(0);
            Seen::Held(s)
        };
        let db = Connection::open_in_memory().unwrap();
        observe(&db, "a", &dir(2, "owner"), &revoked);
        assert!(private_fenced(&db, "a") && owner_changed(&db, "a"));
        observe(&db, "b", &dir(3, "member"), &revoked);
        assert!(private_fenced(&db, "b"));
    }

    fn journaled(db: &Connection, handle: &str) -> bool {
        table(db).unwrap();
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM genesis_outbox WHERE scope=?)",
            [handle],
            |r| r.get(0),
        )
        .unwrap()
    }

    #[test]
    fn the_owner_of_a_group_without_genesis_journals_it_once_reached() {
        let db = Connection::open_in_memory().unwrap();
        // A Group created with the server's tool: its owner's first list.
        observe(&db, "made-elsewhere", &dir(2, "owner"), &Seen::Absent);
        assert!(journaled(&db, "made-elsewhere"));
        // Not the owner, an unknown or failed read, or a genesis held: never.
        observe(&db, "member", &dir(3, "member"), &Seen::Absent);
        observe(&db, "admin", &dir(3, "admin"), &Seen::Absent);
        observe(&db, "unknown", &dir(2, "owner"), &Seen::Unknown);
        observe(&db, "held", &dir(2, "owner"), &held(2, false));
        for g in ["member", "admin", "unknown", "held"] {
            assert!(!journaled(&db, g), "{g}");
        }
    }

    #[test]
    fn a_refusal_ends_the_journal_and_no_answer_keeps_it() {
        use spaces_client::Error::*;
        // Stored, or refused for good (another device, no creation mark,
        // other bytes, a bad record): done, never asked again.
        for answer in [Ok(()), Err(Denied), Err(Conflict), Err(Invalid)] {
            assert!(finished(Some(&answer)), "{answer:?}");
        }
        // No answer, busy or a lost connection: the next list tries again.
        assert!(!finished(None));
        assert!(!finished(Some(&Err(Transport))));
        assert!(!finished(Some(&Err(Busy))));
    }
}
