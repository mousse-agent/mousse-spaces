//! Stored message identities of Stage W (`docs/groups-wire-caps.md`, section 5).
//!
//! The legacy digest columns (`messages.digest`, `purged_messages.digest`,
//! `bot_receipts.digest`) keep the signed record's digest, unchanged. An older
//! server's retention copies `messages` into `purged_messages` by position, so
//! the identity can't be another column. It lives in `message_identity`,
//! written only for an extended message ([`Records::extended`]): every other
//! message keeps the legacy retry rules, and an older build that ignores the
//! table still answers its retries the same way. Retention keeps the rows, so a
//! purged extended message still answers an exact retry and refuses any other.
//!
//! The first row raises the file's floor to [`crate::version::FLOOR_W`] in the
//! same transaction, so no older build serves a Group holding extended
//! messages, whose extra records it would not deliver or compare.
use crate::{Connection, Id, Result};
use rusqlite::OptionalExtension;
use spaces_core::wire::{identity::Records, Hash};

/// The stored identity of an extended message, live or purged.
pub(crate) fn stored(db: &Connection, message: Id) -> Result<Option<Hash>> {
    if !crate::bots::has_table(db, "message_identity")? {
        return Ok(None);
    }
    Ok(db
        .query_row(
            "SELECT identity FROM message_identity WHERE id=?",
            [message],
            |r| r.get(0),
        )
        .optional()?)
}

/// Whether a retry of `message` with these records matches what committed.
///
/// An extended record matches only on its full identity. A legacy record (no
/// identity row) never matches a retry that adds newer records; otherwise the
/// caller applies the legacy rules (`legacy` is their outcome).
pub(crate) fn retry_matches(
    db: &Connection,
    message: Id,
    lead_in: &Hash,
    records: &Records,
    legacy: impl FnOnce() -> Result<bool>,
) -> Result<bool> {
    match stored(db, message)? {
        Some(identity) => Ok(identity == spaces_core::wire::identity::identity(lead_in, records)),
        None if records.extended() => Ok(false),
        None => legacy(),
    }
}

/// Store the identity of a newly committed extended message and raise the
/// file's floor, inside the committing transaction. A legacy message stores
/// nothing.
pub(crate) fn record(
    db: &Connection,
    message: Id,
    lead_in: &Hash,
    records: &Records,
) -> Result<()> {
    if !records.extended() {
        return Ok(());
    }
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS message_identity (
            id BLOB PRIMARY KEY CHECK(length(id)=16),
            identity BLOB NOT NULL CHECK(length(identity)=32),
            extended INTEGER NOT NULL CHECK(extended=1)
         ) STRICT;",
    )?;
    db.execute(
        "INSERT INTO message_identity VALUES(?,?,1)",
        rusqlite::params![
            message,
            spaces_core::wire::identity::identity(lead_in, records)
        ],
    )?;
    crate::version::raise(db, crate::version::FLOOR_W)
}

#[cfg(test)]
mod tests {
    use crate::{exchange::Extra, Service, SoftwareKey};
    use spaces_core::{
        wire::{mentions::Mentions, Message, Meta},
        Command,
        Error::*,
    };
    use std::{cell::RefCell, collections::HashMap, path::PathBuf};

    const DAY: u64 = 86_400_000;

    /// A signed annotation and extension.
    type Signed = (Vec<u8>, Vec<u8>);

    /// A frozen copy of the Group file check of builds from before floors:
    /// they open only `user_version` 1 and 2..=5.
    fn old_build_opens(version: i64) -> bool {
        version == 1 || matches!(version, 2..=5)
    }

    struct Group {
        _root: tempfile::TempDir,
        root: PathBuf,
        store: Service,
        key: SoftwareKey,
        group: [u8; 16],
        general: [u8; 16],
        owner: [u8; 16],
        /// Bots A, B and C, sorted.
        bots: Vec<[u8; 16]>,
        /// Signed records by message and label, so a retry resends the same bytes.
        records: RefCell<HashMap<(Vec<u8>, String), Signed>>,
    }

    fn group() -> Group {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_owned();
        let mut store = Service::open(&root).unwrap();
        let key = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let g = store.create(&key, [1; 16], "Atlas", "Mina").unwrap();
        let owner = store.session(g.group, &key).unwrap();
        let mut bots: Vec<[u8; 16]> = (0..3u8)
            .map(|n| {
                let rev = owner.view().unwrap().revision;
                let bot = SoftwareKey::from_secret_bytes(&[20 + n; 32]).unwrap();
                let register = Command::RegisterBot {
                    name: format!("Bot {n}"),
                    key: bot.public_key(),
                };
                owner.apply([40 + n; 16], rev, register).unwrap().id
            })
            .collect();
        bots.sort();
        Group {
            _root: tmp,
            root,
            store,
            key,
            group: g.group,
            general: g.general,
            owner: g.owner,
            bots,
            records: RefCell::default(),
        }
    }

    impl Group {
        fn signed(&self, id: u8, created: u64) -> Vec<u8> {
            Message {
                group: self.group,
                channel: self.general,
                id: [id; 16],
                member: self.owner,
                author: self.key.public_key(),
                created,
                text: format!("Message {id}"),
            }
            .signed(&self.key)
            .unwrap()
        }
        /// Send `raw`: plain with no label, else with an annotation naming
        /// bot A and an extension naming B ("mentions") or B and C (any
        /// other label), signed once per message and label.
        fn send(&self, raw: &[u8], label: Option<&[u8]>, now: u64) -> crate::Result<crate::Ack> {
            let session = self.store.session(self.group, &self.key).unwrap();
            let Some(label) = label else {
                return session.send(raw, now);
            };
            let label = String::from_utf8(label.to_vec()).unwrap();
            let (meta, ext) = self
                .records
                .borrow_mut()
                .entry((raw.to_vec(), label.clone()))
                .or_insert_with(|| {
                    let meta = Meta::for_message(raw, vec![self.bots[0]], None)
                        .unwrap()
                        .signed_with(&self.key)
                        .unwrap();
                    let rest = if label == "mentions" {
                        vec![self.bots[1]]
                    } else {
                        vec![self.bots[1], self.bots[2]]
                    };
                    let ext = Mentions::for_message(raw, &meta, rest)
                        .unwrap()
                        .signed_with(&self.key)
                        .unwrap();
                    (meta, ext)
                })
                .clone();
            session.send_extended(raw, Some(&meta), Some(&ext), now)
        }
        fn file(&self) -> rusqlite::Connection {
            let path = self
                .root
                .join("spaces")
                .join(hex::encode(self.group))
                .join("space.sqlite");
            rusqlite::Connection::open(path).unwrap()
        }
        fn version(&self) -> i64 {
            self.file()
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap()
        }
        fn identities(&self) -> i64 {
            let db = self.file();
            if !crate::bots::has_table(&db, "message_identity").unwrap() {
                return 0;
            }
            db.query_row("SELECT count(*) FROM message_identity", [], |r| r.get(0))
                .unwrap()
        }
        fn retain_one_day(&self, op: u8, now: u64) {
            let session = self.store.session(self.group, &self.key).unwrap();
            let rev = session.view().unwrap().revision;
            session
                .apply([op; 16], rev, Command::SetRetention { days: 1, now })
                .unwrap();
        }
    }

    fn conflict(r: crate::Result<crate::Ack>) -> bool {
        matches!(r, Err(crate::Error::Policy(Conflict)))
    }

    #[test]
    fn ordinary_writes_never_raise_the_floor() {
        let g = group();
        let before = g.version();
        let raw = g.signed(1, 1);
        let ack = g.send(&raw, None, 1).unwrap();
        g.retain_one_day(2, 3 * DAY);
        g.send(&g.signed(2, 3 * DAY), None, 3 * DAY).unwrap();
        // Purged by the second send; its exact retry still resolves.
        assert_eq!(g.send(&raw, None, 3 * DAY).unwrap(), ack);
        assert_eq!(g.version(), before);
        assert_eq!(g.identities(), 0);
        // A build from before Stage W still opens this file.
        assert!(old_build_opens(g.version()));
    }

    #[test]
    fn the_first_extended_write_raises_the_floor_in_its_transaction() {
        let g = group();
        let before = g.version();
        g.send(&g.signed(1, 1), None, 1).unwrap();
        // A refused extended send commits nothing and raises nothing.
        let future = g.signed(2, 10 * DAY);
        assert!(g.send(&future, Some(b"mentions"), 1).is_err());
        assert_eq!((g.version(), g.identities()), (before, 0));
        g.send(&g.signed(3, 1), Some(b"mentions"), 1).unwrap();
        assert_eq!(g.version(), before + 16);
        assert!(!old_build_opens(g.version()));
        g.send(&g.signed(4, 1), Some(b"more"), 1).unwrap();
        assert_eq!((g.version(), g.identities()), (before + 16, 2));
        // This build still opens it.
        let root = g.root.clone();
        let group = g.group;
        drop(g.store);
        let store = Service::open(&root).unwrap();
        store
            .session(group, &SoftwareKey::from_secret_bytes(&[1; 32]).unwrap())
            .unwrap();
    }

    #[test]
    fn rights_and_limits_initialisation_keep_the_floor() {
        let g = group();
        g.send(&g.signed(1, 1), Some(b"mentions"), 1).unwrap();
        assert_eq!(g.version(), 2 + 16);
        let session = g.store.session(g.group, &g.key).unwrap();
        let rev = session.view().unwrap().revision;
        let role = Command::SaveRole {
            role: [30; 16],
            name: "Ops".into(),
            members: vec![],
        };
        session.apply([9; 16], rev, role).unwrap();
        assert_eq!(g.version(), 4 + 16, "the rights mark keeps the floor");
        let limits = crate::GroupLimits {
            version: 1,
            max_people: 100,
            max_bytes: 1 << 30,
            read_only: false,
        };
        g.store.set_limits(g.group, limits).unwrap();
        assert_eq!(g.version(), 5 + 16, "limits keep the floor");
        g.send(&g.signed(2, 1), Some(b"mentions"), 1).unwrap();
        assert_eq!(g.version(), 5 + 16);
    }

    #[test]
    fn an_extended_retry_matches_only_its_full_identity_live_or_purged() {
        let g = group();
        let raw = g.signed(1, 1);
        let ack = g.send(&raw, Some(b"mentions"), 1).unwrap();
        assert_eq!(g.send(&raw, Some(b"mentions"), 1).unwrap(), ack);
        assert!(conflict(g.send(&raw, Some(b"changed"), 1)));
        assert!(conflict(g.send(&raw, None, 1)));
        g.retain_one_day(2, 3 * DAY);
        g.send(&g.signed(2, 3 * DAY), None, 3 * DAY).unwrap();
        assert_eq!(g.identities(), 1, "retention keeps the identity");
        assert_eq!(g.send(&raw, Some(b"mentions"), 3 * DAY).unwrap(), ack);
        assert!(conflict(g.send(&raw, Some(b"changed"), 3 * DAY)));
        assert!(conflict(g.send(&raw, None, 3 * DAY)));
    }

    #[test]
    fn legacy_records_keep_todays_rules_after_the_upgrade() {
        let g = group();
        let raw = g.signed(1, 1);
        let ack = g.send(&raw, None, 1).unwrap();
        // The floor rises with another message's extension.
        g.send(&g.signed(2, 1), Some(b"mentions"), 1).unwrap();
        assert_eq!(g.send(&raw, None, 1).unwrap(), ack);
        // Extended content can't be attached to a legacy record.
        assert!(conflict(g.send(&raw, Some(b"mentions"), 1)));
        g.retain_one_day(3, 3 * DAY);
        g.send(&g.signed(3, 3 * DAY), None, 3 * DAY).unwrap();
        assert_eq!(g.send(&raw, None, 3 * DAY).unwrap(), ack);
        assert!(conflict(g.send(&raw, Some(b"mentions"), 3 * DAY)));
        assert_eq!(g.identities(), 1);
    }

    /// A send with files stores its identity with the files slot filled:
    /// the record's content digest, as `Records::of` computes it.
    #[test]
    fn a_send_with_files_stores_its_identity_with_the_files_slot() {
        use spaces_core::wire::files::{File, MessageFiles};
        use spaces_core::wire::identity::{identity, Records};
        let g = group();
        let session = g.store.session(g.group, &g.key).unwrap();
        let raw = g.signed(1, 1);
        let bytes = "Grüße".as_bytes().to_vec();
        let sha: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&bytes).into();
        let size = bytes.len() as u64;
        let up = session
            .file_begin(g.general, "a.txt", "text/plain", size, sha, 1)
            .unwrap();
        session.file_part(up.id, 0, &bytes, 1).unwrap();
        let entry = File {
            name: "a.txt".into(),
            r#type: "text/plain".into(),
            size,
            sha256: sha,
        };
        let record = MessageFiles::for_message(&raw, vec![entry], false)
            .unwrap()
            .signed_with(&g.key)
            .unwrap();
        session
            .send_files(&raw, None, &record, &[up.id], 1)
            .unwrap();
        assert_eq!(g.identities(), 1);
        let (_, digest) = Message::verify(&raw).unwrap();
        let records = Records::of(None, None, None, Some(&record)).unwrap();
        let stored: [u8; 32] = g
            .file()
            .query_row("SELECT identity FROM message_identity", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, identity(&digest, &records));
        assert_ne!(stored, identity(&digest, &Records::default()));
        // The first file record raises the floor to files, past W: a build
        // that reads only W refuses the file, this one opens it.
        let (_, floor) = crate::version::read(&g.file()).unwrap();
        assert_eq!(floor, crate::version::FLOOR_FILES);
        assert!(floor > crate::version::FLOOR_W && !old_build_opens(g.version()));
        assert!(crate::version::readable(g.version()));
    }

    #[test]
    fn a_files_record_without_its_uploads_is_refused() {
        let g = group();
        let before = g.version();
        let session = g.store.session(g.group, &g.key).unwrap();
        let extra = Extra {
            extension: None,
            files: Some(b"files"),
            body: None,
            expected: None,
        };
        let refused = session.send_records(&g.signed(1, 1), None, extra, None, None, None, 1);
        assert!(matches!(refused, Err(crate::Error::Policy(Denied))));
        assert_eq!((g.version(), g.identities()), (before, 0));
        assert!(g
            .store
            .session(g.group, &g.key)
            .unwrap()
            .sent([1; 16])
            .unwrap()
            .is_none());
    }

    #[test]
    fn an_older_servers_positional_retention_copy_still_works() {
        let g = group();
        g.send(&g.signed(1, 1), Some(b"mentions"), 1).unwrap();
        g.send(&g.signed(2, 1), None, 1).unwrap();
        g.retain_one_day(3, 3 * DAY);
        g.send(&g.signed(3, 3 * DAY), None, 3 * DAY).unwrap();
        // The statement of builds from before Stage W (retention.rs), run on
        // the file: `messages` and `purged_messages` keep their columns.
        let db = g.file();
        db.execute(
            "INSERT OR IGNORE INTO purged_messages
             SELECT id,channel,seq,author,digest,committed FROM messages",
            [],
        )
        .unwrap();
        let purged: i64 = db
            .query_row("SELECT count(*) FROM purged_messages", [], |r| r.get(0))
            .unwrap();
        assert_eq!(purged, 3);
    }
}
