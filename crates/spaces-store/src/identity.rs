//! What a retried message is compared with. A message with nothing beside it
//! is its signed record's digest (`messages.digest`, `purged_messages.digest`,
//! `bot_receipts.digest`). One with an annotation, more mentions, files, a
//! long body or a context also has its whole identity in `message_identity`
//! ([`spaces_core::wire::identity`]). Both stay when the message expires or is
//! removed, so an exact retry is still answered and any other refused.
use crate::{Connection, Id, Result};
use rusqlite::{params, OptionalExtension};
use spaces_core::wire::{
    identity::{identity, Records},
    Hash,
};

fn kept(db: &Connection, message: Id) -> Result<Option<Hash>> {
    Ok(db
        .query_row(
            "SELECT identity FROM message_identity WHERE id=?",
            [message],
            |r| r.get(0),
        )
        .optional()?)
}

/// Whether a retry of `message`, whose stored digest is `stored`, is exactly
/// what committed.
pub(crate) fn matches(
    db: &Connection,
    message: Id,
    stored: &Hash,
    lead_in: &Hash,
    records: &Records,
) -> Result<bool> {
    Ok(stored == lead_in
        && match kept(db, message)? {
            Some(kept) => kept == identity(lead_in, records),
            None => *records == Records::default(),
        })
}

/// The same for a bot's message. Its annotation names the bot, so it always
/// has an identity, except one that expired before they were kept for it:
/// then its words decide.
pub(crate) fn matches_reply(
    db: &Connection,
    message: Id,
    stored: &Hash,
    lead_in: &Hash,
    records: &Records,
) -> Result<bool> {
    let kept = kept(db, message)?;
    Ok(stored == lead_in && kept.is_none_or(|kept| kept == identity(lead_in, records)))
}

/// Keep the identity of a message that just committed, if anything stands
/// beside it.
pub(crate) fn record(
    db: &Connection,
    message: Id,
    lead_in: &Hash,
    records: &Records,
) -> Result<()> {
    if *records != Records::default() {
        db.execute(
            "INSERT INTO message_identity VALUES(?,?,1)",
            params![message, identity(lead_in, records)],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{Service, SoftwareKey};
    use spaces_core::{
        wire::{mentions::Mentions, Message, Meta},
        Command,
        Error::*,
    };
    use std::{cell::RefCell, collections::HashMap, path::PathBuf};

    const DAY: u64 = 86_400_000;

    /// A signed annotation and extension.
    type Signed = (Vec<u8>, Vec<u8>);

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
        fn identities(&self) -> i64 {
            let db = self.file();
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
    fn a_plain_message_is_never_answered_for_one_with_more() {
        let g = group();
        let raw = g.signed(1, 1);
        let ack = g.send(&raw, None, 1).unwrap();
        assert!(conflict(g.send(&raw, Some(b"mentions"), 1)));
        g.retain_one_day(3, 3 * DAY);
        g.send(&g.signed(3, 3 * DAY), None, 3 * DAY).unwrap();
        assert_eq!(g.send(&raw, None, 3 * DAY).unwrap(), ack);
        assert!(conflict(g.send(&raw, Some(b"mentions"), 3 * DAY)));
        assert_eq!(g.identities(), 0);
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
        let records = Records::of(None, None, None, Some(&record), None).unwrap();
        let stored: [u8; 32] = g
            .file()
            .query_row("SELECT identity FROM message_identity", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, identity(&digest, &records));
        assert_ne!(stored, identity(&digest, &Records::default()));
    }
}
