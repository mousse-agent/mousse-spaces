//! The total is never wrong: after every change, whoever made it, it equals
//! the full count or is marked as not to be relied on. No write reads it, so
//! nothing here is ever refused for its size.
use super::*;
use crate::{GroupLimits, Service, Session, SoftwareKey};
use rusqlite::params;
use spaces_core::{
    wire::{Message, Meta},
    Command::{self, *},
    Id, Selection,
};
use std::{collections::BTreeSet, path::PathBuf};

const DAY: u64 = 86_400_000;
const ROOMY: u64 = 1 << 30;

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

struct Atlas {
    root: tempfile::TempDir,
    store: Service,
    group: Id,
    general: Id,
    owner: Id,
}

/// A Group of Mina's (key 1) without a policy.
fn atlas() -> Atlas {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    Atlas {
        root,
        store,
        group: g.group,
        general: g.general,
        owner: g.owner,
    }
}

impl Atlas {
    fn person(&self, n: u8) -> Session<'_> {
        self.store.session(self.group, &key(n)).unwrap()
    }
    fn apply(&self, command: Command) -> crate::Result<Id> {
        let mina = self.person(1);
        let revision = self.with(|db| crate::view::revision(db));
        let op = crate::random_id().unwrap();
        Ok(mina.apply(op, revision, command)?.id)
    }
    fn limit(&self, version: u64, max_bytes: u64) {
        let limits = GroupLimits {
            version,
            max_people: 1,
            max_bytes,
            read_only: false,
        };
        self.store.set_limits(self.group, limits).unwrap();
    }
    fn with<T>(&self, f: impl FnOnce(&mut Connection) -> crate::Result<T>) -> T {
        self.store.with(self.group, f).unwrap()
    }
    /// The total in the file and the independent full count.
    fn both(&self) -> (Option<u64>, u64) {
        self.with(|db| Ok((kept(db)?, count(db)?)))
    }
    fn agree(&self) -> u64 {
        let (total, count) = self.both();
        assert_eq!(total, Some(count));
        count
    }
    /// Never a wrong total. A table that came with first use has no
    /// triggers until the total is taken again, as a policy refresh does.
    fn settle(&self, step: &str) -> u64 {
        let (kept, count) = self.both();
        if let Some(kept) = kept {
            assert_eq!(kept, count, "{step}");
        } else {
            self.with(|db| {
                let tx = db.transaction()?;
                total(&tx)?;
                tx.commit()?;
                Ok(())
            });
        }
        self.agree()
    }
    fn message(&self, id: u8, text: &str) -> Vec<u8> {
        let message = Message {
            group: self.group,
            channel: self.general,
            member: self.owner,
            author: key(1).public_key(),
            id: [id; 16],
            created: 1,
            text: text.into(),
        };
        message.signed(&key(1)).unwrap()
    }
    fn file(&self) -> PathBuf {
        crate::files::space(&self.store.spaces, self.group)
    }
    /// The file, closed by the store meanwhile.
    fn offline(&self) -> Connection {
        self.store.close(self.group);
        Connection::open(self.file()).unwrap()
    }
    fn schema(&self) -> Vec<String> {
        self.with(|db| {
            let mut q = db.prepare("SELECT coalesce(sql,name) FROM sqlite_schema ORDER BY name")?;
            let rows = q.query_map([], |r| r.get(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }
}

/// The file as a server from before the total leaves it.
fn forget(db: &Connection) {
    let names: Vec<String> = db
        .prepare("SELECT name FROM sqlite_schema WHERE type='trigger' AND name GLOB 'usage_v1_*'")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert!(!names.is_empty());
    for name in names {
        db.execute_batch(&format!("DROP TRIGGER {name}")).unwrap();
    }
    db.execute_batch("DROP TABLE usage_total").unwrap();
}

#[test]
fn every_change_keeps_the_total_equal_to_the_full_count() {
    let a = atlas();
    a.limit(1, ROOMY);
    let mut seen = BTreeSet::new();
    let mut check = |step: &str| {
        a.settle(step);
        a.with(|db| {
            for (table, ..) in CHARGES {
                let rows = format!("SELECT EXISTS(SELECT 1 FROM {table})");
                if crate::bots::has_table(db, table)? && db.query_row(&rows, [], |r| r.get(0))? {
                    seen.insert(table);
                }
            }
            Ok(())
        });
    };
    check("created");
    let admit = |n: u8, display: &str, admin| Admit {
        display: display.into(),
        key: key(n).public_key(),
        admin,
    };
    let jo = a.apply(admit(2, "Zoë 🦊", true)).unwrap();
    check("admitted");
    let bot = |n: u8, name: &str| RegisterBot {
        name: name.into(),
        key: key(n).public_key(),
    };
    let build = a.apply(bot(10, "Bäu 🤖")).unwrap();
    let theirs = RegisterBotFor {
        name: "Notes".into(),
        key: key(11).public_key(),
        owner: jo,
    };
    let waiting = a.apply(theirs).unwrap();
    check("bots");
    let room = |name: &str, members, bots| Selection {
        name: name.into(),
        members,
        bots,
    };
    let created = Create(room("Pläne", vec![a.owner, jo], vec![build]));
    let plans = a.apply(created).unwrap();
    check("channel");
    let renamed = room("Pläne für 2027", vec![a.owner], vec![build]);
    a.apply(Update(plans, renamed)).unwrap();
    a.apply(Rename("Atlas 🌍".into())).unwrap();
    check("renamed");

    // Joining: one denied, one approved, one cancelled with its invite.
    let issue = |now| Issue {
        expires: 10_000,
        now,
    };
    let ask = |n: u8, invite: Id| {
        let applicant = key(n).public_key();
        a.with(|db| {
            crate::exchange::request_join(
                db,
                applicant,
                invite,
                "Ångström",
                2,
                None,
                None,
                &|| Ok(()),
            )
        })
        .id
    };
    let decide = |n: u8, id, approve| Decide {
        id,
        applicant: key(n).public_key(),
        approve,
        expires: 10_000,
        now: 3,
    };
    let invite = a.apply(issue(1)).unwrap();
    let (no, yes) = (ask(20, invite), ask(21, invite));
    ask(22, invite);
    check("asked to join");
    a.apply(decide(20, no, false)).unwrap();
    check("denied");
    a.apply(decide(21, yes, true)).unwrap();
    check("approved");
    let invite = a.apply(issue(1)).unwrap();
    ask(23, invite);
    a.apply(Withdraw(invite)).unwrap();
    check("withdrawn");

    // Messages, with the tables that come with the first bot.
    let mina = a.person(1);
    let now = crate::retention::now();
    let old = now - 3 * DAY;
    for id in 1..=3 {
        mina.send(&a.message(id, "Grüße 👋"), old).unwrap();
    }
    check("sent");
    let raw = a.message(4, "@Bäu");
    let meta = Meta::for_message(&raw, vec![build], None)
        .unwrap()
        .signed_with(&key(1))
        .unwrap();
    let ack = mina.send_with(&raw, Some(&meta), old).unwrap();
    check("mentioned");
    let used = a.agree();
    assert_eq!(mina.send_with(&raw, Some(&meta), now).unwrap(), ack);
    assert_eq!(a.agree(), used, "a retry is charged once");
    a.with(|db| {
        // What a bot's reply adds besides its message.
        db.execute(
            "INSERT INTO bot_receipts VALUES(?,?,zeroblob(32),1,1)",
            params![[9u8; 16], build],
        )?;
        Ok(())
    });
    check("replied");
    a.with(|db| {
        // A reply that invokes another bot under the mentioning message.
        crate::bots::asks_table(db)?;
        db.execute(
            "INSERT INTO bot_asks VALUES(?,?,?,?,?)",
            params![1_000_000, [9u8; 16], [8u8; 16], ack.id, build],
        )?;
        // As the write that adds the table does: count again, with triggers.
        total(db)?;
        Ok(())
    });
    check("invoked");
    // A reaction, with the tables that come with the first one. Its message
    // is purged below, and the reaction with it.
    mina.react(a.general, [1; 16], Some("👍"), old).unwrap();
    check("reacted");
    // Files: one sent with a message that retention purges, one left unsent.
    let file = "Grüße".as_bytes().to_vec();
    let sha: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&file).into();
    let up = mina
        .file_begin(
            a.general,
            "grüße.txt",
            "text/plain",
            file.len() as u64,
            sha,
            old,
        )
        .unwrap();
    mina.file_part(up.id, 0, &file, old).unwrap();
    let left = mina
        .file_begin(a.general, "left.txt", "text/plain", 2, [1; 32], old)
        .unwrap();
    mina.file_part(left.id, 0, b"x", old).unwrap();
    let raw = a.message(6, "Datei");
    let entry = spaces_core::wire::files::File {
        name: "grüße.txt".into(),
        r#type: "text/plain".into(),
        size: file.len() as u64,
        sha256: sha,
    };
    let record = spaces_core::wire::files::MessageFiles::for_message(&raw, vec![entry], false)
        .unwrap()
        .signed_with(&key(1))
        .unwrap();
    mina.send_files(&raw, None, &record, &[up.id], old).unwrap();
    check("files");

    // Retention deletes the messages, and their triggers what hangs on them.
    a.apply(SetRetention { days: 1, now }).unwrap();
    check("purged");
    mina.send(&a.message(5, "Neu"), now).unwrap();
    check("sent after the purge");

    a.apply(ApproveDevice {
        id: [0; 16],
        applicant: key(30).public_key(),
        now,
    })
    .unwrap_err();
    a.apply(RemoveBot(waiting)).unwrap();
    let demote = SetAdmin {
        member: jo,
        admin: false,
    };
    a.apply(demote).unwrap();
    a.apply(RemoveMember(jo)).unwrap();
    check("removed");
    // A budget of one byte stops nothing, and every write still counts.
    a.limit(2, 1);
    let before = a.agree();
    a.apply(bot(12, "Late")).unwrap();
    assert_eq!(a.agree(), before + 114 + 4 + 137);
    a.apply(RemoveBot(build)).unwrap();
    assert_eq!(a.agree(), before + 114 + 4 + 137 + 137 - 32);
    a.apply(DeleteGroup).unwrap();
    check("deleted");
    assert_eq!(seen, CHARGES.map(|(table, ..)| table).into());
}

#[test]
fn a_first_mention_past_the_budget_is_kept_and_counted() {
    let a = atlas();
    a.limit(1, ROOMY);
    let bot = RegisterBot {
        name: "Bäu".into(),
        key: key(10).public_key(),
    };
    let bot = a.apply(bot).unwrap();
    let raw = a.message(1, "Größe");
    let meta = Meta::for_message(&raw, vec![bot], None).unwrap();
    let meta = meta.signed_with(&key(1)).unwrap();
    let start = a.agree();
    let full = start + 169 + raw.len() as u64 + 32 + meta.len() as u64 + 40;
    a.limit(2, start);
    // The first mention also adds tables, which a refresh brings into the
    // total.
    let ack = a.person(1).send_with(&raw, Some(&meta), 1).unwrap();
    assert_eq!(a.both().1, full);
    a.limit(3, 1);
    assert_eq!(a.agree(), full);
    assert_eq!(a.person(1).send_with(&raw, Some(&meta), 2).unwrap(), ack);
    assert_eq!(a.agree(), full, "a retry is charged once");
    let more = a.message(2, "x");
    a.person(1).send(&more, 1).unwrap();
    let full = full + 169 + more.len() as u64;
    assert_eq!(a.agree(), full);

    // The same after a restart, which reads the total from the file.
    let Atlas {
        root, store, group, ..
    } = a;
    drop(store);
    let store = Service::open(root.path()).unwrap();
    let total = store.with(group, |db| kept(db)).unwrap();
    assert_eq!(total, Some(full));
    assert_eq!(store.usage(group).unwrap().logical_bytes, full);
}

/// A write never reads the total, and usage reports the full count.
#[test]
fn a_write_never_reads_the_total() {
    let a = atlas();
    a.limit(1, 1);
    let mina = a.person(1);
    mina.send(&a.message(1, "One"), 1).unwrap();
    let set = |bytes: u64| {
        a.with(|db| {
            db.execute("UPDATE usage_total SET logical_bytes=?", [bytes as i64])?;
            Ok(())
        })
    };
    let right = a.agree();
    set(ROOMY);
    let two = a.message(2, "Two");
    mina.send(&two, 1).unwrap();
    let (total, count) = a.both();
    assert_eq!(count, right + 169 + two.len() as u64);
    assert_eq!(total, Some(ROOMY + 169 + two.len() as u64));
    assert_eq!(a.store.usage(a.group).unwrap().logical_bytes, count);
}

/// What the check at opening is for: nothing here can make the total wrong.
#[test]
fn a_wrong_total_is_set_aside_and_replaced_by_the_next_refresh() {
    for damage in [
        "UPDATE usage_total SET logical_bytes=logical_bytes-1000000",
        "UPDATE usage_total SET logical_bytes=5",
        "DELETE FROM usage_total",
    ] {
        let a = atlas();
        a.limit(1, ROOMY);
        let mina = a.person(1);
        mina.send(&a.message(1, "One"), 1).unwrap();
        let right = a.agree();
        a.limit(2, 1);
        a.offline().execute_batch(damage).unwrap();
        let before = std::fs::read(a.file()).unwrap();

        // Reading and repeating leave the file as it is.
        for _ in 0..2 {
            assert_eq!(mina.history(a.general, None, 12).unwrap().head, 1);
            assert_eq!(mina.send(&a.message(1, "One"), 9).unwrap().seq, 1);
            assert_eq!(a.both(), (None, right));
        }
        a.store.close(a.group);
        assert!(std::fs::read(a.file()).unwrap() == before, "{damage}");

        // A new write is kept past the budget, and the total stays set aside.
        let two = a.message(2, "Two");
        assert_eq!(mina.send(&two, 1).unwrap().seq, 2, "{damage}");
        let right = right + 169 + two.len() as u64;
        assert_eq!(a.both(), (None, right), "{damage}");
        assert_eq!(a.store.usage(a.group).unwrap().logical_bytes, right);

        a.limit(3, 1);
        assert_eq!(a.agree(), right);
        a.store.close(a.group);
        assert_eq!(a.agree(), right, "repaired in the file");
    }
}

#[test]
fn an_older_file_takes_writes_and_gets_its_total_with_a_refresh() {
    let a = atlas();
    a.limit(1, ROOMY);
    let mina = a.person(1);
    mina.send(&a.message(1, "One"), 1).unwrap();
    let right = a.agree();
    a.limit(2, 1);
    forget(&a.offline());
    let schema = a.schema();
    assert_eq!(mina.history(a.general, None, 12).unwrap().head, 1);
    assert_eq!(a.store.usage(a.group).unwrap().logical_bytes, right);
    assert_eq!(mina.send(&a.message(1, "One"), 9).unwrap().seq, 1);
    // Writes past the budget are kept, and add no triggers of their own.
    let two = a.message(2, "Two");
    mina.send(&two, 1).unwrap();
    a.apply(Rename("Other".into())).unwrap();
    assert_eq!(a.schema(), schema);
    assert_eq!(a.both().0, None);
    let counted = a.both().1;
    assert_eq!(a.store.usage(a.group).unwrap().logical_bytes, counted);
    // The host's policy brings it.
    a.limit(3, 1);
    assert_eq!(a.agree(), counted);
    let three = a.message(3, "Three");
    mina.send(&three, 1).unwrap();
    assert_eq!(a.agree(), counted + 169 + three.len() as u64);
}

/// An older server runs the triggers in the file, but gives a table that it
/// adds none.
#[test]
fn a_table_added_by_an_older_server_is_counted() {
    let a = atlas();
    a.limit(1, ROOMY);
    let mina = a.person(1);
    let bot = RegisterBot {
        name: "Build".into(),
        key: key(10).public_key(),
    };
    let bot = a.apply(bot).unwrap();
    mina.send(&a.message(1, "One"), 1).unwrap();
    let before = a.agree();
    let db = a.offline();
    // The writes of a server without this module, for a mention.
    db.execute_batch(
        "CREATE TABLE message_meta (
            message BLOB PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
            bot BLOB REFERENCES bots(id),
            signed BLOB NOT NULL CHECK(length(signed) BETWEEN 1 AND 1024)
         ) STRICT;
         CREATE TABLE mentions (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            message BLOB NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
            bot BLOB NOT NULL REFERENCES bots(id),
            UNIQUE(bot,message)
         ) STRICT;",
    )
    .unwrap();
    let message = [1u8; 16];
    db.execute(
        "INSERT INTO message_meta VALUES(?,NULL,zeroblob(50))",
        [message],
    )
    .unwrap();
    db.execute(
        "INSERT INTO mentions(message,bot) VALUES(?,?)",
        params![message, bot],
    )
    .unwrap();
    // It also changes a table that has triggers.
    db.execute("UPDATE members SET display='Mina Ö'", [])
        .unwrap();
    drop(db);
    let right = before + 32 + 50 + 40 + 3;
    assert_eq!(a.both(), (None, right));
    let next = a.message(2, "Two");
    let fits = right + 169 + next.len() as u64;
    mina.send(&next, 1).unwrap();
    assert_eq!(a.both(), (None, fits));
    a.limit(2, 1);
    assert_eq!(a.agree(), fits);
}

#[test]
fn reactions_are_charged_and_the_total_follows_every_change() {
    let a = atlas();
    a.limit(1, ROOMY);
    let jo = a
        .apply(Admit {
            display: "Jo".into(),
            key: key(2).public_key(),
            admin: false,
        })
        .unwrap();
    let mina = a.person(1);
    let now = crate::retention::now();
    mina.send(&a.message(1, "Hej"), now).unwrap();
    let before = a.agree();
    // Created with the first reaction: one row and one version.
    a.person(2)
        .react(a.general, [1; 16], Some("👍"), now)
        .unwrap();
    let thumbs = "👍".len() as u64;
    assert_eq!(a.agree(), before + 40 + thumbs + 32);
    mina.react(a.general, [1; 16], Some("🎉"), now).unwrap();
    a.agree();
    // Removal by losing access, then by the message's purge.
    a.apply(RemoveMember(jo)).unwrap();
    a.agree();
    a.apply(SetRetention {
        days: 1,
        now: now + 3 * DAY,
    })
    .unwrap();
    a.agree();
    let left: i64 = a.with(|db| {
        Ok(db.query_row(
            "SELECT (SELECT count(*) FROM reactions)+(SELECT count(*) FROM reaction_versions)",
            [],
            |r| r.get(0),
        )?)
    });
    assert_eq!(left, 0);
}
