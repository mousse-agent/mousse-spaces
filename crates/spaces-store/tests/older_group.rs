//! A Group from before replies and changes opens with everything it held.
//! `fixtures/before_changes.sql` is such a file with one of everything,
//! written by the build before them; `fixtures/hosted_before_changes.sql` is
//! one of a hosted Group with a message in it.
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use spaces_core::{
    wire::{
        body::{lead_in, Body},
        bots::{Ask, Place, Reply},
        files::{File, MessageFiles},
        mentions::Mentions,
        messages::{At, Content, List, Listing, Outcome, ROOM},
        pictures::Picture,
        Challenge, Frame, Hash, Login, Message, Meta, Proof,
    },
    Command,
    Error::Conflict,
    Id,
};
use spaces_store::{
    Ack, Authority, BotSession, Error::Policy, Extra, GroupLimits, ManagedStore, Refused, Service,
    Session, SoftwareKey, StageRequest,
};
use std::{
    collections::BTreeSet,
    fs::File as DiskFile,
    path::PathBuf,
    time::{Duration, SystemTime},
};

const MINA: u8 = 1;
const JO: u8 = 2;
const BUILD: u8 = 10;
const NOTES: u8 = 11;
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
/// When the messages that didn't expire were written.
const T: u64 = 1_798_600_000_000;

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}
fn sha(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}
fn long() -> String {
    "All of it. ".repeat(1600)
}

struct Cleared;
impl Authority for Cleared {
    fn reader(&mut self, _: Id) -> Result<(), Refused> {
        Ok(())
    }
}

struct Old {
    root: tempfile::TempDir,
    group: Id,
}

impl Old {
    /// The file where a server keeps it, not opened yet.
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        drop(Service::open(root.path()).unwrap());
        let file = root.path().join("space.sqlite");
        let db = Connection::open(&file).unwrap();
        db.execute_batch(include_str!("fixtures/before_changes.sql"))
            .unwrap();
        let group = db
            .query_row("SELECT id FROM space", [], |r| r.get(0))
            .unwrap();
        drop(db);
        let old = Self { root, group };
        std::fs::create_dir(old.file().parent().unwrap()).unwrap();
        std::fs::rename(file, old.file()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let set = |path: PathBuf, mode| {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
            };
            set(old.file(), 0o600);
            set(old.file().parent().unwrap().into(), 0o700);
        }
        Connection::open(old.root.path().join("catalog.sqlite"))
            .unwrap()
            .execute(
                "INSERT INTO groups VALUES(?,?,?,?,1)",
                params![
                    group,
                    key(MINA).public_key().as_bytes().as_slice(),
                    [1u8; 16],
                    [0u8; 32]
                ],
            )
            .unwrap();
        old
    }
    fn file(&self) -> PathBuf {
        self.root
            .path()
            .join("spaces")
            .join(hex::encode(self.group))
            .join("space.sqlite")
    }
    fn copy(&self) -> PathBuf {
        self.file().with_file_name("space.sqlite.before-update")
    }
    fn db(&self) -> Connection {
        Connection::open(self.file()).unwrap()
    }
    /// The version, every table, and every row of it.
    fn dump(&self) -> Vec<String> {
        let db = self.db();
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        let mut out = vec![version.to_string()];
        let schema: Vec<(String, String, Option<String>)> = db
            .prepare("SELECT type,name,sql FROM sqlite_schema ORDER BY type,name")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for (kind, name, sql) in schema {
            out.push(format!("{kind} {name} {sql:?}"));
            if kind == "table" {
                let mut q = db.prepare(&format!("SELECT * FROM {name}")).unwrap();
                let columns = q.column_count();
                let mut rows = q.query([]).unwrap();
                while let Some(r) = rows.next().unwrap() {
                    out.push(format!(
                        "{:?}",
                        (0..columns).map(|i| r.get_ref(i)).collect::<Vec<_>>()
                    ));
                }
            }
        }
        out
    }
}

/// The opened Group, with the names its fixture gave.
struct Group {
    store: Service,
    group: Id,
    general: Id,
    design: Id,
    mina: Id,
    jo: Id,
    build: Id,
    notes: Id,
}

impl Group {
    /// The newest messages of a channel, as Jo reads them.
    fn page(&self, channel: Id) -> Listing {
        let ask = List {
            channel,
            parent: None,
            at: At::Newest,
            limit: 50,
        };
        self.person(JO).listing(&ask, ROOM, T).unwrap()
    }
    fn open(old: &Old) -> Self {
        let db = old.db();
        let id = |sql: &str| -> Id { db.query_row(sql, [], |r| r.get(0)).unwrap() };
        Self {
            group: old.group,
            general: id("SELECT id FROM channels WHERE is_general"),
            design: id("SELECT id FROM channels WHERE NOT is_general"),
            mina: id("SELECT id FROM members WHERE display='Mina'"),
            jo: id("SELECT id FROM members WHERE display='Jo'"),
            build: id("SELECT id FROM bots WHERE name='Build'"),
            notes: id("SELECT id FROM bots WHERE name='Notes'"),
            store: Service::open(old.root.path()).unwrap(),
        }
    }
    fn person(&self, n: u8) -> Session<'_> {
        self.store.session(self.group, &key(n)).unwrap()
    }
    fn mina_does(&self, command: Command) {
        let mina = self.person(MINA);
        let revision = mina.view().unwrap().revision;
        mina.apply([90; 16], revision, command).unwrap();
    }
    fn bot(&self, n: u8) -> BotSession<'_> {
        let challenge = Challenge {
            client: [1; 32],
            nonce: [2; 32],
            expires: 60_000,
        };
        let device = key(n);
        let frame = Frame {
            kind: Login::Bot.request_kind().into(),
            id: [3; 16],
            group: Some(self.group),
            body: Login::Bot.body(&challenge, Some(self.group), [3; 16], &device),
        };
        self.store
            .bot(&Proof::verify(&frame, challenge, 1).unwrap())
            .unwrap()
    }
    fn says(&self, n: u8, id: u8, created: u64, text: &str) -> Vec<u8> {
        Message {
            group: self.group,
            channel: self.general,
            id: [id; 16],
            member: if matches!(n, JO | NOTES) {
                self.jo
            } else {
                self.mina
            },
            author: key(n).public_key(),
            created,
            text: text.into(),
        }
        .signed(&key(n))
        .unwrap()
    }
}

fn meta(n: u8, raw: &[u8], mentions: Vec<Id>, bot: Option<Id>) -> Vec<u8> {
    Meta::for_message(raw, mentions, bot)
        .unwrap()
        .signed_with(&key(n))
        .unwrap()
}
fn conflict(r: spaces_store::Result<Ack>) -> bool {
    matches!(r, Err(Policy(Conflict)))
}

#[test]
fn a_group_from_before_the_update_opens_with_everything_in_it() {
    let old = Old::new();
    let old_head = {
        let sql = "SELECT seq FROM sqlite_sequence WHERE name='mentions'";
        old.db().query_row(sql, [], |r| r.get::<_, u32>(0)).unwrap()
    };
    let g = Group::open(&old);
    let jo = g.person(JO);
    // The tables that others replaced are gone.
    let replaced = "SELECT count(*) FROM sqlite_schema WHERE type='table'
        AND (name GLOB 'older_*' OR name IN ('bot_asks','member_reads','purged_file_records',
            'reaction_clock','reaction_versions','usage_total'))";
    let left: u32 = old.db().query_row(replaced, [], |r| r.get(0)).unwrap();
    assert_eq!(left, 0);

    // Every message, with its number, its files and its reactions.
    let page = g.page(g.general);
    assert_eq!((page.head, page.floor, page.from, page.to), (10, 4, 5, 10));
    let texts: Vec<_> = page
        .messages
        .iter()
        .map(|m| {
            assert_eq!((m.clock, m.parent, m.also), (0, None, false));
            assert!(m.replies.is_none() && m.answer.is_none() && m.context.is_none());
            let Content::Sent { signed, .. } = &m.content else {
                panic!("nothing was changed yet");
            };
            (m.seq, Message::verify(signed).unwrap().0.text)
        })
        .collect();
    let expected = [
        (5, "@Build which poster do we print?".to_owned()),
        (6, "@Notes knows.".into()),
        (7, "The blue one.".into()),
        (8, "Here it is".into()),
        (9, lead_in(&long()).unwrap()),
        (10, "@Build @Notes thanks".into()),
    ];
    assert_eq!(texts, expected);
    let both = {
        let mut both = vec![g.mina, g.jo];
        both.sort();
        both
    };
    let reacted: Vec<_> = page.messages.iter().map(|m| m.reactions.clone()).collect();
    assert_eq!(reacted[0], [("👀".to_owned(), vec![g.jo])]);
    assert_eq!(reacted[2][0].0, "✅");
    let mut who = reacted[2][0].1.clone();
    who.sort();
    assert_eq!(who, both);
    assert_eq!(
        MessageFiles::stored_files(page.messages[3].files.as_ref().unwrap()).unwrap()[0].name,
        "poster.txt"
    );
    assert_eq!(
        jo.file_read(g.general, [8; 16], 0, 0, T).unwrap().data,
        b"a blue poster"
    );
    assert_eq!(
        jo.body_read(g.general, [9; 16], 0, T).unwrap().data,
        long().as_bytes()
    );

    // The bots find the questions they were asked, by people and by a bot,
    // under the cursors they know.
    let ask = Ask {
        after: Default::default(),
        limit: 12,
        bots: true,
        start: None,
    };
    let feed = |n| g.bot(n).feed(&ask, ROOM, T).unwrap();
    let asked = |n| -> Vec<(u64, u64, Option<u8>)> {
        let rows = feed(n).rows.into_iter();
        rows.map(|m| (m.cursor, m.question.seq, m.root.map(|id| id[0])))
            .collect()
    };
    assert_eq!(asked(BUILD), [(2, 5, None), (4, 10, None)]);
    assert_eq!(asked(NOTES), [(3, 6, Some(5)), (5, 10, None)]);
    assert_eq!(feed(NOTES).head.cursor, u64::from(old_head));

    // Jo's read place, the file Mina hadn't sent yet, and the private reply.
    assert_eq!(
        jo.channel_info(g.general).unwrap().summary.max_read,
        Some(7)
    );
    assert_eq!(jo.unread_counts(&[(g.general, 7)]).unwrap(), [1]);
    let half = b"not sent yet";
    let again = g
        .person(MINA)
        .file_begin(
            g.general,
            "half.txt",
            "text/plain",
            half.len() as u64,
            sha(half),
            T,
        )
        .unwrap();
    assert_eq!((again.offset, again.complete), (half.len() as u64, true));
    let private = jo
        .private_open_at([50; 16], 0, Some(&mut Cleared), T)
        .unwrap();
    assert_eq!(private.entries.len(), 1);
    assert_eq!(g.page(g.design).messages.len(), 1);

    // Jo puts a picture of themselves in.
    let raw = "524946461e000000574542505650384c110000002f03c000000750ade215b9ff8188e87f0000";
    let raw = hex::decode(raw).unwrap();
    let picture = Picture {
        fingerprint: sha(&raw),
        follows: None,
    };
    let revision = jo.view().unwrap().revision;
    let set = Command::SetPicture(Some((picture, raw.clone())));
    jo.apply([70; 16], revision, set).unwrap();
    assert_eq!(jo.picture(g.jo, sha(&raw)).unwrap(), raw);

    // A second emoji of Jo's finds room beside the one from before.
    let both = jo.react(g.general, [5; 16], "✅", true, T).unwrap();
    let Outcome::Saved(both) = both else {
        panic!("{both:?}")
    };
    let of_jo = |emoji: &str| (emoji.to_owned(), vec![g.jo]);
    assert_eq!(both.reactions, [of_jo("👀"), of_jo("✅")]);

    // It goes on where it was, and a device hears only what comes now.
    let place = jo.watch(&(g.general, None).into(), T).unwrap().place;
    let raw = g.says(JO, 20, T, "Printed");
    assert_eq!(jo.send(&raw, T).unwrap().seq, 11);
    let news = jo.news(g.general, place, ROOM, T).unwrap().unwrap();
    let changes = news.changes.unwrap();
    assert_eq!((changes.messages.len(), changes.messages[0].seq), (1, 11));
}

/// The old server took the first message of a bot's answer, and the rest comes
/// after the update.
#[test]
fn an_answer_that_began_before_the_update_goes_on() {
    let old = Old::new();
    let g = Group::open(&old);
    // Build said "@Notes knows." to the question 5, and Notes 7 to that.
    let more = |id: u8, question: u8, first: Option<u8>| {
        let raw = g.says(MINA, id, T, "And both copies are on your desk.");
        let raw = Message {
            author: key(BUILD).public_key(),
            ..Message::verify(&raw).unwrap().0
        }
        .signed(&key(BUILD))
        .unwrap();
        let m = meta(BUILD, &raw, vec![], Some(g.build));
        let reply = Reply {
            question: [question; 16],
            first: first.map(|id| [id; 16]),
            ..Reply::default()
        };
        let bot = g.bot(BUILD);
        bot.send(&raw, &m, Extra::default(), &reply, None, T)
    };
    // Not Build's own, and older than the question.
    for (question, first) in [(5, 7), (10, 6)] {
        let refused = more(20, question, Some(first));
        assert!(matches!(refused, Err(spaces_store::Error::Request)));
    }
    more(20, 5, Some(6)).unwrap();
    more(21, 5, Some(6)).unwrap();
    let another = more(22, 5, None);
    assert!(matches!(
        another,
        Err(spaces_store::Error::QuestionAnswered)
    ));
    // An answer from after the update is known, and none begins with its middle.
    more(23, 10, None).unwrap();
    assert!(matches!(
        more(24, 10, Some(20)),
        Err(spaces_store::Error::Request)
    ));
}

/// A bot kept numbers before the update, and then a backup that is older than
/// they are is put back and updated. The old numbers are given out again, and
/// what people ask with them is no question the bot has seen.
#[test]
fn a_number_from_before_the_update_stands_for_no_question_after_it() {
    let old = Old::new();
    let g = Group::open(&old);
    let raw = g.says(MINA, 20, T, "@Build which size?");
    let asks = meta(MINA, &raw, vec![g.build], None);
    let mina = g.person(MINA);
    mina.send_with(&raw, Some(&asks), T).unwrap();
    // The last number in the file was 5, so this question has 6.
    for (start, after) in [(7, 8), (6, 6), (5, 8), (7, 4)] {
        let ask = Ask {
            after: Place::from(after),
            limit: 12,
            bots: false,
            start: Some(Place::from(start)),
        };
        let rows = g.bot(BUILD).feed(&ask, ROOM, T).unwrap().rows;
        let rows: Vec<_> = rows
            .iter()
            .map(|row| (row.cursor, row.question.id))
            .collect();
        assert_eq!(rows, [(6, [20; 16])], "start {start}, after {after}");
    }
}

/// A device may still wait for the answer to something it sent before the
/// update, also to something that has expired since.
#[test]
fn a_message_sent_before_the_update_is_answered_once_more_and_never_doubled() {
    let old = Old::new();
    let g = Group::open(&old);
    let (mina, jo) = (g.person(MINA), g.person(JO));
    let files = |raw: &[u8], name: &str, bytes: &[u8]| {
        let file = File {
            name: name.into(),
            r#type: "text/plain".into(),
            size: bytes.len() as u64,
            sha256: sha(bytes),
        };
        let record = MessageFiles::for_message(raw, vec![file], false).unwrap();
        record.signed_with(&key(JO)).unwrap()
    };
    let with = |s: &Session<'_>, raw: &[u8], meta: Option<&[u8]>, extra: Extra<'_>| {
        s.send_records(raw, meta, extra, T).map(|ack| ack.seq)
    };

    // Expired: words, and a file.
    let raw = g.says(MINA, 1, 1000, "Good morning");
    assert_eq!(mina.send(&raw, T).unwrap().seq, 1);
    let raw = g.says(JO, 4, 1003, "The log");
    let record = files(&raw, "log.txt", b"all green");
    let extra = Extra {
        files: Some((&record, &[[1; 16]])),
        ..Extra::default()
    };
    assert_eq!(with(&jo, &raw, None, extra).unwrap(), 4);
    assert!(conflict(jo.send(&raw, T)));

    // Still there: a mention, a file, a long body, two mentions.
    let raw = g.says(MINA, 5, T, "@Build which poster do we print?");
    let m = meta(MINA, &raw, vec![g.build], None);
    assert_eq!(mina.send_with(&raw, Some(&m), T).unwrap().seq, 5);
    assert!(conflict(mina.send(&raw, T)));
    let raw = g.says(JO, 8, T + 3, "Here it is");
    let record = files(&raw, "poster.txt", b"a blue poster");
    let extra = Extra {
        files: Some((&record, &[[1; 16]])),
        ..Extra::default()
    };
    assert_eq!(with(&jo, &raw, None, extra).unwrap(), 8);
    let raw = g.says(JO, 9, T + 4, &lead_in(&long()).unwrap());
    let body = Body::for_message(&raw, &long())
        .unwrap()
        .signed_with(&key(JO))
        .unwrap();
    let extra = Extra {
        body: Some((&body, [1; 16])),
        ..Extra::default()
    };
    assert_eq!(with(&jo, &raw, None, extra).unwrap(), 9);
    let raw = g.says(MINA, 10, T + 5, "@Build @Notes thanks");
    let m = meta(MINA, &raw, vec![g.build], None);
    let more = Mentions::for_message(&raw, &m, vec![g.notes]).unwrap();
    let more = more.signed_with(&key(MINA)).unwrap();
    let extra = Extra {
        extension: Some(&more),
        ..Extra::default()
    };
    assert_eq!(with(&mina, &raw, Some(&m), extra).unwrap(), 10);

    // A bot's answers, one of them expired.
    for (n, id, to, created, text, seq) in [
        (BUILD, 3, 2, 1002, "Yes.", 3),
        (NOTES, 7, 6, T + 2, "The blue one.", 7),
    ] {
        let raw = g.says(n, id, created, text);
        let bot = if n == BUILD { g.build } else { g.notes };
        let m = meta(n, &raw, vec![], Some(bot));
        let reply = Reply {
            question: [to; 16],
            ..Reply::default()
        };
        let sent = g.bot(n).send(&raw, &m, Extra::default(), &reply, None, T);
        assert_eq!(sent.unwrap().seq, seq);
    }
    assert_eq!(g.page(g.general).head, 10);
}

#[test]
fn an_upgrade_that_fails_leaves_the_file_as_it_was() {
    let old = Old::new();
    // The last table the upgrade makes is in its way.
    old.db()
        .execute_batch("CREATE TABLE member_pictures(x);")
        .unwrap();
    let before = old.dump();
    let store = Service::open(old.root.path()).unwrap();
    assert!(store.session(old.group, &key(MINA)).is_err());
    drop(store);
    assert!(old.dump() == before, "nothing of the upgrade stayed");
    assert!(!old.copy().exists());

    old.db()
        .execute_batch("DROP TABLE member_pictures;")
        .unwrap();
    let g = Group::open(&old);
    assert_eq!(g.page(g.general).messages.len(), 6);
}

/// Whoever runs the server can put it back under the program from before.
#[test]
fn the_file_from_before_the_update_stays_beside_the_new_one() {
    let old = Old::new();
    let before = old.dump();
    let a_month_ago = SystemTime::now() - 30 * DAY;
    let file = DiskFile::options().write(true).open(old.file()).unwrap();
    file.set_modified(a_month_ago).unwrap();
    drop(file);
    let g = Group::open(&old);
    g.mina_does(Command::Rename("Later".into()));
    // The week counts from the update, not from the last word before it.
    g.store.remove_old_copies().unwrap();
    drop(g);
    let g = Group::open(&old);
    assert_eq!(g.page(g.general).messages.len(), 6);
    drop(g);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = |path: PathBuf| path.metadata().unwrap().mode() & 0o777;
        assert_eq!(mode(old.copy()), mode(old.file()));
    }
    assert!(old.dump() != before);
    std::fs::rename(old.copy(), old.file()).unwrap();
    assert!(old.dump() == before);
}

#[test]
fn no_update_begins_without_its_copy() {
    let old = Old::new();
    let before = old.dump();
    // Something nobody can write a file over.
    std::fs::create_dir(old.copy()).unwrap();
    let store = Service::open(old.root.path()).unwrap();
    assert!(store.session(old.group, &key(MINA)).is_err());
    assert!(old.dump() == before);

    // The rest of one that a power cut broke off.
    std::fs::remove_dir(old.copy()).unwrap();
    std::fs::write(old.copy(), [7; 9000]).unwrap();
    store.session(old.group, &key(MINA)).unwrap();
    drop(store);
    std::fs::rename(old.copy(), old.file()).unwrap();
    assert!(old.dump() == before);
}

/// It still holds every word of the Group.
#[test]
fn a_deleted_group_leaves_no_file_from_before_the_update() {
    let old = Old::new();
    let g = Group::open(&old);
    assert!(!g.page(g.general).messages.is_empty());
    assert!(old.copy().exists());
    g.mina_does(Command::DeleteGroup);
    assert!(!old.copy().exists());
}

/// Else something would work in new Groups only.
#[test]
fn an_updated_group_lacks_nothing_that_a_new_one_has() {
    let parts = |file: PathBuf| -> BTreeSet<String> {
        Connection::open(file)
            .unwrap()
            .prepare(
                "SELECT s.type||' '||s.name||': '||iif(s.type='table',
                    concat_ws(' ',c.name,c.type,c.\"notnull\",c.dflt_value,c.pk),s.sql)
                 FROM sqlite_schema s LEFT JOIN pragma_table_info(s.name) c ON s.type='table'
                 WHERE s.name NOT LIKE 'sqlite_%'",
            )
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let old = Old::new();
    let mut store = Service::open(old.root.path()).unwrap();
    store.session(old.group, &key(MINA)).unwrap();
    let new = store
        .create(&key(MINA), [9; 16], "New", "Mina")
        .unwrap()
        .group;
    drop(store);
    let spaces = old.root.path().join("spaces");
    let new = parts(spaces.join(hex::encode(new)).join("space.sqlite"));
    assert!(new.len() > 100);
    let missing: Vec<_> = new.difference(&parts(old.file())).cloned().collect();
    assert_eq!(missing, Vec::<String>::new());
}

/// The server before the update looks at a hosted file's application ID and
/// not at its format, so it would read and write one it doesn't understand.
#[test]
fn a_hosted_group_is_no_file_of_the_server_before_any_more() {
    const BEFORE: i64 = 0x4d53_5447;
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let private = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(root.path(), private).unwrap();
    }
    let group = [7; 16];
    let request = StageRequest {
        space_id: group,
        epoch: 12,
        job_id: [8; 16],
        limits: GroupLimits {
            version: 1,
            max_people: 4,
            max_bytes: 4096,
            read_only: false,
        },
    };
    let store = ManagedStore::open(root.path()).unwrap();
    store.stage(request).unwrap();
    drop(store);
    let spaces = root.path().join("spaces").join(hex::encode(group));
    let file = spaces.join("space.sqlite");
    let app = || -> i64 {
        let db = Connection::open(&file).unwrap();
        db.query_row("PRAGMA application_id", [], |r| r.get(0))
            .unwrap()
    };
    let now = app();
    assert_ne!(now, BEFORE, "a new Group");

    std::fs::remove_file(&file).unwrap();
    let db = Connection::open(&file).unwrap();
    db.execute_batch(include_str!("fixtures/hosted_before_changes.sql"))
        .unwrap();
    let handle: Id = db
        .query_row("SELECT handle FROM stage", [], |r| r.get(0))
        .unwrap();
    drop(db);
    Connection::open(root.path().join("catalog.sqlite"))
        .unwrap()
        .execute("UPDATE stages SET handle=?", [handle])
        .unwrap();
    assert_eq!(app(), BEFORE);
    let opens = || {
        let store = ManagedStore::open(root.path()).unwrap();
        store.initialization(group).is_ok_and(|i| i.is_some())
    };
    assert!(opens());
    assert_eq!(app(), now);
    // Plus keeps backups of its own.
    assert!(!spaces.join("space.sqlite.before-update").exists());
    assert!(opens(), "once more");

    // Nor does this build open one that a later format made, or one whose ID
    // and format don't belong together.
    let version = "SELECT user_version FROM pragma_user_version";
    let db = Connection::open(&file).unwrap();
    let version: i64 = db.query_row(version, [], |r| r.get(0)).unwrap();
    drop(db);
    for (app, version) in [(now, version + 16), (BEFORE, version), (now, version % 16)] {
        let sql = format!("PRAGMA application_id={app}; PRAGMA user_version={version}");
        Connection::open(&file)
            .unwrap()
            .execute_batch(&sql)
            .unwrap();
        assert!(!opens(), "{app:x} {version}");
    }
}
