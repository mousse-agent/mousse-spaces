//! Replies, and changes of a message: other words, removed, the answer
//! chosen under it. Each test is a sequence that must not lose or show
//! anything it shouldn't.
use rusqlite::types::ValueRef;
use sha2::{Digest, Sha256};
use spaces_core::{
    wire::{
        change::{Change, Reference, State, Target, Words},
        context::{Context, Everyone},
        files::{File, MessageFiles, CHUNK},
        messages::{At, Content, Current, List, Listing, Outcome, ROOM},
        Hash, Message, Meta,
    },
    Command::*,
    Error::{Conflict, Denied},
    Id, Selection,
};
use spaces_store::{Ack, Error, Error::Policy, Extra, NewWords, Service, Session, SoftwareKey};
use std::cell::Cell;

#[path = "changes/bots.rs"]
mod bots;
#[path = "changes/stream.rs"]
mod stream;

const MINA: u8 = 1;
const JO: u8 = 2;
const KIM: u8 = 3;
const BUILD: u8 = 10;
const DAY: u64 = 86_400_000;

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}
fn sha(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

/// Atlas: Mina (owner), Jo and Kim, all in General. Design has only Mina.
/// Build is Jo's bot.
struct Atlas {
    root: tempfile::TempDir,
    store: Service,
    group: Id,
    general: Id,
    design: Id,
    members: [Id; 3],
    build: Id,
    now: Cell<u64>,
    op: Cell<u8>,
}

fn atlas() -> Atlas {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(MINA), [1; 16], "Atlas", "Mina").unwrap();
    let apply = |n: u8, op: u8, command| {
        let session = store.session(g.group, &key(n)).unwrap();
        let revision = session.view().unwrap().revision;
        session.apply([op; 16], revision, command).unwrap().id
    };
    let admit = |n: u8, name: &str| {
        let key = key(n).public_key();
        apply(
            MINA,
            n,
            Admit {
                display: name.into(),
                key,
                admin: false,
            },
        )
    };
    let (jo, kim) = (admit(JO, "Jo"), admit(KIM, "Kim"));
    let build = apply(
        JO,
        4,
        RegisterBot {
            name: "Build".into(),
            key: key(BUILD).public_key(),
        },
    );
    let alone = Selection {
        name: "Design".into(),
        members: vec![g.owner],
        bots: vec![],
    };
    let design = apply(MINA, 5, Create(alone));
    Atlas {
        root,
        group: g.group,
        general: g.general,
        design,
        members: [g.owner, jo, kim],
        build,
        store,
        now: Cell::new(1000),
        op: Cell::new(100),
    }
}

/// What a test message carries besides its words.
#[derive(Default)]
struct With<'a> {
    parent: Option<u8>,
    also: bool,
    people: Vec<Id>,
    everyone: Option<Everyone>,
    mentions: Vec<Id>,
    file: Option<(&'a str, &'a [u8])>,
}

/// A signed message with the records beside it, as an outbox keeps it.
struct Draft {
    raw: Vec<u8>,
    meta: Option<Vec<u8>>,
    context: Option<Vec<u8>>,
    files: Option<(Vec<u8>, Id)>,
}

impl Atlas {
    fn person(&self, n: u8) -> Session<'_> {
        self.store.session(self.group, &key(n)).unwrap()
    }
    fn member(&self, n: u8) -> Id {
        self.members[usize::from(n) - 1]
    }
    fn draft(&self, n: u8, id: u8, text: &str, with: With<'_>) -> Draft {
        let k = key(n);
        let raw = Message {
            group: self.group,
            channel: self.general,
            id: [id; 16],
            member: self.member(n),
            author: k.public_key(),
            created: self.now.get(),
            text: text.into(),
        }
        .signed(&k)
        .unwrap();
        let context = Context {
            parent: with.parent.map(|id| [id; 16]),
            also: with.also,
            people: with.people,
            everyone: with.everyone,
            ..Context::for_message(&raw).unwrap()
        };
        let files = with.file.map(|(name, bytes)| {
            let file = File {
                name: name.into(),
                r#type: "text/plain".into(),
                size: bytes.len() as u64,
                sha256: sha(bytes),
            };
            let record = MessageFiles::for_message(&raw, vec![file], false).unwrap();
            (record.signed_with(&k).unwrap(), self.upload(n, name, bytes))
        });
        let meta = (!with.mentions.is_empty()).then(|| {
            let meta = Meta::for_message(&raw, with.mentions, None).unwrap();
            meta.signed_with(&k).unwrap()
        });
        Draft {
            meta,
            context: (!context.is_empty()).then(|| context.signed_with(&k).unwrap()),
            files,
            raw,
        }
    }
    fn upload(&self, n: u8, name: &str, bytes: &[u8]) -> Id {
        let (s, now) = (self.person(n), self.now.get());
        let size = bytes.len() as u64;
        let up = s
            .file_begin(self.general, name, "text/plain", size, sha(bytes), now)
            .unwrap();
        for (i, part) in bytes.chunks(CHUNK).enumerate() {
            s.file_part(up.id, (i * CHUNK) as u64, part, now).unwrap();
        }
        up.id
    }
    fn send(&self, n: u8, d: &Draft) -> spaces_store::Result<Ack> {
        let uploads = d.files.as_ref().map(|(_, upload)| [*upload]);
        let extra = Extra {
            context: d.context.as_deref(),
            files: d
                .files
                .as_ref()
                .map(|(raw, _)| raw.as_slice())
                .zip(uploads.as_ref().map(|u| &u[..])),
            ..Extra::default()
        };
        let meta = d.meta.as_deref();
        self.person(n)
            .send_records(&d.raw, meta, extra, self.now.get())
    }
    fn says(&self, n: u8, id: u8, text: &str, with: With<'_>) -> u64 {
        self.send(n, &self.draft(n, id, text, with)).unwrap().seq
    }
    fn replies(&self, n: u8, id: u8, parent: u8) -> u64 {
        self.says(
            n,
            id,
            &format!("Reply {id}"),
            With {
                parent: Some(parent),
                ..With::default()
            },
        )
    }
    /// A message as Mina reads it now.
    fn now(&self, id: u8) -> Current {
        let (ids, now) = ([[id; 16]], self.now.get());
        let got = self.person(MINA).messages(self.general, &ids, ROOM, now);
        got.unwrap().messages.remove(0)
    }
    /// A signed change by person `n` of a message, as it stands for them.
    fn sign(&self, n: u8, id: u8, state: State) -> Vec<u8> {
        let current = self.now(id);
        let target = match current.content {
            Content::Sent { signed, .. } => {
                let (m, digest) = Message::verify(&signed).unwrap();
                let meta = current.meta.map(|raw| Meta::verify(&raw, &m, digest));
                Target::of(&m, digest, meta.and_then(|meta| meta.unwrap().bot))
            }
            Content::Edited { change, .. } | Content::Removed(change) => {
                Change::verify(&change.signed).unwrap().0.target
            }
        };
        self.sign_for(n, target, state)
    }
    fn sign_for(&self, n: u8, target: Target, state: State) -> Vec<u8> {
        self.op.set(self.op.get() + 1);
        Change {
            group: self.group,
            channel: self.general,
            id: [self.op.get(); 16],
            member: self.member(n),
            device: key(n).public_key(),
            created: self.now.get(),
            target,
            state,
        }
        .signed_with(&key(n))
        .unwrap()
    }
    fn change(&self, n: u8, signed: &[u8], words: Option<&str>) -> spaces_store::Result<Outcome> {
        let words = words.map(|w| NewWords::Text(w.as_bytes()));
        self.person(n).change(signed, words, self.now.get())
    }
    /// An edit of what person `n` has on screen now.
    fn edit(&self, n: u8, id: u8, text: &str) -> spaces_store::Result<Outcome> {
        let words = Words {
            seen: version(&self.now(id)),
            ..Words::default()
        };
        self.change(
            n,
            &self.sign(n, id, State::Words(words.of(text))),
            Some(text),
        )
    }
    fn remove(&self, n: u8, id: u8) -> spaces_store::Result<Outcome> {
        self.change(n, &self.sign(n, id, State::Removed), None)
    }
    /// The answer Mina chooses under her question, or takes back.
    fn choose(&self, question: u8, reply: Option<Reference>) -> spaces_store::Result<Outcome> {
        let seen = self.now(question).answer.map(|a| id(&a.change.signed));
        let state = State::Answer { seen, reply };
        self.change(MINA, &self.sign(MINA, question, state), None)
    }
    fn page(&self, n: u8, parent: Option<u8>, at: At, limit: u64) -> Listing {
        let ask = List {
            channel: self.general,
            parent: parent.map(|id| [id; 16]),
            at,
            limit,
        };
        let page = self.person(n).listing(&ask, ROOM, self.now.get());
        page.unwrap()
    }
    /// Unread for person `n`: in the main list after a number, and replies.
    fn unread(&self, n: u8, after: u64) -> (u64, u64) {
        let session = self.person(n);
        let channel = session.channel_info(self.general).unwrap();
        let main = session.unread_counts(&[(self.general, after)]).unwrap();
        (main[0], channel.summary.unread_replies)
    }
    /// Three days later the Group starts to keep messages for one.
    fn keep_a_day(&self) {
        let (mina, now) = (self.person(MINA), 3 * DAY);
        self.now.set(now);
        let revision = mina.view().unwrap().revision;
        let one = SetRetention { days: 1, now };
        mina.apply([90; 16], revision, one).unwrap();
    }
    /// The IDs of a list, and the numbers it says it covers.
    fn list(&self, parent: Option<u8>, at: At, limit: u64) -> (Vec<u8>, u64, u64) {
        let page = self.page(MINA, parent, at, limit);
        (ids(&page.messages), page.from, page.to)
    }
    /// Whether any table of the Group's file still holds `needle`.
    fn holds(&self, needle: &str) -> bool {
        let dir = self
            .root
            .path()
            .join("spaces")
            .join(hex::encode(self.group));
        let db = rusqlite::Connection::open(dir.join("space.sqlite")).unwrap();
        let tables: Vec<String> = db
            .prepare("SELECT name FROM sqlite_schema WHERE type='table'")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let has = |bytes: &[u8]| bytes.windows(needle.len()).any(|w| w == needle.as_bytes());
        tables.iter().any(|table| {
            let mut q = db.prepare(&format!("SELECT * FROM {table}")).unwrap();
            let columns = q.column_count();
            let mut rows = q.query([]).unwrap();
            let mut found = false;
            while let Some(row) = rows.next().unwrap() {
                found |= (0..columns).any(|i| match row.get_ref(i).unwrap() {
                    ValueRef::Text(bytes) | ValueRef::Blob(bytes) => has(bytes),
                    _ => false,
                });
            }
            found
        })
    }
}

fn ids(messages: &[Current]) -> Vec<u8> {
    messages.iter().map(|m| m.id[0]).collect()
}
fn id(signed: &[u8]) -> Id {
    Change::verify(signed).unwrap().0.id
}
/// The version of a message's words.
fn version(m: &Current) -> Option<Id> {
    match &m.content {
        Content::Edited { change, .. } => Some(id(&change.signed)),
        _ => None,
    }
}
fn words(m: &Current) -> String {
    match &m.content {
        Content::Sent { signed, .. } => Message::verify(signed).unwrap().0.text,
        Content::Edited { change, words } => {
            let State::Words(w) = Change::verify(&change.signed).unwrap().0.state else {
                panic!("not words")
            };
            w.check(words.as_ref().expect("short words")).unwrap()
        }
        Content::Removed(_) => String::new(),
    }
}
fn saved(r: spaces_store::Result<Outcome>) -> Current {
    match r.unwrap() {
        Outcome::Saved(m) => *m,
        other => panic!("not saved: {other:?}"),
    }
}
fn changed(r: spaces_store::Result<Outcome>) -> Current {
    match r.unwrap() {
        Outcome::Changed(m) => *m,
        other => panic!("nobody was faster: {other:?}"),
    }
}
fn denied<T>(r: spaces_store::Result<T>) -> bool {
    matches!(r, Err(Policy(Denied)))
}
fn refused<T>(r: spaces_store::Result<T>) -> bool {
    matches!(r, Err(Error::Request))
}

#[test]
fn what_an_edit_or_a_removal_takes_out_is_nowhere_afterwards() {
    let a = atlas();
    let with = With {
        mentions: vec![a.build],
        file: Some(("salaries.txt", b"Jo gets 4000")),
        ..With::default()
    };
    let draft = a.draft(JO, 1, "The password is 1234", with);
    let first = a.send(JO, &draft).unwrap();
    a.person(MINA)
        .react(a.general, [1; 16], "👀", true, 1000)
        .unwrap();
    assert!(a.holds("1234") && a.holds("salaries") && a.holds("4000"));

    // The first words don't outlive the first edit, nor the second the next.
    assert_eq!(
        words(&saved(a.edit(JO, 1, "The password is on 5678"))),
        "The password is on 5678"
    );
    assert!(!a.holds("1234"));
    let last = a.sign(JO, 1, {
        let words = Words {
            seen: version(&a.now(1)),
            ..Words::default()
        };
        State::Words(words.of("Ask me"))
    });
    let edited = saved(a.change(JO, &last, Some("Ask me")));
    assert!(!a.holds("5678"));
    assert!(
        edited.files.is_some() && edited.reactions.len() == 1,
        "an edit keeps the rest"
    );

    let removed = saved(a.remove(JO, 1));
    assert!(matches!(removed.content, Content::Removed(_)));
    assert!(removed.meta.is_none() && removed.files.is_none() && removed.reactions.is_empty());
    for gone in ["Ask me", "salaries", "4000", "👀"] {
        assert!(!a.holds(gone), "{gone}");
    }
    assert!(a
        .person(MINA)
        .file_read(a.general, [1; 16], 0, 0, 1000)
        .is_err());

    // A device that sends any of it once more gets its receipt, and no more.
    assert_eq!(a.send(JO, &draft).unwrap(), first);
    assert_eq!(saved(a.change(JO, &last, Some("Ask me"))), removed);
    let late = a.person(MINA).react(a.general, [1; 16], "👀", true, 1000);
    let gone = Outcome::Gone {
        message: [1; 16],
        removed: true,
    };
    assert_eq!(late.unwrap(), gone);
    assert!(!a.holds("1234") && !a.holds("Ask me") && !a.holds("👀"));
    assert_eq!(a.list(None, At::Newest, 10), (vec![1], 1, 1));
}

#[test]
fn two_edits_from_the_same_words_lose_neither() {
    let a = atlas();
    a.says(JO, 1, "Friday", With::default());
    let edit = |seen, text: &str| {
        let words = Words {
            seen,
            ..Words::default()
        };
        a.sign(JO, 1, State::Words(words.of(text)))
    };
    let (phone, computer) = (edit(None, "Friday at 9"), edit(None, "Friday at noon"));
    saved(a.change(JO, &phone, Some("Friday at 9")));
    let newest = changed(a.change(JO, &computer, Some("Friday at noon")));
    assert_eq!(
        words(&newest),
        "Friday at 9",
        "and nothing was written over it"
    );

    // Saved again over what is there now. The phone's edit, resent because
    // its receipt was lost, doesn't come back over it.
    let again = edit(version(&newest), "Friday at noon");
    let newest = saved(a.change(JO, &again, Some("Friday at noon")));
    assert_eq!(saved(a.change(JO, &phone, Some("Friday at 9"))), newest);
    assert_eq!(words(&newest), "Friday at noon");
}

/// A signed change with other words than it was signed for, or one ID for two
/// changes, writes nothing.
#[test]
fn a_change_is_taken_only_as_it_was_signed() {
    let a = atlas();
    a.says(JO, 1, "Friday", With::default());
    a.says(JO, 2, "Monday", With::default());
    let edit = a.sign(JO, 1, State::Words(Words::default().of("Saturday")));
    assert!(refused(a.change(JO, &edit, Some("Sunday"))));
    assert!(refused(a.change(JO, &edit, None)));
    saved(a.change(JO, &edit, Some("Saturday")));
    a.op.set(a.op.get() - 1);
    let same_id = a.sign(JO, 2, State::Removed);
    assert!(matches!(
        a.change(JO, &same_id, None),
        Err(Policy(Conflict))
    ));
    let blank = a.sign(JO, 2, State::Words(Words::default().of(" ")));
    assert!(refused(a.change(JO, &blank, Some(" "))));
    assert_eq!(
        (words(&a.now(1)), words(&a.now(2))),
        ("Saturday".into(), "Monday".into())
    );
}

#[test]
fn only_those_who_may_change_a_message() {
    let a = atlas();
    a.says(JO, 1, "Mine", With::default());
    a.says(MINA, 2, "A question", With::default());
    a.replies(JO, 3, 2);
    let edit = || State::Words(Words::default().of("Yours"));
    for n in [MINA, KIM] {
        assert!(denied(a.change(n, &a.sign(n, 1, edit()), Some("Yours"))));
    }
    assert!(denied(a.remove(KIM, 1)));
    let reply = Some(Reference {
        message: [3; 16],
        version: None,
    });
    let answer = State::Answer { seen: None, reply };
    assert!(denied(a.change(JO, &a.sign(JO, 2, answer), None)));

    // Naming oneself as the writer, or sending somebody else's change.
    let Content::Sent { signed, .. } = a.now(1).content else {
        panic!()
    };
    let (m, digest) = Message::verify(&signed).unwrap();
    let lie = Target {
        member: a.member(KIM),
        ..Target::of(&m, digest, None)
    };
    assert!(refused(a.change(
        KIM,
        &a.sign_for(KIM, lie, State::Removed),
        None
    )));
    let jos = a.sign(JO, 1, State::Removed);
    assert!(denied(a.change(KIM, &jos, None)));

    // An admin removes anybody's.
    saved(a.remove(MINA, 1));
    assert_eq!(
        (words(&a.now(1)), words(&a.now(2))),
        (String::new(), "A question".into())
    );
}

#[test]
fn an_answer_is_chosen_only_with_the_words_that_were_on_screen() {
    let a = atlas();
    a.says(MINA, 1, "Which poster?", With::default());
    a.replies(JO, 2, 1);
    a.says(JO, 3, "Something else", With::default());
    let pick = |version| {
        Some(Reference {
            message: [2; 16],
            version,
        })
    };
    let stranger = Some(Reference {
        message: [3; 16],
        version: None,
    });
    assert!(
        refused(a.choose(1, stranger)),
        "it is no reply to the question"
    );

    let green = version(&saved(a.edit(JO, 2, "The green one")));
    assert!(
        changed(a.choose(1, pick(None))).answer.is_none(),
        "Mina saw other words"
    );
    let question = saved(a.choose(1, pick(green)));
    let chosen = |q: &Current| words(q.answer.as_ref().unwrap().reply.as_ref().unwrap());
    assert_eq!(chosen(&question), "The green one");

    // Edited afterwards: the question is newer too, and shows the new words
    // with another version than the chosen one.
    let blue = version(&saved(a.edit(JO, 2, "The blue one")));
    let later = a.now(1);
    assert!(later.clock > question.clock && blue != green);
    assert_eq!(chosen(&later), "The blue one");

    // Taken back, and chosen again from what stood before that: refused.
    let seen = later.answer.map(|answer| id(&answer.change.signed));
    let stale = a.sign(
        MINA,
        1,
        State::Answer {
            seen,
            reply: pick(blue),
        },
    );
    assert!(saved(a.choose(1, None)).answer.unwrap().reply.is_none());
    assert!(changed(a.change(MINA, &stale, None))
        .answer
        .unwrap()
        .reply
        .is_none());
}

#[test]
fn a_removed_answer_takes_its_words_out_of_the_question() {
    let a = atlas();
    a.says(MINA, 1, "Which poster?", With::default());
    a.replies(JO, 2, 1);
    let reply = Some(Reference {
        message: [2; 16],
        version: None,
    });
    let question = saved(a.choose(1, reply));
    saved(a.remove(JO, 2));
    let after = a.now(1);
    assert!(
        after.clock > question.clock,
        "whoever holds the question hears it"
    );
    assert!(after.replies.is_none(), "and it counts one reply less");
    let answer = after.answer.unwrap();
    assert!(matches!(answer.reply.unwrap().content, Content::Removed(_)));
    match a.choose(1, reply).unwrap() {
        Outcome::Gone { message, removed } => assert_eq!((message, removed), ([2; 16], true)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_change_of_a_message_that_is_gone_is_refused() {
    let a = atlas();
    a.says(JO, 1, "Friday", With::default());
    a.says(JO, 2, "Monday", With::default());
    let edit = |id| a.sign(JO, id, State::Words(Words::default().of("Sunday")));
    let (one, two, removal) = (edit(1), edit(2), a.sign(MINA, 1, State::Removed));
    let gone = |r| match r {
        Ok(Outcome::Gone { message, removed }) => (message[0], removed),
        other => panic!("{other:?}"),
    };
    let removed = saved(a.remove(JO, 1));
    assert_eq!(gone(a.change(JO, &one, Some("Sunday"))), (1, true));
    assert_eq!(
        saved(a.change(MINA, &removal, None)),
        removed,
        "already removed is done"
    );

    a.keep_a_day();
    // Expired but not swept yet, and after the sweep.
    assert_eq!(gone(a.change(JO, &two, Some("Sunday"))), (2, false));
    a.says(JO, 3, "Later", With::default());
    assert_eq!(gone(a.change(JO, &two, Some("Sunday"))), (2, false));
    assert!(!a.holds("Sunday"));
}

#[test]
fn many_edits_are_one_message_and_one_unread() {
    let a = atlas();
    a.says(JO, 1, "Draft", With::default());
    for n in 0..12 {
        saved(a.edit(JO, 1, &format!("Draft {n}")));
    }
    assert_eq!(a.list(None, At::Newest, 10), (vec![1], 1, 1));
    assert_eq!(a.unread(MINA, 0), (1, 0));
    assert_eq!(words(&a.now(1)), "Draft 11");
}

#[test]
fn long_words_replace_short_ones_and_back() {
    let a = atlas();
    a.says(JO, 1, "In short", With::default());
    let long = "The whole story. ".repeat(20_000);
    let edit = |seen, text: &str| {
        let words = Words {
            seen,
            ..Words::default()
        };
        a.sign(JO, 1, State::Words(words.of(text)))
    };
    let other = a.upload(JO, "message.txt", &vec![b'x'; long.len()]);
    let signed = edit(None, &long);
    let now = a.now.get();
    let send = |upload| {
        a.person(JO)
            .change(&signed, Some(NewWords::Upload(upload)), now)
    };
    assert!(refused(send(other)), "an upload with other bytes");
    let m = saved(send(a.upload(JO, "message.txt", long.as_bytes())));
    assert!(matches!(m.content, Content::Edited { words: None, .. }));
    let mut read = Vec::new();
    while read.len() < long.len() {
        let at = read.len() as u64;
        read.extend(
            a.person(KIM)
                .body_read(a.general, [1; 16], at, now)
                .unwrap()
                .data,
        );
    }
    assert_eq!(read, long.as_bytes());

    saved(a.change(
        JO,
        &edit(version(&m), "In short again"),
        Some("In short again"),
    ));
    assert!(!a.holds("The whole story"));
    assert!(a.person(KIM).body_read(a.general, [1; 16], 0, now).is_err());
}

#[test]
fn a_page_covers_its_numbers_though_replies_take_some() {
    let a = atlas();
    // Mina 1, Jo 2, Kim's reply 3 to it, Jo 4, Mina's reply 5 also in the
    // channel, Kim 6, a reply 7.
    a.says(MINA, 1, "One", With::default());
    a.says(JO, 2, "Two", With::default());
    a.replies(KIM, 3, 2);
    a.says(JO, 4, "Four", With::default());
    let also = With {
        parent: Some(2),
        also: true,
        ..With::default()
    };
    assert_eq!(a.says(MINA, 5, "Five", also), 5);
    a.says(KIM, 6, "Six", With::default());
    a.replies(JO, 7, 2);

    assert_eq!(a.list(None, At::Newest, 10), (vec![1, 2, 4, 5, 6], 1, 7));
    assert_eq!(a.list(None, At::Newest, 2), (vec![5, 6], 5, 7));
    assert_eq!(a.list(None, At::Before(5), 2), (vec![2, 4], 2, 4));
    assert_eq!(a.list(None, At::Before(2), 2), (vec![1], 1, 1));
    assert_eq!(a.list(None, At::After(2), 2), (vec![4, 5], 3, 5));
    assert_eq!(a.list(None, At::After(5), 2), (vec![6], 6, 7));
    assert_eq!(a.list(None, At::Around([4; 16]), 3), (vec![2, 4, 5], 2, 5));
    assert_eq!(a.list(Some(2), At::Newest, 10), (vec![3, 5, 7], 1, 7));
    assert_eq!(a.list(Some(2), At::Newest, 1), (vec![7], 7, 7));
    // A link to a reply opens the replies it stands in.
    assert_eq!(a.list(None, At::Around([3; 16]), 2), (vec![3, 5], 1, 5));

    // The parent comes with its replies, counted without removed ones.
    saved(a.remove(JO, 7));
    let mut page = a.page(MINA, Some(2), At::Newest, 9);
    let parent = page.parents.remove(0).1.unwrap();
    let replies = parent.replies.unwrap();
    assert_eq!((replies.count, replies.last_seq), (2, 5));
    let writers = [(a.member(MINA), None), (a.member(KIM), None)];
    assert_eq!(replies.writers, writers);
}

#[test]
fn the_newest_page_names_where_replies_wait() {
    let a = atlas();
    for id in 1..=10 {
        a.says(MINA, id, "Who comes?", With::default());
    }
    // Jo answers all of them, the third one last.
    for (n, parent) in [1, 2, 4, 5, 6, 7, 8, 9, 10, 3].into_iter().enumerate() {
        a.replies(JO, 20 + n as u8, parent);
    }
    let waiting = |n: u8| {
        let page = a.page(n, None, At::Newest, 1);
        page.unread.iter().map(|id| id[0]).collect::<Vec<_>>()
    };
    assert_eq!(waiting(MINA), [3, 10, 9, 8, 7, 6, 5, 4]);
    assert_eq!((waiting(JO), waiting(KIM)), (vec![], vec![]));
    // Read under the third, and under the tenth nothing is left to read.
    let mina = a.person(MINA);
    mina.advance_read(a.general, Some([3; 16]), 20).unwrap();
    saved(a.remove(JO, 28));
    assert_eq!(waiting(MINA), [9, 8, 7, 6, 5, 4, 2, 1]);
    // Any other page is without them.
    assert!(a.page(MINA, None, At::After(0), 50).unread.is_empty());
}

#[test]
fn a_reply_needs_a_message_of_the_main_list() {
    let a = atlas();
    a.says(MINA, 1, "One", With::default());
    a.replies(JO, 2, 1);
    let to = |id, parent| {
        let with = With {
            parent: Some(parent),
            ..With::default()
        };
        a.send(JO, &a.draft(JO, id, "And", with))
    };
    assert!(refused(to(3, 2)), "a reply has no replies");
    assert!(refused(to(3, 99)), "nobody wrote that");
    let elsewhere = Message {
        group: a.group,
        channel: a.design,
        id: [50; 16],
        member: a.member(MINA),
        author: key(MINA).public_key(),
        created: 1000,
        text: "Alone".into(),
    };
    a.person(MINA)
        .send(&elsewhere.signed(&key(MINA)).unwrap(), 1000)
        .unwrap();
    assert!(refused(to(3, 50)), "it is in another channel");

    // The parent is part of what a retry repeats.
    let with = |also| With {
        parent: Some(1),
        also,
        ..With::default()
    };
    let draft = a.draft(JO, 4, "Four", with(true));
    let ack = a.send(JO, &draft).unwrap();
    assert_eq!(a.send(JO, &draft).unwrap(), ack);
    for other in [with(false), With::default()] {
        let r = a.send(JO, &a.draft(JO, 4, "Four", other));
        assert!(matches!(r, Err(Policy(Conflict))));
    }

    // One that waited while its parent was removed, or expired, still gets in.
    saved(a.remove(MINA, 1));
    to(5, 1).unwrap();
    a.keep_a_day();
    to(6, 1).unwrap();
    let page = a.page(MINA, Some(1), At::Newest, 9);
    assert_eq!(
        (page.parent, page.parents),
        (Some([1; 16]), vec![([1; 16], None)])
    );
    assert_eq!(ids(&page.messages), [6]);
}

/// People and `@channel` stay with the words that name them, and the records
/// of an edited message still prove who wrote it.
#[test]
fn the_records_of_an_edited_message_hold_without_its_first_words() {
    let a = atlas();
    a.says(MINA, 1, "One", With::default());
    let with = With {
        parent: Some(1),
        people: vec![a.member(KIM)],
        everyone: Some(Everyone::Here),
        file: Some(("plan.txt", b"the plan")),
        ..With::default()
    };
    a.says(JO, 2, "Kim, look", with);
    let m = saved(a.edit(JO, 2, "Look"));
    let Content::Edited { change, .. } = &m.content else {
        panic!()
    };
    let (c, _) = Change::verify(&change.signed).unwrap();
    let message = c.message("Look".into());
    let context = Context::verify(m.context.as_ref().unwrap(), &message, c.target.digest).unwrap();
    assert_eq!(
        (context.parent, context.everyone),
        (Some([1; 16]), Some(Everyone::Here))
    );
    let files = MessageFiles::verify(m.files.as_ref().unwrap(), &message, c.target.digest).unwrap();
    assert_eq!(files.files[0].name, "plan.txt");
    assert_eq!(c.target.member, a.member(JO));
}
