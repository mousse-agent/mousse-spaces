//! A bot answers a question once, and only the question as it stands.
use super::*;
use spaces_core::{
    rights::AnswerRight,
    wire::{
        bots::{Ask, Asked, Feed, Place, Reply},
        messages::Question,
        Challenge, Frame, Login, Proof,
    },
};
use std::path::PathBuf;

const NOTES: u8 = 11;

/// Atlas with a second bot of Jo's, Notes. Everybody may ask both.
struct Bots {
    a: Atlas,
    notes: Id,
}
impl std::ops::Deref for Bots {
    type Target = Atlas;
    fn deref(&self) -> &Atlas {
        &self.a
    }
}

fn bots() -> Bots {
    let a = atlas();
    let apply = |n: u8, op: u8, command| {
        let person = a.person(n);
        let revision = person.view().unwrap().revision;
        person.apply([op; 16], revision, command).unwrap().id
    };
    let register = RegisterBot {
        name: "Notes".into(),
        key: key(NOTES).public_key(),
    };
    let notes = apply(JO, 80, register);
    for (op, bot) in [(81, a.build), (82, notes)] {
        let right = AnswerRight {
            everyone: true,
            ..AnswerRight::default()
        };
        apply(MINA, op, SetAnswerRight { bot, right });
    }
    Bots { a, notes }
}

/// What a bot answers: message `to`, with the words of this version.
fn to(to: u8, version: Option<Id>) -> Reply {
    Reply {
        question: [to; 16],
        version,
        ..Reply::default()
    }
}
/// The later message of an answer that began with `first`.
fn after(first: u8, reply: Reply) -> Reply {
    Reply {
        first: Some([first; 16]),
        ..reply
    }
}

impl Bots {
    /// What a bot's own connection does.
    fn as_bot<T>(&self, n: u8, f: impl FnOnce(spaces_store::BotSession<'_>) -> T) -> T {
        let challenge = Challenge {
            client: [1; 32],
            nonce: [2; 32],
            expires: 60_000,
        };
        let (k, group) = (key(n), Some(self.group));
        let frame = Frame {
            kind: Login::Bot.request_kind().into(),
            id: [3; 16],
            group,
            body: Login::Bot.body(&challenge, group, [3; 16], &k),
        };
        let proof = Proof::verify(&frame, challenge, 1).unwrap();
        f(self.store.bot(&proof).unwrap())
    }
    /// What asks bot `n` after a place, other bots too.
    fn feed(&self, n: u8, after: Place) -> Feed {
        self.feed_since(n, after, None)
    }
    fn feed_since(&self, n: u8, after: Place, start: Option<Place>) -> Feed {
        let ask = Ask {
            after,
            limit: 12,
            bots: true,
            start,
        };
        let feed = self.as_bot(n, |bot| bot.feed(&ask, ROOM, self.now.get()));
        feed.unwrap()
    }
    fn asked(&self, n: u8) -> Vec<Asked> {
        self.feed(n, Place::default()).rows
    }
    /// Bot `n` says `id`, naming these bots, in the replies of `parent`.
    fn posts(
        &self,
        n: u8,
        id: u8,
        parent: Option<u8>,
        names: Vec<Id>,
        reply: &Reply,
    ) -> spaces_store::Result<Ack> {
        let k = key(n);
        let raw = Message {
            group: self.group,
            channel: self.general,
            id: [id; 16],
            member: self.member(JO),
            author: k.public_key(),
            created: self.now.get(),
            text: format!("Reply {id}"),
        }
        .signed(&k)
        .unwrap();
        let bot = if n == BUILD { self.build } else { self.notes };
        let meta = Meta::for_message(&raw, names, Some(bot)).unwrap();
        let context = parent.map(|parent| {
            let context = Context::for_message(&raw).unwrap();
            let parent = Some([parent; 16]);
            Context { parent, ..context }.signed_with(&k).unwrap()
        });
        let extra = Extra {
            context: context.as_deref(),
            ..Extra::default()
        };
        let meta = meta.signed_with(&k).unwrap();
        self.as_bot(n, |bot| {
            bot.send(&raw, &meta, extra, reply, None, self.now.get())
        })
    }
    fn answers(&self, n: u8, id: u8, reply: &Reply) -> spaces_store::Result<Ack> {
        self.posts(n, id, None, vec![], reply)
    }
    fn checks(&self, n: u8, reply: &Reply) -> spaces_store::Result<()> {
        let now = self.now.get();
        self.as_bot(n, |bot| bot.check(self.general, reply, None, now))
    }
    /// Mina asks these bots in message `id`.
    fn question(&self, id: u8, mentions: Vec<Id>) {
        let with = With {
            mentions,
            ..With::default()
        };
        self.says(MINA, id, "Which poster?", with);
    }
    /// Mina edits message `id`, whose words then name these bots.
    fn edits(&self, id: u8, text: &str, bots: Vec<Id>) -> Option<Id> {
        let words = Words {
            seen: version(&self.now(id)),
            bots,
            ..Words::default()
        };
        let signed = self.sign(MINA, id, State::Words(words.of(text)));
        version(&saved(self.change(MINA, &signed, Some(text))))
    }
    /// What message `id` says it answers.
    fn label(&self, id: u8) -> Option<(u8, bool)> {
        let q: Question = self.now(id).question?;
        Some((q.message[0], q.changed))
    }
    fn count(&self) -> u64 {
        self.page(MINA, None, At::Newest, 1).head
    }
}

fn is_changed<T>(r: spaces_store::Result<T>) -> bool {
    matches!(r, Err(Error::QuestionChanged))
}
fn is_removed<T>(r: spaces_store::Result<T>) -> bool {
    matches!(r, Err(Error::QuestionRemoved))
}

/// The bot had everything ready when Mina changed her question. Whoever it
/// asked in turn is bound to her words too.
#[test]
fn a_question_edited_before_the_reply_arrives_is_answered_anew() {
    let a = bots();
    a.question(1, vec![a.build]);
    let first = a.asked(BUILD).remove(0);
    assert_eq!(version(&first.question), None);
    let new = a.edits(1, "Which poster, and how many?", vec![a.build]);
    assert!(is_changed(a.checks(BUILD, &to(1, None))));
    assert!(is_changed(a.answers(BUILD, 2, &to(1, None))));
    assert_eq!(a.count(), 1, "nothing was written");

    // It is still there under the same cursor, with the words to read.
    let again = a.asked(BUILD).remove(0);
    assert_eq!((again.cursor, again.answered), (first.cursor, false));
    assert_eq!(words(&again.question), "Which poster, and how many?");
    a.posts(BUILD, 2, None, vec![a.notes], &to(1, new)).unwrap();
    assert_eq!(a.label(2), Some((1, false)));

    // Notes was asked by Build, and Mina edits once more.
    let asked = a.asked(NOTES).remove(0);
    assert_eq!((asked.question.id, asked.root), ([2; 16], Some([1; 16])));
    let newest = a.edits(1, "Which one?", vec![a.build]);
    assert!(is_changed(a.checks(NOTES, &to(2, new))));
    assert!(is_changed(a.answers(NOTES, 3, &to(2, new))));
    a.answers(NOTES, 3, &to(2, newest)).unwrap();
    assert_eq!(a.label(3), Some((2, false)));
    // Build's answer was to other words. It says so, and doesn't start again.
    assert_eq!(a.label(2), Some((1, true)));
    assert!(a.asked(BUILD)[0].answered);
}

#[test]
fn an_act_that_passed_its_check_is_answered_to_the_words_it_was_for() {
    let a = bots();
    a.question(1, vec![a.build]);
    a.checks(BUILD, &to(1, None)).unwrap();
    let new = a.edits(1, "Print none", vec![]);
    // No second act on the old words, but the one that was done is told.
    assert!(is_changed(a.checks(BUILD, &to(1, None))));
    a.answers(BUILD, 2, &to(1, None)).unwrap();
    assert_eq!(a.label(2), Some((1, true)));

    // What passed for one version is nothing for another.
    a.question(3, vec![a.build]);
    let first = a.edits(3, "Print two", vec![a.build]);
    a.checks(BUILD, &to(3, first)).unwrap();
    a.edits(3, "Print three", vec![a.build]);
    assert!(is_changed(a.answers(BUILD, 4, &to(3, None))));
    assert!(is_changed(a.answers(BUILD, 4, &to(3, new))));
    a.answers(BUILD, 4, &to(3, first)).unwrap();
}

/// Build must not print a poster and then be kept from saying so.
#[test]
fn a_check_refuses_whatever_would_refuse_the_reply_after_it() {
    let a = bots();
    a.question(1, vec![a.build]);
    let admins_only = |on| {
        let mina = a.person(MINA);
        let revision = mina.view().unwrap().revision;
        let command = SetPosting {
            channel: a.general,
            admins_only: on,
        };
        mina.apply([83 + u8::from(on); 16], revision, command)
            .unwrap();
    };
    admins_only(true);
    let denied = |r| matches!(r, Err(Error::Policy(Denied)));
    assert!(denied(a.checks(BUILD, &to(1, None))));
    assert!(denied(a.answers(BUILD, 2, &to(1, None)).map(drop)));
    admins_only(false);
    a.checks(BUILD, &to(1, None)).unwrap();
    a.answers(BUILD, 2, &to(1, None)).unwrap();

    // It answered. Only more of that answer is still to come.
    let again = a.checks(BUILD, &to(1, None));
    assert!(matches!(again, Err(Error::QuestionAnswered)));
    assert!(refused(a.checks(BUILD, &after(3, to(1, None)))));
    a.checks(BUILD, &after(2, to(1, None))).unwrap();
    // More of it may be said about the words from before, but not done.
    a.edits(1, "Print none", vec![a.build]);
    assert!(is_changed(a.checks(BUILD, &after(2, to(1, None)))));
    a.answers(BUILD, 3, &after(2, to(1, None))).unwrap();
}

#[test]
fn an_answer_whose_receipt_was_lost_is_the_only_one() {
    let a = bots();
    a.question(1, vec![a.build]);
    let ack = a.answers(BUILD, 2, &to(1, None)).unwrap();
    let new = a.edits(1, "Which poster, and how many?", vec![a.build]);
    // Sent again, it is the same answer, whatever the question says now.
    assert_eq!(a.answers(BUILD, 2, &to(1, None)).unwrap(), ack);
    saved(a.remove(MINA, 1));
    assert_eq!(a.answers(BUILD, 2, &to(1, None)).unwrap(), ack);
    assert_eq!(a.count(), 2);

    // A bot that forgot it answered learns it, and says nothing twice.
    a.question(3, vec![a.build]);
    a.answers(BUILD, 4, &to(3, None)).unwrap();
    assert!(a.asked(BUILD)[0].answered);
    let new = a.edits(3, "Another one", vec![a.build]).or(new);
    let twice = a.answers(BUILD, 5, &to(3, new));
    assert!(matches!(twice, Err(Error::QuestionAnswered)));
}

#[test]
fn the_messages_of_one_answer_stay_together() {
    let a = bots();
    a.question(1, vec![a.build]);
    a.answers(BUILD, 2, &to(1, None)).unwrap();
    let before = a.now(2).clock;
    a.edits(1, "Which poster, and how many?", vec![a.build]);
    assert!(
        a.now(2).clock > before,
        "a device that has it hears of the label"
    );
    a.answers(BUILD, 3, &after(2, to(1, None))).unwrap();
    assert_eq!((a.label(2), a.label(3)), (Some((1, true)), Some((1, true))));
    // Only after the first, and not once the question is gone.
    assert!(refused(a.answers(BUILD, 4, &after(3, to(1, None)))));
    saved(a.remove(MINA, 1));
    assert!(is_removed(a.answers(BUILD, 4, &after(2, to(1, None)))));
    assert!(a.asked(BUILD).is_empty());
}

#[test]
fn a_bot_asked_in_a_reply_that_was_removed_runs_no_second_time() {
    let a = bots();
    a.question(1, vec![a.build]);
    let answer = to(1, None);
    a.posts(BUILD, 2, None, vec![a.notes], &answer).unwrap();
    assert_eq!(a.asked(NOTES).len(), 1);
    saved(a.remove(MINA, 2));
    // It stops, and what Build says next doesn't start it again.
    assert!(is_removed(a.checks(NOTES, &to(2, None))));
    assert!(is_removed(a.answers(NOTES, 4, &to(2, None))));
    let more = after(2, answer);
    a.posts(BUILD, 3, None, vec![a.notes], &more).unwrap();
    assert!(a.asked(NOTES).is_empty());
    assert!(denied(a.answers(NOTES, 4, &to(3, None))));

    // It stops too when the person removes what they asked Build.
    a.question(5, vec![a.build]);
    a.posts(BUILD, 6, None, vec![a.notes], &to(5, None))
        .unwrap();
    assert_eq!(a.asked(NOTES).len(), 1);
    saved(a.remove(MINA, 5));
    assert!(a.asked(NOTES).is_empty());
    assert!(is_removed(a.checks(NOTES, &to(6, None))));
}

#[test]
fn an_edit_starts_no_bot_and_takes_one_out_for_good() {
    let a = bots();
    a.question(1, vec![]);
    let new = a.edits(1, "@Build which poster?", vec![a.build]);
    assert!(a.asked(BUILD).is_empty());
    assert!(denied(a.answers(BUILD, 2, &to(1, new))));

    let with = With {
        mentions: vec![a.build],
        file: Some(("poster.txt", b"blue")),
        ..With::default()
    };
    a.says(MINA, 3, "@Build which poster?", with);
    let read = || {
        let now = a.now.get();
        a.as_bot(BUILD, |bot| bot.file_read(a.general, [3; 16], 0, 0, now))
    };
    assert_eq!(read().unwrap().data, b"blue");
    a.edits(3, "Which poster?", vec![]);
    let again = a.edits(3, "@Build which poster?", vec![a.build]);
    assert!(a.asked(BUILD).is_empty() && denied(read()));
    assert!(is_changed(a.answers(BUILD, 4, &to(3, again))));
}

#[test]
fn a_bot_answers_where_it_was_asked() {
    let a = bots();
    a.says(JO, 1, "The posters are here", With::default());
    let with = With {
        parent: Some(1),
        mentions: vec![a.build],
        ..With::default()
    };
    a.says(MINA, 2, "@Build which one?", with);
    assert_eq!(a.asked(BUILD)[0].question.parent, Some([1; 16]));
    for elsewhere in [None, Some(2)] {
        let posted = a.posts(BUILD, 3, elsewhere, vec![], &to(2, None));
        assert!(refused(posted));
    }
    a.posts(BUILD, 3, Some(1), vec![], &to(2, None)).unwrap();
    assert_eq!(a.list(Some(1), At::Newest, 10).0, [2, 3]);
}

/// Mina chooses what the bot said in the main list.
#[test]
fn a_bots_answer_can_be_chosen_and_leaves_the_question_when_it_is_removed() {
    let a = bots();
    a.question(1, vec![a.build]);
    a.question(2, vec![a.build]);
    a.answers(BUILD, 3, &to(1, None)).unwrap();
    let pick = || {
        Some(Reference {
            message: [3; 16],
            version: None,
        })
    };
    assert!(refused(a.choose(2, pick())), "it answers another question");
    saved(a.choose(1, pick()));
    let chosen = || *a.now(1).answer.unwrap().reply.unwrap();
    assert_eq!(chosen().question.map(|q| q.changed), Some(false));
    a.edits(1, "Which one?", vec![a.build]);
    assert_eq!(chosen().question.map(|q| q.changed), Some(true));

    let before = a.now(1).clock;
    saved(a.remove(JO, 3));
    assert!(matches!(chosen().content, Content::Removed(_)));
    assert!(a.now(1).clock > before && a.label(3).is_none());
}

#[test]
fn an_expired_question_is_answered_no_more() {
    let a = bots();
    a.question(1, vec![a.build]);
    a.keep_a_day();
    // Expired but not swept yet, and after the sweep.
    assert!(a.asked(BUILD).is_empty());
    assert!(is_removed(a.answers(BUILD, 2, &to(1, None))));
    a.says(JO, 3, "Later", With::default());
    assert!(is_removed(a.answers(BUILD, 2, &to(1, None))));
}

/// A server goes on from a copy of its file, and the bot comes back with the
/// place it has. In between the server was started many times, with a question
/// in each run, more than a place names.
#[test]
fn a_bot_goes_on_from_the_last_question_that_a_copy_has() {
    const RUNS: u8 = 60;
    let mut b = bots();
    let copies = tempfile::tempdir().unwrap();
    let copy = |id: u8| copies.path().join(id.to_string());
    let restart = |b: Bots, meanwhile: &dyn Fn(PathBuf)| Bots {
        a: b.a.restart(meanwhile),
        ..b
    };
    for id in 1..=RUNS {
        b = restart(b, &|file| {
            std::fs::copy(file, copy(id)).unwrap();
        });
        b.question(id, vec![b.build]);
    }
    let place = b.feed(BUILD, Place::default()).head;
    assert_eq!(place.cursor, RUNS.into());
    assert!(place.runs.len() < RUNS.into());
    b = restart(b, &|_| ());
    let on = b.feed(BUILD, place.clone());
    assert_eq!((on.rows.len(), on.reset), (0, false), "a start alone");

    // The copy ends right before this question, and has these that the bot
    // had: none, or since the last run that is named and both know.
    for (id, had) in [(RUNS, 0), (RUNS - 1, 0), (45, 0), (40, 11), (28, 27)] {
        b = restart(b, &|file| {
            let new = file.with_extension("new");
            std::fs::copy(copy(id), &new).unwrap();
            std::fs::rename(new, file).unwrap();
        });
        assert!(b.feed(BUILD, place.clone()).reset);
        b.question(100, vec![b.build]);
        let (mut at, mut told) = (place.clone(), Vec::new());
        loop {
            let feed = b.feed(BUILD, at);
            let Some(last) = feed.rows.last() else {
                break;
            };
            at = Place {
                cursor: last.cursor,
                runs: feed.head.runs,
            };
            told.extend(feed.rows.iter().map(|r| r.question.id[0]));
        }
        assert_eq!((told.pop(), told.len()), (Some(100), had), "{id}");
    }
}

/// Two copies are put back one after the other, and the bot answered other
/// questions under the same numbers in between. The run that both copies and
/// its start know went further in the second than in the first.
#[test]
fn a_bot_misses_no_question_when_a_second_copy_is_put_back() {
    let b = bots();
    let copies = tempfile::tempdir().unwrap();
    let copy = |b: &Bots, name: &str| {
        let to = copies.path().join(name);
        let db = rusqlite::Connection::open(b.file()).unwrap();
        db.execute("VACUUM INTO ?", [to.to_str()]).unwrap();
        to
    };
    let put_back = |b: Bots, copy: &PathBuf| Bots {
        a: b.a.restart(|file| {
            let new = file.with_extension("new");
            std::fs::copy(copy, &new).unwrap();
            std::fs::rename(new, file).unwrap();
        }),
        ..b
    };
    let asked = |feed: Feed| -> Vec<u8> { feed.rows.iter().map(|r| r.question.id[0]).collect() };
    b.question(1, vec![b.build]);
    let start = b.feed(BUILD, Place::default()).head;
    b.question(2, vec![b.build]);
    let early = copy(&b, "early");
    b.question(3, vec![b.build]);
    b.question(4, vec![b.build]);
    let late = copy(&b, "late");

    let b = put_back(b, &early);
    b.question(5, vec![b.build]);
    b.question(6, vec![b.build]);
    let feed = b.feed(BUILD, start.clone());
    let place = feed.head.clone();
    assert_eq!(asked(feed), [2, 5, 6]);
    let b = put_back(b, &late);
    let feed = b.feed_since(BUILD, place, Some(start.clone()));
    assert!(feed.reset);
    assert_eq!(asked(feed), [3, 4]);
    // It asks from further back than it began.
    let feed = b.feed_since(BUILD, Place::default(), Some(start));
    assert_eq!((feed.reset, asked(feed)), (false, vec![2, 3, 4]));
}
