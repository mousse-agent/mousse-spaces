//! One stream for catching up and live, pages that say what they cover, and
//! what is unread.
use super::*;
use spaces_core::{
    wire::messages::{Changes, Place, Watched},
    Error::Limit,
};
use spaces_store::News;
use std::path::PathBuf;

impl Atlas {
    fn watch(&self, n: u8, place: Option<Place>) -> Watched {
        let session = self.person(n);
        let since = (self.general, place).into();
        session.watch(&since, self.now.get()).unwrap()
    }
    fn news(&self, n: u8, from: Place, room: usize) -> Option<News> {
        let session = self.person(n);
        session
            .news(self.general, from, room, self.now.get())
            .unwrap()
    }
    fn changes(&self, n: u8, from: Place, room: usize) -> Changes {
        self.news(n, from, room).unwrap().changes.unwrap()
    }
    /// Person `n` reads a list up to a number. What is unread there then.
    fn reads(&self, n: u8, parent: Option<u8>, seq: u64) -> Option<u64> {
        let parent = parent.map(|id| [id; 16]);
        let place = self.person(n).advance_read(self.general, parent, seq);
        place.unwrap().unread
    }
    /// Unread replies to a message, as its reader `n` sees it.
    fn unread_under(&self, n: u8, id: u8) -> Option<u64> {
        let (ids, now) = ([[id; 16]], self.now.get());
        let got = self.person(n).messages(self.general, &ids, ROOM, now);
        got.unwrap().messages[0].replies.as_ref().unwrap().unread
    }
    pub(super) fn file(&self) -> PathBuf {
        let spaces = self.root.path().join("spaces");
        spaces.join(hex::encode(self.group)).join("space.sqlite")
    }
    /// Stop the server, do something with the Group's file, start it again.
    pub(super) fn restart(mut self, meanwhile: impl FnOnce(PathBuf)) -> Self {
        let elsewhere = tempfile::tempdir().unwrap();
        drop(std::mem::replace(
            &mut self.store,
            Service::open(elsewhere.path()).unwrap(),
        ));
        meanwhile(self.file());
        self.store = Service::open(self.root.path()).unwrap();
        self
    }
}

/// The chosen reply, as its question shows it.
fn shown(question: &Current) -> &Current {
    question.answer.as_ref().unwrap().reply.as_ref().unwrap()
}

/// The device was away for a removal, and an edit comes as it returns. It is
/// closed between the two.
#[test]
fn a_missed_removal_and_a_newer_edit_both_arrive() {
    let a = atlas();
    a.says(JO, 1, "Friday", With::default());
    a.says(JO, 2, "At noon", With::default());
    let place = a.watch(MINA, None).place;
    assert_eq!(a.news(MINA, place, ROOM).unwrap().changes, None);

    saved(a.remove(JO, 1));
    saved(a.edit(JO, 2, "At one"));
    saved(a.edit(JO, 2, "At two"));
    // One message fits an event: the older change comes first.
    let first = a.changes(MINA, a.watch(MINA, Some(place)).place, 600);
    assert_eq!((ids(&first.messages), first.more), (vec![1], true));
    assert!(matches!(first.messages[0].content, Content::Removed(_)));
    let then = a.changes(MINA, a.watch(MINA, Some(first.place)).place, 600);
    assert_eq!((ids(&then.messages), then.more), (vec![2], false));
    assert_eq!(words(&then.messages[0]), "At two");
    assert_eq!(a.news(MINA, then.place, ROOM).unwrap().changes, None);
}

#[test]
fn whatever_changes_on_a_message_comes_with_the_message_it_shows_on() {
    let a = atlas();
    a.says(MINA, 1, "Which poster?", With::default());
    let mut place = a.watch(KIM, None).place;
    let mut next = |what: &str| {
        let changes = a.changes(KIM, place, ROOM);
        assert!(!changes.more);
        place = changes.place;
        let clocks: Vec<_> = changes.messages.iter().map(|m| m.clock).collect();
        assert!(clocks.is_sorted(), "{what}");
        changes.messages
    };
    a.replies(JO, 2, 1);
    let m = next("a reply");
    assert_eq!(ids(&m), [2, 1]);
    assert_eq!(m[1].replies.as_ref().unwrap().count, 1);
    let reply = Reference {
        message: [2; 16],
        version: None,
    };
    saved(a.choose(1, Some(reply)));
    assert_eq!(ids(&next("a choice")), [1]);
    a.person(KIM)
        .react(a.general, [2; 16], "👀", true, 1000)
        .unwrap();
    let m = next("a reaction to the chosen reply");
    assert_eq!(ids(&m), [2, 1]);
    assert_eq!(m[0].reactions[0].0, "👀");
    assert_eq!(shown(&m[1]).reactions, m[0].reactions);
    saved(a.edit(JO, 2, "The blue one"));
    let m = next("the chosen reply has other words");
    assert_eq!(ids(&m), [2, 1]);
    assert_eq!(words(shown(&m[1])), "The blue one");
    let mina = a.person(MINA);
    let revision = mina.view().unwrap().revision;
    let gone = mina.apply([91; 16], revision, RemoveMember(a.member(KIM)));
    gone.unwrap();
    let (mina, now) = (MINA, a.now.get());
    let m = a.person(mina).news(a.general, place, ROOM, now);
    let m = m.unwrap().unwrap().changes.unwrap().messages;
    assert_eq!(ids(&m), [2, 1], "who reacted has left");
    assert!(shown(&m[1]).reactions.is_empty());
}

/// The server goes back to a copy and then on past the same numbers, with
/// other changes. The copy was made while it ran, and it was started again
/// since. Who is ahead of the copy starts over, who isn't goes on.
#[test]
fn a_server_restored_from_a_copy_is_noticed() {
    let a = atlas();
    a.says(MINA, 1, "One", With::default());
    let early = a.watch(JO, None).place;
    let copy = tempfile::tempdir().unwrap();
    let copied = copy.path().join("space.sqlite");
    rusqlite::Connection::open(a.file())
        .and_then(|db| db.execute("VACUUM INTO ?", [copied.to_str()]))
        .unwrap();
    a.reads(JO, None, 1);
    let read = a.watch(JO, None).place;
    a.says(MINA, 2, "Two", With::default());
    let same_run = a.watch(JO, None).place;
    let a = a.restart(|_| ());
    // A start of the server alone loses nobody their place.
    assert!(!a.watch(JO, Some(same_run)).reset);
    saved(a.remove(MINA, 1));
    let next_run = a.watch(JO, None).place;
    assert_ne!(next_run.run, same_run.run);

    let a = a.restart(|file| {
        let new = file.with_extension("new");
        std::fs::copy(&copied, &new).unwrap();
        std::fs::rename(new, file).unwrap();
    });
    for ahead in [same_run, next_run] {
        assert!(a.watch(JO, Some(ahead)).reset);
    }
    let on = a.watch(JO, Some(read));
    a.says(MINA, 3, "Three", With::default());
    a.says(MINA, 4, "Four", With::default());
    for ahead in [same_run, next_run] {
        let now = a.watch(JO, Some(ahead));
        assert!(now.reset && now.place.clock >= ahead.clock);
        assert_eq!(a.news(JO, ahead, ROOM), None);
    }
    assert_eq!(ids(&a.changes(JO, early, ROOM).messages), [3, 4]);
    // The copy doesn't have what Jo read since. It is told as Jo goes on.
    assert!(!on.reset);
    a.reads(JO, None, 3);
    assert_eq!(a.news(JO, on.place, ROOM).unwrap().reads[0].seq, 3);
}

/// The first page a device sees is of a long discussion under one message,
/// and the server's reply holds only some of it.
#[test]
fn a_page_that_is_cut_says_what_it_covers() {
    let a = atlas();
    a.says(MINA, 1, "Which poster?", With::default());
    for id in 2..=9 {
        a.replies(JO, id, 1);
    }
    let page = |at, room| {
        let ask = List {
            channel: a.general,
            parent: Some([1; 16]),
            at,
            limit: 50,
        };
        a.person(KIM).listing(&ask, room, 1000).unwrap()
    };
    let whole = page(At::Newest, ROOM);
    assert_eq!((whole.from, whole.to, whole.older), (1, 9, false));
    // The message they answer, and three replies.
    let size = |m: &Current| m.size();
    let room = 32 + size(whole.parents[0].1.as_ref().unwrap()) + 3 * size(&whole.messages[0]);
    let cut = page(At::Newest, room);
    assert_eq!(ids(&cut.messages), [7, 8, 9]);
    assert_eq!(
        (cut.from, cut.to, cut.older, cut.newer),
        (7, 9, true, false)
    );
    assert_eq!(cut.parents, whole.parents);
    let next = page(At::Before(cut.from), room);
    assert_eq!((ids(&next.messages), next.to), (vec![4, 5, 6], 6));
    let down = page(At::After(3), room);
    assert_eq!(ids(&down.messages), [4, 5, 6]);
    assert_eq!((down.from, down.to, down.newer), (4, 6, true));
    let around = page(At::Around([5; 16]), room);
    assert!(ids(&around.messages).contains(&5) && around.older && around.newer);
    // However little fits, one message comes, and it names what is missing.
    a.person(KIM)
        .react(a.general, [9; 16], "👀", true, 1000)
        .unwrap();
    let one = page(At::Newest, 1);
    assert_eq!((ids(&one.messages), one.from), (vec![9], 9));
    assert!(one.messages[0].partial.reactions && one.parents.is_empty());
}

/// In the main list, what an "also in the channel" reply answers comes along.
#[test]
fn a_page_brings_what_its_replies_answer() {
    let a = atlas();
    a.says(MINA, 1, "Which poster?", With::default());
    a.says(JO, 2, "Lunch?", With::default());
    let also = |parent| With {
        parent: Some(parent),
        also: true,
        ..With::default()
    };
    a.says(JO, 3, "The blue one", also(1));
    a.says(KIM, 4, "Yes", also(2));
    a.says(KIM, 5, "Or the green one", also(1));
    let page = a.page(MINA, None, At::Newest, 4);
    assert_eq!(ids(&page.messages), [2, 3, 4, 5]);
    let parents: Vec<_> = page.parents.iter().map(|(id, _)| id[0]).collect();
    assert_eq!(parents, [1], "once, and not what is on the page itself");
}

/// Mina's message 8, Jo's reply 9, Jo's message 10.
#[test]
fn reading_the_channel_leaves_a_reply_unread() {
    let a = atlas();
    for id in 1..=8 {
        a.says(MINA, id, "Mina's", With::default());
    }
    a.replies(JO, 9, 8);
    a.says(JO, 10, "Jo's", With::default());
    assert_eq!(a.unread(MINA, 8), (1, 1));
    assert_eq!(a.reads(MINA, None, 10), Some(0));
    assert_eq!(a.unread(MINA, 10), (0, 1));
    assert_eq!(a.unread_under(MINA, 8), Some(1));
    assert_eq!(a.page(MINA, Some(8), At::Newest, 9).messages.len(), 1);

    // On another device: both places, and then the reply is read there.
    let place = a.watch(MINA, None).place;
    assert_eq!(a.reads(MINA, Some(8), 9), Some(0));
    assert_eq!(a.unread(MINA, 10), (0, 0));
    let read = a.news(MINA, place, ROOM).unwrap().reads.remove(0);
    assert_eq!((read.parent, read.seq), (Some([8; 16]), 9));
    assert_eq!(read.unread, Some(0));
    assert_eq!(a.news(MINA, read.place, ROOM).unwrap().reads, []);
    // It never moves back, nor past the newest reply.
    assert_eq!(a.reads(MINA, Some(8), 1), Some(0));
    assert_eq!(a.reads(MINA, Some(8), 99), Some(0));
    assert_eq!(a.page(MINA, Some(8), At::Newest, 9).read, Some(9));
}

#[test]
fn replies_count_for_who_wrote_there_or_was_named() {
    let a = atlas();
    a.says(MINA, 1, "Which poster?", With::default());
    a.replies(JO, 2, 1);
    a.replies(MINA, 3, 1);
    assert_eq!(
        (a.unread_under(MINA, 1), a.unread_under(JO, 1)),
        (Some(1), Some(1))
    );
    assert_eq!((a.unread_under(KIM, 1), a.unread(KIM, 1).1), (None, 0));
    // Kim is named, and what was said before doesn't count for them.
    let kim = With {
        parent: Some(1),
        people: vec![a.member(KIM)],
        ..With::default()
    };
    a.says(JO, 4, "Kim?", kim);
    a.replies(JO, 5, 1);
    assert_eq!((a.unread_under(KIM, 1), a.unread(KIM, 1).1), (Some(2), 2));
    // A removed one doesn't count, an edited one still once.
    saved(a.remove(JO, 5));
    saved(a.edit(JO, 4, "Kim, you know"));
    assert_eq!(a.unread_under(KIM, 1), Some(1));
}

#[test]
fn a_reply_in_both_lists_is_unread_once() {
    let a = atlas();
    a.says(MINA, 1, "Which poster?", With::default());
    let also = || With {
        parent: Some(1),
        also: true,
        ..With::default()
    };
    a.says(JO, 2, "The blue one", also());
    assert_eq!(a.unread(MINA, 1), (1, 0));
    assert_eq!(a.unread_under(MINA, 1), Some(0));
    a.reads(MINA, Some(1), 2);
    assert_eq!(a.unread(MINA, 1), (0, 0), "read under its message");
    a.says(JO, 3, "Or the green one", also());
    assert_eq!(a.unread(MINA, 1), (1, 0));
    assert_eq!(a.reads(MINA, None, 3), Some(0), "read in the channel");
}

/// Kim was never in the replies. Being named in one says nothing about those
/// before it.
#[test]
fn a_mention_reads_nothing_for_who_is_named() {
    let a = atlas();
    a.says(MINA, 1, "Which poster?", With::default());
    a.reads(KIM, None, 1);
    let reply = |also, people| With {
        parent: Some(1),
        also,
        people,
        ..With::default()
    };
    a.says(JO, 2, "The blue one", reply(true, vec![]));
    a.replies(JO, 3, 1);
    a.says(JO, 4, "Kim?", reply(false, vec![a.member(KIM)]));
    assert_eq!(a.unread(KIM, 1), (1, 1));
    assert_eq!(a.page(KIM, Some(1), At::Newest, 9).read, None);
    a.reads(KIM, Some(1), 4);
    assert_eq!(a.unread(KIM, 1), (0, 0));
    a.replies(JO, 5, 1);
    assert_eq!(a.unread(KIM, 1), (0, 1));
}

#[test]
fn places_in_replies_go_with_the_last_of_them() {
    let a = atlas();
    a.says(MINA, 1, "Which poster?", With::default());
    a.replies(JO, 2, 1);
    let place = a.watch(MINA, None).place;
    a.now.set(5 * DAY / 2);
    a.replies(JO, 3, 1);
    a.keep_a_day();
    let db = rusqlite::Connection::open(a.file()).unwrap();
    let places = || -> i64 {
        db.query_row("SELECT count(*) FROM read_places", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(places(), 2, "Mina who asked, and Jo who replied");
    assert_eq!(a.news(MINA, place, ROOM).unwrap().floor, 2);
    a.now.set(6 * DAY);
    a.says(JO, 4, "Printed", With::default());
    assert_eq!(places(), 0);
}

/// Every message that is taken can be read again.
#[test]
fn a_message_that_no_reply_could_hold_is_refused() {
    let a = atlas();
    a.says(JO, 1, "Friday", With::default());
    let text = "x".repeat(16_000);
    let words = Words {
        people: (0..15_000u16)
            .map(|n| {
                let mut id = [0; 16];
                id[..2].copy_from_slice(&n.to_be_bytes());
                id
            })
            .collect(),
        ..Words::default()
    };
    let signed = a.sign(JO, 1, State::Words(words.of(&text)));
    let refused = a.change(JO, &signed, Some(&text));
    assert!(matches!(refused, Err(Policy(Limit))));
    assert_eq!(super::words(&a.now(1)), "Friday");
}
