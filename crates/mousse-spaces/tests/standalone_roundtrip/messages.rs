//! Replies, changed messages and the watch that tells of them, from one
//! client to another through a server.
use super::{
    live::{group, WAIT},
    *,
};
use spaces_client::{
    messages::{Outcome, Page, Post, Text},
    Client, LiveEvent, Subscription,
};
use spaces_core::wire::{
    change::{Reference, State, Words},
    messages::{Get, Got, Listing, Place, GET, LIST, WATCH_PART},
};

/// Send a message, or a reply to `parent`. It as it stands on the server.
pub(super) async fn say(
    client: &mut Client<'_>,
    channel: Id,
    text: &str,
    parent: Option<Id>,
) -> Post {
    let draft = client.prepare(channel, text).unwrap();
    let draft = client.in_context(draft, parent, false, vec![], None);
    let draft = draft.unwrap();
    let sent = client.transmit(&draft).await.unwrap();
    sent.acknowledge().await.unwrap();
    client
        .posts(channel, &[draft.id()])
        .await
        .unwrap()
        .1
        .remove(0)
}

pub(super) async fn change(client: &mut Client<'_>, post: &Post, state: State, text: &str) -> Post {
    let id = change_id(post, text);
    let (target, now) = (post.wrote.clone(), now().unwrap());
    let signed = client.sign_change(post.channel, id, now, target, state, text);
    match client.change(&signed.unwrap(), text).await.unwrap().0 {
        Outcome::Saved(post) => *post,
        other => panic!("{other:?}"),
    }
}

/// An ID for the change of a message to a text.
fn change_id(post: &Post, text: &str) -> Id {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest([post.id().as_slice(), text.as_bytes()].concat());
    hash[..16].try_into().unwrap()
}

async fn edit(client: &mut Client<'_>, post: &Post, text: &str) -> Post {
    let seen = post.version();
    let words = Words {
        seen,
        ..Default::default()
    };
    change(client, post, State::Words(words), text).await
}

async fn choose(client: &mut Client<'_>, question: &Post, reply: &Post) -> Post {
    let state = State::Answer {
        seen: question.answer.as_ref().map(|a| a.version),
        reply: Some(Reference {
            message: reply.id(),
            version: reply.version(),
        }),
    };
    change(client, question, state, "").await
}

/// The words of a message, `-` for a removed one.
pub(super) fn words(post: &Post) -> &str {
    match post.said.as_ref().map(|said| &said.text) {
        Ok(Text::Whole(text)) => text,
        Ok(Text::Long { .. }) => "(long)",
        Err(_) => "-",
    }
}

async fn page(client: &mut Client<'_>, ask: List) -> Page {
    client.list(&ask).await.unwrap()
}

async fn next(sub: &mut Subscription) -> LiveEvent {
    timeout(WAIT, sub.next_live()).await.unwrap().unwrap()
}

/// The next messages of a watch, and the place to keep them with.
async fn messages(sub: &mut Subscription) -> (Vec<Post>, Place) {
    match next(sub).await {
        LiveEvent::Messages {
            posts, place, more, ..
        } => {
            assert!(!more);
            (posts, place)
        }
        _ => panic!("expected messages"),
    }
}

async fn moved(sub: &mut Subscription) -> (Option<Id>, u64, Option<u64>, Place) {
    match next(sub).await {
        LiveEvent::Moved(read) => (read.parent, read.seq, read.unread, read.place),
        _ => panic!("expected a read place"),
    }
}

async fn silent(sub: &mut Subscription) -> bool {
    timeout(Duration::from_millis(300), sub.next_live())
        .await
        .is_err()
}

/// Everything Jo's device gets the first time it opens the channel, as bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn words_that_were_changed_or_removed_never_reach_a_device() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, _) = group(root.path(), &mina, &jo).await;
    let mut m = server.endpoint.open(&mina, group).await.unwrap();
    let question = say(&mut m, general, "Which old poster?", None).await;
    let reply = say(&mut m, general, "The old blue one", Some(question.id())).await;
    let gone = say(&mut m, general, "My old number", None).await;
    choose(&mut m, &question, &reply).await;
    edit(&mut m, &question, "Which poster?").await;
    edit(&mut m, &reply, "The green one").await;
    assert_eq!(words(&change(&mut m, &gone, State::Removed, "").await), "-");

    let mut j = server.endpoint.open(&jo, group).await.unwrap();
    let ask = newest(general).encode();
    let listed = j.raw_exchange_for_tests(LIST, ask).await.unwrap();
    let under = List {
        parent: Some(question.id()),
        ..newest(general)
    };
    let under = j.raw_exchange_for_tests(LIST, under.encode());
    let under = under.await.unwrap();
    let ask = Get {
        channel: general,
        messages: vec![question.id(), reply.id(), gone.id()],
    };
    let got = j.raw_exchange_for_tests(GET, ask.encode());
    let got = got.await.unwrap();
    let sent = [
        Listing::decode(listed).unwrap().encode(),
        Listing::decode(under).unwrap().encode(),
        Got::decode(got).unwrap().encode(),
    ]
    .concat();
    let has = |text: &str| sent.windows(text.len()).any(|w| w == text.as_bytes());
    assert!(has("Which poster?") && has("The green one"));
    assert!(!has("old"));

    let page = page(&mut j, newest(general)).await;
    let said: Vec<_> = page.posts.iter().map(words).collect();
    assert_eq!(said, ["Which poster?", "-"]);
    let answer = page.posts[0].answer.as_ref().unwrap();
    assert_eq!(words(answer.reply.as_ref().unwrap()), "The green one");
    server.shutdown().await;
}

/// Jo's device is closed while a message is removed, another is edited twice
/// and the Group gets another name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_goes_on_where_the_device_left_it() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, _) = group(root.path(), &mina, &jo).await;
    let e = &server.endpoint;
    let mut m = e.open(&mina, group).await.unwrap();
    let watch = |from: Option<Place>, revision| {
        let jo = &jo;
        async move {
            let j = e.open(jo, group).await.unwrap();
            let (sub, watched) = j.watch(&[(general, from)], revision).await.unwrap();
            assert!(!watched[0].reset);
            sub
        }
    };
    let mut sub = watch(None, None).await;
    let day = say(&mut m, general, "Friday", None).await;
    assert_eq!(words(&messages(&mut sub).await.0[0]), "Friday");
    let time = say(&mut m, general, "At noon", None).await;
    let (posts, place) = messages(&mut sub).await;
    assert_eq!(posts, std::slice::from_ref(&time));
    let revision = sub.revision();
    drop(sub);

    let gone = change(&mut m, &day, State::Removed, "").await;
    let time = edit(&mut m, &time, "At one").await;
    let time = edit(&mut m, &time, "At two").await;
    let name = Action::Rename("Orbit".into());
    m.command([9; 16], name).await.unwrap();

    let mut sub = watch(Some(place), Some(revision)).await;
    let (mut missed, mut renamed) = (vec![], false);
    while missed.is_empty() || !renamed {
        match next(&mut sub).await {
            LiveEvent::Messages { posts, .. } => missed.extend(posts),
            LiveEvent::Changed { .. } => renamed = true,
            _ => panic!("neither happened"),
        }
    }
    assert_eq!(missed, [gone, time.clone()]);
    // From here on it is live, and nothing comes twice.
    let reply = say(&mut m, general, "Good", Some(time.id())).await;
    let (posts, _) = messages(&mut sub).await;
    let ids: Vec<Id> = posts.iter().map(Post::id).collect();
    assert_eq!(ids, [reply.id(), time.id()]);
    assert_eq!(posts[1].replies.as_ref().unwrap().count, 1);
    assert!(silent(&mut sub).await);
    server.shutdown().await;
}

/// Unread in the main list after a number, and among the replies.
async fn counts(client: &mut Client<'_>, channel: Id, after: u64) -> (u64, u64) {
    let main = client.unread_counts(&[(channel, after)]).await.unwrap();
    let info = client.channel_info(channel).await.unwrap();
    (main[0], info.summary.unread_replies)
}

/// Jo reads on one device. Another one that is open hears of it, one that
/// was closed hears of it as it returns, and Mina never does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_one_device_read_is_read_on_the_others() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, _) = group(root.path(), &mina, &jo).await;
    let e = &server.endpoint;
    let mut m = e.open(&mina, group).await.unwrap();
    let mut j = e.open(&jo, group).await.unwrap();
    let question = say(&mut j, general, "Lunch?", None).await;
    say(&mut m, general, "Yes", Some(question.id())).await;
    say(&mut m, general, "At one", Some(question.id())).await;
    say(&mut m, general, "Good morning", None).await;
    let watch = |key, from| async move {
        let client = e.open(key, group).await.unwrap();
        client.watch(&[(general, from)], None).await.unwrap()
    };
    let (mut open, watched) = watch(&jo, None).await;
    let (mut hers, _) = watch(&mina, None).await;
    assert_eq!(watched[0].read, None);
    assert_eq!(counts(&mut j, general, 0).await, (1, 2));

    let read = j.read_to(general, None, 4).await.unwrap();
    assert_eq!((read.at, read.unread), (4, Some(0)));
    let (parent, seq, unread, place) = moved(&mut open).await;
    assert_eq!((parent, seq, unread), (None, 4, None));
    let id = Some(question.id());
    let read = j.read_to(general, id, 2).await.unwrap();
    assert_eq!((read.at, read.unread), (2, Some(1)));
    let (parent, seq, unread, _) = moved(&mut open).await;
    assert_eq!((parent, seq, unread), (id, 2, Some(1)));
    assert_eq!(counts(&mut j, general, 4).await, (0, 1));

    let (mut back, watched) = watch(&jo, Some(place)).await;
    assert_eq!(watched[0].read, Some(4));
    let (parent, seq, unread, _) = moved(&mut back).await;
    assert_eq!((parent, seq, unread), (id, 2, Some(1)));
    assert!(silent(&mut hers).await && silent(&mut back).await);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn long_words_of_an_edit_are_read_whole() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, _) = group(root.path(), &mina, &jo).await;
    let mut m = server.endpoint.open(&mina, group).await.unwrap();
    let mut j = server.endpoint.open(&jo, group).await.unwrap();
    let long: String = (0..60_000).map(|n| format!("{n} ")).collect();
    let post = say(&mut m, general, "Short", None).await;
    let post = edit(&mut m, &post, &long).await;
    let read = page(&mut j, newest(general)).await.posts.remove(0);
    assert_eq!((words(&read), &read), ("(long)", &post));
    assert_eq!(j.long_words(&read).await.unwrap(), long);
    let post = edit(&mut m, &post, "Short again").await;
    // The long words are gone, also for who had them on screen.
    assert!(j.long_words(&read).await.is_err());
    let mut j = server.endpoint.open(&jo, group).await.unwrap();
    assert_eq!(page(&mut j, newest(general)).await.posts, [post]);
    server.shutdown().await;
}

/// Nothing else happens in the Group that could bring the rest along.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_that_was_away_hears_of_every_place_that_moved() {
    const THREADS: u64 = 101;
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, _) = group(root.path(), &mina, &jo).await;
    let e = &server.endpoint;
    let mut m = e.open(&mina, group).await.unwrap();
    let mut j = e.open(&jo, group).await.unwrap();
    let mut threads = Vec::new();
    for n in 0..THREADS {
        let question = say(&mut j, general, &format!("Poster {n}?"), None).await;
        let reply = say(&mut m, general, "Yes", Some(question.id())).await;
        threads.push((question.id(), reply.seq));
    }
    let phone = e.open(&jo, group).await.unwrap();
    let (phone, watched) = phone.watch(&[(general, None)], None).await.unwrap();
    drop(phone);
    for (question, reply) in &threads {
        j.read_to(general, Some(*question), *reply).await.unwrap();
    }
    let phone = e.open(&jo, group).await.unwrap();
    let from = Some(watched[0].place);
    let (mut phone, _) = phone.watch(&[(general, from)], None).await.unwrap();
    for (question, reply) in threads {
        let (parent, seq, unread, _) = moved(&mut phone).await;
        assert_eq!((parent, seq, unread), (Some(question), reply, Some(0)));
    }
    assert!(silent(&mut phone).await);
    server.shutdown().await;
}

/// More people than one frame holds react to a question and to the answer
/// chosen for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_did_not_fit_with_a_message_is_read_after_it() {
    const PEOPLE: u32 = 16_000;
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, _) = group(root.path(), &mina, &jo).await;
    let mut m = server.endpoint.open(&mina, group).await.unwrap();
    let question = say(&mut m, general, "Which one?", None).await;
    let reply = say(&mut m, general, "The first", Some(question.id())).await;
    for post in [&question, &reply] {
        m.react(general, post.id(), "👀", true).await.unwrap();
    }
    {
        let file = root.path().join("spaces").join(hex::encode(group));
        let mut db = rusqlite::Connection::open(file.join("space.sqlite")).unwrap();
        db.busy_timeout(Duration::from_secs(5)).unwrap();
        let tx = db.transaction().unwrap();
        for n in 0..PEOPLE {
            let mut id = [0xaa; 16];
            id[..4].copy_from_slice(&n.to_be_bytes());
            tx.execute(
                "INSERT INTO members(id,display,role,active) VALUES(?,'P','member',1)",
                [id],
            )
            .unwrap();
            for message in [question.id(), reply.id()] {
                tx.execute(
                    "INSERT INTO reactions VALUES(?,?,'👍',1)",
                    rusqlite::params![message, id],
                )
                .unwrap();
            }
        }
        tx.commit().unwrap();
    }
    let j = server.endpoint.open(&jo, group).await.unwrap();
    let (mut sub, _) = j.watch(&[(general, None)], None).await.unwrap();
    let all = |post: &Post| post.reactions[1].1.len() == PEOPLE as usize;
    let whole = |post: &Post| {
        let answer = post.answer.as_ref().unwrap().reply.as_ref().unwrap();
        post.partial == Default::default()
            && all(post)
            && words(answer) == "The first"
            && all(answer)
    };
    let chosen = choose(&mut m, &question, &reply).await;
    assert!(whole(&chosen));
    // An event says what it left out.
    let told = messages(&mut sub).await.0.remove(0);
    assert!(told.partial.reactions && told.partial.answer);
    assert!(told.reactions.is_empty());
    let mut j = server.endpoint.open(&jo, group).await.unwrap();
    assert!(whole(&j.posts(general, &[told.id()]).await.unwrap().1[0]));
    assert!(whole(&page(&mut j, newest(general)).await.posts[0]));
    server.shutdown().await;
}

/// The Group starts to keep messages for a day only, while a watch is open.
/// One more message gets a day old soon after, and nobody writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_is_told_what_expired() {
    let root = tempfile::tempdir().unwrap();
    let mina = key(3);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let local = store.session(g.group, &mina).unwrap();
    let day = 86_400_000;
    let start = now().unwrap();
    for (id, at) in [(10, start - 3 * day), (11, start - day + 5000)] {
        let message = spaces_core::wire::Message {
            group: g.group,
            channel: g.general,
            id: [id; 16],
            member: g.owner,
            author: mina.public_key(),
            created: at,
            text: "Hello".into(),
        };
        local.send(&message.signed(&mina).unwrap(), at).unwrap();
    }
    drop(store);
    let server = Keys::generate().start(root.path()).await;
    let client = server.endpoint.open(&mina, g.group).await.unwrap();
    let watching = client.watch(&[(g.general, None)], None).await;
    let (mut sub, watched) = watching.unwrap();
    assert_eq!((watched[0].head, watched[0].floor), (2, 0));
    let mut owner = server.endpoint.open(&mina, g.group).await.unwrap();
    owner.group_info().await.unwrap();
    owner
        .command([2; 16], Action::SetRetention(1))
        .await
        .unwrap();
    let place = loop {
        match next(&mut sub).await {
            LiveEvent::Expired {
                floor: 2, place, ..
            } => break place,
            LiveEvent::Expired { floor: 1, .. } | LiveEvent::Changed { .. } => {}
            _ => panic!("nothing else happened"),
        }
    };
    assert!(now().unwrap() > start + 5000);
    let after = say(&mut owner, g.general, "After", None).await;
    let (posts, now) = messages(&mut sub).await;
    assert_eq!(posts, [after]);
    assert!(now.clock > place.clock);
    let page = page(&mut owner, newest(g.general)).await;
    assert_eq!((page.floor, page.posts.len(), page.older), (2, 1, false));
    server.shutdown().await;
}

/// An app from before changes would go on showing words that are gone.
#[tokio::test]
async fn an_older_app_is_told_to_update() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, _, jo_id) = group(root.path(), &mina, &jo).await;
    let mut older = server.endpoint.clone();
    older.declare_features = false;
    let refused = Some(Error::UpdateRequired);
    assert_eq!(older.open(&jo, group).await.err(), refused);
    assert_eq!(older.open_bot(&key(30), group).await.err(), refused);
    // A stranger learns no more from it.
    assert_eq!(older.open(&key(9), group).await.err(), refused);
    let adding = older.add_device(&key(5), group, jo_id).await;
    assert_eq!(adding.err(), refused);
    server.shutdown().await;
}

/// More channels than one frame names.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_watches_thousands_of_channels_at_once() {
    let root = tempfile::tempdir().unwrap();
    let mina = key(3);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let session = store.session(g.group, &mina).unwrap();
    let mut channels = vec![g.general];
    for n in 1..=2 * WATCH_PART as u64 {
        let mut op = [7; 16];
        op[..8].copy_from_slice(&n.to_be_bytes());
        let selection = spaces_core::Selection {
            name: format!("Channel {n}"),
            members: vec![g.owner],
            bots: vec![],
        };
        let made = session.apply(op, n, Command::Create(selection));
        channels.push(made.unwrap().id);
    }
    drop(store);
    let server = Keys::generate().start(root.path()).await;
    let open = || server.endpoint.open(&mina, g.group);
    let ends = [channels[0], channels[2 * WATCH_PART]];

    let from_now: Vec<_> = channels.iter().map(|id| (*id, None)).collect();
    let (sub, watched) = open().await.unwrap().watch(&from_now, None).await.unwrap();
    assert!(watched.iter().map(|w| &w.channel).eq(&channels));
    drop(sub);

    // Away: a message in the first part and one in the last.
    let mut m = open().await.unwrap();
    for channel in ends {
        say(&mut m, channel, "While you were away", None).await;
    }
    let places: Vec<_> = watched.iter().map(|w| (w.channel, Some(w.place))).collect();
    let (mut sub, _) = open().await.unwrap().watch(&places, None).await.unwrap();
    let mut heard = Vec::new();
    for _ in ends {
        heard.push(messages(&mut sub).await.0[0].channel);
    }
    heard.sort_unstable_by_key(|id| *id != ends[0]);
    assert_eq!(heard, ends);
    // And live.
    let last = say(&mut m, ends[1], "And now", None).await;
    assert_eq!(messages(&mut sub).await.0[0].id(), last.id());

    // One channel in two parts would be told twice.
    let mut twice = from_now;
    twice.push((channels[0], None));
    assert!(open().await.unwrap().watch(&twice, None).await.is_err());
    server.shutdown().await;
}
