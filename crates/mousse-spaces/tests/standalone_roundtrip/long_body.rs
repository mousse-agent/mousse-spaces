//! Long message bodies end to end (`parts-v1`, Stage L, #208): a body over
//! 16 KiB goes up as an upload beside its lead-in and body record, a retry
//! after a dropped reply commits once, and readers get the whole body.
use super::*;
use spaces_client::{is_long, LiveEvent};

/// `n` bytes of text with one-, two- and four-byte characters.
fn text(n: usize) -> String {
    let mut s = String::new();
    let mut i = 0;
    while s.len() < n {
        s.push(['a', 'é', '😀', '\n'][i % 4]);
        i += 1;
    }
    s
}

/// Mina's Group with Jo, seeded before the server opens the store.
fn seed(root: &Path) -> (Id, Id) {
    let (mina, jo) = (key(3), key(4));
    let mut store = Service::open(root).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    store
        .session(g.group, &mina)
        .unwrap()
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Jo".into(),
                admin: false,
                key: jo.public_key(),
            },
        )
        .unwrap();
    (g.group, g.general)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_long_body_round_trips_once() {
    let root = tempfile::tempdir().unwrap();
    let (group, general) = seed(root.path());
    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let mina = key(3);
    let mut sub = live::watch(e, &mina, group, general).await;

    let jo = key(4);
    let mut person = e.open(&jo, group).await.unwrap();
    assert!(person.supports_parts());
    let body = text(300_000);
    assert!(is_long(&body));
    let long = person
        .prepare_long([7; 16], now().unwrap(), general, &body, vec![])
        .unwrap();
    // The first attempt commits, but its reply is lost with the connection.
    {
        let _unread = person.transmit_long(&long).await.unwrap();
    }
    drop(person);
    let mut person = e.open(&jo, group).await.unwrap();
    let ack = person
        .transmit_long(&long)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    assert_eq!(ack.seq, 1);

    // Read and live: one message, and the whole body on request.
    let page = person.list(&newest(general)).await.unwrap();
    assert_eq!((page.head, page.posts.len()), (1, 1));
    let post = &page.posts[0];
    assert_eq!(messages::words(post), "(long)");
    assert_eq!(person.long_words(post).await.unwrap(), body);
    let LiveEvent::Messages { posts, .. } = live::next(&mut sub).await.unwrap() else {
        panic!("expected the message");
    };
    assert_eq!(posts, page.posts);
    server.shutdown().await;
}

/// A bot asked in a long message reads all of its words, not only the lead-in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bot_asked_in_a_long_message_reads_it_whole() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let jo_id = store
        .session(g.group, &mina)
        .unwrap()
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Jo".into(),
                admin: false,
                key: jo.public_key(),
            },
        )
        .unwrap()
        .id;
    drop(store);
    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let mut person = e.open(&jo, g.group).await.unwrap();
    let bot_key = key(30);
    let bot = person
        .command(
            [3; 16],
            Action::RegisterBot {
                name: "Helper".into(),
                key: bot_key.public_key(),
                owner: jo_id,
            },
        )
        .await
        .unwrap()
        .unwrap();
    let body = text(60_000);
    let long = person
        .prepare_long([7; 16], now().unwrap(), g.general, &body, vec![bot])
        .unwrap();
    person
        .transmit_long(&long)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();

    let mut runner = e.open_bot(&bot_key, g.group).await.unwrap();
    let rows = runner.mentions(0, None, false).await.unwrap().rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(messages::words(&rows[0].post), "(long)");
    assert_eq!(runner.long_words(&rows[0].post).await.unwrap(), body);
    server.shutdown().await;
}
