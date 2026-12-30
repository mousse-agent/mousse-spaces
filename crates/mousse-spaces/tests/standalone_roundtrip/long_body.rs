//! Long message bodies end to end (`parts-v1`, Stage L, #208): a body over
//! 16 KiB goes up as an upload beside its lead-in and body record, a retry
//! after a dropped reply commits once, new readers get the whole body, and an
//! older reader gets the bounded lead-in.
use super::*;
use spaces_client::{is_long, Event};
use spaces_core::wire::{body::CONTINUATION, MESSAGE};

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
async fn a_long_body_round_trips_once_and_old_readers_get_the_lead_in() {
    let root = tempfile::tempdir().unwrap();
    let (group, general) = seed(root.path());
    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let mina = key(3);
    let (sub, _) = e
        .open(&mina, group)
        .await
        .unwrap()
        .subscribe(&[(general, 0)])
        .await
        .unwrap();
    let mut sub = sub;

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

    // History: one message, its lead-in, and the whole body on request.
    let page = person.history(general, None).await.unwrap();
    assert_eq!((page.head, page.rows.len()), (1, 1));
    let row = &page.rows[0];
    assert!(row.message.text.len() <= MESSAGE && row.message.text.ends_with(CONTINUATION));
    assert!(row.body.is_some());
    assert_eq!(person.long_text(row).await.unwrap(), body);

    // Live: the event carries the body record.
    loop {
        match timeout(Duration::from_secs(10), sub.next())
            .await
            .unwrap()
            .unwrap()
        {
            Event::Message { seq, body: b, .. } => {
                assert_eq!(seq, 1);
                assert!(b.is_some());
                break;
            }
            Event::Changed { .. } | Event::Read { .. } => {}
        }
    }

    // An older reader: the bounded lead-in, no record, no way to the body.
    let mut old_endpoint = e.clone();
    old_endpoint.declare_features = false;
    let mut old = old_endpoint.open(&mina, group).await.unwrap();
    assert!(!old.supports_parts());
    let page = old.history(general, None).await.unwrap();
    let row = &page.rows[0];
    assert!(row.body.is_none());
    assert!(row.message.text.len() <= MESSAGE && row.message.text.ends_with(CONTINUATION));
    let prefix = &row.message.text[..row.message.text.len() - CONTINUATION.len()];
    assert!(body.starts_with(prefix));

    // An older connection never sends a long body: refused before sending.
    let again = old
        .prepare_long([8; 16], now().unwrap(), general, &body, vec![])
        .unwrap();
    assert!(matches!(
        old.transmit_long(&again).await.err(),
        Some(Error::UpdateRequired)
    ));
    assert_eq!(old.history(general, None).await.unwrap().head, 1);
    server.shutdown().await;
}
