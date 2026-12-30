//! Stage W mentions end to end (`docs/groups-wire-caps.md`, sections 3 and
//! 9.3): 40 distinct bots, a retry after a dropped reply commits once, each
//! bot is notified exactly once, and every reader sees all 40 over history and
//! live. A server that did not echo `unbounded-v1` gets nothing over the old
//! cap: the send is refused locally and the connection stays usable.
use super::*;
use spaces_client::Event;

/// Mina's Group with Jo: (group, general, Jo's member ID). Seeded before the
/// server opens the store.
fn seed(root: &Path) -> (Id, Id, Id) {
    let (mina, jo) = (key(3), key(4));
    let mut store = Service::open(root).unwrap();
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
    (g.group, g.general, jo_id)
}

/// Jo registers `n` bots of Jo's own, active at once: sorted IDs with key numbers.
async fn register(server: &Running, group: Id, jo_id: Id, n: u8) -> Vec<(Id, u8)> {
    let jo = key(4);
    let mut person = server.endpoint.open(&jo, group).await.unwrap();
    let mut bots = Vec::new();
    for i in 0..n {
        let action = Action::RegisterBot {
            name: format!("Bot {i}"),
            key: key(100 + i).public_key(),
            owner: jo_id,
        };
        let id = person.command([40 + i; 16], action).await.unwrap().unwrap();
        bots.push((id, 100 + i));
    }
    bots.sort();
    bots
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forty_mentions_commit_once_and_reach_every_reader_and_bot() {
    let root = tempfile::tempdir().unwrap();
    // Seed the store before the server opens it.
    let (group, general, jo_id) = seed(root.path());
    let server = Keys::generate().start(root.path()).await;
    let bots = register(&server, group, jo_id, 40).await;
    let jo = key(4);
    let ids: Vec<Id> = bots.iter().map(|(id, _)| *id).collect();
    let e = &server.endpoint;
    let (sub, _) = e
        .open(&key(3), group)
        .await
        .unwrap()
        .subscribe(&[(general, 0)])
        .await
        .unwrap();
    let mut sub = sub;

    let mut person = e.open(&jo, group).await.unwrap();
    // Every server echoes `unbounded-v1` to a client that declares it.
    assert!(person.supports_unbounded());
    let draft = person
        .prepare_mentioning(general, "All hands", ids.clone())
        .unwrap();
    assert!(draft.needs_unbounded());
    assert_eq!(draft.mentions(), ids);
    let record = draft.record();
    // The first attempt commits, but its reply is lost with the connection.
    {
        let _unread = person.transmit(&draft).await.unwrap();
    }
    drop(person);
    let mut person = e.open(&jo, group).await.unwrap();
    let retry = person.restore_draft(&record, general, "All hands").unwrap();
    let ack = person
        .transmit(&retry)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    assert_eq!(ack.seq, 1);

    // History and live: one merged list of all 40.
    let page = person.history(general, None).await.unwrap();
    assert_eq!((page.head, page.rows.len()), (1, 1));
    assert_eq!(page.rows[0].mentions(), ids);
    assert_eq!(page.rows[0].meta.as_ref().unwrap().mentions.len(), 32);
    loop {
        match timeout(Duration::from_secs(10), sub.next())
            .await
            .unwrap()
            .unwrap()
        {
            Event::Message {
                seq,
                meta,
                extension,
                ..
            } => {
                assert_eq!(seq, 1);
                let merged =
                    spaces_core::wire::mentions::merged(&meta.unwrap(), extension.as_deref());
                assert_eq!(merged, ids);
                break;
            }
            Event::Changed { .. } | Event::Read { .. } => {}
        }
    }

    // Each bot is notified exactly once and sees all 40.
    for (_, n) in &bots {
        let bot_key = key(*n);
        let mut bot = e.open_bot(&bot_key, group).await.unwrap();
        let rows = bot.mentions(None).await.unwrap().rows;
        assert_eq!(rows.len(), 1, "bot {n}");
        assert_eq!(rows[0].row.mentions(), ids);
    }
    server.shutdown().await;
}

#[tokio::test]
async fn a_server_without_the_echo_gets_no_send_over_32_mentions() {
    let root = tempfile::tempdir().unwrap();
    let (group, general, jo_id) = seed(root.path());
    let server = Keys::generate().start_legacy(root.path()).await;
    let bots = register(&server, group, jo_id, 33).await;
    let jo = key(4);
    let ids: Vec<Id> = bots.iter().map(|(id, _)| *id).collect();
    let mut person = server.endpoint.open(&jo, group).await.unwrap();
    let draft = person.prepare_mentioning(general, "Too many", ids).unwrap();
    assert!(matches!(
        person.transmit(&draft).await.err(),
        Some(Error::UpdateRequired)
    ));
    // Nothing was sent and the connection still works; the draft keeps its
    // record for a later retry.
    assert_eq!(person.history(general, None).await.unwrap().head, 0);
    let back = person
        .restore_draft(&draft.record(), general, "Too many")
        .unwrap();
    assert_eq!(back.mentions().len(), 33);
    // 32 still go as before.
    let fine = person
        .prepare_mentioning(
            general,
            "Fine",
            bots[..32].iter().map(|(id, _)| *id).collect(),
        )
        .unwrap();
    assert!(!fine.needs_unbounded());
    let ack = person
        .transmit(&fine)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    assert_eq!(ack.seq, 1);
    server.shutdown().await;
}

/// A send frame holds the message, its annotation and its extension; one
/// whose encoded total would pass `wire::SEND` is refused locally with
/// `limit`, nothing reaches the server, and the connection stays usable.
#[tokio::test]
async fn a_send_frame_over_the_bound_is_refused_before_sending() {
    let root = tempfile::tempdir().unwrap();
    let (group, general, _) = seed(root.path());
    let server = Keys::generate().start(root.path()).await;
    let jo = key(4);
    let mut person = server.endpoint.open(&jo, group).await.unwrap();
    let text = "x".repeat(spaces_core::wire::MESSAGE);
    let mentions = |n: u16| {
        (0..n)
            .map(|i| {
                let mut id = [0; 16];
                id[..2].copy_from_slice(&i.to_be_bytes());
                id
            })
            .collect::<Vec<Id>>()
    };
    let big = person
        .prepare_mentioning(general, &text, mentions(200))
        .unwrap();
    assert!(matches!(
        person.transmit(&big).await.err(),
        Some(Error::Limit)
    ));
    assert_eq!(person.history(general, None).await.unwrap().head, 0);
    server.shutdown().await;
}

/// A client that declares no `unbounded-v1` (an older one) reads a 40-mention
/// message from today's server as before: the v1 annotation with its first 32
/// mentions, and no extension.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_reader_gets_the_annotation_alone() {
    let root = tempfile::tempdir().unwrap();
    let (group, general, jo_id) = seed(root.path());
    let server = Keys::generate().start(root.path()).await;
    let bots = register(&server, group, jo_id, 40).await;
    let ids: Vec<Id> = bots.iter().map(|(id, _)| *id).collect();
    let jo = key(4);
    let mut person = server.endpoint.open(&jo, group).await.unwrap();
    let draft = person
        .prepare_mentioning(general, "All hands", ids.clone())
        .unwrap();
    person
        .transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();

    let mut old = server.endpoint.clone();
    old.declare_features = false;
    let mina = key(3);
    let mut reader = old.open(&mina, group).await.unwrap();
    assert!(!reader.supports_unbounded());
    let page = reader.history(general, None).await.unwrap();
    assert_eq!(page.rows.len(), 1);
    let row = &page.rows[0];
    assert!(row.extension.is_none());
    assert_eq!(row.meta.as_ref().unwrap().mentions, ids[..32].to_vec());
    assert_eq!(row.mentions(), ids[..32].to_vec());
    server.shutdown().await;
}
