use super::*;
use spaces_client::{Client, Event, Subscription};

const WAIT: Duration = Duration::from_secs(20);

/// A Group with owner Mina and member Jo, served by a fresh listener.
async fn group(root: &Path, mina: &SoftwareKey, jo: &SoftwareKey) -> (Running, Id, Id, Id) {
    group_with(root, mina, jo, Default::default()).await
}

async fn group_with(
    root: &Path,
    mina: &SoftwareKey,
    jo: &SoftwareKey,
    live: mousse_spaces::LiveLimits,
) -> (Running, Id, Id, Id) {
    let mut store = Service::open(root).unwrap();
    let g = store.create(mina, [1; 16], "Atlas", "Mina").unwrap();
    let jo_id = store
        .session(g.group, mina)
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
    let server = Keys::generate().start_with(root, live).await;
    (server, g.group, g.general, jo_id)
}

async fn post(client: &mut Client<'_>, channel: Id, text: &str) -> u64 {
    let draft = client.prepare(channel, text).unwrap();
    client
        .transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap()
        .seq
}

/// The next message event, skipping change notices.
async fn message(sub: &mut Subscription) -> (u64, String) {
    loop {
        match timeout(WAIT, sub.next()).await.unwrap().unwrap() {
            Event::Message { seq, message, .. } => return (seq, message.text),
            Event::Changed { .. } | Event::Read { .. } => {}
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_subscribers_receive_new_messages_live() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, _) = group(root.path(), &mina, &jo).await;
    let e = &server.endpoint;
    let (mut a, heads) = e
        .open(&mina, group)
        .await
        .unwrap()
        .subscribe(&[(general, 0)])
        .await
        .unwrap();
    assert_eq!(heads, [0]);
    let (mut b, _) = e
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe(&[(general, 0)])
        .await
        .unwrap();
    let mut writer = e.open(&mina, group).await.unwrap();
    assert_eq!(post(&mut writer, general, "one").await, 1);
    assert_eq!(post(&mut writer, general, "two").await, 2);
    for sub in [&mut a, &mut b] {
        assert_eq!(message(sub).await, (1, "one".into()));
        assert_eq!(message(sub).await, (2, "two".into()));
    }
    // A change to the Group arrives as a notice with the new revision.
    writer
        .command([9; 16], Action::Rename("Orbit".into()))
        .await
        .unwrap();
    let changed = timeout(WAIT, b.next()).await.unwrap().unwrap();
    assert!(matches!(changed, Event::Changed { revision: 3 }));
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_member_stops_receiving() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, jo_id) = group(root.path(), &mina, &jo).await;
    let e = &server.endpoint;
    let (mut sub, _) = e
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe(&[(general, 0)])
        .await
        .unwrap();
    let mut owner = e.open(&mina, group).await.unwrap();
    post(&mut owner, general, "before").await;
    assert_eq!(message(&mut sub).await, (1, "before".into()));
    owner
        .command([9; 16], Action::RemoveMember(jo_id))
        .await
        .unwrap();
    post(&mut owner, general, "after").await;
    // Access is rechecked on the next poll: the socket closes, nothing new arrives.
    assert_eq!(
        timeout(WAIT, sub.next()).await.unwrap().err(),
        Some(Error::Denied)
    );
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_resumes_without_gaps_or_duplicates() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, _) = group(root.path(), &mina, &jo).await;
    let e = &server.endpoint;
    let mut owner = e.open(&mina, group).await.unwrap();
    // Older than the first subscription: caught up from history.
    post(&mut owner, general, "m1").await;
    let (mut sub, _) = e
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe(&[(general, 0)])
        .await
        .unwrap();
    post(&mut owner, general, "m2").await;
    assert_eq!(message(&mut sub).await, (1, "m1".into()));
    assert_eq!(message(&mut sub).await, (2, "m2".into()));
    let cursors = sub.cursors().to_vec();
    drop(sub);
    // Missed while disconnected: more than one batch.
    for n in 3..=30 {
        post(&mut owner, general, &format!("m{n}")).await;
    }
    let (mut sub, heads) = e
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe(&cursors)
        .await
        .unwrap();
    assert_eq!(heads, [30]);
    post(&mut owner, general, "m31").await;
    for n in 3..=31 {
        assert_eq!(message(&mut sub).await, (n, format!("m{n}")));
    }
    // Nothing is delivered twice.
    assert!(timeout(Duration::from_millis(300), sub.next())
        .await
        .is_err());
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_subscriber_is_closed_without_holding_up_others() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    // Small bounds so a stalled reader overflows after a few messages.
    let live = mousse_spaces::LiveLimits {
        send_timeout: Duration::from_millis(200),
        send_buffer: Some(8 * 1024),
        ..Default::default()
    };
    let (server, group, general, _) = group_with(root.path(), &mina, &jo, live).await;
    let e = &server.endpoint;
    let (mut slow, _) = e
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe(&[(general, 0)])
        .await
        .unwrap();
    let (mut fast, _) = e
        .open(&mina, group)
        .await
        .unwrap()
        .subscribe(&[(general, 0)])
        .await
        .unwrap();
    const N: u64 = 40;
    let reader = tokio::spawn(async move {
        for n in 1..=N {
            assert_eq!(message(&mut fast).await.0, n);
        }
    });
    let text = "x".repeat(15_000);
    for batch in 0..N / 40 {
        // A socket carries a bounded number of requests.
        let mut owner = e.open(&mina, group).await.unwrap();
        for n in 1..=40 {
            let seq = timeout(WAIT, post(&mut owner, general, &text))
                .await
                .unwrap();
            assert_eq!(seq, batch * 40 + n);
        }
    }
    // The fast subscriber got everything while the slow one never read.
    timeout(WAIT, reader).await.unwrap().unwrap();
    // The slow one drains what was buffered, then finds its socket closed.
    let mut received = 0;
    let end = timeout(WAIT, async {
        loop {
            match slow.next().await {
                Ok(Event::Message { .. }) => received += 1,
                Ok(Event::Changed { .. } | Event::Read { .. }) => {}
                Err(e) => return e,
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(end, Error::Transport);
    assert!(received < N, "the slow subscriber was never dropped");
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_event_authorized_before_a_removal_is_not_sent_after_it() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let pause = std::sync::Arc::new(mousse_spaces::Pause::default());
    let live = mousse_spaces::LiveLimits {
        pause: Some(pause.clone()),
        ..Default::default()
    };
    let (server, group, general, jo_id) = group_with(root.path(), &mina, &jo, live).await;
    let e = &server.endpoint;
    let (mut sub, _) = e
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe(&[(general, 0)])
        .await
        .unwrap();
    let mut owner = e.open(&mina, group).await.unwrap();
    post(&mut owner, general, "before").await;
    // Jo's batch with "before" is authorized and waits to be sent.
    timeout(WAIT, pause.reached.notified()).await.unwrap();
    owner
        .command([9; 16], Action::RemoveMember(jo_id))
        .await
        .unwrap();
    pause.resume.notify_one();
    // The removal committed first, so the authorized event is dropped.
    assert_eq!(
        timeout(WAIT, sub.next()).await.unwrap().err(),
        Some(Error::Denied)
    );
    server.shutdown().await;
}

fn leak(k: SoftwareKey) -> &'static SoftwareKey {
    Box::leak(Box::new(k))
}

fn reply_pause(
    kind: &str,
) -> (
    std::sync::Arc<mousse_spaces::Pause>,
    mousse_spaces::LiveLimits,
) {
    let pause = std::sync::Arc::new(mousse_spaces::Pause::default());
    let live = mousse_spaces::LiveLimits {
        reply_pause: Some((kind.into(), pause.clone())),
        ..Default::default()
    };
    (pause, live)
}

/// While an authorized ack is unsent, a removal cannot commit.
async fn removal_waits(
    e: &Endpoint,
    mina: &'static SoftwareKey,
    group: Id,
    jo_id: Id,
) -> JoinHandle<()> {
    let mut owner = e.open(mina, group).await.unwrap();
    let removal = tokio::spawn(async move {
        owner
            .command([9; 16], Action::RemoveMember(jo_id))
            .await
            .unwrap();
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !removal.is_finished(),
        "a removal committed before an authorized ack was sent"
    );
    removal
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subscribe_ack_is_sent_before_a_removal_commits() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (leak(key(3)), leak(key(4)));
    let (pause, live) = reply_pause("subscribe");
    let (server, group, general, jo_id) = group_with(root.path(), mina, jo, live).await;
    let e = server.endpoint.clone();
    let subscribing = tokio::spawn(async move {
        e.open(jo, group)
            .await
            .unwrap()
            .subscribe(&[(general, 0)])
            .await
    });
    timeout(WAIT, pause.reached.notified()).await.unwrap();
    let removal = removal_waits(&server.endpoint, mina, group, jo_id).await;
    pause.resume.notify_one();
    let (mut sub, _) = timeout(WAIT, subscribing).await.unwrap().unwrap().unwrap();
    timeout(WAIT, removal).await.unwrap().unwrap();
    assert_eq!(
        timeout(WAIT, sub.next()).await.unwrap().err(),
        Some(Error::Denied)
    );
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_ack_is_sent_before_a_later_removal_commits() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (leak(key(3)), leak(key(4)));
    let (pause, live) = reply_pause("command");
    let (server, group, _, jo_id) = group_with(root.path(), mina, jo, live).await;
    let mut first = server.endpoint.open(mina, group).await.unwrap();
    let renaming =
        tokio::spawn(async move { first.command([8; 16], Action::Rename("Orbit".into())).await });
    timeout(WAIT, pause.reached.notified()).await.unwrap();
    let removal = removal_waits(&server.endpoint, mina, group, jo_id).await;
    pause.resume.notify_one();
    assert_eq!(timeout(WAIT, renaming).await.unwrap().unwrap(), Ok(None));
    // The removal's own ack pauses too.
    timeout(WAIT, pause.reached.notified()).await.unwrap();
    pause.resume.notify_one();
    timeout(WAIT, removal).await.unwrap().unwrap();
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_annotations_reach_declared_clients_and_leave_older_clients_unchanged() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo, bot_key) = (key(3), key(4), key(20));
    let (server, group, general, jo_id) = group(root.path(), &mina, &jo).await;
    let e = &server.endpoint;
    let mut owner = e.open(&mina, group).await.unwrap();
    let bot = owner
        .command(
            [30; 16],
            Action::RegisterBot {
                name: "Build".into(),
                key: bot_key.public_key(),
                owner: jo_id,
            },
        )
        .await
        .unwrap()
        .unwrap();
    let mut person = e.open(&jo, group).await.unwrap();
    person
        .command([31; 16], Action::ApproveBot(bot))
        .await
        .unwrap();

    // New client declares live-annotations; older client declares no features.
    let (mut current, _) = e
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe(&[(general, 0)])
        .await
        .unwrap();
    let mut older_endpoint = e.clone();
    older_endpoint.declare_features = false;
    let (mut older, _) = older_endpoint
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe(&[(general, 0)])
        .await
        .unwrap();

    // 1. Plain message: no annotation for either client.
    post(&mut owner, general, "plain").await;
    // 2. Mention message: annotation with mentions reaches only the declaring client.
    let ask = person
        .prepare_mentioning(general, "Build, please check", vec![bot])
        .unwrap();
    person
        .transmit(&ask)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    // 3. Bot reply: annotation with bot ID reaches only the declaring client.
    let mut runner = e.open_bot(&bot_key, group).await.unwrap();
    let reply = runner.prepare_reply(general, "Checked", vec![]).unwrap();
    runner
        .transmit(&reply)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();

    async fn next_msg(sub: &mut Subscription) -> (u64, String, Option<Box<spaces_client::Meta>>) {
        loop {
            match timeout(WAIT, sub.next()).await.unwrap().unwrap() {
                Event::Message {
                    seq, message, meta, ..
                } => return (seq, message.text, meta),
                Event::Changed { .. } | Event::Read { .. } => {}
            }
        }
    }

    let (seq1, text1, meta1) = next_msg(&mut current).await;
    assert_eq!((seq1, text1.as_str()), (1, "plain"));
    assert!(meta1.is_none());
    let (seq2, text2, meta2) = next_msg(&mut current).await;
    assert_eq!((seq2, text2.as_str()), (2, "Build, please check"));
    let meta2 = meta2.expect("declaring client must receive mention annotation");
    assert_eq!(meta2.mentions, vec![bot]);
    assert_eq!(meta2.bot, None);
    let (seq3, text3, meta3) = next_msg(&mut current).await;
    assert_eq!((seq3, text3.as_str()), (3, "Checked"));
    let meta3 = meta3.expect("declaring client must receive bot-reply annotation");
    assert!(meta3.mentions.is_empty());
    assert_eq!(meta3.bot, Some(bot));

    // Older client receives all three messages with no annotations (unchanged frames).
    for (expected_seq, expected_text) in [(1, "plain"), (2, "Build, please check"), (3, "Checked")]
    {
        let (seq, text, meta) = next_msg(&mut older).await;
        assert_eq!((seq, text.as_str()), (expected_seq, expected_text));
        assert!(meta.is_none(), "older client must not receive annotations");
    }

    server.shutdown().await;
}
