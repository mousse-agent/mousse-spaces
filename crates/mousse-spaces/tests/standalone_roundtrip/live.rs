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

/// Every write polls the subscribers of its own Group once, and no others.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_busy_group_never_wakes_a_quiet_one() {
    const WRITES: usize = 20;
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let mut store = Service::open(root.path()).unwrap();
    let groups = [1, 2].map(|n| {
        let g = store.create(&mina, [n; 16], "Atlas", "Mina").unwrap();
        let admit = Command::Admit {
            display: "Jo".into(),
            admin: false,
            key: jo.public_key(),
        };
        let owner = store.session(g.group, &mina).unwrap();
        (g, owner.apply([9; 16], 1, admit).unwrap().id)
    });
    drop(store);
    let [(a, jo_in_a), (b, _)] = groups;
    let (tx, mut polled) = tokio::sync::mpsc::unbounded_channel();
    let live = mousse_spaces::LiveLimits {
        polled: Some(tx),
        ..Default::default()
    };
    let server = Keys::generate().start_with(root.path(), live).await;
    let e = &server.endpoint;
    // Each subscription polls once by itself; wait for it.
    let client = e.open(&jo, a.group).await.unwrap();
    let (mut in_a, _) = client.subscribe(&[(a.general, 0)]).await.unwrap();
    assert_eq!(timeout(WAIT, polled.recv()).await.unwrap(), Some(a.group));
    let client = e.open(&jo, b.group).await.unwrap();
    let (mut in_b, _) = client.subscribe(&[(b.general, 0)]).await.unwrap();
    assert_eq!(timeout(WAIT, polled.recv()).await.unwrap(), Some(b.group));

    // First one Group is busy, then the other.
    for (g, sub) in [(&a, &mut in_a), (&b, &mut in_b)] {
        let mut owner = e.open(&mina, g.group).await.unwrap();
        for n in 1..=WRITES {
            let text = format!("{n}");
            assert_eq!(post(&mut owner, g.general, &text).await, n as u64);
            assert_eq!(message(sub).await, (n as u64, text));
        }
        let polls: Vec<Id> = std::iter::from_fn(|| polled.try_recv().ok()).collect();
        assert_eq!(polls, [g.group; WRITES]);
    }

    // Losing access in one Group is noticed there at once, and only there.
    let mut owner = e.open(&mina, a.group).await.unwrap();
    let removed = owner.command([10; 16], Action::RemoveMember(jo_in_a)).await;
    removed.unwrap();
    let ended = timeout(WAIT, in_a.next()).await.unwrap();
    assert_eq!(ended.err(), Some(Error::Denied));
    let mut owner = e.open(&mina, b.group).await.unwrap();
    post(&mut owner, b.general, "still here").await;
    let next = message(&mut in_b).await;
    assert_eq!(next, (WRITES as u64 + 1, "still here".into()));
    assert_eq!(polled.try_recv(), Ok(a.group));
    assert_eq!(polled.try_recv(), Ok(b.group));
    assert!(polled.try_recv().is_err());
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

/// The next message event with its annotation's mention count.
async fn mentioned(sub: &mut Subscription) -> (u64, String, usize) {
    loop {
        match timeout(WAIT, sub.next()).await.unwrap().unwrap() {
            Event::Message {
                seq, message, meta, ..
            } => return (seq, message.text, meta.map_or(0, |m| m.mentions.len())),
            Event::Changed { .. } | Event::Read { .. } => {}
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn annotated_messages_resume_from_a_saved_or_stale_cursor() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, jo_id) = group(root.path(), &mina, &jo).await;
    let e = &server.endpoint;
    let mut person = e.open(&jo, group).await.unwrap();
    // Jo's own bots, active at once and mentionable in General.
    let mut bots = Vec::new();
    for n in 0..32u8 {
        let bot = person
            .command(
                [40 + n; 16],
                Action::RegisterBot {
                    name: format!("Bot {n}"),
                    key: key(100 + n).public_key(),
                    owner: jo_id,
                },
            )
            .await
            .unwrap()
            .unwrap();
        bots.push(bot);
    }
    // The most mentions a server admits, in every message.
    async fn ask(client: &mut Client<'_>, channel: Id, text: &str, bots: &[Id]) {
        let draft = client
            .prepare_mentioning(channel, text, bots.to_vec())
            .unwrap();
        client
            .transmit(&draft)
            .await
            .unwrap()
            .acknowledge()
            .await
            .unwrap();
    }
    let (mut sub, _) = e
        .open(&mina, group)
        .await
        .unwrap()
        .subscribe(&[(general, 0)])
        .await
        .unwrap();
    ask(&mut person, general, "m1", &bots).await;
    assert_eq!(mentioned(&mut sub).await, (1, "m1".into(), 32));
    let cursors = sub.cursors().to_vec();
    drop(sub);
    ask(&mut person, general, "m2", &bots).await;
    ask(&mut person, general, "m3", &bots).await;
    // From the saved cursor: only what was missed, annotations intact.
    let (mut sub, heads) = e
        .open(&mina, group)
        .await
        .unwrap()
        .subscribe(&cursors)
        .await
        .unwrap();
    assert_eq!(heads, [3]);
    for n in 2..=3 {
        assert_eq!(mentioned(&mut sub).await, (n, format!("m{n}"), 32));
    }
    drop(sub);
    // From a stale cursor (behind what was already seen): everything again,
    // in order, with no gap and nothing twice.
    let (mut sub, _) = e
        .open(&mina, group)
        .await
        .unwrap()
        .subscribe(&[(general, 0)])
        .await
        .unwrap();
    for n in 1..=3 {
        assert_eq!(mentioned(&mut sub).await, (n, format!("m{n}"), 32));
    }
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
    // Everyone may ask Build: the signed setting an editor saves, at the
    // revision after Jo's approval.
    owner.group_info().await.unwrap();
    owner
        .command(
            [32; 16],
            Action::SetAnswerRight {
                bot,
                right: spaces_core::rights::AnswerRight {
                    everyone: true,
                    roles: vec![],
                    people: vec![],
                },
            },
        )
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
        .transmit_reply(&reply, Some(ask.id()))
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_resume_handles_cursors_revision_read_marks_and_resets() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, _) = group(root.path(), &mina, &jo).await;
    let e = &server.endpoint;
    let mut owner = e.open(&mina, group).await.unwrap();
    post(&mut owner, general, "m1").await;
    post(&mut owner, general, "m2").await;

    // 1. Omitted cursor (`None`) starts at current head in a single round-trip.
    let (sub, ack) = e
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe_with(spaces_client::SubscribeOptions {
            channels: &[(general, None)],
            revision: None,
            read_marks: &[],
        })
        .await
        .unwrap();
    assert!(sub.watch_resume());
    assert_eq!(ack.channels[0].head, 2);
    assert_eq!(sub.cursors(), [(general, 2)]);
    let saved_rev = ack.revision;
    let saved_cursors = sub.cursors().to_vec();
    let saved_reads = sub.read_marks().to_vec();
    drop(sub);

    // 2. While disconnected: messages 3..=4, revision bump, and read advance.
    post(&mut owner, general, "m3").await;
    post(&mut owner, general, "m4").await;
    owner
        .command([10; 16], Action::Rename("Orbit".into()))
        .await
        .unwrap();
    let mut jo_client = e.open(&jo, group).await.unwrap();
    let read_now = jo_client.advance_read(general, 2).await.unwrap().unwrap();
    assert_eq!(read_now, 2);

    // 3. Resume from saved cursors, revision, and read marks: reply carries
    // new revision & maxRead; messages 3 and 4 arrive with no gaps or dupes.
    let resume_opts: Vec<(Id, Option<u64>)> = saved_cursors
        .iter()
        .map(|(id, seq)| (*id, Some(*seq)))
        .collect();
    let (mut sub, ack) = e
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe_with(spaces_client::SubscribeOptions {
            channels: &resume_opts,
            revision: Some(saved_rev),
            read_marks: &saved_reads,
        })
        .await
        .unwrap();
    // The checkpoint is the saved revision: the rename follows as a change.
    assert_eq!(ack.revision, saved_rev);
    assert_eq!(ack.channels[0].head, 4);
    assert_eq!(ack.channels[0].max_read, Some(2));
    assert_eq!(message(&mut sub).await, (3, "m3".into()));
    assert_eq!(message(&mut sub).await, (4, "m4".into()));
    assert!(sub.revision() > saved_rev);
    assert!(timeout(Duration::from_millis(200), sub.next())
        .await
        .is_err());

    // 4. Cursor, revision, or read mark ahead of server -> explicit ResetRequired.
    let res = e
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe_with(spaces_client::SubscribeOptions {
            channels: &[(general, Some(99))],
            revision: None,
            read_marks: &[],
        })
        .await;
    assert_eq!(res.err(), Some(Error::ResetRequired));
    let res = e
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe_with(spaces_client::SubscribeOptions {
            channels: &[(general, Some(4))],
            revision: Some(999),
            read_marks: &[],
        })
        .await;
    assert_eq!(res.err(), Some(Error::ResetRequired));
    let res = e
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe_with(spaces_client::SubscribeOptions {
            channels: &[(general, Some(4))],
            revision: None,
            read_marks: &[(general, 99)],
        })
        .await;
    assert_eq!(res.err(), Some(Error::ResetRequired));

    // 5. Legacy client (`declare_features = false`) with cursor ahead of head
    // keeps the old `Error::Denied` behaviour.
    let mut older = e.clone();
    older.declare_features = false;
    let res = older
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe(&[(general, 99)])
        .await;
    assert_eq!(res.err(), Some(Error::Denied));
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_resume_emits_explicit_floor_jump() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let s = store.session(g.group, &mina).unwrap();
    s.apply(
        [2; 16],
        1,
        Command::Admit {
            display: "Jo".into(),
            admin: false,
            key: jo.public_key(),
        },
    )
    .unwrap();
    let day = 86_400_000u64;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let old_msg = spaces_core::wire::Message {
        group: g.group,
        channel: g.general,
        id: [10; 16],
        member: g.owner,
        author: mina.public_key(),
        created: now_ms - 10 * day,
        text: "expired".into(),
    }
    .signed(&mina)
    .unwrap();
    s.send(&old_msg, now_ms - 10 * day).unwrap();
    let new_msg = spaces_core::wire::Message {
        group: g.group,
        channel: g.general,
        id: [11; 16],
        member: g.owner,
        author: mina.public_key(),
        created: now_ms,
        text: "kept".into(),
    }
    .signed(&mina)
    .unwrap();
    s.send(&new_msg, now_ms).unwrap();
    s.apply(
        [3; 16],
        2,
        Command::SetRetention {
            days: 1,
            now: now_ms,
        },
    )
    .unwrap();
    drop(store);

    let server = Keys::generate().start(root.path()).await;
    let (mut sub, ack) = server
        .endpoint
        .open(&jo, g.group)
        .await
        .unwrap()
        .subscribe_with(spaces_client::SubscribeOptions {
            channels: &[(g.general, Some(0))],
            revision: None,
            read_marks: &[],
        })
        .await
        .unwrap();
    assert_eq!(ack.channels[0].floor, 1);
    assert_eq!(ack.channels[0].head, 2);

    let first = timeout(WAIT, sub.next_live()).await.unwrap().unwrap();
    assert!(matches!(
        first,
        spaces_client::LiveEvent::Floor { channel, floor: 1 } if channel == g.general
    ));
    let second = timeout(WAIT, sub.next_live()).await.unwrap().unwrap();
    assert!(matches!(
        second,
        spaces_client::LiveEvent::Message { channel, seq: 2, ref message, .. }
            if channel == g.general && message.text == "kept"
    ));
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_reports_channel_visibility_changes_without_closing_group_watch() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, jo_id) = group(root.path(), &mina, &jo).await;
    let e = &server.endpoint;
    let mut owner = e.open(&mina, group).await.unwrap();
    let me = owner.group_directory().await.unwrap().my_member_id;

    let (mut sub, _) = e
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe_with(spaces_client::SubscribeOptions {
            channels: &[(general, Some(0))],
            revision: None,
            read_marks: &[],
        })
        .await
        .unwrap();

    // 1. A hidden channel without Jo does not leak its ID.
    let secret = owner
        .command(
            [11; 16],
            Action::CreateChannel(spaces_core::Selection {
                name: "secret".into(),
                members: vec![me],
                bots: vec![],
            }),
        )
        .await
        .unwrap()
        .unwrap();
    match timeout(WAIT, sub.next_live()).await.unwrap().unwrap() {
        spaces_client::LiveEvent::Changed {
            channels_added,
            channels_removed,
            ..
        } => {
            assert!(channels_added.is_empty(), "hidden channel leaked");
            assert!(channels_removed.is_empty());
        }
        _ => panic!("expected Changed"),
    }

    // 2. Granting Jo access to `secret` reports it in `channels_added`.
    owner
        .command(
            [12; 16],
            Action::UpdateChannel(
                secret,
                spaces_core::Selection {
                    name: "secret".into(),
                    members: vec![me, jo_id],
                    bots: vec![],
                },
            ),
        )
        .await
        .unwrap();
    match timeout(WAIT, sub.next_live()).await.unwrap().unwrap() {
        spaces_client::LiveEvent::Changed {
            channels_added,
            channels_removed,
            ..
        } => {
            assert_eq!(channels_added, vec![secret]);
            assert!(channels_removed.is_empty());
        }
        _ => panic!("expected Changed"),
    }

    // 3. Re-watch including `secret`, then remove Jo from `secret` only:
    // Group watch must STAY OPEN for `general` and report `channels_removed`.
    drop(sub);
    let (mut sub, _) = e
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe_with(spaces_client::SubscribeOptions {
            channels: &[(general, Some(0)), (secret, Some(0))],
            revision: None,
            read_marks: &[],
        })
        .await
        .unwrap();
    owner
        .command(
            [13; 16],
            Action::UpdateChannel(
                secret,
                spaces_core::Selection {
                    name: "secret".into(),
                    members: vec![me],
                    bots: vec![],
                },
            ),
        )
        .await
        .unwrap();
    post(&mut owner, secret, "private-after-removal").await;
    post(&mut owner, general, "still-here").await;
    let ev1 = timeout(WAIT, sub.next_live()).await.unwrap().unwrap();
    match ev1 {
        spaces_client::LiveEvent::Changed {
            channels_added,
            channels_removed,
            ..
        } => {
            assert!(channels_added.is_empty());
            assert_eq!(channels_removed, vec![secret]);
        }
        _ => panic!("expected Changed with channels_removed"),
    }
    let ev2 = timeout(WAIT, sub.next_live()).await.unwrap().unwrap();
    assert!(matches!(
        ev2,
        spaces_client::LiveEvent::Message { channel, seq: 1, ref message, .. }
            if channel == general && message.text == "still-here"
    ));
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn more_than_eight_channels_in_one_subscription() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, jo_id) = group(root.path(), &mina, &jo).await;
    let e = &server.endpoint;
    let mut owner = e.open(&mina, group).await.unwrap();
    let me = owner.group_directory().await.unwrap().my_member_id;
    let mut channels = vec![general];
    for n in 1..=11u8 {
        channels.push(
            owner
                .command(
                    [n + 20; 16],
                    Action::CreateChannel(spaces_core::Selection {
                        name: format!("ch-{n}"),
                        members: vec![me, jo_id],
                        bots: vec![],
                    }),
                )
                .await
                .unwrap()
                .unwrap(),
        );
    }
    let opts: Vec<(Id, Option<u64>)> = channels.iter().map(|id| (*id, Some(0))).collect();
    let (mut sub, ack) = e
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe_with(spaces_client::SubscribeOptions {
            channels: &opts,
            revision: None,
            read_marks: &[],
        })
        .await
        .unwrap();
    assert_eq!(ack.channels.len(), 12);
    let last = *channels.last().unwrap();
    post(&mut owner, last, "in-twelfth").await;
    let ev = timeout(WAIT, sub.next_live()).await.unwrap().unwrap();
    assert!(matches!(
        ev,
        spaces_client::LiveEvent::Message { channel, seq: 1, ref message, .. }
            if channel == last && message.text == "in-twelfth"
    ));
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_concurrent_reconnects_resume_without_gaps_or_duplicates() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, _) = group(root.path(), &mina, &jo).await;
    let e = &server.endpoint;
    let mut owner = e.open(&mina, group).await.unwrap();
    for n in 1..=5 {
        post(&mut owner, general, &format!("m{n}")).await;
    }
    let (mut a, mut b) = tokio::join!(
        async {
            e.open(&jo, group)
                .await
                .unwrap()
                .subscribe(&[(general, 1)])
                .await
                .unwrap()
                .0
        },
        async {
            e.open(&jo, group)
                .await
                .unwrap()
                .subscribe(&[(general, 1)])
                .await
                .unwrap()
                .0
        },
    );
    post(&mut owner, general, "m6").await;
    for sub in [&mut a, &mut b] {
        for n in 2..=6 {
            assert_eq!(message(sub).await, (n, format!("m{n}")));
        }
        assert!(timeout(Duration::from_millis(200), sub.next())
            .await
            .is_err());
    }
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_restart_allows_gapless_resume() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, _) = group(root.path(), &mina, &jo).await;
    let mut owner = server.endpoint.open(&mina, group).await.unwrap();
    post(&mut owner, general, "before-restart").await;
    let (mut sub, _) = server
        .endpoint
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe(&[(general, 0)])
        .await
        .unwrap();
    assert_eq!(message(&mut sub).await, (1, "before-restart".into()));
    let cursors = sub.cursors().to_vec();
    drop(sub);
    drop(owner);
    server.shutdown().await;

    // Restart server on the same data directory.
    let server2 = Keys::generate().start(root.path()).await;
    let mut owner2 = server2.endpoint.open(&mina, group).await.unwrap();
    post(&mut owner2, general, "after-restart-1").await;
    post(&mut owner2, general, "after-restart-2").await;
    let (mut sub2, heads) = server2
        .endpoint
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe(&cursors)
        .await
        .unwrap();
    assert_eq!(heads, [3]);
    assert_eq!(message(&mut sub2).await, (2, "after-restart-1".into()));
    assert_eq!(message(&mut sub2).await, (3, "after-restart-2".into()));
    assert!(timeout(Duration::from_millis(200), sub2.next())
        .await
        .is_err());
    server2.shutdown().await;
}
