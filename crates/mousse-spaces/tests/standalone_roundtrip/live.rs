use super::{messages::words, *};
use spaces_client::{Client, LiveEvent, Subscription};
use spaces_core::wire::messages::Place;

pub(super) const WAIT: Duration = Duration::from_secs(20);

/// A Group with owner Mina and member Jo, served by a fresh listener.
pub(super) async fn group(
    root: &Path,
    mina: &SoftwareKey,
    jo: &SoftwareKey,
) -> (Running, Id, Id, Id) {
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

/// Watch a channel from its first message on.
pub(super) async fn watch(e: &Endpoint, key: &SoftwareKey, group: Id, channel: Id) -> Subscription {
    let client = e.open(key, group).await.unwrap();
    let from = [(channel, Some(Place::default()))];
    client.watch(&from, None).await.unwrap().0
}

pub(super) async fn next(sub: &mut Subscription) -> Result<LiveEvent, Error> {
    timeout(WAIT, sub.next_live()).await.unwrap()
}

/// The next `n` messages, skipping what is said beside them. Several that are
/// new at once come in one event.
pub(super) async fn heard(sub: &mut Subscription, n: usize) -> Result<Vec<(u64, String)>, Error> {
    let mut heard = Vec::new();
    while heard.len() < n {
        if let LiveEvent::Messages { posts, .. } = next(sub).await? {
            heard.extend(posts.iter().map(|post| (post.seq, words(post).to_owned())));
        }
    }
    Ok(heard)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_subscribers_receive_new_messages_live() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, _) = group(root.path(), &mina, &jo).await;
    let e = &server.endpoint;
    let mut a = watch(e, &mina, group, general).await;
    let mut b = watch(e, &jo, group, general).await;
    let mut writer = e.open(&mina, group).await.unwrap();
    assert_eq!(post(&mut writer, general, "one").await, 1);
    assert_eq!(post(&mut writer, general, "two").await, 2);
    for sub in [&mut a, &mut b] {
        let both = [(1, "one".into()), (2, "two".into())];
        assert_eq!(heard(sub, 2).await.unwrap(), both);
    }
    // A change to the Group arrives as a notice with the new revision.
    writer
        .command([9; 16], Action::Rename("Orbit".into()))
        .await
        .unwrap();
    let changed = next(&mut b).await.unwrap();
    assert!(matches!(changed, LiveEvent::Changed { revision: 3, .. }));
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_member_stops_receiving() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, jo_id) = group(root.path(), &mina, &jo).await;
    let e = &server.endpoint;
    let mut sub = watch(e, &jo, group, general).await;
    let mut owner = e.open(&mina, group).await.unwrap();
    post(&mut owner, general, "before").await;
    assert_eq!(heard(&mut sub, 1).await.unwrap(), [(1, "before".into())]);
    owner
        .command([9; 16], Action::RemoveMember(jo_id))
        .await
        .unwrap();
    post(&mut owner, general, "after").await;
    // Access is rechecked on the next poll: the socket closes, nothing new arrives.
    assert_eq!(next(&mut sub).await.err(), Some(Error::Denied));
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
    let mut in_a = watch(e, &jo, a.group, a.general).await;
    assert_eq!(timeout(WAIT, polled.recv()).await.unwrap(), Some(a.group));
    let mut in_b = watch(e, &jo, b.group, b.general).await;
    assert_eq!(timeout(WAIT, polled.recv()).await.unwrap(), Some(b.group));

    // First one Group is busy, then the other.
    for (g, sub) in [(&a, &mut in_a), (&b, &mut in_b)] {
        let mut owner = e.open(&mina, g.group).await.unwrap();
        for n in 1..=WRITES {
            let text = format!("{n}");
            assert_eq!(post(&mut owner, g.general, &text).await, n as u64);
            assert_eq!(heard(sub, 1).await.unwrap(), [(n as u64, text)]);
        }
        let polls: Vec<Id> = std::iter::from_fn(|| polled.try_recv().ok()).collect();
        assert_eq!(polls, [g.group; WRITES]);
    }

    // Losing access in one Group is noticed there at once, and only there.
    let mut owner = e.open(&mina, a.group).await.unwrap();
    let removed = owner.command([10; 16], Action::RemoveMember(jo_in_a)).await;
    removed.unwrap();
    assert_eq!(next(&mut in_a).await.err(), Some(Error::Denied));
    let mut owner = e.open(&mina, b.group).await.unwrap();
    post(&mut owner, b.general, "still here").await;
    let last = heard(&mut in_b, 1).await.unwrap();
    assert_eq!(last, [(WRITES as u64 + 1, "still here".into())]);
    assert_eq!(polled.try_recv(), Ok(a.group));
    assert_eq!(polled.try_recv(), Ok(b.group));
    assert!(polled.try_recv().is_err());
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
    let mut slow = watch(e, &jo, group, general).await;
    let mut fast = watch(e, &mina, group, general).await;
    const N: usize = 40;
    let reader = tokio::spawn(async move {
        let heard = heard(&mut fast, N).await.unwrap();
        assert!(heard.iter().map(|(seq, _)| *seq).eq(1..=N as u64));
    });
    let text = "x".repeat(15_000);
    let mut owner = e.open(&mina, group).await.unwrap();
    for n in 1..=N {
        let sent = timeout(WAIT, post(&mut owner, general, &text)).await;
        assert_eq!(sent.unwrap(), n as u64);
    }
    // The fast subscriber got everything while the slow one never read.
    timeout(WAIT, reader).await.unwrap().unwrap();
    // The slow one drains what was buffered, then finds its socket closed.
    let mut received = 0;
    let end = timeout(WAIT, async {
        loop {
            match slow.next_live().await {
                Ok(LiveEvent::Messages { posts, .. }) => received += posts.len(),
                Ok(_) => {}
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
    let mut sub = watch(e, &jo, group, general).await;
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
    assert_eq!(next(&mut sub).await.err(), Some(Error::Denied));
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
async fn a_watch_ack_is_sent_before_a_removal_commits() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (leak(key(3)), leak(key(4)));
    let (pause, live) = reply_pause("message.watch");
    let (server, group, general, jo_id) = group_with(root.path(), mina, jo, live).await;
    let e = server.endpoint.clone();
    let watching = tokio::spawn(async move { watch(&e, jo, group, general).await });
    timeout(WAIT, pause.reached.notified()).await.unwrap();
    let removal = removal_waits(&server.endpoint, mina, group, jo_id).await;
    pause.resume.notify_one();
    let mut sub = timeout(WAIT, watching).await.unwrap().unwrap();
    timeout(WAIT, removal).await.unwrap().unwrap();
    assert_eq!(next(&mut sub).await.err(), Some(Error::Denied));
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

/// Jo's device hears which channels come and go. What it still sees goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_stays_open_as_its_channels_come_and_go() {
    async fn changed(sub: &mut Subscription) -> (Vec<Id>, Vec<Id>) {
        match next(sub).await.unwrap() {
            LiveEvent::Changed {
                channels_added,
                channels_removed,
                ..
            } => (channels_added, channels_removed),
            _ => panic!("expected a change of the Group"),
        }
    }
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, jo_id) = group(root.path(), &mina, &jo).await;
    let e = &server.endpoint;
    let mut owner = e.open(&mina, group).await.unwrap();
    let me = owner.group_directory().await.unwrap().my_member_id;
    let with = |members: &[Id]| spaces_core::Selection {
        name: "secret".into(),
        members: members.to_vec(),
        bots: vec![],
    };
    let mut sub = watch(e, &jo, group, general).await;

    // A channel without Jo does not tell its ID.
    let secret = owner
        .command([11; 16], Action::CreateChannel(with(&[me])))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(changed(&mut sub).await, (vec![], vec![]));
    let shared = Action::UpdateChannel(secret, with(&[me, jo_id]));
    owner.command([12; 16], shared).await.unwrap();
    assert_eq!(changed(&mut sub).await, (vec![secret], vec![]));

    // One device watches both channels, another only the one Jo loses.
    let both = [general, secret].map(|channel| (channel, Some(Place::default())));
    let client = e.open(&jo, group).await.unwrap();
    let (mut both, _) = client.watch(&both, None).await.unwrap();
    let mut only = watch(e, &jo, group, secret).await;
    let private = Action::UpdateChannel(secret, with(&[me]));
    owner.command([13; 16], private).await.unwrap();
    post(&mut owner, secret, "private-after-removal").await;
    post(&mut owner, general, "still-here").await;
    for sub in [&mut both, &mut only] {
        assert_eq!(changed(sub).await, (vec![], vec![secret]));
    }
    let next = heard(&mut both, 1).await.unwrap();
    assert_eq!(next, [(1, "still-here".into())]);
    let rename = Action::Rename("Orbit".into());
    owner.command([14; 16], rename).await.unwrap();
    assert_eq!(changed(&mut only).await, (vec![], vec![]));
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_goes_on_after_the_server_was_restarted() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, _) = group(root.path(), &mina, &jo).await;
    let mut owner = server.endpoint.open(&mina, group).await.unwrap();
    post(&mut owner, general, "before").await;
    let mut sub = watch(&server.endpoint, &jo, group, general).await;
    let LiveEvent::Messages { place, .. } = next(&mut sub).await.unwrap() else {
        panic!("expected the first message");
    };
    let revision = sub.revision();
    drop((sub, owner));
    server.shutdown().await;

    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let mut owner = e.open(&mina, group).await.unwrap();
    post(&mut owner, general, "after").await;
    let open = || async { e.open(&jo, group).await.unwrap() };
    let from = [(general, Some(place))];
    let (mut sub, watched) = open().await.watch(&from, Some(revision)).await.unwrap();
    assert!(!watched[0].reset);
    assert_eq!(heard(&mut sub, 1).await.unwrap(), [(2, "after".into())]);

    // Had an older copy of the Group been put back, this device would know
    // more than the server. It is told to read again.
    let far = Place {
        clock: place.clock + 9,
        ..place
    };
    let (_, watched) = open()
        .await
        .watch(&[(general, Some(far))], None)
        .await
        .unwrap();
    assert!(watched[0].reset);
    let ahead = open().await.watch(&from, Some(revision + 1)).await;
    assert_eq!(ahead.err(), Some(Error::ResetRequired));
    server.shutdown().await;
}
