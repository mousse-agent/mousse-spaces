//! Reactions over the wire: read and write, `gone` that keeps the session,
//! and the live event only for a client that declared `reactions-v1`.
use super::*;
use spaces_client::{Client, LiveEvent, SubscribeOptions, Subscription};

const WAIT: Duration = Duration::from_secs(20);
const QUIET: Duration = Duration::from_millis(300);

/// Mina (owner) and Jo (member) in one Group, served by a fresh listener.
async fn group(root: &Path, mina: &SoftwareKey, jo: &SoftwareKey) -> (Running, Id, Id) {
    let mut store = Service::open(root).unwrap();
    let g = store.create(mina, [1; 16], "Atlas", "Mina").unwrap();
    store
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
        .unwrap();
    drop(store);
    (Keys::generate().start(root).await, g.group, g.general)
}

async fn post(client: &mut Client<'_>, channel: Id, text: &str) -> Id {
    let draft = client.prepare(channel, text).unwrap();
    let id = draft.id();
    client
        .transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    id
}

async fn watch(client: Client<'_>, channel: Id) -> Subscription {
    let options = SubscribeOptions {
        channels: &[(channel, None)],
        revision: None,
        read_marks: &[],
    };
    client.subscribe_with(options).await.unwrap().0
}

/// The next reaction event, skipping everything else.
async fn reaction(sub: &mut Subscription) -> (Id, Id, u64) {
    loop {
        if let LiveEvent::Reaction {
            channel,
            message,
            version,
        } = timeout(WAIT, sub.next_live()).await.unwrap().unwrap()
        {
            return (channel, message, version);
        }
    }
}

/// No reaction event arrives for a while; other events may.
async fn no_reaction(sub: &mut Subscription) {
    while let Ok(event) = timeout(QUIET, sub.next_live()).await {
        assert!(!matches!(event.unwrap(), LiveEvent::Reaction { .. }));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reactions_are_read_written_and_told_to_watchers() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general) = group(root.path(), &mina, &jo).await;
    let e = &server.endpoint;
    let mut sub = watch(e.open(&jo, group).await.unwrap(), general).await;
    let mut m = e.open(&mina, group).await.unwrap();
    assert!(m.supports_reactions());
    let id = post(&mut m, general, "Hej").await;

    let entry = m.react(general, id, Some("👍")).await.unwrap();
    assert_eq!((entry.message, entry.version), (id, 1));
    assert_eq!(reaction(&mut sub).await, (general, id, 1));
    // The same write again: same version, nothing told.
    assert_eq!(m.react(general, id, Some("👍")).await.unwrap().version, 1);
    no_reaction(&mut sub).await;

    // Jo reads it; a message that does not exist is left out.
    let mut j = e.open(&jo, group).await.unwrap();
    let read = j.reactions(general, &[[9; 16], id]).await.unwrap();
    assert_eq!(read.len(), 1);
    let (emoji, people) = &read[0].reactions[0];
    assert_eq!(
        (read[0].reactions.len(), emoji.as_str(), people.len()),
        (1, "👍", 1)
    );

    // Reacting to a missing message is `gone`, and the session stays usable.
    assert!(matches!(
        j.react(general, [9; 16], Some("👍")).await,
        Err(Error::Gone)
    ));
    assert_eq!(j.react(general, id, Some("🎉")).await.unwrap().version, 2);
    assert_eq!(reaction(&mut sub).await, (general, id, 2));
    // What the bridge refuses never reaches the server.
    assert!(matches!(
        j.react(general, id, Some("+1")).await,
        Err(Error::Invalid)
    ));
    assert!(matches!(
        j.reactions(general, &[]).await,
        Err(Error::Invalid)
    ));
    assert!(matches!(
        j.reactions(general, &[id, id]).await,
        Err(Error::Invalid)
    ));
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_without_the_feature_gets_update_required_and_no_event() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general) = group(root.path(), &mina, &jo).await;
    // An older client declares nothing, so it hears no echo either.
    let mut older = server.endpoint.clone();
    older.declare_features = false;
    let mut sub = older
        .open(&jo, group)
        .await
        .unwrap()
        .subscribe(&[(general, 0)])
        .await
        .unwrap()
        .0;
    let mut j = older.open(&jo, group).await.unwrap();
    assert!(!j.supports_reactions());
    assert!(matches!(
        j.reactions(general, &[[1; 16]]).await,
        Err(Error::UpdateRequired)
    ));
    assert!(matches!(
        j.react(general, [1; 16], Some("👍")).await,
        Err(Error::UpdateRequired)
    ));

    let mut m = server.endpoint.open(&mina, group).await.unwrap();
    let id = post(&mut m, general, "Hej").await;
    m.react(general, id, Some("👍")).await.unwrap();
    // The message arrives; the reaction event never does, and nothing the
    // older client cannot read breaks its watch.
    match timeout(WAIT, sub.next()).await.unwrap().unwrap() {
        spaces_client::Event::Message { message, .. } => assert_eq!(message.text, "Hej"),
        _ => panic!("expected the message"),
    }
    let second = post(&mut m, general, "Again").await;
    m.react(general, second, Some("👍")).await.unwrap();
    match timeout(WAIT, sub.next()).await.unwrap().unwrap() {
        spaces_client::Event::Message { message, .. } => assert_eq!(message.text, "Again"),
        _ => panic!("expected the second message"),
    }
    server.shutdown().await;
}
