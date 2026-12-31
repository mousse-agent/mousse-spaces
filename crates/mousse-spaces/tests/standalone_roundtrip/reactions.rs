//! Reactions over the wire: written, told to who watches, and `gone`, which
//! keeps the session.
use super::{
    live::{group, heard, next, watch},
    messages::say,
    *,
};
use spaces_client::{messages::Post, LiveEvent, Subscription};

/// The message as a watch tells of it again. Nothing else happens meanwhile.
async fn told(sub: &mut Subscription) -> Post {
    match next(sub).await.unwrap() {
        LiveEvent::Messages { mut posts, .. } if posts.len() == 1 => posts.remove(0),
        _ => panic!("expected one message"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reactions_are_written_and_told_to_watchers() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let (server, group, general, jo_id) = group(root.path(), &mina, &jo).await;
    let e = &server.endpoint;
    let mut sub = watch(e, &jo, group, general).await;
    let mut m = e.open(&mina, group).await.unwrap();
    let id = say(&mut m, general, "Hej", None).await.id();
    assert_eq!(heard(&mut sub, 1).await.unwrap(), [(1, "Hej".into())]);

    let reacted = m.react(general, id, "👍", true).await.unwrap();
    let mina_id = m.member();
    assert_eq!(reacted.reactions, [("👍".into(), vec![mina_id])]);
    assert_eq!(told(&mut sub).await, reacted);
    // The same write again: nothing changed, nothing told.
    assert_eq!(m.react(general, id, "👍", true).await.unwrap(), reacted);

    // Reacting to a missing message is `gone`, and the session stays usable.
    let mut j = e.open(&jo, group).await.unwrap();
    let gone = j.react(general, [9; 16], "👍", true).await;
    assert!(matches!(gone, Err(Error::Gone)));
    // What the bridge refuses never reaches the server.
    let refused = j.react(general, id, "+1", true).await;
    assert!(matches!(refused, Err(Error::Invalid)));
    // Jo puts one on it and takes it off again.
    let two = j.react(general, id, "🎉", true).await.unwrap();
    assert_eq!(two.reactions[1], ("🎉".into(), vec![jo_id]));
    assert_eq!(told(&mut sub).await, two);
    let one = j.react(general, id, "🎉", false).await.unwrap();
    assert_eq!(one.reactions, reacted.reactions);
    assert_eq!(told(&mut sub).await, one);
    server.shutdown().await;
}
