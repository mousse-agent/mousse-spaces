//! No usage counts: a socket sends as many requests as it likes, and one
//! address looks up its join requests as often as it likes. Authorization
//! still refuses outsiders.
use super::*;

/// Four times the 256 requests a socket once allowed.
const REQUESTS: usize = 1_000;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_socket_answers_every_request_and_stays_open() {
    let root = tempfile::tempdir().unwrap();
    let owner = key(3);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&owner, [1; 16], "Atlas", "Owner").unwrap();
    drop(store);
    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let mut client = e.open(&owner, g.group).await.unwrap();
    let draft = client.prepare(g.general, "hello").unwrap();
    let head = client
        .transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap()
        .seq;
    for n in 0..REQUESTS {
        let page = client.history(g.general, None).await.unwrap();
        assert_eq!(page.head, head, "request {n} is answered");
    }
    // Still the same socket: one more request is answered.
    assert_eq!(client.group_info().await.unwrap().name, "Atlas");
    // Someone who is not a member is still refused.
    assert!(matches!(e.open(&key(5), g.group).await, Err(Error::Denied)));
    drop(client);
    server.shutdown().await;
}
