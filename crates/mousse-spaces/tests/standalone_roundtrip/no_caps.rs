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

/// Ten times the 20 lookups an address once had per minute.
const FINDS: usize = 200;
/// Lookups at once.
const WAVE: usize = 20;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_address_finds_its_request_as_often_as_it_asks() {
    let root = tempfile::tempdir().unwrap();
    let owner = key(3);
    let guest = key(4);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&owner, [1; 16], "Atlas", "Owner").unwrap();
    drop(store);
    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let mut admin = e.open(&owner, g.group).await.unwrap();
    let invite = admin
        .command([4; 16], Action::Invite(now().unwrap() + 600_000))
        .await
        .unwrap()
        .unwrap();
    let claim = e.join(&guest, g.group, invite, "Jo").await.unwrap();
    // Every lookup comes from 127.0.0.1, each on its own socket, within
    // seconds. Waves keep the sockets waiting to be accepted within the
    // listen backlog of a loaded test machine.
    let mut found = Vec::new();
    for _ in 0..FINDS / WAVE {
        let wave = (0..WAVE).map(|_| e.find_pending(&guest, g.group, invite));
        found.extend(futures_util::future::join_all(wave).await);
    }
    assert_eq!(found.len(), FINDS);
    for (n, f) in found.into_iter().enumerate() {
        match f {
            Ok(spaces_client::Found::Request(p, PendingState::Pending)) => {
                assert_eq!(p.id, claim.id, "lookup {n}")
            }
            Ok(_) => panic!("lookup {n} did not find the request"),
            Err(err) => panic!("lookup {n} was refused: {err:?}"),
        }
    }
    // A lookup still finds only the proving key's own request for that invite.
    assert!(matches!(
        e.find_pending(&guest, g.group, [9; 16]).await,
        Ok(spaces_client::Found::None)
    ));
    assert!(matches!(
        e.find_pending(&key(5), g.group, invite).await,
        Ok(spaces_client::Found::None)
    ));
    drop(admin);
    server.shutdown().await;
}
