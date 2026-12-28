//! Reaching a server a link names dials only the addresses the address rules
//! checked: the host name stays the TLS name and is not resolved again.
mod common;

use common::serve_named;
use mousse_spaces_client::{Address, Endpoint, Trust};
use spaces_store::Service;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_dials_only_the_checked_addresses() {
    let data = tempfile::tempdir().unwrap();
    // The server expects to be dialed by that name.
    let host = "spaces.dns-pin.invalid";
    let loopback = std::net::IpAddr::from([127, 0, 0, 1]);
    let (e, stop, task) = serve_named(Service::open(data.path()).unwrap(), loopback, host).await;
    let Address::Socket(at) = e.address else {
        panic!("a test server on an address")
    };
    let Trust::Pinned { spki, .. } = e.trust else {
        panic!("a pinned test server")
    };
    let fingerprint = e.server.fingerprint();
    // A name no resolver answers (RFC 6761), and the leaf pin a link gives.
    let name = Address::Name {
        host: host.into(),
        port: at.port(),
    };
    let leaf = Trust::Pinned {
        ca: Vec::new(),
        spki,
    };

    // The checked address is the one dialed, under the name.
    let found = Endpoint::discover(name.clone(), leaf.clone(), fingerprint, Some(&[at]))
        .await
        .unwrap();
    assert_eq!(found.server, e.server);
    assert_eq!(found.address, name);
    // Left to resolve the name itself, it finds nothing: above, no resolver
    // was asked.
    assert!(matches!(
        Endpoint::discover(name.clone(), leaf.clone(), fingerprint, None).await,
        Err(spaces_client::Error::Transport)
    ));
    // A checked address that does not answer is not replaced by another.
    let dead = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    assert!(matches!(
        Endpoint::discover(name.clone(), leaf.clone(), fingerprint, Some(&[dead])).await,
        Err(spaces_client::Error::Transport)
    ));
    // No checked address at all dials nothing.
    assert!(matches!(
        Endpoint::discover(name, leaf, fingerprint, Some(&[])).await,
        Err(spaces_client::Error::Transport)
    ));

    let _ = stop.send(());
    let _ = task.await;
}
