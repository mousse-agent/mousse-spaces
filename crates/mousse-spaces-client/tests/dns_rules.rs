//! A server trusted by host name is held to the link address rules at every
//! connection: its name is resolved, each address checked, and only allowed
//! ones dialed, on the network it was reviewed on. An address literal is
//! unaffected.
mod common;

use common::{key, lan_ip, serve, serve_named};
use mousse_spaces_client::{Address, Endpoint, Reach, Trust};
use spaces_client::Error;
use spaces_store::Service;

/// Whether `e` reached its server: any answer but a refusal to connect.
async fn connects(e: &Endpoint) -> Result<(), Error> {
    match e.add_device(&key(9), [1; 16], [2; 16]).await {
        Err(err @ (Error::Blocked | Error::Transport | Error::Trust)) => Err(err),
        _ => Ok(()),
    }
}

/// The test server `e` under `host`, trusted by its leaf pin.
fn named(e: &Endpoint, host: &str, reach: Reach) -> Endpoint {
    let (Address::Socket(at), Trust::Pinned { spki, .. }) = (&e.address, &e.trust) else {
        panic!("a pinned test server on an address")
    };
    Endpoint {
        address: Address::Name {
            host: host.into(),
            port: at.port(),
        },
        trust: Trust::Pinned {
            ca: Vec::new(),
            spki: *spki,
        },
        server: e.server,
        declare_features: true,
        reach,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trusted_name_is_reached_only_at_allowed_addresses() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let data = tempfile::tempdir().unwrap();
    // The server expects to be dialed by this name; what it resolves to
    // changes below.
    let name = "spaces.dns-rules.invalid";
    let (e, stop, task) = serve_named(Service::open(data.path()).unwrap(), ip, name).await;

    // It resolves to an allowed address: the server is reached there.
    let good = name;
    spaces_client::resolve_name_for_tests(good, vec![ip]);
    assert_eq!(
        connects(&named(&e, good, Reach::Checked { private: true })).await,
        Ok(())
    );
    // Reviewed as public, the same private address is never reached.
    assert_eq!(
        connects(&named(&e, good, Reach::Checked { private: false })).await,
        Err(Error::Blocked)
    );

    // Later it resolves to a blocked address: refused before dialing.
    let turned = name;
    for blocked in ["127.0.0.1", "169.254.169.254"] {
        spaces_client::resolve_name_for_tests(turned, vec![blocked.parse().unwrap()]);
        assert_eq!(
            connects(&named(&e, turned, Reach::Checked { private: true })).await,
            Err(Error::Blocked),
            "{blocked}"
        );
    }
    // A blocked address beside the allowed one is dropped, not dialed.
    spaces_client::resolve_name_for_tests(turned, vec!["127.0.0.1".parse().unwrap(), ip]);
    assert_eq!(
        connects(&named(&e, turned, Reach::Checked { private: true })).await,
        Ok(())
    );

    let _ = stop.send(());
    let _ = task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pinned_address_literal_is_not_checked_again() {
    let data = tempfile::tempdir().unwrap();
    let (e, stop, task) = serve(Service::open(data.path()).unwrap()).await;
    // On loopback, which the rules would refuse for a name.
    for reach in [Reach::Any, Reach::Checked { private: false }] {
        let literal = Endpoint { reach, ..e.clone() };
        assert_eq!(connects(&literal).await, Ok(()), "{reach:?}");
    }

    let _ = stop.send(());
    let _ = task.await;
}
