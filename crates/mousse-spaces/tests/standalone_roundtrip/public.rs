use super::*;
use spaces_client::Address;
use std::net::{IpAddr, SocketAddr, UdpSocket};

/// The address of the interface used for outbound traffic. No packet is sent.
fn lan_ip() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

async fn serve_public(keys: &Keys, root: &Path, bind: SocketAddr, host: &str) -> Running {
    let server = Server::bind_public(
        bind,
        host,
        Service::open(root).unwrap(),
        keys.cert.clone(),
        keys.tls.clone(),
        key(1),
        key(2).public_key(),
    )
    .await
    .unwrap();
    let endpoint = Endpoint::pinned(
        server.address().unwrap(),
        keys.ca.clone(),
        pin(&keys.cert).unwrap(),
        key(1).public_key(),
    );
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    Running {
        endpoint,
        stop,
        task,
    }
}

fn seed(root: &Path) -> Id {
    let mut store = Service::open(root).unwrap();
    store
        .create(&key(3), [1; 16], "Atlas", "Mina")
        .unwrap()
        .group
}

#[tokio::test]
async fn public_bind_serves_a_non_loopback_address() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let group = seed(root.path());
    let keys = Keys::for_names(vec![ip.to_string()]);
    let refused = Server::bind(
        SocketAddr::new(ip, 0),
        Service::open(root.path()).unwrap(),
        keys.cert.clone(),
        keys.tls.clone(),
        key(1),
        key(2).public_key(),
    )
    .await;
    assert_eq!(
        refused.err().map(|e| e.kind()),
        Some(std::io::ErrorKind::InvalidInput)
    );
    let running = serve_public(&keys, root.path(), SocketAddr::new(ip, 0), &ip.to_string()).await;
    let e = &running.endpoint;
    assert!(matches!(&e.address, Address::Socket(a) if !a.ip().is_loopback()));
    e.open(&key(3), group).await.unwrap();

    // Pinning and the server signing key stay mandatory off loopback.
    let mut wrong = e.clone();
    if let Trust::Pinned { spki, .. } = &mut wrong.trust {
        spki[0] ^= 1;
    }
    assert!(matches!(
        wrong.open(&key(3), group).await,
        Err(Error::Trust)
    ));
    wrong = e.clone();
    wrong.server = key(9).public_key();
    assert!(matches!(
        wrong.open(&key(3), group).await,
        Err(Error::Trust)
    ));
    // Public roots never vouch for a bare IP address or this private CA.
    wrong = e.clone();
    wrong.trust = Trust::WebPki { spki: None };
    assert!(matches!(
        wrong.open(&key(3), group).await,
        Err(Error::Trust)
    ));
    running.shutdown().await;
}

#[tokio::test]
async fn public_bind_serves_a_host_name() {
    let root = tempfile::tempdir().unwrap();
    let group = seed(root.path());
    let keys = Keys::for_names(vec!["localhost".to_owned()]);
    let running = serve_public(
        &keys,
        root.path(),
        "127.0.0.1:0".parse().unwrap(),
        "localhost",
    )
    .await;
    let Address::Socket(addr) = running.endpoint.address.clone() else {
        unreachable!()
    };
    let mut e = running.endpoint.clone();
    e.address = Address::Name {
        host: "localhost".into(),
        port: addr.port(),
    };
    e.open(&key(3), group).await.unwrap();

    // The certificate names the host, and the Host header must match it.
    let by_ip = running.endpoint.clone();
    assert!(matches!(
        by_ip.open(&key(3), group).await,
        Err(Error::Trust)
    ));
    // A private CA is not a WebPKI root, even with the right pin.
    e.trust = Trust::WebPki {
        spki: Some(pin(&keys.cert).unwrap()),
    };
    assert!(matches!(e.open(&key(3), group).await, Err(Error::Trust)));
    running.shutdown().await;
}
