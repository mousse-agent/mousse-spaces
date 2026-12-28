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
    wrong.trust = Trust::WebPki {
        spki: None,
        roots: None,
    };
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
        roots: None,
    };
    assert!(matches!(e.open(&key(3), group).await, Err(Error::Trust)));
    running.shutdown().await;
}

/// A root CA, an intermediate and a leaf for `names`. `cert` is the chain
/// file the server loads: the leaf DER followed by the intermediate DER.
fn chained(names: Vec<String>) -> (Keys, Vec<u8>) {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.distinguished_name.push(DnType::CommonName, "Test root");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let root_key = KeyPair::generate().unwrap();
    let root = ca.self_signed(&root_key).unwrap();
    let root_issuer = Issuer::new(ca, root_key);
    let mut mid = CertificateParams::new(Vec::<String>::new()).unwrap();
    mid.distinguished_name
        .push(DnType::CommonName, "Test intermediate");
    mid.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    mid.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let mid_key = KeyPair::generate().unwrap();
    let mid_cert = mid.signed_by(&mid_key, &root_issuer).unwrap();
    let mid_issuer = Issuer::new(mid, mid_key);
    let tls = KeyPair::generate().unwrap();
    let mut leaf = CertificateParams::new(names).unwrap();
    leaf.extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let leaf = leaf.signed_by(&tls, &mid_issuer).unwrap();
    let mut chain = leaf.der().to_vec();
    chain.extend_from_slice(mid_cert.der());
    let keys = Keys {
        ca: root.der().to_vec(),
        cert: chain,
        tls: tls.serialize_der(),
    };
    (keys, leaf.der().to_vec())
}

#[tokio::test]
async fn web_pki_accepts_a_host_name_behind_an_intermediate() {
    let root = tempfile::tempdir().unwrap();
    let group = seed(root.path());
    let (keys, leaf) = chained(vec!["localhost".to_owned()]);
    let server = Server::bind_public(
        "127.0.0.1:0".parse().unwrap(),
        "localhost",
        Service::open(root.path()).unwrap(),
        keys.cert.clone(),
        keys.tls.clone(),
        key(1),
        key(2).public_key(),
    )
    .await
    .unwrap();
    let port = server.address().unwrap().port();
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    let mut e = Endpoint {
        address: Address::Name {
            host: "localhost".into(),
            port,
        },
        trust: Trust::WebPki {
            spki: None,
            roots: Some(vec![keys.ca.clone()]),
        },
        server: key(1).public_key(),
        declare_features: true,
        reach: spaces_client::Reach::Any,
    };
    e.open(&key(3), group).await.unwrap();
    // An optional pin is still enforced when given.
    e.trust = Trust::WebPki {
        spki: Some(pin(&leaf).unwrap()),
        roots: Some(vec![keys.ca.clone()]),
    };
    e.open(&key(3), group).await.unwrap();
    e.trust = Trust::WebPki {
        spki: Some([0; 32]),
        roots: Some(vec![keys.ca.clone()]),
    };
    assert!(matches!(e.open(&key(3), group).await, Err(Error::Trust)));
    // The server signing key is checked under WebPKI as well.
    e.trust = Trust::WebPki {
        spki: None,
        roots: Some(vec![keys.ca.clone()]),
    };
    e.server = key(9).public_key();
    assert!(matches!(e.open(&key(3), group).await, Err(Error::Trust)));
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn host_header_ignores_ascii_case_and_is_checked_after_tls() {
    let root = tempfile::tempdir().unwrap();
    let group = seed(root.path());
    let keys = Keys::for_names(vec!["localhost".to_owned()]);
    let named = |e: &Endpoint, host: &str| {
        let Address::Socket(addr) = e.address else {
            unreachable!()
        };
        let mut e = e.clone();
        e.address = Address::Name {
            host: host.into(),
            port: addr.port(),
        };
        e
    };
    let running = serve_public(
        &keys,
        root.path(),
        "127.0.0.1:0".parse().unwrap(),
        "LocalHost",
    )
    .await;
    named(&running.endpoint, "LOCALHOST")
        .open(&key(3), group)
        .await
        .unwrap();
    running.shutdown().await;

    // TLS accepts `localhost`, but the server expects another Host.
    let running = serve_public(
        &keys,
        root.path(),
        "127.0.0.1:0".parse().unwrap(),
        "spaces.example",
    )
    .await;
    assert!(matches!(
        named(&running.endpoint, "localhost")
            .open(&key(3), group)
            .await,
        Err(Error::Transport)
    ));
    running.shutdown().await;
}
