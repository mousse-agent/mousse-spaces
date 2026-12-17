use mousse_spaces::Server;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use spaces_client::{pin, Endpoint};
use spaces_store::{Service, SoftwareKey};
#[cfg(unix)]
use std::{fs, path::Path};
use tokio::sync::oneshot;

pub fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

#[allow(dead_code)]
pub async fn serve(
    store: Service,
) -> (
    Endpoint,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let issuer_key = KeyPair::generate().unwrap();
    let root = ca.self_signed(&issuer_key).unwrap();
    let tls = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .signed_by(&tls, &Issuer::new(ca, issuer_key))
        .unwrap();
    let server = Server::bind(
        "127.0.0.1:0".parse().unwrap(),
        store,
        cert.der().to_vec(),
        tls.serialize_der(),
        key(1),
        key(2).public_key(),
    )
    .await
    .unwrap();
    let endpoint = Endpoint::pinned(
        server.address().unwrap(),
        root.der().to_vec(),
        pin(cert.der()).unwrap(),
        key(1).public_key(),
    );
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    (endpoint, stop, task)
}

/// The address of the interface used for outbound traffic. No packet is sent.
#[allow(dead_code)]
pub fn lan_ip() -> Option<std::net::IpAddr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

/// Serve on this machine's LAN address with a pinned private CA.
#[allow(dead_code)]
pub async fn serve_lan(
    store: Service,
    ip: std::net::IpAddr,
) -> (
    Endpoint,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let issuer_key = KeyPair::generate().unwrap();
    let root = ca.self_signed(&issuer_key).unwrap();
    let tls = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec![ip.to_string()])
        .unwrap()
        .signed_by(&tls, &Issuer::new(ca, issuer_key))
        .unwrap();
    let server = Server::bind_public(
        std::net::SocketAddr::new(ip, 0),
        &ip.to_string(),
        store,
        cert.der().to_vec(),
        tls.serialize_der(),
        key(1),
        key(2).public_key(),
    )
    .await
    .unwrap();
    let endpoint = Endpoint::pinned(
        server.address().unwrap(),
        root.der().to_vec(),
        pin(cert.der()).unwrap(),
        key(1).public_key(),
    );
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    (endpoint, stop, task)
}

#[cfg(unix)]
pub fn protect(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A loopback server with no creator and one live creator code.
#[allow(dead_code)]
pub async fn serve_unclaimed(
    store: Service,
) -> (
    Endpoint,
    mousse_spaces::CreatorCode,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let issuer_key = KeyPair::generate().unwrap();
    let root = ca.self_signed(&issuer_key).unwrap();
    let tls = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .signed_by(&tls, &Issuer::new(ca, issuer_key))
        .unwrap();
    let server = Server::bind(
        "127.0.0.1:0".parse().unwrap(),
        store,
        cert.der().to_vec(),
        tls.serialize_der(),
        key(1),
        None,
    )
    .await
    .unwrap();
    let code = server
        .issue_creator_code(Box::new(|_| Ok(())))
        .await
        .unwrap();
    let endpoint = Endpoint::pinned(
        server.address().unwrap(),
        root.der().to_vec(),
        pin(cert.der()).unwrap(),
        key(1).public_key(),
    );
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    (endpoint, code, stop, task)
}
