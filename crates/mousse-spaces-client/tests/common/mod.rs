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
    let endpoint = Endpoint {
        address: server.address().unwrap(),
        ca: root.der().to_vec(),
        spki: pin(cert.der()).unwrap(),
        server: key(1).public_key(),
    };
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
