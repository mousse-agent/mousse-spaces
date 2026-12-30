//! A person claims creator rights on an unclaimed server from a setup link
//! and a one-use code, then creates a Group there.
use mousse_spaces::{CreatorCode, Server};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use spaces_client::{pin, ClaimState, Endpoint, Error};
use spaces_core::{wire::Owner, PublicKey};
use spaces_store::{Service, SoftwareKey};
use std::sync::{Arc, Mutex};
use tokio::{sync::oneshot, task::JoinHandle};

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

struct Running {
    endpoint: Endpoint,
    code: CreatorCode,
    saved: Arc<Mutex<Vec<PublicKey>>>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<std::io::Result<()>>,
    _root: tempfile::TempDir,
}

async fn unclaimed() -> Running {
    unclaimed_in(tempfile::tempdir().unwrap()).await
}

async fn unclaimed_in(root: tempfile::TempDir) -> Running {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.distinguished_name
        .push(DnType::CommonName, "Pairing test CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let authority = KeyPair::generate().unwrap();
    let root_cert = ca.self_signed(&authority).unwrap();
    let issuer = Issuer::new(ca, authority);
    let tls = KeyPair::generate().unwrap();
    let mut leaf = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    leaf.extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let cert = leaf.signed_by(&tls, &issuer).unwrap().der().to_vec();

    let server = Server::bind(
        "127.0.0.1:0".parse().unwrap(),
        Service::open(root.path()).unwrap(),
        cert.clone(),
        tls.serialize_der(),
        key(1),
        None,
    )
    .await
    .unwrap();
    let saved = Arc::new(Mutex::new(Vec::new()));
    let sink = saved.clone();
    let code = server
        .issue_creator_code(Box::new(move |k| {
            sink.lock().unwrap().push(k);
            Ok(())
        }))
        .await
        .unwrap();
    // One live code at a time.
    assert!(server
        .issue_creator_code(Box::new(|_| Ok(())))
        .await
        .is_err());
    let endpoint = Endpoint::pinned(
        server.address().unwrap(),
        root_cert.der().to_vec(),
        pin(&cert).unwrap(),
        key(1).public_key(),
    );
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    Running {
        endpoint,
        code,
        saved,
        stop,
        task,
        _root: root,
    }
}

impl Running {
    async fn claim(
        &self,
        endpoint: &Endpoint,
        code: &str,
        creator: &SoftwareKey,
    ) -> Result<(), Error> {
        endpoint
            .claim_creator(&self.code.link, code, creator, [9; 16], || Ok(()))
            .await
    }
    async fn shutdown(self) {
        self.stop.send(()).unwrap();
        self.task.await.unwrap().unwrap();
    }
}

fn wrong(code: &str) -> String {
    let mut chars: Vec<char> = code.chars().collect();
    let last = chars.len() - 1;
    chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
    chars.into_iter().collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claimed_creator_creates_a_group() {
    let s = unclaimed().await;
    let e = &s.endpoint;
    let creator = key(2);
    let owner = key(3);
    let review = e.review_setup_link(&s.code.link).unwrap();
    assert!(review.matches);
    assert_eq!(review.host, "127.0.0.1");
    assert!(!format!("{:?}", s.code).contains(s.code.code.as_str()));

    // Without a claim nobody is the creator.
    let owner_record = || Owner::new([1; 16], "Atlas".into(), "Mina".into(), &owner);
    assert!(matches!(
        e.create(&creator, [1; 16], owner_record()).await,
        Err(Error::Denied)
    ));

    assert_eq!(e.claim_status(&creator).await, Ok(ClaimState::NotInstalled));
    // The client must save the key and claim before it sends the finish.
    assert_eq!(
        e.claim_creator(&s.code.link, &s.code.code, &creator, [9; 16], || Err(
            Error::Outbox
        ))
        .await,
        Err(Error::Outbox)
    );
    assert_eq!(e.claim_status(&creator).await, Ok(ClaimState::NotInstalled));
    s.claim(e, &s.code.code, &creator).await.unwrap();
    assert_eq!(*s.saved.lock().unwrap(), [creator.public_key()]);
    // After a lost finish reply, the same key proves the claim is installed.
    assert_eq!(e.claim_status(&creator).await, Ok(ClaimState::Installed));
    assert_eq!(e.claim_status(&key(4)).await, Ok(ClaimState::NotInstalled));
    let created = e.create(&creator, [1; 16], owner_record()).await.unwrap();
    let client = e.open(&owner, created.group).await.unwrap();
    assert_eq!(client.member(), created.owner);

    // The code is single use, even for the same key.
    assert_eq!(
        s.claim(e, &s.code.code, &creator).await,
        Err(Error::Pairing)
    );
    assert_eq!(s.claim(e, &s.code.code, &key(4)).await, Err(Error::Pairing));
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_code_wrong_pin_and_wrong_server_key_never_claim() {
    let s = unclaimed().await;
    let e = &s.endpoint;
    let creator = key(2);

    // A wrong code spends one attempt and confirms nothing.
    assert_eq!(
        s.claim(e, &wrong(&s.code.code), &creator).await,
        Err(Error::Pairing)
    );
    assert!(s.saved.lock().unwrap().is_empty());

    // A link that names another TLS pin or server key is refused before contact.
    let mut pinned = e.clone();
    if let spaces_client::Trust::Pinned { spki, .. } = &mut pinned.trust {
        spki[0] ^= 1;
    }
    assert!(!pinned.review_setup_link(&s.code.link).unwrap().matches);
    assert_eq!(
        s.claim(&pinned, &s.code.code, &creator).await,
        Err(Error::Trust)
    );
    let mut other = e.clone();
    other.server = key(5).public_key();
    assert_eq!(
        s.claim(&other, &s.code.code, &creator).await,
        Err(Error::Trust)
    );
    // The server key cannot claim itself.
    assert_eq!(s.claim(e, &s.code.code, &key(1)).await, Err(Error::Pairing));

    // The code still works after those failures, within its five attempts.
    s.claim(e, &s.code.code, &creator).await.unwrap();
    assert_eq!(*s.saved.lock().unwrap(), [creator.public_key()]);
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn five_failed_attempts_retire_the_code() {
    let s = unclaimed().await;
    let e = &s.endpoint;
    for _ in 0..5 {
        assert_eq!(
            s.claim(e, &wrong(&s.code.code), &key(2)).await,
            Err(Error::Pairing)
        );
    }
    assert_eq!(s.claim(e, &s.code.code, &key(2)).await, Err(Error::Pairing));
    assert!(s.saved.lock().unwrap().is_empty());
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_requests_refuse_only_the_creator_key_when_one_is_set() {
    // No creator yet: a Group provisioned locally still takes new devices.
    let root = tempfile::tempdir().unwrap();
    let local = Service::open(root.path())
        .unwrap()
        .create(&key(8), [5; 16], "Local", "Ana")
        .unwrap();
    let s = unclaimed_in(root).await;
    let e = &s.endpoint;
    assert!(e
        .add_device(&key(6), local.group, local.owner)
        .await
        .is_ok());

    // With a creator set, the creator key cannot apply; any other key can.
    let (creator, owner) = (key(2), key(3));
    s.claim(e, &s.code.code, &creator).await.unwrap();
    let g = e
        .create(
            &creator,
            [1; 16],
            Owner::new([1; 16], "Atlas".into(), "Mina".into(), &owner),
        )
        .await
        .unwrap();
    assert_eq!(
        e.add_device(&creator, g.group, g.owner).await,
        Err(Error::Denied)
    );
    assert!(e.add_device(&key(7), g.group, g.owner).await.is_ok());
    s.shutdown().await;
}

/// A client that pages device requests reaches every one, past the 64 one
/// reply holds. Only the member's own device lists them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_pages_through_every_waiting_device() {
    let root = tempfile::tempdir().unwrap();
    let local = Service::open(root.path())
        .unwrap()
        .create(&key(8), [5; 16], "Local", "Ana")
        .unwrap();
    let s = unclaimed_in(root).await;
    let e = &s.endpoint;
    let mut asked = Vec::new();
    for n in 0..130u16 {
        let mut secret = [0x44; 32];
        secret[..2].copy_from_slice(&n.to_be_bytes());
        let applicant = SoftwareKey::from_secret_bytes(&secret).unwrap();
        asked.push(
            e.add_device(&applicant, local.group, local.owner)
                .await
                .unwrap()
                .id,
        );
    }
    asked.sort_unstable();
    let ana = key(8);
    let mut client = e.open(&ana, local.group).await.unwrap();
    let first = client.devices(None, false).await.unwrap();
    assert_eq!(first.requests.len(), 64);
    let mut seen = first.requests.iter().map(|r| r.id).collect::<Vec<_>>();
    let mut at = first.requests_next;
    while let Some(cursor) = at {
        let page = client
            .devices_with(None, false, Some(cursor))
            .await
            .unwrap();
        assert!(page.requests.len() <= 64);
        seen.extend(page.requests.iter().map(|r| r.id));
        at = page.requests_next;
    }
    assert_eq!(seen, asked);
    s.shutdown().await;
}
