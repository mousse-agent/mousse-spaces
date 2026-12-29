//! A client from before `watch-changes` keeps exactly today's watch: a
//! `changed` event names what it gained and lost, from a set the server
//! keeps of up to 1,024 channels, and past that the watch is reset. The
//! client declares every feature but that one, on the test's own thread.
use mousse_spaces::Server;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use spaces_client::{pin, Endpoint, Error, LiveEvent, SubscribeOptions};
use spaces_core::{wire::Action, Selection};
use spaces_store::{Service, SoftwareKey};
use std::time::Duration;
use tokio::time::timeout;

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_watch_is_told_its_changes_and_reset_past_its_set() {
    use spaces_core::wire;
    spaces_client::set_hello_names_on_this_thread(Some(&[
        wire::FEATURE_RETENTION_FLOOR,
        wire::FEATURE_LIVE_ANNOTATIONS,
        wire::FEATURE_DEVICE_ADDED_AT,
        wire::FEATURE_READ_SYNC,
        wire::FEATURE_INACTIVE_BOTS,
        wire::FEATURE_LIVE_REAUTH,
        wire::FEATURE_WATCH_RESUME,
        wire::FEATURE_ROLES,
        wire::FEATURE_PRIVATE,
        wire::FEATURE_PERSONAL,
        wire::FEATURE_UNBOUNDED,
        wire::FEATURE_DEVICE_REQUEST_PAGES,
    ]));
    let root = tempfile::tempdir().unwrap();
    let g = Service::open(root.path())
        .unwrap()
        .create(&key(8), [5; 16], "Local", "Ana")
        .unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.distinguished_name
        .push(DnType::CommonName, "Watch test CA");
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
    let e = Endpoint::pinned(
        server.address().unwrap(),
        root_cert.der().to_vec(),
        pin(&cert).unwrap(),
        key(1).public_key(),
    );
    let (stop, rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));

    let ana = key(8);
    let mut writer = e.open(&ana, g.group).await.unwrap();
    let watch = || async {
        e.open(&ana, g.group)
            .await
            .unwrap()
            .subscribe_with(SubscribeOptions {
                channels: &[(g.general, Some(0))],
                revision: None,
                read_marks: &[],
            })
            .await
            .unwrap()
            .0
    };
    let create = |name: &str| {
        Action::CreateChannel(Selection {
            name: name.into(),
            members: vec![g.owner],
            bots: vec![],
        })
    };
    // Under the bound: the new channel is named, as before.
    let mut sub = watch().await;
    let room = writer
        .command([0x31; 16], create("Room"))
        .await
        .unwrap()
        .unwrap();
    match timeout(Duration::from_secs(5), sub.next_live())
        .await
        .unwrap()
        .unwrap()
    {
        LiveEvent::Changed {
            channels_added,
            channels_removed,
            ..
        } => {
            assert_eq!(channels_added, vec![room]);
            assert!(channels_removed.is_empty());
        }
        _ => panic!("expected a change"),
    }
    // Past 1,024 channels: the next change resets the watch.
    {
        let file = root.path().join("spaces").join(hex::encode(g.group));
        let mut db = rusqlite::Connection::open(file.join("space.sqlite")).unwrap();
        db.busy_timeout(Duration::from_secs(5)).unwrap();
        let tx = db.transaction().unwrap();
        for n in 0..1100u64 {
            let mut id = [0xc0; 16];
            id[..8].copy_from_slice(&n.to_be_bytes());
            tx.execute(
                "INSERT INTO channels(id,name,is_general,creator) VALUES(?,?,0,?)",
                rusqlite::params![id, format!("filled {n}"), g.owner],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO channel_members VALUES(?,?)",
                rusqlite::params![id, g.owner],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    let mut sub = watch().await;
    writer
        .command([0x32; 16], create("One more"))
        .await
        .unwrap()
        .unwrap();
    let next = timeout(Duration::from_secs(5), sub.next_live())
        .await
        .unwrap();
    assert_eq!(next.err(), Some(Error::ResetRequired));
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}
