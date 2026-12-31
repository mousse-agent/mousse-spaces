mod common;

use common::{key, serve, serve_relayed};
use mousse_spaces_client::{
    Endpoint, Enrollment, Id, Operation, Profile, PublicKey, Purpose, RawSignature, SignerError,
    SpaceRecord, SpaceSigner, Trust, LIMIT,
};
use rusqlite::Connection;
use serde_json::json;
use spaces_store::{Service, SoftwareKey};
use std::{
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        Arc,
    },
    time::Duration,
};

#[derive(Default)]
struct Calls {
    opens: AtomicUsize,
    messages: AtomicUsize,
    /// Commands: only the Group's genesis, which its owner's first list
    /// signs once for a Group made without this client.
    commands: AtomicUsize,
    /// Seal-key enrollment: a list enrolls this device once it sees the
    /// Group's verified genesis (`groups::look`), as intended.
    enrolls: AtomicUsize,
}

// Simulate a device that returns DER and never exports its private key.
struct Device {
    group: Id,
    key: SoftwareKey,
    calls: Arc<Calls>,
}

impl SpaceSigner for Device {
    fn public_key(&self) -> PublicKey {
        self.key.public_key()
    }

    fn sign(&self, record: &SpaceRecord) -> Result<RawSignature, SignerError> {
        assert_eq!(record.group(), self.group);
        let count = match record.purpose() {
            Purpose::Open => &self.calls.opens,
            Purpose::Message => &self.calls.messages,
            Purpose::Command => &self.calls.commands,
            Purpose::Enroll => &self.calls.enrolls,
        };
        count.fetch_add(1, SeqCst);
        let der = self.key.sign_raw(record.as_bytes()).to_der();
        RawSignature::from_der(&der).map_err(|_| SignerError("invalid signature".into()))
    }
}

fn movable<T: Send>(value: T) -> T {
    value
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_profiles_isolate_positions_and_retry_the_same_message() {
    let cwd = std::env::current_dir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    for root in [&first, &second] {
        common::protect(root.path(), 0o700);
    }
    let mut store = Service::open(data.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (endpoint, stop, task) = serve(store).await;
    let calls = Arc::new(Calls::default());
    let open = |root: &Path, id: u8, server: &Endpoint| {
        let signer = Box::new(Device {
            group: g.group,
            key: key(3),
            calls: calls.clone(),
        });
        Profile::open(
            root,
            [id; 16],
            server.clone(),
            vec![Enrollment {
                group: g.group,
                signer,
            }],
        )
    };
    assert!(open(Path::new("."), 1, &endpoint).is_err());
    let mut wrong = endpoint.clone();
    if let Trust::Pinned { spki, .. } = &mut wrong.trust {
        spki[0] ^= 1;
    }
    let mut untrusted = open(first.path(), 1, &wrong).unwrap();
    let listed = untrusted.request(Operation::List, "{}").await.unwrap();
    assert_eq!(listed["groups"][0]["unreachable"], "trust_failed");
    assert_eq!(calls.opens.load(SeqCst), 0);
    drop(untrusted);

    let db_path = first.path().join("client.sqlite");
    let db = Connection::open(&db_path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER interrupt_ack BEFORE UPDATE OF seq ON drafts
        BEGIN SELECT RAISE(ABORT,'interrupted'); END;",
    )
    .unwrap();
    drop(db);

    let mut a = open(first.path(), 1, &endpoint).unwrap();
    let mut b = open(second.path(), 2, &endpoint).unwrap();
    assert!(open(first.path(), 2, &endpoint).is_err());
    assert_eq!(
        a.request(Operation::List, &" ".repeat(LIMIT))
            .await
            .unwrap_err()
            .code(),
        "limit"
    );
    assert_eq!(
        a.request(Operation::List, r#"{"cursor":null}"#)
            .await
            .unwrap_err()
            .code(),
        "invalid_request"
    );
    let list = movable(a.request(Operation::List, "{}")).await.unwrap();
    let handle = &list["groups"][0]["groupId"];
    let other = b.request(Operation::List, "{}").await.unwrap();
    let second_handle = &other["groups"][0]["groupId"];
    assert_ne!(handle, second_handle);
    let info = json!({"groupId":handle}).to_string();
    assert_eq!(
        b.request(Operation::Info, &info).await.unwrap_err().code(),
        "access_denied"
    );
    assert_eq!(
        a.request(Operation::Info, &info).await.unwrap()["members"][0]["name"],
        "Mina"
    );
    let target = |id: &serde_json::Value| {
        json!({"groupId":id, "channelId":hex::encode(g.general)}).to_string()
    };
    let send = |id: &serde_json::Value, text: &str| {
        json!({
            "groupId":id,"channelId":hex::encode(g.general),
            "text":text,"clientMessageId":"same-token","mentions":[]
        })
        .to_string()
    };
    let original = send(handle, "first");
    assert_eq!(
        a.request(Operation::Send, &original)
            .await
            .unwrap_err()
            .code(),
        "storage_unavailable"
    );
    drop(a);
    let db = Connection::open(&db_path).unwrap();
    let pending: Vec<u8> = db
        .query_row("SELECT record FROM drafts WHERE seq IS NULL", [], |r| {
            r.get(0)
        })
        .unwrap();
    db.execute_batch("DROP TRIGGER interrupt_ack").unwrap();
    drop(db);

    let mut a = open(first.path(), 1, &endpoint).unwrap();
    let page = a.request(Operation::Open, &target(handle)).await.unwrap();
    assert_eq!(page["head"], "1");
    // Both profiles are the same device and use the same client message ID. Each is told of its own send only.
    let asking = |id: &serde_json::Value| {
        json!({"groupId":id, "channelId":hex::encode(g.general), "clientMessageIds":["same-token"]})
            .to_string()
    };
    let named = |page: &serde_json::Value| -> Vec<serde_json::Value> {
        let rows = page["messages"].as_array().unwrap();
        rows.iter().map(|m| m["clientMessageId"].clone()).collect()
    };
    // Read as an older page, which leaves the read position alone.
    let older = |id: &serde_json::Value| {
        let mut older: serde_json::Value = serde_json::from_str(&asking(id)).unwrap();
        older["before"] = json!("2");
        older.to_string()
    };
    let mine = a.request(Operation::History, &older(handle)).await;
    assert_eq!(named(&mine.unwrap()), ["same-token"]);
    let theirs = b.request(Operation::History, &older(second_handle)).await;
    assert_eq!(named(&theirs.unwrap()), [json!(null)]);
    assert_eq!(
        a.request(Operation::Send, &send(handle, "changed"))
            .await
            .unwrap_err()
            .code(),
        "id_conflict"
    );
    let opens = calls.opens.load(SeqCst);
    let ack = a.request(Operation::Send, &original).await.unwrap();
    assert!(calls.opens.load(SeqCst) > opens);
    // The text is not stored, so each retry signs the same message again: the first send, the changed text, and this.
    assert_eq!(calls.messages.load(SeqCst), 3);
    // The one genesis the owner's first list signed, and nothing else.
    assert_eq!(calls.commands.load(SeqCst), 1);
    assert_eq!(ack["messageId"], page["messages"][0]["messageId"]);
    assert_eq!(ack["sequence"], "1");
    drop(a);
    let db = Connection::open(&db_path).unwrap();
    let recorded: Vec<u8> = db
        .query_row("SELECT record FROM drafts WHERE seq=1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(recorded, pending);
    drop(db);

    let mut a = open(first.path(), 1, &endpoint).unwrap();
    assert_eq!(
        a.request(Operation::ChannelInfo, &target(handle))
            .await
            .unwrap()["unread"],
        0
    );
    // Both profiles are the same member, so the server counts a's message as
    // b's own too. b's position is still its own: it has read nothing.
    assert_eq!(
        b.request(Operation::ChannelInfo, &target(second_handle))
            .await
            .unwrap()["unread"],
        0
    );
    drop(b);
    let positions: i64 = Connection::open(second.path().join("client.sqlite"))
        .unwrap()
        .query_row("SELECT count(*) FROM positions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(positions, 0);
    let mut b = open(second.path(), 2, &endpoint).unwrap();
    let another = b
        .request(Operation::Send, &send(second_handle, "second"))
        .await
        .unwrap();
    assert_eq!(another["sequence"], "2");
    assert_ne!(another["messageId"], ack["messageId"]);
    let mine = a.request(Operation::Open, &asking(handle)).await.unwrap();
    assert_eq!(named(&mine), [json!("same-token"), json!(null)]);
    let theirs = b.request(Operation::Open, &asking(second_handle)).await;
    assert_eq!(named(&theirs.unwrap()), [json!(null), json!("same-token")]);
    drop((a, b));
    for root in [&first, &second] {
        assert!(root.path().join("client.sqlite").is_file());
        for entry in std::fs::read_dir(root.path()).unwrap() {
            assert!(entry
                .unwrap()
                .file_name()
                .to_str()
                .unwrap()
                .starts_with("client.sqlite"));
        }
    }
    assert_eq!(std::env::current_dir().unwrap(), cwd);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// What a phone does when its app goes to the background, and when it is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_closes_the_kept_connections_also_one_in_use() {
    let data = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(dir.path(), 0o700);
    let mut store = Service::open(data.path()).unwrap();
    let mut enrollments = Vec::new();
    for (n, name) in [(1, "Atlas"), (2, "Beta")] {
        let g = store.create(&key(3), [n; 16], name, "Mina").unwrap();
        enrollments.push(Enrollment {
            group: g.group,
            signer: Box::new(key(3)),
        });
    }
    let (endpoint, stop, task, relay) = serve_relayed(store).await;
    let mut profile = Profile::open(dir.path(), [1; 16], endpoint, enrollments).unwrap();
    let connections = profile.connections();
    // A page of the list for each Group.
    let first = profile.request(Operation::List, "{}").await.unwrap();
    let next = json!({"cursor":first["next"]}).to_string();
    profile.request(Operation::List, &next).await.unwrap();
    let info = json!({"groupId":first["groups"][0]["groupId"]}).to_string();
    relay.left_open(2).await;
    let made = relay.connections();

    // One is in use, the other closes at once. The request still ends well.
    relay.hold(1, Duration::from_secs(2));
    relay.count_from_now();
    let asked = info.clone();
    let running = tokio::spawn(async move {
        let answer = profile.request(Operation::Info, &asked).await;
        (profile, answer)
    });
    relay.wait_for_hold().await;
    connections.keep(false);
    relay.left_open(1).await;
    assert!(!running.is_finished());
    let (mut profile, answer) = running.await.unwrap();
    assert_eq!(answer.unwrap()["members"][0]["name"], "Mina");
    relay.left_open(0).await;
    assert_eq!(relay.connections(), made);

    // A request meanwhile signs in for itself and leaves nothing open.
    profile.request(Operation::Info, &info).await.unwrap();
    relay.left_open(0).await;
    let made = relay.connections();

    connections.keep(true);
    for _ in 0..2 {
        profile.request(Operation::Info, &info).await.unwrap();
        relay.left_open(1).await;
    }
    assert_eq!(relay.connections(), made + 1);

    // Away and back at once: what was open before is closed all the same.
    connections.keep(false);
    connections.keep(true);
    relay.left_open(0).await;
    drop(profile);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Both times stand in every message and in the receipt of its send.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_says_when_it_was_written_and_when_the_server_took_it() {
    let data = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(dir.path(), 0o700);
    let mut store = Service::open(data.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (endpoint, stop, task) = serve(store).await;
    let signer = Box::new(key(3));
    let group = g.group;
    let enrolled = vec![Enrollment { group, signer }];
    let mut profile = Profile::open(dir.path(), [1; 16], endpoint, enrolled).unwrap();
    let list = profile.request(Operation::List, "{}").await.unwrap();
    let handle = &list["groups"][0]["groupId"];
    let channel = &list["groups"][0]["channels"][0]["channelId"];

    let began = spaces_client::now().unwrap();
    let written = began - 5_000;
    let send = json!({"groupId":handle,"channelId":channel,"text":"On my way","mentions":[],
        "clientMessageId":hex::encode([7; 16]),"createdAt":written})
    .to_string();
    let sent = profile.request(Operation::Send, &send).await.unwrap();
    assert_eq!(sent["created"], written);
    let took = sent["committed"].as_u64().unwrap();
    assert!((began..=spaces_client::now().unwrap()).contains(&took));
    // The first receipt again, not a second time.
    assert_eq!(profile.request(Operation::Send, &send).await.unwrap(), sent);

    let open = json!({"groupId":handle,"channelId":channel}).to_string();
    let older = json!({"groupId":handle,"channelId":channel,"before":"2"}).to_string();
    for (op, input) in [(Operation::Open, open), (Operation::History, older)] {
        let page = profile.request(op, &input).await.unwrap();
        let message = &page["messages"][0];
        assert_eq!(message["created"], written, "{page}");
        assert_eq!(message["committed"], took, "{page}");
    }
    drop(profile);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}
