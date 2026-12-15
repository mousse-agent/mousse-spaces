use mousse_spaces::Server;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use serde_json::{json, Value};
use spaces_client::{pin, Endpoint};
use spaces_core::{wire::Action, Command, Selection};
use spaces_store::{Service, SoftwareKey};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    process::{Child, Stdio},
};
use tokio::sync::oneshot;

struct Pipe(Child, u32);
impl Pipe {
    fn start(dir: &Path) -> Self {
        let child = std::process::Command::new(env!("CARGO_BIN_EXE_mousse-spaces-client"))
            .arg("stdio")
            .current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Self(child, 0)
    }
    fn write(&mut self, op: &str, input: &Value) {
        self.1 += 1;
        let data = serde_json::to_vec(&json!({"id":self.1,"op":op,"input":input})).unwrap();
        let out = self.0.stdin.as_mut().unwrap();
        out.write_all(&((data.len() + 1) as u32).to_be_bytes())
            .unwrap();
        out.write_all(&[1]).unwrap();
        out.write_all(&data).unwrap();
        out.flush().unwrap();
    }
    fn call(&mut self, op: &str, input: &Value) -> Value {
        self.write(op, input);
        let reader = self.0.stdout.as_mut().unwrap();
        let mut header = [0; 4];
        reader.read_exact(&mut header).unwrap();
        let len = u32::from_be_bytes(header) as usize;
        assert!((3..=262144).contains(&len));
        let mut data = vec![0; len];
        reader.read_exact(&mut data).unwrap();
        assert_eq!(data[0], 1);
        let reply: Value = serde_json::from_slice(&data[1..]).unwrap();
        assert_eq!(reply["re"], self.1);
        assert_eq!(reply.as_object().unwrap().len(), 2);
        reply
    }
    fn hello(&mut self) {
        assert_eq!(
            self.call("hello", &json!({"version":1}))["result"],
            json!({"version":1,"capabilities":["groups.list","groups.info","groups.channels.info","groups.open","groups.send"]})
        );
    }
    fn finish(self) {
        let output = self.0.wait_with_output().unwrap();
        assert!(output.stderr.is_empty() && output.stdout.is_empty());
    }
}

#[test]
fn framing_and_handshake_fail_closed() {
    let root = tempfile::tempdir().unwrap();
    let mut p = Pipe::start(root.path());
    assert_eq!(
        p.call("groups.list", &json!({}))["error"],
        "invalid_request"
    );
    p.finish();
    let mut p = Pipe::start(root.path());
    assert_eq!(
        p.call("hello", &json!({"version":1}))["error"],
        "storage_unavailable"
    );
    p.finish();
    for bytes in [
        &[0, 4, 0, 1][..],
        &[0, 0, 0, 3, 2, 123, 125],
        &[0, 0, 0, 3, 1, 255, 255],
    ] {
        let mut p = Pipe::start(root.path());
        p.0.stdin.as_mut().unwrap().write_all(bytes).unwrap();
        p.finish();
    }
}

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

async fn serve(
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
fn protect(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pinned_child_reconciles_lost_reply_and_rechecks_access() {
    let root = tempfile::tempdir().unwrap();
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let mut store = Service::open(root.path()).unwrap();
    let owner = key(3);
    let g = store.create(&owner, [1; 16], "Atlas", "Mina").unwrap();
    let b = store.create(&key(5), [2; 16], "Other", "Sam").unwrap();
    let session = store.session(g.group, &owner).unwrap();
    let guest = session
        .apply(
            [3; 16],
            1,
            Command::Admit {
                display: "Jo".into(),
                key: key(4).public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    let choice = |name: &str, members| Selection {
        name: name.into(),
        members,
        bots: vec![],
    };
    let shared = session
        .apply(
            [4; 16],
            2,
            Command::Create(choice("Team", vec![g.owner, guest])),
        )
        .unwrap()
        .id;
    let hidden = session
        .apply(
            [5; 16],
            3,
            Command::Create(choice("Private", vec![g.owner])),
        )
        .unwrap()
        .id;
    let (e, stop, task) = serve(store).await;
    for (group, n) in [(g.group, 4), (b.group, 5)] {
        let path = dir.join(format!("{}.key", hex::encode(group)));
        fs::write(&path, [n; 32]).unwrap();
        #[cfg(unix)]
        protect(&path, 0o600);
    }
    fs::write(dir.join("ca.der"), &e.ca).unwrap();
    let provision = |spki: [u8; 32]| {
        fs::write(
            dir.join("profile.json"),
            serde_json::to_vec(&json!({
                "version":1,"profileId":hex::encode([9;16]),"address":e.address.to_string(),
                "serverKey":hex::encode(e.server.as_bytes()),"spki":hex::encode(spki),
                "groups":[hex::encode(g.group),hex::encode(b.group)]
            }))
            .unwrap(),
        )
        .unwrap()
    };
    provision([0; 32]);
    let mut wrong = Pipe::start(dir);
    wrong.hello();
    assert_eq!(
        wrong.call("groups.list", &json!({}))["error"],
        "trust_failed"
    );
    wrong.finish();
    provision(e.spki);
    let mut p = Pipe::start(dir);
    p.hello();
    let first = p.call("groups.list", &json!({}));
    let second = p.call("groups.list", &json!({"cursor":first["result"]["next"]}));
    assert!(second["result"].get("next").is_none());
    let pair = [
        &first["result"]["groups"][0],
        &second["result"]["groups"][0],
    ];
    let atlas = pair.iter().find(|g| g["name"] == "Atlas").unwrap();
    let other = pair.iter().find(|g| g["name"] == "Other").unwrap();
    let handle = &atlas["groupId"];
    assert_ne!(handle, &other["groupId"]);
    assert_eq!(atlas["channels"].as_array().unwrap().len(), 2);
    assert_eq!(
        p.call("groups.info", &json!({"groupId":handle}))["result"]["members"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        p.call("groups.info", &json!({"groupId":hex::encode(g.group)}))["error"],
        "access_denied"
    );
    let target = json!({"groupId":handle,"channelId":hex::encode(shared)});
    assert_eq!(
        p.call("groups.channels.info", &target)["result"]["canManage"],
        false
    );
    for channel in [hidden, b.general] {
        let bad = json!({"groupId":handle,"channelId":hex::encode(channel)});
        assert_eq!(p.call("groups.open", &bad)["error"], "access_denied");
    }
    let mut request = target.clone();
    request["clientMessageId"] = json!(hex::encode([8; 16]));
    request["text"] = json!("first");
    request["mentions"] = json!([]);
    let mut invalid = request.clone();
    invalid["parentId"] = json!(hex::encode([1; 16]));
    assert_eq!(p.call("groups.send", &invalid)["error"], "invalid_request");
    assert_eq!(
        p.call("groups.list", &json!({"cursor":null}))["error"],
        "invalid_request"
    );
    // Lose the IPC reply. The child must finish the real remote write first.
    drop(p.0.stdout.take());
    p.write("groups.send", &request);
    p.finish();

    let mut observer = e.open(&owner, g.group).await.unwrap();
    let page = observer.history(shared, None).await.unwrap();
    assert_eq!(page.head, 1);
    let message = hex::encode(page.rows[0].message.id);
    let mut p = Pipe::start(dir);
    p.hello();
    let mut changed = request.clone();
    changed["text"] = json!("different");
    assert_eq!(p.call("groups.send", &changed)["error"], "id_conflict");
    let mut moved = request.clone();
    moved["channelId"] = json!(hex::encode(g.general));
    assert_eq!(p.call("groups.send", &moved)["error"], "id_conflict");
    let receipt = p.call("groups.send", &request);
    assert_eq!(receipt["result"]["sequence"], "1");
    assert_eq!(receipt["result"]["messageId"], message);
    assert_eq!(p.call("groups.send", &request)["result"], receipt["result"]);
    assert_eq!(
        p.call("groups.channels.info", &target)["result"]["unread"],
        1
    );
    let opened = p.call("groups.open", &target);
    assert_eq!(
        opened["result"]["messages"],
        json!([{"messageId":message,"sequence":"1","memberId":hex::encode(guest),"text":"first"}])
    );
    assert_eq!(
        p.call("groups.channels.info", &target)["result"]["unread"],
        0
    );
    let other_target = json!({"groupId":other["groupId"],"channelId":hex::encode(b.general)});
    assert_eq!(p.call("groups.open", &other_target)["result"]["head"], "0");

    // The full signed page fits over TLS, but escaping newlines expands it
    // past the JSON pipe budget. Use distinct text to check order and bytes.
    let large = |i| format!("{i:02}{}", "\n".repeat(spaces_core::wire::MESSAGE - 2));
    for i in 2..=13 {
        let draft = observer.prepare(shared, &large(i)).unwrap();
        observer
            .transmit(&draft)
            .await
            .unwrap()
            .acknowledge()
            .await
            .unwrap();
    }
    let mut page = target.clone();
    page["after"] = json!("0");
    assert_eq!(p.call("groups.open", &page)["error"], "limit");
    page["after"] = json!("01");
    assert_eq!(p.call("groups.open", &page)["error"], "invalid_request");
    page["after"] = json!("1");
    assert_eq!(p.call("groups.open", &page)["error"], "limit");
    assert_eq!(
        p.call("groups.channels.info", &target)["result"]["unread"],
        12
    );
    let latest = p.call("groups.open", &target);
    assert_eq!(latest["result"]["head"], "13");
    let rows = latest["result"]["messages"].as_array().unwrap();
    assert_eq!(rows.len(), 7);
    for (seq, row) in (7..=13).zip(rows) {
        assert_eq!(row["sequence"], seq.to_string());
        assert_eq!(row["text"], large(seq));
    }
    assert_eq!(
        p.call("groups.channels.info", &target)["result"]["unread"],
        0
    );
    page["after"] = json!("6");
    assert_eq!(p.call("groups.open", &page)["result"], latest["result"]);
    page["after"] = json!("11");
    let opened = p.call("groups.open", &page);
    assert_eq!(opened["result"]["messages"][0]["sequence"], "12");
    assert_eq!(opened["result"]["messages"][1]["sequence"], "13");
    observer
        .command(
            [9; 16],
            Action::UpdateChannel(shared, choice("Team", vec![g.owner])),
        )
        .await
        .unwrap();
    for op in ["groups.channels.info", "groups.open"] {
        assert_eq!(p.call(op, &target)["error"], "access_denied");
    }
    assert_eq!(p.call("groups.send", &request)["error"], "access_denied");
    assert_eq!(p.call("groups.send", &moved)["error"], "access_denied");
    assert_eq!(observer.history(shared, None).await.unwrap().head, 13);
    p.1 = 0;
    p.write("groups.list", &json!({}));
    p.finish();

    // Also interrupt local acknowledgement after a real commit. Only the
    // original pending draft survives, with no sequence cached for the retry.
    let db_path = dir.join("client.sqlite");
    let db = rusqlite::Connection::open(&db_path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER interrupt_ack BEFORE UPDATE OF seq ON drafts
        BEGIN SELECT RAISE(ABORT,'interrupted'); END;",
    )
    .unwrap();
    drop(db);
    let mut pending = other_target.clone();
    pending["text"] = json!("second group");
    pending["mentions"] = json!([]);
    pending["clientMessageId"] = json!(hex::encode([10; 16]));
    let mut p = Pipe::start(dir);
    p.hello();
    assert_eq!(
        p.call("groups.send", &pending)["error"],
        "storage_unavailable"
    );
    p.finish();
    let db = rusqlite::Connection::open(&db_path).unwrap();
    let count: i64 = db
        .query_row("SELECT count(*) FROM drafts WHERE seq IS NULL", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(count, 1);
    db.execute_batch("DROP TRIGGER interrupt_ack").unwrap();
    drop(db);
    let mut p = Pipe::start(dir);
    p.hello();
    let before = p.call("groups.open", &other_target);
    assert_eq!(before["result"]["head"], "1");
    let retried = p.call("groups.send", &pending);
    assert_eq!(
        retried["result"]["messageId"],
        before["result"]["messages"][0]["messageId"]
    );
    assert_eq!(retried["result"]["sequence"], "1");
    p.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}
