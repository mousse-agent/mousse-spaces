mod common;

#[cfg(unix)]
use common::protect;
use common::{
    key, lan_ip, serve, serve_lan, serve_lan_as, serve_lan_relayed, serve_legacy, serve_relayed,
    Loopback, Relay,
};
use serde_json::{json, Value};
use spaces_client::Trust;
use spaces_core::{wire::Action, Command, Selection};
use spaces_store::Service;
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    process::{Child, Stdio},
};

struct Pipe(Child, u32);
impl Pipe {
    fn start(dir: &Path) -> Self {
        Self::start_with_deadline(dir, None)
    }
    /// A shorter watchdog deadline, for tests that wait for it.
    fn start_with_deadline(dir: &Path, deadline_ms: Option<u64>) -> Self {
        let env: Vec<(&str, String)> = deadline_ms
            .map(|ms| ("MOUSSE_SPACES_STDIO_DEADLINE_MS", ms.to_string()))
            .into_iter()
            .collect();
        Self::start_with_env(dir, &env)
    }
    fn start_with_env(dir: &Path, env: &[(&str, String)]) -> Self {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_mousse-spaces-client"));
        for (k, v) in env {
            command.env(k, v);
        }
        // The child has a copy of another test's service lock until it runs.
        let _starting = spaces_store::starting_children();
        let child = command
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
    /// The next frame of any kind, including a pushed event.
    fn next_frame(&mut self) -> Value {
        let reader = self.0.stdout.as_mut().unwrap();
        let mut header = [0; 4];
        reader.read_exact(&mut header).unwrap();
        let mut data = vec![0; u32::from_be_bytes(header) as usize];
        reader.read_exact(&mut data).unwrap();
        assert_eq!(data[0], 1);
        serde_json::from_slice(&data[1..]).unwrap()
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
            self.call("hello", &json!({"version":2}))["result"],
            json!({"version":2,"capabilities":mousse_spaces_client::CAPABILITIES.as_slice()})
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
    let Trust::Pinned { ca, spki } = &e.trust else {
        unreachable!()
    };
    fs::write(dir.join("ca.der"), ca).unwrap();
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
    // Version 1 keeps exactly its original five operations.
    assert_eq!(
        wrong.call("hello", &json!({"version":1}))["result"],
        json!({"version":1,"capabilities":[
            "groups.list","groups.info","groups.channels.info","groups.open","groups.send"
        ]})
    );
    let listed = wrong.call("groups.list", &json!({}));
    assert_eq!(
        listed["result"]["groups"][0]["unreachable"], "trust_failed",
        "{listed}"
    );
    wrong.finish();
    provision(*spki);
    let mut p = Pipe::start(dir);
    p.hello();
    assert_eq!(
        p.call("hello", &json!({"version":1}))["error"],
        "invalid_request"
    );
    assert_eq!(p.call("groups.unknown", &json!({}))["error"], "unsupported");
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
    // A loopback endpoint has no public locator, so no invitation is issued.
    let issue = json!({"groupId":handle,"opId":"loop-1","action":"invite.issue",
        "purpose":"member","expires":now_ms() + 60_000});
    assert_eq!(p.call("groups.invite", &issue)["error"], "unsupported");
    let status = json!({"groupId":handle,"opId":"loop-1"});
    assert_eq!(
        p.call("groups.commands.status", &status)["error"],
        "unknown_operation"
    );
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
    // The profile's own send is never unread for it.
    assert_eq!(
        p.call("groups.channels.info", &target)["result"]["unread"],
        0
    );
    let opened = p.call("groups.open", &target);
    assert_eq!(
        opened["result"]["messages"],
        json!([{"messageId":message,"sequence":"1","memberId":hex::encode(guest),"text":"first",
            "created":page.rows[0].message.created,"committed":page.rows[0].committed}])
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

/// A fresh install: profile.json names no server and no Plus issuers. The
/// profile opens, offers server review and trust, lists nothing, and opens
/// again after a restart with the same empty profile.json.
#[test]
fn an_empty_profile_opens_and_can_begin_trusting_a_server() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    fs::write(
        dir.join("profile.json"),
        serde_json::to_vec(&json!({"version":1,"profileId":hex::encode([0x3c; 16])})).unwrap(),
    )
    .unwrap();
    for _ in 0..2 {
        let mut p = Pipe::start(dir);
        p.hello();
        let caps = mousse_spaces_client::CAPABILITIES;
        for op in [
            "groups.server.review",
            "groups.server.trust",
            "groups.join.preview",
            "groups.connect",
        ] {
            assert!(caps.contains(&op), "{op}");
        }
        assert_eq!(
            p.call("groups.list", &json!({}))["result"]["groups"],
            json!([])
        );
        assert_eq!(
            p.call("groups.join.preview", &json!({"locator":"x"}))["error"],
            "invalid_request"
        );
        p.finish();
    }
}

fn provision(dir: &Path, e: &spaces_client::Endpoint, profile: u8, groups: &[([u8; 16], u8)]) {
    let Trust::Pinned { ca, spki } = &e.trust else {
        unreachable!()
    };
    for (group, n) in groups {
        let path = dir.join(format!("{}.key", hex::encode(group)));
        fs::write(&path, [*n; 32]).unwrap();
        #[cfg(unix)]
        protect(&path, 0o600);
    }
    fs::write(dir.join("ca.der"), ca).unwrap();
    let names: Vec<String> = groups.iter().map(|(g, _)| hex::encode(g)).collect();
    fs::write(
        dir.join("profile.json"),
        serde_json::to_vec(&json!({
            "version":1,"profileId":hex::encode([profile;16]),"address":e.address.to_string(),
            "serverKey":hex::encode(e.server.as_bytes()),"spki":hex::encode(spki),"groups":names
        }))
        .unwrap(),
    )
    .unwrap();
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_join_approve_and_read_general_over_lan() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let atlas = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let other = store.create(&key(5), [2; 16], "Other", "Sam").unwrap();
    let (e, stop, task) = serve_lan(store, ip).await;
    let (owner_dir, guest_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    #[cfg(unix)]
    for d in [owner_dir.path(), guest_dir.path()] {
        protect(d, 0o700);
    }
    provision(owner_dir.path(), &e, 7, &[(atlas.group, 3)]);
    provision(guest_dir.path(), &e, 8, &[(other.group, 5)]);

    let mut owner = Pipe::start(owner_dir.path());
    owner.hello();
    let handle = owner.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let expires = now_ms() + 3_600_000;
    let issue = json!({"groupId":handle,"opId":"invite-1","action":"invite.issue",
        "purpose":"member","expires":expires});
    let invite = owner.call("groups.invite", &issue)["result"].clone();
    assert_eq!(invite["purpose"], "member");
    assert_eq!(invite["expires"], expires);
    // An explicit retry returns the same invitation, never a second one.
    assert_eq!(owner.call("groups.invite", &issue)["result"], invite);
    let mut changed = issue.clone();
    changed["expires"] = json!(expires + 1);
    assert_eq!(
        owner.call("groups.invite", &changed)["error"],
        "id_conflict"
    );
    let locator = invite["locator"].as_str().unwrap();

    let mut guest = Pipe::start(guest_dir.path());
    guest.hello();
    // With no profile, private trust cannot be checked.
    assert_eq!(
        mousse_spaces_client::preview_hosted_join(locator)
            .unwrap_err()
            .code(),
        "unsupported"
    );
    let preview = guest.call("groups.join.preview", &json!({"locator":locator}))["result"].clone();
    assert_eq!(preview["kind"], "standalone");
    assert_eq!(preview["expires"], expires);
    let join = json!({"operationId":"join-1","locator":locator,"displayName":"Jo"});
    let pending = guest.call("groups.join", &join)["result"].clone();
    assert_eq!(pending["state"], "pending");
    assert_eq!(guest.call("groups.join", &join)["result"], pending);
    let op = json!({"operationId":"join-1"});
    assert_eq!(guest.call("groups.join.status", &op)["result"], pending);

    let requests = owner.call("groups.pending.list", &json!({"groupId":handle}))["result"].clone();
    let request = &requests["requests"][0];
    assert_eq!(request["displayName"], "Jo");
    assert_eq!(request["comparison"], pending["comparison"]);
    let revision =
        owner.call("groups.info", &json!({"groupId":handle}))["result"]["revision"].clone();
    let decide = json!({"groupId":handle,"opId":"decide-1","expectedRevision":revision,
        "requestId":request["requestId"],"approve":true});
    let decided = owner.call("groups.pending.decide", &decide)["result"].clone();
    let next = (revision.as_str().unwrap().parse::<u64>().unwrap() + 1).to_string();
    assert_eq!(decided, json!({"revision":next}));
    let status = owner.call(
        "groups.commands.status",
        &json!({"groupId":handle,"opId":"decide-1"}),
    );
    assert_eq!(
        status["result"],
        json!({"opId":"decide-1","state":"committed","result":decided})
    );
    assert_eq!(
        owner.call(
            "groups.commands.status",
            &json!({"groupId":handle,"opId":"missing"})
        )["error"],
        "unknown_operation"
    );

    let joined = guest.call("groups.join.status", &op)["result"].clone();
    assert_eq!(joined["state"], "joined");
    let general = json!({"groupId":joined["groupId"],"channelId":hex::encode(atlas.general)});
    assert_eq!(joined["channelId"], general["channelId"]);
    let send = json!({"groupId":handle,"channelId":hex::encode(atlas.general),
        "clientMessageId":"hello-1","text":"welcome","mentions":[]});
    owner.call("groups.send", &send);
    let page = guest.call("groups.open", &general)["result"].clone();
    assert_eq!(page["messages"][0]["text"], "welcome");

    // Channels and permissions use the same opId journal.
    let info = owner.call("groups.info", &json!({"groupId":handle}))["result"].clone();
    let me = info["myMemberId"].clone();
    let create = json!({"groupId":handle,"opId":"channel-1","expectedRevision":info["revision"],
        "name":"Plans","memberIds":[me, joined["memberId"]],"botIds":[]});
    let created = owner.call("groups.channels.create", &create)["result"].clone();
    assert_eq!(
        owner.call("groups.channels.create", &create)["result"],
        created
    );
    // The journal compares the roster in signing order, so a reordered retry matches.
    let mut reordered = create.clone();
    reordered["memberIds"] = json!([joined["memberId"], me]);
    assert_eq!(
        owner.call("groups.channels.create", &reordered)["result"],
        created
    );
    let plans = json!({"groupId":joined["groupId"],"channelId":created["channelId"]});
    let seen = guest.call("groups.channels.info", &plans)["result"].clone();
    assert_eq!(seen["name"], "Plans");
    // Who can read: the roster at the channel's revision, and nobody else.
    let names = |v: &Value| -> Vec<(Value, Value)> {
        v["readers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r["name"].clone(), r["because"].clone()))
            .collect()
    };
    let readers = guest.call("groups.audience", &plans)["result"].clone();
    assert_eq!(readers["open"], false);
    assert_eq!(readers["revision"], created["revision"]);
    assert_eq!(readers["bots"], json!([]));
    let mut both = names(&readers);
    both.sort_by_key(|(name, _)| name.to_string());
    assert_eq!(both.len(), 2);
    assert!(both.iter().all(|(_, why)| *why == json!(["member"])));
    let everyone = guest.call("groups.audience", &general)["result"].clone();
    assert_eq!(everyone["open"], true);
    assert_eq!(names(&everyone).len(), 2);
    let mut update = create.clone();
    update["opId"] = json!("channel-2");
    update["expectedRevision"] = created["revision"].clone();
    update["channelId"] = created["channelId"].clone();
    update["memberIds"] = json!([me]);
    let updated = owner.call("groups.channels.update", &update)["result"].clone();
    assert_eq!(updated["channelId"], created["channelId"]);
    assert_eq!(
        guest.call("groups.channels.info", &plans)["error"],
        "access_denied"
    );
    // Removed from the roster: no audience for the guest, one reader left.
    assert_eq!(
        guest.call("groups.audience", &plans)["error"],
        "access_denied"
    );
    let mine = json!({"groupId":handle,"channelId":created["channelId"]});
    let left = owner.call("groups.audience", &mine)["result"].clone();
    assert_eq!(left["revision"], updated["revision"]);
    assert_eq!(left["readers"].as_array().unwrap().len(), 1);
    assert_eq!(left["readers"][0]["memberId"], me);
    let mut stale = update.clone();
    stale["opId"] = json!("channel-3");
    assert_eq!(
        owner.call("groups.channels.update", &stale)["error"],
        "stale_revision"
    );
    let permissions = json!({"groupId":handle,"opId":"perm-1","expectedRevision":updated["revision"],
        "membersCanAddChannels":false,"membersCanInvite":true});
    owner.call("groups.permissions", &permissions);
    let listed = guest.call("groups.info", &json!({"groupId":joined["groupId"]}))["result"].clone();
    assert_eq!(listed["membersCanAddChannels"], false);
    assert_eq!(listed["membersCanInvite"], true);

    // Retention, admins-only posting and a personal mute use the same journal.
    let retention = json!({"groupId":handle,"opId":"policy-1","expectedRevision":listed["revision"],
        "retentionDays":30});
    let kept = owner.call("groups.retention", &retention)["result"].clone();
    assert_eq!(owner.call("groups.retention", &retention)["result"], kept);
    let seen = guest.call("groups.info", &json!({"groupId":joined["groupId"]}))["result"].clone();
    assert_eq!(seen["retentionDays"], 30);
    assert_eq!(seen["revision"], kept["revision"]);
    let posting = json!({"groupId":handle,"opId":"posting-1","expectedRevision":kept["revision"],
        "channelId":hex::encode(atlas.general),"adminsOnly":true});
    let posted = owner.call("groups.channels.posting", &posting)["result"].clone();
    assert_eq!(
        guest.call("groups.channels.info", &general)["result"]["adminsOnly"],
        true
    );
    let status = json!({"groupId":handle,"opId":"posting-1"});
    assert_eq!(
        owner.call("groups.commands.status", &status)["result"]["result"],
        posted
    );
    let mut stale = posting.clone();
    stale["opId"] = json!("posting-2");
    assert_eq!(
        owner.call("groups.channels.posting", &stale)["error"],
        "stale_revision"
    );
    let unpost = json!({"groupId":handle,"opId":"posting-3","expectedRevision":posted["revision"],
        "channelId":hex::encode(atlas.general),"adminsOnly":false});
    owner.call("groups.channels.posting", &unpost);
    let mute = json!({"groupId":joined["groupId"],"opId":"mute-1",
        "channelId":hex::encode(atlas.general),"muted":true});
    let muted = guest.call("groups.channels.mute", &mute)["result"].clone();
    assert_eq!(
        muted,
        json!({"groupId":joined["groupId"],"channelId":hex::encode(atlas.general),"muted":true})
    );
    assert_eq!(guest.call("groups.channels.mute", &mute)["result"], muted);
    let read = json!({"groupId":joined["groupId"],"opId":"mute-1"});
    assert_eq!(
        guest.call("groups.commands.status", &read)["result"]["result"],
        muted
    );
    assert_eq!(
        guest.call("groups.channels.info", &general)["result"]["muted"],
        true
    );
    let mine = json!({"groupId":handle,"channelId":hex::encode(atlas.general)});
    assert_eq!(
        owner.call("groups.channels.info", &mine)["result"]["muted"],
        false
    );

    // Older history pages backwards without moving the read position.
    let mut more = send.clone();
    more["clientMessageId"] = json!("hello-2");
    more["text"] = json!("second");
    owner.call("groups.send", &more);
    let mut older = general.clone();
    older["before"] = json!("2");
    let earlier = guest.call("groups.history", &older)["result"].clone();
    assert_eq!(earlier["messages"].as_array().unwrap().len(), 1);
    assert_eq!(earlier["messages"][0]["text"], "welcome");
    let mut unread = general.clone();
    unread.as_object_mut().unwrap();
    assert_eq!(
        guest.call("groups.channels.info", &unread)["result"]["unread"],
        1
    );
    guest.finish();

    // The joined Group is enrolled again after a restart.
    let mut guest = Pipe::start(guest_dir.path());
    guest.hello();
    let first = guest.call("groups.list", &json!({}))["result"].clone();
    let mut names = vec![first["groups"][0]["name"].clone()];
    if let Some(next) = first.get("next") {
        let second = guest.call("groups.list", &json!({"cursor":next}));
        names.push(second["result"]["groups"][0]["name"].clone());
    }
    names.sort_by_key(|n| n.to_string());
    assert_eq!(names, vec![json!("Atlas"), json!("Other")]);
    assert_eq!(guest.call("groups.join.status", &op)["result"], joined);

    // Leaving and deleting revoke the caller's own device. The journal and the
    // departed-device receipt still answer a retry and a status read.
    let atlas_now = owner.call("groups.info", &json!({"groupId":handle}))["result"].clone();
    let not_owner = json!({"groupId":joined["groupId"],"opId":"delete-0",
        "expectedRevision":atlas_now["revision"]});
    assert_eq!(
        guest.call("groups.delete", &not_owner)["error"],
        "access_denied"
    );
    let leave = json!({"groupId":joined["groupId"],"opId":"leave-1",
        "expectedRevision":atlas_now["revision"]});
    let left = guest.call("groups.leave", &leave)["result"].clone();
    assert!(left["revision"].is_string());
    assert_eq!(guest.call("groups.leave", &leave)["result"], left);
    let status = json!({"groupId":joined["groupId"],"opId":"leave-1"});
    let read = guest.call("groups.commands.status", &status)["result"].clone();
    assert_eq!(read["state"], "committed");
    assert_eq!(read["result"], left);
    assert_eq!(
        guest.call("groups.info", &json!({"groupId":joined["groupId"]}))["error"],
        "access_denied"
    );
    let roster = owner.call("groups.info", &json!({"groupId":handle}))["result"].clone();
    assert_eq!(roster["members"].as_array().unwrap().len(), 1);
    let delete = json!({"groupId":handle,"opId":"delete-1","expectedRevision":roster["revision"]});
    let deleted = owner.call("groups.delete", &delete)["result"].clone();
    assert!(deleted["revision"].is_string());
    assert_eq!(owner.call("groups.delete", &delete)["result"], deleted);
    let gone = json!({"groupId":handle,"opId":"delete-1"});
    assert_eq!(
        owner.call("groups.commands.status", &gone)["result"]["result"],
        deleted
    );
    assert_eq!(
        owner.call("groups.info", &json!({"groupId":handle}))["error"],
        "access_denied"
    );
    guest.finish();
    owner.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn command_recovery_reconnects_and_never_reports_absent_on_denial() {
    let hello3 = {
        let root = tempfile::tempdir().unwrap();
        let mut p = Pipe::start(root.path());
        let reply = p.call("hello", &json!({"version":3}));
        p.finish();
        reply
    };
    assert!(hello3.get("result").is_none());

    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let owner = key(3);
    let g = store.create(&owner, [1; 16], "Atlas", "Mina").unwrap();
    let admin = store
        .session(g.group, &owner)
        .unwrap()
        .apply(
            [3; 16],
            1,
            Command::Admit {
                display: "Ada".into(),
                key: key(4).public_key(),
                admin: true,
            },
        )
        .unwrap()
        .id;
    let (e, stop, task) = serve(store).await;
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    provision(dir, &e, 9, &[(g.group, 4)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    p.finish();

    // A command journaled before a crash that never reached the server. The
    // status read is denied, which is not proof of absence: the retry does not
    // resend, keeps the command journaled and reports the outcome as unknown.
    let mut observer = e.open(&owner, g.group).await.unwrap();
    let expires = now_ms() + 3_600_000;
    let invite = observer
        .command([7; 16], Action::Invite(expires))
        .await
        .unwrap()
        .unwrap();
    let device = key(4);
    let mut guest = e.open(&device, g.group).await.unwrap();
    let expected = guest.revision().await.unwrap();
    let prepared = guest
        .prepare_command_at([8; 16], expected, Action::Withdraw(invite))
        .unwrap();
    drop(guest);
    let request = json!({"kind":"invite.revoke","inviteId":hex::encode(invite)}).to_string();
    let db = rusqlite::Connection::open(dir.join("client.sqlite")).unwrap();
    db.execute(
        "INSERT INTO commands VALUES(?,?,?,?,?,0)",
        rusqlite::params![
            handle.as_str().unwrap(),
            "revoke-1",
            request,
            prepared.record(),
            expected as i64
        ],
    )
    .unwrap();
    drop(db);
    let mut p = Pipe::start(dir);
    p.hello();
    let revoke = json!({"groupId":handle,"opId":"revoke-1","action":"invite.revoke",
        "inviteId":hex::encode(invite)});
    assert_eq!(p.call("groups.invite", &revoke)["error"], "uncertain");
    assert_eq!(p.call("groups.invite", &revoke)["error"], "uncertain");
    assert_eq!(observer.group_info().await.unwrap().revision, expected);

    // The admin approves a request and is then demoted. The receipt exists,
    // but the status read is denied: that is never reported as absent.
    observer.group_info().await.unwrap();
    let second = observer
        .command([9; 16], Action::Invite(expires))
        .await
        .unwrap()
        .unwrap();
    e.join(&key(6), g.group, second, "Bo").await.unwrap();
    let pending = p.call("groups.pending.list", &json!({"groupId":handle}))["result"].clone();
    let revision = p.call("groups.info", &json!({"groupId":handle}))["result"]["revision"].clone();
    let decide = json!({"groupId":handle,"opId":"decide-1","expectedRevision":revision,
        "requestId":pending["requests"][0]["requestId"],"approve":true});
    assert!(p
        .call("groups.pending.decide", &decide)
        .get("result")
        .is_some());
    p.finish();
    let current = observer.group_info().await.unwrap().revision;
    drop(observer);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    let store = Service::open(root.path()).unwrap();
    store
        .session(g.group, &owner)
        .unwrap()
        .apply(
            [10; 16],
            current,
            Command::SetAdmin {
                member: admin,
                admin: false,
            },
        )
        .unwrap();
    let (e, stop, task) = serve(store).await;
    provision(dir, &e, 9, &[(g.group, 4)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let status = p.call(
        "groups.commands.status",
        &json!({"groupId":handle,"opId":"decide-1"}),
    );
    assert_eq!(status["error"], "access_denied");
    // An explicit retry after the denial does not resend either.
    assert_eq!(
        p.call("groups.pending.decide", &decide)["error"],
        "uncertain"
    );
    p.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_join_reply_recovers_on_the_reviewed_server_only() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let atlas = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let other = store.create(&key(5), [2; 16], "Other", "Sam").unwrap();
    let (e, stop, task) = serve_lan(store, ip).await;
    let elsewhere = tempfile::tempdir().unwrap();
    let mut decoy = Service::open(elsewhere.path()).unwrap();
    decoy.create(&key(5), [2; 16], "Other", "Sam").unwrap();
    let (moved, stop2, task2) = serve(decoy).await;
    let (owner_dir, guest_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    #[cfg(unix)]
    for d in [owner_dir.path(), guest_dir.path()] {
        protect(d, 0o700);
    }
    provision(owner_dir.path(), &e, 7, &[(atlas.group, 3)]);
    provision(guest_dir.path(), &e, 8, &[(other.group, 5)]);
    let mut owner = Pipe::start(owner_dir.path());
    owner.hello();
    let handle = owner.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let issue = json!({"groupId":handle,"opId":"invite-1","action":"invite.issue",
        "purpose":"member","expires":now_ms() + 3_600_000});
    let locator = owner.call("groups.invite", &issue)["result"]["locator"].clone();

    // The application reaches the server, but the local record of its reply is lost.
    let mut guest = Pipe::start(guest_dir.path());
    guest.hello();
    guest.finish();
    let db_path = guest_dir.path().join("client.sqlite");
    let db = rusqlite::Connection::open(&db_path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER lose_reply BEFORE UPDATE OF pending ON joins
        BEGIN SELECT RAISE(ABORT,'interrupted'); END;
        -- However many joins came before: 256 once was the limit.
        WITH RECURSIVE s(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM s WHERE n<256)
        INSERT INTO joins(op_id,request,grp,invite,display,secret,state,destination,started)
        SELECT 'old-'||n,'{}',zeroblob(16),zeroblob(16),'Jo',zeroblob(32),'cancelled','x',0 FROM s;",
    )
    .unwrap();
    drop(db);
    let join = json!({"operationId":"join-1","locator":locator,"displayName":"Jo"});
    let op = json!({"operationId":"join-1"});
    let mut guest = Pipe::start(guest_dir.path());
    guest.hello();
    assert_eq!(
        guest.call("groups.join", &join)["error"],
        "storage_unavailable"
    );
    guest.finish();
    let db = rusqlite::Connection::open(&db_path).unwrap();
    db.execute_batch("DROP TRIGGER lose_reply").unwrap();
    drop(db);

    // Pointed at another server, the saved destination refuses recovery.
    provision(guest_dir.path(), &moved, 8, &[(other.group, 5)]);
    let mut guest = Pipe::start(guest_dir.path());
    guest.hello();
    for (method, input) in [
        ("groups.join", &join),
        ("groups.join.status", &op),
        ("groups.join.cancel", &op),
    ] {
        assert_eq!(guest.call(method, input)["error"], "trust_failed");
    }
    guest.finish();
    provision(guest_dir.path(), &e, 8, &[(other.group, 5)]);

    let requests = owner.call("groups.pending.list", &json!({"groupId":handle}))["result"].clone();
    let revision =
        owner.call("groups.info", &json!({"groupId":handle}))["result"]["revision"].clone();
    let decide = json!({"groupId":handle,"opId":"decide-1","expectedRevision":revision,
        "requestId":requests["requests"][0]["requestId"],"approve":true});
    assert!(owner
        .call("groups.pending.decide", &decide)
        .get("result")
        .is_some());
    owner.finish();

    let mut guest = Pipe::start(guest_dir.path());
    guest.hello();
    let joined = guest.call("groups.join", &join)["result"].clone();
    assert_eq!(joined["state"], "joined");
    assert_eq!(joined["channelId"], hex::encode(atlas.general));
    guest.finish();

    // Restarted against another server, the joined key is not enrolled: that
    // server receives nothing for the Group. Its data is kept for the original.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other_server = listener.local_addr().unwrap();
    let contacts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = contacts.clone();
    let watch = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(socket);
        }
    });
    let Trust::Pinned { ca, .. } = &e.trust else {
        unreachable!()
    };
    let b = spaces_client::Endpoint::pinned(other_server, ca.clone(), [7; 32], key(1).public_key());
    provision(guest_dir.path(), &b, 8, &[(other.group, 5)]);
    let mut guest = Pipe::start(guest_dir.path());
    guest.hello();
    let atlas_on_b = json!({"groupId":joined["groupId"]});
    assert_eq!(
        guest.call("groups.info", &atlas_on_b)["error"],
        "access_denied"
    );
    guest.finish();
    assert_eq!(contacts.load(std::sync::atomic::Ordering::SeqCst), 0);
    watch.abort();
    provision(guest_dir.path(), &e, 8, &[(other.group, 5)]);
    let mut guest = Pipe::start(guest_dir.path());
    guest.hello();
    let back = guest.call("groups.info", &atlas_on_b)["result"].clone();
    assert_eq!(back["name"], "Atlas");
    guest.finish();
    for (stop, task) in [(stop, task), (stop2, task2)] {
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    }
}

/// Invite, apply and approve: `guest` joins the owner's Group `handle` as `op`.
fn join_as(owner: &mut Pipe, handle: &Value, guest: &mut Pipe, op: &str) -> Value {
    let scope = json!({"groupId":handle});
    let issue = json!({"groupId":handle,"opId":format!("invite-{op}"),"action":"invite.issue",
        "purpose":"member","expires":now_ms() + 3_600_000});
    let locator = owner.call("groups.invite", &issue)["result"]["locator"].clone();
    let join = json!({"operationId":op,"locator":locator,"displayName":"Jo"});
    let pending = guest.call("groups.join", &join);
    assert_eq!(pending["result"]["state"], "pending", "{pending}");
    let requests = owner.call("groups.pending.list", &scope)["result"]["requests"].clone();
    let revision = owner.call("groups.info", &scope)["result"]["revision"].clone();
    let decide = json!({"groupId":handle,"opId":format!("decide-{op}"),"approve":true,
        "expectedRevision":revision,"requestId":requests[0]["requestId"]});
    let decided = owner.call("groups.pending.decide", &decide);
    assert!(decided["result"]["revision"].is_string(), "{decided}");
    let joined = guest.call("groups.join.status", &json!({"operationId":op}))["result"].clone();
    assert_eq!(joined["state"], "joined");
    joined["groupId"].clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_left_and_joined_again_is_there_after_a_restart() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let atlas = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let other = store.create(&key(5), [2; 16], "Other", "Sam").unwrap();
    let admit = Command::Admit {
        display: "Jo".into(),
        key: key(4).public_key(),
        admin: false,
    };
    let owned = store.session(atlas.group, &key(3)).unwrap();
    owned.apply([3; 16], 1, admit).unwrap();
    let (e, stop, task) = serve_lan(store, ip).await;
    let (owner_dir, guest_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let dir = guest_dir.path();
    #[cfg(unix)]
    for d in [owner_dir.path(), dir] {
        protect(d, 0o700);
    }
    provision(owner_dir.path(), &e, 7, &[(atlas.group, 3)]);
    // The first key of the Group is a provisioned one, the later ones are joined.
    provision(dir, &e, 8, &[(atlas.group, 4), (other.group, 5)]);
    let start = |dir: &Path| {
        let mut p = Pipe::start(dir);
        p.hello();
        p
    };
    let mut owner = start(owner_dir.path());
    let handle = owner.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let mut guest = start(dir);
    let listed = |p: &mut Pipe| {
        let (mut rows, mut input) = (Vec::new(), json!({}));
        loop {
            let page = p.call("groups.list", &input)["result"].clone();
            rows.extend(page["groups"].as_array().unwrap().iter().cloned());
            let Some(next) = page.get("next") else {
                return rows;
            };
            input = json!({ "cursor": next });
        }
    };
    let rows = listed(&mut guest);
    let first = rows.iter().find(|r| r["name"] == "Atlas").unwrap()["groupId"].clone();

    let mut held = vec![first];
    let mut receipts = Vec::new();
    for op in ["join-1", "join-2"] {
        let now = held.last().unwrap().clone();
        let revision =
            guest.call("groups.info", &json!({"groupId":now}))["result"]["revision"].clone();
        let leave = json!({"groupId":now,"opId":format!("leave-{op}"),"expectedRevision":revision});
        let left = guest.call("groups.leave", &leave)["result"].clone();
        assert!(left["revision"].is_string());
        receipts.push((leave, left));
        assert_eq!(reachable(&mut guest), ["Other"]);

        let again = join_as(&mut owner, &handle, &mut guest, op);
        assert!(!held.contains(&again));
        held.push(again.clone());
        for _ in 0..2 {
            assert_eq!(reachable(&mut guest), ["Atlas", "Other"]);
            let send = json!({"groupId":again,"channelId":hex::encode(atlas.general),
                "text":"Back","clientMessageId":format!("m-{op}"),"mentions":[]});
            assert!(guest.call("groups.send", &send)["result"]["sequence"].is_string());
            // What was left keeps its receipt, and stays closed.
            for (leave, left) in &receipts {
                assert_eq!(guest.call("groups.leave", leave)["result"], *left);
                let old = json!({"groupId":leave["groupId"]});
                assert_eq!(guest.call("groups.info", &old)["error"], "access_denied");
            }
            guest.finish();
            guest = start(dir);
        }
    }
    // Asked about the join it left, the profile does not take that key up again.
    let asked = guest.call("groups.join.status", &json!({"operationId":"join-1"}));
    assert_eq!(asked["error"], "access_denied");
    let atlas_now: Vec<Value> = listed(&mut guest)
        .into_iter()
        .filter(|r| r["name"] == "Atlas")
        .map(|r| r["groupId"].clone())
        .collect();
    assert_eq!(atlas_now, held[2..]);
    guest.finish();
    owner.finish();
    let db = rusqlite::Connection::open(dir.join("client.sqlite")).unwrap();
    let kept: (i64, i64) = db
        .query_row(
            "SELECT (SELECT count(*) FROM departures),
                (SELECT count(*) FROM joins WHERE state='joined')",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(kept, (2, 2));
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Sixteen Groups on one server was the most a profile could open or join.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_17th_and_18th_private_group_join_and_stay_after_a_restart() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let new: Vec<_> = [("Atlas", 1), ("Borealis", 2)]
        .map(|(name, op)| store.create(&key(3), [op; 16], name, "Mina").unwrap())
        .into();
    let held: Vec<_> = (10..26)
        .map(|n| {
            let name = format!("Group {n}");
            let made = store.create(&key(5), [n; 16], &name, "Jo").unwrap();
            (made.group, 5)
        })
        .collect();
    let (e, stop, task) = serve_lan(store, ip).await;
    let (owner_dir, guest_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    #[cfg(unix)]
    for d in [owner_dir.path(), guest_dir.path()] {
        protect(d, 0o700);
    }
    let owned: Vec<_> = new.iter().map(|g| (g.group, 3)).collect();
    provision(owner_dir.path(), &e, 7, &owned);
    provision(guest_dir.path(), &e, 8, &held);
    let mut owner = Pipe::start(owner_dir.path());
    owner.hello();
    let first = owner.call("groups.list", &json!({}))["result"].clone();
    let second = owner.call("groups.list", &json!({"cursor":first["next"]}))["result"].clone();
    let mut guest = Pipe::start(guest_dir.path());
    guest.hello();
    for (n, page) in [first, second].iter().enumerate() {
        let (handle, op) = (&page["groups"][0]["groupId"], format!("join-{n}"));
        let joined = join_as(&mut owner, handle, &mut guest, &op);
        guest.finish();
        guest = Pipe::start(guest_dir.path());
        guest.hello();
        assert_eq!(reachable(&mut guest).len(), 17 + n);
        let info = guest.call("groups.info", &json!({"groupId":joined}))["result"].clone();
        assert_eq!(info["name"], page["groups"][0]["name"]);
    }
    guest.finish();
    owner.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// `profile.json` as [`provision`] wrote it, with one more server.
fn provision_further(dir: &Path, e: &spaces_client::Endpoint, ca_name: &str) {
    let Trust::Pinned { ca, spki } = &e.trust else {
        unreachable!()
    };
    fs::write(dir.join("ca-2.der"), ca).unwrap();
    let path = dir.join("profile.json");
    let mut config: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    config["servers"] = json!([{"address":e.address.to_string(),"ca":ca_name,
        "serverKey":hex::encode(e.server.as_bytes()),"spki":hex::encode(spki)}]);
    config["plusIssuers"] = json!([hex::encode(key(30).public_key().as_bytes())]);
    fs::write(path, serde_json::to_vec(&config).unwrap()).unwrap();
}

/// The names of every Group listed, none of them unreachable.
fn reachable(p: &mut Pipe) -> Vec<String> {
    let (mut names, mut input) = (Vec::new(), json!({}));
    loop {
        let page = p.call("groups.list", &input)["result"].clone();
        for row in page["groups"].as_array().unwrap() {
            assert!(row.get("unreachable").is_none());
            names.push(row["name"].as_str().unwrap().to_owned());
        }
        let Some(next) = page.get("next") else {
            names.sort();
            return names;
        };
        input = json!({ "cursor": next });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_join_goes_to_the_server_its_link_names_next_to_hosted_groups() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let (home, away) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut store = Service::open(home.path()).unwrap();
    let other = store.create(&key(5), [2; 16], "Other", "Sam").unwrap();
    let (a, stop, task) = serve(store).await;
    let mut store = Service::open(away.path()).unwrap();
    let atlas = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (b, stop2, task2) = serve_lan_as(store, ip, 11).await;
    let (owner_dir, guest_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    #[cfg(unix)]
    for d in [owner_dir.path(), guest_dir.path()] {
        protect(d, 0o700);
    }
    provision(owner_dir.path(), &b, 7, &[(atlas.group, 3)]);
    let mut owner = Pipe::start(owner_dir.path());
    owner.hello();
    let handle = owner.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let issue = json!({"groupId":handle,"opId":"invite-1","action":"invite.issue",
        "purpose":"member","expires":now_ms() + 3_600_000});
    let locator = owner.call("groups.invite", &issue)["result"]["locator"].clone();
    let join = json!({"operationId":"join-1","locator":locator,"displayName":"Jo"});
    let op = json!({"operationId":"join-1"});

    // A profile with one server and a Group that Plus lists. The link's server
    // is not its own: a join is refused until it is provisioned.
    let dir = guest_dir.path();
    provision(dir, &a, 8, &[(other.group, 5)]);
    let mut guest = Pipe::start(dir);
    guest.hello();
    assert_eq!(guest.call("groups.join", &join)["error"], "trust_failed");
    let plus = json!({"complete":true,"spaces":[{"spaceId":hex::encode([0x5a; 16]),
        "state":"active","epoch":1,"owned":false,"name":"Hosted"}]});
    assert_eq!(
        guest.call("groups.hosted.sync", &plus)["result"]["active"],
        1
    );
    guest.finish();
    let before = fs::read(dir.join("profile.json")).unwrap();
    for bad in ["../ca-2.der", ".ca-2.der", ""] {
        provision_further(dir, &b, bad);
        let mut guest = Pipe::start(dir);
        let hello = guest.call("hello", &json!({"version":2}));
        assert_eq!(hello["error"], "storage_unavailable");
        guest.finish();
        fs::write(dir.join("profile.json"), &before).unwrap();
    }
    provision_further(dir, &b, "ca-2.der");
    let mut guest = Pipe::start(dir);
    guest.hello();
    assert_eq!(
        guest.call("groups.join", &join)["result"]["state"],
        "pending"
    );
    guest.finish();

    let requests = owner.call("groups.pending.list", &json!({"groupId":handle}))["result"].clone();
    let revision =
        owner.call("groups.info", &json!({"groupId":handle}))["result"]["revision"].clone();
    let decide = json!({"groupId":handle,"opId":"decide-1","expectedRevision":revision,
        "requestId":requests["requests"][0]["requestId"],"approve":true});
    assert!(owner
        .call("groups.pending.decide", &decide)
        .get("result")
        .is_some());
    owner.finish();

    // Without that server the saved join waits; it never asks the first one.
    let with_both = fs::read(dir.join("profile.json")).unwrap();
    fs::write(dir.join("profile.json"), &before).unwrap();
    let mut guest = Pipe::start(dir);
    guest.hello();
    assert_eq!(
        guest.call("groups.join.status", &op)["error"],
        "trust_failed"
    );
    guest.finish();
    fs::write(dir.join("profile.json"), &with_both).unwrap();
    let mut guest = Pipe::start(dir);
    guest.hello();
    let joined = guest.call("groups.join.status", &op)["result"].clone();
    assert_eq!(joined["state"], "joined");
    guest.finish();

    // All three kinds are in one list, and signing out of Plus leaves both servers.
    let mut guest = Pipe::start(dir);
    guest.hello();
    assert_eq!(reachable(&mut guest), ["Atlas", "Hosted", "Other"]);
    guest.call("groups.hosted.clear", &json!({}));
    assert_eq!(reachable(&mut guest), ["Atlas", "Other"]);
    guest.finish();
    for (stop, task) in [(stop, task), (stop2, task2)] {
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_join_with_a_lost_request_id_is_found_and_can_be_withdrawn() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let atlas = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let other = store.create(&key(5), [2; 16], "Other", "Sam").unwrap();
    let (e, stop, task) = serve_lan(store, ip).await;
    let (owner_dir, guest_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    #[cfg(unix)]
    for d in [owner_dir.path(), guest_dir.path()] {
        protect(d, 0o700);
    }
    provision(owner_dir.path(), &e, 7, &[(atlas.group, 3)]);
    provision(guest_dir.path(), &e, 8, &[(other.group, 5)]);
    let mut owner = Pipe::start(owner_dir.path());
    owner.hello();
    let handle = owner.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let issue = json!({"groupId":handle,"opId":"invite-1","action":"invite.issue",
        "purpose":"member","expires":now_ms() + 3_600_000});
    let locator = owner.call("groups.invite", &issue)["result"]["locator"].clone();

    // The server records the application, but the request ID is never saved.
    let mut guest = Pipe::start(guest_dir.path());
    guest.hello();
    guest.finish();
    let db_path = guest_dir.path().join("client.sqlite");
    let db = rusqlite::Connection::open(&db_path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER lose_reply BEFORE UPDATE OF pending ON joins
        BEGIN SELECT RAISE(ABORT,'interrupted'); END;",
    )
    .unwrap();
    drop(db);
    let join = json!({"operationId":"join-1","locator":locator,"displayName":"Jo"});
    let op = json!({"operationId":"join-1"});
    let mut guest = Pipe::start(guest_dir.path());
    guest.hello();
    assert_eq!(
        guest.call("groups.join", &join)["error"],
        "storage_unavailable"
    );
    guest.finish();
    let db = rusqlite::Connection::open(&db_path).unwrap();
    db.execute_batch("DROP TRIGGER lose_reply").unwrap();
    let missing: Option<Vec<u8>> = db
        .query_row("SELECT pending FROM joins", [], |r| r.get(0))
        .unwrap();
    assert!(missing.is_none());
    drop(db);

    // Status finds the request by the applicant key and shows its code.
    let requests = owner.call("groups.pending.list", &json!({"groupId":handle}))["result"].clone();
    let request = requests["requests"][0].clone();
    let mut guest = Pipe::start(guest_dir.path());
    guest.hello();
    let status = guest.call("groups.join.status", &op)["result"].clone();
    assert_eq!(status["state"], "pending");
    assert_eq!(status["comparison"], request["comparison"]);
    assert_eq!(status["expires"], request["expires"]);

    // And it can be withdrawn.
    assert_eq!(
        guest.call("groups.join.cancel", &op)["result"],
        json!({"operationId":"join-1","state":"cancelled"})
    );
    guest.finish();
    let after = owner.call("groups.pending.list", &json!({"groupId":handle}))["result"].clone();
    assert_eq!(after["requests"], json!([]));
    owner.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

fn started(dir: &Path) -> i64 {
    rusqlite::Connection::open(dir.join("client.sqlite"))
        .unwrap()
        .query_row("SELECT started FROM joins", [], |r| r.get(0))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_join_counts_from_the_challenge_and_a_store_fault_is_not_absence() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let atlas = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let other = store.create(&key(5), [2; 16], "Other", "Sam").unwrap();
    let (e, stop, task, relay) = serve_lan_relayed(store, ip).await;
    let (owner_dir, guest_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    #[cfg(unix)]
    for d in [owner_dir.path(), guest_dir.path()] {
        protect(d, 0o700);
    }
    provision(owner_dir.path(), &e, 7, &[(atlas.group, 3)]);
    provision(guest_dir.path(), &e, 8, &[(other.group, 5)]);
    let mut owner = Pipe::start(owner_dir.path());
    owner.hello();
    let handle = owner.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let issue = json!({"groupId":handle,"opId":"invite-1","action":"invite.issue",
        "purpose":"member","expires":now_ms() + 3_600_000});
    let locator = owner.call("groups.invite", &issue)["result"]["locator"].clone();
    owner.finish();

    let mut guest = Pipe::start(guest_dir.path());
    guest.hello();
    guest.finish();
    let db_path = guest_dir.path().join("client.sqlite");
    let db = rusqlite::Connection::open(&db_path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER lose_reply BEFORE UPDATE OF pending ON joins
        BEGIN SELECT RAISE(ABORT,'interrupted'); END;",
    )
    .unwrap();
    drop(db);
    let join = json!({"operationId":"join-1","locator":locator,"displayName":"Jo"});
    // The server's challenge takes a second to arrive.
    let mut guest = Pipe::start(guest_dir.path());
    guest.hello();
    relay.hold(Relay::CHALLENGE, std::time::Duration::from_millis(1000));
    let before = now_ms() as i64;
    assert_eq!(
        guest.call("groups.join", &join)["error"],
        "storage_unavailable"
    );
    guest.finish();
    relay.held();
    // The window starts when the challenge arrived, not when the join was journaled.
    assert!(started(guest_dir.path()) >= before + 600);

    // Pretend that window has passed. A lookup the store cannot answer is
    // never read as "no request", so the outcome stays uncertain.
    let db = rusqlite::Connection::open(&db_path).unwrap();
    db.execute_batch("DROP TRIGGER lose_reply; UPDATE joins SET started=0")
        .unwrap();
    drop(db);
    // The server holds the request, and cannot write while this lock is held.
    let slot = root.path().join("spaces").join(hex::encode(atlas.group));
    let lock = rusqlite::Connection::open(slot.join("space.sqlite")).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    let op = json!({"operationId":"join-1"});
    let mut guest = Pipe::start(guest_dir.path());
    guest.hello();
    assert_eq!(guest.call("groups.join.status", &op)["error"], "uncertain");
    assert_eq!(guest.call("groups.join.cancel", &op)["error"], "uncertain");
    guest.finish();
    lock.execute_batch("ROLLBACK").unwrap();
    drop(lock);
    let mut guest = Pipe::start(guest_dir.path());
    guest.hello();
    assert_eq!(
        guest.call("groups.join.status", &op)["result"]["state"],
        "pending"
    );
    guest.finish();
    // A lookup sent just before the deadline but answered after it: its
    // "none" is stale, so cancel stays uncertain instead of finalizing.
    let db = rusqlite::Connection::open(&db_path).unwrap();
    let wait = std::time::Duration::from_millis(2000);
    let deadline = now_ms() + wait.as_millis() as u64;
    db.execute(
        "INSERT INTO joins(op_id,request,grp,invite,display,secret,state,destination,started)
         SELECT 'ghost','{}',grp,?,display,?,'new',destination,? FROM joins WHERE op_id='join-1'",
        rusqlite::params![
            [9u8; 16].as_slice(),
            [7u8; 32].as_slice(),
            deadline as i64 - 61_000
        ],
    )
    .unwrap();
    drop(db);
    let mut guest = Pipe::start(guest_dir.path());
    guest.hello();
    relay.hold(Relay::REPLY, wait);
    let ghost = json!({"operationId":"ghost"});
    assert_eq!(
        guest.call("groups.join.cancel", &ghost)["error"],
        "uncertain"
    );
    assert!(relay.held() < deadline, "asked too late to prove anything");
    // Asked after the deadline, the same answer is final.
    assert_eq!(
        guest.call("groups.join.cancel", &ghost)["result"],
        json!({"operationId":"ghost","state":"cancelled"})
    );
    guest.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_profile_gains_the_challenge_column() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (e, stop, task) = serve(store).await;
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    provision(dir, &e, 9, &[(g.group, 3)]);
    // The joins table as it was before `started` existed.
    let db = rusqlite::Connection::open(dir.join("client.sqlite")).unwrap();
    db.execute_batch(
        "CREATE TABLE joins (
            op_id TEXT PRIMARY KEY, request TEXT NOT NULL,
            grp BLOB NOT NULL CHECK(length(grp)=16),
            invite BLOB NOT NULL CHECK(length(invite)=16),
            display TEXT NOT NULL,
            secret BLOB NOT NULL CHECK(length(secret)=32),
            pending BLOB CHECK(length(pending)=16),
            expires INTEGER,
            state TEXT NOT NULL,
            destination TEXT NOT NULL
        ) STRICT;
        INSERT INTO joins VALUES('old','{}',zeroblob(16),zeroblob(16),'Jo',zeroblob(32),
            NULL,NULL,'cancelled','x');",
    )
    .unwrap();
    drop(db);
    let mut p = Pipe::start(dir);
    p.hello();
    assert_eq!(
        p.call("groups.join.status", &json!({"operationId":"missing"}))["error"],
        "unknown_operation"
    );
    p.finish();
    assert_eq!(started(dir), 0);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_pushes_changes_only_to_a_version_2_parent() {
    let root = tempfile::tempdir().unwrap();
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    store
        .session(g.group, &key(3))
        .unwrap()
        .apply(
            [2; 16],
            1,
            spaces_core::Command::Admit {
                display: "Jo".into(),
                key: key(4).public_key(),
                admin: false,
            },
        )
        .unwrap();
    let (e, stop, task) = serve(store).await;
    provision(dir, &e, 9, &[(g.group, 3)]);
    let general = hex::encode(g.general);

    // Before the owner's first list there is no signed genesis: a member's
    // watch names no private support (the field is absent, not false).
    let jo_profile = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(jo_profile.path(), 0o700);
    provision(jo_profile.path(), &e, 10, &[(g.group, 4)]);
    let mut jo = Pipe::start(jo_profile.path());
    jo.hello();
    let jo_handle = jo.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let jo_watch = jo.call(
        "groups.watch",
        &json!({"groupId":jo_handle,"channelIds":[general]}),
    );
    assert_eq!(
        jo_watch["result"],
        json!({"groupId":jo_handle,"channels":[{"channelId":general,"head":"0"}],"watchId":"1"})
    );
    jo.0.stdin.take();
    jo.finish();

    // Version 1 never sees the op or an event.
    let mut v1 = Pipe::start(dir);
    v1.call("hello", &json!({"version":1}));
    let handle = v1.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let watch = json!({"groupId":handle,"channelIds":[general]});
    assert_eq!(v1.call("groups.watch", &watch)["error"], "unsupported");
    v1.0.stdin.take();
    v1.finish();

    let mut p = Pipe::start(dir);
    p.hello();
    let started = p.call("groups.watch", &watch);
    // The owner's first list sent the Group's local genesis, so the server
    // offers private conversations to this watch.
    assert_eq!(
        started["result"],
        json!({"groupId":handle,"channels":[{"channelId":general,"head":"0"}],
            "private":true,"watchId":"1"})
    );
    // A message from another session arrives unsolicited.
    let owner = key(3);
    let mut writer = e.open(&owner, g.group).await.unwrap();
    let draft = writer.prepare(g.general, "hi").unwrap();
    writer
        .transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let event = tokio::task::block_in_place(|| p.next_frame());
    assert_eq!(
        event,
        json!({"ev":"groups.changed","groupId":handle,"channelId":general,
            "reason":"message","head":"1","watchId":"1"})
    );
    // Requests still work alongside the watch.
    assert!(p.call("groups.info", &json!({"groupId":handle}))["result"].is_object());
    drop(writer);
    p.0.stdin.take();
    let output = p.0.wait_with_output().unwrap();
    assert!(output.stderr.is_empty());
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Wait up to `limit` for the child to exit; kill it otherwise.
fn exits_within(p: &mut Pipe, limit: std::time::Duration) -> bool {
    let start = std::time::Instant::now();
    while start.elapsed() < limit {
        if p.0.try_wait().unwrap().is_some() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    p.0.kill().unwrap();
    false
}

async fn one_group(
    dir: &Path,
    channels: usize,
) -> (
    spaces_client::Endpoint,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
    [u8; 16],
    Vec<[u8; 16]>,
) {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let mut ids = vec![g.general];
    let session = store.session(g.group, &key(3)).unwrap();
    for n in 1..channels {
        let selection = Selection {
            name: format!("C{n}"),
            members: vec![g.owner],
            bots: vec![],
        };
        ids.push(
            session
                .apply([n as u8 + 1; 16], n as u64, Command::Create(selection))
                .unwrap()
                .id,
        );
    }
    let (e, stop, task) = serve(store).await;
    provision(dir, &e, 9, &[(g.group, 3)]);
    (e, stop, task, g.group, ids)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_parent_that_stops_reading_never_blocks_the_child_forever() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (e, stop, task, group, ids) = one_group(dir, 1).await;
    let mut p = Pipe::start_with_deadline(dir, Some(2_000));
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let watch = json!({"groupId":handle,"channelIds":[hex::encode(ids[0])]});
    assert!(p.call("groups.watch", &watch)["result"].is_object());
    // The parent never reads again. Events fill the pipe until the child's
    // write deadline ends it.
    let owner = key(3);
    let started = std::time::Instant::now();
    let mut exited = false;
    'post: while started.elapsed() < std::time::Duration::from_secs(90) {
        let mut writer = e.open(&owner, group).await.unwrap();
        for _ in 0..100 {
            let draft = writer.prepare(ids[0], &"x".repeat(200)).unwrap();
            writer
                .transmit(&draft)
                .await
                .unwrap()
                .acknowledge()
                .await
                .unwrap();
            if p.0.try_wait().unwrap().is_some() {
                exited = true;
                break 'post;
            }
        }
    }
    if !exited {
        exited = tokio::task::block_in_place(|| {
            exits_within(&mut p, std::time::Duration::from_secs(10))
        });
    }
    assert!(exited, "the child blocked on a parent that stopped reading");
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reply_does_not_disarm_the_deadline_of_the_next_partial_frame() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_e, stop, task, _, _) = one_group(dir, 1).await;
    let mut p = Pipe::start_with_deadline(dir, Some(2_000));
    p.hello();
    // A full request, then the start of the next frame before its reply.
    p.write("groups.list", &json!({}));
    p.0.stdin.as_mut().unwrap().write_all(&[0, 0]).unwrap();
    p.0.stdin.as_mut().unwrap().flush().unwrap();
    let reply = tokio::task::block_in_place(|| p.next_frame());
    assert!(reply["result"].is_object());
    // The partial frame never completes: the watchdog must still end the child.
    let exited =
        tokio::task::block_in_place(|| exits_within(&mut p, std::time::Duration::from_secs(15)));
    assert!(
        exited,
        "the reply's disarm cancelled the partial frame's deadline"
    );
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_events_start_strictly_after_the_acknowledged_heads() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (e, stop, task, group, ids) = one_group(dir, 8).await;
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let busy = hex::encode(ids[0]);
    let watch =
        json!({"groupId":handle,"channelIds":ids.iter().map(hex::encode).collect::<Vec<_>>()});
    // A fixed number of posts, never racing the watch: five before it
    // starts, three once it has answered, so all that is read after the
    // acknowledged head fits one page.
    let post = |n: usize| {
        let e = e.clone();
        let ids = ids.clone();
        async move {
            let owner = key(3);
            let mut writer = e.open(&owner, group).await.unwrap();
            for _ in 0..n {
                let draft = writer.prepare(ids[0], "x").unwrap();
                writer
                    .transmit(&draft)
                    .await
                    .unwrap()
                    .acknowledge()
                    .await
                    .unwrap();
            }
        }
    };
    post(5).await;
    let ack = tokio::task::block_in_place(|| p.call("groups.watch", &watch));
    let acked: u64 = ack["result"]["channels"][0]["head"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(acked, 5, "{ack}");
    post(3).await;
    let first = tokio::task::block_in_place(|| loop {
        let frame = p.next_frame();
        if frame["channelId"] == busy {
            break frame;
        }
    });
    let head: u64 = first["head"].as_str().unwrap().parse().unwrap();
    // Notices that wait for the parent are merged to the newest head, so the
    // first one can be further on. Nothing is skipped: what is read after the
    // acknowledged head starts right there.
    assert!(
        head > acked,
        "first event {head} after acknowledged head {acked}"
    );
    p.write(
        "groups.open",
        &json!({"groupId":handle,"channelId":busy,"after":acked.to_string()}),
    );
    let page = tokio::task::block_in_place(|| loop {
        let frame = p.next_frame();
        if frame.get("re").is_some() {
            break frame;
        }
    });
    assert_eq!(
        page["result"]["messages"][0]["sequence"],
        json!((acked + 1).to_string()),
        "{page}"
    );
    p.0.stdin.take();
    let _ = p.0.wait();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_notices_are_dropped_once_access_loss_is_seen() {
    let root = tempfile::tempdir().unwrap();
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let jo = store
        .session(g.group, &key(3))
        .unwrap()
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Jo".into(),
                key: key(4).public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    let (e, stop, task) = serve(store).await;
    provision(dir, &e, 9, &[(g.group, 4)]);
    // Each pushed event waits 1 s before it is written, so notices queue up.
    // This relies on timing: the removal must be seen within the ~20 s it
    // would take to write every queued notice, which holds with a wide margin.
    let mut p = Pipe::start_with_env(
        dir,
        &[("MOUSSE_SPACES_STDIO_TEST_EVENT_DELAY_MS", "1000".into())],
    );
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let watch = json!({"groupId":handle,"channelIds":[hex::encode(g.general)]});
    assert!(p.call("groups.watch", &watch)["result"].is_object());
    let owner = key(3);
    let mut writer = e.open(&owner, g.group).await.unwrap();
    const N: usize = 20;
    for _ in 0..N {
        let draft = writer.prepare(g.general, "x").unwrap();
        writer
            .transmit(&draft)
            .await
            .unwrap()
            .acknowledge()
            .await
            .unwrap();
    }
    // Let every notice reach the child's queue; only a few are written yet.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    writer
        .command([9; 16], spaces_core::wire::Action::RemoveMember(jo))
        .await
        .unwrap();
    let mut messages = 0;
    let end = tokio::task::block_in_place(|| loop {
        let frame = p.next_frame();
        if frame["reason"] == "message" {
            messages += 1;
        } else if frame["reason"] == "ended" {
            break frame;
        }
    });
    assert_eq!(end["error"], "access_denied");
    assert!(
        messages < N,
        "all {messages} queued notices went out after access was lost"
    );
    // Nothing follows the end, and a new watch is accepted at once.
    drop(writer);
    p.0.stdin.take();
    let output = p.0.wait_with_output().unwrap();
    assert!(output.stdout.is_empty(), "frames after the end");
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ended_watch_frees_its_slot_without_another_reply() {
    let root = tempfile::tempdir().unwrap();
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let mut store = Service::open(root.path()).unwrap();
    let admit = |store: &mut Service, owner: u8, group, op| {
        store
            .session(group, &key(owner))
            .unwrap()
            .apply(
                [op; 16],
                1,
                Command::Admit {
                    display: "Jo".into(),
                    key: key(4).public_key(),
                    admin: false,
                },
            )
            .unwrap()
            .id
    };
    let a = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let b = store.create(&key(5), [2; 16], "Beta", "Sam").unwrap();
    let jo = admit(&mut store, 3, a.group, 3);
    admit(&mut store, 5, b.group, 4);
    let (e, stop, task) = serve(store).await;
    provision(dir, &e, 9, &[(a.group, 4), (b.group, 4)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let first = p.call("groups.list", &json!({}));
    let second = p.call("groups.list", &json!({"cursor":first["result"]["next"]}));
    let handle = |name: &str| {
        [&first, &second]
            .iter()
            .map(|r| &r["result"]["groups"][0])
            .find(|g| g["name"] == name)
            .unwrap()["groupId"]
            .clone()
    };
    let watch_a = json!({"groupId":handle("Atlas"),"channelIds":[hex::encode(a.general)]});
    for _ in 0..8 {
        assert!(p.call("groups.watch", &watch_a)["result"].is_object());
    }
    let mina = key(3);
    let mut owner = e.open(&mina, a.group).await.unwrap();
    owner
        .command([9; 16], spaces_core::wire::Action::RemoveMember(jo))
        .await
        .unwrap();
    let ended = tokio::task::block_in_place(|| {
        (0..8)
            .filter(|_| loop {
                let frame = p.next_frame();
                if frame["reason"] == "ended" {
                    break true;
                }
            })
            .count()
    });
    assert_eq!(ended, 8);
    // The parent was idle since the last ack: the slots are free already.
    let watch_b = json!({"groupId":handle("Beta"),"channelIds":[hex::encode(b.general)]});
    assert!(p.call("groups.watch", &watch_b)["result"].is_object());
    drop(owner);
    p.0.stdin.take();
    let _ = p.0.wait();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_out_of_range_test_delay_is_ignored() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (e, stop, task, group, ids) = one_group(dir, 1).await;
    let mut p = Pipe::start_with_env(
        dir,
        &[("MOUSSE_SPACES_STDIO_TEST_EVENT_DELAY_MS", "3600000".into())],
    );
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let watch = json!({"groupId":handle,"channelIds":[hex::encode(ids[0])]});
    assert!(p.call("groups.watch", &watch)["result"].is_object());
    let owner = key(3);
    let mut writer = e.open(&owner, group).await.unwrap();
    let draft = writer.prepare(ids[0], "hi").unwrap();
    writer
        .transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    // The event arrives promptly; an hour-long pause would hold it.
    let mut out = p.0.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut header = [0; 4];
        if out.read_exact(&mut header).is_ok() {
            let mut data = vec![0; u32::from_be_bytes(header) as usize];
            if out.read_exact(&mut data).is_ok() {
                let _ = tx.send(data);
            }
        }
    });
    let data = rx.recv_timeout(std::time::Duration::from_secs(10));
    // Never leave a stalled child behind, even when the check fails.
    p.0.kill().unwrap();
    let _ = p.0.wait();
    let data = data.expect("the out-of-range delay was applied");
    let event: Value = serde_json::from_slice(&data[1..]).unwrap();
    assert_eq!(event["reason"], "message");
    drop(writer);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unwatch_ends_the_watch_and_frees_its_slot() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (e, stop, task, group, ids) = one_group(dir, 1).await;

    let mut v1 = Pipe::start(dir);
    v1.call("hello", &json!({"version":1}));
    let handle = v1.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let unwatch = json!({"groupId":handle});
    assert_eq!(v1.call("groups.unwatch", &unwatch)["error"], "unsupported");
    v1.0.stdin.take();
    v1.finish();

    let mut p = Pipe::start(dir);
    p.hello();
    // Nothing to end yet.
    assert_eq!(
        p.call("groups.unwatch", &unwatch)["result"],
        json!({"groupId":handle,"unwatched":false})
    );
    let watch = json!({"groupId":handle,"channelIds":[hex::encode(ids[0])]});
    // Neither the helper nor the server stops at eight.
    for _ in 0..12 {
        assert!(p.call("groups.watch", &watch)["result"].is_object());
    }
    assert_eq!(
        p.call("groups.unwatch", &unwatch)["result"],
        json!({"groupId":handle,"unwatched":true})
    );
    // One final frame per ended watch, after the reply.
    for n in 1..=12 {
        assert_eq!(
            tokio::task::block_in_place(|| p.next_frame()),
            json!({"ev":"groups.changed","groupId":handle,"watchId":n.to_string(),
                "reason":"ended","error":"unwatched"})
        );
    }
    // Nothing follows: a new message raises no event, and the next frame is
    // this reply.
    let owner = key(3);
    let mut writer = e.open(&owner, group).await.unwrap();
    let draft = writer.prepare(ids[0], "after").unwrap();
    writer
        .transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(p.call("groups.info", &unwatch)["result"].is_object());
    // The slots are free at once.
    assert!(p.call("groups.watch", &watch)["result"].is_object());
    drop(writer);
    p.0.stdin.take();
    let _ = p.0.wait();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unwatch_writes_its_ended_frames_before_the_next_reply() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_e, stop, task, _, ids) = one_group(dir, 1).await;
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let watch = json!({"groupId":handle,"channelIds":[hex::encode(ids[0])]});
    let mut old = Vec::new();
    for _ in 0..4 {
        old.push(p.call("groups.watch", &watch)["result"]["watchId"].clone());
    }
    for _ in 0..20 {
        // Unwatch and rewatch without draining in between.
        p.write("groups.unwatch", &json!({"groupId":handle}));
        let unwatch_id = p.1;
        p.write("groups.watch", &watch);
        let frames: Vec<Value> =
            tokio::task::block_in_place(|| (0..old.len() + 2).map(|_| p.next_frame()).collect());
        assert_eq!(frames[0]["re"], unwatch_id);
        assert_eq!(frames[0]["result"]["unwatched"], true);
        let ended: Vec<Value> = frames[1..=old.len()]
            .iter()
            .map(|f| {
                assert_eq!(f["reason"], "ended", "{frames:?}");
                f["watchId"].clone()
            })
            .collect();
        assert_eq!(ended, old);
        let reply = &frames[old.len() + 1];
        assert_eq!(reply["re"], unwatch_id + 1);
        old = vec![reply["result"]["watchId"].clone()];
        assert!(old[0].is_string());
    }
    p.0.stdin.take();
    let _ = p.0.wait();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_registers_lists_and_removes_its_own_bot() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_e, stop, task, _group, _ids) = one_group(dir, 1).await;

    let mut v1 = Pipe::start(dir);
    v1.call("hello", &json!({"version":1}));
    let handle = v1.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let list = json!({"groupId":handle});
    assert_eq!(v1.call("groups.bots.list", &list)["error"], "unsupported");
    v1.0.stdin.take();
    v1.finish();

    let mut p = Pipe::start(dir);
    let hello = p.call("hello", &json!({"version":2}))["result"].clone();
    for op in [
        "groups.bots.register",
        "groups.bots.remove",
        "groups.bots.list",
        "groups.bots.pending",
    ] {
        assert!(
            hello["capabilities"]
                .as_array()
                .unwrap()
                .contains(&json!(op)),
            "{op}"
        );
    }
    let info = p.call("groups.info", &list)["result"].clone();
    let me = info["myMemberId"].clone();
    let register = json!({"groupId":handle,"opId":"bot-1","expectedRevision":info["revision"],
        "name":"Helper"});
    let registered = p.call("groups.bots.register", &register)["result"].clone();
    let bot = registered["botId"].as_str().unwrap().to_string();
    assert_eq!(bot.len(), 32);
    // A retry under the same opId answers the same receipt and keeps the same key.
    assert_eq!(
        p.call("groups.bots.register", &register)["result"],
        registered
    );
    let mut changed = register.clone();
    changed["name"] = json!("Other");
    assert_eq!(
        p.call("groups.bots.register", &changed)["error"],
        "id_conflict"
    );

    // The member's own bot is active at once; nobody has to approve it.
    let after = p.call("groups.info", &list)["result"].clone();
    assert_eq!(after["revision"], registered["revision"]);
    assert_eq!(after["bots"][0]["botId"], json!(bot));
    assert_eq!(after["bots"][0]["name"], "Helper");
    assert_eq!(after["bots"][0]["ownerMemberId"], me);
    assert_eq!(
        p.call("groups.bots.pending", &list)["result"],
        json!({"groupId":handle,"bots":[]})
    );
    // Only bots this profile runs (it holds their keys) are listed, never a key.
    assert_eq!(
        p.call("groups.bots.list", &list)["result"],
        json!({"groupId":handle,"bots":[{"botId":bot,"name":"Helper"}]})
    );

    let remove = json!({"groupId":handle,"opId":"bot-2","expectedRevision":registered["revision"],
        "botId":bot});
    let removed = p.call("groups.bots.remove", &remove)["result"].clone();
    assert!(removed["revision"].is_string());
    assert_eq!(p.call("groups.bots.remove", &remove)["result"], removed);
    assert_eq!(p.call("groups.info", &list)["result"]["bots"], json!([]));
    assert_eq!(
        p.call("groups.bots.list", &list)["result"],
        json!({"groupId":handle,"bots":[]})
    );
    p.0.stdin.take();
    let _ = p.0.wait();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

fn bot_rows(dir: &Path) -> Vec<(String, Option<Vec<u8>>, bool, bool)> {
    let db = rusqlite::Connection::open(dir.join("client.sqlite")).unwrap();
    let mut q = db
        .prepare("SELECT op_id,bot,secret IS NOT NULL,removed FROM bot_keys ORDER BY op_id")
        .unwrap();
    q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn close(mut p: Pipe) {
    p.0.stdin.take();
    let _ = p.0.wait();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bot_registration_recovers_through_status_and_never_revives_a_removed_bot() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_e, stop, task, _group, _ids) = one_group(dir, 1).await;

    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let list = json!({"groupId":handle});
    let info = p.call("groups.info", &list)["result"].clone();

    // Rejected requests leave no key and no journal entry behind.
    let mut unknown = json!({"groupId":"00","opId":"bad-1","expectedRevision":info["revision"],
        "name":"Helper"});
    assert!(p.call("groups.bots.register", &unknown)["error"].is_string());
    unknown["groupId"] = handle.clone();
    unknown["name"] = json!(" ");
    assert_eq!(
        p.call("groups.bots.register", &unknown)["error"],
        "invalid_request"
    );
    let stale = json!({"groupId":handle,"opId":"bad-2","expectedRevision":"0","name":"Helper"});
    assert_eq!(
        p.call("groups.bots.register", &stale)["error"],
        "stale_revision"
    );

    let register = json!({"groupId":handle,"opId":"bot-1","expectedRevision":info["revision"],
        "name":"Helper"});
    let registered = p.call("groups.bots.register", &register)["result"].clone();
    let bot = registered["botId"].clone();
    close(p);
    assert_eq!(
        bot_rows(dir).len(),
        1,
        "only the committed registration keeps a key"
    );
    let bot_bytes = hex::decode(bot.as_str().unwrap()).unwrap();

    // The child stopped after the server committed but before it bound the bot ID.
    rusqlite::Connection::open(dir.join("client.sqlite"))
        .unwrap()
        .execute("UPDATE bot_keys SET bot=NULL", [])
        .unwrap();
    let mut p = Pipe::start(dir);
    p.hello();
    assert_eq!(
        p.call("groups.bots.list", &list)["result"],
        json!({"groupId":handle,"bots":[]})
    );
    let status = json!({"groupId":handle,"opId":"bot-1"});
    assert_eq!(
        p.call("groups.commands.status", &status)["result"],
        json!({"opId":"bot-1","state":"committed","result":registered})
    );
    assert_eq!(
        p.call("groups.bots.list", &list)["result"],
        json!({"groupId":handle,"bots":[{"botId":bot,"name":"Helper"}]})
    );

    let remove = json!({"groupId":handle,"opId":"bot-2","expectedRevision":registered["revision"],
        "botId":bot});
    let removed = p.call("groups.bots.remove", &remove)["result"].clone();
    close(p);
    // The child stopped after the removal committed but before it forgot the key.
    rusqlite::Connection::open(dir.join("client.sqlite"))
        .unwrap()
        .execute(
            "UPDATE bot_keys SET removed=0, secret=?, bot=?",
            rusqlite::params![vec![7u8; 32], bot_bytes],
        )
        .unwrap();
    let mut p = Pipe::start(dir);
    p.hello();
    let status = json!({"groupId":handle,"opId":"bot-2"});
    assert_eq!(
        p.call("groups.commands.status", &status)["result"],
        json!({"opId":"bot-2","state":"committed","result":removed})
    );
    assert_eq!(
        p.call("groups.bots.list", &list)["result"],
        json!({"groupId":handle,"bots":[]})
    );

    // An old retry of the registration answers its receipt but never brings the bot back.
    assert_eq!(
        p.call("groups.bots.register", &register)["result"],
        registered
    );
    assert_eq!(
        p.call("groups.bots.list", &list)["result"],
        json!({"groupId":handle,"bots":[]})
    );
    assert_eq!(p.call("groups.info", &list)["result"]["bots"], json!([]));
    close(p);
    assert_eq!(
        bot_rows(dir),
        vec![("bot-1".to_string(), Some(bot_bytes), false, true)],
        "the removed bot's key is gone for good"
    );
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bot_reads_live_mentions_from_its_start_and_replies_once_per_op() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (e, stop, task, group, ids) = one_group(dir, 1).await;
    let general = hex::encode(ids[0]);

    let mut v1 = Pipe::start(dir);
    v1.call("hello", &json!({"version":1}));
    let handle = v1.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    for op in [
        "groups.bots.mentions",
        "groups.bots.reply",
        "groups.bots.reply.status",
    ] {
        assert_eq!(
            v1.call(op, &json!({"groupId":handle}))["error"],
            "unsupported"
        );
    }
    v1.0.stdin.take();
    v1.finish();

    let mut p = Pipe::start(dir);
    p.hello();
    let info = p.call("groups.info", &json!({"groupId":handle}))["result"].clone();
    let register = json!({"groupId":handle,"opId":"bot-1","expectedRevision":info["revision"],
        "name":"Helper"});
    let bot = p.call("groups.bots.register", &register)["result"]["botId"].clone();
    let bot_id: [u8; 16] = hex::decode(bot.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    answer_everyone(&mut p, &handle, &bot);

    // A person mentions the bot before it ever ran: context, never an invocation.
    let owner = key(3);
    let mut writer = e.open(&owner, group).await.unwrap();
    let early = writer
        .prepare_mentioning(ids[0], "early", vec![bot_id])
        .unwrap();
    writer
        .transmit(&early)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();

    let feed = json!({"groupId":handle,"botId":bot});
    let first = p.call("groups.bots.mentions", &feed)["result"].clone();
    assert_eq!(first["mentions"], json!([]));
    assert_eq!(first["start"], first["head"]);
    let start = first["start"].clone();

    let ask = writer
        .prepare_mentioning(ids[0], "help please", vec![bot_id])
        .unwrap();
    writer
        .transmit(&ask)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let plain = writer.prepare(ids[0], "no mention").unwrap();
    writer
        .transmit(&plain)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();

    let live = p.call("groups.bots.mentions", &feed)["result"].clone();
    assert_eq!(live["start"], start);
    let rows = live["mentions"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["text"], "help please");
    assert_eq!(rows[0]["channelId"], json!(general));
    assert_eq!(rows[0]["memberId"], info["myMemberId"]);
    assert_eq!(rows[0]["messageId"], json!(hex::encode(ask.id())));
    // An earlier cursor never reaches back past the start.
    let mut from_zero = feed.clone();
    from_zero["after"] = json!("0");
    assert_eq!(
        p.call("groups.bots.mentions", &from_zero)["result"]["mentions"],
        live["mentions"]
    );
    let mut after = feed.clone();
    after["after"] = rows[0]["cursor"].clone();
    assert_eq!(
        p.call("groups.bots.mentions", &after)["result"]["mentions"],
        json!([])
    );

    // A reply is journaled under its opId: a retry reads its status and never sends twice.
    let reply = json!({"groupId":handle,"botId":bot,"opId":"reply-1","channelId":general,
        "text":"On it","replyTo":hex::encode(ask.id())});
    let sent = p.call("groups.bots.reply", &reply)["result"].clone();
    assert_eq!(sent["messageId"].as_str().unwrap().len(), 32);
    assert_eq!(p.call("groups.bots.reply", &reply)["result"], sent);
    let mut changed = reply.clone();
    changed["text"] = json!("Other");
    assert_eq!(
        p.call("groups.bots.reply", &changed)["error"],
        "id_conflict"
    );
    let status = json!({"groupId":handle,"botId":bot,"opId":"reply-1"});
    assert_eq!(
        p.call("groups.bots.reply.status", &status)["result"],
        json!({"state":"committed","messageId":sent["messageId"],"sequence":sent["sequence"]})
    );
    let mut missing = status.clone();
    missing["opId"] = json!("reply-9");
    assert_eq!(
        p.call("groups.bots.reply.status", &missing)["error"],
        "unknown_operation"
    );

    let page = p.call(
        "groups.open",
        &json!({"groupId":handle,"channelId":general}),
    )["result"]
        .clone();
    let texts: Vec<_> = page["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["text"].clone())
        .collect();
    assert_eq!(texts.iter().filter(|t| *t == "On it").count(), 1);
    // The bot's own reply never shows up as a mention.
    assert_eq!(
        p.call("groups.bots.mentions", &after)["result"]["mentions"],
        json!([])
    );

    drop(writer);
    p.0.stdin.take();
    let _ = p.0.wait();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A Group with a registered bot whose mention start is recorded.
async fn bot_group(
    dir: &Path,
) -> (
    spaces_client::Endpoint,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
    [u8; 16],
    Vec<[u8; 16]>,
    Pipe,
    Value,
    Value,
    Value,
) {
    let (e, stop, task, group, ids) = one_group(dir, 1).await;
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let info = p.call("groups.info", &json!({"groupId":handle}))["result"].clone();
    let register = json!({"groupId":handle,"opId":"bot-1","expectedRevision":info["revision"],
        "name":"Helper"});
    let registered = p.call("groups.bots.register", &register)["result"].clone();
    let bot = registered["botId"].clone();
    let feed = json!({"groupId":handle,"botId":bot});
    assert_eq!(
        p.call("groups.bots.mentions", &feed)["result"]["mentions"],
        json!([])
    );
    (e, stop, task, group, ids, p, handle, bot, registered)
}

/// Let every member ask `bot` for answers. A bot's reply commits only when
/// it names a mention of the bot whose author may ask it now, and nobody may
/// until an editor grants the answer right.
fn answer_everyone(p: &mut Pipe, handle: &Value, bot: &Value) {
    let at = json!({"groupId":handle,"botId":bot});
    let read = p.call("groups.rights.read", &at)["result"].clone();
    let save = json!({"groupId":handle,"opId":format!("answer-{}", bot.as_str().unwrap()),
        "expectedVersion":read["version"],"botId":bot,
        "abilities":[{"abilityId":"answer","version":1,"to":[{"kind":"everyone"}]}]});
    let saved = p.call("groups.rights.save", &save)["result"].clone();
    assert_eq!(saved["set"], true, "{saved}");
}

/// This profile's member mentions `bot` in `channel`: what a reply may answer.
fn mention(p: &mut Pipe, handle: &Value, channel: &str, bot: &Value, op: &str) -> Value {
    let send = json!({"groupId":handle,"channelId":channel,"clientMessageId":op,
        "text":"Helper, a moment?","mentions":[bot]});
    let id = p.call("groups.send", &send)["result"]["messageId"].clone();
    assert!(id.is_string(), "{id}");
    id
}

/// The same, as a signed command of the Group's owner.
async fn grant_everyone(writer: &mut spaces_client::Client<'_>, op: [u8; 16], bot: [u8; 16]) {
    let right = spaces_core::rights::AnswerRight {
        everyone: true,
        ..Default::default()
    };
    writer
        .command(op, spaces_core::wire::Action::SetAnswerRight { bot, right })
        .await
        .unwrap();
}

fn count(dir: &Path, sql: &str) -> i64 {
    rusqlite::Connection::open(dir.join("client.sqlite"))
        .unwrap()
        .query_row(sql, [], |r| r.get(0))
        .unwrap()
}

/// A message from someone with this client session.
async fn say(c: &mut spaces_client::Client<'_>, channel: [u8; 16], text: &str) {
    let draft = c.prepare(channel, text).unwrap();
    c.transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
}

/// What this profile sent itself is never unread for it; what someone else
/// wrote, and what its own bot replied, is. The count stays after a restart,
/// and a send whose receipt was lost is the server's to tell apart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn own_sends_are_not_unread_but_others_and_bots_are() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let admit = Command::Admit {
        display: "Jo".into(),
        key: key(4).public_key(),
        admin: false,
    };
    store
        .session(g.group, &key(3))
        .unwrap()
        .apply([2; 16], 1, admit)
        .unwrap();
    let (e, stop, task) = serve(store).await;
    provision(dir, &e, 9, &[(g.group, 3)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let info = p.call("groups.info", &json!({"groupId":handle}))["result"].clone();
    let register = json!({"groupId":handle,"opId":"bot-1","expectedRevision":info["revision"],
        "name":"Helper"});
    let bot = p.call("groups.bots.register", &register)["result"]["botId"].clone();
    let feed = json!({"groupId":handle,"botId":bot});
    assert!(p.call("groups.bots.mentions", &feed)["result"].is_object());
    answer_everyone(&mut p, &handle, &bot);
    let general = hex::encode(g.general);
    let target = json!({"groupId":handle,"channelId":general});
    let unread = |p: &mut Pipe| p.call("groups.channels.info", &target)["result"]["unread"].clone();
    let send = |p: &mut Pipe, id: &str| {
        let send = json!({"groupId":handle,"channelId":general,"clientMessageId":id,
            "text":"mine","mentions":[]});
        p.call("groups.send", &send)
    };
    let jo_key = key(4);
    let mut jo = e.open(&jo_key, g.group).await.unwrap();

    assert!(p.call("groups.open", &target)["result"].is_object());
    assert!(send(&mut p, "own-1")["result"].is_object());
    assert_eq!(unread(&mut p), 0);
    // Someone else's message stays unread through an own send after it.
    say(&mut jo, g.general, "one").await;
    assert_eq!(unread(&mut p), 1);
    assert!(send(&mut p, "own-2")["result"].is_object());
    assert_eq!(unread(&mut p), 1);
    say(&mut jo, g.general, "two").await;
    assert_eq!(unread(&mut p), 2);
    // A mention is an own send; the bot's reply to it is not.
    let asked = mention(&mut p, &handle, &general, &bot, "ask-1");
    assert_eq!(unread(&mut p), 2);
    let reply = json!({"groupId":handle,"botId":bot,"opId":"reply-1","channelId":general,
        "text":"On it","replyTo":asked});
    assert!(p.call("groups.bots.reply", &reply)["result"].is_object());
    assert_eq!(unread(&mut p), 3);

    let mut p = reopen(p, dir);
    assert_eq!(unread(&mut p), 3);
    let listed = p.call("groups.list", &json!({}));
    assert_eq!(listed["result"]["groups"][0]["channels"][0]["unread"], 3);
    let info = p.call("groups.info", &json!({"groupId":handle}));
    assert_eq!(info["result"]["channels"][0]["unread"], 3);
    assert!(p.call("groups.open", &target)["result"].is_object());
    assert_eq!(unread(&mut p), 0);

    // The server takes the send but its receipt is lost here. The server
    // still knows the message is the member's own.
    close(p);
    lose(dir, "seq", "drafts");
    let mut p = Pipe::start(dir);
    p.hello();
    assert_eq!(send(&mut p, "own-3")["error"], "storage_unavailable");
    assert_eq!(unread(&mut p), 0);
    close(p);
    database(dir).execute_batch("DROP TRIGGER lost").unwrap();
    let mut p = Pipe::start(dir);
    p.hello();
    assert_eq!(send(&mut p, "own-3")["result"]["sequence"], "7");
    assert_eq!(unread(&mut p), 0);
    say(&mut jo, g.general, "three").await;
    assert_eq!(unread(&mut p), 1);

    drop(jo);
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A server with `channel.unread` leaves out the member's own messages from
/// every one of its devices. Someone else's, and another member's, count.
/// A new device starts at the head and only later messages count.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn own_messages_from_other_devices_are_not_unread() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let owner = store.session(g.group, &key(3)).unwrap();
    for (op, rev, name, n) in [(2, 1, "Jo", 4), (3, 2, "Sam", 5)] {
        let admit = Command::Admit {
            display: name.into(),
            key: key(n).public_key(),
            admin: false,
        };
        owner.apply([op; 16], rev, admit).unwrap();
    }
    let (e, stop, task) = serve(store).await;
    // Mina's laptop: a second device of the same member.
    let request = e.add_device(&key(6), g.group, g.owner).await.unwrap();
    let mina_key = key(3);
    let mut mina = e.open(&mina_key, g.group).await.unwrap();
    let approve = Action::ApproveDevice {
        request: request.id,
        applicant: request.applicant,
    };
    mina.command([7; 16], approve).await.unwrap();
    drop(mina);
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (desk, laptop, sam) = (dirs[0].path(), dirs[1].path(), dirs[2].path());
    #[cfg(unix)]
    for dir in [desk, laptop, sam] {
        protect(dir, 0o700);
    }
    provision(desk, &e, 9, &[(g.group, 3)]);
    provision(laptop, &e, 8, &[(g.group, 6)]);
    provision(sam, &e, 7, &[(g.group, 5)]);
    let start = |dir: &Path| {
        let mut p = Pipe::start(dir);
        p.hello();
        let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
        let target = json!({"groupId":handle,"channelId":hex::encode(g.general)});
        assert!(p.call("groups.open", &target)["result"].is_object());
        (p, target)
    };
    let unread = |(p, target): &mut (Pipe, Value)| {
        p.call("groups.channels.info", target)["result"]["unread"].clone()
    };
    let send = |(p, target): &mut (Pipe, Value), id: &str| {
        let mut send = target.clone();
        send["clientMessageId"] = json!(id);
        send["text"] = json!("mine");
        send["mentions"] = json!([]);
        assert!(p.call("groups.send", &send)["result"].is_object());
    };
    let jo_key = key(4);
    let mut jo = e.open(&jo_key, g.group).await.unwrap();

    let mut desk = start(desk);
    let mut sam = start(sam);
    // The laptop is newly enrolled: it has not seen the channel yet.
    let (p, target) = start(laptop);
    close(p);
    let handle = target["groupId"].as_str().unwrap();
    database(laptop)
        .execute("DELETE FROM positions", [])
        .unwrap();
    database(laptop)
        .execute("INSERT INTO baselines(scope) VALUES(?)", [handle])
        .unwrap();

    send(&mut desk, "desk-1");
    say(&mut jo, g.general, "one").await;
    assert_eq!(unread(&mut desk), 1);
    assert_eq!(unread(&mut sam), 2);
    // Its first look sets the laptop's baseline at the head: nothing unread.
    let mut p = Pipe::start(laptop);
    p.hello();
    let listed = p.call("groups.list", &json!({}));
    assert_eq!(listed["result"]["groups"][0]["channels"][0]["unread"], 0);
    let mut laptop = (p, target);
    assert_eq!(unread(&mut laptop), 0);

    // Mina writes on her desk: never unread on her laptop.
    send(&mut desk, "desk-2");
    assert_eq!(unread(&mut laptop), 0);
    assert_eq!(unread(&mut desk), 1);
    // Someone else's message counts on both.
    say(&mut jo, g.general, "two").await;
    assert_eq!(unread(&mut laptop), 1);
    assert_eq!(unread(&mut desk), 2);
    // Another member's own message is theirs, not Mina's.
    send(&mut sam, "sam-1");
    assert_eq!(unread(&mut laptop), 2);
    assert_eq!(unread(&mut sam), 4);
    send(&mut laptop, "laptop-1");
    assert_eq!(unread(&mut desk), 3);
    assert_eq!(unread(&mut laptop), 2);
    assert_eq!(unread(&mut sam), 5);
    // Every way of reading the count agrees.
    let (p, target) = &mut laptop;
    let handle = target["groupId"].clone();
    let info = p.call("groups.info", &json!({"groupId":handle}));
    assert_eq!(info["result"]["channels"][0]["unread"], 2);
    let listed = p.call("groups.list", &json!({}));
    assert_eq!(listed["result"]["groups"][0]["channels"][0]["unread"], 2);

    drop(jo);
    for (p, _) in [desk, laptop, sam] {
        close(p);
    }
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A Group with Mina (key 3) and Jo (key 4), in a store that outlives its
/// server so the server can stop and start again at the same address.
fn atlas_with_jo(data: &Path) -> spaces_store::Created {
    let mut store = Service::open(data).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let admit = Command::Admit {
        display: "Jo".into(),
        key: key(4).public_key(),
        admin: false,
    };
    store
        .session(g.group, &key(3))
        .unwrap()
        .apply([2; 16], 1, admit)
        .unwrap();
    g
}

/// The reply to one request, and the pushed events written before it.
fn answer(p: &mut Pipe, op: &str, input: &Value) -> (Vec<Value>, Value) {
    tokio::task::block_in_place(|| {
        p.write(op, input);
        let mut events = Vec::new();
        loop {
            let frame = p.next_frame();
            if frame.get("ev").is_some() {
                events.push(frame);
            } else {
                assert_eq!(frame["re"], p.1, "{frame}");
                return (events, frame);
            }
        }
    })
}

/// Pushed events up to and including the first that `last` accepts.
fn events_until(p: &mut Pipe, last: impl Fn(&Value) -> bool) -> Vec<Value> {
    tokio::task::block_in_place(|| {
        let mut events = Vec::new();
        loop {
            let frame = p.next_frame();
            assert!(frame.get("ev").is_some(), "{frame}");
            let done = last(&frame);
            events.push(frame);
            if done {
                return events;
            }
        }
    })
}

/// The channel's unread count read three ways: `groups.channels.info`,
/// `groups.info` and `groups.list`. Pushed events in between are skipped.
fn unread_everywhere(p: &mut Pipe, target: &Value) -> [Value; 3] {
    let channel = answer(p, "groups.channels.info", target).1;
    let info = answer(p, "groups.info", &json!({"groupId":target["groupId"]})).1;
    let listed = answer(p, "groups.list", &json!({})).1;
    [
        channel["result"]["unread"].clone(),
        info["result"]["channels"][0]["unread"].clone(),
        listed["result"]["groups"][0]["channels"][0]["unread"].clone(),
    ]
}

fn is_message(head: &'static str) -> impl Fn(&Value) -> bool {
    move |ev| ev["reason"] == "message" && ev["head"] == head
}

fn ended(ev: &Value) -> bool {
    ev["reason"] == "ended"
}

/// The member's own message never adds to unread, however late its event
/// comes: when the connection drops before the event is written and a
/// reconnect replays it, or when the read has already moved past it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_event_for_an_own_message_adds_no_unread() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let data = tempfile::tempdir().unwrap();
    let g = atlas_with_jo(data.path());
    let server = Loopback::new();
    let store = || Service::open(data.path()).unwrap();
    let (e, stop, task) = server
        .serve("127.0.0.1:0".parse().unwrap(), store(), key(2).public_key())
        .await;
    let addr = e.address.loopback().unwrap();
    provision(dir, &e, 9, &[(g.group, 3)]);
    // Each pushed event waits 1.5 s before it is written.
    let mut p = Pipe::start_with_env(
        dir,
        &[("MOUSSE_SPACES_STDIO_TEST_EVENT_DELAY_MS", "1500".into())],
    );
    p.hello();
    let handle =
        answer(&mut p, "groups.list", &json!({})).1["result"]["groups"][0]["groupId"].clone();
    let general = hex::encode(g.general);
    let target = json!({"groupId":handle,"channelId":general});
    assert!(answer(&mut p, "groups.open", &target).1["result"].is_object());
    let watch = |after: &str| {
        json!({"groupId":handle,"channelIds":[general],"resume":true,"readSync":true,
            "cursors":{general.clone(): after}})
    };
    assert!(answer(&mut p, "groups.watch", &watch("0")).1["result"].is_object());
    let send = |p: &mut Pipe, id: &str| {
        let send = json!({"groupId":handle,"channelId":general,"clientMessageId":id,
            "text":"mine","mentions":[]});
        answer(p, "groups.send", &send).1
    };

    // The send is taken; the connection drops before its event is written.
    assert_eq!(send(&mut p, "own-1")["result"]["sequence"], "1");
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    let lost = events_until(&mut p, ended);
    assert!(!lost.iter().any(|ev| ev["reason"] == "message"), "{lost:?}");

    // Back online: the catch-up and the replayed event add nothing.
    let (_, stop, task) = server.serve(addr, store(), key(2).public_key()).await;
    assert_eq!(unread_everywhere(&mut p, &target), [0, 0, 0]);
    assert!(answer(&mut p, "groups.watch", &watch("0")).1["result"].is_object());
    events_until(&mut p, is_message("1"));
    assert_eq!(unread_everywhere(&mut p, &target), [0, 0, 0]);

    // The read moves past the next own message (on another of Mina's
    // sessions) before its event is written here.
    assert_eq!(send(&mut p, "own-2")["result"]["sequence"], "2");
    let mina_key = key(3);
    let mut mina = e.open(&mina_key, g.group).await.unwrap();
    assert_eq!(mina.advance_read(g.general, 2).await.unwrap(), Some(2));
    events_until(&mut p, is_message("2"));
    assert_eq!(unread_everywhere(&mut p, &target), [0, 0, 0]);

    // Someone else's message still counts.
    let jo_key = key(4);
    let mut jo = e.open(&jo_key, g.group).await.unwrap();
    say(&mut jo, g.general, "one").await;
    events_until(&mut p, is_message("3"));
    assert_eq!(unread_everywhere(&mut p, &target), [1, 1, 1]);

    drop((mina, jo));
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Another member's message written while this device was disconnected
/// counts exactly once: the catch-up, the replayed event, a second replay
/// and later live events never add it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_missed_during_a_disconnect_counts_once() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let data = tempfile::tempdir().unwrap();
    let g = atlas_with_jo(data.path());
    let server = Loopback::new();
    let store = || Service::open(data.path()).unwrap();
    let (e, stop, task) = server
        .serve("127.0.0.1:0".parse().unwrap(), store(), key(2).public_key())
        .await;
    let addr = e.address.loopback().unwrap();
    provision(dir, &e, 9, &[(g.group, 3)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle =
        answer(&mut p, "groups.list", &json!({})).1["result"]["groups"][0]["groupId"].clone();
    let general = hex::encode(g.general);
    let target = json!({"groupId":handle,"channelId":general});
    assert!(answer(&mut p, "groups.open", &target).1["result"].is_object());
    let watch = |after: &str| {
        json!({"groupId":handle,"channelIds":[general],"resume":true,"readSync":true,
            "cursors":{general.clone(): after}})
    };
    assert!(answer(&mut p, "groups.watch", &watch("0")).1["result"].is_object());
    assert_eq!(unread_everywhere(&mut p, &target), [0, 0, 0]);

    // The server restarts; Jo writes before this device reconnects.
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    events_until(&mut p, ended);
    let (_, stop, task) = server.serve(addr, store(), key(2).public_key()).await;
    let jo_key = key(4);
    let mut jo = e.open(&jo_key, g.group).await.unwrap();
    say(&mut jo, g.general, "one").await;
    assert_eq!(unread_everywhere(&mut p, &target), [1, 1, 1]);

    // The reconnect replays it: still one.
    assert!(answer(&mut p, "groups.watch", &watch("0")).1["result"].is_object());
    events_until(&mut p, is_message("1"));
    assert_eq!(unread_everywhere(&mut p, &target), [1, 1, 1]);
    // A second watch replays it again alongside the first: still one.
    assert!(answer(&mut p, "groups.watch", &watch("0")).1["result"].is_object());
    events_until(&mut p, is_message("1"));
    assert_eq!(unread_everywhere(&mut p, &target), [1, 1, 1]);

    // One more live event, for an own message: still one.
    let send = json!({"groupId":handle,"channelId":general,"clientMessageId":"own-1",
        "text":"mine","mentions":[]});
    assert_eq!(
        answer(&mut p, "groups.send", &send).1["result"]["sequence"],
        "2"
    );
    assert_eq!(unread_everywhere(&mut p, &target), [1, 1, 1]);
    // Jo's next message adds exactly one.
    say(&mut jo, g.general, "two").await;
    assert_eq!(unread_everywhere(&mut p, &target), [2, 2, 2]);

    drop(jo);
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A server that offers `channel.unread` but fails it (here its Group file
/// lost the column the count reads, while every other read still works):
/// the Group stays listed and usable, and unread falls back to this
/// device's own count, without moving any read position.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_count_falls_back_and_keeps_the_group() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let admit = Command::Admit {
        display: "Jo".into(),
        key: key(4).public_key(),
        admin: false,
    };
    store
        .session(g.group, &key(3))
        .unwrap()
        .apply([2; 16], 1, admit)
        .unwrap();
    let (e, stop, task) = serve(store).await;
    provision(dir, &e, 9, &[(g.group, 3)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let info = p.call("groups.info", &json!({"groupId":handle}))["result"].clone();
    let register = json!({"groupId":handle,"opId":"bot-1","expectedRevision":info["revision"],
        "name":"Helper"});
    let bot = p.call("groups.bots.register", &register)["result"]["botId"].clone();
    let bot_id: [u8; 16] = hex::decode(bot.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let feed = json!({"groupId":handle,"botId":bot});
    assert!(p.call("groups.bots.mentions", &feed)["result"].is_object());
    answer_everyone(&mut p, &handle, &bot);
    let general = hex::encode(g.general);
    let target = json!({"groupId":handle,"channelId":general});
    assert!(p.call("groups.open", &target)["result"].is_object());

    // Jo asks the bot, Mina writes here, Jo again, Mina's bot answers Jo.
    let jo_key = key(4);
    let mut jo = e.open(&jo_key, g.group).await.unwrap();
    let ask = jo
        .prepare_mentioning(g.general, "Helper?", vec![bot_id])
        .unwrap();
    jo.transmit(&ask)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let mut send = target.clone();
    send["clientMessageId"] = json!("own-1");
    send["text"] = json!("mine");
    send["mentions"] = json!([]);
    assert!(p.call("groups.send", &send)["result"].is_object());
    say(&mut jo, g.general, "two").await;
    let reply = json!({"groupId":handle,"botId":bot,"opId":"reply-1","channelId":general,
        "text":"On it","replyTo":hex::encode(ask.id())});
    assert!(p.call("groups.bots.reply", &reply)["result"].is_object());
    close(p);

    let file = root
        .path()
        .join("spaces")
        .join(hex::encode(g.group))
        .join("space.sqlite");
    rusqlite::Connection::open(file)
        .unwrap()
        .execute_batch("ALTER TABLE message_meta RENAME COLUMN bot TO bot_before")
        .unwrap();
    // The server offers the count and fails it.
    let mina_key = key(3);
    let mut mina = e.open(&mina_key, g.group).await.unwrap();
    assert!(mina.counts_unread());
    assert_eq!(
        mina.unread_counts(&[(g.general, 0)]).await,
        Err(spaces_client::Error::StorageUnavailable)
    );
    drop(mina);

    let mut p = Pipe::start(dir);
    p.hello();
    let listed = p.call("groups.list", &json!({}));
    assert_eq!(listed["result"]["groups"][0]["groupId"], handle);
    assert_eq!(listed["result"]["groups"][0]["channels"][0]["unread"], 3);
    let info = p.call("groups.info", &json!({"groupId":handle}));
    assert_eq!(info["result"]["channels"][0]["unread"], 3);
    let channel = p.call("groups.channels.info", &target);
    assert_eq!(channel["result"]["unread"], 3);
    close(p);
    assert_eq!(count(dir, "SELECT max(head) FROM positions"), 0);
    // Still usable: opening reads the channel and marks it read.
    let mut p = Pipe::start(dir);
    p.hello();
    assert_eq!(p.call("groups.open", &target)["result"]["head"], "4");
    assert_eq!(
        p.call("groups.channels.info", &target)["result"]["unread"],
        0
    );

    drop(jo);
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_mention_page_is_cut_to_fit_one_frame() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (e, stop, task, group, ids, mut p, handle, bot, _) = bot_group(dir).await;
    let bot_id: [u8; 16] = hex::decode(bot.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    // Every backslash doubles in JSON: twelve of these need far more than one frame.
    let text = "\\".repeat(spaces_core::wire::MESSAGE);
    let owner = key(3);
    let mut writer = e.open(&owner, group).await.unwrap();
    for _ in 0..12 {
        let draft = writer
            .prepare_mentioning(ids[0], &text, vec![bot_id])
            .unwrap();
        writer
            .transmit(&draft)
            .await
            .unwrap()
            .acknowledge()
            .await
            .unwrap();
    }
    let mut after: Option<Value> = None;
    let mut seen = 0;
    for _ in 0..12 {
        let mut feed = json!({"groupId":handle,"botId":bot});
        if let Some(a) = &after {
            feed["after"] = a.clone();
        }
        let page = p.call("groups.bots.mentions", &feed);
        let rows = page["result"]["mentions"]
            .as_array()
            .expect("a page, not an error")
            .clone();
        if rows.is_empty() {
            break;
        }
        assert!(rows.len() < 12, "cut to fit");
        for row in &rows {
            assert_eq!(row["text"].as_str().unwrap().len(), text.len());
            assert!(row.get("truncated").is_none());
        }
        seen += rows.len();
        after = Some(rows.last().unwrap()["cursor"].clone());
    }
    assert_eq!(seen, 12);
    drop(writer);
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removing_a_bot_forgets_its_start_and_replies_also_through_status() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_e, stop, task, _group, ids, mut p, handle, bot, _) = bot_group(dir).await;
    answer_everyone(&mut p, &handle, &bot);
    let asked = mention(&mut p, &handle, &hex::encode(ids[0]), &bot, "ask-1");
    let reply = json!({"groupId":handle,"botId":bot,"opId":"reply-1",
        "channelId":hex::encode(ids[0]),"text":"On it","replyTo":asked});
    assert!(p.call("groups.bots.reply", &reply)["result"].is_object());
    // The grant moved the revision on from the registration's.
    let info = p.call("groups.info", &json!({"groupId":handle}))["result"].clone();
    let remove = json!({"groupId":handle,"opId":"bot-2","expectedRevision":info["revision"],
        "botId":bot});
    assert!(p.call("groups.bots.remove", &remove)["result"].is_object());
    close(p);
    assert_eq!(count(dir, "SELECT count(*) FROM bot_starts"), 0);
    assert_eq!(count(dir, "SELECT count(*) FROM bot_replies"), 0);

    // A stop before that cleanup is finished by the status read.
    let db = rusqlite::Connection::open(dir.join("client.sqlite")).unwrap();
    let bot_bytes = hex::decode(bot.as_str().unwrap()).unwrap();
    db.execute(
        "INSERT INTO bot_starts(scope,bot,start) VALUES(?,?,0)",
        rusqlite::params![handle.as_str().unwrap(), bot_bytes],
    )
    .unwrap();
    drop(db);
    let mut p = Pipe::start(dir);
    p.hello();
    let status = json!({"groupId":handle,"opId":"bot-2"});
    assert_eq!(
        p.call("groups.commands.status", &status)["result"]["state"],
        "committed"
    );
    close(p);
    assert_eq!(count(dir, "SELECT count(*) FROM bot_starts"), 0);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bots_reply_invokes_the_bots_it_names_for_a_desktop_that_asks() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_e, stop, task, _group, ids, mut p, handle, helper, _) = bot_group(dir).await;
    assert!(mousse_spaces_client::CAPABILITIES.contains(&"groups.bots.asks"));
    let channel = hex::encode(ids[0]);
    let info = p.call("groups.info", &json!({"groupId":handle}))["result"].clone();
    let register = json!({"groupId":handle,"opId":"bot-2","expectedRevision":info["revision"],
        "name":"Second"});
    let second = p.call("groups.bots.register", &register)["result"]["botId"].clone();
    let feed = json!({"groupId":handle,"botId":second});
    assert_eq!(
        p.call("groups.bots.mentions", &feed)["result"]["mentions"],
        json!([])
    );
    answer_everyone(&mut p, &handle, &helper);
    answer_everyone(&mut p, &handle, &second);
    let asked = mention(&mut p, &handle, &channel, &helper, "ask-1");

    // Mentions are unique bot IDs, never the bot itself.
    let reply = |op: &str, mentions: Value| {
        json!({"groupId":handle,"botId":helper,"opId":op,"channelId":channel,
            "text":"Second, over to you","replyTo":asked,"mentions":mentions})
    };
    // Uppercase with letters in it, whatever digits the random IDs have.
    let upper = hex::encode([0xabu8; 16]).to_uppercase();
    for bad in [
        json!([helper]),
        json!([second, second]),
        json!([upper]),
        json!(["00"]),
    ] {
        assert_eq!(
            p.call("groups.bots.reply", &reply("bad", bad.clone()))["error"],
            "invalid_request",
            "{bad}"
        );
    }
    // A reply too large for one send frame is refused before it is sent,
    // and nothing is kept: the same opId then goes out with a shorter list.
    let fake: Vec<String> = (1..=200u8).map(|n| hex::encode([n; 16])).collect();
    let big = json!({"groupId":handle,"botId":helper,"opId":"reply-1","channelId":channel,
        "text":"x".repeat(spaces_core::wire::MESSAGE - 100),"replyTo":asked,"mentions":fake});
    assert_eq!(p.call("groups.bots.reply", &big)["error"], "limit");
    let sent = p.call("groups.bots.reply", &reply("reply-1", json!([second])))["result"].clone();
    assert!(sent["messageId"].is_string(), "{sent}");
    // The kept digest covers the mentions: an exact retry answers its
    // receipt, other mentions (or none) are another reply.
    assert_eq!(
        p.call("groups.bots.reply", &reply("reply-1", json!([second])))["result"],
        sent
    );
    for other in [json!([]), json!([hex::encode([9u8; 16])])] {
        assert_eq!(
            p.call("groups.bots.reply", &reply("reply-1", other))["error"],
            "id_conflict"
        );
    }

    // Without `bots`, the feed is as before; with it, the row names the
    // calling bot and the root's author, and memberId stays the reply's.
    assert_eq!(
        p.call("groups.bots.mentions", &feed)["result"]["mentions"],
        json!([])
    );
    let mut asks = feed.clone();
    asks["bots"] = json!(true);
    let rows = p.call("groups.bots.mentions", &asks)["result"]["mentions"].clone();
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["messageId"], sent["messageId"]);
    assert_eq!(rows[0]["botId"], helper);
    assert_eq!(rows[0]["askerId"], info["myMemberId"]);
    assert_eq!(rows[0]["memberId"], info["myMemberId"]);
    assert_eq!(rows[0]["allowed"], true);
    // A person's mention has neither field.
    let mut helper_feed = json!({"groupId":handle,"botId":helper,"bots":true});
    helper_feed["after"] = json!("0");
    let own = p.call("groups.bots.mentions", &helper_feed)["result"]["mentions"].clone();
    assert!(own
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r.get("botId").is_none() && r.get("askerId").is_none()));

    // Second answers the bot's mention.
    let answer = json!({"groupId":handle,"botId":second,"opId":"reply-2","channelId":channel,
        "text":"Done","replyTo":sent["messageId"]});
    assert!(p.call("groups.bots.reply", &answer)["result"].is_object());
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// On a server without `unbounded-v1`, a reply whose mentions need the
/// extension is `update_required` before anything is sent or kept, so the
/// same opId then commits with a list that fits the annotation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reply_needing_the_extension_on_an_older_server_keeps_nothing() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (e, stop, task) = serve_legacy(store).await;
    provision(dir, &e, 9, &[(g.group, 3)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let info = p.call("groups.info", &json!({"groupId":handle}))["result"].clone();
    let register = json!({"groupId":handle,"opId":"bot-1","expectedRevision":info["revision"],
        "name":"Helper"});
    let bot = p.call("groups.bots.register", &register)["result"]["botId"].clone();
    assert!(bot.is_string(), "{bot}");
    let feed = json!({"groupId":handle,"botId":bot});
    assert_eq!(
        p.call("groups.bots.mentions", &feed)["result"]["mentions"],
        json!([])
    );
    answer_everyone(&mut p, &handle, &bot);
    let channel = hex::encode(g.general);
    let asked = mention(&mut p, &handle, &channel, &bot, "ask-1");
    let reply = |mentions: Value| {
        json!({"groupId":handle,"botId":bot,"opId":"reply-1","channelId":channel,
            "text":"On it","replyTo":asked,"mentions":mentions})
    };
    let fake: Vec<String> = (1..=40u8).map(|n| hex::encode([n; 16])).collect();
    assert_eq!(
        p.call("groups.bots.reply", &reply(json!(fake)))["error"],
        "update_required"
    );
    let sent = p.call("groups.bots.reply", &reply(json!([])))["result"].clone();
    assert!(sent["messageId"].is_string(), "{sent}");
    close(p);
    assert_eq!(count(dir, "SELECT count(*) FROM bot_replies"), 1);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_reply_journal_keeps_only_small_receipts_and_never_fills_up() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_e, stop, task, _group, ids, mut p, handle, bot, _) = bot_group(dir).await;
    let channel = hex::encode(ids[0]);
    answer_everyone(&mut p, &handle, &bot);
    let asked = mention(&mut p, &handle, &channel, &bot, "ask-1");
    let reply = json!({"groupId":handle,"botId":bot,"opId":"reply-1","channelId":channel,
        "text":"On it","replyTo":asked});
    assert!(p.call("groups.bots.reply", &reply)["result"].is_object());
    close(p);
    // Once committed, only a receipt is kept: no signed draft.
    assert_eq!(
        count(
            dir,
            "SELECT count(*) FROM bot_replies WHERE draft IS NOT NULL"
        ),
        0
    );
    assert_eq!(count(dir, "SELECT count(*) FROM bot_replies"), 1);

    // A journal already full of final receipts, and one reply still in flight.
    let db = rusqlite::Connection::open(dir.join("client.sqlite")).unwrap();
    let bot_bytes = hex::decode(bot.as_str().unwrap()).unwrap();
    for n in 0..5000 {
        db.execute(
            "INSERT INTO bot_replies(scope,bot,op_id,channel,digest,message,seq)
             VALUES(?,?,?,?,?,?,1)",
            rusqlite::params![
                handle.as_str().unwrap(),
                bot_bytes,
                format!("old-{n}"),
                ids[0].to_vec(),
                vec![0u8; 32],
                vec![1u8; 16]
            ],
        )
        .unwrap();
    }
    db.execute(
        "INSERT INTO bot_replies(scope,bot,op_id,channel,digest,message,draft)
         VALUES(?,?,'pending-1',?,?,?,x'00')",
        rusqlite::params![
            handle.as_str().unwrap(),
            bot_bytes,
            ids[0].to_vec(),
            vec![0u8; 32],
            vec![2u8; 16]
        ],
    )
    .unwrap();
    drop(db);

    let mut p = Pipe::start(dir);
    p.hello();
    let mut next = reply.clone();
    next["opId"] = json!("reply-2");
    let sent = p.call("groups.bots.reply", &next)["result"].clone();
    assert!(sent.is_object());
    close(p);
    assert!(count(dir, "SELECT count(*) FROM bot_replies") <= 1100);
    assert_eq!(
        count(
            dir,
            "SELECT count(*) FROM bot_replies WHERE op_id='pending-1'"
        ),
        1
    );

    // A retry of a committed reply answers from its receipt and sends nothing: the server is gone.
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    let mut p = Pipe::start(dir);
    p.hello();
    assert_eq!(p.call("groups.bots.reply", &next)["result"], sent);
    let mut changed = next.clone();
    changed["text"] = json!("Other");
    assert_eq!(
        p.call("groups.bots.reply", &changed)["error"],
        "id_conflict"
    );
    close(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn management_is_version_2_only_and_a_floor_reaches_only_version_2() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let mina = key(3);
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let local = store.session(g.group, &mina).unwrap();
    let now = now_ms();
    // Two messages older than a day are removed by one day of retention; one stays.
    for (id, created) in [
        (10, now - 3 * 86_400_000),
        (11, now - 3 * 86_400_000),
        (12, now),
    ] {
        let m = spaces_core::wire::Message {
            group: g.group,
            channel: g.general,
            id: [id; 16],
            member: g.owner,
            author: mina.public_key(),
            created,
            text: "Hello".into(),
        };
        local.send(&m.signed(&mina).unwrap(), created).unwrap();
    }
    local
        .apply([2; 16], 1, Command::SetRetention { days: 1, now })
        .unwrap();
    let (e, stop, task) = serve(store).await;
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    provision(dir, &e, 9, &[(g.group, 3)]);

    let mut v1 = Pipe::start(dir);
    v1.call("hello", &json!({"version":1}));
    let handle = v1.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let general = json!({"groupId":handle,"channelId":hex::encode(g.general)});
    // A version 1 parent validates replies exactly: a page with a gap is an error, never a page.
    assert_eq!(v1.call("groups.open", &general)["error"], "update_required");
    // Version 1 has no way to ask which sends arrived, not even for none.
    for ids in [json!([]), json!(["m-1"])] {
        assert_eq!(
            v1.call("groups.open", &asking(&general, ids))["error"],
            "invalid_request"
        );
    }
    let mut older = general.clone();
    older["before"] = json!("3");
    assert_eq!(
        v1.call("groups.history", &older)["error"],
        "update_required"
    );
    for (op, input) in [
        (
            "groups.retention",
            json!({"groupId":handle,"opId":"r","expectedRevision":"2","retentionDays":7}),
        ),
        (
            "groups.channels.posting",
            json!({"groupId":handle,"opId":"p","expectedRevision":"2",
            "channelId":hex::encode(g.general),"adminsOnly":true}),
        ),
        (
            "groups.channels.mute",
            json!({"groupId":handle,"opId":"m","channelId":hex::encode(g.general),"muted":true}),
        ),
        (
            "groups.leave",
            json!({"groupId":handle,"opId":"l","expectedRevision":"2"}),
        ),
        (
            "groups.delete",
            json!({"groupId":handle,"opId":"d","expectedRevision":"2"}),
        ),
        (
            "groups.transfer.offer",
            json!({"groupId":handle,"opId":"t","expectedRevision":"2","successorMemberId":hex::encode([9u8; 16])}),
        ),
        ("groups.transfer.pending", json!({"groupId":handle})),
        (
            "groups.transfer.accept",
            json!({"groupId":handle,"opId":"a","transferId":hex::encode([9u8; 16]),"expectedRevision":"2"}),
        ),
        (
            "groups.transfer.status",
            json!({"groupId":handle,"opId":"t"}),
        ),
    ] {
        assert_eq!(v1.call(op, &input)["error"], "unsupported", "{op}");
    }
    v1.finish();

    let mut p = Pipe::start(dir);
    p.hello();
    let page = p.call("groups.open", &general)["result"].clone();
    assert_eq!(page["floor"], "2");
    assert_eq!(page["head"], "3");
    assert_eq!(page["messages"].as_array().unwrap().len(), 1);
    let below = p.call("groups.history", &older)["result"].clone();
    assert_eq!(below["floor"], "2");
    let asked = json!(["m-1"]);
    let asked_page = p.call("groups.open", &asking(&general, asked.clone()));
    assert_eq!(asked_page["result"]["floor"], page["floor"]);
    assert_eq!(asked_page["result"]["messages"], page["messages"]);
    let asked_below = p.call("groups.history", &asking(&older, asked));
    assert_eq!(asked_below["result"], below);
    assert_eq!(below["messages"].as_array().unwrap().len(), 0);
    p.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmed_delete_retires_the_group_locally_and_keeps_its_receipt() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (e, stop, task, _group, _ids) = one_group(dir, 1).await;
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let info = p.call("groups.info", &json!({"groupId":handle}))["result"].clone();
    let register = json!({"groupId":handle,"opId":"bot-1","expectedRevision":info["revision"],
        "name":"Notes"});
    let bot = p.call("groups.bots.register", &register)["result"].clone();
    let revision = bot["revision"].clone();
    assert_eq!(
        p.call("groups.bots.list", &json!({"groupId":handle}))["result"]["bots"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let delete = json!({"groupId":handle,"opId":"delete-1","expectedRevision":revision});
    let deleted = p.call("groups.delete", &delete)["result"].clone();
    assert!(deleted["revision"].is_string());
    // Retired locally: no binding, no bot keys, nothing listed.
    assert_eq!(
        p.call("groups.list", &json!({}))["result"]["groups"],
        json!([])
    );
    assert_eq!(
        p.call("groups.bots.list", &json!({"groupId":handle}))["error"],
        "access_denied"
    );
    let status = json!({"groupId":handle,"opId":"delete-1"});
    let read = json!({"opId":"delete-1","state":"committed","result":deleted});
    assert_eq!(p.call("groups.delete", &delete)["result"], deleted);
    assert_eq!(p.call("groups.commands.status", &status)["result"], read);
    p.finish();
    let db = rusqlite::Connection::open(dir.join("client.sqlite")).unwrap();
    let keys: i64 = db
        .query_row("SELECT count(*) FROM bot_keys", [], |r| r.get(0))
        .unwrap();
    assert_eq!(keys, 0);
    drop(db);
    // Still retired, and still answering, after a restart.
    let mut p = Pipe::start(dir);
    p.hello();
    assert_eq!(
        p.call("groups.list", &json!({}))["result"]["groups"],
        json!([])
    );
    assert_eq!(p.call("groups.delete", &delete)["result"], deleted);
    assert_eq!(p.call("groups.commands.status", &status)["result"], read);
    p.finish();
    drop(e);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_departure_whose_receipt_window_has_ended_is_uncertain() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let owner = key(3);
    let g = store.create(&owner, [1; 16], "Atlas", "Mina").unwrap();
    store
        .session(g.group, &owner)
        .unwrap()
        .apply(
            [3; 16],
            1,
            Command::Admit {
                display: "Ada".into(),
                key: key(4).public_key(),
                admin: false,
            },
        )
        .unwrap();
    let (e, stop, task) = serve(store).await;
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    provision(dir, &e, 9, &[(g.group, 4)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    p.finish();

    // The leave commits, but its reply is lost: only the journal entry remains here.
    let device = key(4);
    let mut ada = e.open(&device, g.group).await.unwrap();
    let expected = ada.revision().await.unwrap();
    let me = ada.member();
    let prepared = ada
        .prepare_command_at([8; 16], expected, Action::RemoveMember(me))
        .unwrap();
    ada.transmit_command(&prepared)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    drop(ada);
    let request = json!({"kind":"member.leave","expectedRevision":expected.to_string()});
    let db = rusqlite::Connection::open(dir.join("client.sqlite")).unwrap();
    db.execute(
        "INSERT INTO commands VALUES(?,?,?,?,?,0)",
        rusqlite::params![
            handle.as_str().unwrap(),
            "leave-1",
            request.to_string(),
            prepared.record(),
            expected as i64
        ],
    )
    .unwrap();
    drop(db);
    // The server's hour for the departed device has passed.
    let space = root
        .path()
        .join("spaces")
        .join(hex::encode(g.group))
        .join("space.sqlite");
    rusqlite::Connection::open(space)
        .unwrap()
        .execute("UPDATE departures SET until=0", [])
        .unwrap();
    let mut p = Pipe::start(dir);
    p.hello();
    let leave = json!({"groupId":handle,"opId":"leave-1","expectedRevision":expected.to_string()});
    assert_eq!(p.call("groups.leave", &leave)["error"], "uncertain");
    let status = json!({"groupId":handle,"opId":"leave-1"});
    assert_eq!(
        p.call("groups.commands.status", &status)["error"],
        "uncertain"
    );
    p.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ownership_transfer_handoff_commits_and_is_idempotent() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let owner_key = key(3);
    let g = store.create(&owner_key, [1; 16], "Atlas", "Mina").unwrap();
    store
        .session(g.group, &owner_key)
        .unwrap()
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Sam".into(),
                key: key(4).public_key(),
                admin: false,
            },
        )
        .unwrap();
    let (e, stop, task) = serve(store).await;

    let owner_dir = tempfile::tempdir().unwrap();
    let succ_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        protect(owner_dir.path(), 0o700);
        protect(succ_dir.path(), 0o700);
    }
    provision(owner_dir.path(), &e, 11, &[(g.group, 3)]);
    provision(succ_dir.path(), &e, 12, &[(g.group, 4)]);

    let mut owner = Pipe::start(owner_dir.path());
    let hello = owner.call("hello", &json!({"version": 2}));
    let caps = hello["result"]["capabilities"].as_array().unwrap();
    for cap in [
        "groups.transfer.offer",
        "groups.transfer.pending",
        "groups.transfer.accept",
        "groups.transfer.status",
    ] {
        assert!(caps.iter().any(|c| c == cap), "missing capability {cap}");
    }

    let mut succ = Pipe::start(succ_dir.path());
    succ.hello();

    let owner_group = owner.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"]
        .as_str()
        .unwrap()
        .to_owned();
    let succ_group = succ.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"]
        .as_str()
        .unwrap()
        .to_owned();

    let info = owner.call("groups.info", &json!({"groupId":owner_group}))["result"].clone();
    let revision = info["revision"].as_str().unwrap().to_owned();
    let succ_info = succ.call("groups.info", &json!({"groupId":succ_group}))["result"].clone();
    let succ_member_id = succ_info["myMemberId"].as_str().unwrap().to_owned();

    // Non-owner cannot offer.
    assert_eq!(
        succ.call(
            "groups.transfer.offer",
            &json!({"groupId":succ_group,"opId":"nope","expectedRevision":revision,"successorMemberId":info["myMemberId"]})
        )["error"],
        "access_denied"
    );

    // Owner offers transfer to Sam.
    let offer_req = json!({
        "groupId": owner_group,
        "opId": "xfer-1",
        "expectedRevision": revision,
        "successorMemberId": succ_member_id
    });
    let offered = owner.call("groups.transfer.offer", &offer_req)["result"].clone();
    assert_eq!(offered["state"], "offered");
    assert_eq!(offered["opId"], "xfer-1");
    let transfer_id = offered["transferId"].as_str().unwrap().to_owned();

    // Another command cannot steal a transfer's reserved opId (R2).
    assert_eq!(
        owner.call(
            "groups.channels.mute",
            &json!({
                "groupId": owner_group,
                "opId": "xfer-1",
                "channelId": hex::encode(g.general),
                "muted": true
            })
        )["error"],
        "id_conflict"
    );

    // Retry with same opId is idempotent; changed request conflicts.
    let retry = owner.call("groups.transfer.offer", &offer_req)["result"].clone();
    assert_eq!(retry["transferId"], transfer_id);
    assert_eq!(retry["state"], "offered");
    assert_eq!(
        owner.call(
            "groups.transfer.offer",
            &json!({
                "groupId": owner_group,
                "opId": "xfer-1",
                "expectedRevision": "999",
                "successorMemberId": succ_member_id
            })
        )["error"],
        "id_conflict"
    );

    // Before acceptance, status stays offered.
    let status_req = json!({"groupId": owner_group, "opId": "xfer-1"});
    assert_eq!(
        owner.call("groups.transfer.status", &status_req)["result"]["state"],
        "offered"
    );

    // Successor sees pending offer and accepts it.
    let pending =
        succ.call("groups.transfer.pending", &json!({"groupId": succ_group}))["result"].clone();
    let offers = pending["offers"].as_array().unwrap();
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0]["transferId"], transfer_id);
    assert_eq!(offers[0]["state"], "pending");

    let accept_req = json!({
        "groupId": succ_group,
        "opId": "accept-1",
        "transferId": transfer_id,
        "expectedRevision": revision
    });
    let accepted = succ.call("groups.transfer.accept", &accept_req)["result"].clone();
    assert_eq!(accepted["state"], "accepted");
    assert_eq!(accepted["transferId"], transfer_id);

    // Retry accept with same opId is idempotent; changed request conflicts.
    assert_eq!(
        succ.call("groups.transfer.accept", &accept_req)["result"],
        accepted
    );
    assert_eq!(
        succ.call(
            "groups.transfer.accept",
            &json!({
                "groupId": succ_group,
                "opId": "accept-1",
                "transferId": hex::encode([7u8; 16]),
                "expectedRevision": revision
            })
        )["error"],
        "id_conflict"
    );

    // Owner checks status -> automatically submits TransferOwner and commits!
    let committed = owner.call("groups.transfer.status", &status_req)["result"].clone();
    assert_eq!(committed["state"], "committed");
    let next_rev = (revision.parse::<u64>().unwrap() + 1).to_string();
    assert_eq!(committed["revision"], next_rev);

    // Roles swapped: Mina is now admin, Sam is now owner.
    let after_owner = owner.call("groups.info", &json!({"groupId": owner_group}))["result"].clone();
    let after_succ = succ.call("groups.info", &json!({"groupId": succ_group}))["result"].clone();
    assert_eq!(after_owner["role"], "admin");
    assert_eq!(after_succ["role"], "owner");

    // Subsequent status, offer retry, and commands.status all read the committed receipt.
    assert_eq!(
        owner.call("groups.transfer.status", &status_req)["result"]["state"],
        "committed"
    );
    assert_eq!(
        owner.call("groups.transfer.offer", &offer_req)["result"]["state"],
        "committed"
    );
    let cmd_status = owner.call("groups.commands.status", &status_req)["result"].clone();
    assert_eq!(cmd_status["state"], "committed");
    assert_eq!(cmd_status["result"]["revision"], next_rev);

    owner.finish();
    succ.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_ownership_transfer_reports_expired() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let owner_key = key(3);
    let g = store.create(&owner_key, [1; 16], "Atlas", "Mina").unwrap();
    store
        .session(g.group, &owner_key)
        .unwrap()
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Sam".into(),
                key: key(4).public_key(),
                admin: false,
            },
        )
        .unwrap();
    let (e, stop, task) = serve(store).await;

    let owner_dir = tempfile::tempdir().unwrap();
    let succ_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        protect(owner_dir.path(), 0o700);
        protect(succ_dir.path(), 0o700);
    }
    provision(owner_dir.path(), &e, 13, &[(g.group, 3)]);
    provision(succ_dir.path(), &e, 14, &[(g.group, 4)]);

    let mut owner = Pipe::start(owner_dir.path());
    owner.hello();
    let mut succ = Pipe::start(succ_dir.path());
    succ.hello();

    let owner_group = owner.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"]
        .as_str()
        .unwrap()
        .to_owned();
    let succ_group = succ.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"]
        .as_str()
        .unwrap()
        .to_owned();
    let info = owner.call("groups.info", &json!({"groupId": owner_group}))["result"].clone();
    let revision = info["revision"].as_str().unwrap().to_owned();
    let succ_member_id = succ.call("groups.info", &json!({"groupId": succ_group}))["result"]
        ["myMemberId"]
        .as_str()
        .unwrap()
        .to_owned();

    let offered = owner.call(
        "groups.transfer.offer",
        &json!({
            "groupId": owner_group,
            "opId": "xfer-exp",
            "expectedRevision": revision,
            "successorMemberId": succ_member_id
        }),
    )["result"]
        .clone();
    assert_eq!(offered["state"], "offered");
    owner.finish();
    succ.finish();

    // Expire the local offer timestamp in sqlite.
    let db = rusqlite::Connection::open(owner_dir.path().join("client.sqlite")).unwrap();
    db.execute("UPDATE transfers SET expires=1 WHERE op_id='xfer-exp'", [])
        .unwrap();
    drop(db);

    let mut owner = Pipe::start(owner_dir.path());
    owner.hello();
    let status = owner.call(
        "groups.transfer.status",
        &json!({"groupId": owner_group, "opId": "xfer-exp"}),
    )["result"]
        .clone();
    assert_eq!(status["state"], "expired");
    owner.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_transfer_reply_recovers_and_denied_lookup_is_uncertain() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let owner_key = key(3);
    let g = store.create(&owner_key, [1; 16], "Atlas", "Mina").unwrap();
    store
        .session(g.group, &owner_key)
        .unwrap()
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Sam".into(),
                key: key(4).public_key(),
                admin: false,
            },
        )
        .unwrap();
    let (e, stop, task) = serve(store).await;

    let owner_dir = tempfile::tempdir().unwrap();
    let succ_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        protect(owner_dir.path(), 0o700);
        protect(succ_dir.path(), 0o700);
    }
    provision(owner_dir.path(), &e, 15, &[(g.group, 3)]);
    provision(succ_dir.path(), &e, 16, &[(g.group, 4)]);

    let mut owner = Pipe::start(owner_dir.path());
    owner.hello();
    let owner_group = owner.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"]
        .as_str()
        .unwrap()
        .to_owned();
    let info = owner.call("groups.info", &json!({"groupId": owner_group}))["result"].clone();
    let revision = info["revision"].as_str().unwrap().to_owned();
    owner.finish();

    // Prepare a TransferOwner command that was journaled locally but never committed on server.
    let device = key(3);
    let mut mina = e.open(&device, g.group).await.unwrap();
    let sam_key = key(4);
    let mut sam = e.open(&sam_key, g.group).await.unwrap();
    let sam_id = sam.member();
    let transfer_op = [42u8; 16];
    let acceptance = sam.accept_ownership(transfer_op).await.unwrap();
    let expected = mina.revision().await.unwrap();
    let prepared = mina
        .prepare_command_at(
            transfer_op,
            expected,
            Action::TransferOwner {
                successor: sam_id,
                acceptance,
            },
        )
        .unwrap();
    let offer_draft = mina.prepare(g.general, "placeholder").unwrap();
    drop(sam);
    drop(mina);

    let request = json!({
        "kind": "transfer.offer",
        "expectedRevision": revision,
        "successorMemberId": hex::encode(sam_id)
    });
    let db = rusqlite::Connection::open(owner_dir.path().join("client.sqlite")).unwrap();
    db.execute(
        "INSERT INTO transfers(scope,op_id,request,transfer_op,successor,expected,expires,channel,offer_text,offer_draft,offer_seq,submit_record)
         VALUES(?,?,?,?,?,?,?,?,?,?,1,?)",
        rusqlite::params![
            owner_group.as_str(),
            "xfer-lost",
            request.to_string(),
            transfer_op.as_slice(),
            sam_id.as_slice(),
            expected as i64,
            i64::MAX / 2,
            g.general.as_slice(),
            "placeholder",
            offer_draft.record(),
            prepared.record()
        ],
    )
    .unwrap();
    db.execute(
        "INSERT INTO commands(scope,op_id,request,record,expected,settled) VALUES(?,?,?,?,?,0)",
        rusqlite::params![
            owner_group.as_str(),
            "xfer-lost",
            request.to_string(),
            prepared.record(),
            expected as i64
        ],
    )
    .unwrap();
    drop(db);

    // Denied lookup on an uncommitted prepared transfer must return uncertain and NEVER resend.
    let mut owner = Pipe::start(owner_dir.path());
    owner.hello();
    assert_eq!(
        owner.call(
            "groups.transfer.status",
            &json!({"groupId": owner_group, "opId": "xfer-lost"})
        )["error"],
        "uncertain"
    );
    assert_eq!(
        owner.call(
            "groups.commands.status",
            &json!({"groupId": owner_group, "opId": "xfer-lost"})
        )["error"],
        "uncertain"
    );
    // Ownership did not change!
    let check = owner.call("groups.info", &json!({"groupId": owner_group}))["result"].clone();
    assert_eq!(check["role"], "owner");
    owner.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_passes_live_mentions_only_when_present() {
    let root = tempfile::tempdir().unwrap();
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let mut store = Service::open(root.path()).unwrap();
    let owner = key(3);
    let g = store.create(&owner, [1; 16], "Atlas", "Mina").unwrap();
    let (e, stop, task) = serve(store).await;
    provision(dir, &e, 9, &[(g.group, 3)]);
    let general = hex::encode(g.general);

    let mut writer = e.open(&owner, g.group).await.unwrap();
    let bot_key = key(20);
    let bot = writer
        .command(
            [11; 16],
            spaces_core::wire::Action::RegisterBot {
                name: "Build".into(),
                key: bot_key.public_key(),
                owner: g.owner,
            },
        )
        .await
        .unwrap()
        .unwrap();
    let bot_hex = hex::encode(bot);
    grant_everyone(&mut writer, [13; 16], bot).await;

    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    // Without `mentions: true`, existing v2 parents keep receiving the unchanged frame.
    let plain_watch = json!({"groupId":handle,"channelIds":[general]});
    assert!(p.call("groups.watch", &plain_watch)["result"].is_object());
    let early = writer
        .prepare_mentioning(g.general, "Build early", vec![bot])
        .unwrap();
    writer
        .transmit(&early)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let ev0 = tokio::task::block_in_place(|| p.next_frame());
    assert_eq!(
        ev0,
        json!({"ev":"groups.changed","groupId":handle,"channelId":general,
            "reason":"message","head":"1","watchId":"1"})
    );
    assert!(p.call("groups.unwatch", &json!({"groupId":handle}))["result"]["unwatched"] == true);
    let _ended = tokio::task::block_in_place(|| p.next_frame());

    // Opting in with `mentions: true` passes verified mentions through.
    let watch = json!({"groupId":handle,"channelIds":[general],"mentions":true});
    assert!(p.call("groups.watch", &watch)["result"].is_object());

    // 1. Plain message: no mentions field on groups.changed.
    let plain = writer.prepare(g.general, "hello").unwrap();
    writer
        .transmit(&plain)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let ev1 = tokio::task::block_in_place(|| p.next_frame());
    assert_eq!(
        ev1,
        json!({"ev":"groups.changed","groupId":handle,"channelId":general,
            "reason":"message","head":"2","watchId":"2"})
    );

    // 2. Message mentioning a bot: mentions array is passed through on groups.changed.
    let mentioned = writer
        .prepare_mentioning(g.general, "Build check this", vec![bot])
        .unwrap();
    writer
        .transmit(&mentioned)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let ev2 = tokio::task::block_in_place(|| p.next_frame());
    assert_eq!(
        ev2,
        json!({"ev":"groups.changed","groupId":handle,"channelId":general,
            "reason":"message","head":"3","mentions":[bot_hex],
            "messageId":hex::encode(mentioned.id()),"watchId":"2"})
    );

    // 3. Bot reply with no mentions, answering the one above: mentions field is omitted.
    let mut runner = e.open_bot(&bot_key, g.group).await.unwrap();
    let reply = runner.prepare_reply(g.general, "All good", vec![]).unwrap();
    runner
        .transmit_reply(&reply, Some(mentioned.id()))
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let ev3 = tokio::task::block_in_place(|| p.next_frame());
    assert_eq!(
        ev3,
        json!({"ev":"groups.changed","groupId":handle,"channelId":general,
            "reason":"message","head":"4","watchId":"2"})
    );

    drop(runner);
    drop(writer);
    p.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bot_looks_and_message_meta_are_opt_in() {
    let root = tempfile::tempdir().unwrap();
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let mut store = Service::open(root.path()).unwrap();
    let owner = key(3);
    let g = store.create(&owner, [1; 16], "Atlas", "Mina").unwrap();
    let (e, stop, task) = serve(store).await;
    provision(dir, &e, 9, &[(g.group, 3)]);
    let general = hex::encode(g.general);

    let mut writer = e.open(&owner, g.group).await.unwrap();
    let bot_key = key(21);
    let bot = writer
        .command(
            [12; 16],
            spaces_core::wire::Action::RegisterBot {
                name: "Helper".into(),
                key: bot_key.public_key(),
                owner: g.owner,
            },
        )
        .await
        .unwrap()
        .unwrap();
    let bot_hex = hex::encode(bot);
    grant_everyone(&mut writer, [13; 16], bot).await;
    let mentioned = writer
        .prepare_mentioning(g.general, "Helper ping", vec![bot])
        .unwrap();
    writer
        .transmit(&mentioned)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let mut runner = e.open_bot(&bot_key, g.group).await.unwrap();
    let reply = runner.prepare_reply(g.general, "Ready", vec![]).unwrap();
    runner
        .transmit_reply(&reply, Some(mentioned.id()))
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();

    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    // Invalid look is rejected before hitting the server.
    let bad = p.call(
        "groups.bots.look",
        &json!({
            "groupId": handle,
            "opId": "look-bad",
            "expectedRevision": "2",
            "botId": bot_hex,
            "look": "not-a-look"
        }),
    );
    assert_eq!(bad["error"], "invalid_request");
    // Owner sets the bot's look.
    let look = "v1|teal|glasses|mousse|round|white";
    let set = p.call(
        "groups.bots.look",
        &json!({
            "groupId": handle,
            "opId": "look-1",
            "expectedRevision": "3",
            "botId": bot_hex,
            "look": look
        }),
    );
    assert_eq!(set["result"]["revision"], "4");
    // Without includeLook, groups.info keeps the original shape.
    let plain_info = p.call("groups.info", &json!({"groupId": handle}));
    assert!(plain_info["result"]["bots"][0].get("look").is_none());
    let look_info = p.call(
        "groups.info",
        &json!({"groupId": handle, "includeLook": true}),
    );
    assert_eq!(look_info["result"]["bots"][0]["look"], look);
    // Without includeMeta, groups.open and groups.history omit botId and mentions.
    let plain_open = p.call(
        "groups.open",
        &json!({"groupId": handle, "channelId": general}),
    );
    assert!(plain_open["result"]["messages"][0]
        .get("mentions")
        .is_none());
    assert!(plain_open["result"]["messages"][1].get("botId").is_none());
    let meta_open = p.call(
        "groups.open",
        &json!({"groupId": handle, "channelId": general, "includeMeta": true}),
    );
    assert_eq!(
        meta_open["result"]["messages"][0]["mentions"],
        json!([bot_hex])
    );
    assert!(meta_open["result"]["messages"][0].get("botId").is_none());
    assert_eq!(meta_open["result"]["messages"][1]["botId"], bot_hex);
    assert!(meta_open["result"]["messages"][1].get("mentions").is_none());
    let meta_hist = p.call(
        "groups.history",
        &json!({"groupId": handle, "channelId": general, "before": "3", "includeMeta": true}),
    );
    assert_eq!(
        meta_hist["result"]["messages"][0]["mentions"],
        json!([bot_hex])
    );
    assert_eq!(meta_hist["result"]["messages"][1]["botId"], bot_hex);

    drop(runner);
    drop(writer);
    p.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn moderator_registers_a_members_bot_and_the_owner_approves_and_runs_it() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let owner_key = key(3);
    let g = store.create(&owner_key, [1; 16], "Atlas", "Mina").unwrap();
    let ada_member = store
        .session(g.group, &owner_key)
        .unwrap()
        .apply(
            [3; 16],
            1,
            Command::Admit {
                display: "Ada".into(),
                key: key(4).public_key(),
                admin: false,
            },
        )
        .unwrap();
    let (e, stop, task) = serve(store).await;

    let mina_profile = tempfile::tempdir().unwrap();
    let mina_dir = mina_profile.path();
    let ada_profile = tempfile::tempdir().unwrap();
    let ada_dir = ada_profile.path();
    #[cfg(unix)]
    {
        protect(mina_dir, 0o700);
        protect(ada_dir, 0o700);
    }
    provision(mina_dir, &e, 1, &[(g.group, 3)]);
    provision(ada_dir, &e, 2, &[(g.group, 4)]);

    // Version 1 refuses the new ops.
    let mut v1 = Pipe::start(ada_dir);
    v1.call("hello", &json!({"version":1}));
    let ada_handle = v1.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    assert_eq!(
        v1.call(
            "groups.bots.prepare",
            &json!({"groupId":ada_handle,"opId":"prep-v1","name":"AdaBot"})
        )["error"],
        "unsupported"
    );
    assert_eq!(
        v1.call(
            "groups.bots.approve",
            &json!({"groupId":ada_handle,"opId":"app-v1","expectedRevision":"2","botId":hex::encode([1; 16]),"publicKey":hex::encode(key(9).public_key().as_bytes())})
        )["error"],
        "unsupported"
    );
    v1.finish();

    // Version 2 advertises both new ops.
    let mut ada = Pipe::start(ada_dir);
    let hello = ada.call("hello", &json!({"version":2}))["result"].clone();
    for op in ["groups.bots.prepare", "groups.bots.approve"] {
        assert!(
            hello["capabilities"]
                .as_array()
                .unwrap()
                .contains(&json!(op)),
            "{op}"
        );
    }

    // 1. Owner (Ada) prepares a bot key locally; only the public key is returned.
    let prep = json!({"groupId":ada_handle,"opId":"prep-1","name":"AdaBot"});
    let prepared = ada.call("groups.bots.prepare", &prep)["result"].clone();
    assert_eq!(prepared["groupId"], ada_handle);
    assert_eq!(prepared["name"], "AdaBot");
    let pub_hex = prepared["publicKey"].as_str().unwrap().to_string();
    assert_eq!(pub_hex.len(), 130);
    // Retrying with the same opId returns the same public key; changing the name conflicts.
    assert_eq!(ada.call("groups.bots.prepare", &prep)["result"], prepared);
    assert_eq!(
        ada.call(
            "groups.bots.prepare",
            &json!({"groupId":ada_handle,"opId":"prep-1","name":"Other"})
        )["error"],
        "id_conflict"
    );
    // Not approved yet, so Ada does not run it yet.
    assert_eq!(
        ada.call("groups.bots.list", &json!({"groupId":ada_handle}))["result"],
        json!({"groupId":ada_handle,"bots":[]})
    );

    // 2. Moderator (Mina) registers the bot for Ada using Ada's public key.
    let mut mina = Pipe::start(mina_dir);
    mina.hello();
    let mina_handle =
        mina.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let info = mina.call("groups.info", &json!({"groupId":mina_handle}))["result"].clone();
    let mina_member = info["myMemberId"].as_str().unwrap().to_string();
    let ada_member_hex = hex::encode(ada_member.id);

    // Passing only one of ownerMemberId/publicKey is invalid.
    assert_eq!(
        mina.call(
            "groups.bots.register",
            &json!({"groupId":mina_handle,"opId":"bad-1","expectedRevision":info["revision"],"name":"AdaBot","ownerMemberId":ada_member_hex})
        )["error"],
        "invalid_request"
    );
    // Passing own memberId with an external publicKey is invalid.
    assert_eq!(
        mina.call(
            "groups.bots.register",
            &json!({"groupId":mina_handle,"opId":"bad-2","expectedRevision":info["revision"],"name":"AdaBot","ownerMemberId":mina_member,"publicKey":pub_hex})
        )["error"],
        "invalid_request"
    );
    // A regular member cannot register a bot for someone else.
    assert_eq!(
        ada.call(
            "groups.bots.register",
            &json!({"groupId":ada_handle,"opId":"bad-3","expectedRevision":info["revision"],"name":"MinaBot","ownerMemberId":mina_member,"publicKey":pub_hex})
        )["error"],
        "access_denied"
    );

    let reg = json!({
        "groupId": mina_handle,
        "opId": "reg-1",
        "expectedRevision": info["revision"],
        "name": "AdaBot",
        "ownerMemberId": ada_member_hex,
        "publicKey": pub_hex
    });
    let registered = mina.call("groups.bots.register", &reg)["result"].clone();
    let bot_id = registered["botId"].as_str().unwrap().to_string();
    assert_eq!(bot_id.len(), 32);
    // Retry under the same opId returns the same receipt.
    assert_eq!(
        mina.call("groups.bots.register", &reg)["result"],
        registered
    );
    // Bot is pending and not on the active roster yet.
    assert_eq!(
        mina.call("groups.info", &json!({"groupId":mina_handle}))["result"]["bots"],
        json!([])
    );
    assert_eq!(
        mina.call("groups.bots.pending", &json!({"groupId":mina_handle}))["result"],
        json!({"groupId":mina_handle,"bots":[{"botId":bot_id,"name":"AdaBot","ownerMemberId":ada_member_hex}]})
    );

    // 3. Owner (Ada) cannot approve with a key she does not hold, nor with a different
    // prepared key than the one registered on the server (R1).
    let unknown_pub = hex::encode(key(99).public_key().as_bytes());
    assert_eq!(
        ada.call(
            "groups.bots.approve",
            &json!({"groupId":ada_handle,"opId":"app-bad","expectedRevision":registered["revision"],"botId":bot_id,"publicKey":unknown_pub})
        )["error"],
        "not_found"
    );
    let other_pub = ada.call(
        "groups.bots.prepare",
        &json!({"groupId":ada_handle,"opId":"prep-2","name":"OtherBot"}),
    )["result"]["publicKey"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        ada.call(
            "groups.bots.approve",
            &json!({"groupId":ada_handle,"opId":"app-wrong-key","expectedRevision":registered["revision"],"botId":bot_id,"publicKey":other_pub})
        )["error"],
        "access_denied"
    );
    // The bot is still pending after the mismatched-key refusal.
    assert_eq!(
        mina.call("groups.bots.pending", &json!({"groupId":mina_handle}))["result"]["bots"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Moderator reusing a prepare opId for cross-member registration conflicts (R2).
    assert!(mina.call(
        "groups.bots.prepare",
        &json!({"groupId":mina_handle,"opId":"mina-prep","name":"MinaOwn"})
    )["result"]["publicKey"]
        .is_string());
    assert_eq!(
        mina.call(
            "groups.bots.register",
            &json!({"groupId":mina_handle,"opId":"mina-prep","expectedRevision":registered["revision"],"name":"Reuse","ownerMemberId":ada_member_hex,"publicKey":other_pub})
        )["error"],
        "id_conflict"
    );

    // 4. Owner (Ada) approves with her prepared public key.
    let approve = json!({
        "groupId": ada_handle,
        "opId": "app-1",
        "expectedRevision": registered["revision"],
        "botId": bot_id,
        "publicKey": pub_hex
    });
    let approved = ada.call("groups.bots.approve", &approve)["result"].clone();
    assert!(approved["revision"].is_string());
    // Retry under the same opId returns the same receipt.
    assert_eq!(
        ada.call("groups.bots.approve", &approve)["result"],
        approved
    );

    // Active roster now includes AdaBot owned by Ada; pending is empty.
    let after = mina.call("groups.info", &json!({"groupId":mina_handle}))["result"].clone();
    assert_eq!(after["bots"].as_array().unwrap().len(), 1);
    assert_eq!(after["bots"][0]["botId"], bot_id);
    assert_eq!(after["bots"][0]["name"], "AdaBot");
    assert_eq!(after["bots"][0]["ownerMemberId"], ada_member_hex);
    assert_eq!(
        mina.call("groups.bots.pending", &json!({"groupId":mina_handle}))["result"],
        json!({"groupId":mina_handle,"bots":[]})
    );

    // 5. Ada runs the bot; Mina cannot.
    assert_eq!(
        ada.call("groups.bots.list", &json!({"groupId":ada_handle}))["result"],
        json!({"groupId":ada_handle,"bots":[{"botId":bot_id,"name":"AdaBot"}]})
    );
    assert_eq!(
        mina.call("groups.bots.list", &json!({"groupId":mina_handle}))["result"],
        json!({"groupId":mina_handle,"bots":[]})
    );
    let general = after["channels"][0]["channelId"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(ada.call(
        "groups.bots.mentions",
        &json!({"groupId":ada_handle,"botId":bot_id})
    )["result"]["start"]
        .is_string());
    // Mina, the owner, lets everyone ask it; Ada asks, and the bot answers that.
    answer_everyone(&mut mina, &mina_handle, &json!(bot_id));
    let asked = mention(&mut ada, &ada_handle, &general, &json!(bot_id), "ask-1");
    assert!(ada.call(
        "groups.bots.reply",
        &json!({"groupId":ada_handle,"botId":bot_id,"opId":"rep-1","channelId":general,
                "text":"Hello from AdaBot","replyTo":asked})
    )["result"]["messageId"]
        .is_string());
    assert_eq!(
        mina.call(
            "groups.bots.mentions",
            &json!({"groupId":mina_handle,"botId":bot_id})
        )["error"],
        "access_denied"
    );

    // 6. Crash recovery: if settle did not finish, groups.commands.status re-binds bot_keys.
    ada.finish();
    rusqlite::Connection::open(ada_dir.join("client.sqlite"))
        .unwrap()
        .execute("UPDATE bot_keys SET bot=NULL", [])
        .unwrap();
    let mut ada2 = Pipe::start(ada_dir);
    ada2.hello();
    assert_eq!(
        ada2.call("groups.bots.list", &json!({"groupId":ada_handle}))["result"],
        json!({"groupId":ada_handle,"bots":[]})
    );
    let recovered = ada2.call(
        "groups.commands.status",
        &json!({"groupId":ada_handle,"opId":"app-1"}),
    )["result"]
        .clone();
    assert_eq!(recovered["state"], "committed");
    assert_eq!(recovered["result"], approved);
    assert_eq!(
        ada2.call("groups.bots.list", &json!({"groupId":ada_handle}))["result"],
        json!({"groupId":ada_handle,"bots":[{"botId":bot_id,"name":"AdaBot"}]})
    );

    // 7. Removing a bot after a lost approval reply retires its prepared key so a later
    // `groups.commands.status` for the approval never revives it (R3).
    ada2.finish();
    rusqlite::Connection::open(ada_dir.join("client.sqlite"))
        .unwrap()
        .execute("UPDATE bot_keys SET bot=NULL", [])
        .unwrap();
    let mut ada3 = Pipe::start(ada_dir);
    ada3.hello();
    let rev_now = ada3.call("groups.info", &json!({"groupId":ada_handle}))["result"]["revision"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(ada3.call(
        "groups.bots.remove",
        &json!({"groupId":ada_handle,"opId":"rem-1","expectedRevision":rev_now,"botId":bot_id})
    )["result"]["revision"]
        .is_string());
    assert_eq!(
        ada3.call(
            "groups.commands.status",
            &json!({"groupId":ada_handle,"opId":"app-1"})
        )["result"]["state"],
        "committed"
    );
    assert_eq!(
        ada3.call("groups.bots.list", &json!({"groupId":ada_handle}))["result"],
        json!({"groupId":ada_handle,"bots":[]})
    );

    ada3.finish();
    mina.finish();
    // Moderator holds no bot bound to Ada's bot (only its own unused prepared key from R2).
    assert!(bot_rows(mina_dir)
        .iter()
        .all(|(_, bot, _, _)| bot.is_none()));
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_mentions_delivers_to_bots_across_members() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let owner_key = key(3);
    let g = store.create(&owner_key, [1; 16], "Testing", "Aen").unwrap();
    let ada_member = store
        .session(g.group, &owner_key)
        .unwrap()
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Ada".into(),
                key: key(4).public_key(),
                admin: false,
            },
        )
        .unwrap();
    let (e, stop, task) = serve(store).await;

    let mina_profile = tempfile::tempdir().unwrap();
    let ada_profile = tempfile::tempdir().unwrap();
    let mina_dir = mina_profile.path();
    let ada_dir = ada_profile.path();
    #[cfg(unix)]
    {
        protect(mina_dir, 0o700);
        protect(ada_dir, 0o700);
    }
    provision(mina_dir, &e, 1, &[(g.group, 3)]);
    provision(ada_dir, &e, 2, &[(g.group, 4)]);

    let mut mina = Pipe::start(mina_dir);
    let hello = mina.call("hello", &json!({"version":2}))["result"].clone();
    assert!(
        hello["capabilities"]
            .as_array()
            .unwrap()
            .contains(&json!("groups.send.mentions")),
        "missing groups.send.mentions in {hello}"
    );
    let mina_handle = mina.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"]
        .as_str()
        .unwrap()
        .to_string();
    let general = hex::encode(g.general);

    let mut ada = Pipe::start(ada_dir);
    ada.hello();
    let ada_handle = ada.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"]
        .as_str()
        .unwrap()
        .to_string();

    // Register Mina's bot ("Mouskey") and Ada's cross-member bot ("Loki").
    let mina_bot = mina.call(
        "groups.bots.register",
        &json!({"groupId":mina_handle,"opId":"m-bot-1","expectedRevision":"2","name":"Mouskey"}),
    )["result"]["botId"]
        .as_str()
        .unwrap()
        .to_string();
    let ada_pub = ada.call(
        "groups.bots.prepare",
        &json!({"groupId":ada_handle,"opId":"a-prep-1","name":"Loki"}),
    )["result"]["publicKey"]
        .as_str()
        .unwrap()
        .to_string();
    let ada_reg = mina.call(
        "groups.bots.register",
        &json!({
            "groupId":mina_handle,
            "opId":"a-reg-1",
            "expectedRevision":"3",
            "name":"Loki",
            "ownerMemberId":hex::encode(ada_member.id),
            "publicKey":ada_pub
        }),
    )["result"]
        .clone();
    let ada_bot = ada_reg["botId"].as_str().unwrap().to_string();
    assert!(ada.call(
        "groups.bots.approve",
        &json!({
            "groupId":ada_handle,
            "opId":"a-app-1",
            "expectedRevision":ada_reg["revision"],
            "botId":ada_bot,
            "publicKey":ada_pub
        }),
    )["result"]["revision"]
        .is_string());

    // Initialize bot mention starts before the message is sent.
    assert_eq!(
        mina.call(
            "groups.bots.mentions",
            &json!({"groupId":mina_handle,"botId":mina_bot})
        )["result"]["mentions"],
        json!([])
    );
    assert_eq!(
        ada.call(
            "groups.bots.mentions",
            &json!({"groupId":ada_handle,"botId":ada_bot})
        )["result"]["mentions"],
        json!([])
    );

    // Invalid mention lists are rejected before hitting the server.
    for bad in [json!(["not-hex"]), json!([mina_bot, mina_bot])] {
        assert_eq!(
            mina.call(
                "groups.send",
                &json!({
                    "groupId":mina_handle,
                    "channelId":general,
                    "clientMessageId":"bad-mention",
                    "text":"@Mouskey bad",
                    "mentions":bad
                }),
            )["error"],
            "invalid_request"
        );
    }
    // Past 32 the extension carries the rest; every mention must still name
    // a bot that may read the channel, and these name none.
    let too_many: Vec<String> = (0..33).map(|n| format!("{n:032x}")).collect();
    assert_eq!(
        mina.call(
            "groups.send",
            &json!({"groupId":mina_handle,"channelId":general,
                "clientMessageId":"too-many","text":"@all","mentions":too_many}),
        )["error"],
        "access_denied"
    );

    // Mina mentions both her own bot and Ada's bot (unsorted input order).
    let send = json!({
        "groupId":mina_handle,
        "channelId":general,
        "clientMessageId":"mention-both-1",
        "text":"@Mouskey @Loki hi",
        "mentions":[ada_bot, mina_bot]
    });
    let receipt = mina.call("groups.send", &send);
    assert!(receipt.get("result").is_some(), "{receipt}");

    // Same clientMessageId with the same mentions (even reordered) replays idempotently.
    let replay = mina.call(
        "groups.send",
        &json!({
            "groupId":mina_handle,
            "channelId":general,
            "clientMessageId":"mention-both-1",
            "text":"@Mouskey @Loki hi",
            "mentions":[mina_bot, ada_bot]
        }),
    );
    assert_eq!(replay["result"], receipt["result"]);

    // Same clientMessageId with different mentions conflicts.
    assert_eq!(
        mina.call(
            "groups.send",
            &json!({
                "groupId":mina_handle,
                "channelId":general,
                "clientMessageId":"mention-both-1",
                "text":"@Mouskey @Loki hi",
                "mentions":[mina_bot]
            }),
        )["error"],
        "id_conflict"
    );

    // History with includeMeta returns sorted unique bot IDs.
    let mut expected_mentions = vec![mina_bot.clone(), ada_bot.clone()];
    expected_mentions.sort();
    let opened = mina.call(
        "groups.open",
        &json!({"groupId":mina_handle,"channelId":general,"includeMeta":true}),
    );
    assert_eq!(
        opened["result"]["messages"][0]["mentions"],
        json!(expected_mentions)
    );

    // Both bots receive the mention (including Ada's bot mentioned by Mina).
    let mina_feed = mina.call(
        "groups.bots.mentions",
        &json!({"groupId":mina_handle,"botId":mina_bot}),
    )["result"]["mentions"]
        .clone();
    assert_eq!(mina_feed.as_array().unwrap().len(), 1);
    assert_eq!(mina_feed[0]["text"], "@Mouskey @Loki hi");

    let ada_feed = ada.call(
        "groups.bots.mentions",
        &json!({"groupId":ada_handle,"botId":ada_bot}),
    )["result"]["mentions"]
        .clone();
    assert_eq!(ada_feed.as_array().unwrap().len(), 1);
    assert_eq!(ada_feed[0]["text"], "@Mouskey @Loki hi");

    // Mentioning a bot in a channel it does not have access to is denied.
    let rev = mina.call("groups.info", &json!({"groupId":mina_handle}))["result"]["revision"]
        .as_str()
        .unwrap()
        .to_string();
    let priv_ch = mina.call(
        "groups.channels.create",
        &json!({
            "groupId":mina_handle,
            "opId":"ch-priv-1",
            "expectedRevision":rev,
            "name":"private",
            "memberIds":[hex::encode(g.owner), hex::encode(ada_member.id)],
            "botIds":[]
        }),
    )["result"]["channelId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        mina.call(
            "groups.send",
            &json!({
                "groupId":mina_handle,
                "channelId":priv_ch,
                "clientMessageId":"priv-mention-1",
                "text":"@Loki secret",
                "mentions":[ada_bot]
            }),
        )["error"],
        "access_denied"
    );

    mina.finish();
    ada.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Files of the profile whose bytes hold this text anywhere, also in unused parts.
fn files_with(dir: &Path, text: &str) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            let bytes = fs::read(path).unwrap();
            bytes.windows(text.len()).any(|w| w == text.as_bytes())
        })
        .map(|path| path.file_name().unwrap().to_str().unwrap().to_owned())
        .collect()
}

fn database(dir: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open(dir.join("client.sqlite")).unwrap()
}

/// Two canaries, so that one row's text never vouches for another's.
const SENT: &str = "canary-sent-message-7f3a";
const REPLY: &str = "canary-bot-reply-91bc";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sent_text_never_reaches_the_disk_and_a_killed_client_still_retries_once() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (e, stop, task, group, ids, mut p, handle, bot, _) = bot_group(dir).await;
    let bot_id: [u8; 16] = hex::decode(bot.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    answer_everyone(&mut p, &handle, &bot);
    close(p);
    // The acknowledgement cannot be saved: both messages commit, and their outcome stays unknown here.
    database(dir)
        .execute_batch(
            "CREATE TRIGGER lost_send BEFORE UPDATE OF seq ON drafts BEGIN SELECT RAISE(ABORT,'lost'); END;
             CREATE TRIGGER lost_reply BEFORE UPDATE OF seq ON bot_replies BEGIN SELECT RAISE(ABORT,'lost'); END;",
        )
        .unwrap();
    p = Pipe::start(dir);
    p.hello();
    let send = json!({"groupId":handle,"channelId":hex::encode(ids[0]),"clientMessageId":"m-1",
        "text":format!("{SENT} \u{1F600}\nline"),"mentions":[hex::encode(bot_id)]});
    assert_eq!(p.call("groups.send", &send)["error"], "storage_unavailable");
    // The message committed: the reply answers it.
    let asked = e
        .open(&key(3), group)
        .await
        .unwrap()
        .history(ids[0], None)
        .await
        .unwrap()
        .rows[0]
        .message
        .id;
    let reply = json!({"groupId":handle,"botId":bot,"opId":"r-1","channelId":hex::encode(ids[0]),
        "text":REPLY,"replyTo":hex::encode(asked)});
    assert_eq!(
        p.call("groups.bots.reply", &reply)["error"],
        "storage_unavailable"
    );
    p.0.kill().unwrap();
    p.0.wait().unwrap();
    assert_eq!(count(dir, "SELECT count(*) FROM drafts"), 1);
    assert_eq!(count(dir, "SELECT count(*) FROM bot_replies"), 1);
    assert_eq!(files_with(dir, SENT), Vec::<String>::new());
    assert_eq!(files_with(dir, REPLY), Vec::<String>::new());

    database(dir)
        .execute_batch("DROP TRIGGER lost_send; DROP TRIGGER lost_reply;")
        .unwrap();
    let mut p = Pipe::start(dir);
    p.hello();
    // The status of the reply needs no text. The retry of the message carries it, mentions included.
    let status = json!({"groupId":handle,"botId":bot,"opId":"r-1"});
    assert_eq!(
        p.call("groups.bots.reply.status", &status)["result"]["state"],
        "committed"
    );
    let mut unmentioned = send.clone();
    unmentioned["mentions"] = json!([]);
    assert_eq!(p.call("groups.send", &unmentioned)["error"], "id_conflict");
    let mut changed = send.clone();
    changed["text"] = json!("other");
    assert_eq!(p.call("groups.send", &changed)["error"], "id_conflict");
    let first = p.call("groups.send", &send)["result"].clone();
    assert_eq!(first["sequence"], "1");
    assert_eq!(p.call("groups.send", &send)["result"], first);
    assert_eq!(
        p.call("groups.bots.reply", &reply)["result"]["sequence"],
        "2"
    );
    close(p);
    let owner = key(3);
    let page = e
        .open(&owner, group)
        .await
        .unwrap()
        .history(ids[0], None)
        .await
        .unwrap();
    assert_eq!(page.head, 2, "each committed once");
    assert_eq!(files_with(dir, SENT), Vec::<String>::new());
    assert_eq!(files_with(dir, REPLY), Vec::<String>::new());
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn text_stored_by_an_earlier_version_is_wiped_and_every_message_still_retries_once() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (e, stop, task, group, ids, mut p, handle, bot, _) = bot_group(dir).await;
    answer_everyone(&mut p, &handle, &bot);
    close(p);
    let scope = handle.as_str().unwrap();
    let bot_id: [u8; 16] = hex::decode(bot.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let secret: Vec<u8> = database(dir)
        .query_row("SELECT secret FROM bot_keys WHERE bot=?", [bot_id], |r| {
            r.get(0)
        })
        .unwrap();
    let bot_key =
        mousse_net_core::identity::SoftwareKey::from_secret_bytes(&secret.try_into().unwrap())
            .unwrap();
    let text = |n: &str| format!("{SENT} {n}");
    let owner = key(3);
    let mut client = e.open(&owner, group).await.unwrap();
    // Acknowledged, committed without an acknowledgement here, and never sent.
    let acked = client
        .prepare_mentioning(ids[0], &text("acked"), vec![bot_id])
        .unwrap();
    let uncertain = client.prepare(ids[0], &text("uncertain")).unwrap();
    let unsent = client.prepare(ids[0], &text("unsent")).unwrap();
    for draft in [&acked, &uncertain] {
        client
            .transmit(draft)
            .await
            .unwrap()
            .acknowledge()
            .await
            .unwrap();
    }
    drop(client);
    let mut runner = e.open_bot(&bot_key, group).await.unwrap();
    let replies = [
        runner.prepare_reply(ids[0], REPLY, vec![]).unwrap(),
        runner.prepare_reply(ids[0], REPLY, vec![]).unwrap(),
    ];
    // Both answer the acknowledged mention.
    runner
        .transmit_reply(&replies[0], Some(acked.id()))
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    drop(runner);
    // Another person's message, copied into this profile. It must never be sent from here.
    let mut foreign = unsent.record();
    let stranger = {
        let root = tempfile::tempdir().unwrap();
        let mut store = Service::open(root.path()).unwrap();
        let g = store.create(&key(6), [9; 16], "Far", "Sam").unwrap();
        let (far, far_stop, far_task) = serve(store).await;
        let other = key(6);
        let record = far
            .open(&other, g.group)
            .await
            .unwrap()
            .prepare(ids[0], &text("foreign"))
            .unwrap()
            .record();
        far_stop.send(()).unwrap();
        far_task.await.unwrap().unwrap();
        record
    };
    foreign.truncate(foreign.len() - 3);
    let db = database(dir);
    db.execute_batch("PRAGMA secure_delete=OFF;").unwrap();
    let store_draft = |token: &str, record: &[u8], seq: Option<i64>| {
        db.execute(
            "INSERT INTO drafts(scope,client_id,channel,record,seq) VALUES(?,?,?,?,?)",
            rusqlite::params![scope, token, ids[0], record, seq],
        )
        .unwrap();
    };
    store_draft("acked", &acked.record(), Some(1));
    store_draft("uncertain", &uncertain.record(), None);
    store_draft("unsent", &unsent.record(), None);
    store_draft("foreign", &stranger, None);
    store_draft("damaged", &foreign, None);
    for n in 0..40 {
        store_draft(&format!("gone-{n}"), &unsent.record(), None);
    }
    for (op, draft) in ["r-sent", "r-unsent"].iter().zip(&replies) {
        use sha2::Digest;
        db.execute(
            "INSERT INTO bot_replies(scope,bot,op_id,channel,digest,message,draft,text)
             VALUES(?,?,?,?,?,?,?,?)",
            rusqlite::params![
                scope,
                bot_id,
                op,
                ids[0],
                // As kept for a reply naming the mention it answers.
                sha2::Sha256::new()
                    .chain_update(b"mousse reply to v1")
                    .chain_update(acked.id())
                    .chain_update(REPLY)
                    .finalize()
                    .to_vec(),
                draft.id(),
                draft.record(),
                REPLY
            ],
        )
        .unwrap();
    }
    // Deleted rows leave their text in unused parts of the file.
    db.execute("DELETE FROM drafts WHERE client_id LIKE 'gone-%'", [])
        .unwrap();
    // The conversion fails at first. Nothing is lost, and the profile does not open with the text still there.
    db.execute_batch(
        "CREATE TRIGGER broken BEFORE UPDATE ON drafts WHEN OLD.client_id='unsent'
         BEGIN SELECT RAISE(ABORT,'broken'); END;",
    )
    .unwrap();
    drop(db);
    assert_eq!(files_with(dir, SENT), ["client.sqlite"]);
    assert_eq!(files_with(dir, REPLY), ["client.sqlite"]);
    let mut p = Pipe::start(dir);
    assert_eq!(
        p.call("hello", &json!({"version":2}))["error"],
        "storage_unavailable"
    );
    close(p);
    let kept: Vec<u8> = database(dir)
        .query_row(
            "SELECT record FROM drafts WHERE client_id='acked'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(kept, acked.record());
    database(dir).execute_batch("DROP TRIGGER broken").unwrap();

    // Killed right after the conversion: the journal it leaves holds none of the old rows either.
    let mut p = Pipe::start(dir);
    p.hello();
    p.0.kill().unwrap();
    p.0.wait().unwrap();
    assert_eq!(files_with(dir, SENT), Vec::<String>::new());
    assert_eq!(files_with(dir, REPLY), Vec::<String>::new());

    let mut sequences = Vec::new();
    // Twice: the second time everything was converted before.
    for _ in 0..2 {
        let mut p = Pipe::start(dir);
        p.hello();
        assert_eq!(
            count_locked(dir),
            None,
            "the client holds the database while it runs"
        );
        let mut round = Vec::new();
        for (token, draft) in [
            ("acked", &acked),
            ("uncertain", &uncertain),
            ("unsent", &unsent),
        ] {
            let mentions: Vec<String> = draft.mentions().iter().map(hex::encode).collect();
            let sent = p.call(
                "groups.send",
                &json!({"groupId":handle,"channelId":hex::encode(ids[0]),"clientMessageId":token,
                    "text":text(token),"mentions":mentions}),
            )["result"]
                .clone();
            assert_eq!(sent["messageId"], hex::encode(draft.id()), "{token}");
            round.push(sent["sequence"].clone());
        }
        for (token, error) in [
            ("foreign", "access_denied"),
            ("damaged", "storage_unavailable"),
        ] {
            let refused = p.call(
                "groups.send",
                &json!({"groupId":handle,"channelId":hex::encode(ids[0]),"clientMessageId":token,
                    "text":text(token),"mentions":[]}),
            );
            assert_eq!(refused["error"], error, "{token}");
        }
        for (op, draft) in ["r-sent", "r-unsent"].iter().zip(&replies) {
            let sent = p.call(
                "groups.bots.reply",
                &json!({"groupId":handle,"botId":bot,"opId":op,"channelId":hex::encode(ids[0]),
                    "text":REPLY,"replyTo":hex::encode(acked.id())}),
            )["result"]
                .clone();
            assert_eq!(sent["messageId"], hex::encode(draft.id()), "{op}");
            round.push(sent["sequence"].clone());
        }
        close(p);
        sequences.push(round);
        assert_eq!(files_with(dir, SENT), Vec::<String>::new());
        assert_eq!(files_with(dir, REPLY), Vec::<String>::new());
    }
    assert_eq!(sequences[0], ["1", "2", "4", "3", "5"].map(|n| json!(n)));
    assert_eq!(sequences[0], sequences[1]);
    let page = e
        .open(&owner, group)
        .await
        .unwrap()
        .history(ids[0], None)
        .await
        .unwrap();
    assert_eq!(page.head, 5, "each message exactly once");
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// The number of drafts, when another process does not hold the database.
fn count_locked(dir: &Path) -> Option<i64> {
    database(dir)
        .query_row("SELECT count(*) FROM drafts", [], |r| r.get(0))
        .ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_an_earlier_version_deleted_is_wiped_at_the_next_open() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_e, stop, task, _group, ids) = one_group(dir, 1).await;
    let mut p = Pipe::start(dir);
    p.hello();
    close(p);
    let db = database(dir);
    db.execute_batch("PRAGMA secure_delete=OFF;").unwrap();
    for n in 0..20 {
        db.execute(
            "INSERT INTO drafts(scope,client_id,channel,record) VALUES('x',?,?,?)",
            rusqlite::params![format!("t-{n}"), ids[0], SENT.repeat(300).as_bytes()],
        )
        .unwrap();
    }
    db.execute("DELETE FROM drafts", []).unwrap();
    // An earlier version posted a reply after this one had wiped the file: its row says nothing of the text any more.
    db.execute_batch(&format!(
        "INSERT INTO bot_replies(scope,bot,op_id,channel,digest,message,draft,text)
         VALUES('x',zeroblob(16),'r',zeroblob(16),zeroblob(32),zeroblob(16),CAST('{0}' AS BLOB),'{0}');
         UPDATE bot_replies SET draft=NULL, text=NULL, seq=1;",
        REPLY.repeat(300)
    ))
    .unwrap();
    drop(db);
    assert_eq!(files_with(dir, SENT), ["client.sqlite"]);
    let mut p = Pipe::start(dir);
    p.hello();
    close(p);
    assert_eq!(files_with(dir, SENT), Vec::<String>::new());
    assert_eq!(files_with(dir, REPLY), Vec::<String>::new());
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_outline_is_never_sent_as_a_new_message() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (e, stop, task, group, ids) = one_group(dir, 1).await;
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let send = json!({"groupId":handle,"channelId":hex::encode(ids[0]),"clientMessageId":"m-1",
        "text":SENT,"mentions":[]});
    assert_eq!(p.call("groups.send", &send)["result"]["sequence"], "1");
    close(p);
    let whole: Vec<u8> = database(dir)
        .query_row("SELECT record FROM drafts", [], |r| r.get(0))
        .unwrap();
    // One changed bit anywhere, its ID included.
    for at in (0..whole.len()).step_by(7) {
        let mut damaged = whole.clone();
        damaged[at] ^= 1;
        assert!(spaces_client::Outline::decode(&damaged).is_err(), "{at}");
    }
    let mut damaged = whole.clone();
    let id = spaces_client::Outline::decode(&whole).unwrap().id;
    let at = whole.windows(16).position(|w| w == id).unwrap();
    damaged[at] ^= 1;
    database(dir)
        .execute("UPDATE drafts SET record=?", [damaged])
        .unwrap();
    let mut p = Pipe::start(dir);
    p.hello();
    assert_eq!(p.call("groups.send", &send)["error"], "storage_unavailable");
    close(p);
    let page = e
        .open(&key(3), group)
        .await
        .unwrap()
        .history(ids[0], None)
        .await
        .unwrap();
    assert_eq!(page.head, 1);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_database_is_converted_and_opens() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_e, stop, task, _group, ids) = one_group(dir, 1).await;
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    close(p);
    let db = database(dir);
    db.execute_batch(
        "PRAGMA secure_delete=OFF; PRAGMA synchronous=OFF; PRAGMA max_page_count=24576; BEGIN;",
    )
    .unwrap();
    let pages = || -> i64 {
        db.query_row("SELECT * FROM pragma_page_count", [], |r| r.get(0))
            .unwrap()
    };
    let insert = |n: i64| {
        db.execute(
            "INSERT INTO bot_replies(scope,bot,op_id,channel,digest,message,draft,text)
             VALUES('x',zeroblob(16),?,zeroblob(16),zeroblob(32),zeroblob(16),zeroblob(17000),?)",
            rusqlite::params![format!("r-{n}"), REPLY.repeat(900)],
        )
    };
    let mut rows = 0;
    while pages() < 24000 {
        insert(rows).unwrap();
        rows += 1;
    }
    db.execute_batch("COMMIT").unwrap();
    // Until not one more row fits.
    while insert(rows).is_ok() {
        rows += 1;
    }
    assert!(pages() > 24500 && rows > 1000);
    drop(db);
    let mut p = Pipe::start(dir);
    p.hello();
    close(p);
    assert_eq!(count(dir, "SELECT count(*) FROM bot_replies"), rows);
    assert_eq!(files_with(dir, REPLY), Vec::<String>::new());

    // Full of records that all stay: there is no size at which sending ends.
    let db = database(dir);
    db.execute_batch(
        "PRAGMA synchronous=OFF;
         WITH RECURSIVE s(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM s WHERE n<110)
         INSERT INTO large_commands SELECT 'x',n,zeroblob(1000000) FROM s;",
    )
    .unwrap();
    drop(db);
    assert!(count(dir, "SELECT * FROM pragma_page_count") > 24576);
    let mut p = Pipe::start(dir);
    p.hello();
    // Enough that they cannot all fit into pages already there.
    for n in 1..=40 {
        let send = json!({"groupId":handle,"channelId":hex::encode(ids[0]),
            "clientMessageId":format!("m-{n}"),"text":"hello","mentions":[]});
        let sent = p.call("groups.send", &send);
        assert_eq!(sent["result"]["sequence"], n.to_string(), "{sent}");
    }
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A Group of `people` and `bots` with Mina (key 3) as its owner, most of it
/// written straight to its file.
fn large_group(root: &Path, people: usize, bots: usize) -> [u8; 16] {
    let mut store = Service::open(root).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    drop(store);
    let file = root.join("spaces").join(hex::encode(g.group));
    let mut db = rusqlite::Connection::open(file.join("space.sqlite")).unwrap();
    let tx = db.transaction().unwrap();
    let id = |kind: u8, n: usize| {
        let mut id = [kind; 16];
        id[8..].copy_from_slice(&(n as u64).to_be_bytes());
        id
    };
    for n in 1..people {
        let row = (id(0x40, n), format!("Person \"{n}\""));
        tx.execute(
            "INSERT INTO members(id,display,role) VALUES(?,?,'member')",
            row,
        )
        .unwrap();
    }
    for n in 0..bots {
        // Only registration checks that a key is a real one.
        let mut public = [4; 65];
        public[1..17].copy_from_slice(&id(0x50, n));
        tx.execute(
            "INSERT INTO bots(id,name,pub,owner,runner)
             SELECT ?,?,?,member_id,id FROM devices",
            rusqlite::params![id(0x50, n), format!("Bot {n}"), public],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    g.group
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_too_large_for_one_frame_arrives_whole_in_parts() {
    let root = tempfile::tempdir().unwrap();
    let profile = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(profile.path(), 0o700);
    let group = large_group(root.path(), 3_000, 1_500);
    let (e, stop, task) = serve(Service::open(root.path()).unwrap()).await;
    provision(profile.path(), &e, 9, &[(group, 3)]);
    let mut p = Pipe::start(profile.path());
    p.hello();
    let listed = p.call("groups.list", &json!({}));
    let input = json!({"groupId":listed["result"]["groups"][0]["groupId"]});
    // A parent that cannot join parts is told so, never given part of a Group.
    assert_eq!(p.call("groups.info", &input)["error"], "limit");

    p.1 += 1;
    let request = json!({"id":p.1,"op":"groups.info","input":input,"parts":true});
    let data = serde_json::to_vec(&request).unwrap();
    let out = p.0.stdin.as_mut().unwrap();
    out.write_all(&((data.len() + 1) as u32).to_be_bytes())
        .unwrap();
    out.write_all(&[1]).unwrap();
    out.write_all(&data).unwrap();
    out.flush().unwrap();
    let mut whole = String::new();
    loop {
        let frame = p.next_frame();
        assert_eq!(frame["re"], p.1);
        whole.push_str(frame["part"].as_str().unwrap());
        if frame["more"] == false {
            break;
        }
    }
    let info: Value = serde_json::from_str(&whole).unwrap();
    assert_eq!(info["members"].as_array().unwrap().len(), 3_000);
    assert_eq!(info["bots"].as_array().unwrap().len(), 1_500);
    // Posting does not depend on the size of the Group.
    let channel = &info["channels"][0]["channelId"];
    let send = json!({"groupId":input["groupId"],"channelId":channel,
        "clientMessageId":"first","text":"Hello all","mentions":[]});
    assert_eq!(p.call("groups.send", &send)["result"]["sequence"], "1");
    p.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

impl Pipe {
    /// `call` for a request in pieces and a reply in parts.
    fn call_in_parts(&mut self, op: &str, input: &Value) -> Value {
        self.1 += 1;
        let text = input.to_string();
        let pieces: Vec<_> = text.as_bytes().chunks(100_000).collect();
        for (n, piece) in pieces.iter().enumerate() {
            let piece = std::str::from_utf8(piece).unwrap();
            let more = n + 1 < pieces.len();
            let frame = json!({"id":self.1,"op":op,"part":piece,"n":n,"more":more,"parts":true});
            let data = serde_json::to_vec(&frame).unwrap();
            let out = self.0.stdin.as_mut().unwrap();
            let size = (data.len() + 1) as u32;
            out.write_all(&size.to_be_bytes()).unwrap();
            out.write_all(&[1]).unwrap();
            out.write_all(&data).unwrap();
            out.flush().unwrap();
        }
        let mut whole = String::new();
        loop {
            let frame = self.next_frame();
            assert_eq!(frame["re"], self.1);
            let Some(part) = frame["part"].as_str() else {
                return frame;
            };
            whole.push_str(part);
            if frame["more"] == false {
                return json!({"re":self.1,"result":serde_json::from_str::<Value>(&whole).unwrap()});
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_save_for_thousands_survives_a_restart_and_runs_once() {
    let root = tempfile::tempdir().unwrap();
    let profile = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(profile.path(), 0o700);
    let group = large_group(root.path(), 6_000, 3_000);
    let (e, stop, task) = serve(Service::open(root.path()).unwrap()).await;
    provision(profile.path(), &e, 9, &[(group, 3)]);
    let start = || {
        let mut p = Pipe::start(profile.path());
        p.hello();
        p
    };
    let mut p = start();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let info = p.call_in_parts("groups.info", &json!({"groupId":handle}))["result"].clone();
    let ids = |list: &str, id: &str| -> Vec<Value> {
        let rows = info[list].as_array().unwrap();
        rows.iter().map(|row| row[id].clone()).collect()
    };
    let save = |op: &str, name: &str, revision: &Value| {
        json!({"groupId":handle,"opId":op,"expectedRevision":revision,"name":name,
            "memberIds":ids("members", "memberId"),"botIds":ids("bots", "botId")})
    };
    let first = save("save-1", "Everyone", &info["revision"]);
    assert!(first.to_string().len() > 262_144);
    let saved = p.call_in_parts("groups.channels.create", &first)["result"].clone();
    assert!(saved["channelId"].is_string(), "{saved}");
    p.finish();

    // The reply could have been lost: another helper gives the same answer.
    let mut p = start();
    assert_eq!(
        p.call_in_parts("groups.channels.create", &first)["result"],
        saved
    );
    let status = p.call(
        "groups.commands.status",
        &json!({"groupId":handle,"opId":"save-1"}),
    );
    assert_eq!(status["result"]["result"], saved);
    let mut changed = first.clone();
    changed["botIds"].as_array_mut().unwrap().pop();
    let conflict = p.call_in_parts("groups.channels.create", &changed);
    assert_eq!(conflict["error"], "id_conflict");
    let channel = json!({"groupId":handle,"channelId":saved["channelId"]});
    let access = p.call_in_parts("groups.channels.info", &channel)["result"].clone();
    assert_eq!(access["memberIds"].as_array().unwrap().len(), 6_000);
    assert_eq!(access["botIds"].as_array().unwrap().len(), 3_000);
    // A wrong ID among thousands is refused, and the helper goes on.
    let mut wrong = save("save-2", "Wrong", &saved["revision"]);
    wrong["memberIds"][5] = json!("ee".repeat(16));
    let refused = p.call_in_parts("groups.channels.create", &wrong);
    assert_eq!(refused["error"], "access_denied");
    assert!(p.call("groups.list", &json!({}))["result"].is_object());
    p.finish();

    // A save's bulk goes once its receipt is known; one refused outright leaves
    // nothing, and one whose outcome is unclear stays whole.
    let large = "SELECT count(*) FROM large_commands";
    assert_eq!(count(profile.path(), large), 1);
    let mut p = start();
    let stale = save("save-3", "Late", &info["revision"]);
    let stale = p.call_in_parts("groups.channels.create", &stale);
    assert_eq!(stale["error"], "stale_revision");
    let next = save("save-3", "Again", &saved["revision"]);
    let next = p.call_in_parts("groups.channels.create", &next)["result"].clone();
    assert!(next["channelId"].is_string(), "{next}");
    // Long after, the first save still has its receipt and refuses a changed retry.
    for _ in 0..2 {
        assert_eq!(
            p.call_in_parts("groups.channels.create", &first)["result"],
            saved
        );
        let status = p.call(
            "groups.commands.status",
            &json!({"groupId":handle,"opId":"save-1"}),
        );
        assert_eq!(status["result"]["result"], saved);
        let conflict = p.call_in_parts("groups.channels.create", &changed);
        assert_eq!(conflict["error"], "id_conflict");
        p.finish();
        p = start();
    }
    p.finish();
    assert_eq!(count(profile.path(), large), 1);
    let size = "SELECT max(length(record)) FROM commands";
    assert!(count(profile.path(), size) <= 17);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A kept receipt is no way around the server: whoever may not read the receipt
/// there gets nothing here, and gets it again once they may.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_receipt_is_only_for_who_may_still_read_it() {
    let root = tempfile::tempdir().unwrap();
    let profile = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(profile.path(), 0o700);
    let group = large_group(root.path(), 3_000, 0);
    let store = Service::open(root.path()).unwrap();
    let admit = Command::Admit {
        display: "Jo".into(),
        admin: false,
        key: key(4).public_key(),
    };
    let owner = store.session(group, &key(3)).unwrap();
    let jo = owner.apply([2; 16], 1, admit).unwrap().id;
    let allow = |on| Action::Permissions {
        members_can_add_channels: on,
        members_can_invite: false,
    };
    drop(store);
    let (e, stop, task) = serve(Service::open(root.path()).unwrap()).await;
    let mina = key(3);
    let mut owner = e.open(&mina, group).await.unwrap();
    owner.command([3; 16], allow(true)).await.unwrap();

    provision(profile.path(), &e, 9, &[(group, 4)]);
    let mut p = Pipe::start(profile.path());
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let info = p.call_in_parts("groups.info", &json!({"groupId":handle}))["result"].clone();
    let rows = info["members"].as_array().unwrap();
    let everyone: Vec<Value> = rows.iter().map(|row| row["memberId"].clone()).collect();
    let mut save = json!({"groupId":handle,"opId":"made","expectedRevision":info["revision"],
        "name":"Everyone","memberIds":everyone,"botIds":[]});
    let made = p.call_in_parts("groups.channels.create", &save)["result"].clone();
    let channel = made["channelId"].clone();
    assert!(channel.is_string(), "{made}");
    let create = save.clone();
    save["opId"] = json!("changed");
    save["name"] = json!("All of us");
    save["channelId"] = channel.clone();
    save["expectedRevision"] = made["revision"].clone();
    let changed = p.call_in_parts("groups.channels.update", &save)["result"].clone();
    assert_eq!(changed["channelId"], channel);

    let mut read = |made: bool, changed: bool| {
        for (op, method, input, allowed) in [
            ("made", "groups.channels.create", &create, made),
            ("changed", "groups.channels.update", &save, changed),
        ] {
            let retry = p.call_in_parts(method, input);
            let status = json!({"groupId":handle,"opId":op});
            let status = p.call("groups.commands.status", &status);
            if allowed {
                assert_eq!(retry["result"]["channelId"], channel, "{op}: {retry}");
                assert_eq!(status["result"]["state"], "committed", "{op}: {status}");
            } else {
                // As for a save whose bulk is still kept.
                assert_eq!(retry["error"], "uncertain", "{op}: {retry}");
                assert_eq!(status["error"], "access_denied", "{op}: {status}");
            }
        }
    };
    read(true, true);
    let id: [u8; 16] = hex::decode(channel.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    // Members may no longer add channels, though its creator still manages it.
    let mut owner = e.open(&mina, group).await.unwrap();
    owner.command([8; 16], allow(false)).await.unwrap();
    read(false, true);
    owner.command([9; 16], allow(true)).await.unwrap();
    let all = owner.channel_info(id).await.unwrap();
    let with = |members| Selection {
        name: "All of us".into(),
        members,
        bots: vec![],
    };
    // Taken out of the channel, still in the Group.
    let mut others = all.member_ids.clone();
    others.retain(|m| *m != jo);
    let out = Action::UpdateChannel(id, with(others));
    owner.command([4; 16], out).await.unwrap();
    read(false, false);
    let back = Action::UpdateChannel(id, with(all.member_ids));
    owner.command([5; 16], back).await.unwrap();
    // Being let in again does not make its creator its manager again.
    read(true, false);
    owner.command([6; 16], allow(false)).await.unwrap();
    read(false, false);
    let admin = Action::SetAdmin {
        member: jo,
        admin: true,
    };
    owner.command([7; 16], admin).await.unwrap();
    read(true, true);
    p.finish();
    let large = "SELECT count(*) FROM large_commands";
    assert_eq!(count(profile.path(), large), 0);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pieces_of_two_requests_are_never_joined() {
    let profile = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(profile.path(), 0o700);
    let (_e, stop, task, _group, _ids) = one_group(profile.path(), 1).await;
    let piece = |id: u32, op: &str, n: u32| json!({"id":id,"op":op,"part":"{","n":n,"more":true});
    for second in [
        piece(3, "groups.info", 1),
        piece(2, "groups.list", 1),
        // One is missing, or came twice.
        piece(2, "groups.info", 2),
        piece(2, "groups.info", 0),
        json!({"id":3,"op":"groups.list","input":{}}),
    ] {
        let mut p = Pipe::start(profile.path());
        p.hello();
        for frame in [piece(2, "groups.info", 0), second] {
            let data = serde_json::to_vec(&frame).unwrap();
            let out = p.0.stdin.as_mut().unwrap();
            let size = (data.len() + 1) as u32;
            out.write_all(&size.to_be_bytes()).unwrap();
            out.write_all(&[1]).unwrap();
            out.write_all(&data).unwrap();
            out.flush().unwrap();
        }
        assert!(exits_within(&mut p, std::time::Duration::from_secs(10)));
    }
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stdio_watch_more_than_eight_groups_and_channels_at_once() {
    let root = tempfile::tempdir().unwrap();
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let mut store = Service::open(root.path()).unwrap();
    let owner = key(3);
    // 10 distinct Groups; first Group has 10 channels.
    let mut groups = Vec::new();
    let mut first_channels = Vec::new();
    for i in 0..10u8 {
        let g = store
            .create(&owner, [i + 1; 16], &format!("G{i}"), "Mina")
            .unwrap();
        if i == 0 {
            first_channels.push(g.general);
            let s = store.session(g.group, &owner).unwrap();
            for c in 1..10u8 {
                first_channels.push(
                    s.apply(
                        [c + 50; 16],
                        c as u64,
                        Command::Create(Selection {
                            name: format!("c{c}"),
                            members: vec![g.owner],
                            bots: vec![],
                        }),
                    )
                    .unwrap()
                    .id,
                );
            }
        }
        groups.push((g.group, g.general));
    }
    let (e, stop, task) = serve(store).await;
    let specs: Vec<_> = groups.iter().map(|(g, _)| (*g, 3u8)).collect();
    provision(dir, &e, 9, &specs);
    let mut p = Pipe::start(dir);
    p.hello();
    let mut cursor: Option<Value> = None;
    let mut listed = Vec::new();
    loop {
        let input = match &cursor {
            None => json!({}),
            Some(c) => json!({"cursor": c}),
        };
        let page = p.call("groups.list", &input)["result"].clone();
        for g in page["groups"].as_array().unwrap() {
            listed.push(g.clone());
        }
        match page.get("next") {
            Some(n) => cursor = Some(n.clone()),
            None => break,
        }
    }
    assert_eq!(listed.len(), 10);
    // `groups.list` orders by opaque groupId hash; move the 10-channel Group first
    // so it is always among the 8 watched Groups against this single server.
    listed.sort_by_key(|g| std::cmp::Reverse(g["channels"].as_array().unwrap().len()));
    assert_eq!(listed[0]["channels"].as_array().unwrap().len(), 10);
    // Watch all ten at once; the first has ten channels.
    for g in &listed {
        let handle = g["groupId"].as_str().unwrap();
        let chs: Vec<String> = g["channels"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["channelId"].as_str().unwrap().to_owned())
            .collect();
        let res = p.call(
            "groups.watch",
            &json!({"groupId": handle, "channelIds": chs}),
        );
        assert!(res["result"].is_object(), "watch failed: {res}");
    }
    let mut writer = e.open(&owner, groups[0].0).await.unwrap();
    let tenth = first_channels[9];
    let draft = writer.prepare(tenth, "hello-10th").unwrap();
    writer
        .transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let ev = tokio::task::block_in_place(|| p.next_frame());
    assert_eq!(ev["reason"], "message");
    assert_eq!(ev["channelId"], hex::encode(tenth));
    assert_eq!(ev["head"], "1");
    drop(writer);
    p.0.stdin.take();
    let _ = p.0.wait();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stdio_watch_resume_floor_visibility_and_reset_required() {
    let root = tempfile::tempdir().unwrap();
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let mut store = Service::open(root.path()).unwrap();
    let owner = key(3);
    let g = store.create(&owner, [1; 16], "Atlas", "Mina").unwrap();
    let s = store.session(g.group, &owner).unwrap();
    let day = 86_400_000u64;
    let ts = now_ms();
    let old_msg = spaces_core::wire::Message {
        group: g.group,
        channel: g.general,
        id: [10; 16],
        member: g.owner,
        author: owner.public_key(),
        created: ts - 10 * day,
        text: "expired".into(),
    }
    .signed(&owner)
    .unwrap();
    s.send(&old_msg, ts - 10 * day).unwrap();
    let kept_msg = spaces_core::wire::Message {
        group: g.group,
        channel: g.general,
        id: [11; 16],
        member: g.owner,
        author: owner.public_key(),
        created: ts,
        text: "kept".into(),
    }
    .signed(&owner)
    .unwrap();
    s.send(&kept_msg, ts).unwrap();
    s.apply([2; 16], 1, Command::SetRetention { days: 1, now: ts })
        .unwrap();
    let (e, stop, task) = serve(store).await;
    provision(dir, &e, 9, &[(g.group, 3)]);
    let general = hex::encode(g.general);

    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();

    let mut ahead_cursors = serde_json::Map::new();
    ahead_cursors.insert(general.clone(), json!("99"));
    let ahead = p.call(
        "groups.watch",
        &json!({"groupId":handle,"channelIds":[general],"cursors":ahead_cursors}),
    );
    assert_eq!(ahead["error"], "reset_required");

    let mut zero_cursors = serde_json::Map::new();
    zero_cursors.insert(general.clone(), json!("0"));
    let started = p.call(
        "groups.watch",
        &json!({"groupId":handle,"channelIds":[general],"cursors":zero_cursors,"readSync":true}),
    );
    assert_eq!(started["result"]["revision"], "2");
    assert_eq!(started["result"]["channels"][0]["floor"], "1");
    assert_eq!(started["result"]["channels"][0]["head"], "2");
    assert_eq!(started["result"]["channels"][0]["maxRead"], "0");
    let reset_ev = tokio::task::block_in_place(|| p.next_frame());
    assert_eq!(reset_ev["reason"], "reset");
    assert_eq!(reset_ev["cause"], "floor");
    assert_eq!(reset_ev["floor"], "1");
    let msg_ev = tokio::task::block_in_place(|| p.next_frame());
    assert_eq!(msg_ev["reason"], "message");
    assert_eq!(msg_ev["head"], "2");

    let mut writer = e.open(&owner, g.group).await.unwrap();
    let added = writer
        .command(
            [12; 16],
            Action::CreateChannel(Selection {
                name: "news".into(),
                members: vec![g.owner],
                bots: vec![],
            }),
        )
        .await
        .unwrap()
        .unwrap();
    let rev_ev = tokio::task::block_in_place(|| p.next_frame());
    assert_eq!(rev_ev["reason"], "revision");
    assert_eq!(rev_ev["channelsAdded"], json!([hex::encode(added)]));
    drop(writer);
    p.0.stdin.take();
    let _ = p.0.wait();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_last_request_of_a_helper_may_still_come_in_pieces() {
    let profile = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(profile.path(), 0o700);
    let (_e, stop, task, _group, _ids) = one_group(profile.path(), 1).await;
    let mut p = Pipe::start(profile.path());
    p.hello();
    while p.1 < 65_535 {
        assert_eq!(p.call("groups.none", &json!({}))["error"], "unsupported");
    }
    let padded = json!({"groupId":"x".repeat(250_000)});
    let last = p.call_in_parts("groups.info", &padded);
    assert!(last["error"].is_string(), "{last}");
    p.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Every later answer is lost: the server commits, and this column of the
/// journal is never written. Undone with `DROP TRIGGER lost`.
fn lose(dir: &Path, column: &str, table: &str) {
    database(dir)
        .execute_batch(&format!(
            "CREATE TRIGGER lost BEFORE UPDATE OF {column} ON {table}
             BEGIN SELECT RAISE(ABORT,'lost'); END;"
        ))
        .unwrap();
}

/// A handle as an SQL string.
fn quoted(handle: &Value) -> String {
    format!("'{}'", handle.as_str().unwrap())
}

fn reopen(p: Pipe, dir: &Path) -> Pipe {
    close(p);
    let mut p = Pipe::start(dir);
    p.hello();
    p
}

/// `s(n)`: 1 to 4096, the number of rows at which each journal once stopped.
const FULL: &str = "WITH RECURSIVE s(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM s WHERE n<4096)";

/// How many entries are really made before a retry, after the 4096 written
/// straight to the journal. Each takes a debug build some 50 ms, so set
/// `LATE_RETRY_ENTRIES=1001` to have every one of a long wait be real.
fn later() -> usize {
    std::env::var("LATE_RETRY_ENTRIES").map_or(10, |n| n.parse().unwrap())
}

/// Two Groups of the same owner on one server, and their handles in a profile.
/// The server's folder comes first: it goes when the caller drops it.
async fn two_groups(
    dir: &Path,
) -> (
    tempfile::TempDir,
    spaces_client::Endpoint,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
    [(Value, [u8; 16], [u8; 16]); 2],
) {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let atlas = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let other = store.create(&key(5), [2; 16], "Other", "Mina").unwrap();
    let (e, stop, task) = serve(store).await;
    provision(dir, &e, 9, &[(atlas.group, 3), (other.group, 5)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let first = p.call("groups.list", &json!({}))["result"].clone();
    let second = p.call("groups.list", &json!({"cursor":first["next"]}))["result"].clone();
    close(p);
    let handle = |name: &str| {
        [&first, &second]
            .iter()
            .find(|page| page["groups"][0]["name"] == name)
            .unwrap()["groups"][0]["groupId"]
            .clone()
    };
    let groups = [
        (handle("Atlas"), atlas.group, atlas.general),
        (handle("Other"), other.group, other.general),
    ];
    (root, e, stop, task, groups)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_is_posted_once_however_many_were_sent_before_its_retry() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_root, e, stop, task, groups) = two_groups(dir).await;
    let [(atlas, group, general), (other, _, busy)] = groups;
    let message = |id: &str| {
        json!({"groupId":atlas,"channelId":hex::encode(general),"clientMessageId":id,
            "text":format!("text of {id}"),"mentions":[]})
    };
    let mut p = Pipe::start(dir);
    p.hello();
    // The client got this answer. Its parent stops before it keeps it.
    let answered = p.call("groups.send", &message("answered"))["result"].clone();
    assert_eq!(answered["sequence"], "1");
    close(p);
    // This one arrives too, but not even the client learns it.
    lose(dir, "seq", "drafts");
    let mut p = Pipe::start(dir);
    p.hello();
    assert_eq!(
        p.call("groups.send", &message("lost"))["error"],
        "storage_unavailable"
    );
    close(p);
    // Then the old limit is reached, with messages delivered to another Group.
    database(dir)
        .execute_batch(&format!(
            "DROP TRIGGER lost;
             {FULL} INSERT INTO drafts(scope,client_id,channel,record,seq)
             SELECT {other},'old-'||n,channel,record,n FROM s,drafts WHERE client_id='answered'",
            other = quoted(&other)
        ))
        .unwrap();
    let mut p = Pipe::start(dir);
    p.hello();
    for n in 1..=later() {
        let send = json!({"groupId":other,"channelId":hex::encode(busy),
            "clientMessageId":format!("other-{n}"),"text":"hello","mentions":[]});
        let sent = p.call("groups.send", &send);
        assert_eq!(sent["result"]["sequence"], n.to_string(), "{sent}");
    }
    p.0.kill().unwrap();
    p.0.wait().unwrap();

    let mut p = Pipe::start(dir);
    p.hello();
    assert_eq!(
        p.call("groups.send", &message("answered"))["result"],
        answered
    );
    let found = p.call("groups.send", &message("lost"))["result"].clone();
    assert_eq!(found["sequence"], "2");
    let mut p = reopen(p, dir);
    assert_eq!(
        p.call("groups.send", &message("answered"))["result"],
        answered
    );
    assert_eq!(p.call("groups.send", &message("lost"))["result"], found);
    let mut changed = message("answered");
    changed["text"] = json!("other");
    assert_eq!(p.call("groups.send", &changed)["error"], "id_conflict");
    close(p);
    let owner = key(3);
    let mut observer = e.open(&owner, group).await.unwrap();
    let page = observer.history(general, None).await.unwrap();
    assert_eq!((page.head, page.rows.len()), (2, 2), "each is there once");
    assert_eq!(
        count(dir, "SELECT count(*) FROM drafts"),
        2 + 4096 + later() as i64
    );
    drop(observer);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_edit_runs_once_however_many_were_made_before_its_retry() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_root, e, stop, task, groups) = two_groups(dir).await;
    let [(atlas, group, general), (other, _, busy)] = groups;
    let owner = key(3);
    let mut observer = e.open(&owner, group).await.unwrap();
    let me = hex::encode(observer.member());
    let start = observer.group_info().await.unwrap().revision;
    drop(observer);
    let mut p = Pipe::start(dir);
    p.hello();
    // Making a channel, renaming it twice, and muting and unmuting another:
    // a repeat of the first rename or of the mute would undo what came after.
    let mut create = json!({"groupId":atlas,"opId":"create","expectedRevision":start.to_string(),
        "name":"Plans","memberIds":[me],"botIds":[]});
    let created = p.call("groups.channels.create", &create)["result"].clone();
    let channel = created["channelId"].clone();
    assert!(channel.is_string());
    let mut edits = vec![("groups.channels.create", create.clone(), created)];
    create["channelId"] = channel.clone();
    for (n, name) in ["Roadmap", "Launch"].iter().enumerate() {
        let mut rename = create.clone();
        rename["opId"] = json!(format!("rename-{n}"));
        rename["name"] = json!(name);
        rename["expectedRevision"] = json!((start + 1 + n as u64).to_string());
        let renamed = p.call("groups.channels.update", &rename)["result"].clone();
        edits.push(("groups.channels.update", rename, renamed));
    }
    let mute = |group: &Value, channel: [u8; 16], op: String, muted: bool| {
        json!({"groupId":group,"opId":op,
        "channelId":hex::encode(channel),"muted":muted})
    };
    for muted in [true, false] {
        let input = mute(&atlas, general, format!("mute-{muted}"), muted);
        let done = p.call("groups.channels.mute", &input)["result"].clone();
        edits.push(("groups.channels.mute", input, done));
    }
    for (op, input, result) in &edits {
        assert!(result.is_object(), "{op} {input}: {result}");
    }
    close(p);
    // Then the old limit is reached, with edits of another Group.
    database(dir)
        .execute_batch(&format!(
            "{FULL} INSERT INTO commands(scope,op_id,request,record,expected,settled)
             SELECT {other},'old-'||n,request,record,expected,settled FROM s,commands
             WHERE op_id='create'",
            other = quoted(&other)
        ))
        .unwrap();
    let mut p = Pipe::start(dir);
    p.hello();
    for n in 1..=later() {
        let input = mute(&other, busy, format!("other-{n}"), n % 2 == 1);
        let done = p.call("groups.channels.mute", &input);
        assert!(done["result"].is_object(), "{done}");
    }
    p.0.kill().unwrap();
    p.0.wait().unwrap();

    let mut p = Pipe::start(dir);
    p.hello();
    for _ in 0..2 {
        for (op, input, result) in &edits {
            assert_eq!(&p.call(op, input)["result"], result, "{op} {input}");
            let status = json!({"groupId":atlas,"opId":input["opId"]});
            let read = p.call("groups.commands.status", &status)["result"].clone();
            assert_eq!(&read["result"], result, "{op} {input}");
        }
        p = reopen(p, dir);
    }
    let info = |p: &mut Pipe, channel: Value| {
        p.call(
            "groups.channels.info",
            &json!({"groupId":atlas,"channelId":channel}),
        )["result"]
            .clone()
    };
    assert_eq!(info(&mut p, channel)["name"], "Launch");
    assert_eq!(info(&mut p, json!(hex::encode(general)))["muted"], false);
    close(p);
    let mut observer = e.open(&owner, group).await.unwrap();
    assert_eq!(
        observer.group_info().await.unwrap().revision,
        start + 3,
        "each ran once"
    );
    assert_eq!(
        count(dir, "SELECT count(*) FROM commands"),
        5 + 4096 + later() as i64
    );
    drop(observer);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_is_handed_over_once_with_4096_transfers_before_each_retry() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let owner_key = key(3);
    let g = store.create(&owner_key, [1; 16], "Atlas", "Mina").unwrap();
    let sam = store
        .session(g.group, &owner_key)
        .unwrap()
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Sam".into(),
                key: key(4).public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    let (e, stop, task) = serve(store).await;
    let (owner_dir, sam_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (od, sd) = (owner_dir.path(), sam_dir.path());
    let mut handles = vec![];
    for (dir, profile, n) in [(od, 11, 3), (sd, 12, 4)] {
        #[cfg(unix)]
        protect(dir, 0o700);
        provision(dir, &e, profile, &[(g.group, n)]);
        let mut p = Pipe::start(dir);
        p.hello();
        handles.push(p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone());
        close(p);
    }
    // Past the old limit, before the first step and again before each retry.
    let fill = |dir: &Path, tag: &str| {
        database(dir)
            .execute_batch(&format!(
                "{FULL} INSERT INTO transfers(scope,op_id,request,transfer_op,successor,expected,
                    expires,channel,offer_text,offer_draft,offer_seq)
                 SELECT 'x','{tag}'||n,'{{}}',zeroblob(16),zeroblob(16),1,1,zeroblob(16),'',x'00',1
                 FROM s;
                 {FULL} INSERT INTO transfer_accepts(scope,op_id,request,transfer_op,expected,
                    expires,channel,reply_text,reply_draft,reply_seq)
                 SELECT 'x','{tag}'||n,'{{}}',zeroblob(16),1,1,zeroblob(16),'',x'00',1 FROM s;
                 {FULL} INSERT INTO commands(scope,op_id,request,record,expected,settled)
                 SELECT 'x','{tag}'||n,'{{}}',x'00',1,1 FROM s;"
            ))
            .unwrap();
    };
    fill(od, "before-");
    fill(sd, "before-");

    let mut observer = e.open(&owner_key, g.group).await.unwrap();
    let revision = observer.group_info().await.unwrap().revision;
    let offer = json!({"groupId":handles[0],"opId":"give","expectedRevision":revision.to_string(),
        "successorMemberId":hex::encode(sam)});
    // Where the answer is noted here, that is lost once. Every step is then
    // repeated behind thousands of later ones, and after a reopen.
    let twice = |dir: &Path, noted: Option<(&str, &str)>, op: &str, input: &Value| {
        if let Some((column, table)) = noted {
            lose(dir, column, table);
            let mut p = Pipe::start(dir);
            p.hello();
            let lost = p.call(op, input);
            assert_eq!(lost["error"], "storage_unavailable", "{op}: {lost}");
            close(p);
            database(dir).execute_batch("DROP TRIGGER lost").unwrap();
        }
        let mut p = Pipe::start(dir);
        p.hello();
        let found = p.call(op, input)["result"].clone();
        close(p);
        fill(dir, op);
        let mut p = Pipe::start(dir);
        p.hello();
        assert_eq!(p.call(op, input)["result"], found);
        close(p);
        found
    };
    let offered = twice(
        od,
        Some(("offer_seq", "transfers")),
        "groups.transfer.offer",
        &offer,
    );
    assert_eq!(offered["state"], "offered");
    let accept = json!({"groupId":handles[1],"opId":"take","transferId":offered["transferId"],
        "expectedRevision":revision.to_string()});
    let accepted = twice(
        sd,
        Some(("reply_seq", "transfer_accepts")),
        "groups.transfer.accept",
        &accept,
    );
    assert_eq!(accepted["state"], "accepted");
    let status = json!({"groupId":handles[0],"opId":"give"});
    let done = twice(od, None, "groups.transfer.status", &status);
    assert_eq!(done["state"], "committed");

    let head = observer.history(g.general, None).await.unwrap().head;
    assert_eq!(head, 2, "one offer and one acceptance");
    assert_eq!(observer.group_info().await.unwrap().revision, revision + 1);
    drop(observer);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Opens and closes the profile. Whether that wrote the file anew, or anything to it at all.
fn open_writes(dir: &Path) -> bool {
    let before = fs::read(dir.join("client.sqlite")).unwrap();
    let mut p = Pipe::start(dir);
    p.hello();
    close(p);
    before != fs::read(dir.join("client.sqlite")).unwrap()
}

/// The database as a version before outlines used it: what it deletes stays in the file.
fn earlier(dir: &Path) -> rusqlite::Connection {
    let db = database(dir);
    db.execute_batch("PRAGMA secure_delete=OFF; PRAGMA journal_mode=DELETE;")
        .unwrap();
    db
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wiped_profile_is_not_written_again_by_an_open_or_by_what_this_version_keeps() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_e, stop, task, _group, ids, mut p, handle, bot, _) = bot_group(dir).await;
    answer_everyone(&mut p, &handle, &bot);
    close(p);
    assert!(!open_writes(dir));
    let channel = hex::encode(ids[0]);
    let mut p = Pipe::start(dir);
    p.hello();
    // Outlines of both lengths, a reply, and an edit.
    let mut asked = Value::Null;
    for (id, mentions) in [("plain", json!([])), ("mentioning", json!([bot]))] {
        let send = json!({"groupId":handle,"channelId":channel,"clientMessageId":id,
            "text":SENT,"mentions":mentions});
        let sent = p.call("groups.send", &send)["result"].clone();
        assert!(sent.is_object());
        asked = sent["messageId"].clone();
    }
    let reply = json!({"groupId":handle,"botId":bot,"opId":"r-1","channelId":channel,"text":REPLY,
        "replyTo":asked});
    assert!(p.call("groups.bots.reply", &reply)["result"].is_object());
    let mute = json!({"groupId":handle,"opId":"mute","channelId":channel,"muted":true});
    assert!(p.call("groups.channels.mute", &mute)["result"].is_object());
    close(p);
    assert!(!open_writes(dir));
    assert_eq!(
        count(dir, "SELECT count(*) FROM drafts WHERE length(record)<256"),
        0
    );

    // Rows deleted later, as when a Group is left, are no reason either.
    database(dir)
        .execute_batch(&format!(
            "PRAGMA secure_delete=ON;
             {FULL} INSERT INTO drafts(scope,client_id,channel,record,seq)
             SELECT 'x','old-'||n,channel,record,n FROM s,drafts WHERE client_id='plain';
             DELETE FROM drafts WHERE scope='x';"
        ))
        .unwrap();
    assert!(!open_writes(dir));
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn text_an_earlier_version_stores_after_a_wipe_is_wiped_however_it_left_it() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (e, stop, task, group, ids) = one_group(dir, 1).await;
    let owner = key(3);
    let draft = e
        .open(&owner, group)
        .await
        .unwrap()
        .prepare(ids[0], &SENT.repeat(300))
        .unwrap();
    let (whole, outline) = (draft.record(), draft.outline().encode());
    let mut p = Pipe::start(dir);
    p.hello();
    close(p);
    let reply = "INSERT INTO bot_replies(scope,bot,op_id,channel,digest,message,draft,text)
         VALUES('x',zeroblob(16),'r',zeroblob(16),zeroblob(32),zeroblob(16),";
    let new_draft =
        "INSERT INTO drafts(scope,client_id,channel,record) VALUES('x','d',zeroblob(16),";
    // Each way text gets into the file. Then its row says nothing of it any more.
    for (how, first, then) in [
        ("a new message", format!("{new_draft}?1)"), None),
        (
            "a changed message",
            format!("{new_draft}?2)"),
            Some("UPDATE drafts SET record=?1"),
        ),
        ("a new reply", format!("{reply}?1,NULL)"), None),
        (
            "a changed reply",
            format!("{reply}?2,NULL)"),
            Some("UPDATE bot_replies SET draft=?1"),
        ),
        (
            "the text of a reply",
            format!("{reply}?2,NULL)"),
            Some("UPDATE bot_replies SET text=CAST(?1 AS TEXT)"),
        ),
    ] {
        let db = earlier(dir);
        for sql in [Some(first.as_str()), then].into_iter().flatten() {
            let mut statement = db.prepare(sql).unwrap();
            for (n, value) in [&whole, &outline].into_iter().enumerate() {
                if sql.contains(&format!("?{}", n + 1)) {
                    statement.raw_bind_parameter(n + 1, value).unwrap();
                }
            }
            statement.raw_execute().unwrap();
        }
        db.execute_batch("DELETE FROM drafts; DELETE FROM bot_replies;")
            .unwrap();
        drop(db);
        assert_eq!(files_with(dir, SENT), ["client.sqlite"], "{how}");
        assert!(open_writes(dir), "{how}");
        assert_eq!(files_with(dir, SENT), Vec::<String>::new(), "{how}");
        assert!(!open_writes(dir), "{how}");
    }

    // It also counts when a trigger was gone meanwhile.
    let db = earlier(dir);
    db.execute_batch("DROP TRIGGER text_in_new_draft").unwrap();
    db.execute(&format!("{new_draft}?1)"), [&whole]).unwrap();
    db.execute("DELETE FROM drafts", []).unwrap();
    drop(db);
    assert_eq!(files_with(dir, SENT), ["client.sqlite"]);
    assert!(open_writes(dir));
    assert_eq!(files_with(dir, SENT), Vec::<String>::new());

    // The wipe is done, but this version stops before it can note that: the next open does all of it again.
    let db = earlier(dir);
    db.execute(&format!("{new_draft}?1)"), [&whole]).unwrap();
    db.execute_batch(
        "CREATE TRIGGER stopped BEFORE UPDATE ON wiped WHEN NEW.clean=1
         BEGIN SELECT RAISE(ABORT,'stopped'); END;",
    )
    .unwrap();
    drop(db);
    let mut p = Pipe::start(dir);
    assert_eq!(
        p.call("hello", &json!({"version":2}))["error"],
        "storage_unavailable"
    );
    close(p);
    assert_eq!(count(dir, "SELECT clean FROM wiped"), 0);
    let db = earlier(dir);
    db.execute_batch("DROP TRIGGER stopped").unwrap();
    db.execute("UPDATE drafts SET record=?", [&whole]).unwrap();
    drop(db);
    assert!(open_writes(dir));
    assert_eq!(files_with(dir, SENT), Vec::<String>::new());
    assert_eq!(count(dir, "SELECT count(*) FROM drafts"), 1);
    assert!(!open_writes(dir));
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// The mark is set back with the transaction that cleared it, so this rests on the file never having a free page: a
/// rolled-back transaction does not restore those.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_earlier_version_killed_while_it_stores_text_leaves_none() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_e, stop, task, _group, ids) = one_group(dir, 1).await;
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let send = json!({"groupId":handle,"channelId":hex::encode(ids[0]),"clientMessageId":"m",
        "text":"hello","mentions":[]});
    let sent = p.call("groups.send", &send)["result"].clone();
    close(p);
    for wiped in [true, false] {
        let db = earlier(dir);
        if !wiped {
            // The same without this version's setting: the open must see the free pages.
            db.execute_batch("PRAGMA auto_vacuum=NONE; VACUUM;")
                .unwrap();
        }
        db.execute_batch(&format!(
            "{FULL} INSERT INTO drafts(scope,client_id,channel,record,seq)
             SELECT 'x','old-'||n,channel,record,n FROM s,drafts WHERE client_id='m';
             DELETE FROM drafts WHERE scope='x';"
        ))
        .unwrap();
        drop(db);
        let db = earlier(dir);
        // Too small a cache for what follows, so it reaches the file before a commit.
        db.execute_batch("PRAGMA cache_size=5; BEGIN;").unwrap();
        for n in 0..60 {
            db.execute(
                "INSERT INTO drafts(scope,client_id,channel,record) VALUES('x',?,zeroblob(16),?)",
                rusqlite::params![format!("text-{n}"), SENT.repeat(300).as_bytes()],
            )
            .unwrap();
        }
        // The files as a kill right now leaves them.
        let killed = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        protect(killed.path(), 0o700);
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            fs::copy(&path, killed.path().join(path.file_name().unwrap())).unwrap();
        }
        drop(db);
        assert!(files_with(killed.path(), SENT).contains(&"client.sqlite".to_owned()));
        // Without the check for free pages, the second file would pass for a wiped one.
        let left = tempfile::tempdir().unwrap();
        for name in ["client.sqlite", "client.sqlite-journal"] {
            fs::copy(killed.path().join(name), left.path().join(name)).unwrap();
        }
        assert_eq!(count(left.path(), "SELECT clean FROM wiped"), 1);
        assert_eq!(files_with(left.path(), SENT).is_empty(), wiped);
        let mut p = Pipe::start(killed.path());
        p.hello();
        assert_eq!(p.call("groups.send", &send)["result"], sent);
        close(p);
        assert_eq!(files_with(killed.path(), SENT), Vec::<String>::new());
        assert_eq!(count(killed.path(), "SELECT count(*) FROM drafts"), 1);
    }
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// The same read, asking which of these sends are on the page.
fn asking(read: &Value, ids: Value) -> Value {
    let mut read = read.clone();
    read["clientMessageIds"] = ids;
    read
}

/// The sequence and name of every row of a page that names a send.
fn named(reply: &Value) -> Vec<(String, String)> {
    let rows = reply["result"]["messages"].as_array().expect("a page");
    let text = |v: &Value| v.as_str().unwrap().to_owned();
    rows.iter()
        .filter(|m| m.get("clientMessageId").is_some())
        .map(|m| (text(&m["sequence"]), text(&m["clientMessageId"])))
        .collect()
}

fn names(of: &[(&str, &str)]) -> Vec<(String, String)> {
    of.iter()
        .map(|(s, t)| (s.to_string(), t.to_string()))
        .collect()
}

/// Every draft and read position, as stored.
fn journal(dir: &Path) -> Vec<String> {
    database(dir)
        .prepare(
            "SELECT 'draft',scope,client_id,hex(channel),hex(record),seq FROM drafts
             UNION ALL SELECT 'position',scope,'',hex(channel),'',head FROM positions ORDER BY 1,2,3,4",
        )
        .unwrap()
        .query_map([], |r| {
            Ok(format!(
                "{} {} {} {} {} {:?}",
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<i64>>(5)?
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

/// The server commits a message, its answer never arrives, and the client is killed waiting for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_whose_answer_was_lost_is_named_once_and_only_on_its_own_device() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (e, stop, task, relay) = serve_lan_relayed(store, ip).await;
    // A second device of the same person.
    let request = e.add_device(&key(6), g.group, g.owner).await.unwrap();
    let owner_key = key(3);
    let mut observer = e.open(&owner_key, g.group).await.unwrap();
    let approve = Action::ApproveDevice {
        request: request.id,
        applicant: request.applicant,
    };
    observer.command([7; 16], approve).await.unwrap();
    let (phone, laptop) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (phone, laptop) = (phone.path(), laptop.path());
    #[cfg(unix)]
    for dir in [phone, laptop] {
        protect(dir, 0o700);
    }
    provision(phone, &e, 9, &[(g.group, 3)]);
    provision(laptop, &e, 8, &[(g.group, 6)]);
    let start = |dir: &Path| {
        let mut p = Pipe::start(dir);
        p.hello();
        let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
        (
            p,
            json!({"groupId":handle,"channelId":hex::encode(g.general)}),
        )
    };
    let sending = |read: &Value| {
        let mut send = read.clone();
        send["clientMessageId"] = json!("canary-local-id");
        send["text"] = json!("On my way");
        send["mentions"] = json!([]);
        send
    };
    let ids = json!(["canary-local-id"]);

    // The laptop says the same words under the same local ID first.
    let (mut other, theirs) = start(laptop);
    assert_eq!(
        other.call("groups.send", &sending(&theirs))["result"]["sequence"],
        "1"
    );
    let (mut p, mine) = start(phone);
    // First comes the answer to the channel check, then the one to the send.
    relay.hold(2, std::time::Duration::from_secs(600));
    relay.count_from_now();
    p.write("groups.send", &sending(&mine));
    relay.wait_for_hold().await;
    p.0.kill().unwrap();
    p.0.wait().unwrap();
    assert_eq!(
        observer.history(g.general, None).await.unwrap().head,
        2,
        "the server has it"
    );
    assert_eq!(
        count(phone, "SELECT count(*) FROM drafts WHERE seq IS NULL"),
        1
    );

    let (mut p, mine) = start(phone);
    // Only a later open has the shared read position.
    p.call("groups.open", &mine);
    let plain = p.call("groups.open", &mine);
    let rows = plain["result"]["messages"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["text"], rows[1]["text"]);
    assert_eq!(rows[0]["memberId"], rows[1]["memberId"]);
    assert!(!plain.to_string().contains("clientMessageId"));
    let asked = p.call("groups.open", &asking(&mine, ids.clone()));
    assert_eq!(named(&asked), names(&[("2", "canary-local-id")]));
    // Nothing else about the page changes.
    let mut stripped = asked["result"].clone();
    stripped["messages"][1]
        .as_object_mut()
        .unwrap()
        .remove("clientMessageId");
    assert_eq!(stripped, plain["result"]);
    let asked = other.call("groups.open", &asking(&theirs, ids.clone()));
    assert_eq!(named(&asked), names(&[("1", "canary-local-id")]));

    // The retry finds the same message, and it is still named once.
    let retried = p.call("groups.send", &sending(&mine))["result"].clone();
    assert_eq!(retried["sequence"], "2");
    assert_eq!(retried["messageId"], rows[1]["messageId"]);
    let asked = p.call("groups.open", &asking(&mine, ids));
    assert_eq!(named(&asked), names(&[("2", "canary-local-id")]));
    assert_eq!(observer.history(g.general, None).await.unwrap().head, 2);
    p.finish();
    other.finish();
    drop((observer, relay));
    // Read every file once the server has closed them: Windows refuses
    // reads of a file a running server holds locked.
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    // The server never learned the local ID.
    let mut looked = 0;
    let mut folders = vec![root.path().to_owned()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
                continue;
            }
            let bytes = fs::read(&path).unwrap();
            let id = b"canary-local-id";
            assert!(!bytes.windows(id.len()).any(|w| w == id), "{path:?}");
            looked += 1;
        }
    }
    assert!(looked > 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn asking_about_sends_reads_a_page_as_before_and_changes_nothing() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_root, _, stop, task, groups) = two_groups(dir).await;
    let [(atlas, _, general), (other, _, busy)] = groups;
    let read = json!({"groupId":atlas,"channelId":hex::encode(general)});
    let send = |to: &Value, id: &str| {
        let mut send = to.clone();
        send["clientMessageId"] = json!(id);
        send["text"] = json!("same words");
        send["mentions"] = json!([]);
        send
    };
    let mut p = Pipe::start(dir);
    p.hello();
    for n in 1..=14 {
        let sent = p.call("groups.send", &send(&read, &format!("m-{n}")));
        assert_eq!(sent["result"]["sequence"], n.to_string(), "{sent}");
    }
    let elsewhere = json!({"groupId":other,"channelId":hex::encode(busy)});
    p.call("groups.send", &send(&elsewhere, "only-other"));
    // An older page, as `groups.history` reads it: unread stays.
    let mut older = read.clone();
    older["before"] = json!("3");
    let mut p = reopen(p, dir);
    let ids = json!(["m-14", "never-sent", "only-other", "m-1"]);
    let asked = p.call("groups.history", &asking(&older, ids.clone()));
    assert_eq!(named(&asked), names(&[("1", "m-1")]));
    let mut newest = read.clone();
    newest["before"] = json!("15");
    let asked = p.call("groups.history", &asking(&newest, ids.clone()));
    assert_eq!(named(&asked), names(&[("14", "m-14")]));
    // Own sends are never unread. Nothing was marked as read: no shared
    // position, and the journal below holds the sends and no position.
    let info = p.call("groups.channels.info", &read)["result"].clone();
    assert_eq!(info["unread"], 0);
    assert!(info["maxRead"].as_str().is_none_or(|m| m == "0"), "{info}");
    close(p);
    let before = journal(dir);
    assert_eq!(before.len(), 15);
    assert!(before.iter().all(|row| row.starts_with("draft ")));

    let mut p = Pipe::start(dir);
    p.hello();
    // A request that is refused reads nothing and marks nothing as read.
    let many = |n: usize| -> Value { (0..n).map(|n| format!("x-{n}")).collect() };
    for bad in [
        many(65),
        json!(null),
        json!("m-1"),
        json!([1]),
        json!([""]),
        json!(["m-1", "m-1"]),
        json!(["a b"]),
        json!(["m-1\u{0}"]),
        json!(["a".repeat(129)]),
    ] {
        for (op, read) in [("groups.open", &read), ("groups.history", &older)] {
            let reply = p.call(op, &asking(read, bad.clone()));
            assert_eq!(reply["error"], "invalid_request", "{op} {bad}");
        }
    }
    close(p);
    assert_eq!(journal(dir), before);

    let mut p = Pipe::start(dir);
    p.hello();
    let mut most = many(63);
    most.as_array_mut().unwrap().push(json!("m-13"));
    let asked = p.call("groups.open", &asking(&read, most));
    assert_eq!(named(&asked), names(&[("13", "m-13")]));
    assert_eq!(p.call("groups.channels.info", &read)["result"]["unread"], 0);
    let plain = p.call("groups.open", &read)["result"].clone();
    assert_eq!(plain["messages"].as_array().unwrap().len(), 12);
    assert_eq!(
        p.call("groups.open", &asking(&read, json!([])))["result"],
        plain
    );
    let mut tail = read.clone();
    tail["after"] = json!("13");
    let asked = p.call("groups.open", &asking(&tail, json!(["m-13", "m-14"])));
    assert_eq!(asked["result"]["messages"].as_array().unwrap().len(), 1);
    assert_eq!(named(&asked), names(&[("14", "m-14")]));
    // Another Group's send is found in that Group only.
    let asked = p.call("groups.open", &asking(&elsewhere, ids.clone()));
    assert_eq!(named(&asked), names(&[("1", "only-other")]));
    close(p);
    let drafts = |rows: Vec<String>| -> Vec<String> {
        rows.into_iter()
            .filter(|r| r.starts_with("draft"))
            .collect()
    };
    assert_eq!(drafts(journal(dir)), drafts(before));
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_read_names_no_send() {
    let root = tempfile::tempdir().unwrap();
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let owner = store.session(g.group, &key(3)).unwrap();
    let admit = Command::Admit {
        display: "Jo".into(),
        key: key(4).public_key(),
        admin: false,
    };
    let guest = owner.apply([3; 16], 1, admit).unwrap().id;
    let team = |members| Selection {
        name: "Team".into(),
        members,
        bots: vec![],
    };
    let shared = Command::Create(team(vec![g.owner, guest]));
    let shared = owner.apply([4; 16], 2, shared).unwrap().id;
    let (e, stop, task) = serve(store).await;
    provision(dir, &e, 9, &[(g.group, 4)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let read = json!({"groupId":handle,"channelId":hex::encode(shared)});
    let mut send = read.clone();
    send["clientMessageId"] = json!("m-1");
    send["text"] = json!("hello");
    send["mentions"] = json!([]);
    assert_eq!(p.call("groups.send", &send)["result"]["sequence"], "1");
    let read = asking(&read, json!(["m-1"]));
    let mut older = read.clone();
    older["before"] = json!("2");
    assert_eq!(named(&p.call("groups.open", &read)), names(&[("1", "m-1")]));
    let owner_key = key(3);
    let mut observer = e.open(&owner_key, g.group).await.unwrap();
    let removal = Action::UpdateChannel(shared, team(vec![g.owner]));
    observer.command([9; 16], removal).await.unwrap();
    for (op, input) in [("groups.open", &read), ("groups.history", &older)] {
        let reply = p.call(op, input);
        assert_eq!(reply["error"], "access_denied");
        assert!(!reply.to_string().contains("m-1"));
    }
    drop(observer);
    p.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A record as an app keeps it, for a message its own device may never have sent.
struct Forged {
    server: spaces_core::PublicKey,
    message: spaces_core::wire::Message,
    secret: [u8; 32],
    mentions: Vec<[u8; 16]>,
    bot: Option<[u8; 16]>,
}

impl Forged {
    fn outline(&self) -> Vec<u8> {
        use spaces_core::wire::{self, Meta};
        let signer = spaces_store::SoftwareKey::from_secret_bytes(&self.secret).unwrap();
        let signed = self.message.signed(&signer).unwrap();
        let mut fields = vec![(1, wire::key(self.server)), (2, wire::bytes(&signed))];
        if self.bot.is_some() || !self.mentions.is_empty() {
            let meta = Meta::for_message(&signed, self.mentions.clone(), self.bot).unwrap();
            fields.push((3, wire::bytes(&meta.signed_with(&signer).unwrap())));
        }
        spaces_client::Outline::of_record(&wire::pack(fields))
            .unwrap()
            .encode()
    }
}

/// Every record here points at a message that is on the page. Only the one that agrees in full names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_disagrees_with_the_message_names_nothing() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (e, stop, task, group, ids, mut p, handle, bot, _) = bot_group(dir).await;
    let bot: [u8; 16] = hex::decode(bot.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let general = ids[0];
    let read = json!({"groupId":handle,"channelId":hex::encode(general)});
    // Sequence 1 is this device's own, 2 its bot's, 3 another device's of the same member.
    let mut send = read.clone();
    send["clientMessageId"] = json!("real");
    send["text"] = json!("Helper, are you there?");
    send["mentions"] = json!([hex::encode(bot)]);
    answer_everyone(&mut p, &handle, &json!(hex::encode(bot)));
    let asked = p.call("groups.send", &send)["result"].clone();
    assert_eq!(asked["sequence"], "1");
    let reply = json!({"groupId":handle,"botId":hex::encode(bot),"opId":"r-1",
        "channelId":hex::encode(general),"text":"Yes","replyTo":asked["messageId"]});
    assert_eq!(
        p.call("groups.bots.reply", &reply)["result"]["sequence"],
        "2"
    );
    let (mine, other) = (key(3), key(6));
    let mut mine = e.open(&mine, group).await.unwrap();
    let member = mine.member();
    let request = e.add_device(&key(6), group, member).await.unwrap();
    let approve = Action::ApproveDevice {
        request: request.id,
        applicant: request.applicant,
    };
    mine.command([7; 16], approve).await.unwrap();
    let mut other = e.open(&other, group).await.unwrap();
    let theirs = other.prepare(general, "Helper, are you there?").unwrap();
    let sent = other.transmit(&theirs).await.unwrap();
    assert_eq!(sent.acknowledge().await.unwrap().seq, 3);
    let rows = mine.history(general, None).await.unwrap().rows;
    let forged = |seq: u64, secret: [u8; 32]| {
        let row = rows.iter().find(|r| r.seq == seq).unwrap();
        let m = &row.message;
        Forged {
            server: e.server,
            message: spaces_core::wire::Message {
                group: m.group,
                channel: m.channel,
                id: m.id,
                member: m.member,
                author: m.author,
                created: m.created,
                text: m.text.clone(),
            },
            secret,
            mentions: row.meta.as_ref().map_or(vec![], |m| m.mentions.clone()),
            bot: row.meta.as_ref().and_then(|m| m.bot),
        }
    };
    close(p);
    let own: Vec<u8> = database(dir)
        .query_row("SELECT record FROM drafts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        forged(1, [3; 32]).outline(),
        own,
        "the forger writes true records"
    );

    type Change = fn(&mut Forged);
    let changes: [(&str, Change); 9] = [
        ("id", |f| f.message.id[0] ^= 1),
        ("group", |f| f.message.group[0] ^= 1),
        ("channel", |f| f.message.channel[0] ^= 1),
        ("member", |f| f.message.member[0] ^= 1),
        ("created", |f| f.message.created -= 1),
        ("server", |f| f.server = key(9).public_key()),
        ("mentions", |f| f.mentions.clear()),
        ("bot", |f| f.bot = Some([4; 16])),
        ("author", |f| {
            f.secret = [6; 32];
            f.message.author = key(6).public_key();
        }),
    ];
    let mut records: Vec<(&str, Vec<u8>)> = changes
        .iter()
        .map(|(name, change)| {
            let mut f = forged(1, [3; 32]);
            change(&mut f);
            (*name, f.outline())
        })
        .collect();
    // True records of messages that this device did not send as its person.
    records.push(("other-device", forged(3, [6; 32]).outline()));
    // This profile holds the bot's key too, and still a bot is not its person.
    let secret: Vec<u8> = database(dir)
        .query_row("SELECT secret FROM bot_keys", [], |r| r.get(0))
        .unwrap();
    let reply = forged(2, secret.try_into().unwrap());
    assert_eq!(reply.bot, Some(bot));
    records.push(("bot-reply", reply.outline()));
    let mut damaged = own.clone();
    *damaged.last_mut().unwrap() ^= 1;
    records.push(("damaged", damaged));
    let put = |name: &str, channel: [u8; 16], record: &[u8], seq: Option<i64>| {
        database(dir)
            .execute(
                "INSERT INTO drafts(scope,client_id,channel,record,seq) VALUES(?,?,?,?,?)",
                rusqlite::params![handle.as_str().unwrap(), name, channel, record, seq],
            )
            .unwrap();
    };
    for (name, record) in &records {
        put(name, general, record, None);
    }
    put("elsewhere", [9; 16], &own, None);
    put("other-sequence", general, &own, Some(2));
    put("twin", general, &own, None);
    // The same ID under another handle, as after leaving and joining again with a new key.
    database(dir)
        .execute(
            "INSERT INTO drafts(scope,client_id,channel,record,seq) VALUES('left','again',?,?,NULL)",
            rusqlite::params![general, forged(3, [6; 32]).outline()],
        )
        .unwrap();
    put("again", general, &own, None);
    let mut p = Pipe::start(dir);
    p.hello();
    let mut ask = |ids: &[&str]| named(&p.call("groups.open", &asking(&read, json!(ids))));
    assert_eq!(ask(&["real"]), names(&[("1", "real")]));
    for (name, _) in &records {
        assert_eq!(ask(&[name]), names(&[]), "{name}");
        assert_eq!(ask(&["real", name]), names(&[("1", "real")]), "{name}");
    }
    assert_eq!(ask(&["again"]), names(&[("1", "again")]));
    assert_eq!(ask(&["elsewhere"]), names(&[]));
    assert_eq!(ask(&["other-sequence"]), names(&[]));
    // Two records of one message contradict each other, whichever is asked first.
    assert_eq!(ask(&["twin"]), names(&[("1", "twin")]));
    for other in ["twin", "other-sequence"] {
        assert_eq!(ask(&["real", other]), names(&[]), "{other}");
        assert_eq!(ask(&[other, "real"]), names(&[]), "{other}");
    }
    close(p);
    drop((mine, other));
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Names count towards the frame like everything else on a page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_that_no_longer_fits_leaves_out_the_oldest_message() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_, stop, task, _, ids) = one_group(dir, 1).await;
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let read = json!({"groupId":handle,"channelId":hex::encode(ids[0])});
    let token = |n: usize| format!("{n}{}", "-".repeat(127));
    let send = |n: usize, text: &str| {
        let mut send = read.clone();
        send["clientMessageId"] = json!(token(n));
        send["text"] = json!(text);
        send["mentions"] = json!([]);
        send
    };
    let limit = spaces_core::wire::MESSAGE;
    // A newline takes two bytes in JSON.
    let large = format!("a{}", "\n".repeat(limit - 1));
    for n in 1..=7 {
        assert!(p
            .call("groups.send", &send(n, &large))
            .get("result")
            .is_some());
    }
    let page = p.call("groups.open", &read)["result"].clone();
    assert_eq!(page["messages"].as_array().unwrap().len(), 7);
    let bytes = |v: &Value| serde_json::to_vec(v).unwrap().len();
    // An eighth message that fills the frame but for the read position, which a later open adds.
    let used = 1 + bytes(&json!({"re":u32::MAX,"result":page}));
    let around = bytes(&page["messages"][0]) - bytes(&page["messages"][0]["text"]) + 2;
    let left = mousse_spaces_client::FRAME - used - 1 - around - 20;
    let newlines = left / 2 - 100;
    let last = format!(
        "{}{}",
        "a".repeat(left - 2 * newlines),
        "\n".repeat(newlines)
    );
    assert!(last.len() <= limit);
    let sent = p.call("groups.send", &send(8, &last));
    assert_eq!(sent["result"]["sequence"], "8", "{sent}");

    let asked = json!([token(8), token(1)]);
    let mut all = read.clone();
    all["after"] = json!("0");
    assert_eq!(
        p.call("groups.open", &asking(&all, asked.clone()))["error"],
        "limit"
    );
    // Own sends are never unread. The refused page marked nothing: this
    // profile's own position is still 7.
    assert_eq!(p.call("groups.channels.info", &read)["result"]["unread"], 0);
    let (q, head) = local_head(p, dir, &read);
    p = q;
    assert_eq!(head, 7);
    let mut newest = read.clone();
    newest["before"] = json!("9");
    for (op, read) in [("groups.history", &newest), ("groups.open", &read)] {
        let whole = p.call(op, read);
        let whole = whole["result"]["messages"].as_array().unwrap();
        assert_eq!(whole.len(), 8, "{op}");
        let page = p.call(op, &asking(read, asked.clone()));
        let rows = page["result"]["messages"].as_array().unwrap();
        assert_eq!((rows.len(), &rows[0]["sequence"]), (7, &json!("2")), "{op}");
        assert_eq!(named(&page), names(&[("8", &token(8))]), "{op}");
    }
    assert_eq!(
        p.call("groups.open", &all)["result"]["messages"]
            .as_array()
            .unwrap()
            .len(),
        8
    );
    // The one left out is on the next older page, with its name.
    let mut older = read.clone();
    older["before"] = json!("2");
    let page = p.call("groups.history", &asking(&older, asked));
    assert_eq!(named(&page), names(&[("1", &token(1))]));
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Fill a channel so that the last eight messages leave exactly `room` bytes
/// of a frame, without a read position or any name. The last one is unread.
fn fill(p: &mut Pipe, read: &Value, room: usize) {
    let send = |p: &mut Pipe, n: usize, text: &str| {
        let mut send = read.clone();
        send["clientMessageId"] = json!(long_id(read, n));
        send["text"] = json!(text);
        send["mentions"] = json!([]);
        let sent = p.call("groups.send", &send);
        assert!(sent.get("result").is_some(), "{sent}");
        sent["result"]["sequence"].clone()
    };
    let limit = spaces_core::wire::MESSAGE;
    // A newline takes two bytes in JSON.
    let large = format!("a{}", "\n".repeat(limit - 1));
    for n in 1..=7 {
        send(p, n, &large);
    }
    let mut page = p.call("groups.open", read)["result"].clone();
    page.as_object_mut().unwrap().remove("maxRead");
    let rows = page["messages"].as_array_mut().unwrap();
    rows.drain(..rows.len() - 7);
    let bytes = |v: &Value| serde_json::to_vec(v).unwrap().len();
    let used = 1 + bytes(&json!({"re":u32::MAX,"result":page}));
    let around = bytes(&page["messages"][6]) - bytes(&page["messages"][6]["text"]) + 2;
    let left = mousse_spaces_client::FRAME - used - 1 - around - room;
    let newlines = left / 2 - 100;
    let last = "a".repeat(left - 2 * newlines) + &"\n".repeat(newlines);
    assert!(last.len() <= limit);
    let head: usize = page["head"].as_str().unwrap().parse().unwrap();
    assert_eq!(send(p, 8, &last), (head + 1).to_string());
}

/// This profile's own read position in `read`'s channel, from its file: the
/// child is closed for the read and started again.
fn local_head(p: Pipe, dir: &Path, read: &Value) -> (Pipe, i64) {
    close(p);
    let channel = read["channelId"].as_str().unwrap();
    let sql = format!("SELECT coalesce(max(head),0) FROM positions WHERE channel=x'{channel}'");
    let head = count(dir, &sql);
    let mut p = Pipe::start(dir);
    p.hello();
    (p, head)
}

/// The longest client message ID, of the n-th message of this channel.
fn long_id(read: &Value, n: usize) -> String {
    let channel = read["channelId"].as_str().unwrap();
    format!("{n}-{channel:-<126}")
}

/// What a name and a one-digit read position add to a page.
const NAME: usize = r#","clientMessageId":"""#.len() + 128;
const POSITION: usize = r#","maxRead":"8""#.len();

/// A page that does not fit is refused before anything is marked as read, here or on the server. One byte more and it
/// is whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_is_marked_as_read_only_when_it_fits_with_its_read_position() {
    let (profile, fresh) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let dir = profile.path();
    #[cfg(unix)]
    for dir in [dir, fresh.path()] {
        protect(dir, 0o700);
    }
    let rooms = [
        // Fits until the position is added.
        (true, NAME),
        (true, NAME + POSITION - 1),
        (true, NAME + POSITION),
        (false, POSITION - 1),
        (false, POSITION),
        (false, 0),
    ];
    let (e, stop, task, group, ids) = one_group(dir, rooms.len()).await;
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let rows = |reply: &Value| -> Vec<u64> {
        let rows = reply["result"]["messages"].as_array().expect("a page");
        rows.iter()
            .map(|m| m["sequence"].as_str().unwrap().parse().unwrap())
            .collect()
    };
    for ((name, room), id) in rooms.into_iter().zip(&ids) {
        let read = json!({"groupId":handle,"channelId":hex::encode(id)});
        fill(&mut p, &read, room);
        // Both positions: this profile's own, read from its file, and the
        // shared one as the server has it. Own sends are never unread.
        let position = |p: Pipe| {
            let (mut p, local) = local_head(p, dir, &read);
            let info = p.call("groups.channels.info", &read)["result"].clone();
            assert_eq!(info["unread"], 0);
            (p, (local, info["maxRead"].as_str().map(str::to_owned)))
        };
        let (q, before) = position(p);
        p = q;
        assert_eq!(before.0, 7);
        let open = if name {
            asking(&read, json!([long_id(&read, 8)]))
        } else {
            read.clone()
        };
        let mut all = open.clone();
        all["after"] = json!("0");
        let fits = room >= POSITION + if name { NAME } else { 0 };
        let whole = p.call("groups.open", &all);
        if fits {
            assert_eq!(rows(&whole), (1..=8).collect::<Vec<_>>(), "{name} {room}");
            assert_eq!(whole["result"]["maxRead"], "8");
        } else {
            let (q, after) = position(p);
            p = q;
            assert_eq!(after, before, "{name} {room}: {}", whole["error"]);
            assert_eq!(whole["error"], "limit", "{name} {room}");
        }
        // Without `after` the oldest message gives way.
        let latest = p.call("groups.open", &open);
        let first = if fits { 1 } else { 2 };
        assert_eq!(rows(&latest), (first..=8).collect::<Vec<_>>());
        assert_eq!(latest["result"]["maxRead"], "8");
        let (q, after) = position(p);
        p = q;
        assert_eq!(after, (8, Some("8".into())));
        let named_rows = if name {
            vec![("8".into(), long_id(&read, 8))]
        } else {
            vec![]
        };
        assert_eq!(named(&latest), named_rows);
        // An older page has no read position to make room for.
        let mut older = read.clone();
        older["before"] = json!("9");
        assert_eq!(rows(&p.call("groups.history", &older)).len(), 8);
    }
    close(p);
    // The first open of a profile has none either: it fits to the last byte.
    provision(fresh.path(), &e, 8, &[(group, 3)]);
    let mut p = Pipe::start(fresh.path());
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let read = json!({"groupId":handle,"channelId":hex::encode(ids.last().unwrap()),"after":"0"});
    let first = p.call("groups.open", &read);
    assert_eq!(rows(&first).len(), 8);
    assert!(first["result"].get("maxRead").is_none());
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Another device reads on while a full page is on its way. The position that comes back has a digit more than the
/// page has room for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_position_that_grew_too_long_never_costs_the_page() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (e, stop, task, relay) = serve_lan_relayed(store, ip).await;
    let owner = key(3);
    let mut other = e.open(&owner, g.group).await.unwrap();
    let post = async |other: &mut spaces_client::Client<'_>| {
        let draft = other.prepare(g.general, "hello").unwrap();
        let sent = other.transmit(&draft).await.unwrap();
        sent.acknowledge().await.unwrap().seq
    };
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    provision(dir, &e, 9, &[(g.group, 3)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let read = json!({"groupId":handle,"channelId":hex::encode(g.general)});
    assert_eq!(post(&mut other).await, 1);
    fill(&mut p, &read, POSITION);
    let mut tail = read.clone();
    tail["after"] = json!("1");
    // The page is the first answer. It has 9 messages when it leaves the server.
    let wait = std::time::Duration::from_secs(2);
    relay.hold(1, wait);
    relay.count_from_now();
    p.write("groups.open", &tail);
    relay.wait_for_hold().await;
    assert_eq!(post(&mut other).await, 10);
    assert_eq!(other.advance_read(g.general, 10).await.unwrap(), Some(10));
    assert!(now_ms() < relay.held() + 1900, "too late to prove anything");
    let page = p.next_frame();
    assert_eq!(page["result"]["head"], "9", "{}", page["error"]);
    assert_eq!(page["result"]["messages"].as_array().unwrap().len(), 8);
    assert!(page["result"].get("maxRead").is_none());
    close(p);
    drop((other, relay));
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A send as an app keeps it, to repeat it unchanged.
fn recoverable(read: &Value, n: u8) -> Value {
    let mut send = read.clone();
    send["clientMessageId"] = json!(hex::encode([n; 16]));
    send["createdAt"] = json!(now_ms() - 5_000);
    send["text"] = json!("On my way");
    send["mentions"] = json!([]);
    send
}

/// Put back what `client.sqlite` was, or leave none. The client must be closed.
fn restore(dir: &Path, saved: Option<&[u8]>) {
    let path = dir.join("client.sqlite");
    match saved {
        Some(bytes) => fs::write(path, bytes).unwrap(),
        None => fs::remove_file(path).unwrap(),
    }
}

/// The server has the message, and the profile has lost every trace of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_send_gets_its_first_receipt_from_an_older_and_from_a_new_store() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (e, stop, task, group, ids) = one_group(dir, 2).await;
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    close(p);
    let owner = key(3);
    for (n, (id, older)) in ids.iter().zip([true, false]).enumerate() {
        let saved = fs::read(dir.join("client.sqlite")).unwrap();
        let read = json!({"groupId":handle,"channelId":hex::encode(id)});
        let send = recoverable(&read, n as u8 + 1);
        let mut p = Pipe::start(dir);
        p.hello();
        let first = p.call("groups.send", &send)["result"].clone();
        assert_eq!(first["sequence"], "1");
        close(p);
        restore(dir, older.then_some(&saved));
        let mut p = Pipe::start(dir);
        p.hello();
        let mut page = asking(&read, json!([send["clientMessageId"]]));
        page["before"] = json!("9");
        let before = p.call("groups.history", &page);
        assert_eq!(before["result"]["messages"].as_array().unwrap().len(), 1);
        assert_eq!(named(&before), names(&[]), "nothing is left of the send");

        assert_eq!(p.call("groups.send", &send)["result"], first);
        assert_eq!(p.call("groups.send", &send)["result"], first);
        let token = send["clientMessageId"].as_str().unwrap();
        assert_eq!(
            named(&p.call("groups.history", &page)),
            names(&[("1", token)])
        );
        let next = p.call("groups.send", &recoverable(&read, n as u8 + 101));
        assert_eq!(next["result"]["sequence"], "2");
        close(p);
        let mut observer = e.open(&owner, group).await.unwrap();
        let there = observer.history(*id, None).await.unwrap();
        assert_eq!((there.head, there.rows.len()), (2, 2));
        assert_eq!(first["messageId"], hex::encode(there.rows[1].message.id));
        assert_eq!(send["createdAt"], there.rows[1].message.created);
    }
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Another message under the ID of one that arrived is never sent, confirmed or kept in its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_send_is_refused_and_leaves_the_original_repeatable() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (e, stop, task, group, ids, p, handle, bot, _) = bot_group(dir).await;
    close(p);
    let owner = key(3);
    let mut observer = e.open(&owner, group).await.unwrap();
    let me = observer.member();
    let side = Selection {
        name: "Side".into(),
        members: vec![me],
        bots: vec![],
    };
    let side = observer
        .command([9; 16], Action::CreateChannel(side))
        .await
        .unwrap()
        .unwrap();
    let saved = fs::read(dir.join("client.sqlite")).unwrap();
    let read = json!({"groupId":handle,"channelId":hex::encode(ids[0])});
    let send = recoverable(&read, 1);
    let mut p = Pipe::start(dir);
    p.hello();
    let first = p.call("groups.send", &send)["result"].clone();
    assert_eq!(first["sequence"], "1");
    close(p);
    let kept = fs::read(dir.join("client.sqlite")).unwrap();
    let time = send["createdAt"].as_u64().unwrap();
    for (field, value, lost) in [
        ("text", json!("Not coming"), "id_conflict"),
        ("createdAt", json!(time + 1), "id_conflict"),
        ("mentions", json!([bot]), "id_conflict"),
        ("channelId", json!(hex::encode(side)), "access_denied"),
    ] {
        let mut changed = send.clone();
        changed[field] = value;
        for (store, error) in [(&kept, "id_conflict"), (&saved, lost)] {
            restore(dir, Some(store));
            let mut p = Pipe::start(dir);
            p.hello();
            for _ in 0..2 {
                let reply = p.call("groups.send", &changed);
                assert_eq!(reply["error"], error, "{field}: {reply}");
            }
            let mut p = reopen(p, dir);
            assert_eq!(p.call("groups.send", &send)["result"], first, "{field}");
            close(p);
        }
    }
    for (channel, head) in [(ids[0], 1), (side, 0)] {
        assert_eq!(observer.history(channel, None).await.unwrap().head, head);
    }
    drop(observer);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recoverable_send_is_asked_for_exactly_and_older_callers_keep_theirs() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (e, stop, task, group, ids) = one_group(dir, 1).await;
    let mut p = Pipe::start(dir);
    p.call("hello", &json!({"version":1}));
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let read = json!({"groupId":handle,"channelId":hex::encode(ids[0])});
    let send = recoverable(&read, 1);
    assert_eq!(p.call("groups.send", &send)["error"], "invalid_request");
    let mut p = reopen(p, dir);
    let with = |field: &str, value: Value| {
        let mut send = send.clone();
        send[field] = value;
        send
    };
    for bad in [
        json!(null),
        json!(0),
        json!(-1),
        json!(1.5),
        json!(1e12),
        json!("1800000000000"),
        json!(true),
        json!(1u64 << 53),
        json!(u64::MAX),
    ] {
        let reply = p.call("groups.send", &with("createdAt", bad.clone()));
        assert_eq!(reply["error"], "invalid_request", "{bad}");
    }
    for bad in ["m-1", &"A".repeat(32), &"a".repeat(31), &"a".repeat(64)] {
        let reply = p.call("groups.send", &with("clientMessageId", json!(bad)));
        assert_eq!(reply["error"], "invalid_request", "{bad}");
    }
    close(p);
    assert_eq!(count(dir, "SELECT count(*) FROM drafts"), 0);

    // First tried by a caller without the field, whose answer was lost.
    let mut old = recoverable(&read, 2);
    let time = old.as_object_mut().unwrap().remove("createdAt").unwrap();
    lose(dir, "seq", "drafts");
    let mut p = Pipe::start(dir);
    p.hello();
    assert_eq!(p.call("groups.send", &old)["error"], "storage_unavailable");
    close(p);
    database(dir).execute_batch("DROP TRIGGER lost").unwrap();
    let mut p = Pipe::start(dir);
    p.hello();
    let first = p.call("groups.send", &old)["result"].clone();
    assert_eq!(first["sequence"], "1");
    let mut newer = old.clone();
    newer["createdAt"] = time;
    assert_eq!(p.call("groups.send", &newer)["result"], first);
    // And the other way round.
    let second = p.call("groups.send", &send)["result"].clone();
    assert_eq!(second["sequence"], "2");
    let mut without = send.clone();
    without.as_object_mut().unwrap().remove("createdAt");
    assert_eq!(p.call("groups.send", &without)["result"], second);
    close(p);
    // An ID belongs to one profile's Group. The same one elsewhere is another message.
    let elsewhere = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(elsewhere.path(), 0o700);
    provision(elsewhere.path(), &e, 8, &[(group, 3)]);
    let mut p = Pipe::start(elsewhere.path());
    p.hello();
    let mut third = send.clone();
    third["groupId"] = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    assert_eq!(p.call("groups.send", &third)["result"]["sequence"], "3");
    close(p);
    let owner = key(3);
    let mut observer = e.open(&owner, group).await.unwrap();
    assert_eq!(observer.history(ids[0], None).await.unwrap().head, 3);
    drop(observer);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Without access nothing is sent or confirmed, whether or not the message arrived before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recoverable_send_waits_for_access() {
    let (root, profile) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let session = store.session(g.group, &key(3)).unwrap();
    let admit = Command::Admit {
        display: "Jo".into(),
        key: key(4).public_key(),
        admin: false,
    };
    let guest = session.apply([3; 16], 1, admit).unwrap().id;
    let team = |members| Selection {
        name: "Team".into(),
        members,
        bots: vec![],
    };
    let both = vec![g.owner, guest];
    let shared = Command::Create(team(both.clone()));
    let shared = session.apply([4; 16], 2, shared).unwrap().id;
    let (e, stop, task) = serve(store).await;
    provision(dir, &e, 9, &[(g.group, 4)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    close(p);
    let saved = fs::read(dir.join("client.sqlite")).unwrap();
    let read = json!({"groupId":handle,"channelId":hex::encode(shared)});
    let (arrived, waiting) = (recoverable(&read, 1), recoverable(&read, 2));
    let mut p = Pipe::start(dir);
    p.hello();
    let first = p.call("groups.send", &arrived)["result"].clone();
    assert_eq!(first["sequence"], "1");
    close(p);
    restore(dir, Some(&saved));

    let owner = key(3);
    let mut observer = e.open(&owner, g.group).await.unwrap();
    let removal = Action::UpdateChannel(shared, team(vec![g.owner]));
    observer.command([5; 16], removal).await.unwrap();
    let mut p = Pipe::start(dir);
    p.hello();
    for send in [&arrived, &waiting] {
        assert_eq!(p.call("groups.send", send)["error"], "access_denied");
    }
    assert_eq!(observer.history(shared, None).await.unwrap().head, 1);
    let back = Action::UpdateChannel(shared, team(both));
    observer.command([6; 16], back).await.unwrap();
    assert_eq!(p.call("groups.send", &arrived)["result"], first);
    assert_eq!(p.call("groups.send", &waiting)["result"]["sequence"], "2");
    assert_eq!(observer.history(shared, None).await.unwrap().head, 2);
    close(p);
    drop(observer);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roles_and_a_bots_answer_right_decide_whom_it_answers() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (e, stop, task, group, ids) = one_group(dir, 1).await;
    let general = hex::encode(ids[0]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let at = json!({"groupId":handle});

    // The owner may read and edit both.
    let features = p.call("groups.features", &at)["result"]["methods"].clone();
    for m in [
        "groups.roles.list",
        "groups.roles.save",
        "groups.roles.remove",
        "groups.rights.read",
        "groups.rights.save",
    ] {
        assert!(features.as_array().unwrap().contains(&json!(m)), "{m}");
    }
    let empty = p.call("groups.roles.list", &at)["result"].clone();
    assert_eq!(empty["roles"], json!([]));
    assert_eq!(empty["canEdit"], true);
    let v0 = empty["version"].as_u64().unwrap();
    let me = p.call("groups.info", &at)["result"]["myMemberId"].clone();

    // A role, created under an opId: a lost answer is the same result.
    let save = json!({"groupId":handle,"opId":"role-1","expectedVersion":v0,"name":"Ops","memberIds":[me]});
    let saved = p.call("groups.roles.save", &save)["result"].clone();
    let role = saved["roles"][0]["roleId"].clone();
    assert_eq!(saved["roles"][0]["name"], "Ops");
    assert_eq!(saved["version"].as_u64().unwrap(), v0 + 1);
    assert_eq!(
        p.call("groups.roles.save", &save)["result"]["roles"][0]["roleId"],
        role
    );
    let status = p.call(
        "groups.commands.status",
        &json!({"groupId":handle,"opId":"role-1"}),
    )["result"]
        .clone();
    assert_eq!(status["result"], json!({"version":v0 + 1,"roleId":role}));
    let mut other = save.clone();
    other["name"] = json!("Other");
    assert_eq!(p.call("groups.roles.save", &other)["error"], "id_conflict");
    let mut stale = save.clone();
    stale["opId"] = json!("role-2");
    assert_eq!(
        p.call("groups.roles.save", &stale)["error"],
        "stale_revision"
    );

    // A bot with no right saved: unset, and only "answer" is offered.
    let info = p.call("groups.info", &at)["result"].clone();
    let bot = p.call(
        "groups.bots.register",
        &json!({"groupId":handle,"opId":"bot-1",
        "expectedRevision":info["revision"],"name":"Helper"}),
    )["result"]["botId"]
        .clone();
    let bot_id: [u8; 16] = hex::decode(bot.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let right_at = json!({"groupId":handle,"botId":bot});
    let unset = p.call("groups.rights.read", &right_at)["result"].clone();
    assert_eq!(unset["set"], false);
    assert_eq!(
        unset["abilities"],
        json!([{"abilityId":"answer","kind":"answer","version":1,"to":[]}])
    );
    assert_eq!(unset["canEdit"], true);
    assert_eq!(unset["groupOwner"], me);

    // Only Ops may ask.
    let version = unset["version"].as_u64().unwrap();
    let grant = |op: &str, v: u64, to: Value| {
        json!({"groupId":handle,"opId":op,"expectedVersion":v,
        "botId":bot,"abilities":[{"abilityId":"answer","version":1,"to":to}]})
    };
    let read = p.call(
        "groups.rights.save",
        &grant("right-1", version, json!([{"kind":"role","roleId":role}])),
    )["result"]
        .clone();
    assert_eq!(read["set"], true);
    assert_eq!(
        read["abilities"][0]["to"],
        json!([{"kind":"role","roleId":role}])
    );

    // The owner, in Ops, asks; the bot's mention marks it allowed and the reply commits.
    let feed = json!({"groupId":handle,"botId":bot});
    p.call("groups.bots.mentions", &feed);
    let owner = key(3);
    let mut writer = e.open(&owner, group).await.unwrap();
    let ask = writer
        .prepare_mentioning(ids[0], "help", vec![bot_id])
        .unwrap();
    writer
        .transmit(&ask)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let rows = p.call("groups.bots.mentions", &feed)["result"]["mentions"].clone();
    assert_eq!(rows[0]["allowed"], true);
    let reply = json!({"groupId":handle,"botId":bot,"opId":"reply-1","channelId":general,
        "text":"On it","replyTo":hex::encode(ask.id())});
    assert!(p.call("groups.bots.reply", &reply)["result"]["messageId"].is_string());

    // Nobody may ask now: the next reply to the same mention is refused and not kept.
    let version = read["version"].as_u64().unwrap();
    let nobody =
        p.call("groups.rights.save", &grant("right-2", version, json!([])))["result"].clone();
    assert_eq!(
        (nobody["set"].clone(), nobody["abilities"][0]["to"].clone()),
        (json!(true), json!([]))
    );
    let mut again = reply.clone();
    again["opId"] = json!("reply-2");
    assert_eq!(
        p.call("groups.bots.reply", &again)["error"],
        "access_denied"
    );
    assert_eq!(
        p.call("groups.bots.reply", &again)["error"],
        "access_denied"
    );

    // Only holders of the one ability change; anything else is refused, never dropped.
    let version = nobody["version"].as_u64().unwrap();
    let mut two = grant("right-3", version, json!([]));
    two["abilities"] = json!([{"abilityId":"answer","version":1,"to":[]},{"abilityId":"answer","version":1,"to":[]}]);
    assert_eq!(
        p.call("groups.rights.save", &two)["error"],
        "invalid_request"
    );
    let mut deploy = grant("right-4", version, json!([]));
    deploy["abilities"][0]["abilityId"] = json!("deploy");
    assert_eq!(
        p.call("groups.rights.save", &deploy)["error"],
        "invalid_request"
    );
    // `about` and `skills` belong to the contract's BotRightsChange; a
    // field outside it is still refused.
    let mut extra = grant("right-5", version, json!([]));
    extra["unknown"] = json!("words");
    assert_eq!(
        p.call("groups.rights.save", &extra)["error"],
        "invalid_request"
    );

    // Removing the role keeps the right, without it.
    let v = p.call("groups.roles.list", &at)["result"]["version"]
        .as_u64()
        .unwrap();
    let removed = p.call(
        "groups.roles.remove",
        &json!({"groupId":handle,"opId":"role-3","expectedVersion":v,"roleId":role}),
    )["result"]
        .clone();
    assert_eq!(removed["roles"], json!([]));
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// D1–D4: an admin sees who holds a Group bot's answer right; once demoted,
/// the next read shows no holders and no edit, and the watch says to read
/// rights again without naming anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_demoted_admin_gets_no_holder_list_after_the_change() {
    let root = tempfile::tempdir().unwrap();
    let profile = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(profile.path(), 0o700);
    let mut store = Service::open(root.path()).unwrap();
    let mina = key(3);
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let admit = Command::Admit {
        display: "Jo".into(),
        admin: true,
        key: key(4).public_key(),
    };
    let jo = store
        .session(g.group, &mina)
        .unwrap()
        .apply([2; 16], 1, admit)
        .unwrap()
        .id;
    let (e, stop, task) = serve(store).await;
    let mut owner = e.open(&mina, g.group).await.unwrap();
    let bot = owner
        .command(
            [3; 16],
            Action::RegisterBot {
                name: "Helper".into(),
                key: key(20).public_key(),
                owner: g.owner,
            },
        )
        .await
        .unwrap()
        .unwrap();
    let right = spaces_core::rights::AnswerRight {
        people: vec![jo],
        ..Default::default()
    };
    owner
        .command([4; 16], Action::SetAnswerRight { bot, right })
        .await
        .unwrap();

    provision(profile.path(), &e, 9, &[(g.group, 4)]);
    let mut p = Pipe::start(profile.path());
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let at = json!({"groupId":handle,"botId":hex::encode(bot)});
    let before = p.call("groups.rights.read", &at)["result"].clone();
    assert_eq!(before["canEdit"], true);
    assert_eq!(
        before["abilities"][0]["to"],
        json!([{"kind":"person","memberId":hex::encode(jo)}])
    );

    let watch = json!({"groupId":handle,"channelIds":[hex::encode(g.general)]});
    let watch_id = p.call("groups.watch", &watch)["result"]["watchId"].clone();
    owner
        .command(
            [5; 16],
            Action::SetAdmin {
                member: jo,
                admin: false,
            },
        )
        .await
        .unwrap();
    // The revision, then a bare notice to read rights again.
    let revision = tokio::task::block_in_place(|| p.next_frame());
    assert_eq!(revision["reason"], "revision", "{revision}");
    let notice = tokio::task::block_in_place(|| p.next_frame());
    assert_eq!(
        notice,
        json!({"ev":"groups.changed","reason":"permissions","what":"rights",
            "groupId":handle,"watchId":watch_id})
    );

    let after = p.call("groups.rights.read", &at)["result"].clone();
    assert_eq!(after["canEdit"], false, "{after}");
    let text = after.to_string();
    assert!(!text.contains(&hex::encode(jo)), "no holder named: {text}");
    p.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Personal bot admission is desktop (version 2) only. The owner's first
/// list sends the creating device's Local genesis, so the Group is verified
/// and the roster is shown. (A Group with no verified genesis fails closed:
/// `an_ordinary_member_cannot_add_a_personal_bot_yet`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn personal_admission_is_version_2_only_and_verified_after_the_first_list() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_e, stop, task, _group, _ids) = one_group(dir, 1).await;

    let mut v1 = Pipe::start(dir);
    v1.call("hello", &json!({"version":1}));
    let handle = v1.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let group = json!({"groupId":handle});
    assert_eq!(
        v1.call("groups.personal.list", &group)["error"],
        "unsupported"
    );
    v1.0.stdin.take();
    v1.finish();

    let mut p = Pipe::start(dir);
    p.hello();
    p.call("groups.list", &json!({}));
    let me = p.call("groups.info", &group)["result"]["myMemberId"].clone();
    let listed = p.call("groups.personal.list", &group);
    assert_eq!(listed["result"]["owner"], me, "{listed}");
    assert!(listed["result"]["snapshotId"].is_string(), "{listed}");
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A Group without a verified genesis has no authority to show a roster
/// for consent: an ordinary member (as anyone) gets `cannot_check` for list
/// and add, and nothing is registered. (In keeper mode non-editors stay
/// refused until a verified consent view exists: release blocker.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ordinary_member_cannot_add_a_personal_bot_yet() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let admit = Command::Admit {
        display: "Jo".into(),
        key: key(4).public_key(),
        admin: false,
    };
    store
        .session(g.group, &key(3))
        .unwrap()
        .apply([3; 16], 1, admit)
        .unwrap();
    let (e, stop, task) = serve(store).await;
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    provision(dir, &e, 8, &[(g.group, 4)]);
    let mut jo = Pipe::start(dir);
    jo.hello();
    let handle = jo.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let group = json!({"groupId":handle});
    let info = jo.call("groups.info", &group)["result"].clone();
    assert_eq!(info["role"], "member", "{info}");
    assert_eq!(
        jo.call("groups.personal.list", &group)["error"],
        "cannot_check"
    );
    let add = json!({"groupId":handle,"channelId":"05".repeat(16),"mousseBotId":"bot-notes",
        "opId":"add-1","snapshotId":"0".repeat(64),"rolesVersion":1,"digest":"d".repeat(64),
        "admission":{"owner":info["myMemberId"],"name":"Notes","about":"","skills":[],"grants":[]}});
    assert_eq!(
        jo.call("groups.personal.add", &add)["error"],
        "cannot_check"
    );
    close(jo);
    assert_eq!(count(dir, "SELECT count(*) FROM bot_keys"), 0);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Sign and store a genesis naming no keepers, as the creating device does:
/// the Group is in local mode.
fn local_genesis(store: &Service, group: [u8; 16], owner: [u8; 16], device: u8) {
    let record = spaces_core::wire::genesis::GenesisRecord {
        group,
        owner_device: key(device).public_key(),
        owner_stay: owner,
        // The test server signs as key 1 (`common::Loopback`): a local
        // receipt verifies only against the writer the genesis names.
        writer: key(1).public_key().fingerprint(),
        created_at: 1,
        keepers: None,
        local: true,
    };
    let signed = record.signed_with(&key(device)).unwrap();
    store
        .session(group, &key(device))
        .unwrap()
        .submit_genesis(&signed)
        .unwrap();
}

/// D7 in local mode against a real server (a verified genesis with no
/// keepers, this server as writer): a stale roster is refused with nothing
/// registered; the add completes with one visible bot in its channel; a
/// lost reply's retry returns the same bot; changed choices under the same
/// opId conflict; a second add for the same bot is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_mode_personal_add_refuses_stale_and_conflicting_requests_around_one_bot() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    local_genesis(&store, g.group, g.owner, 3);
    let (e, stop, task) = serve(store).await;
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    provision(dir, &e, 9, &[(g.group, 3)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let group = json!({"groupId":handle});
    let me = p.call("groups.info", &group)["result"]["myMemberId"].clone();
    let listed = p.call("groups.personal.list", &group);
    let roster = listed["result"].clone();
    assert_eq!(roster["owner"], me, "{listed}");
    let add = json!({"groupId":handle,"channelId":hex::encode(g.general),"mousseBotId":"bot-notes",
        "opId":"add-1","snapshotId":roster["snapshotId"],"rolesVersion":roster["rolesVersion"],
        "digest":"d".repeat(64),
        "admission":{"owner":me,"name":"Notes","about":"","skills":[],"grants":[]}});
    // A roster other than the one shown: refused before anything is written.
    let mut stale = add.clone();
    stale["opId"] = json!("add-0");
    stale["snapshotId"] = json!("0".repeat(64));
    assert_eq!(
        p.call("groups.personal.add", &stale)["error"],
        "stale_revision"
    );
    assert_eq!(p.call("groups.info", &group)["result"]["bots"], json!([]));
    // The add completes: one visible bot, in its (general) channel.
    let added = p.call("groups.personal.add", &add);
    let bot = added["result"]["botId"].clone();
    assert!(bot.is_string(), "{added}");
    assert_eq!(added["result"]["placed"], true, "{added}");
    let bots = p.call("groups.info", &group)["result"]["bots"].clone();
    assert_eq!(bots.as_array().unwrap().len(), 1, "{bots}");
    // A lost reply: the identical retry returns the same bot, no second one.
    assert_eq!(p.call("groups.personal.add", &add)["result"]["botId"], bot);
    let status = json!({"groupId":handle,"opId":"add-1","digest":"d".repeat(64)});
    let s = p.call("groups.personal.status", &status)["result"].clone();
    assert_eq!(
        (s["state"].clone(), s["botId"].clone()),
        (json!("committed"), bot.clone())
    );
    // Changed choices under the same opId conflict and change nothing.
    let mut changed = add.clone();
    changed["digest"] = json!("e".repeat(64));
    assert_eq!(
        p.call("groups.personal.add", &changed)["error"],
        "id_conflict"
    );
    // Another add for the same bot: one final admission.
    let again_roster = p.call("groups.personal.list", &group)["result"].clone();
    assert_eq!(again_roster["joined"], json!(["bot-notes"]));
    let mut again = add.clone();
    again["opId"] = json!("add-2");
    again["snapshotId"] = again_roster["snapshotId"].clone();
    again["rolesVersion"] = again_roster["rolesVersion"].clone();
    assert_eq!(
        p.call("groups.personal.add", &again)["error"],
        "not_available"
    );
    assert_eq!(
        p.call("groups.info", &group)["result"]["bots"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// In local mode an ordinary member reads the roster for consent too: the
/// server, the Group's one authority, shows role joins to every member.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ordinary_member_reads_the_roster_in_local_mode() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    local_genesis(&store, g.group, g.owner, 3);
    let admit = Command::Admit {
        display: "Jo".into(),
        key: key(4).public_key(),
        admin: false,
    };
    store
        .session(g.group, &key(3))
        .unwrap()
        .apply([3; 16], 1, admit)
        .unwrap();
    let (e, stop, task) = serve(store).await;
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    provision(dir, &e, 8, &[(g.group, 4)]);
    let mut jo = Pipe::start(dir);
    jo.hello();
    let handle = jo.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let group = json!({"groupId":handle});
    let me = jo.call("groups.info", &group)["result"]["myMemberId"].clone();
    let listed = jo.call("groups.personal.list", &group);
    assert_eq!(listed["result"]["owner"], me, "{listed}");
    close(jo);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// The owner directive's proof: a self-hosted Group in local mode admits a
/// personal bot, with exactly one visible bot placed in its channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_mode_personal_add_completes_with_one_visible_bot() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    local_genesis(&store, g.group, g.owner, 3);
    let (e, stop, task) = serve(store).await;
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    provision(dir, &e, 9, &[(g.group, 3)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let group = json!({"groupId":handle});
    let info = p.call("groups.info", &group)["result"].clone();
    let me = info["myMemberId"].clone();
    let general = hex::encode(g.general);
    let roster = p.call("groups.personal.list", &group)["result"].clone();
    let add = json!({"groupId":handle,"channelId":general,"mousseBotId":"bot-notes",
        "opId":"add-1","snapshotId":roster["snapshotId"],"rolesVersion":roster["rolesVersion"],
        "digest":"d".repeat(64),
        "admission":{"owner":me,"name":"Notes","about":"","skills":[],"grants":[]}});
    let added = p.call("groups.personal.add", &add);
    let bot = added["result"]["botId"].clone();
    assert!(bot.is_string(), "{added}");
    let bots = p.call("groups.info", &group)["result"]["bots"].clone();
    assert_eq!(bots.as_array().unwrap().len(), 1, "{bots}");
    assert_eq!(bots[0]["botId"], bot);
    assert_eq!(p.call("groups.personal.add", &add)["result"]["botId"], bot);
    let rights =
        p.call("groups.rights.read", &json!({"groupId":handle,"botId":bot}))["result"].clone();
    assert_eq!(rights["personal"], true, "{rights}");
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A local-mode Group of Mina's with Kim and Lee and an empty Design role:
/// its store, Group, the two members and the role. The personal bot is
/// admitted by the test's own profile ([`admit_notes`]).
fn agreement_group(root: &Path) -> (Service, spaces_store::Created, [u8; 16], [u8; 16], [u8; 16]) {
    let mut store = Service::open(root).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    local_genesis(&store, g.group, g.owner, 3);
    let mina = store.session(g.group, &key(3)).unwrap();
    let rev = |s: &spaces_store::Session<'_>| s.view().unwrap().revision;
    let admit = |n: u8, op: u8| {
        let r = rev(&mina);
        mina.apply(
            [op; 16],
            r,
            Command::Admit {
                display: format!("P{n}"),
                key: key(n).public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id
    };
    let kim = admit(4, 2);
    let lee = admit(5, 3);
    let role = [0xd5; 16];
    mina.apply(
        [4; 16],
        rev(&mina),
        Command::SaveRole {
            role,
            name: "Design".into(),
            members: vec![],
        },
    )
    .unwrap();
    (store, g, kim, lee, role)
}

/// Mina's personal bot Notes, admitted for real with `answer` to Design
/// while it is empty; then Kim and Lee join Design, so each join waits for
/// Mina's agreement. Returns the bot ID.
fn admit_notes(
    p: &mut Pipe,
    handle: &Value,
    g: &spaces_store::Created,
    kim: [u8; 16],
    lee: [u8; 16],
    role: [u8; 16],
) -> [u8; 16] {
    let at = json!({"groupId":handle});
    let me = ask(p, "groups.info", &at)["result"]["myMemberId"].clone();
    let roster = ask(p, "groups.personal.list", &at)["result"].clone();
    let add = json!({"groupId":handle,"channelId":hex::encode(g.general),"mousseBotId":"notes",
        "opId":"add-notes","snapshotId":roster["snapshotId"],"rolesVersion":roster["rolesVersion"],
        "digest":"d".repeat(64),
        "admission":{"owner":me,"name":"Notes","about":"","skills":[],"grants":[
            {"ability":"answer","abilityVersion":1,"scope":[],"to":[{"role":hex::encode(role)}],
             "agreed":[],"groupOwner":me,"alone":false}]}});
    let added = ask(p, "groups.personal.add", &add);
    let bot = added["result"]["botId"]
        .as_str()
        .unwrap_or_else(|| panic!("{added}"))
        .to_owned();
    let version = ask(p, "groups.roles.list", &at)["result"]["version"].clone();
    let mut members = vec![hex::encode(kim), hex::encode(lee)];
    members.sort();
    let saved = ask(
        p,
        "groups.roles.save",
        &json!({"groupId":handle,"opId":"design-join","expectedVersion":version,
            "roleId":hex::encode(role),"name":"Design","memberIds":members}),
    );
    assert!(saved["result"].is_object(), "{saved}");
    hex::decode(bot).unwrap().try_into().unwrap()
}

/// One call while a watch may push events: the reply to this request,
/// skipping any event before it.
fn ask(p: &mut Pipe, op: &str, input: &Value) -> Value {
    p.write(op, input);
    loop {
        let frame = p.next_frame();
        if frame.get("re") == Some(&json!(p.1)) {
            return frame;
        }
    }
}

/// `person` asks `relay` in `channel`, and `relay` answers naming `notes`.
/// Returns the ID of the relay's reply: the mention `notes` answers.
async fn relay_to(
    person: &mut spaces_client::Client<'_>,
    relay: &mut spaces_client::BotClient<'_>,
    channel: [u8; 16],
    relay_id: [u8; 16],
    notes: [u8; 16],
) -> String {
    let asked = person
        .prepare_mentioning(channel, "Relay, ask Notes", vec![relay_id])
        .unwrap();
    person
        .transmit(&asked)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let reply = relay.prepare_reply(channel, "Notes?", vec![notes]).unwrap();
    relay
        .transmit_reply(&reply, Some(asked.id()))
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    hex::encode(reply.id())
}

/// Kim's Group bot Relay names Mina's personal bot Notes when Lee asks it.
/// Mina's client authorizes Notes's answer only if Notes's sealed grant, as
/// it is when she answers, holds both Lee (the root's author) and Kim (the
/// calling bot's owner); the feed's `allowed` says the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_personal_bot_asked_by_another_bot_needs_both_people_in_its_grant() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let (store, g, kim, lee, _role) = agreement_group(root.path());
    let relay = {
        let s = store.session(g.group, &key(4)).unwrap();
        let rev = s.view().unwrap().revision;
        let relay = s
            .apply(
                [20; 16],
                rev,
                Command::RegisterBot {
                    name: "Relay".into(),
                    key: key(20).public_key(),
                },
            )
            .unwrap()
            .id;
        let mina = store.session(g.group, &key(3)).unwrap();
        let rev = mina.view().unwrap().revision;
        let right = spaces_core::rights::AnswerRight {
            everyone: true,
            ..Default::default()
        };
        mina.apply([21; 16], rev, Command::SetAnswerRight { bot: relay, right })
            .unwrap();
        relay
    };
    let (e, stop, task) = serve(store).await;
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(dir.path(), 0o700);
    provision(dir.path(), &e, 11, &[(g.group, 3)]);
    let mut m = Pipe::start(dir.path());
    m.hello();
    let mh = m.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let at = json!({"groupId":mh});
    ask(&mut m, "groups.private.channels", &at);
    let me = ask(&mut m, "groups.info", &at)["result"]["myMemberId"].clone();
    let general = hex::encode(g.general);
    let roster = ask(&mut m, "groups.personal.list", &at)["result"].clone();
    let add = json!({"groupId":mh,"channelId":general,"mousseBotId":"notes",
        "opId":"add-notes","snapshotId":roster["snapshotId"],"rolesVersion":roster["rolesVersion"],
        "digest":"d".repeat(64),
        "admission":{"owner":me,"name":"Notes","about":"","skills":[],"grants":[]}});
    let added = ask(&mut m, "groups.personal.add", &add);
    let notes = added["result"]["botId"].clone();
    assert!(notes.is_string(), "{added}");
    let notes_id: [u8; 16] = hex::decode(notes.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let rights = json!({"groupId":mh,"botId":notes});
    // Mina saves who may ask Notes, by name, in her own term.
    let grant = |m: &mut Pipe, op: &str, people: &[[u8; 16]]| {
        let read = ask(m, "groups.rights.read", &rights)["result"].clone();
        let mut people = people.to_vec();
        people.sort();
        let to: Vec<Value> = people
            .iter()
            .map(|p| json!({"kind":"person","memberId":hex::encode(p)}))
            .collect();
        let saved = ask(
            m,
            "groups.rights.save",
            &json!({"groupId":mh,"opId":op,"expectedVersion":read["version"],"botId":notes,
                "rolesVersion":read["rolesVersion"],
                "abilities":[{"abilityId":"answer","version":1,"to":to}]}),
        );
        assert!(saved["result"].is_object(), "{saved}");
    };
    let feed = json!({"groupId":mh,"botId":notes,"bots":true});
    // The first read only records Notes's start.
    let first = ask(&mut m, "groups.bots.mentions", &feed);
    assert_eq!(first["result"]["mentions"], json!([]), "{first}");
    let row = |m: &mut Pipe, id: &str| -> Value {
        let page = ask(m, "groups.bots.mentions", &feed);
        let rows = page["result"]["mentions"]
            .as_array()
            .unwrap_or_else(|| panic!("{page}"))
            .clone();
        rows.into_iter()
            .find(|r| r["messageId"] == id)
            .unwrap_or_else(|| panic!("no row for {id} in {page}"))
    };
    let answer = |m: &mut Pipe, op: &str, to: &str| {
        ask(
            m,
            "groups.bots.reply",
            &json!({"groupId":mh,"botId":notes,"opId":op,"channelId":general,
                "text":"Answer","replyTo":to}),
        )
    };
    let lee_key = key(5);
    let relay_key = key(20);
    let mut lee_client = e.open(&lee_key, g.group).await.unwrap();
    let mut relay_client = e.open_bot(&relay_key, g.group).await.unwrap();

    // Both Lee and Kim may ask Notes: answered.
    grant(&mut m, "both", &[kim, lee]);
    let to = relay_to(
        &mut lee_client,
        &mut relay_client,
        g.general,
        relay,
        notes_id,
    )
    .await;
    let seen = row(&mut m, to.as_str());
    assert_eq!(seen["botId"], json!(hex::encode(relay)), "{seen}");
    assert_eq!(seen["askerId"], json!(hex::encode(lee)), "{seen}");
    assert_eq!(seen["memberId"], json!(hex::encode(kim)), "{seen}");
    assert_eq!(seen["allowed"], true, "{seen}");
    // Guarded, the owner's authorization and the revision go together: at
    // any other revision nothing commits, at the Group's it is answered.
    let now = ask(&mut m, "groups.info", &at)["result"]["revision"].clone();
    let earlier = (now.as_str().unwrap().parse::<u64>().unwrap() - 1).to_string();
    let guarded = |m: &mut Pipe, rev: &Value| {
        ask(
            m,
            "groups.bots.reply",
            &json!({"groupId":mh,"botId":notes,"opId":"answer-1","channelId":general,
                "text":"Answer","replyTo":to,"expectedRevision":rev}),
        )
    };
    let stale = guarded(&mut m, &json!(earlier));
    assert_eq!(stale["error"], "stale_revision", "{stale}");
    let answered = guarded(&mut m, &now);
    assert!(answered["result"]["sequence"].is_string(), "{answered}");

    // Only Kim, the calling bot's owner: Lee, the root's author, may not.
    grant(&mut m, "kim-only", &[kim]);
    let to = relay_to(
        &mut lee_client,
        &mut relay_client,
        g.general,
        relay,
        notes_id,
    )
    .await;
    assert_eq!(row(&mut m, to.as_str())["allowed"], false);
    let refused = answer(&mut m, "answer-2", to.as_str());
    assert_eq!(refused["error"], "access_denied", "{refused}");

    // Only Lee: Kim, whose bot wrote the mention, may not.
    grant(&mut m, "lee-only", &[lee]);
    let to = relay_to(
        &mut lee_client,
        &mut relay_client,
        g.general,
        relay,
        notes_id,
    )
    .await;
    assert_eq!(row(&mut m, to.as_str())["allowed"], false);
    let refused = answer(&mut m, "answer-3", to.as_str());
    assert_eq!(refused["error"], "access_denied", "{refused}");

    // Allowed when read, then Lee's right is taken away before the answer.
    grant(&mut m, "both-again", &[kim, lee]);
    let to = relay_to(
        &mut lee_client,
        &mut relay_client,
        g.general,
        relay,
        notes_id,
    )
    .await;
    assert_eq!(row(&mut m, to.as_str())["allowed"], true);
    grant(&mut m, "revoke-lee", &[kim]);
    let refused = answer(&mut m, "answer-4", to.as_str());
    assert_eq!(refused["error"], "access_denied", "{refused}");

    drop(lee_client);
    drop(relay_client);
    close(m);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// What one `groups.rights.read` of the owner's own personal bot asks the
/// server, its waiting agreements included: all on the kept connection. The
/// agreements are judged at the rights version the read itself shows, so the
/// bot's rights are not read a second time. A connection
/// lost during that read fails the read, and the next read is whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owners_rights_read_reads_the_bots_rights_once() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let (store, g, kim, lee, role) = agreement_group(root.path());
    let (e, stop, task, relay) = serve_relayed(store).await;
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    provision(dir, &e, 9, &[(g.group, 3)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let watched = p.call(
        "groups.watch",
        &json!({"groupId":handle,"channelIds":[hex::encode(g.general)]}),
    );
    assert!(watched["result"].is_object(), "{watched}");
    let bot = admit_notes(&mut p, &handle, &g, kim, lee, role);
    let enrolled = ask(
        &mut p,
        "groups.private.channels",
        &json!({"groupId":handle}),
    );
    assert!(enrolled["result"].is_object(), "{enrolled}");
    let at = json!({"groupId":handle,"botId":hex::encode(bot)});
    relay.quiet().await;
    // Whatever a first read does once is done before counting.
    let first = ask(&mut p, "groups.rights.read", &at)["result"].clone();
    assert_eq!(
        first["agreements"].as_array().map(Vec::len),
        Some(2),
        "{first}"
    );

    let before = (relay.connections(), relay.answers());
    let rights = ask(&mut p, "groups.rights.read", &at)["result"].clone();
    let asked = (relay.connections() - before.0, relay.answers() - before.1);
    assert_eq!(rights["personal"], true, "{rights}");
    assert_eq!(rights["version"], first["version"], "{rights}");
    assert_eq!(rights["agreements"], first["agreements"], "{rights}");
    // The owner's sealed read, then its agreements: the owner stream, the
    // policy read, and the owner's term again. What is
    // sent together counts once.
    assert_eq!(asked, (0, 17), "asked by one groups.rights.read");

    // The sealed read's connection closes partway: an error, never part of
    // a read.
    relay.cut(6);
    relay.count_from_now();
    let cut = ask(&mut p, "groups.rights.read", &at);
    assert!(cut["result"].is_null(), "{cut}");
    assert!(cut["error"].is_string(), "{cut}");
    let again = ask(&mut p, "groups.rights.read", &at)["result"].clone();
    assert_eq!(again, rights);

    // The policy read alone, as groups.owner.current makes it: the genesis,
    // the local read and the owner's sealed records.
    let current_at = json!({"groupId":handle});
    let before = (relay.connections(), relay.answers());
    let current = ask(&mut p, "groups.owner.current", &current_at);
    let asked = (relay.connections() - before.0, relay.answers() - before.1);
    assert_eq!(asked, (0, 3), "{current}");
    assert!(current["result"].is_object(), "{current}");
    // Its connection closes partway: an error, and the next read is whole.
    relay.cut(3);
    relay.count_from_now();
    let cut = ask(&mut p, "groups.owner.current", &current_at);
    assert!(cut["result"].is_null(), "{cut}");
    assert!(cut["error"].is_string(), "{cut}");
    let again = ask(&mut p, "groups.owner.current", &current_at);
    assert!(again["result"].is_object(), "{again}");

    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// How often an app waits for the server when it opens a Group: what does not
/// depend on another answer is asked together, on the kept connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn opening_a_group_asks_together() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let (store, g, kim, lee, role) = agreement_group(root.path());
    let (e, stop, task, relay) = serve_relayed(store).await;
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    provision(dir, &e, 9, &[(g.group, 3)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let general = hex::encode(g.general);
    let watched = p.call(
        "groups.watch",
        &json!({"groupId":handle,"channelIds":[general]}),
    );
    assert!(watched["result"].is_object(), "{watched}");
    admit_notes(&mut p, &handle, &g, kim, lee, role);
    relay.quiet().await;

    let group = json!({"groupId":handle});
    let channel = json!({"groupId":handle,"channelId":general});
    for (method, at, trips) in [
        // The policy with the owner's sealed records of their own bot (the
        // directory, the rights, the records), then the Group as it is now.
        ("groups.features", &group, 4),
        ("groups.info", &group, 1),
        ("groups.channels.info", &channel, 1),
        ("groups.audience", &channel, 1),
    ] {
        // Whatever a first read does once is done before counting.
        let first = ask(&mut p, method, at)["result"].clone();
        assert!(first.is_object(), "{method}: {first}");
        let before = (relay.connections(), relay.answers());
        let again = ask(&mut p, method, at)["result"].clone();
        let asked = (relay.connections() - before.0, relay.answers() - before.1);
        assert_eq!(again, first, "{method}");
        assert_eq!(asked, (0, trips), "{method}");
    }

    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// The Group gets another owner, and the reader becomes an admin, while their
/// `groups.features` is under way: the policy read before that counts no
/// more, and their methods are those of the new role.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn features_are_of_the_group_after_a_change_while_they_are_read() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let (store, g, kim, lee, role) = agreement_group(root.path());
    let (e, stop, task, relay) = serve_relayed(store).await;
    // Mina owns the Group, Kim is the next owner, Lee reads.
    let mut people = Vec::new();
    for (device, person) in [(9, 3), (10, 4), (11, 5)] {
        let dir = Box::leak(Box::new(tempfile::tempdir().unwrap())).path();
        #[cfg(unix)]
        protect(dir, 0o700);
        provision(dir, &e, device, &[(g.group, person)]);
        let mut p = Pipe::start(dir);
        p.hello();
        let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
        let general = hex::encode(g.general);
        let watched = p.call(
            "groups.watch",
            &json!({"groupId":handle,"channelIds":[general]}),
        );
        assert!(watched["result"].is_object(), "{watched}");
        people.push((p, handle));
    }
    let [(mut m, mh), (mut k, kh), (mut l, lh)] = people.try_into().ok().unwrap();
    admit_notes(&mut m, &mh, &g, kim, lee, role);

    let lists = |features: &Value, method: &str| {
        let methods = features["result"]["methods"].as_array();
        let methods = methods.unwrap_or_else(|| panic!("{features}"));
        methods.iter().any(|m| m == method)
    };
    let at = json!({"groupId":lh});
    let before = ask(&mut l, "groups.features", &at);
    assert!(lists(&before, "groups.approvals.list"), "{before}");
    assert!(!lists(&before, "groups.roles.save"), "{before}");

    // Everything of the handover but its commit.
    let info = ask(&mut m, "groups.info", &json!({"groupId":mh}))["result"].clone();
    let offer = json!({"groupId":mh,"opId":"offer","expectedRevision":info["revision"],
        "successorMemberId":hex::encode(kim)});
    let offered = ask(&mut m, "groups.transfer.offer", &offer);
    let accept = json!({"groupId":kh,"opId":"accept","expectedRevision":info["revision"],
        "transferId":offered["result"]["transferId"]});
    let accepted = ask(&mut k, "groups.transfer.accept", &accept);
    assert_eq!(accepted["result"]["state"], "accepted", "{accepted}");

    // Lee's policy read is under way: the last answer it needs is held.
    relay.quiet().await;
    relay.hold(2, std::time::Duration::from_secs(5));
    relay.count_from_now();
    l.write("groups.features", &at);
    relay.wait_for_hold().await;
    let commit = json!({"groupId":mh,"opId":"offer"});
    let committed = ask(&mut m, "groups.transfer.status", &commit);
    assert_eq!(committed["result"]["state"], "committed", "{committed}");
    let kim_key = key(4);
    let mut kim = e.open(&kim_key, g.group).await.unwrap();
    let admin = Action::SetAdmin {
        member: lee,
        admin: true,
    };
    kim.command([0x71; 16], admin).await.unwrap();
    let during = loop {
        let frame = l.next_frame();
        if frame.get("re") == Some(&json!(l.1)) {
            break frame;
        }
    };
    assert!(!lists(&during, "groups.approvals.list"), "{during}");
    assert!(lists(&during, "groups.roles.save"), "{during}");
    let after = ask(&mut l, "groups.features", &at);
    assert!(lists(&after, "groups.approvals.list"), "{after}");

    drop(kim);
    [m, k, l].into_iter().for_each(close);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A member removed while their `groups.rights.read` is under way: the
/// session was opened before the removal, and the server refuses every
/// later phase on it. The read is that refusal, never an earlier answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_removed_during_a_rights_read_gets_the_refusal() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let (store, g, kim, lee, role) = agreement_group(root.path());
    let (e, stop, task, relay) = serve_relayed(store).await;
    let owner_profile = tempfile::tempdir().unwrap();
    let dir = owner_profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    provision(dir, &e, 9, &[(g.group, 3)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let watched = p.call(
        "groups.watch",
        &json!({"groupId":handle,"channelIds":[hex::encode(g.general)]}),
    );
    assert!(watched["result"].is_object(), "{watched}");
    let bot = admit_notes(&mut p, &handle, &g, kim, lee, role);

    // Kim, in Design, reads the bot's rights.
    let kim_profile = tempfile::tempdir().unwrap();
    let kim_dir = kim_profile.path();
    #[cfg(unix)]
    protect(kim_dir, 0o700);
    provision(kim_dir, &e, 10, &[(g.group, 4)]);
    let mut k = Pipe::start(kim_dir);
    k.hello();
    let kim_handle = k.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let at = json!({"groupId":kim_handle,"botId":hex::encode(bot)});
    let read = k.call("groups.rights.read", &at);
    assert!(read["result"].is_object(), "{read}");

    // Its first answer is held while Mina removes Kim.
    relay.quiet().await;
    relay.hold(1, std::time::Duration::from_secs(5));
    relay.count_from_now();
    k.write("groups.rights.read", &at);
    relay.wait_for_hold().await;
    let mina_key = key(3);
    let mut mina = e.open(&mina_key, g.group).await.unwrap();
    let remove = Action::RemoveMember(kim);
    mina.command([0x71; 16], remove).await.unwrap();
    let refused = loop {
        let frame = k.next_frame();
        if frame.get("re") == Some(&json!(k.1)) {
            break frame;
        }
    };
    assert!(refused["result"].is_null(), "{refused}");
    assert!(refused["error"].is_string(), "{refused}");

    drop(mina);
    close(k);
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// groups.rights.agree and groups.receipts.list against a real server in
/// local mode: what waits, yes and no each once, a retry, a changed intent,
/// a stale version, receipts only to an eligible reader, and an owner change
/// that leaves nothing decidable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_mode_agreements_and_receipts_against_a_real_server() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let (store, g, kim, lee, role) = agreement_group(root.path());
    let (e, stop, task) = serve(store).await;
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    provision(dir, &e, 9, &[(g.group, 3)]);
    // Private and the owner stream need a running watch, as in the app.
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let watched = p.call(
        "groups.watch",
        &json!({"groupId":handle,"channelIds":[hex::encode(g.general)]}),
    );
    assert!(watched["result"].is_object(), "{watched}");
    let bot = admit_notes(&mut p, &handle, &g, kim, lee, role);
    // Offered on this verified local Group.
    let methods =
        ask(&mut p, "groups.features", &json!({"groupId":handle}))["result"]["methods"].clone();
    for m in ["groups.rights.agree", "groups.receipts.list"] {
        assert!(
            methods.as_array().unwrap().iter().any(|x| x == m),
            "{m}: {methods}"
        );
    }
    let bot_hex = hex::encode(bot);
    let at = json!({"groupId":handle,"botId":bot_hex});

    // Two joins wait: Kim's and Lee's, for answer.
    // As the app does on opening the Group: this device's seal key is
    // announced, so its owner stream opens.
    let enrolled = ask(
        &mut p,
        "groups.private.channels",
        &json!({"groupId":handle}),
    );
    assert!(enrolled["result"].is_object(), "{enrolled}");
    let rights = ask(&mut p, "groups.rights.read", &at)["result"].clone();
    assert_eq!(rights["personal"], true, "{rights}");
    let waiting = rights["agreements"].as_array().unwrap().clone();
    assert_eq!(waiting.len(), 2, "{rights}");
    let of = |m: [u8; 16]| {
        waiting
            .iter()
            .find(|a| a["memberId"] == hex::encode(m))
            .unwrap()
            .clone()
    };
    let (for_kim, for_lee) = (of(kim), of(lee));
    assert_eq!(for_kim["kind"], "joined_role");
    assert_eq!(for_kim["roleId"], hex::encode(role));
    assert_eq!(for_kim["abilityIds"], json!(["answer"]));
    let version = rights["version"].clone();
    let decide = |op: &str, a: &Value, yes: bool, v: &Value| {
        json!({"groupId":handle,"opId":op,"expectedVersion":v,"botId":bot_hex,
            "agreementId":a["agreementId"],"yes":yes})
    };

    // A stale version decides nothing.
    let older = json!(version.as_u64().unwrap() - 1);
    assert_eq!(
        ask(
            &mut p,
            "groups.rights.agree",
            &decide("a0", &for_kim, true, &older)
        )["error"],
        "stale_revision"
    );

    // Yes for Kim: the answer is the owner's rights now, Kim's agreement gone.
    let yes = decide("a1", &for_kim, true, &version);
    let first = ask(&mut p, "groups.rights.agree", &yes);
    let after = first["result"].clone();
    assert_eq!(after["personal"], true, "{first}");
    let left = after["agreements"].as_array().unwrap();
    assert_eq!(left.len(), 1, "{after}");
    assert_eq!(left[0]["memberId"], hex::encode(lee));
    // The yes is in the sealed record: Kim's exact join is agreed, the role
    // stays the holder, and the rights version moved by one.
    let to = after["abilities"][0]["to"].to_string();
    assert!(
        to.contains(&hex::encode(role)) && !to.contains(&hex::encode(kim)),
        "{to}"
    );
    assert_eq!(
        after["version"],
        json!(version.as_u64().unwrap() + 1),
        "{after}"
    );
    let mut runner_at = at.clone();
    runner_at["includeRunner"] = json!(true);
    let sealed = ask(&mut p, "groups.rights.read", &runner_at)["result"].clone();
    let agreed = sealed["runner"]["admission"]["grants"][0]["agreed"].clone();
    assert_eq!(
        agreed
            .as_array()
            .unwrap()
            .iter()
            .map(|j| j["stay"].clone())
            .collect::<Vec<_>>(),
        [json!(hex::encode(kim))],
        "{sealed}"
    );

    // The same opId: the first decision, nothing new; other input conflicts.
    let again = ask(&mut p, "groups.rights.agree", &yes)["result"].clone();
    assert_eq!(again["agreements"], after["agreements"]);
    assert_eq!(
        ask(
            &mut p,
            "groups.rights.agree",
            &decide("a1", &for_kim, false, &version)
        )["error"],
        "id_conflict"
    );
    // Consumed: a new decision on Kim's agreement is stale.
    let now = after["version"].clone();
    assert_eq!(
        ask(
            &mut p,
            "groups.rights.agree",
            &decide("a2", &for_kim, false, &now)
        )["error"],
        "stale_revision"
    );

    // No for Lee: consumed, and Lee gets nothing.
    let no = ask(
        &mut p,
        "groups.rights.agree",
        &decide("a3", &for_lee, false, &now),
    )["result"]
        .clone();
    assert_eq!(no["agreements"], json!([]), "{no}");
    // A no adds nobody: Lee's join is not agreed in the sealed record.
    assert!(!no["abilities"][0]["to"]
        .to_string()
        .contains(&hex::encode(lee)));
    let sealed = ask(&mut p, "groups.rights.read", &runner_at)["result"].clone();
    assert!(
        !sealed["runner"]["admission"]["grants"][0]["agreed"]
            .to_string()
            .contains(&hex::encode(lee)),
        "{sealed}"
    );
    assert_eq!(
        ask(
            &mut p,
            "groups.rights.agree",
            &decide("a4", &for_lee, true, &no["version"])
        )["error"],
        "stale_revision"
    );

    // Receipts: this profile runs the bot (its admission kept its key).
    close(p);
    let mut p = Pipe::start(dir);
    p.hello();
    p.call(
        "groups.watch",
        &json!({"groupId":handle,"channelIds":[hex::encode(g.general)]}),
    );
    ask(
        &mut p,
        "groups.private.channels",
        &json!({"groupId":handle}),
    );
    let general = hex::encode(g.general);
    let me = hex::encode(g.owner);
    let receipt = |step: &str, readers: Vec<String>| {
        json!({"groupId":handle,"requestId":"r1","step":step,"asker":hex::encode(kim),
            "askerId":hex::encode(kim),"botIds":[bot_hex],"ability":"answer","result":"read",
            "audienceVersion":1,"rightsVersion":"1","sourceVersion":"1","place":general,
            "readers":readers,"visibility":"conversation"})
    };
    let both = vec![hex::encode(kim), me.clone()];
    let ok = ask(&mut p, "groups.owner.receipt", &receipt("s1", both.clone()));
    assert_eq!(ok["result"], json!({}), "{ok}");
    // The same step again: the first; another outcome conflicts.
    assert_eq!(
        ask(&mut p, "groups.owner.receipt", &receipt("s1", both))["result"],
        json!({})
    );
    // Not among its original readers: kept, never shown to this owner.
    ask(
        &mut p,
        "groups.owner.receipt",
        &receipt("s2", vec![hex::encode(kim)]),
    );
    let listed = ask(&mut p, "groups.receipts.list", &at);
    let lines = listed["result"]["receipts"].as_array().unwrap().clone();
    assert_eq!(lines.len(), 1, "{listed}");
    assert_eq!(lines[0]["askerId"], hex::encode(kim));
    assert_eq!(lines[0]["result"], "read");
    let text = listed.to_string();
    assert!(
        !text.contains("r1") && !text.contains(&general),
        "content-free: {text}"
    );
    close(p);

    // Kim reads no receipts of a bot that isn't Kim's.
    let kim_profile = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(kim_profile.path(), 0o700);
    provision(kim_profile.path(), &e, 10, &[(g.group, 4)]);
    let mut k = Pipe::start(kim_profile.path());
    k.hello();
    let kh = k.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let kim_read = k.call(
        "groups.receipts.list",
        &json!({"groupId":kh,"botId":bot_hex}),
    );
    assert_eq!(kim_read["error"], "not_available", "{kim_read}");
    close(k);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// After a verified owner change (local authority, the new term reported),
/// nothing is decided from an earlier term, and the new owner's term waits
/// on the personal bot's owner: listed and decidable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owner_change_asks_for_the_new_term_and_refuses_an_earlier_one() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let (store, g, kim, lee, role) = agreement_group(root.path());
    let (e, stop, task) = serve(store).await;
    let (mina_dir, kim_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    #[cfg(unix)]
    {
        protect(mina_dir.path(), 0o700);
        protect(kim_dir.path(), 0o700);
    }
    provision(mina_dir.path(), &e, 11, &[(g.group, 3)]);
    provision(kim_dir.path(), &e, 12, &[(g.group, 4)]);
    let mut m = Pipe::start(mina_dir.path());
    m.hello();
    let mh = m.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    m.call(
        "groups.watch",
        &json!({"groupId":mh,"channelIds":[hex::encode(g.general)]}),
    );
    ask(&mut m, "groups.private.channels", &json!({"groupId":mh}));
    let bot = admit_notes(&mut m, &mh, &g, kim, lee, role);
    let at = json!({"groupId":mh,"botId":hex::encode(bot)});
    let both = ask(&mut m, "groups.rights.read", &at)["result"].clone();
    assert_eq!(both["agreements"].as_array().unwrap().len(), 2, "{both}");
    let for_lee = both["agreements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["memberId"] == hex::encode(lee))
        .unwrap()
        .clone();
    // Lee leaves Design: Lee's join is no longer pending, and deciding it
    // is stale.
    let version =
        ask(&mut m, "groups.roles.list", &json!({"groupId":mh}))["result"]["version"].clone();
    let saved = ask(
        &mut m,
        "groups.roles.save",
        &json!({"groupId":mh,"opId":"design-lee-out","expectedVersion":version,
            "roleId":hex::encode(role),"name":"Design","memberIds":[hex::encode(kim)]}),
    );
    assert!(saved["result"].is_object(), "{saved}");
    let before = ask(&mut m, "groups.rights.read", &at)["result"].clone();
    let left = before["agreements"].as_array().unwrap();
    assert_eq!(left.len(), 1, "{before}");
    assert_eq!(left[0]["memberId"], hex::encode(kim));
    let gone = json!({"groupId":mh,"opId":"lee-gone","expectedVersion":before["version"],
        "botId":hex::encode(bot),"agreementId":for_lee["agreementId"],"yes":true});
    assert_eq!(
        ask(&mut m, "groups.rights.agree", &gone)["error"],
        "stale_revision"
    );
    let agreement = before["agreements"][0].clone();
    assert!(agreement.is_object(), "{before}");
    // Mina also lets Kim ask her bot by name, in her own term.
    let to = json!([{"kind":"role","roleId":hex::encode(role)},
        {"kind":"person","memberId":hex::encode(kim)}]);
    let granted = ask(
        &mut m,
        "groups.rights.save",
        &json!({"groupId":mh,"opId":"grant-kim","expectedVersion":before["version"],
            "botId":hex::encode(bot),"rolesVersion":before["rolesVersion"],
            "abilities":[{"abilityId":"answer","version":1,"to":to}]}),
    );
    assert!(granted["result"].is_object(), "{granted}");
    // A personal save consents to the role's members as shown: grant-kim
    // agreed Kim's Design join, so it waits no more. Kim leaves Design and
    // joins again: a new join, with a new agreement, that waits.
    for (op, members) in [
        ("design-kim-out-0", json!([])),
        ("design-kim-in-0", json!([hex::encode(kim)])),
    ] {
        let version =
            ask(&mut m, "groups.roles.list", &json!({"groupId":mh}))["result"]["version"].clone();
        let saved = ask(
            &mut m,
            "groups.roles.save",
            &json!({"groupId":mh,"opId":op,"expectedVersion":version,
                "roleId":hex::encode(role),"name":"Design","memberIds":members}),
        );
        assert!(saved["result"].is_object(), "{saved}");
    }

    // Mina hands the Group to Kim.
    let revision = ask(&mut m, "groups.info", &json!({"groupId":mh}))["result"]["revision"].clone();
    let offer = json!({"groupId":mh,"opId":"x1","expectedRevision":revision,
        "successorMemberId":hex::encode(kim)});
    let offered = ask(&mut m, "groups.transfer.offer", &offer)["result"].clone();
    let mut k = Pipe::start(kim_dir.path());
    k.hello();
    let kh = k.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let accept = json!({"groupId":kh,"opId":"a1","transferId":offered["transferId"],
        "expectedRevision":revision});
    assert_eq!(
        k.call("groups.transfer.accept", &accept)["result"]["state"],
        "accepted"
    );
    let status = ask(
        &mut m,
        "groups.transfer.status",
        &json!({"groupId":mh,"opId":"x1"}),
    );
    assert_eq!(status["result"]["state"], "committed", "{status}");
    // Kim asks Mina's bot by mention; her bot answers through the owner's
    // authorization (personal_io::authorize) on its own socket.
    let general = hex::encode(g.general);
    let kim_asks = |k: &mut Pipe, op: &str| -> Value {
        let sent = ask(
            k,
            "groups.send",
            &json!({"groupId":kh,"channelId":general,"clientMessageId":op,
                "text":"Notes, a summary please","mentions":[hex::encode(bot)]}),
        );
        let id = sent["result"]["messageId"].clone();
        assert!(id.is_string(), "{sent}");
        id
    };
    let reply = |op: &str, to: &Value| {
        json!({"groupId":mh,"botId":hex::encode(bot),"opId":op,"channelId":general,
            "text":"Here it is","replyTo":to})
    };
    let reply_status = |op: &str| json!({"groupId":mh,"botId":hex::encode(bot),"opId":op});
    // Kim's grant is of Mina's term: until Mina agrees to Kim's, it holds
    // nothing. The reply is refused and nothing of it is kept.
    let first = kim_asks(&mut k, "kim-ask-1");
    let refused = ask(&mut m, "groups.bots.reply", &reply("rep-1", &first));
    assert_eq!(refused["error"], "access_denied", "{refused}");
    assert_eq!(
        ask(&mut m, "groups.bots.reply.status", &reply_status("rep-1"))["error"],
        "unknown_operation"
    );

    // Kim's first join, as shown before grant-kim: grant-kim agreed it and
    // moved the rights version (both before the transfer), so deciding it
    // at the version it was shown at is stale_revision. This proves a stale
    // version or an already answered join is refused, not that the
    // transfer by itself voids a join shown earlier.
    let decide = |op: &str, a: &Value, version: &Value| {
        json!({"groupId":mh,"opId":op,"expectedVersion":version,
            "botId":hex::encode(bot),"agreementId":a["agreementId"],"yes":true})
    };
    // The rights version now, read immediately before each decision.
    let current = |m: &mut Pipe| -> Value {
        let read = ask(m, "groups.rights.read", &at);
        let v = read["result"]["version"].clone();
        assert!(v.is_u64(), "{read}");
        v
    };
    let stale = ask(
        &mut m,
        "groups.rights.agree",
        &decide("late", &agreement, &before["version"]),
    );
    assert_eq!(stale["error"], "stale_revision", "{stale}");
    // Kim's new join, read now in Kim's term and decided at the rights
    // version now. A join's agreement names no owner term, so it is the one
    // waiting since before the transfer, and it confirms the person only:
    // what waits after it is exactly Kim's term, for Mina to agree to.
    let shown = ask(&mut m, "groups.rights.read", &at)["result"].clone();
    let rejoined = shown["agreements"]
        .as_array()
        .unwrap_or_else(|| panic!("{shown}"))
        .iter()
        .find(|x| x["kind"] == "joined_role")
        .cloned()
        .unwrap_or_else(|| panic!("{shown}"));
    assert_eq!(rejoined["memberId"], hex::encode(kim), "{shown}");
    assert_ne!(rejoined["agreementId"], agreement["agreementId"], "{shown}");
    let v = current(&mut m);
    let late = ask(
        &mut m,
        "groups.rights.agree",
        &decide("late-now", &rejoined, &v),
    );
    let waits = late["result"]["agreements"]
        .as_array()
        .unwrap_or_else(|| panic!("{late}"))
        .clone();
    assert_eq!(waits.len(), 1, "{late}");
    assert_eq!(waits[0]["kind"], "new_group_owner", "{late}");
    assert_eq!(waits[0]["memberId"], hex::encode(kim), "{late}");
    assert_eq!(waits[0]["abilityIds"], json!(["answer"]), "{late}");
    // The join alone activates nothing: Kim's ask is still refused, and
    // nothing of the reply is kept.
    let joined_only = kim_asks(&mut k, "kim-ask-join");
    let refused = ask(
        &mut m,
        "groups.bots.reply",
        &reply("rep-join", &joined_only),
    );
    assert_eq!(refused["error"], "access_denied", "{refused}");
    assert_eq!(
        ask(
            &mut m,
            "groups.bots.reply.status",
            &reply_status("rep-join")
        )["error"],
        "unknown_operation"
    );
    // Agree is still offered: the change is verified, not a fence.
    let methods =
        ask(&mut m, "groups.features", &json!({"groupId":mh}))["result"]["methods"].clone();
    assert!(
        methods.to_string().contains("groups.rights.agree"),
        "{methods}"
    );
    // Kim's term waits on Mina, the bot's owner: listed, and decidable.
    let now = ask(&mut m, "groups.rights.read", &at)["result"].clone();
    let office = now["agreements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["kind"] == "new_group_owner")
        .cloned();
    let office = office.unwrap_or_else(|| panic!("{now}"));
    assert_eq!(office["memberId"], hex::encode(kim), "{office}");
    let v = current(&mut m);
    let yes = json!({"groupId":mh,"opId":"office-yes","expectedVersion":v,
        "botId":hex::encode(bot),"agreementId":office["agreementId"],"yes":true});
    let decided = ask(&mut m, "groups.rights.agree", &yes);
    assert!(decided.get("result").is_some(), "{decided}");
    // Agreed: Kim's ask is answered now, and the reply is kept.
    let answered = ask(&mut m, "groups.bots.reply", &reply("rep-2", &first));
    assert!(answered["result"]["sequence"].is_string(), "{answered}");
    assert_eq!(
        ask(&mut m, "groups.bots.reply.status", &reply_status("rep-2"))["result"]["state"],
        "committed"
    );
    // Agreed: it no longer waits.
    let after = ask(&mut m, "groups.rights.read", &at)["result"].clone();
    assert!(
        !after["agreements"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["kind"] == "new_group_owner"),
        "{after}"
    );
    // Kept: after a restart, Mina's yes still answers Kim's term, and the
    // same decision again changes nothing.
    close(m);
    let mut m = Pipe::start(mina_dir.path());
    m.hello();
    m.call(
        "groups.watch",
        &json!({"groupId":mh,"channelIds":[hex::encode(g.general)]}),
    );
    let kept = ask(&mut m, "groups.rights.read", &at)["result"].clone();
    let waits = kept["agreements"]
        .as_array()
        .unwrap_or_else(|| panic!("{kept}"));
    assert!(
        !waits.iter().any(|x| x["kind"] == "new_group_owner"),
        "{kept}"
    );
    // Kim may still ask after the restart.
    let later = kim_asks(&mut k, "kim-ask-2");
    let again = ask(&mut m, "groups.bots.reply", &reply("rep-3", &later));
    assert!(again["result"]["sequence"].is_string(), "{again}");
    let replay = ask(&mut m, "groups.rights.agree", &yes);
    assert!(replay["result"].is_object(), "{replay}");
    assert!(
        !replay["result"]["agreements"]
            .as_array()
            .unwrap_or_else(|| panic!("{replay}"))
            .iter()
            .any(|x| x["kind"] == "new_group_owner"),
        "{replay}"
    );

    // A→B→A: Kim hands the Group back to Mina. Mina's new term (A2) needs
    // its own agreement: Kim's term's yes is not reused.
    let back_rev = k.call("groups.info", &json!({"groupId":kh}))["result"]["revision"].clone();
    let back = k.call(
        "groups.transfer.offer",
        &json!({"groupId":kh,"opId":"x2","expectedRevision":back_rev,
            "successorMemberId":hex::encode(g.owner)}),
    )["result"]
        .clone();
    assert!(back["transferId"].is_string(), "{back}");
    let taken = ask(
        &mut m,
        "groups.transfer.accept",
        &json!({"groupId":mh,"opId":"a2","transferId":back["transferId"],
            "expectedRevision":back_rev}),
    );
    assert_eq!(taken["result"]["state"], "accepted", "{taken}");
    let returned = k.call("groups.transfer.status", &json!({"groupId":kh,"opId":"x2"}));
    assert_eq!(returned["result"]["state"], "committed", "{returned}");
    let in_a2 = kim_asks(&mut k, "kim-ask-a2");
    let refused = ask(&mut m, "groups.bots.reply", &reply("rep-a2", &in_a2));
    assert_eq!(refused["error"], "access_denied", "{refused}");
    // Kim leaves Design and joins again in A2: a new join, which waits.
    for (op, members) in [
        ("design-kim-out", json!([])),
        ("design-kim-in", json!([hex::encode(kim)])),
    ] {
        let version =
            ask(&mut m, "groups.roles.list", &json!({"groupId":mh}))["result"]["version"].clone();
        let saved = ask(
            &mut m,
            "groups.roles.save",
            &json!({"groupId":mh,"opId":op,"expectedVersion":version,
                "roleId":hex::encode(role),"name":"Design","memberIds":members}),
        );
        assert!(saved["result"].is_object(), "{saved}");
    }
    let a2 = ask(&mut m, "groups.rights.read", &at)["result"].clone();
    let find = |list: &Value, kind: &str| -> Value {
        list["agreements"]
            .as_array()
            .unwrap_or_else(|| panic!("{list}"))
            .iter()
            .find(|x| x["kind"] == kind)
            .cloned()
            .unwrap_or_else(|| panic!("{kind}: {list}"))
    };
    let join_a2 = find(&a2, "joined_role");
    assert_eq!(join_a2["memberId"], hex::encode(kim), "{a2}");
    assert_ne!(join_a2["agreementId"], agreement["agreementId"], "{a2}");
    assert_ne!(join_a2["agreementId"], rejoined["agreementId"], "{a2}");
    let office_a2 = find(&a2, "new_group_owner");
    assert_eq!(office_a2["memberId"], hex::encode(g.owner), "{a2}");
    assert_ne!(office_a2["agreementId"], office["agreementId"], "{a2}");
    // The join agreed in A2, alone: still refused.
    let v = current(&mut m);
    let joined = ask(
        &mut m,
        "groups.rights.agree",
        &json!({"groupId":mh,"opId":"join-a2","expectedVersion":v,
            "botId":hex::encode(bot),"agreementId":join_a2["agreementId"],"yes":true}),
    );
    let left = joined["result"]["agreements"]
        .as_array()
        .unwrap_or_else(|| panic!("{joined}"))
        .clone();
    assert_eq!(left.len(), 1, "{joined}");
    assert_eq!(left[0]["agreementId"], office_a2["agreementId"], "{joined}");
    let join_only = kim_asks(&mut k, "kim-ask-a2-join");
    let refused = ask(
        &mut m,
        "groups.bots.reply",
        &reply("rep-a2-join", &join_only),
    );
    assert_eq!(refused["error"], "access_denied", "{refused}");
    // Only Mina's agreement to her own new term lets Kim be answered.
    let v = current(&mut m);
    let office_yes = ask(
        &mut m,
        "groups.rights.agree",
        &json!({"groupId":mh,"opId":"office-a2","expectedVersion":v,
            "botId":hex::encode(bot),"agreementId":office_a2["agreementId"],"yes":true}),
    );
    assert!(office_yes["result"].is_object(), "{office_yes}");
    let answered = ask(&mut m, "groups.bots.reply", &reply("rep-a2-ok", &join_only));
    assert!(answered["result"]["sequence"].is_string(), "{answered}");
    close(k);
    close(m);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

// ——— Adding a device by link (groups.devices link / add) ———

/// A profile with no Groups yet, trusting `e`.
fn fresh(e: &spaces_client::Endpoint, profile: u8) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(dir.path(), 0o700);
    provision(dir.path(), e, profile, &[]);
    dir
}

fn member_of(store: &Service, group: [u8; 16], owner: u8, n: u8, op: u8) -> [u8; 16] {
    let s = store.session(group, &key(owner)).unwrap();
    let revision = s.view().unwrap().revision;
    s.apply(
        [op; 16],
        revision,
        Command::Admit {
            display: format!("P{n}"),
            key: key(n).public_key(),
            admin: false,
        },
    )
    .unwrap()
    .id
}

fn approve(p: &mut Pipe, handle: &Value, op: &str, request: &Value) -> Value {
    let revision = p.call("groups.info", &json!({"groupId":handle}))["result"]["revision"].clone();
    p.call(
        "groups.devices",
        &json!({"action":"approve","groupId":handle,"opId":op,"expectedRevision":revision,
            "requestId":request}),
    )
}

/// The member's device shows a link; a fresh profile applies with it, the
/// member approves the request whose comparison matches, and the same call
/// again finishes: the new device reads the Group. A second add of a Group
/// the profile has is `existing`; the same operationId with another link is
/// `id_conflict`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_device_adds_itself_by_link_and_reads_the_group() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let atlas = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (e, stop, task) = serve_lan(store, ip).await;
    let a_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(a_dir.path(), 0o700);
    provision(a_dir.path(), &e, 7, &[(atlas.group, 3)]);
    let b_dir = fresh(&e, 8);

    let mut a = Pipe::start(a_dir.path());
    a.hello();
    let handle = a.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let before = now_ms();
    let link =
        a.call("groups.devices", &json!({"action":"link","groupId":handle}))["result"].clone();
    assert_eq!(link["groupId"], handle, "{link}");
    let locator = link["locator"].as_str().unwrap().to_owned();
    assert!(
        locator.starts_with("mousse://spaces/device#msd2_"),
        "{locator}"
    );
    let expires = link["expires"].as_u64().unwrap();
    assert!(expires > before && expires <= now_ms() + 300_000, "{link}");

    let mut b = Pipe::start(b_dir.path());
    b.hello();
    let add = json!({"action":"add","operationId":"dev-1","locator":locator});
    let pending = b.call("groups.devices", &add)["result"].clone();
    assert_eq!(pending["state"], "pending", "{pending}");
    assert_eq!(pending["operationId"], "dev-1");
    assert!(pending["requestId"].is_string() && pending["comparison"].is_string());
    assert!(pending["expires"].as_u64().unwrap() > now_ms());
    // Repeating before approval: the same request, never a second one.
    assert_eq!(b.call("groups.devices", &add)["result"], pending);
    assert_eq!(
        b.call("groups.list", &json!({}))["result"]["groups"],
        json!([])
    );

    // The member sees exactly that request, with the same comparison.
    let listed =
        a.call("groups.devices", &json!({"action":"list","groupId":handle}))["result"].clone();
    let requests = listed["requests"].as_array().unwrap().clone();
    assert_eq!(requests.len(), 1, "{listed}");
    assert_eq!(requests[0]["requestId"], pending["requestId"]);
    assert_eq!(requests[0]["comparison"], pending["comparison"]);
    let approved = approve(&mut a, &handle, "approve-1", &pending["requestId"]);
    assert!(approved["result"]["revision"].is_string(), "{approved}");

    // The same call again finishes, and only names the Group.
    let added = b.call("groups.devices", &add)["result"].clone();
    assert_eq!(added["state"], "added", "{added}");
    assert_eq!(added["operationId"], "dev-1");
    let new_handle = added["groupId"].clone();
    assert!(new_handle.is_string());
    assert_eq!(added.as_object().unwrap().len(), 3, "{added}");
    // And again: the same answer, nothing new.
    assert_eq!(b.call("groups.devices", &add)["result"], added);
    let info = b.call("groups.info", &json!({"groupId":new_handle}))["result"].clone();
    assert_eq!(info["name"], "Atlas", "{info}");
    assert_eq!(info["myMemberId"], hex::encode(atlas.owner));
    // The member now has two devices.
    let listed =
        a.call("groups.devices", &json!({"action":"list","groupId":handle}))["result"].clone();
    assert_eq!(listed["devices"].as_array().unwrap().len(), 2, "{listed}");
    assert_eq!(listed["requests"], json!([]));

    // A Group this profile already has.
    let again = json!({"action":"add","operationId":"dev-2","locator":locator});
    assert_eq!(b.call("groups.devices", &again)["error"], "existing");
    // The same operationId for another link.
    let other = a.call("groups.devices", &json!({"action":"link","groupId":handle}))["result"]
        ["locator"]
        .clone();
    if other != json!(locator) {
        let changed = json!({"action":"add","operationId":"dev-1","locator":other});
        assert_eq!(b.call("groups.devices", &changed)["error"], "id_conflict");
    }
    close(a);
    close(b);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// An expired link applies for nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_device_link_is_refused() {
    use spaces_core::locator::{Context, Format, Locator};
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let atlas = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (e, stop, task) = serve_lan(store, ip).await;
    let a_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(a_dir.path(), 0o700);
    provision(a_dir.path(), &e, 7, &[(atlas.group, 3)]);
    let b_dir = fresh(&e, 8);
    let mut a = Pipe::start(a_dir.path());
    a.hello();
    let handle = a.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let link =
        a.call("groups.devices", &json!({"action":"link","groupId":handle}))["result"].clone();
    close(a);
    // The same link, but ended a second ago (encoded as of before then).
    let Locator::AddDevice {
        connection,
        group,
        member,
        ..
    } = Locator::parse(link["locator"].as_str().unwrap(), now_ms(), Context::Remote).unwrap()
    else {
        unreachable!()
    };
    let ended = now_ms() - 1_000;
    let expired = Locator::AddDevice {
        connection,
        group,
        member,
        expires: ended,
    }
    .encode(Format::AppUri, ended - 60_000, Context::Remote)
    .unwrap();

    let mut b = Pipe::start(b_dir.path());
    b.hello();
    let add = json!({"action":"add","operationId":"late-1","locator":expired.as_str()});
    assert_eq!(b.call("groups.devices", &add)["error"], "expired");
    // Nothing was applied for, and the operationId is still free.
    assert_eq!(
        b.call("groups.list", &json!({}))["result"]["groups"],
        json!([])
    );
    close(b);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A link names its member: another member's device can't approve the
/// request (it isn't theirs to see), and once the named member leaves, a
/// device of theirs, added or applying, is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_adds_only_the_member_it_names_and_not_after_they_leave() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let atlas = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let jo = member_of(&store, atlas.group, 3, 4, 2);
    let (e, stop, task) = serve_lan(store, ip).await;
    let (mina_dir, jo_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    #[cfg(unix)]
    for d in [mina_dir.path(), jo_dir.path()] {
        protect(d, 0o700);
    }
    provision(mina_dir.path(), &e, 7, &[(atlas.group, 3)]);
    provision(jo_dir.path(), &e, 9, &[(atlas.group, 4)]);
    let (b_dir, c_dir) = (fresh(&e, 8), fresh(&e, 10));

    let mut mina = Pipe::start(mina_dir.path());
    mina.hello();
    let mh = mina.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let mut jo_p = Pipe::start(jo_dir.path());
    jo_p.hello();
    let jh = jo_p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let link = jo_p.call("groups.devices", &json!({"action":"link","groupId":jh}))["result"]
        ["locator"]
        .clone();

    let mut b = Pipe::start(b_dir.path());
    b.hello();
    let add = json!({"action":"add","operationId":"dev-1","locator":link});
    let pending = b.call("groups.devices", &add)["result"].clone();
    assert_eq!(pending["state"], "pending", "{pending}");

    // Mina is not the member the link names: she doesn't see the request
    // and can't approve it.
    let minas =
        mina.call("groups.devices", &json!({"action":"list","groupId":mh}))["result"].clone();
    assert_eq!(minas["requests"], json!([]), "{minas}");
    assert_eq!(
        approve(&mut mina, &mh, "steal-1", &pending["requestId"])["error"],
        "access_denied"
    );
    assert_eq!(b.call("groups.devices", &add)["result"], pending);

    // Jo approves: B is Jo's device.
    let jos = jo_p.call("groups.devices", &json!({"action":"list","groupId":jh}))["result"].clone();
    assert_eq!(jos["requests"][0]["comparison"], pending["comparison"]);
    assert!(approve(&mut jo_p, &jh, "approve-1", &pending["requestId"])["result"].is_object());
    let added = b.call("groups.devices", &add)["result"].clone();
    assert_eq!(added["state"], "added", "{added}");
    let info = b.call("groups.info", &json!({"groupId":added["groupId"]}))["result"].clone();
    assert_eq!(info["myMemberId"], hex::encode(jo));

    // Jo leaves the Group.
    let revision = jo_p.call("groups.info", &json!({"groupId":jh}))["result"]["revision"].clone();
    let left = jo_p.call(
        "groups.leave",
        &json!({"groupId":jh,"opId":"leave-1","expectedRevision":revision}),
    );
    assert!(left["result"]["revision"].is_string(), "{left}");
    // B, Jo's added device, is refused now, and finishing again says so.
    assert_eq!(b.call("groups.devices", &add)["error"], "access_denied");
    let gone = b.call("groups.info", &json!({"groupId":added["groupId"]}));
    assert!(
        gone.get("result").is_none() && gone["error"].is_string(),
        "{gone}"
    );
    // A new device applying with Jo's old link is refused too.
    let mut c = Pipe::start(c_dir.path());
    c.hello();
    let late = json!({"action":"add","operationId":"dev-9","locator":link});
    assert_eq!(c.call("groups.devices", &late)["error"], "access_denied");
    for p in [mina, jo_p, b, c] {
        close(p);
    }
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A personal bot's calendar pins live in its sealed record alone, through
/// the real dispatch (tools.rs in front): given at add, read back on with
/// their digest and not paused; the runner's view comes with includeRunner;
/// a save keeps a pin it repeats and turns off one it leaves out; a new
/// calendar without a digest is refused; and `about` counts UTF-16 units.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_personal_bots_calendar_pins_stay_in_its_sealed_record() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    local_genesis(&store, g.group, g.owner, 3);
    let (e, stop, task) = serve(store).await;
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    provision(dir, &e, 9, &[(g.group, 3)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let group = json!({"groupId":handle});
    let me = p.call("groups.info", &group)["result"]["myMemberId"].clone();
    let roster = p.call("groups.personal.list", &group)["result"].clone();
    let (cal, pin) = ("c1".repeat(32), "a".repeat(64));
    let add = json!({"groupId":handle,"channelId":hex::encode(g.general),"mousseBotId":"bot-cal",
        "opId":"add-cal","snapshotId":roster["snapshotId"],"rolesVersion":roster["rolesVersion"],
        "digest":"d".repeat(64),
        "admission":{"owner":me,"name":"Calendar","about":"","skills":[],"grants":[
            {"ability":"free_busy","abilityVersion":1,"scope":[cal],"to":[],"agreed":[],
             "groupOwner":me,"alone":false,"tools":[{"id":cal,"digest":pin}]}]}});
    let added = p.call("groups.personal.add", &add);
    let bot = added["result"]["botId"].clone();
    assert!(bot.is_string(), "{added}");
    let at = json!({"groupId":handle,"botId":bot});
    let read = |p: &mut Pipe| {
        let r = p.call("groups.rights.read", &at);
        assert!(r["result"].is_object(), "{r}");
        r["result"].clone()
    };
    let busy = |r: &Value| {
        r["abilities"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["abilityId"] == "free_busy")
            .cloned()
            .unwrap()
    };
    // Given at add: on, with its digest, not paused.
    let r = read(&mut p);
    let a = busy(&r);
    assert_eq!(a["scope"], json!([{"id": cal, "on": true}]), "{r}");
    assert_eq!(a["tools"], json!([{"id": cal, "digest": pin}]), "{r}");
    assert!(a.get("paused").is_none(), "{r}");
    // The runner's view, kept through the agreements step.
    let mut runner_at = at.clone();
    runner_at["includeRunner"] = json!(true);
    let runner = p.call("groups.rights.read", &runner_at)["result"].clone();
    assert_eq!(runner["runner"]["mousseBotId"], "bot-cal", "{runner}");
    // A plain read never carries it.
    assert!(r.get("runner").is_none(), "{r}");

    let save = |p: &mut Pipe, op: &str, r: &Value, ability: Value, about: &str| {
        p.call(
            "groups.rights.save",
            &json!({"groupId":handle,"opId":op,"expectedVersion":r["version"],"botId":bot,
                "rolesVersion":r["rolesVersion"],"about":about,"skills":[],"abilities":[ability]}),
        )
    };
    let with_pin = json!({"abilityId":"free_busy","version":1,"to":[],"scope":[cal],
        "tools":[{"id":cal,"digest":pin}]});
    // The same pin again: still on.
    let saved = save(&mut p, "save-1", &r, with_pin.clone(), "");
    assert_eq!(
        busy(&saved["result"])["scope"],
        json!([{"id": cal, "on": true}]),
        "{saved}"
    );
    // Left out: kept, off, with its digest.
    let r = read(&mut p);
    let without = json!({"abilityId":"free_busy","version":1,"to":[],"scope":[cal]});
    let saved = save(&mut p, "save-2", &r, without, "");
    let a = busy(&saved["result"]);
    assert_eq!(a["scope"], json!([{"id": cal, "on": false}]), "{saved}");
    assert_eq!(a["tools"], json!([{"id": cal, "digest": pin}]), "{saved}");
    // A calendar never chosen, without a digest: refused, nothing changes.
    let r = read(&mut p);
    let new_cal = json!({"abilityId":"free_busy","version":1,"to":[],"scope":["c2".repeat(32)]});
    assert_eq!(
        save(&mut p, "save-3", &r, new_cal, "")["error"],
        "invalid_request"
    );
    assert_eq!(read(&mut p)["version"], r["version"]);
    // `about` in UTF-16 units: 2000 non-Latin characters (6000 bytes) save,
    // 2001 are refused.
    let long = "語".repeat(2000);
    let saved = save(&mut p, "save-4", &r, with_pin.clone(), &long);
    assert_eq!(saved["result"]["about"], json!(long), "{saved}");
    let r = read(&mut p);
    let longer = "語".repeat(2001);
    assert_eq!(
        save(&mut p, "save-5", &r, with_pin, &longer)["error"],
        "invalid_request"
    );
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// groups.owner.tools.observe on a personal bot compares with its sealed
/// pin alone: the same digest isn't paused; a changed digest, a calendar
/// turned off, and a calendar gone are each paused; and observing never
/// changes the record (its version and pins stay as the owner saved them).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn observing_a_personal_bots_calendar_compares_with_its_sealed_pin_only() {
    use sha2::{Digest, Sha256};
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    local_genesis(&store, g.group, g.owner, 3);
    let (e, stop, task) = serve(store).await;
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    provision(dir, &e, 9, &[(g.group, 3)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let group = json!({"groupId":handle});
    let me = p.call("groups.info", &group)["result"]["myMemberId"].clone();
    let roster = p.call("groups.personal.list", &group)["result"].clone();
    // The desktop's calendar resource ID (`tools::resource_id`).
    let (iso, inst, provider) = ("iso-1", "inst-1", "cal-1");
    let canonical = json!(["group-calendar-v1", iso, inst, provider]).to_string();
    let cal = hex::encode(Sha256::digest(canonical.as_bytes()));
    let pin = "a".repeat(64);
    let add = json!({"groupId":handle,"channelId":hex::encode(g.general),"mousseBotId":"bot-obs",
        "opId":"add-obs","snapshotId":roster["snapshotId"],"rolesVersion":roster["rolesVersion"],
        "digest":"d".repeat(64),
        "admission":{"owner":me,"name":"Calendar","about":"","skills":[],"grants":[
            {"ability":"free_busy","abilityVersion":1,"scope":[cal],"to":[],"agreed":[],
             "groupOwner":me,"alone":false,"tools":[{"id":cal,"digest":pin}]}]}});
    let added = p.call("groups.personal.add", &add);
    let bot = added["result"]["botId"].clone();
    assert!(bot.is_string(), "{added}");
    let observe = |p: &mut Pipe, digest: &str| {
        let r = p.call(
            "groups.owner.tools.observe",
            &json!({"groupId":handle,"botId":bot,"abilityId":"free_busy","resourceId":cal,
                "digest":digest,"isolatedProfileId":iso,"installationId":inst,
                "providerCalendarId":provider}),
        );
        assert!(r["result"].is_object(), "{r}");
        r["result"]["paused"].clone()
    };
    let at = json!({"groupId":handle,"botId":bot});
    let before = p.call("groups.rights.read", &at)["result"].clone();
    // The same pin: not paused.
    assert_eq!(observe(&mut p, &pin), json!(false));
    // A changed digest: paused, and the record is untouched.
    assert_eq!(observe(&mut p, &"b".repeat(64)), json!(true));
    let after = p.call("groups.rights.read", &at)["result"].clone();
    assert_eq!(after["version"], before["version"]);
    assert_eq!(after["abilities"], before["abilities"]);
    // Turned off by the owner's save (the pin left out): paused.
    let save = |p: &mut Pipe, op: &str, r: &Value, abilities: Value| {
        let saved = p.call(
            "groups.rights.save",
            &json!({"groupId":handle,"opId":op,"expectedVersion":r["version"],"botId":bot,
                "rolesVersion":r["rolesVersion"],"about":"","skills":[],"abilities":abilities}),
        );
        assert!(saved["result"].is_object(), "{saved}");
        saved["result"].clone()
    };
    let off = save(
        &mut p,
        "obs-off",
        &after,
        json!([{"abilityId":"free_busy","version":1,"to":[],"scope":[cal]}]),
    );
    assert_eq!(observe(&mut p, &pin), json!(true));
    // Gone from the record altogether: paused.
    let gone = save(&mut p, "obs-gone", &off, json!([]));
    assert_eq!(observe(&mut p, &pin), json!(true));
    // Observing wrote nothing: the record is still the owner's last save.
    let last = p.call("groups.rights.read", &at)["result"].clone();
    assert_eq!(last["version"], gone["version"]);
    assert_eq!(last["abilities"], gone["abilities"]);
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// One Group of key 3 on a server that echoes `unbounded-v1` or not.
async fn mentions_group(
    dir: &Path,
    unbounded: bool,
) -> (
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
    String,
) {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (e, stop, task) = if unbounded {
        serve(store).await
    } else {
        serve_legacy(store).await
    };
    provision(dir, &e, 9, &[(g.group, 3)]);
    (stop, task, hex::encode(g.general))
}

/// This member registers `n` bots of its own: their IDs, sorted.
fn register_bots(p: &mut Pipe, handle: &Value, n: usize) -> Vec<String> {
    let mut bots: Vec<String> = (0..n)
        .map(|i| {
            let info = p.call("groups.info", &json!({"groupId":handle}))["result"].clone();
            let register = json!({"groupId":handle,"opId":format!("bot-{i}"),
                "expectedRevision":info["revision"],"name":format!("Bot {i}")});
            let reply = p.call("groups.bots.register", &register);
            reply["result"]["botId"].as_str().unwrap().to_owned()
        })
        .collect();
    bots.sort();
    bots
}

/// Write a request and read frames until its reply, keeping the events.
fn call_watching(p: &mut Pipe, op: &str, input: &Value) -> (Value, Vec<Value>) {
    p.write(op, input);
    let mut events = Vec::new();
    loop {
        let frame = p.next_frame();
        if frame.get("re").is_some() {
            return (frame, events);
        }
        events.push(frame);
    }
}

/// docs/groups-wire-caps.md 9.3, the test the apps rely on: 40 mentions of
/// distinct bots, sent again after a lost reply, commit once; each bot is
/// notified exactly once; and every reader gets one merged list of all 40,
/// over history and live.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forty_mentions_send_once_and_every_reader_gets_one_merged_list() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (stop, task, general) = mentions_group(dir, true).await;
    tokio::task::block_in_place(|| {
        let mut p = Pipe::start(dir);
        p.hello();
        let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
        let bots = register_bots(&mut p, &handle, 40);
        // Each bot runs first: only later mentions invoke it.
        for bot in &bots {
            let feed = json!({"groupId":handle,"botId":bot});
            let first = p.call("groups.bots.mentions", &feed)["result"].clone();
            assert_eq!(first["mentions"], json!([]), "{first}");
        }
        let watch = json!({"groupId":handle,"channelIds":[general],"mentions":true,"limits":true});
        let ack = p.call("groups.watch", &watch);
        assert_eq!(
            ack["result"]["limits"],
            json!({"unbounded":true,"longBody":true}),
            "{ack}"
        );

        let send = json!({"groupId":handle,"channelId":general,"clientMessageId":"all-hands",
            "text":"All hands","mentions":bots});
        let (first, mut events) = call_watching(&mut p, "groups.send", &send);
        assert!(first["result"]["messageId"].is_string(), "{first}");
        // The reply was lost: the parent sends the same message again.
        let (again, more) = call_watching(&mut p, "groups.send", &send);
        events.extend(more);
        assert_eq!(again["result"], first["result"]);
        assert_eq!(first["result"]["sequence"], "1");

        // Live: one merged list.
        let live = loop {
            if let Some(event) = events
                .iter()
                .find(|e| e["reason"] == "message" && e["mentions"].is_array())
            {
                break event.clone();
            }
            events.push(p.next_frame());
        };
        assert_eq!(live["mentions"], json!(bots));
        assert_eq!(live["messageId"], first["result"]["messageId"]);

        // History: the same list.
        let open = json!({"groupId":handle,"channelId":general,"includeMeta":true});
        let (page, _) = call_watching(&mut p, "groups.open", &open);
        let messages = page["result"]["messages"].as_array().unwrap().clone();
        assert_eq!(messages.len(), 1, "{page}");
        assert_eq!(messages[0]["mentions"], json!(bots));

        // Each bot was notified exactly once.
        for bot in &bots {
            let feed = json!({"groupId":handle,"botId":bot});
            let (rows, _) = call_watching(&mut p, "groups.bots.mentions", &feed);
            let rows = rows["result"]["mentions"].as_array().unwrap().clone();
            assert_eq!(rows.len(), 1, "bot {bot}: {rows:?}");
            assert_eq!(rows[0]["messageId"], first["result"]["messageId"]);
        }
        p.0.stdin.take();
        let _ = p.0.wait();
    });
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Against a server without the echo the watch says so, and a send over
/// the old 32 is refused before anything is sent; 32 still go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_server_gets_no_send_over_32_mentions() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (stop, task, general) = mentions_group(dir, false).await;
    tokio::task::block_in_place(|| {
        let mut p = Pipe::start(dir);
        p.hello();
        let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
        let bots = register_bots(&mut p, &handle, 33);
        let watch = json!({"groupId":handle,"channelIds":[general],"limits":true});
        let ack = p.call("groups.watch", &watch);
        assert_eq!(
            ack["result"]["limits"],
            json!({"unbounded":false,"longBody":true}),
            "{ack}"
        );
        let send = json!({"groupId":handle,"channelId":general,"clientMessageId":"too-many",
            "text":"Too many","mentions":bots});
        let (refused, _) = call_watching(&mut p, "groups.send", &send);
        assert_eq!(refused["error"], "update_required", "{refused}");
        let send = json!({"groupId":handle,"channelId":general,"clientMessageId":"fine",
            "text":"Fine","mentions":bots[..32]});
        let (sent, _) = call_watching(&mut p, "groups.send", &send);
        assert_eq!(sent["result"]["sequence"], "1", "{sent}");
        p.0.stdin.take();
        let _ = p.0.wait();
    });
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// `groups.watch` reports `limits` and `groups.changed` reason `capabilities`
/// only to a parent that asked with `limits: true`. Strict readers (desktop's
/// exact watch shape) break on any key they don't know, so a watch without the
/// flag keeps its earlier reply and never sees the event, also when the
/// server's limits change across a reconnect.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limits_and_their_changes_go_only_to_a_watch_that_asks() {
    let plain_dir = tempfile::tempdir().unwrap();
    let asking_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    for d in [plain_dir.path(), asking_dir.path()] {
        protect(d, 0o700);
    }
    let data = tempfile::tempdir().unwrap();
    let g = atlas_with_jo(data.path());
    let server = Loopback::new();
    let store = || Service::open(data.path()).unwrap();
    // First a server from before `unbounded-v1`.
    let (e, stop, task) = server
        .serve_legacy("127.0.0.1:0".parse().unwrap(), store(), key(2).public_key())
        .await;
    let addr = e.address.loopback().unwrap();
    provision(plain_dir.path(), &e, 9, &[(g.group, 3)]);
    provision(asking_dir.path(), &e, 10, &[(g.group, 4)]);
    let general = hex::encode(g.general);
    let mut plain = Pipe::start(plain_dir.path());
    plain.hello();
    let mut asking = Pipe::start(asking_dir.path());
    asking.hello();
    let first = |p: &mut Pipe| {
        answer(p, "groups.list", &json!({})).1["result"]["groups"][0]["groupId"].clone()
    };
    let (plain_handle, asking_handle) = (first(&mut plain), first(&mut asking));
    let plain_watch = json!({"groupId":plain_handle,"channelIds":[general]});
    let asking_watch = json!({"groupId":asking_handle,"channelIds":[general],"limits":true});
    let capabilities = |events: &[Value]| events.iter().any(|e| e["reason"] == "capabilities");
    let keys = |reply: &Value| {
        let mut keys: Vec<String> = reply["result"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        keys.sort();
        keys
    };

    let (events, reply) = answer(&mut plain, "groups.watch", &plain_watch);
    assert_eq!(
        keys(&reply),
        ["channels", "groupId", "private", "watchId"],
        "{reply}"
    );
    assert!(!capabilities(&events));
    let (events, reply) = answer(&mut asking, "groups.watch", &asking_watch);
    assert_eq!(
        reply["result"]["limits"],
        json!({"unbounded":false,"longBody":true})
    );
    assert!(!capabilities(&events), "nothing changed yet");

    // The same server comes back echoing `unbounded-v1`.
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    let (_, stop, task) = server.serve(addr, store(), key(2).public_key()).await;
    let (events, reply) = answer(&mut plain, "groups.watch", &plain_watch);
    assert!(reply["result"].is_object(), "{reply}");
    assert_eq!(
        keys(&reply),
        ["channels", "groupId", "private", "watchId"],
        "{reply}"
    );
    assert!(!capabilities(&events), "{events:?}");
    let (events, reply) = answer(&mut asking, "groups.watch", &asking_watch);
    assert_eq!(
        reply["result"]["limits"],
        json!({"unbounded":true,"longBody":true}),
        "{reply}"
    );
    assert!(!capabilities(&events), "{events:?}");
    // The change comes on that watch's own event stream, with the new values.
    let watch_id = reply["result"]["watchId"].clone();
    let changed = events_until(&mut asking, |e| e["reason"] == "capabilities");
    let changed = changed.last().unwrap();
    assert_eq!(
        *changed,
        json!({"ev":"groups.changed","reason":"capabilities","groupId":asking_handle,
            "limits":{"unbounded":true,"longBody":true},"watchId":watch_id})
    );
    // The watch that did not ask never gets it.
    let (events, _) = answer(&mut plain, "groups.list", &json!({}));
    assert!(!capabilities(&events), "{events:?}");

    // A flag that is not a boolean is refused, as the other opt-ins are.
    let bad = json!({"groupId":asking_handle,"channelIds":[general],"limits":"yes"});
    assert_eq!(
        answer(&mut asking, "groups.watch", &bad).1["error"],
        "invalid_request"
    );
    let bad = json!({"groupId":asking_handle,"channelIds":[general],"mentions":"yes"});
    assert_eq!(
        answer(&mut asking, "groups.watch", &bad).1["error"],
        "invalid_request"
    );

    for p in [plain, asking] {
        close(p);
    }
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// `groups.names` is advertised, takes only `{"long":true}` and answers it
/// again when repeated; anything else is refused and the session goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_opts_in_to_long_names_only_with_long_true() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_e, stop, task, _group, _ids) = one_group(dir, 1).await;
    let mut p = Pipe::start(dir);
    p.hello();
    assert!(mousse_spaces_client::CAPABILITIES.contains(&"groups.names"));
    for bad in [
        json!({}),
        json!({"long": false}),
        json!({"long": "yes"}),
        json!({"long": true, "roles": true}),
        json!([true]),
    ] {
        assert_eq!(
            p.call("groups.names", &bad)["error"],
            "invalid_request",
            "{bad}"
        );
    }
    for _ in 0..2 {
        assert_eq!(
            p.call("groups.names", &json!({"long": true}))["result"],
            json!({"long": true})
        );
    }
    assert!(p.call("groups.list", &json!({}))["result"]["groups"].is_array());
    p.0.stdin.take();
    p.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A long name round-trips between peers that read long names: only after
/// `groups.names` does the bridge write one, and a bridge that did not opt
/// in reads it shortened.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_long_channel_name_round_trips_only_for_hosts_that_opted_in() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_e, stop, task, _group, _ids) = one_group(dir, 1).await;
    let long = format!("Plans {}", "\u{1f980}".repeat(300));
    let create = |p: &mut Pipe, op: &str, name: &str| {
        let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
        let info = p.call("groups.info", &json!({"groupId":handle}))["result"].clone();
        let input = json!({"groupId":handle,"opId":op,"expectedRevision":info["revision"],
            "name":name,"memberIds":[info["myMemberId"]],"botIds":[]});
        (handle, p.call("groups.channels.create", &input))
    };

    // Without the opt-in: refused before sending, and the session goes on.
    let mut p = Pipe::start(dir);
    p.hello();
    let (_, refused) = create(&mut p, "long-0", &"n".repeat(121));
    assert_eq!(refused["error"], "invalid_name", "{refused}");
    assert!(p.call("groups.list", &json!({}))["result"]["groups"].is_array());
    p.0.stdin.take();
    p.finish();

    // With it: written, and read back whole.
    let mut p = Pipe::start(dir);
    p.hello();
    p.call("groups.names", &json!({"long": true}));
    let (handle, created) = create(&mut p, "long-1", &long);
    let channel = created["result"]["channelId"].clone();
    assert!(channel.is_string(), "{created}");
    let target = json!({"groupId":handle,"channelId":channel});
    let seen = p.call("groups.channels.info", &target)["result"].clone();
    assert_eq!(seen["name"], long);
    p.0.stdin.take();
    p.finish();

    // A host that did not opt in reads it within the old limit.
    let mut p = Pipe::start(dir);
    p.hello();
    let seen = p.call("groups.channels.info", &target)["result"].clone();
    assert_eq!(seen["name"], spaces_core::shortened(&long, 120));
    p.0.stdin.take();
    p.finish();

    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Standard padded base64, for file bytes over the pipe.
fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() {
                A[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    out
}

fn unb64(s: &str) -> Vec<u8> {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for q in s.as_bytes().chunks(4) {
        let pad = q.iter().filter(|c| **c == b'=').count();
        let n = q.iter().fold(0u32, |n, c| {
            (n << 6) | A.iter().position(|a| a == c).unwrap_or(0) as u32
        });
        out.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8][..3 - pad]);
    }
    out
}

/// Over the pipe, as the desktop reads: a file whose stored bytes changed
/// under the server, same length, is refused with `invalid_request` on the
/// read that would complete it, that reply carries no bytes, and the same
/// session then serves an intact file and an open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_file_is_refused_on_its_last_read_and_the_session_goes_on() {
    use sha2::{Digest, Sha256};
    use spaces_core::wire::files::CHUNK;
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (e, stop, task) = serve(store).await;
    provision(dir, &e, 9, &[(g.group, 3)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let general = hex::encode(g.general);
    let send = |p: &mut Pipe, token: &str, name: &str, bytes: &[u8]| -> Value {
        let begun = p.call(
            "groups.files.begin",
            &json!({"groupId": handle, "channelId": general, "name": name,
                "type": "application/octet-stream", "size": bytes.len().to_string(),
                "sha256": hex::encode(Sha256::digest(bytes))}),
        )["result"]
            .clone();
        let id = begun["uploadId"].clone();
        let mut at = 0;
        while at < bytes.len() {
            let end = (at + CHUNK).min(bytes.len());
            let part = p.call(
                "groups.files.part",
                &json!({"uploadId": id, "offset": at.to_string(), "data": b64(&bytes[at..end])}),
            );
            assert_eq!(part["result"]["offset"], json!(end.to_string()), "{part}");
            at = end;
        }
        p.call(
            "groups.send",
            &json!({"groupId": handle, "channelId": general, "clientMessageId": token,
                "text": "", "mentions": [], "files": [id]}),
        )["result"]
            .clone()
    };
    let damaged: Vec<u8> = (0..CHUNK + 100).map(|i| (i % 233) as u8).collect();
    let intact = b"an intact file".to_vec();
    let a = send(&mut p, "d-1", "a.bin", &damaged);
    let b = send(&mut p, "d-2", "b.bin", &intact);
    // The page that carries both signed records.
    let read_page = json!({"groupId": handle, "channelId": general});
    assert!(p.call("groups.open", &read_page)["result"]["messages"].is_array());

    // One byte of the stored last chunk flipped, its length unchanged, while
    // the server runs.
    let file = data
        .path()
        .join("spaces")
        .join(hex::encode(g.group))
        .join("space.sqlite");
    let db = rusqlite::Connection::open(&file).unwrap();
    db.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
    let mut tail: Vec<u8> = db
        .query_row(
            "SELECT bytes FROM file_chunks WHERE start=?",
            [CHUNK as i64],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(tail.len(), 100);
    tail[0] ^= 1;
    db.execute(
        "UPDATE file_chunks SET bytes=? WHERE start=?",
        rusqlite::params![tail, CHUNK as i64],
    )
    .unwrap();
    drop(db);

    let read = |message: &Value, offset: usize| {
        json!({"groupId": handle, "channelId": general, "messageId": message["messageId"],
            "index": 0, "offset": offset.to_string()})
    };
    let first = p.call("groups.files.read", &read(&a, 0));
    assert_eq!(first["result"]["more"], json!(true), "{first}");
    let got = unb64(first["result"]["data"].as_str().unwrap());
    assert_eq!(got.len(), CHUNK);
    // The read that would complete it: refused, and nothing but the error.
    let last = p.call("groups.files.read", &read(&a, CHUNK));
    assert_eq!(last["error"], json!("invalid_request"), "{last}");
    assert!(last.get("result").is_none());
    // What came back is short of the file and matches no complete hash.
    assert!(got.len() < damaged.len());
    assert_ne!(
        hex::encode(Sha256::digest(&got)),
        first["result"]["sha256"].as_str().unwrap()
    );
    // The same session goes on: the intact file reads whole, and an open.
    let whole = p.call("groups.files.read", &read(&b, 0));
    assert_eq!(whole["result"]["more"], json!(false), "{whole}");
    assert_eq!(unb64(whole["result"]["data"].as_str().unwrap()), intact);
    assert!(p.call("groups.open", &read_page)["result"]["messages"].is_array());
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A personal bot record past one owner `send` frame is refused cleanly,
/// `limit`, on add and on save: nothing is stored, the session stays up,
/// and a record that fits still saves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_personal_record_past_one_frame_is_refused_as_limit_and_nothing_changes() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    local_genesis(&store, g.group, g.owner, 3);
    let (e, stop, task) = serve(store).await;
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    provision(dir, &e, 9, &[(g.group, 3)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let group = json!({"groupId":handle});
    let me = p.call("groups.info", &group)["result"]["myMemberId"].clone();
    let add = |p: &mut Pipe, op: &str, mousse: &str, skill: &str| {
        let roster = p.call("groups.personal.list", &group)["result"].clone();
        let add = json!({"groupId":handle,"channelId":hex::encode(g.general),"mousseBotId":mousse,
            "opId":op,"snapshotId":roster["snapshotId"],"rolesVersion":roster["rolesVersion"],
            "digest":"d".repeat(64),
            "admission":{"owner":me,"name":"Notes","about":"","skills":[{"id":"s1","text":skill}],
                "grants":[]}});
        p.call("groups.personal.add", &add)
    };
    // A skill text past one frame (and three times one): `limit`, never
    // `uncertain`, and the session still answers.
    for (op, n) in [("add-1", 20_000), ("add-2", 60_000)] {
        let refused = add(&mut p, op, &format!("bot-{op}"), &"s".repeat(n));
        assert_eq!(refused["error"], "limit", "{refused}");
        assert!(p.call("groups.info", &group)["result"].is_object());
    }
    // One that fits is added; a save that grows it past one frame is
    // refused, `limit`, and its version stays.
    let added = add(&mut p, "add-3", "bot-ok", &"s".repeat(12_000));
    let bot = added["result"]["botId"].clone();
    assert!(bot.is_string(), "{added}");
    let at = json!({"groupId":handle,"botId":bot});
    let r = p.call("groups.rights.read", &at)["result"].clone();
    let save = |p: &mut Pipe, op: &str, r: &Value, about: &str| {
        p.call(
            "groups.rights.save",
            &json!({"groupId":handle,"opId":op,"expectedVersion":r["version"],"botId":bot,
                "rolesVersion":r["rolesVersion"],"about":about,"skills":["s1"],
                "abilities":[{"abilityId":"answer","version":1,"to":[]}]}),
        )
    };
    let refused = save(&mut p, "save-1", &r, &"語".repeat(2000));
    assert_eq!(refused["error"], "limit", "{refused}");
    assert_eq!(
        p.call("groups.rights.read", &at)["result"]["version"],
        r["version"]
    );
    let saved = save(&mut p, "save-2", &r, "Short.");
    assert_eq!(saved["result"]["about"], "Short.", "{saved}");
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A desktop declares in `hello` what its readers take past old caps; the
/// reply names the abilities this build announces (known ones only). A
/// hello without them answers exactly as before, and version 1 cannot
/// declare.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hello_declares_the_known_abilities_only() {
    let data = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(data.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (e, stop, task) = serve(store).await;
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(root.path(), 0o700);
    provision(root.path(), &e, 9, &[(g.group, 3)]);
    let mut p = Pipe::start(root.path());
    let reply = p.call(
        "hello",
        &json!({"version":2,"abilities":["bot-text-uncapped","later-v9","approvals-uncapped"]}),
    );
    assert_eq!(
        reply["result"]["abilities"],
        json!(["approvals-uncapped", "bot-text-uncapped"]),
        "{reply}"
    );
    p.0.stdin.take();
    p.finish();
    let mut v1 = Pipe::start(root.path());
    let refused = v1.call(
        "hello",
        &json!({"version":1,"abilities":["approvals-uncapped"]}),
    );
    assert_eq!(refused["error"], "unsupported", "{refused}");
    v1.0.stdin.take();
    v1.finish();
    let mut plain = Pipe::start(root.path());
    plain.hello();
    plain.0.stdin.take();
    plain.finish();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A personal bot's about and skills pass the old limits (2,000 UTF-16
/// units, 256 skills) once every device of the member announced
/// `bot-text-uncapped`: the desktop declares it in `hello`, the first watch
/// publishes the record, and saves past the limits go through. A record
/// past one frame is still `limit`. Before the announcement they are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bot_text_passes_the_old_limits_once_every_device_announced_it() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    local_genesis(&store, g.group, g.owner, 3);
    let (e, stop, task) = serve(store).await;
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    provision(dir, &e, 9, &[(g.group, 3)]);
    let general = hex::encode(g.general);
    let skills: Vec<Value> = (0..300)
        .map(|i| json!({"id": format!("s{i}"), "text": "t"}))
        .collect();
    let chosen: Vec<String> = (0..300).map(|i| format!("s{i}")).collect();
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let group = json!({"groupId":handle});
    let me = p.call("groups.info", &group)["result"]["myMemberId"].clone();
    let roster = p.call("groups.personal.list", &group)["result"].clone();
    let add = json!({"groupId":handle,"channelId":general,"mousseBotId":"bot-long",
        "opId":"add-1","snapshotId":roster["snapshotId"],"rolesVersion":roster["rolesVersion"],
        "digest":"d".repeat(64),
        "admission":{"owner":me,"name":"Notes","about":"","skills":skills,"grants":[]}});
    let added = p.call("groups.personal.add", &add);
    let bot = added["result"]["botId"].clone();
    assert!(bot.is_string(), "{added}");
    let at = json!({"groupId":handle,"botId":bot});
    let save = |p: &mut Pipe, op: &str, about: &str, skills: &[String]| {
        let r = p.call("groups.rights.read", &at)["result"].clone();
        p.call(
            "groups.rights.save",
            &json!({"groupId":handle,"opId":op,"expectedVersion":r["version"],"botId":bot,
                "rolesVersion":r["rolesVersion"],"about":about,"skills":skills,
                "abilities":[{"abilityId":"answer","version":1,"to":[]}]}),
        )
    };
    // Nothing announced: the old limits hold.
    let refused = save(&mut p, "save-1", &"語".repeat(2001), &[]);
    assert_eq!(refused["error"], "invalid_request", "{refused}");
    let refused = save(&mut p, "save-2", "", &chosen[..257]);
    assert_eq!(refused["error"], "invalid_request", "{refused}");
    p.0.stdin.take();
    p.finish();

    // A desktop whose readers take more declares it; it is announced in the
    // owner stream after the first watch.
    let mut p = Pipe::start(dir);
    let hello = p.call(
        "hello",
        &json!({"version":2,"abilities":["bot-text-uncapped"]}),
    );
    assert_eq!(
        hello["result"]["abilities"],
        json!(["bot-text-uncapped"]),
        "{hello}"
    );
    let watch = json!({"groupId":handle,"channelIds":[general],"uncapped":true});
    assert!(p.call("groups.watch", &watch)["result"].is_object());
    let told = events_until(&mut p, |e| e["reason"] == "uncapped").pop();
    assert_eq!(told.unwrap()["uncapped"]["botText"], true);
    close(p);
    // The record stays in the owner stream: a later session, with no watch
    // running, reads it.
    let mut p = Pipe::start(dir);
    p.hello();
    // Past the old limits (2,001 non-Latin units and 257 skills), then
    // three times the about and every skill: saved and read back whole.
    for (op, long, k) in [
        ("save-3", "語".repeat(2001), 257),
        ("save-4", "a".repeat(6000), 300),
    ] {
        let saved = save(&mut p, op, &long, &chosen[..k]);
        assert_eq!(saved["result"]["about"], json!(long), "{saved}");
    }
    // Still bounded by one frame.
    let huge = save(&mut p, "save-5", &"語".repeat(20_000), &[]);
    assert_eq!(huge["error"], "limit", "{huge}");
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Long texts over stdio (`parts-v1`, Stage L, #208). A server without long
/// bodies gets `limit` before anything is sent and the connection stays up;
/// once the same server echoes `parts-v1`, an opted-in watch reports
/// `longBody` and the change, a long text commits once even when sent again,
/// `groups.open` shows it whole, and an older reader sees the lead-in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_long_text_round_trips_once_and_old_peers_see_the_lead_in() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let data = tempfile::tempdir().unwrap();
    let g = atlas_with_jo(data.path());
    let server = Loopback::new();
    let store = || Service::open(data.path()).unwrap();
    let (e, stop, task) = server
        .serve_without_parts("127.0.0.1:0".parse().unwrap(), store(), key(2).public_key())
        .await;
    let addr = e.address.loopback().unwrap();
    provision(dir, &e, 9, &[(g.group, 3)]);
    let general = hex::encode(g.general);
    let mut body = String::new();
    while body.len() <= 40_000 {
        body.push_str("Long line é 😀\n");
    }
    let mut p = Pipe::start(dir);
    p.hello();
    let handle =
        answer(&mut p, "groups.list", &json!({})).1["result"]["groups"][0]["groupId"].clone();
    let watch = json!({"groupId":handle,"channelIds":[general],"limits":true});
    let send = |id: &str, text: &str| {
        json!({"groupId":handle,"channelId":general,"clientMessageId":id,"text":text,
            "mentions":[]})
    };

    // No long bodies yet: refused locally; the connection still sends.
    let (_, reply) = answer(&mut p, "groups.watch", &watch);
    assert_eq!(reply["result"]["limits"]["longBody"], false, "{reply}");
    assert_eq!(
        answer(&mut p, "groups.send", &send("long-0", &body)).1["error"],
        "limit"
    );
    let (_, sent) = answer(&mut p, "groups.send", &send("short-1", "Hi"));
    assert_eq!(sent["result"]["sequence"], "1", "{sent}");

    // The same server comes back with long bodies.
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    let (_, stop, task) = server.serve(addr, store(), key(2).public_key()).await;
    let (_, reply) = answer(&mut p, "groups.watch", &watch);
    assert_eq!(reply["result"]["limits"]["longBody"], true, "{reply}");
    let changed = events_until(&mut p, |e| e["reason"] == "capabilities");
    assert_eq!(
        changed.last().unwrap()["limits"],
        json!({"unbounded":true,"longBody":true})
    );

    let (_, first) = answer(&mut p, "groups.send", &send("long-1", &body));
    assert_eq!(first["result"]["sequence"], "2", "{first}");
    // Sent again (a lost reply): rebuilt from the outbox, the same message.
    let (_, again) = answer(&mut p, "groups.send", &send("long-1", &body));
    assert_eq!(again["result"], first["result"]);

    let open = json!({"groupId":handle,"channelId":general,"includeMeta":true});
    let (_, page) = answer(&mut p, "groups.open", &open);
    let messages = page["result"]["messages"].as_array().unwrap().clone();
    assert_eq!(messages.len(), 2, "{page}");
    assert_eq!(messages[1]["text"], json!(body));

    // An older reader: the bounded lead-in.
    let mut old = e.clone();
    old.declare_features = false;
    let mina = key(3);
    let mut reader = old.open(&mina, g.group).await.unwrap();
    let rows = reader.history(g.general, None).await.unwrap().rows;
    let lead = rows.iter().find(|r| r.seq == 2).unwrap();
    assert!(lead.body.is_none());
    let text = &lead.message.text;
    assert!(text.len() <= spaces_core::wire::MESSAGE);
    assert!(text.ends_with(spaces_core::wire::body::CONTINUATION));
    assert!(body.starts_with(&text[..text.len() - spaces_core::wire::body::CONTINUATION.len()]));

    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A role name has no character limit for a host that opted in, as every
/// other name: saved and listed whole. A host that did not opt in gets
/// `invalid_name` past 64 characters and lists it shortened to 64.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_long_role_name_round_trips_only_for_hosts_that_opted_in() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_e, stop, task, _group, _ids) = one_group(dir, 1).await;
    let long = format!("Reviewers {}", "\u{1f980}".repeat(300));
    let save = |p: &mut Pipe, op: &str, name: &str| {
        let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
        let at = json!({"groupId":handle});
        let version = p.call("groups.roles.list", &at)["result"]["version"].clone();
        let me = p.call("groups.info", &at)["result"]["myMemberId"].clone();
        let input = json!({"groupId":handle,"opId":op,"expectedVersion":version,
            "name":name,"memberIds":[me]});
        (at, p.call("groups.roles.save", &input))
    };

    let mut p = Pipe::start(dir);
    p.hello();
    let (_, refused) = save(&mut p, "role-0", &"r".repeat(65));
    assert_eq!(refused["error"], "invalid_name", "{refused}");
    p.0.stdin.take();
    p.finish();

    let mut p = Pipe::start(dir);
    p.hello();
    p.call("groups.names", &json!({"long": true}));
    let (at, saved) = save(&mut p, "role-1", &long);
    assert_eq!(saved["result"]["roles"][0]["name"], long, "{saved}");
    let listed = p.call("groups.roles.list", &at)["result"].clone();
    assert_eq!(listed["roles"][0]["name"], long);
    p.0.stdin.take();
    p.finish();

    let mut p = Pipe::start(dir);
    p.hello();
    let listed = p.call("groups.roles.list", &at)["result"].clone();
    assert_eq!(
        listed["roles"][0]["name"],
        spaces_core::shortened(&long, 64)
    );
    p.0.stdin.take();
    p.finish();

    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Send `op` and return its own reply, past any event pushed meanwhile
/// (each opted-in watch may push `groups.changed` reason `uncapped`).
fn reply_past_events(p: &mut Pipe, op: &str, input: &Value) -> Value {
    p.write(op, input);
    let id = p.1;
    tokio::task::block_in_place(|| loop {
        let frame = p.next_frame();
        if frame["re"] == id {
            break frame;
        }
    })
}

/// A host that sent a plain `hello` finds `groups.abilities` and
/// `groups.uncapped` among the capabilities, and declares with the op, all
/// in one session: the known names it takes (unknown ones dropped) are
/// announced after the next watch, and told on every watch as `uncapped`, with
/// which the reply does not wait; malformed input is refused and changes nothing;
/// an empty list withdraws them after the next watch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_declares_abilities_with_the_op_and_the_next_watch_announces() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    local_genesis(&store, g.group, g.owner, 3);
    let (e, stop, task) = serve(store).await;
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    provision(dir, &e, 9, &[(g.group, 3)]);
    let general = hex::encode(g.general);
    for marker in ["groups.abilities", "groups.uncapped"] {
        assert!(
            mousse_spaces_client::CAPABILITIES.contains(&marker),
            "{marker}"
        );
    }

    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let watch = json!({"groupId":handle,"channelIds":[general],"uncapped":true});
    let malformed = [
        json!({}),
        json!({"abilities": "bot-text-uncapped"}),
        json!({"abilities": [1]}),
        json!({"abilities": ["approvals-uncapped", null]}),
        json!({"abilities": [], "more": true}),
        json!(["bot-text-uncapped"]),
    ];
    let both = json!({"approvals": true, "botText": true});
    let none = json!({"approvals": false, "botText": false});

    let told = |p: &mut Pipe| {
        let watched = reply_past_events(p, "groups.watch", &watch)["result"].clone();
        assert!(watched["watchId"].is_string(), "{watched}");
        assert!(watched.get("uncapped").is_none(), "{watched}");
        let ours = |e: &Value| e["reason"] == "uncapped" && e["watchId"] == watched["watchId"];
        events_until(p, ours).pop().unwrap()["uncapped"].clone()
    };

    // Both declared, one unknown name dropped: announced after the next watch.
    let declared = reply_past_events(
        &mut p,
        "groups.abilities",
        &json!({"abilities": ["bot-text-uncapped", "later-v9", "approvals-uncapped"]}),
    );
    assert_eq!(
        declared["result"],
        json!({"abilities": ["approvals-uncapped", "bot-text-uncapped"]}),
        "{declared}"
    );
    assert_eq!(told(&mut p), both);

    // Malformed input is refused, and what was declared stays as it was.
    for bad in &malformed {
        let refused = reply_past_events(&mut p, "groups.abilities", bad);
        assert_eq!(refused["error"], "invalid_request", "{bad} {refused}");
    }
    assert_eq!(told(&mut p), both);

    // An empty list, in the same session, withdraws both at the next watch.
    let emptied = reply_past_events(&mut p, "groups.abilities", &json!({"abilities": []}));
    assert_eq!(emptied["result"], json!({"abilities": []}), "{emptied}");
    assert_eq!(told(&mut p), none);
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A watch answers as soon as its events come. What it still owes its Group
/// comes after: when it fails the events go on and the next watch owes it
/// again, requests that never stop do not hold it off, and a request waits
/// for one thing of it at most.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_answers_first_and_then_does_what_it_owes() {
    let root = tempfile::tempdir().unwrap();
    let g = atlas_with_jo(root.path());
    let store = Service::open(root.path()).unwrap();
    local_genesis(&store, g.group, g.owner, 3);
    let (e, stop, task, relay) = serve_relayed(store).await;
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    provision(dir, &e, 9, &[(g.group, 3)]);
    let general = hex::encode(g.general);
    let mut p = Pipe::start(dir);
    let hello = json!({"version":2,"abilities":["approvals-uncapped","bot-text-uncapped"]});
    assert!(p.call("hello", &hello)["result"].is_object());
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let group = json!({"groupId":handle});
    p.call("groups.info", &group);
    let watch = json!({"groupId":handle,"channelIds":[general],"uncapped":true});
    let none = json!({"approvals": false, "botText": false});
    let both = json!({"approvals": true, "botText": true});

    // A connection of its own (4), whether private work is available (the
    // directory and the owner, together), and the watch.
    let before = (relay.connections(), relay.answers());
    let watched = p.call("groups.watch", &watch)["result"].clone();
    let asked = (relay.connections() - before.0, relay.answers() - before.1);
    assert!(watched.get("uncapped").is_none(), "{watched}");
    assert_eq!(asked, (1, 6), "before the watch answered");

    // The server goes away while the abilities are read: the old caps hold.
    // The watch goes on, and a message comes.
    relay.cut(2);
    relay.count_from_now();
    relay.wait_for_cut().await;
    let jo = key(4);
    let mut jo = e.open(&jo, g.group).await.unwrap();
    let draft = jo.prepare(g.general, "Hello").unwrap();
    let sent = jo.transmit(&draft).await.unwrap();
    sent.acknowledge().await.unwrap();
    let events = events_until(&mut p, |e| e["reason"] == "message");
    let told: Vec<_> = events.iter().filter(|e| !e["uncapped"].is_null()).collect();
    assert_eq!(told.len(), 1, "{events:?}");
    assert_eq!(told[0]["uncapped"], none);
    assert_eq!(events.last().unwrap()["watchId"], watched["watchId"]);

    // The next watch, with requests that never stop.
    let watched = reply_past_events(&mut p, "groups.watch", &watch)["result"].clone();
    let mut told = None;
    for _ in 0..60 {
        let (_, events) = call_watching(&mut p, "groups.info", &group);
        told = events.into_iter().find(|e| e["reason"] == "uncapped");
        if told.is_some() {
            break;
        }
    }
    let told = told.expect("held off by requests that never stop");
    assert_eq!(told["uncapped"], both);
    assert_eq!(told["watchId"], watched["watchId"]);
    relay.quiet().await;

    // A request that comes while the abilities are read is answered before
    // the cards are looked for.
    reply_past_events(&mut p, "groups.watch", &watch);
    relay.hold(1, std::time::Duration::from_millis(300));
    relay.count_from_now();
    relay.wait_for_hold().await;
    reply_past_events(&mut p, "groups.info", &group);
    let answered = relay.answers();
    relay.quiet().await;
    assert!(relay.answers() > answered, "the cards went first");
    close(p);

    // Started again, nothing is read yet. The reply does not say the old caps
    // hold: a pending draft is asked for at once, and one found too long for
    // them is over.
    let mut p = Pipe::start(dir);
    assert!(p.call("hello", &hello)["result"].is_object());
    let watched = p.call("groups.watch", &watch)["result"].clone();
    assert!(watched["watchId"].is_string(), "{watched}");
    assert!(watched.get("uncapped").is_none(), "{watched}");
    let told = events_until(&mut p, |e| e["reason"] == "uncapped").pop();
    assert_eq!(told.unwrap()["uncapped"], both);

    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Each Group has one connection, which outlives the server's idle limit of
/// 60 s and ends when the Group is left or the client goes away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_group_keeps_one_connection_until_it_is_left_or_the_client_ends() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let mut groups = Vec::new();
    for (n, name) in [(1, "Atlas"), (2, "Beta")] {
        let g = store.create(&key(3), [n; 16], name, "Mina").unwrap();
        let admit = Command::Admit {
            display: "Jo".into(),
            admin: false,
            key: key(4).public_key(),
        };
        let session = store.session(g.group, &key(3)).unwrap();
        session.apply([7; 16], 1, admit).unwrap();
        groups.push((g.group, 4));
    }
    let (e, stop, task, relay) = serve_relayed(store).await;
    let start = |dir: &Path, profile| {
        #[cfg(unix)]
        protect(dir, 0o700);
        provision(dir, &e, profile, &groups);
        let mut p = Pipe::start(dir);
        p.hello();
        assert_eq!(reachable(&mut p), ["Atlas", "Beta"]);
        p
    };
    let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut p = start(first.path(), 9);
    assert_eq!(relay.connections(), 2);
    // Another profile, of the same device keys, has connections of its own.
    let other = start(second.path(), 8);
    assert_eq!(relay.connections(), 4);
    close(other);
    relay.left_open(2).await;

    tokio::time::sleep(std::time::Duration::from_secs(62)).await;
    assert_eq!(reachable(&mut p), ["Atlas", "Beta"]);
    assert_eq!(relay.connections(), 4);

    let page = p.call("groups.list", &json!({}))["result"].clone();
    let handle = &page["groups"][0]["groupId"];
    let info = p.call("groups.info", &json!({"groupId":handle}))["result"].clone();
    let leave = json!({"groupId":handle,"opId":"leave-1","expectedRevision":info["revision"]});
    let left = p.call("groups.leave", &leave);
    assert!(left["result"].is_object(), "{left}");
    relay.left_open(1).await;
    assert_eq!(relay.connections(), 4);

    // The kept connection does not hold the client back.
    let began = std::time::Instant::now();
    close(p);
    assert!(began.elapsed() < std::time::Duration::from_secs(2));
    relay.left_open(0).await;
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A reply checked at one revision (`expectedRevision`) is refused once the
/// Group has moved on, and nothing is kept: the same opId goes once its
/// readers are checked again, and a repeat then answers from its receipt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guarded_reply_commits_only_at_the_revision_it_names() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_e, stop, task, _group, ids, mut p, handle, bot, _) = bot_group(dir).await;
    answer_everyone(&mut p, &handle, &bot);
    let general = hex::encode(ids[0]);
    let asked = mention(&mut p, &handle, &general, &bot, "ask-1");
    let checked = p.call("groups.info", &json!({"groupId":handle}))["result"]["revision"].clone();
    // A bot joins the Group meanwhile: it reads #general.
    let register = json!({"groupId":handle,"opId":"bot-2","expectedRevision":checked,
        "name":"Other"});
    assert!(p.call("groups.bots.register", &register)["result"].is_object());
    let now = p.call("groups.info", &json!({"groupId":handle}))["result"]["revision"].clone();
    assert_ne!(now, checked);

    let reply = json!({"groupId":handle,"botId":bot,"opId":"reply-1","channelId":general,
        "text":"On it","replyTo":asked,"expectedRevision":checked});
    assert_eq!(
        p.call("groups.bots.reply", &reply)["error"],
        "stale_revision"
    );
    let status = json!({"groupId":handle,"botId":bot,"opId":"reply-1"});
    assert_eq!(
        p.call("groups.bots.reply.status", &status)["error"],
        "unknown_operation"
    );
    let mut again = reply.clone();
    again["expectedRevision"] = now;
    let sent = p.call("groups.bots.reply", &again)["result"].clone();
    assert_eq!(sent["messageId"].as_str().unwrap().len(), 32, "{sent}");
    assert_eq!(p.call("groups.bots.reply", &reply)["result"], sent);

    // Only a plain decimal, and only with the mention it answers.
    for bad in [json!("01"), json!("-1"), json!(""), json!(7)] {
        let mut odd = reply.clone();
        odd["opId"] = json!("reply-2");
        odd["expectedRevision"] = bad;
        assert_eq!(
            p.call("groups.bots.reply", &odd)["error"],
            "invalid_request"
        );
    }
    let mut unanswered = again.clone();
    unanswered["opId"] = json!("reply-3");
    unanswered.as_object_mut().unwrap().remove("replyTo");
    assert_eq!(
        p.call("groups.bots.reply", &unanswered)["error"],
        "invalid_request"
    );
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A reply kept in flight, as after a lost acknowledgement, is retried under
/// its opId at a revision that is no longer the Group's: refused, with its
/// row kept, then sent once at the new revision as the same message. A reply
/// whose earlier try landed meanwhile is answered from its status, whatever
/// revision the retry names, and never posted twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guarded_retry_of_a_reply_in_flight_is_posted_once() {
    use sha2::Digest;
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (e, stop, task, group, ids, mut p, handle, bot, _) = bot_group(dir).await;
    answer_everyone(&mut p, &handle, &bot);
    let general = hex::encode(ids[0]);
    let asked = mention(&mut p, &handle, &general, &bot, "ask-1");
    let asked_id: [u8; 16] = hex::decode(asked.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let checked = p.call("groups.info", &json!({"groupId":handle}))["result"]["revision"].clone();
    close(p);
    let scope = handle.as_str().unwrap();
    let bot_id: [u8; 16] = hex::decode(bot.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let secret: Vec<u8> = database(dir)
        .query_row("SELECT secret FROM bot_keys WHERE bot=?", [bot_id], |r| {
            r.get(0)
        })
        .unwrap();
    let bot_key =
        mousse_net_core::identity::SoftwareKey::from_secret_bytes(&secret.try_into().unwrap())
            .unwrap();
    let mut runner = e.open_bot(&bot_key, group).await.unwrap();
    let in_flight = runner.prepare_reply(ids[0], REPLY, vec![]).unwrap();
    let landed = runner.prepare_reply(ids[0], REPLY, vec![]).unwrap();
    // Both were kept before they were sent, as `groups.bots.reply` keeps them.
    let db = database(dir);
    for (op, draft) in [("reply-1", &in_flight), ("reply-2", &landed)] {
        db.execute(
            "INSERT INTO bot_replies(scope,bot,op_id,channel,digest,message,draft)
             VALUES(?,?,?,?,?,?,?)",
            rusqlite::params![
                scope,
                bot_id,
                op,
                ids[0],
                sha2::Sha256::new()
                    .chain_update(b"mousse reply to v1")
                    .chain_update(asked_id)
                    .chain_update(REPLY)
                    .finalize()
                    .to_vec(),
                draft.id(),
                draft.outline().encode()
            ],
        )
        .unwrap();
    }
    drop(db);
    // The earlier try of reply-2 commits after its acknowledgement was lost.
    runner
        .transmit_reply(&landed, Some(asked_id))
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    drop(runner);

    let mut p = Pipe::start(dir);
    p.hello();
    // The Group moves on: another bot joins and reads #general.
    let register = json!({"groupId":handle,"opId":"bot-2","expectedRevision":checked,
        "name":"Other"});
    assert!(p.call("groups.bots.register", &register)["result"].is_object());
    let now = p.call("groups.info", &json!({"groupId":handle}))["result"]["revision"].clone();
    let reply = |op: &str, rev: &Value| {
        json!({"groupId":handle,"botId":bot,"opId":op,"channelId":general,
            "text":REPLY,"replyTo":asked,"expectedRevision":rev})
    };
    let refused = p.call("groups.bots.reply", &reply("reply-1", &checked));
    assert_eq!(refused["error"], "stale_revision", "{refused}");
    // The client holds its database exclusively: read it once it is closed.
    close(p);
    let kept = "SELECT count(*) FROM bot_replies WHERE op_id='reply-1' AND seq IS NULL";
    assert_eq!(count(dir, kept), 1);
    let mut p = Pipe::start(dir);
    p.hello();
    let sent = p.call("groups.bots.reply", &reply("reply-1", &now))["result"].clone();
    assert_eq!(
        sent["messageId"],
        json!(hex::encode(in_flight.id())),
        "{sent}"
    );
    let answered = p.call("groups.bots.reply", &reply("reply-2", &checked))["result"].clone();
    assert_eq!(
        answered["messageId"],
        json!(hex::encode(landed.id())),
        "{answered}"
    );
    let page = p.call(
        "groups.open",
        &json!({"groupId":handle,"channelId":general}),
    )["result"]
        .clone();
    let posted = page["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["text"] == REPLY)
        .count();
    assert_eq!(posted, 2, "{page}");
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A server from before `guarded-send-v1` gets no guarded reply: it is
/// `unsupported` before anything is sent or kept, and the same opId still
/// goes unguarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_server_gets_no_guarded_reply() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (e, stop, task) = Loopback::new()
        .serve_without_guarded("127.0.0.1:0".parse().unwrap(), store, key(2).public_key())
        .await;
    provision(dir, &e, 9, &[(g.group, 3)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let info = p.call("groups.info", &json!({"groupId":handle}))["result"].clone();
    let register = json!({"groupId":handle,"opId":"bot-1","expectedRevision":info["revision"],
        "name":"Helper"});
    let bot = p.call("groups.bots.register", &register)["result"]["botId"].clone();
    let feed = json!({"groupId":handle,"botId":bot});
    assert!(p.call("groups.bots.mentions", &feed)["result"].is_object());
    answer_everyone(&mut p, &handle, &bot);
    let general = hex::encode(g.general);
    let asked = mention(&mut p, &handle, &general, &bot, "ask-1");
    let now = p.call("groups.info", &json!({"groupId":handle}))["result"]["revision"].clone();
    let guarded = json!({"groupId":handle,"botId":bot,"opId":"reply-1","channelId":general,
        "text":"On it","replyTo":asked,"expectedRevision":now});
    assert_eq!(
        p.call("groups.bots.reply", &guarded)["error"],
        "unsupported"
    );
    // The client holds its database exclusively: read it once it is closed.
    close(p);
    assert_eq!(count(dir, "SELECT count(*) FROM bot_replies"), 0);
    let mut p = Pipe::start(dir);
    p.hello();
    let mut plain = guarded.clone();
    plain.as_object_mut().unwrap().remove("expectedRevision");
    assert!(p.call("groups.bots.reply", &plain)["result"].is_object());
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A message posted as its owner, checked at one revision, is refused once
/// the Group moved on and its draft is kept: the same `clientMessageId` then
/// goes once at the new revision, and a repeat is answered from its receipt.
/// Only one copy is ever in the channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guarded_send_goes_once_at_the_revision_it_names() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let (_e, stop, task, _group, ids, mut p, handle, _bot, _) = bot_group(dir).await;
    let general = hex::encode(ids[0]);
    let checked = p.call("groups.info", &json!({"groupId":handle}))["result"]["revision"].clone();
    // Another bot joins the Group meanwhile: it reads #general.
    let register = json!({"groupId":handle,"opId":"bot-2","expectedRevision":checked,
        "name":"Other"});
    assert!(p.call("groups.bots.register", &register)["result"].is_object());
    let now = p.call("groups.info", &json!({"groupId":handle}))["result"]["revision"].clone();
    let send = |rev: &Value| {
        json!({"groupId":handle,"channelId":general,"clientMessageId":"summary-1",
            "text":"Summary","mentions":[],"expectedRevision":rev})
    };
    let refused = p.call("groups.send", &send(&checked));
    assert_eq!(refused["error"], "stale_revision", "{refused}");
    // The client holds its database exclusively: read it once it is closed.
    close(p);
    assert_eq!(
        count(dir, "SELECT count(*) FROM drafts WHERE seq IS NULL"),
        1
    );
    let mut p = Pipe::start(dir);
    p.hello();
    let sent = p.call("groups.send", &send(&now))["result"].clone();
    assert!(sent["messageId"].is_string(), "{sent}");
    assert_eq!(p.call("groups.send", &send(&checked))["result"], sent);
    let page = p.call(
        "groups.open",
        &json!({"groupId":handle,"channelId":general}),
    )["result"]
        .clone();
    let copies = page["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["text"] == "Summary")
        .count();
    assert_eq!(copies, 1, "{page}");
    close(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// A server from before `guarded-send-v1` gets no guarded message: it is
/// `unsupported` before anything is sent or kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_server_gets_no_guarded_send() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    #[cfg(unix)]
    protect(dir, 0o700);
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (e, stop, task) = Loopback::new()
        .serve_without_guarded("127.0.0.1:0".parse().unwrap(), store, key(2).public_key())
        .await;
    provision(dir, &e, 9, &[(g.group, 3)]);
    let mut p = Pipe::start(dir);
    p.hello();
    let handle = p.call("groups.list", &json!({}))["result"]["groups"][0]["groupId"].clone();
    let now = p.call("groups.info", &json!({"groupId":handle}))["result"]["revision"].clone();
    let send = json!({"groupId":handle,"channelId":hex::encode(g.general),
        "clientMessageId":"summary-1","text":"Summary","mentions":[],"expectedRevision":now});
    assert_eq!(p.call("groups.send", &send)["error"], "unsupported");
    close(p);
    assert_eq!(count(dir, "SELECT count(*) FROM drafts"), 0);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}
