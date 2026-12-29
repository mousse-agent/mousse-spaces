//! Files through the bridge against a real single-server Group: features,
//! begin/part/read, a send with files and no text, a retry with new uploads
//! answering the first receipt, another file list conflicting, and an empty
//! file. Written without a local build; CI runs it.
use crate::{Enrollment, Operation, Profile};
use common::{key, serve};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spaces_core::{wire::files::CHUNK, Command};
use spaces_store::Service;

#[path = "../../tests/common/mod.rs"]
#[allow(clippy::duplicate_mod)]
mod common;

async fn call(p: &mut Profile, op: Operation, input: Value) -> Result<Value, &'static str> {
    p.request(op, &input.to_string())
        .await
        .map_err(|e| e.code())
}

async fn upload(p: &mut Profile, handle: &str, general: &str, name: &str, bytes: &[u8]) -> String {
    let begun = call(
        p,
        Operation::FilesBegin,
        json!({"groupId": handle, "channelId": general, "name": name, "type": "image/png",
            "size": bytes.len().to_string(), "sha256": hex::encode(Sha256::digest(bytes))}),
    )
    .await
    .unwrap();
    let id = begun["uploadId"].as_str().unwrap().to_owned();
    let mut at: usize = begun["offset"].as_str().unwrap().parse().unwrap();
    while at < bytes.len() {
        let end = (at + CHUNK).min(bytes.len());
        let part = call(
            p,
            Operation::FilesPart,
            json!({"uploadId": id, "offset": at.to_string(),
                "data": super::files::encode(&bytes[at..end])}),
        )
        .await
        .unwrap();
        // The reply names the end of the piece just stored.
        assert_eq!(part["offset"], json!(end.to_string()));
        assert_eq!(part["complete"], json!(end == bytes.len()));
        at = end;
    }
    id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn files_through_the_bridge_send_retry_and_read() {
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let mina_session = store.session(g.group, &key(3)).unwrap();
    mina_session
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Jo".into(),
                key: key(4).public_key(),
                admin: false,
            },
        )
        .unwrap();
    drop(store);
    let (endpoint, stop, server) = serve(Service::open(data.path()).unwrap()).await;
    let roots: Vec<tempfile::TempDir> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    #[cfg(unix)]
    for r in &roots {
        common::protect(r.path(), 0o700);
    }
    let open = |root: &std::path::Path, id: u8, signer: u8| {
        Profile::open(
            root,
            [id; 16],
            endpoint.clone(),
            vec![Enrollment {
                group: g.group,
                signer: Box::new(key(signer)),
            }],
        )
        .unwrap()
    };
    let general = hex::encode(g.general);
    let mut mina = open(roots[0].path(), 9, 3);
    let listed = call(&mut mina, Operation::List, json!({})).await.unwrap();
    let handle = listed["groups"][0]["groupId"].as_str().unwrap().to_owned();

    let features = call(&mut mina, Operation::Features, json!({"groupId": handle}))
        .await
        .unwrap();
    for method in super::files::METHODS {
        assert!(features["methods"]
            .as_array()
            .unwrap()
            .contains(&json!(method)));
        assert!(crate::CAPABILITIES.contains(&method));
    }

    let bytes: Vec<u8> = (0..CHUNK + 5).map(|i| (i % 249) as u8).collect();
    let first = upload(&mut mina, &handle, &general, "plan.png", &bytes).await;
    let send = |uploads: Vec<&str>| {
        json!({"groupId": handle, "channelId": general, "clientMessageId": "files-1",
            "text": "", "mentions": [], "files": uploads})
    };
    let receipt = call(&mut mina, Operation::Send, send(vec![&first]))
        .await
        .unwrap();
    // A restart: the same bytes uploaded again under a new ID, the same
    // clientMessageId: the first receipt.
    let again = upload(&mut mina, &handle, &general, "plan.png", &bytes).await;
    assert_ne!(again, first);
    assert_eq!(
        call(&mut mina, Operation::Send, send(vec![&again]))
            .await
            .unwrap(),
        receipt
    );
    // A lost reply retried with the very same upload IDs: the same receipt.
    assert_eq!(
        call(&mut mina, Operation::Send, send(vec![&first]))
            .await
            .unwrap(),
        receipt
    );
    // Another file list under that clientMessageId: id_conflict.
    let other = upload(&mut mina, &handle, &general, "other.png", b"other").await;
    assert_eq!(
        call(&mut mina, Operation::Send, send(vec![&other])).await,
        Err("id_conflict")
    );

    // Jo reads it back in two pieces and checks the hash.
    let mut jo = open(roots[1].path(), 8, 4);
    let opened = call(
        &mut jo,
        Operation::Open,
        json!({"groupId": handle, "channelId": general}),
    )
    .await
    .unwrap();
    let row = opened["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["messageId"] == receipt["messageId"])
        .unwrap()
        .clone();
    assert_eq!(row["fallback"], json!(true));
    assert_eq!(row["files"][0]["name"], json!("plan.png"));
    assert_eq!(row["files"][0]["size"], json!(bytes.len().to_string()));
    let message = receipt["messageId"].as_str().unwrap().to_owned();
    let mut got = Vec::new();
    loop {
        let piece = call(
            &mut jo,
            Operation::FilesRead,
            json!({"groupId": handle, "channelId": general, "messageId": message,
                "index": 0, "offset": got.len().to_string()}),
        )
        .await
        .unwrap();
        got.extend(super::files::decode(piece["data"].as_str().unwrap()).unwrap());
        if piece["more"] == json!(false) {
            assert_eq!(piece["sha256"], json!(hex::encode(Sha256::digest(&bytes))));
            break;
        }
    }
    assert_eq!(got, bytes);

    // The same bytes twice under one name (one upload, named twice), and
    // under two names (two uploads), each in one message.
    let small = b"same bytes".to_vec();
    let same = upload(&mut mina, &handle, &general, "same.png", &small).await;
    assert_eq!(
        upload(&mut mina, &handle, &general, "same.png", &small).await,
        same
    );
    let one = upload(&mut mina, &handle, &general, "one.png", &small).await;
    let two = upload(&mut mina, &handle, &general, "two.png", &small).await;
    assert_ne!(one, two);
    let twice = |token: &str, uploads: Vec<&str>| {
        json!({"groupId": handle, "channelId": general, "clientMessageId": token,
            "text": "", "mentions": [], "files": uploads})
    };
    let r1 = call(
        &mut mina,
        Operation::Send,
        twice("twice-1", vec![&same, &same]),
    )
    .await
    .unwrap();
    let r2 = call(
        &mut mina,
        Operation::Send,
        twice("twice-2", vec![&one, &two]),
    )
    .await
    .unwrap();
    assert_eq!(
        call(
            &mut mina,
            Operation::Send,
            twice("twice-1", vec![&same, &same])
        )
        .await
        .unwrap(),
        r1
    );
    let opened = call(
        &mut jo,
        Operation::Open,
        json!({"groupId": handle, "channelId": general}),
    )
    .await
    .unwrap();
    let names = |receipt: &Value| -> Vec<Value> {
        let row = opened["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["messageId"] == receipt["messageId"])
            .unwrap();
        row["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["name"].clone())
            .collect()
    };
    assert_eq!(names(&r1), [json!("same.png"), json!("same.png")]);
    assert_eq!(names(&r2), [json!("one.png"), json!("two.png")]);
    for receipt in [&r1, &r2] {
        let piece = call(
            &mut jo,
            Operation::FilesRead,
            json!({"groupId": handle, "channelId": general,
                "messageId": receipt["messageId"], "index": 1, "offset": "0"}),
        )
        .await
        .unwrap();
        assert_eq!(
            super::files::decode(piece["data"].as_str().unwrap()).unwrap(),
            small
        );
    }

    // An empty file: offset 0 and complete at begin, no part.
    let empty = call(
        &mut mina,
        Operation::FilesBegin,
        json!({"groupId": handle, "channelId": general, "name": "empty.txt",
            "type": "text/plain", "size": "0", "sha256": hex::encode(Sha256::digest(b""))}),
    )
    .await
    .unwrap();
    assert_eq!(
        (empty["offset"].clone(), empty["complete"].clone()),
        (json!("0"), json!(true))
    );
    let sent = call(
        &mut mina,
        Operation::Send,
        json!({"groupId": handle, "channelId": general, "clientMessageId": "files-2",
            "text": "an empty one", "mentions": [], "files": [empty["uploadId"]]}),
    )
    .await;
    assert!(sent.is_ok(), "{sent:?}");
    // A send with neither text nor files stays invalid.
    assert_eq!(
        call(
            &mut mina,
            Operation::Send,
            json!({"groupId": handle, "channelId": general, "clientMessageId": "files-3",
                "text": " ", "mentions": []}),
        )
        .await,
        Err("invalid_request")
    );
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

/// Rows of `file_uploads` whose name holds `mark`; none once a send is
/// acknowledged or the text is wiped.
fn names(p: &Profile, mark: &str) -> i64 {
    p.db.query_row(
        "SELECT count(*) FROM file_uploads WHERE instr(name,?)>0",
        [mark],
        |r| r.get(0),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_names_go_with_the_receipt_and_later_retries_need_no_server() {
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    drop(store);
    let (endpoint, stop, server) = serve(Service::open(data.path()).unwrap()).await;
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(root.path(), 0o700);
    let open = || {
        Profile::open(
            root.path(),
            [9; 16],
            endpoint.clone(),
            vec![Enrollment {
                group: g.group,
                signer: Box::new(key(3)),
            }],
        )
        .unwrap()
    };
    let general = hex::encode(g.general);
    let mut mina = open();
    let listed = call(&mut mina, Operation::List, json!({})).await.unwrap();
    let handle = listed["groups"][0]["groupId"].as_str().unwrap().to_owned();
    const MARK: &str = "SENTINEL-7f3a";
    let send = |token: &str, uploads: Vec<&str>| {
        json!({"groupId": handle, "channelId": general, "clientMessageId": token,
            "text": "", "mentions": [], "files": uploads})
    };

    // Acknowledged: no name of its files stays here.
    let a = upload(&mut mina, &handle, &general, &format!("{MARK}-a.png"), b"a").await;
    assert_eq!(names(&mina, MARK), 1);
    let first = call(&mut mina, Operation::Send, send("names-1", vec![&a]))
        .await
        .unwrap();
    assert_eq!(names(&mina, MARK), 0);

    // The reply is lost before the receipt is saved: the rows stay, and the
    // retry sends the same record again and gets the first receipt.
    let b = upload(&mut mina, &handle, &general, &format!("{MARK}-b.png"), b"b").await;
    mina.db
        .execute_batch(
            "CREATE TRIGGER interrupt_ack BEFORE UPDATE OF seq ON drafts
             BEGIN SELECT RAISE(ABORT,'interrupted'); END;",
        )
        .unwrap();
    assert_eq!(
        call(&mut mina, Operation::Send, send("names-2", vec![&b])).await,
        Err("storage_unavailable")
    );
    assert_eq!(names(&mina, MARK), 1);
    mina.db.execute_batch("DROP TRIGGER interrupt_ack").unwrap();
    let second = call(&mut mina, Operation::Send, send("names-2", vec![&b]))
        .await
        .unwrap();
    assert_eq!(names(&mina, MARK), 0);
    let opened = call(
        &mut mina,
        Operation::Open,
        json!({"groupId": handle, "channelId": general}),
    )
    .await
    .unwrap();
    let ids: Vec<&Value> = opened["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| &m["messageId"])
        .collect();
    // One message each: the retry did not post twice.
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&&first["messageId"]) && ids.contains(&&second["messageId"]));

    // An upload begun but not sent: its name is text for the wipe at open.
    upload(&mut mina, &handle, &general, &format!("{MARK}-c.png"), b"c").await;
    assert_eq!(names(&mina, MARK), 1);

    // With the server gone, retries of acknowledged sends still answer their
    // first receipts: nothing is sent. Another file list is still refused.
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
    assert_eq!(
        call(&mut mina, Operation::Send, send("names-1", vec![&a]))
            .await
            .unwrap(),
        first
    );
    assert_eq!(
        call(&mut mina, Operation::Send, send("names-2", vec![&b]))
            .await
            .unwrap(),
        second
    );
    assert_eq!(
        call(&mut mina, Operation::Send, send("names-1", vec![&b])).await,
        Err("id_conflict")
    );
    let mut text = send("names-1", vec![&a]);
    text["text"] = json!("other words");
    assert_eq!(
        call(&mut mina, Operation::Send, text).await,
        Err("id_conflict")
    );

    // Opened again: the wipe removed the unsent upload's name.
    drop(mina);
    let mina = open();
    assert_eq!(names(&mina, MARK), 0);
}

/// `groups.files.read` with `botId`: the bot this profile runs reads the
/// files of the message that mentions it, and no other message's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bot_reads_through_the_bridge_only_the_files_of_its_mention() {
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let g = store
        .create(&key(3), [1; 16], "Harbour Bakery", "Mina")
        .unwrap();
    drop(store);
    let (endpoint, stop, server) = serve(Service::open(data.path()).unwrap()).await;
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(root.path(), 0o700);
    let mut mina = Profile::open(
        root.path(),
        [9; 16],
        endpoint.clone(),
        vec![Enrollment {
            group: g.group,
            signer: Box::new(key(3)),
        }],
    )
    .unwrap();
    let general = hex::encode(g.general);
    let listed = call(&mut mina, Operation::List, json!({})).await.unwrap();
    let handle = listed["groups"][0]["groupId"].as_str().unwrap().to_owned();
    // As the personal-bot tests do: a live watch and her seal key first.
    let watch = json!({"groupId": handle, "channelIds": [general]}).to_string();
    let (_, _watch) = super::watch(&mut mina, &watch).await.unwrap();
    call(
        &mut mina,
        Operation::PrivateChannels,
        json!({"groupId": handle}),
    )
    .await
    .unwrap();
    let (bot, _) =
        super::approvals_live::admit_personal(&mut mina, &handle, &general, "notes").await;
    let bot = hex::encode(bot);

    let bytes = b"the plan".to_vec();
    let mut sent = Vec::new();
    for (token, name, mentions) in [
        ("asked", "asked.png", vec![bot.clone()]),
        ("other", "other.png", vec![]),
    ] {
        let up = upload(&mut mina, &handle, &general, name, &bytes).await;
        let receipt = call(
            &mut mina,
            Operation::Send,
            json!({"groupId": handle, "channelId": general, "clientMessageId": token,
                "text": "look", "mentions": mentions, "files": [up]}),
        )
        .await
        .unwrap();
        sent.push(receipt["messageId"].clone());
    }
    let read = |message: &Value| {
        json!({"groupId": handle, "channelId": general, "messageId": message,
            "index": 0, "offset": "0", "botId": bot})
    };
    let asked = call(&mut mina, Operation::FilesRead, read(&sent[0]))
        .await
        .unwrap();
    assert_eq!(
        super::files::decode(asked["data"].as_str().unwrap()).unwrap(),
        bytes
    );
    assert_eq!(
        call(&mut mina, Operation::FilesRead, read(&sent[1])).await,
        Err("access_denied")
    );
    // Mina herself reads both.
    let mut own = read(&sent[1]);
    own.as_object_mut().unwrap().remove("botId");
    assert!(call(&mut mina, Operation::FilesRead, own).await.is_ok());
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}
