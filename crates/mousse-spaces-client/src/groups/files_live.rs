//! Files through the bridge against a real single-server Group: features,
//! begin/part/read, a send with files and no text, a retry with new uploads
//! answering the first receipt, another file list conflicting, and an empty
//! file. Written without a local build; CI runs it.
use crate::{Enrollment, Operation, Profile};
use common::{key, serve};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spaces_core::{
    wire::{files::CHUNK, Action},
    Command, Selection,
};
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
    // Each profile names the Group by a handle of its own.
    let jo_listed = call(&mut jo, Operation::List, json!({})).await.unwrap();
    let jo_handle = jo_listed["groups"][0]["groupId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(jo_handle, handle);
    let opened = call(
        &mut jo,
        Operation::Open,
        json!({"groupId": jo_handle, "channelId": general}),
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
            json!({"groupId": jo_handle, "channelId": general, "messageId": message,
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
        json!({"groupId": jo_handle, "channelId": general}),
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
            json!({"groupId": jo_handle, "channelId": general,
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

    // Retries of acknowledged sends answer their first receipts and post
    // nothing more. Another file list or text is still refused.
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
    let opened = call(
        &mut mina,
        Operation::Open,
        json!({"groupId": handle, "channelId": general}),
    )
    .await
    .unwrap();
    assert_eq!(opened["messages"].as_array().unwrap().len(), 2);
    // A replay asks the server for current access: with it gone, no receipt.
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
    assert!(call(&mut mina, Operation::Send, send("names-1", vec![&a]))
        .await
        .is_err());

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

/// A confirmed receipt is replayed only to the same account, Group, channel
/// and payload, and only while the server still lets this device read the
/// channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replayed_receipt_needs_current_access_and_the_same_account_and_payload() {
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let mina_session = store.session(g.group, &key(3)).unwrap();
    let jo = mina_session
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
    let design = mina_session
        .apply(
            [3; 16],
            2,
            Command::Create(Selection {
                name: "Design".into(),
                members: vec![g.owner, jo],
                bots: vec![],
            }),
        )
        .unwrap()
        .id;
    drop(store);
    let (endpoint, stop, server) = serve(Service::open(data.path()).unwrap()).await;
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(root.path(), 0o700);
    let open = |id: u8, signer: u8| {
        Profile::open(
            root.path(),
            [id; 16],
            endpoint.clone(),
            vec![Enrollment {
                group: g.group,
                signer: Box::new(key(signer)),
            }],
        )
        .unwrap()
    };
    let (general, design_hex) = (hex::encode(g.general), hex::encode(design));
    let mut jo_p = open(8, 4);
    let listed = call(&mut jo_p, Operation::List, json!({})).await.unwrap();
    let handle = listed["groups"][0]["groupId"].as_str().unwrap().to_owned();
    let send = |token: &str, channel: &str, text: &str, uploads: Vec<&str>| {
        json!({"groupId": handle, "channelId": channel, "clientMessageId": token,
            "text": text, "mentions": [], "files": uploads})
    };
    let a = upload(&mut jo_p, &handle, &design_hex, "a.png", b"a").await;
    let first = call(
        &mut jo_p,
        Operation::Send,
        send("r-1", &design_hex, "", vec![&a]),
    )
    .await
    .unwrap();
    let g1 = upload(&mut jo_p, &handle, &general, "g.png", b"g").await;
    let in_general = call(
        &mut jo_p,
        Operation::Send,
        send("r-2", &general, "", vec![&g1]),
    )
    .await
    .unwrap();

    // Identical replays after a lost reply: the first receipt, one message.
    for _ in 0..2 {
        assert_eq!(
            call(
                &mut jo_p,
                Operation::Send,
                send("r-1", &design_hex, "", vec![&a])
            )
            .await
            .unwrap(),
            first
        );
    }
    let page = call(
        &mut jo_p,
        Operation::Open,
        json!({"groupId": handle, "channelId": design_hex}),
    )
    .await
    .unwrap();
    assert_eq!(page["messages"].as_array().unwrap().len(), 1);

    // Another text, file list, mentions or channel: id_conflict.
    let other = upload(&mut jo_p, &handle, &design_hex, "other.png", b"o").await;
    let mut mentioned = send("r-1", &design_hex, "", vec![&a]);
    mentioned["mentions"] = json!([hex::encode([5u8; 16])]);
    for changed in [
        send("r-1", &design_hex, "words", vec![&a]),
        send("r-1", &design_hex, "", vec![&other]),
        send("r-1", &design_hex, "", vec![&a, &a]),
        mentioned,
        send("r-1", &general, "", vec![&a]),
    ] {
        assert_eq!(
            call(&mut jo_p, Operation::Send, changed.clone()).await,
            Err("id_conflict"),
            "{changed}"
        );
    }

    // Another account on the same profile files: its own scope, no receipt.
    drop(jo_p);
    let mut mina_p = open(7, 3);
    let mina_handle = call(&mut mina_p, Operation::List, json!({})).await.unwrap()["groups"][0]
        ["groupId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(mina_handle, handle);
    let mut theirs = send("r-1", &design_hex, "", vec![&a]);
    theirs["groupId"] = json!(mina_handle);
    let answer = call(&mut mina_p, Operation::Send, theirs).await;
    assert!(!matches!(&answer, Ok(r) if *r == first), "{answer:?}");
    drop(mina_p);

    // Taken out of the channel: the replay is refused, not answered.
    let owner_key = key(3);
    let mut mina = endpoint.open(&owner_key, g.group).await.unwrap();
    let narrowed = Action::UpdateChannel(
        design,
        Selection {
            name: "Design".into(),
            members: vec![g.owner],
            bots: vec![],
        },
    );
    mina.command([9; 16], narrowed).await.unwrap();
    let mut jo_p = open(8, 4);
    assert_eq!(
        call(
            &mut jo_p,
            Operation::Send,
            send("r-1", &design_hex, "", vec![&a])
        )
        .await,
        Err("access_denied")
    );
    // Removed from the Group: refused too.
    let mut mina = endpoint.open(&owner_key, g.group).await.unwrap();
    mina.command([10; 16], Action::RemoveMember(jo))
        .await
        .unwrap();
    let replay = call(
        &mut jo_p,
        Operation::Send,
        send("r-2", &general, "", vec![&g1]),
    )
    .await;
    assert!(replay.is_err() && replay != Ok(in_general), "{replay:?}");
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

/// A pending file send the server committed, its receipt never saved here,
/// is refused once the sender is taken out of the channel: no receipt is
/// given or saved, and the channel still holds the one message.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pending_resend_after_access_is_revoked_stays_denied() {
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let mina_session = store.session(g.group, &key(3)).unwrap();
    let jo = mina_session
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
    let design = mina_session
        .apply(
            [3; 16],
            2,
            Command::Create(Selection {
                name: "Design".into(),
                members: vec![g.owner, jo],
                bots: vec![],
            }),
        )
        .unwrap()
        .id;
    drop(store);
    let (endpoint, stop, server) = serve(Service::open(data.path()).unwrap()).await;
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(root.path(), 0o700);
    let mut jo_p = Profile::open(
        root.path(),
        [8; 16],
        endpoint.clone(),
        vec![Enrollment {
            group: g.group,
            signer: Box::new(key(4)),
        }],
    )
    .unwrap();
    let design_hex = hex::encode(design);
    let listed = call(&mut jo_p, Operation::List, json!({})).await.unwrap();
    let handle = listed["groups"][0]["groupId"].as_str().unwrap().to_owned();
    let send = |uploads: Vec<&str>| {
        json!({"groupId": handle, "channelId": design_hex, "clientMessageId": "p-1",
            "text": "", "mentions": [], "files": uploads})
    };
    let a = upload(&mut jo_p, &handle, &design_hex, "a.png", b"a").await;
    jo_p.db
        .execute_batch(
            "CREATE TRIGGER interrupt_ack BEFORE UPDATE OF seq ON drafts
             BEGIN SELECT RAISE(ABORT,'interrupted'); END;",
        )
        .unwrap();
    assert_eq!(
        call(&mut jo_p, Operation::Send, send(vec![&a])).await,
        Err("storage_unavailable")
    );
    jo_p.db.execute_batch("DROP TRIGGER interrupt_ack").unwrap();

    let owner_key = key(3);
    let mut mina = endpoint.open(&owner_key, g.group).await.unwrap();
    let narrowed = Action::UpdateChannel(
        design,
        Selection {
            name: "Design".into(),
            members: vec![g.owner],
            bots: vec![],
        },
    );
    mina.command([9; 16], narrowed).await.unwrap();
    for _ in 0..2 {
        assert_eq!(
            call(&mut jo_p, Operation::Send, send(vec![&a])).await,
            Err("access_denied")
        );
    }
    let saved: Option<i64> = jo_p
        .db
        .query_row("SELECT seq FROM drafts WHERE client_id='p-1'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(saved, None, "no receipt saved");
    let mut reader = endpoint.open(&owner_key, g.group).await.unwrap();
    assert_eq!(reader.history(design, None).await.unwrap().rows.len(), 1);
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

fn count(p: &Profile, table: &str) -> i64 {
    p.db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

/// The idle cleanup drops only names idle for a day; drafts and their file
/// lists stay. Both kinds of pending send then recover with files begun
/// again: one the server committed (its receipt never saved) answers its
/// first receipt, and one the server refused sends once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_idle_cleanup_drops_only_names_and_pending_sends_still_recover() {
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    drop(store);
    let (endpoint, stop, server) = serve(Service::open(data.path()).unwrap()).await;
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(root.path(), 0o700);
    let mut mina = Profile::open(
        root.path(),
        [9; 16],
        endpoint,
        vec![Enrollment {
            group: g.group,
            signer: Box::new(key(3)),
        }],
    )
    .unwrap();
    let general = hex::encode(g.general);
    let listed = call(&mut mina, Operation::List, json!({})).await.unwrap();
    let handle = listed["groups"][0]["groupId"].as_str().unwrap().to_owned();
    let send = |token: &str, uploads: Vec<&str>| {
        json!({"groupId": handle, "channelId": general, "clientMessageId": token,
            "text": "", "mentions": [], "files": uploads})
    };

    // Committed by the server, its receipt never saved.
    let a = upload(&mut mina, &handle, &general, "a.png", b"a").await;
    mina.db
        .execute_batch(
            "CREATE TRIGGER interrupt_ack BEFORE UPDATE OF seq ON drafts
             BEGIN SELECT RAISE(ABORT,'interrupted'); END;",
        )
        .unwrap();
    assert_eq!(
        call(&mut mina, Operation::Send, send("w-1", vec![&a])).await,
        Err("storage_unavailable")
    );
    mina.db.execute_batch("DROP TRIGGER interrupt_ack").unwrap();
    // Refused by the server: its upload was not complete.
    let begun = call(
        &mut mina,
        Operation::FilesBegin,
        json!({"groupId": handle, "channelId": general, "name": "b.png", "type": "image/png",
            "size": "2", "sha256": hex::encode(Sha256::digest(b"bb"))}),
    )
    .await
    .unwrap();
    let half = begun["uploadId"].as_str().unwrap().to_owned();
    call(
        &mut mina,
        Operation::FilesPart,
        json!({"uploadId": half, "offset": "0", "data": super::files::encode(b"b")}),
    )
    .await
    .unwrap();
    assert_eq!(
        call(&mut mina, Operation::Send, send("w-2", vec![&half])).await,
        Err("invalid_request")
    );
    assert_eq!(
        (count(&mina, "drafts"), count(&mina, "draft_files")),
        (2, 2)
    );
    assert_eq!(count(&mina, "file_uploads"), 2);

    // Within the day nothing goes; after it, only the names.
    let now = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let idle = super::files::IDLE;
    super::files::expire(&mina.db, now + idle - 60_000).unwrap();
    assert_eq!(count(&mina, "file_uploads"), 2);
    super::files::expire(&mina.db, now + idle + 60_000).unwrap();
    assert_eq!(count(&mina, "file_uploads"), 0);
    assert_eq!(
        (count(&mina, "drafts"), count(&mina, "draft_files")),
        (2, 2)
    );

    // w-1: its file begun again (the first upload is attached there), the
    // first receipt, then answered from it.
    let again = upload(&mut mina, &handle, &general, "a.png", b"a").await;
    assert_ne!(again, a);
    let recovered = call(&mut mina, Operation::Send, send("w-1", vec![&again]))
        .await
        .unwrap();
    assert_eq!(
        call(&mut mina, Operation::Send, send("w-1", vec![&again]))
            .await
            .unwrap(),
        recovered
    );
    // w-2: begun again, the server resumes its unattached upload; complete,
    // it sends once, and a later retry with another upload is that send.
    let resumed = upload(&mut mina, &handle, &general, "b.png", b"bb").await;
    assert_eq!(resumed, half);
    let sent = call(&mut mina, Operation::Send, send("w-2", vec![&resumed]))
        .await
        .unwrap();
    let other = upload(&mut mina, &handle, &general, "b.png", b"bb").await;
    assert_ne!(other, resumed);
    assert_eq!(
        call(&mut mina, Operation::Send, send("w-2", vec![&other]))
            .await
            .unwrap(),
        sent
    );
    let page = call(
        &mut mina,
        Operation::Open,
        json!({"groupId": handle, "channelId": general}),
    )
    .await
    .unwrap();
    let ids: Vec<&Value> = page["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| &m["messageId"])
        .collect();
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&&recovered["messageId"]) && ids.contains(&&sent["messageId"]));
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

/// The wipe at open removes upload names and nothing else: drafts (sent
/// and unsent), their file lists and receipts stay, the file is not marked
/// for a whole rewrite, and an unsent file send still recovers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_open_wipe_removes_only_upload_names() {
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
    let send = |token: &str, uploads: Vec<&str>| {
        json!({"groupId": handle, "channelId": general, "clientMessageId": token,
            "text": "", "mentions": [], "files": uploads})
    };
    // Sent, but its receipt never saved: an unsent draft here.
    let a = upload(&mut mina, &handle, &general, "a.png", b"a").await;
    mina.db
        .execute_batch(
            "CREATE TRIGGER interrupt_ack BEFORE UPDATE OF seq ON drafts
             BEGIN SELECT RAISE(ABORT,'interrupted'); END;",
        )
        .unwrap();
    assert_eq!(
        call(&mut mina, Operation::Send, send("w-1", vec![&a])).await,
        Err("storage_unavailable")
    );
    mina.db.execute_batch("DROP TRIGGER interrupt_ack").unwrap();
    // Sent and acknowledged.
    let b = upload(&mut mina, &handle, &general, "b.png", b"b").await;
    let acked = call(&mut mina, Operation::Send, send("w-2", vec![&b]))
        .await
        .unwrap();
    // Begun, never sent.
    upload(&mut mina, &handle, &general, "c.png", b"c").await;
    let receipts = |p: &Profile| -> Vec<(String, Option<i64>)> {
        p.db.prepare("SELECT client_id,seq FROM drafts ORDER BY client_id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    let before = receipts(&mina);
    assert_eq!(before.len(), 2);
    assert_eq!(
        (count(&mina, "draft_files"), count(&mina, "file_uploads")),
        (2, 2)
    );
    let clean = |p: &Profile| -> i64 {
        p.db.query_row("SELECT clean FROM wiped", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(clean(&mina), 1, "a name never marks the file for a rewrite");

    drop(mina);
    let mut mina = open();
    assert_eq!(receipts(&mina), before);
    assert_eq!(count(&mina, "draft_files"), 2);
    assert_eq!(count(&mina, "file_uploads"), 0);
    assert_eq!(clean(&mina), 1);

    // The unsent one recovers: its bytes begun again (a new upload, as the
    // first is attached), the same clientMessageId, the first receipt.
    let again = upload(&mut mina, &handle, &general, "a.png", b"a").await;
    assert_ne!(again, a);
    let recovered = call(&mut mina, Operation::Send, send("w-1", vec![&again]))
        .await
        .unwrap();
    assert_eq!(
        call(&mut mina, Operation::Send, send("w-2", vec![&b]))
            .await
            .unwrap(),
        acked
    );
    // The desktop's restart path (since its 61f932ee0a): it begins every
    // file of the message again and sends under the same clientMessageId.
    // New upload IDs, the same file list: the first receipt, whether the
    // lost answer came before the receipt was saved (w-1) or after (w-2).
    // The recovering send of w-1 was answered by its first receipt, which
    // attaches nothing, so `again` is still unattached: the same file begun
    // again from this device resumes it (`groups.files.begin`).
    for (token, name, body, first, resumed) in [
        ("w-1", "a.png", &b"a"[..], &recovered, Some(&again)),
        ("w-2", "b.png", &b"b"[..], &acked, None),
    ] {
        let fresh = upload(&mut mina, &handle, &general, name, body).await;
        assert!(fresh != a && fresh != b, "{token}");
        match resumed {
            Some(unattached) => assert_eq!(&fresh, unattached, "{token}"),
            None => assert_ne!(fresh, again, "{token}"),
        }
        assert_eq!(
            call(&mut mina, Operation::Send, send(token, vec![&fresh]))
                .await
                .unwrap(),
            *first,
            "{token}"
        );
    }
    let page = call(
        &mut mina,
        Operation::Open,
        json!({"groupId": handle, "channelId": general}),
    )
    .await
    .unwrap();
    let ids: Vec<&Value> = page["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| &m["messageId"])
        .collect();
    // One message each, however many times it was sent.
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&&recovered["messageId"]) && ids.contains(&&acked["messageId"]));
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

/// A part sent twice (the reply lost, the part resent) is stored once; after
/// a refused part ends the session, `begin` names the stored offset and the
/// upload goes on from there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resent_part_is_stored_once_and_an_upload_resumes_after_a_refusal() {
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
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
    let bytes: Vec<u8> = (0..2 * CHUNK + 7).map(|i| (i % 241) as u8).collect();
    let begin = json!({"groupId": handle, "channelId": general, "name": "big.bin",
        "type": "application/octet-stream", "size": bytes.len().to_string(),
        "sha256": hex::encode(Sha256::digest(&bytes))});
    let part = |id: &str, at: usize, piece: &[u8]| json!({"uploadId": id, "offset": at.to_string(), "data": super::files::encode(piece)});
    let up = call(&mut mina, Operation::FilesBegin, begin.clone())
        .await
        .unwrap();
    let id = up["uploadId"].as_str().unwrap().to_owned();
    let first = &bytes[..CHUNK];
    let stored = call(&mut mina, Operation::FilesPart, part(&id, 0, first))
        .await
        .unwrap();
    assert_eq!(stored["offset"], json!(CHUNK.to_string()));
    // The same part again: the stored offset, nothing appended.
    let again = call(&mut mina, Operation::FilesPart, part(&id, 0, first))
        .await
        .unwrap();
    assert_eq!(
        (again["offset"].clone(), again["complete"].clone()),
        (json!(CHUNK.to_string()), json!(false))
    );
    // Other bytes at an old offset, or a gap: refused (the session ends).
    assert_eq!(
        call(
            &mut mina,
            Operation::FilesPart,
            part(&id, 0, &bytes[1..CHUNK + 1])
        )
        .await,
        Err("invalid_request")
    );
    assert_eq!(
        call(
            &mut mina,
            Operation::FilesPart,
            part(&id, 2 * CHUNK, &bytes[2 * CHUNK..])
        )
        .await,
        Err("invalid_request")
    );
    // A fresh begin names the stored offset; the rest follows from it.
    let resumed = call(&mut mina, Operation::FilesBegin, begin).await.unwrap();
    assert_eq!(
        (resumed["uploadId"].clone(), resumed["offset"].clone()),
        (json!(id), json!(CHUNK.to_string()))
    );
    for (at, end) in [(CHUNK, 2 * CHUNK), (2 * CHUNK, bytes.len())] {
        call(
            &mut mina,
            Operation::FilesPart,
            part(&id, at, &bytes[at..end]),
        )
        .await
        .unwrap();
    }
    let receipt = call(
        &mut mina,
        Operation::Send,
        json!({"groupId": handle, "channelId": general, "clientMessageId": "big",
            "text": "", "mentions": [], "files": [id]}),
    )
    .await
    .unwrap();
    let mut got = Vec::new();
    loop {
        let piece = call(
            &mut mina,
            Operation::FilesRead,
            json!({"groupId": handle, "channelId": general, "messageId": receipt["messageId"],
                "index": 0, "offset": got.len().to_string()}),
        )
        .await
        .unwrap();
        got.extend(super::files::decode(piece["data"].as_str().unwrap()).unwrap());
        if piece["more"] == json!(false) {
            break;
        }
    }
    assert_eq!(got, bytes, "each byte once, in order");
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

/// A message whose `files` list alone serialises past one bridge frame
/// (thousands of small entries) comes back whole on a page of its own,
/// for the parts layer to split, and paging goes on past it both ways.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_larger_than_a_frame_comes_back_alone_and_paging_moves_past_it() {
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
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
    let text = |token: &str, words: &str| {
        json!({"groupId": handle, "channelId": general, "clientMessageId": token,
            "text": words, "mentions": []})
    };
    let older = call(&mut mina, Operation::Send, text("m-1", "before"))
        .await
        .unwrap();
    // One small file named 2,600 times: about 340 KiB of `files` JSON.
    const COPIES: usize = 2600;
    let up = upload(&mut mina, &handle, &general, "n", b"x").await;
    let big = call(
        &mut mina,
        Operation::Send,
        json!({"groupId": handle, "channelId": general, "clientMessageId": "m-2",
            "text": "", "mentions": [], "files": vec![up.as_str(); COPIES]}),
    )
    .await
    .unwrap();
    let newer = call(&mut mina, Operation::Send, text("m-3", "after"))
        .await
        .unwrap();

    // The first open keeps what fits: the newest message.
    let opened = call(
        &mut mina,
        Operation::Open,
        json!({"groupId": handle, "channelId": general}),
    )
    .await
    .unwrap();
    let ids = |page: &Value| -> Vec<Value> {
        page["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["messageId"].clone())
            .collect()
    };
    assert_eq!(ids(&opened), [newer["messageId"].clone()]);
    // Older from there: the large message, whole and alone.
    let page = call(
        &mut mina,
        Operation::History,
        json!({"groupId": handle, "channelId": general, "before": newer["sequence"]}),
    )
    .await
    .unwrap();
    assert_eq!(ids(&page), [big["messageId"].clone()]);
    assert_eq!(
        page["messages"][0]["files"].as_array().unwrap().len(),
        COPIES
    );
    assert!(serde_json::to_vec(&page).unwrap().len() > crate::FRAME);
    // And on past it.
    let page = call(
        &mut mina,
        Operation::History,
        json!({"groupId": handle, "channelId": general, "before": big["sequence"]}),
    )
    .await
    .unwrap();
    assert_eq!(ids(&page), [older["messageId"].clone()]);

    // Newest of all, the large message opens alone too, never `limit`.
    let up = upload(&mut mina, &handle, &general, "n", b"x").await;
    let newest = call(
        &mut mina,
        Operation::Send,
        json!({"groupId": handle, "channelId": general, "clientMessageId": "m-4",
            "text": "", "mentions": [], "files": vec![up.as_str(); COPIES]}),
    )
    .await
    .unwrap();
    let opened = call(
        &mut mina,
        Operation::Open,
        json!({"groupId": handle, "channelId": general}),
    )
    .await
    .unwrap();
    assert_eq!(ids(&opened), [newest["messageId"].clone()]);
    // A continuation whose only unread message is the large one gets it.
    let next = call(
        &mut mina,
        Operation::Open,
        json!({"groupId": handle, "channelId": general, "after": newer["sequence"]}),
    )
    .await
    .unwrap();
    assert_eq!(ids(&next), [newest["messageId"].clone()]);
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

/// The desktop's page rules hold when files-v1 trims the server's pages:
/// an `open` with `after` answers every new message up to `head` or
/// `limit`, never part; `open` and `history` are contiguous up to `head` or
/// `before - 1` and never empty while older messages remain; at most 12.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn page_rules_hold_when_large_file_records_trim_the_server_pages() {
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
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
    // 1-5 and 8-9 plain; 6 and 7 each with about 150 KiB of signed record
    // (long names, so its JSON still fits one bridge frame): no server page
    // holds both.
    const COPIES: usize = 480;
    let long = "n".repeat(255);
    for seq in 1..=9u64 {
        let token = format!("p-{seq}");
        let body = if seq == 6 || seq == 7 {
            let up = upload(&mut mina, &handle, &general, &long, b"x").await;
            json!({"groupId": handle, "channelId": general, "clientMessageId": token,
                "text": "", "mentions": [], "files": vec![up.as_str(); COPIES]})
        } else {
            json!({"groupId": handle, "channelId": general, "clientMessageId": token,
                "text": format!("m{seq}"), "mentions": []})
        };
        let sent = call(&mut mina, Operation::Send, body).await.unwrap();
        assert_eq!(sent["sequence"], json!(seq.to_string()));
    }
    let seqs = |page: &Value| -> Vec<u64> {
        let rows = page["messages"].as_array().unwrap();
        assert!(rows.len() <= 12, "{} rows", rows.len());
        rows.iter()
            .map(|m| m["sequence"].as_str().unwrap().parse().unwrap())
            .collect()
    };
    let open = |after: Option<&str>| {
        let mut req = json!({"groupId": handle, "channelId": general});
        if let Some(after) = after {
            req["after"] = json!(after);
        }
        req
    };

    // Without `after`: short (the server page stops before 6) but contiguous
    // up to head and not empty.
    let first = call(&mut mina, Operation::Open, open(None)).await.unwrap();
    assert_eq!(first["head"], json!("9"));
    let shown = seqs(&first);
    assert!(!shown.is_empty() && shown.len() < 9, "{shown:?}");
    assert_eq!(*shown.last().unwrap(), 9);
    assert!(shown.windows(2).all(|w| w[1] == w[0] + 1), "{shown:?}");

    // With `after`: every new message up to head, or limit; never part.
    for after in 0..=9u64 {
        let answer = call(&mut mina, Operation::Open, open(Some(&after.to_string()))).await;
        match answer {
            Ok(page) => assert_eq!(seqs(&page), (after + 1..=9).collect::<Vec<_>>(), "{after}"),
            Err(code) => {
                assert_eq!(code, "limit", "{after}");
                // Refused only when the new messages outrun one server page.
                assert!(after < *shown.first().unwrap() - 1, "{after}");
            }
        }
    }

    // `history`: contiguous down from `before - 1`, never empty while older
    // messages remain, and every message once when followed to the start.
    let mut seen = shown.clone();
    let mut before = *shown.first().unwrap();
    while before > 1 {
        let page = call(
            &mut mina,
            Operation::History,
            json!({"groupId": handle, "channelId": general, "before": before.to_string()}),
        )
        .await
        .unwrap();
        let got = seqs(&page);
        assert!(!got.is_empty(), "empty before {before}");
        assert_eq!(*got.last().unwrap(), before - 1, "{got:?}");
        assert!(got.windows(2).all(|w| w[1] == w[0] + 1), "{got:?}");
        before = got[0];
        seen.splice(0..0, got);
    }
    assert_eq!(seen, (1..=9).collect::<Vec<_>>());
    // Before the first message: nothing older, an empty page.
    let none = call(
        &mut mina,
        Operation::History,
        json!({"groupId": handle, "channelId": general, "before": "1"}),
    )
    .await
    .unwrap();
    assert!(seqs(&none).is_empty());
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

/// Two replay checks of an acknowledged file send: blank text sent with a
/// file and the fallback sentence typed out are different messages, even
/// with the same upload IDs; and a replay with uploads begun anew leaves
/// none of their names behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replay_keeps_the_fallback_flag_and_leaves_no_fresh_names() {
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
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
    const MARK: &str = "FRESH-9c1e";
    let name = format!("{MARK}.png");
    let send = |text: &str, uploads: Vec<&str>| {
        json!({"groupId": handle, "channelId": general, "clientMessageId": "fb-1",
            "text": text, "mentions": [], "files": uploads})
    };
    let first_upload = upload(&mut mina, &handle, &general, &name, b"f").await;
    let first = call(&mut mina, Operation::Send, send("", vec![&first_upload]))
        .await
        .unwrap();
    // The fallback sentence typed out, with the very same upload IDs.
    assert_eq!(
        call(
            &mut mina,
            Operation::Send,
            send(
                &spaces_core::wire::files::fallback_text(1),
                vec![&first_upload]
            )
        )
        .await,
        Err("id_conflict")
    );
    // A restart begins the file anew: the replay answers, and the fresh
    // upload's name does not stay.
    let fresh = upload(&mut mina, &handle, &general, &name, b"f").await;
    assert_ne!(fresh, first_upload);
    assert_eq!(names(&mina, MARK), 1);
    assert_eq!(
        call(&mut mina, Operation::Send, send("", vec![&fresh]))
            .await
            .unwrap(),
        first
    );
    assert_eq!(names(&mina, MARK), 0);
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

/// A stored chunk changed under the server, same length: the bridge hashes
/// what it reads and refuses the last piece, whether it read in order or
/// starts at the end with nothing remembered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_corrupted_chunk_of_the_same_length_is_refused_at_the_end() {
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    drop(store);
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(root.path(), 0o700);
    let open = |endpoint: &spaces_client::Endpoint, root: &std::path::Path, id: u8| {
        Profile::open(
            root,
            [id; 16],
            endpoint.clone(),
            vec![Enrollment {
                group: g.group,
                signer: Box::new(key(3)),
            }],
        )
        .unwrap()
    };
    let general = hex::encode(g.general);
    let bytes: Vec<u8> = (0..CHUNK + 500).map(|i| (i % 239) as u8).collect();
    let (endpoint, stop, server) = serve(Service::open(data.path()).unwrap()).await;
    let mut mina = open(&endpoint, root.path(), 9);
    let listed = call(&mut mina, Operation::List, json!({})).await.unwrap();
    let handle = listed["groups"][0]["groupId"].as_str().unwrap().to_owned();
    let up = upload(&mut mina, &handle, &general, "plan.bin", &bytes).await;
    let sent = call(
        &mut mina,
        Operation::Send,
        json!({"groupId": handle, "channelId": general, "clientMessageId": "c-1",
            "text": "", "mentions": [], "files": [up]}),
    )
    .await
    .unwrap();
    drop(mina);
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();

    // One byte of the stored last chunk flipped, its length unchanged.
    let file = data
        .path()
        .join("spaces")
        .join(hex::encode(g.group))
        .join("space.sqlite");
    let db = rusqlite::Connection::open(&file).unwrap();
    let mut tail: Vec<u8> = db
        .query_row(
            "SELECT bytes FROM file_chunks WHERE start=?",
            [CHUNK as i64],
            |r| r.get(0),
        )
        .unwrap();
    tail[0] ^= 1;
    db.execute(
        "UPDATE file_chunks SET bytes=? WHERE start=?",
        rusqlite::params![tail, CHUNK as i64],
    )
    .unwrap();
    drop(db);

    let (endpoint, stop, server) = serve(Service::open(data.path()).unwrap()).await;
    let read = |offset: usize| {
        json!({"groupId": handle, "channelId": general, "messageId": sent["messageId"],
            "index": 0, "offset": offset.to_string()})
    };
    // In order, after the page that carried the signed record.
    let mut mina = open(&endpoint, root.path(), 9);
    call(
        &mut mina,
        Operation::Open,
        json!({"groupId": handle, "channelId": general}),
    )
    .await
    .unwrap();
    let first = call(&mut mina, Operation::FilesRead, read(0))
        .await
        .unwrap();
    assert_eq!(first["more"], json!(true));
    assert_eq!(
        call(&mut mina, Operation::FilesRead, read(CHUNK)).await,
        Err("invalid_request")
    );
    drop(mina);
    // Straight to the last piece on a fresh profile: what came before is
    // read again for the hash, and the piece is still refused.
    let other = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(other.path(), 0o700);
    let mut fresh = open(&endpoint, other.path(), 7);
    let fresh_handle =
        call(&mut fresh, Operation::List, json!({})).await.unwrap()["groups"][0]["groupId"].clone();
    let mut last = read(CHUNK);
    last["groupId"] = fresh_handle;
    assert_eq!(
        call(&mut fresh, Operation::FilesRead, last).await,
        Err("invalid_request")
    );
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}
