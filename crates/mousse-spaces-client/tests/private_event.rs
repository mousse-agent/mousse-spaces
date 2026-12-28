//! The server tells a private conversation's current readers, on their
//! open watch, that it changed (`groups.changed`, `what: private`, with the
//! channel and the conversation), and no one else. A watch that was gone is
//! told after it starts again.
mod common;

use common::{key, Loopback};
use mousse_spaces_client::{Enrollment, Id, Operation, Profile, Watch};
use serde_json::{json, Value};
use spaces_core::Command;
use spaces_store::Service;
use std::time::Duration;

fn folder() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(root.path(), 0o700);
    root
}

async fn call(p: &mut Profile, op: &str, input: Value) -> Result<Value, String> {
    let op: Operation = serde_json::from_value(json!(op)).unwrap();
    p.request(op, &input.to_string())
        .await
        .map_err(|e| e.code().to_owned())
}

/// The `private` events about a conversation that `w` gets within `within`.
async fn privates(w: &mut Watch, within: Duration) -> Vec<Value> {
    let end = tokio::time::Instant::now() + within;
    let mut seen = Vec::new();
    while let Ok(Ok(event)) = tokio::time::timeout_at(end, w.next()).await {
        if event["what"] == "private" && event.get("conversationId").is_some() {
            seen.push(event);
        }
    }
    seen
}

/// Whether `w` is told of `conversation` within a few seconds.
async fn told(w: &mut Watch, conversation: &Value) -> Option<Value> {
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    while let Ok(Ok(event)) = tokio::time::timeout_at(end, w.next()).await {
        if event["what"] == "private" && event["conversationId"] == *conversation {
            return Some(event);
        }
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_conversations_readers_are_told_it_changed_also_after_a_resume() {
    let data = folder();
    let mut store = Service::open(data.path()).unwrap();
    let g = store
        .create(&key(3), [1; 16], "Harbour Bakery", "Mina")
        .unwrap();
    let owner = store.session(g.group, &key(3)).unwrap();
    for (n, (name, k)) in [("Jo", 4u8), ("Sam", 5u8)].into_iter().enumerate() {
        owner
            .apply(
                [n as u8 + 2; 16],
                n as u64 + 1,
                Command::Admit {
                    display: name.into(),
                    key: key(k).public_key(),
                    admin: false,
                },
            )
            .unwrap();
    }
    drop(store);
    let (endpoint, stop, task) = Loopback::new()
        .serve(
            "127.0.0.1:0".parse().unwrap(),
            Service::open(data.path()).unwrap(),
            key(2).public_key(),
        )
        .await;
    let enrolled = |n: u8| {
        vec![Enrollment {
            group: g.group,
            signer: Box::new(key(n)),
        }]
    };
    let general = hex::encode(g.general);
    let open = |root: &tempfile::TempDir, id: Id, n: u8| {
        Profile::open(root.path(), id, endpoint.clone(), enrolled(n)).unwrap()
    };
    let watching = |handle: &Value| json!({"groupId":handle,"channelIds":[general]}).to_string();

    // Mina (the owner), Jo and Sam each run once and watch.
    let (mina_root, jo_root, sam_root) = (folder(), folder(), folder());
    let mut mina = open(&mina_root, [7; 16], 3);
    let mina_handle =
        call(&mut mina, "groups.list", json!({})).await.unwrap()["groups"][0]["groupId"].clone();
    let mut jo = open(&jo_root, [8; 16], 4);
    let jo_row = call(&mut jo, "groups.list", json!({})).await.unwrap()["groups"][0].clone();
    let jo_handle = jo_row["groupId"].clone();
    let mut sam = open(&sam_root, [9; 16], 5);
    let sam_handle =
        call(&mut sam, "groups.list", json!({})).await.unwrap()["groups"][0]["groupId"].clone();
    let (_, mut jo_watch) = jo.watch(&watching(&jo_handle)).await.unwrap();
    let (_, mut sam_watch) = sam.watch(&watching(&sam_handle)).await.unwrap();
    let (_, mut mina_watch) = mina.watch(&watching(&mina_handle)).await.unwrap();

    // Mina starts a conversation with Jo alone.
    let preview = call(
        &mut mina,
        "groups.private.preview",
        json!({"groupId":mina_handle,"channelId":general,
            "memberIds":[jo_row["myMemberId"]],"botIds":[]}),
    )
    .await
    .unwrap();
    let started = call(
        &mut mina,
        "groups.private.start",
        json!({"groupId":mina_handle,"channelId":general,"memberIds":[jo_row["myMemberId"]],
            "botIds":[],"clientMessageId":"start-1","text":"Between us","mentions":[],
            "audienceVersion":preview["version"]}),
    )
    .await
    .unwrap();
    let conversation = started["conversationId"].clone();
    // Jo, a reader, is told: the channel and the conversation, no words.
    let event = told(&mut jo_watch, &conversation)
        .await
        .expect("Jo is told");
    assert_eq!(event["channelId"], json!(general));
    assert!(event.get("text").is_none(), "{event}");
    // Mina is told of her own start; let it pass.
    let _ = privates(&mut mina_watch, Duration::from_secs(2)).await;

    // Jo answers: Mina's open watch is told, with the channel.
    let row = call(
        &mut jo,
        "groups.private.list",
        json!({"groupId":jo_handle,"channelId":general}),
    )
    .await
    .unwrap()["conversations"][0]
        .clone();
    let reply = |id: &str| {
        json!({"groupId":jo_handle,"conversationId":conversation,"clientMessageId":id,
            "text":"Yes","mentions":[],"audienceVersion":row["audience"]["version"]})
    };
    call(&mut jo, "groups.private.send", reply("reply-1"))
        .await
        .unwrap();
    let event = told(&mut mina_watch, &conversation)
        .await
        .expect("Mina is told of Jo's answer");
    assert_eq!(event["channelId"], json!(general));
    // Sam, outside the conversation, was told nothing at all.
    assert!(
        privates(&mut sam_watch, Duration::from_secs(2))
            .await
            .is_empty(),
        "Sam is told of a conversation he is not in"
    );

    // Mina is gone; Jo answers again; Mina's next watch is told.
    drop(mina_watch);
    call(&mut jo, "groups.private.send", reply("reply-2"))
        .await
        .unwrap();
    let (_, mut mina_watch) = mina.watch(&watching(&mina_handle)).await.unwrap();
    assert!(
        told(&mut mina_watch, &conversation).await.is_some(),
        "an answer sent while Mina was gone"
    );
    assert!(privates(&mut sam_watch, Duration::from_secs(1))
        .await
        .is_empty());

    stop.send(()).ok();
    task.await.ok();
}
