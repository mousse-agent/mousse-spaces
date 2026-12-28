//! A Group made with the server's own tool, run in single-server mode: a
//! member whose client has run once can open the private conversation the
//! owner starts with them; a member whose device never enrolled is refused
//! as a reader until it does; and the author's own words are never unread
//! for the author.
mod common;

use common::{key, Loopback};
use mousse_spaces_client::{Enrollment, Id, Operation, Profile};
use serde_json::{json, Value};
use spaces_core::Command;
use spaces_store::Service;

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

/// The first page of `groups.list`: this Group's row.
async fn group(p: &mut Profile) -> Value {
    call(p, "groups.list", json!({})).await.unwrap()["groups"][0].clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_opens_what_the_owner_started_and_an_unenrolled_one_is_not_a_reader_yet() {
    let data = folder();
    // As `data mina.key create …` and `apply … member` do, before serving.
    let mut store = Service::open(data.path()).unwrap();
    let g = store
        .create(&key(3), [1; 16], "Harbour Bakery", "Mina")
        .unwrap();
    let owner = store.session(g.group, &key(3)).unwrap();
    let mut admitted = Vec::new();
    for (n, (name, k)) in [("Jo", 4u8), ("Sam", 5u8)].into_iter().enumerate() {
        let member = owner
            .apply(
                [n as u8 + 2; 16],
                n as u64 + 1,
                Command::Admit {
                    display: name.into(),
                    key: key(k).public_key(),
                    admin: false,
                },
            )
            .unwrap()
            .id;
        admitted.push(member);
    }
    let sam_member = json!(hex::encode(admitted[1]));
    drop(owner);
    drop(store);
    let cert = Loopback::new();
    let (endpoint, stop, task) = cert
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

    // Mina's first list sends the Group's local genesis.
    let mina_root = folder();
    const MINA: Id = [7; 16];
    let mut mina = Profile::open(mina_root.path(), MINA, endpoint.clone(), enrolled(3)).unwrap();
    let mina_group = group(&mut mina).await;
    let mina_handle = mina_group["groupId"].clone();

    // Jo's client runs once: a list and a watch enroll Jo's seal key.
    let jo_root = folder();
    const JO: Id = [8; 16];
    let mut jo = Profile::open(jo_root.path(), JO, endpoint.clone(), enrolled(4)).unwrap();
    let jo_group = group(&mut jo).await;
    let jo_handle = jo_group["groupId"].clone();
    let jo_member = jo_group["myMemberId"].clone();
    let (jo_watching, _jo_watch) = jo
        .watch(&json!({"groupId":jo_handle,"channelIds":[general]}).to_string())
        .await
        .unwrap();
    assert_eq!(jo_watching["private"], true, "{jo_watching}");
    // Sam's client never ran: no device of Sam's can open anything yet.

    let (mina_watching, _mina_watch) = mina
        .watch(&json!({"groupId":mina_handle,"channelIds":[general]}).to_string())
        .await
        .unwrap();
    assert_eq!(mina_watching["private"], true, "{mina_watching}");

    // Sam as a chosen reader: refused, nothing started, nobody left unable to read.
    let preview = call(
        &mut mina,
        "groups.private.preview",
        json!({"groupId":mina_handle,"channelId":general,"memberIds":[sam_member],"botIds":[]}),
    )
    .await
    .unwrap();
    let with_sam = json!({"groupId":mina_handle,"channelId":general,"memberIds":[sam_member],
        "botIds":[],"clientMessageId":"start-sam","text":"Between us","mentions":[],
        "audienceVersion":preview["version"]});
    assert_eq!(
        call(&mut mina, "groups.private.start", with_sam).await,
        Err("readers_not_ready".to_owned())
    );

    // Jo as the chosen reader: started, and Jo opens it.
    let preview = call(
        &mut mina,
        "groups.private.preview",
        json!({"groupId":mina_handle,"channelId":general,"memberIds":[jo_member],"botIds":[]}),
    )
    .await
    .unwrap();
    let with_jo = json!({"groupId":mina_handle,"channelId":general,"memberIds":[jo_member],
        "botIds":[],"clientMessageId":"start-jo","text":"Between us","mentions":[],
        "audienceVersion":preview["version"]});
    let started = call(&mut mina, "groups.private.start", with_jo)
        .await
        .unwrap();
    let conversation = started["conversationId"].clone();

    // The author's own words are not unread for the author.
    let mine = call(
        &mut mina,
        "groups.private.list",
        json!({"groupId":mina_handle,"channelId":general}),
    )
    .await
    .unwrap();
    assert_eq!(mine["conversations"][0]["unread"], 0, "{mine}");

    let listed = call(
        &mut jo,
        "groups.private.list",
        json!({"groupId":jo_handle,"channelId":general}),
    )
    .await
    .unwrap();
    assert_eq!(listed["conversations"][0]["conversationId"], conversation);
    assert_eq!(listed["conversations"][0]["unread"], 1, "{listed}");
    let opened = call(
        &mut jo,
        "groups.private.open",
        json!({"groupId":jo_handle,"conversationId":conversation}),
    )
    .await
    .expect("Jo opens what Mina started");
    assert_eq!(
        opened["page"]["messages"][0]["text"], "Between us",
        "{opened}"
    );
    assert_eq!(opened["excludedThrough"], "0");

    stop.send(()).ok();
    task.await.ok();
}
