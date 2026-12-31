//! What the owner stream keeps survives the client process: written by one
//! `mousse-spaces-client stdio`, killed, and read back unchanged by a fresh
//! one on the same profile folder, against a real loopback server in local
//! authority mode (the owner's first list sends the local genesis).
//!
//! - The action journal (`groups.owner.journal.append|read`): kept, a retry
//!   of the same append replays, another append at the same place is
//!   refused, and a member who was removed can't append any more.
//! - Receipts (`groups.owner.receipts.record`) and publications
//!   (`groups.owner.publication.commit`) need a verified request chain from
//!   the member's own requests stream. Without a request (Jo never asked):
//!   refused, nothing stored, a lookup stays `absent`. With one (Mina asks
//!   her bot in a private conversation, which records the signed slip):
//!   both are stored, read back unchanged after a killed client, a retry
//!   with the same opId gives the first, and after the bot is removed or the
//!   Group's owner changes a new one is refused.
mod common;

use common::{key, serve};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spaces_client::Trust;
use spaces_core::Command;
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
        Self::start_with(dir, &[])
    }
    /// With test-only environment knobs (debug builds).
    fn start_with(dir: &Path, env: &[(&str, &str)]) -> Self {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_mousse-spaces-client"));
        for (k, v) in env {
            command.env(k, v);
        }
        let child = command
            .arg("stdio")
            .current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut p = Self(child, 0);
        let hello = p.call("hello", &json!({"version":2}));
        assert_eq!(hello["result"]["version"], 2, "{hello}");
        p
    }
    fn call(&mut self, op: &str, input: &Value) -> Value {
        self.1 += 1;
        let data = serde_json::to_vec(&json!({"id":self.1,"op":op,"input":input})).unwrap();
        let out = self.0.stdin.as_mut().unwrap();
        out.write_all(&((data.len() + 1) as u32).to_be_bytes())
            .unwrap();
        out.write_all(&[1]).unwrap();
        out.write_all(&data).unwrap();
        out.flush().unwrap();
        loop {
            let reader = self.0.stdout.as_mut().unwrap();
            let mut header = [0; 4];
            reader.read_exact(&mut header).unwrap();
            let mut frame = vec![0; u32::from_be_bytes(header) as usize];
            reader.read_exact(&mut frame).unwrap();
            assert_eq!(frame[0], 1);
            let reply: Value = serde_json::from_slice(&frame[1..]).unwrap();
            // Pushed events (pass, watch) are not this call's reply.
            if reply.get("re") == Some(&json!(self.1)) {
                return reply;
            }
        }
    }
    /// The process ends without a goodbye, as a crash would.
    fn kill(mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

fn provision(dir: &Path, e: &spaces_client::Endpoint, profile: u8, group: [u8; 16], n: u8) {
    let Trust::Pinned { ca, spki } = &e.trust else {
        unreachable!()
    };
    let path = dir.join(format!("{}.key", hex::encode(group)));
    fs::write(&path, [n; 32]).unwrap();
    #[cfg(unix)]
    common::protect(&path, 0o600);
    fs::write(dir.join("ca.der"), ca).unwrap();
    fs::write(
        dir.join("profile.json"),
        serde_json::to_vec(&json!({
            "version":1,"profileId":hex::encode([profile;16]),"address":e.address.to_string(),
            "serverKey":hex::encode(e.server.as_bytes()),"spki":hex::encode(spki),
            "groups":[hex::encode(group)]
        }))
        .unwrap(),
    )
    .unwrap();
}

fn folder() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(dir.path(), 0o700);
    dir
}

/// List the Group, watch its general channel and announce this device's
/// seal key, so its owner stream opens. Private work is offered only while
/// a watch of the Group runs in this process, as the apps keep one.
/// Returns the Group's handle in this profile.
fn enter(p: &mut Pipe) -> Value {
    let list = p.call("groups.list", &json!({}));
    let group = &list["result"]["groups"][0];
    let handle = group["groupId"].clone();
    assert!(handle.is_string(), "{list}");
    let general = group["channels"]
        .as_array()
        .and_then(|c| c.iter().find(|c| c["isGeneral"] == true))
        .map(|c| c["channelId"].clone());
    assert!(general.is_some(), "{list}");
    let watched = p.call(
        "groups.watch",
        &json!({"groupId":handle,"channelIds":[general.unwrap()]}),
    );
    assert!(watched.get("result").is_some(), "{watched}");
    let channels = p.call("groups.private.channels", &json!({"groupId":handle}));
    assert!(channels.get("result").is_some(), "{channels}");
    handle
}

const ACTION: &str = "ab00000000000000000000000000000000000000000000000000000000000001";

fn append(p: &mut Pipe, handle: &Value, expected: Option<Value>, next: Value) -> Value {
    let mut input = json!({"groupId":handle,"id":ACTION,"next":next});
    if let Some(e) = expected {
        input["expected"] = e;
    }
    p.call("groups.owner.journal.append", &input)
}

fn journal(p: &mut Pipe, handle: &Value) -> Value {
    p.call(
        "groups.owner.journal.read",
        &json!({"groupId":handle,"id":ACTION}),
    )
}

fn receipt(handle: &Value) -> Value {
    json!({"groupId":handle,"opId":"receipt-1","receipt":{
        "group":handle,"requestId":hex::encode([9u8; 16]),"step":hex::encode([9u8; 16]),
        "asker":hex::encode([4u8; 16]),"botIds":[hex::encode([7u8; 16])],
        "audienceVersion":1,"rightsVersion":"r","sourceVersion":"s",
        "ability":"create_event","result":"done"}})
}

const PUBLICATION: &str = "cd00000000000000000000000000000000000000000000000000000000000002";

/// Neither a receipt nor a publication can be made without a verified
/// request chain: refused, nothing stored, and the lookup says so.
fn nothing_made_up(p: &mut Pipe, handle: &Value) {
    let recorded = p.call("groups.owner.receipts.record", &receipt(handle));
    let code = recorded["error"].as_str().unwrap_or_default();
    assert!(
        ["not_available", "cannot_check"].contains(&code),
        "{recorded}"
    );
    let rows = p.call(
        "groups.owner.receipts",
        &json!({"groupId":handle,"botId":hex::encode([7u8; 16])}),
    );
    assert_eq!(rows["result"]["records"], json!([]), "{rows}");
    let lookup = p.call(
        "groups.owner.publication.lookup",
        &json!({"groupId":handle,"opId":PUBLICATION}),
    );
    assert_eq!(lookup["result"], "absent", "{lookup}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_owner_stream_survives_a_killed_client_and_ends_with_the_membership() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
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

    // The owner's first list signs the Group's local genesis.
    let mina_dir = folder();
    provision(mina_dir.path(), &e, 8, g.group, 3);
    let mut mina = Pipe::start(mina_dir.path());
    enter(&mut mina);

    // Jo writes a journal entry, a receipt attempt and a publication lookup.
    let jo_dir = folder();
    provision(jo_dir.path(), &e, 9, g.group, 4);
    let mut p = Pipe::start(jo_dir.path());
    let handle = enter(&mut p);
    let first = json!({"digest":"d1","attempt":"a1"});
    assert_eq!(
        append(&mut p, &handle, None, first.clone())["result"],
        json!({"accepted":true})
    );
    // The same append again (its answer lost): replayed, nothing new.
    assert_eq!(
        append(&mut p, &handle, None, first.clone())["result"],
        json!({"accepted":true})
    );
    assert_eq!(journal(&mut p, &handle)["result"], json!({"record":first}));
    nothing_made_up(&mut p, &handle);

    // Killed; a fresh process on the same folder reads it all back.
    p.kill();
    let mut p = Pipe::start(jo_dir.path());
    let handle = enter(&mut p);
    assert_eq!(journal(&mut p, &handle)["result"], json!({"record":first}));
    // The first append retried after the restart still replays.
    assert_eq!(
        append(&mut p, &handle, None, first.clone())["result"],
        json!({"accepted":true})
    );
    // Another record in the same place is refused; the first stands.
    let other = json!({"digest":"d2","attempt":"a2"});
    assert_eq!(
        append(&mut p, &handle, None, other.clone())["result"],
        json!({"accepted":false})
    );
    assert_eq!(journal(&mut p, &handle)["result"], json!({"record":first}));
    nothing_made_up(&mut p, &handle);

    // Jo is removed: nothing new is written any more.
    let owner_key = key(3);
    let mut owner = e.open(&owner_key, g.group).await.unwrap();
    owner
        .command([9; 16], spaces_core::wire::Action::RemoveMember(jo))
        .await
        .unwrap();
    let next = json!({"digest":"d1","attempt":"a3"});
    let refused = append(&mut p, &handle, Some(first.clone()), next);
    assert!(refused.get("error").is_some(), "{refused}");
    let recorded = p.call("groups.owner.receipts.record", &receipt(&handle));
    assert!(recorded.get("error").is_some(), "{recorded}");

    p.kill();
    mina.kill();
    stop.send(()).ok();
    task.await.ok();
}

/// Desktop `stableStringify`: object keys sorted, `JSON.stringify` otherwise.
fn stable(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let fields: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}:{}", serde_json::to_string(k).unwrap(), stable(&m[k])))
                .collect();
            format!("{{{}}}", fields.join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(stable).collect::<Vec<_>>().join(",")),
        other => serde_json::to_string(other).unwrap(),
    }
}

/// Desktop `inputs.ts` `digest`.
fn digest(v: &Value) -> String {
    hex::encode(Sha256::digest(stable(v).as_bytes()))
}

/// The request a mention of `bot` in the send `op` makes (`private::request_id`).
fn request_id(handle: &str, op: &str, bot: &str) -> String {
    let d = Sha256::new()
        .chain_update(b"mousse request v1")
        .chain_update(handle.as_bytes())
        .chain_update([0])
        .chain_update(format!("{op}:{bot}").as_bytes())
        .finalize();
    hex::encode(&d[..16])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receipts_and_publications_survive_a_killed_client_and_end_with_the_owner() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let sam = store
        .session(g.group, &key(3))
        .unwrap()
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Sam".into(),
                key: key(5).public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    let general = hex::encode(g.general);
    let (e, stop, task) = serve(store).await;
    let dir = folder();
    provision(dir.path(), &e, 8, g.group, 3);
    let mut p = Pipe::start(dir.path());
    let handle = enter(&mut p);
    let h = handle.as_str().unwrap().to_owned();
    let me =
        p.call("groups.private.channels", &json!({"groupId":handle}))["result"]["memberId"].clone();

    // Mina's own bot, in a private conversation with her, asked once.
    let info = p.call("groups.info", &json!({"groupId":handle}))["result"].clone();
    let registered = p.call(
        "groups.bots.register",
        &json!({"groupId":handle,"opId":"bot-1","expectedRevision":info["revision"],
            "name":"Helper"}),
    )["result"]
        .clone();
    let bot = registered["botId"].as_str().unwrap().to_owned();
    let preview = p.call(
        "groups.private.preview",
        &json!({"groupId":handle,"channelId":general,"memberIds":[],"botIds":[bot]}),
    )["result"]
        .clone();
    let started = p.call(
        "groups.private.start",
        &json!({"groupId":handle,"channelId":general,"memberIds":[],"botIds":[bot],
            "clientMessageId":"start-1","text":"Calendar","mentions":[],
            "audienceVersion":preview["version"]}),
    );
    let conversation = started["result"]["conversationId"].clone();
    assert!(conversation.is_string(), "{started}");
    let opened = p.call(
        "groups.private.open",
        &json!({"groupId":handle,"conversationId":conversation}),
    )["result"]
        .clone();
    let audience = opened["audienceVersion"].clone();
    let asked = p.call(
        "groups.private.send",
        &json!({"groupId":handle,"conversationId":conversation,"clientMessageId":"ask-1",
            "text":"Helper, am I free at three?","mentions":[bot],"audienceVersion":audience}),
    );
    assert!(asked["result"]["receipt"].is_object(), "{asked}");
    let request = request_id(&h, "ask-1", &bot);

    // The receipt of the step, against Mina's live state.
    let state = p.call("groups.owner.current", &json!({"groupId":handle}))["result"].clone();
    assert_eq!(state["current"], true, "{state}");
    let record = json!({"groupId":handle,"opId":"receipt-ok","receipt":{
        "group":handle,"requestId":request,"step":request,"asker":me,"botIds":[bot],
        "audienceVersion":audience,"rightsVersion":state["rightsVersion"],
        "sourceVersion":state["sourceVersion"],"ability":"answer","result":"done"}});
    let row = p.call("groups.owner.receipts.record", &record);
    assert_eq!(row["result"]["botId"], bot, "{row}");
    assert_eq!(row["result"]["receipt"]["requestId"], request);
    let row = row["result"].clone();
    // A retry with the same opId: the first row, not a second one.
    assert_eq!(
        p.call("groups.owner.receipts.record", &record)["result"],
        row
    );

    // The answer, published once under its opId.
    let fence = json!({"group":handle,"requestId":request,"step":request,
        "audienceVersion":audience,"sourceVersion":state["sourceVersion"],
        "rightsVersion":state["rightsVersion"],
        "route":{"do":"go","place":conversation,"readers":[me],"botIds":[bot]}});
    let message = json!({"kind":"answer","result":{"text":"Yes, free at three"}});
    let op = digest(&json!([
        "group-ability",
        handle,
        request,
        request,
        "answer"
    ]));
    let legacy = digest(&json!(["group-ability", handle, request, request, "reply"]));
    let commitment = digest(&json!({"fence":fence,"message":message}));
    let commit = json!({"opId":op,"commitment":commitment,"fence":fence,"message":message,
        "legacyOpId":legacy});
    let published = p.call("groups.owner.publication.commit", &commit);
    assert_eq!(
        published["result"],
        json!({"opId":op,"commitment":commitment}),
        "{published}"
    );
    assert_eq!(
        p.call("groups.owner.publication.commit", &commit)["result"],
        published["result"]
    );

    // Killed; a fresh process reads both back unchanged.
    p.kill();
    let mut p = Pipe::start(dir.path());
    let handle = enter(&mut p);
    let rows = p.call(
        "groups.owner.receipts",
        &json!({"groupId":handle,"botId":bot}),
    );
    assert_eq!(rows["result"]["records"], json!([row]), "{rows}");
    assert_eq!(
        p.call("groups.owner.receipts.record", &record)["result"],
        row
    );
    let lookup = p.call(
        "groups.owner.publication.lookup",
        &json!({"groupId":handle,"opId":op}),
    );
    assert_eq!(lookup["result"], published["result"], "{lookup}");
    assert_eq!(
        p.call("groups.owner.publication.commit", &commit)["result"],
        published["result"]
    );

    // The Group's owner changes (Mina hands it to Sam): a new receipt is refused.
    let op_id = [42u8; 16];
    let successor_key = key(5);
    let mut successor = e.open(&successor_key, g.group).await.unwrap();
    let acceptance = successor.accept_ownership(op_id).await.unwrap();
    drop(successor);
    let owner_key = key(3);
    let mut owner = e.open(&owner_key, g.group).await.unwrap();
    owner
        .command(
            op_id,
            spaces_core::wire::Action::TransferOwner {
                successor: sam,
                acceptance,
            },
        )
        .await
        .unwrap();
    drop(owner);
    let mut later = record.clone();
    later["opId"] = json!("receipt-after-owner");
    let refused = p.call("groups.owner.receipts.record", &later);
    assert!(refused.get("error").is_some(), "{refused}");
    // An attested transfer keeps Local authority (Decision A), so the owner
    // stream is not fenced: the bot's owner still reads exactly the rows
    // they wrote, unchanged, and only they read them. Those rows vouch for
    // nothing new: a receipt of the earlier term is refused, as above.
    let rows = p.call(
        "groups.owner.receipts",
        &json!({"groupId":handle,"botId":bot}),
    );
    assert_eq!(rows["result"]["records"], json!([row]), "{rows}");
    // Still refused on a retry, and the read is unchanged by it.
    assert!(p
        .call("groups.owner.receipts.record", &later)
        .get("error")
        .is_some());
    let again = p.call(
        "groups.owner.receipts",
        &json!({"groupId":handle,"botId":bot}),
    );
    assert_eq!(again["result"], rows["result"], "{again}");

    p.kill();
    stop.send(()).ok();
    task.await.ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_receipt_for_a_removed_bot_is_refused() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let general = hex::encode(g.general);
    let (e, stop, task) = serve(store).await;
    let dir = folder();
    provision(dir.path(), &e, 8, g.group, 3);
    let mut p = Pipe::start(dir.path());
    let handle = enter(&mut p);
    let h = handle.as_str().unwrap().to_owned();
    let me =
        p.call("groups.private.channels", &json!({"groupId":handle}))["result"]["memberId"].clone();
    let info = p.call("groups.info", &json!({"groupId":handle}))["result"].clone();
    let registered = p.call(
        "groups.bots.register",
        &json!({"groupId":handle,"opId":"bot-1","expectedRevision":info["revision"],
            "name":"Helper"}),
    )["result"]
        .clone();
    let bot = registered["botId"].as_str().unwrap().to_owned();
    let preview = p.call(
        "groups.private.preview",
        &json!({"groupId":handle,"channelId":general,"memberIds":[],"botIds":[bot]}),
    )["result"]
        .clone();
    let started = p.call(
        "groups.private.start",
        &json!({"groupId":handle,"channelId":general,"memberIds":[],"botIds":[bot],
            "clientMessageId":"start-1","text":"Calendar","mentions":[],
            "audienceVersion":preview["version"]}),
    );
    let conversation = started["result"]["conversationId"].clone();
    let audience = p.call(
        "groups.private.open",
        &json!({"groupId":handle,"conversationId":conversation}),
    )["result"]["audienceVersion"]
        .clone();
    p.call(
        "groups.private.send",
        &json!({"groupId":handle,"conversationId":conversation,"clientMessageId":"ask-1",
            "text":"Helper?","mentions":[bot],"audienceVersion":audience}),
    );
    let request = request_id(&h, "ask-1", &bot);
    // The bot is removed before the receipt is written.
    let info = p.call("groups.info", &json!({"groupId":handle}))["result"].clone();
    let removed = p.call(
        "groups.bots.remove",
        &json!({"groupId":handle,"opId":"bot-2","expectedRevision":info["revision"],
            "botId":bot}),
    );
    assert!(removed["result"]["revision"].is_string(), "{removed}");
    let state = p.call("groups.owner.current", &json!({"groupId":handle}))["result"].clone();
    let record = json!({"groupId":handle,"opId":"receipt-1","receipt":{
        "group":handle,"requestId":request,"step":request,"asker":me,"botIds":[bot],
        "audienceVersion":audience,"rightsVersion":state["rightsVersion"],
        "sourceVersion":state["sourceVersion"],"ability":"answer","result":"done"}});
    let refused = p.call("groups.owner.receipts.record", &record);
    assert!(refused.get("error").is_some(), "{refused}");
    let rows = p.call(
        "groups.owner.receipts",
        &json!({"groupId":handle,"botId":bot}),
    );
    assert_eq!(rows["result"]["records"], json!([]), "{rows}");
    p.kill();
    stop.send(()).ok();
    task.await.ok();
}

/// The requests Mina's own stream holds, and its head.
fn requests(p: &mut Pipe, handle: &Value) -> (Vec<Value>, Value) {
    let snap = p.call("groups.owner.requests", &json!({"groupId":handle}));
    let records = snap["result"]["records"].as_array().cloned();
    assert!(records.is_some(), "{snap}");
    (records.unwrap(), snap["result"]["revision"].clone())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_that_asks_its_bot_records_one_request_once() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let general = hex::encode(g.general);
    let (e, stop, task) = serve(store).await;
    let dir = folder();
    provision(dir.path(), &e, 8, g.group, 3);
    let mut p = Pipe::start(dir.path());
    let handle = enter(&mut p);
    let h = handle.as_str().unwrap().to_owned();
    let me =
        p.call("groups.private.channels", &json!({"groupId":handle}))["result"]["memberId"].clone();
    let info = p.call("groups.info", &json!({"groupId":handle}))["result"].clone();
    let bot = p.call(
        "groups.bots.register",
        &json!({"groupId":handle,"opId":"bot-1","expectedRevision":info["revision"],
            "name":"Helper"}),
    )["result"]["botId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (before, head) = requests(&mut p, &handle);
    assert!(before.is_empty(), "{before:?}");

    // A mention of something that isn't a bot of the conversation: refused,
    // nothing started and nothing recorded.
    let not_a_bot = json!({"groupId":handle,"channelId":general,"memberIds":[],"botIds":[bot],
        "clientMessageId":"start-0","text":"Hello","mentions":[me],"audienceVersion":1});
    let refused = p.call("groups.private.start", &not_a_bot);
    assert_eq!(refused["error"], "invalid_request", "{refused}");
    assert_eq!(requests(&mut p, &handle), (vec![], head));

    // The first message asks the bot: exactly one request, waiting.
    let start = json!({"groupId":handle,"channelId":general,"memberIds":[],"botIds":[bot],
        "clientMessageId":"start-1","text":"Helper, am I free?","mentions":[bot],
        "audienceVersion":1});
    let started = p.call("groups.private.start", &start);
    assert!(started["result"]["receipt"].is_object(), "{started}");
    let (asked, head) = requests(&mut p, &handle);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0]["requestId"], request_id(&h, "start-1", &bot));
    assert_eq!(asked[0]["botId"], bot);
    assert_eq!(
        asked[0]["conversationId"],
        started["result"]["conversationId"]
    );
    assert_eq!(asked[0]["status"], json!({"state":"waiting"}));

    // The same start again, and after a killed client: nothing new written.
    assert_eq!(
        p.call("groups.private.start", &start)["result"],
        started["result"]
    );
    assert_eq!(requests(&mut p, &handle), (asked.clone(), head.clone()));
    p.kill();
    let mut p = Pipe::start(dir.path());
    let handle = enter(&mut p);
    assert_eq!(
        p.call("groups.private.start", &start)["result"],
        started["result"]
    );
    assert_eq!(requests(&mut p, &handle), (asked, head));

    p.kill();
    stop.send(()).ok();
    task.await.ok();
}

/// Every ask of a send or start is lost after the message is stored, as if
/// the connection dropped right then.
const LOSE_ASKS: (&str, &str) = ("MOUSSE_SPACES_TEST_ASKS_AT_ONCE", "0");

/// The pending asks the profile's journal holds for one send or start.
/// Read only while that profile's client is stopped: a running client holds
/// client.sqlite exclusively.
fn pending(dir: &Path, op: &str) -> Option<String> {
    rusqlite::Connection::open(dir.join("client.sqlite"))
        .unwrap()
        .query_row("SELECT asks FROM private_ops WHERE op_id=?", [op], |r| {
            r.get(0)
        })
        .unwrap()
}

/// Mina's Group with `n` bots of hers, and a private conversation with all
/// of them that nobody has asked anything yet.
async fn conversation_with_bots(
    n: usize,
) -> (
    spaces_client::Endpoint,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
    tempfile::TempDir,
    Value,
    Vec<String>,
    Value,
    Value,
) {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let general = hex::encode(g.general);
    let (e, stop, task) = serve(store).await;
    let dir = folder();
    provision(dir.path(), &e, 8, g.group, 3);
    let mut p = Pipe::start(dir.path());
    let handle = enter(&mut p);
    let mut bots = Vec::new();
    for i in 0..n {
        let info = p.call("groups.info", &json!({"groupId":handle}))["result"].clone();
        let bot = p.call(
            "groups.bots.register",
            &json!({"groupId":handle,"opId":format!("bot-{i}"),
                "expectedRevision":info["revision"],"name":format!("Helper {i}")}),
        )["result"]["botId"]
            .as_str()
            .unwrap()
            .to_owned();
        bots.push(bot);
    }
    bots.sort();
    let started = p.call(
        "groups.private.start",
        &json!({"groupId":handle,"channelId":general,"memberIds":[],"botIds":bots,
            "clientMessageId":"start-1","text":"Calendar","mentions":[],"audienceVersion":1}),
    );
    let conversation = started["result"]["conversationId"].clone();
    assert!(conversation.is_string(), "{started}");
    let audience = p.call(
        "groups.private.open",
        &json!({"groupId":handle,"conversationId":conversation}),
    )["result"]["audienceVersion"]
        .clone();
    p.kill();
    (e, stop, task, dir, handle, bots, conversation, audience)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ask_lost_after_its_send_is_recorded_once_at_the_next_list() {
    let (_e, stop, task, dir, handle, bots, conversation, audience) =
        conversation_with_bots(1).await;
    let h = handle.as_str().unwrap().to_owned();
    // The send is stored, its ask lost with the connection.
    let mut p = Pipe::start_with(dir.path(), &[LOSE_ASKS]);
    // Private work needs a running watch of the Group, as the apps keep.
    enter(&mut p);
    let sent = p.call(
        "groups.private.send",
        &json!({"groupId":handle,"conversationId":conversation,"clientMessageId":"ask-1",
            "text":"Helper, free at three?","mentions":[bots[0]],"audienceVersion":audience}),
    );
    assert!(sent["result"]["receipt"].is_object(), "{sent}");
    assert!(requests(&mut p, &handle).0.is_empty());
    p.kill();
    assert!(pending(dir.path(), "ask-1").is_some());
    // The app restarts and lists: the ask is recorded, once.
    let mut p = Pipe::start(dir.path());
    enter(&mut p);
    let (asked, head) = requests(&mut p, &handle);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0]["requestId"], request_id(&h, "ask-1", &bots[0]));
    enter(&mut p);
    assert_eq!(requests(&mut p, &handle), (asked, head));
    p.kill();
    assert_eq!(pending(dir.path(), "ask-1"), None);
    stop.send(()).ok();
    task.await.ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn of_two_asks_only_the_one_lost_is_recorded_later() {
    let (_e, stop, task, dir, handle, bots, conversation, audience) =
        conversation_with_bots(2).await;
    let h = handle.as_str().unwrap().to_owned();
    // The first ask is recorded, the second lost.
    let mut p = Pipe::start_with(dir.path(), &[("MOUSSE_SPACES_TEST_ASKS_AT_ONCE", "1")]);
    enter(&mut p);
    let sent = p.call(
        "groups.private.send",
        &json!({"groupId":handle,"conversationId":conversation,"clientMessageId":"ask-2",
            "text":"Both of you?","mentions":bots,"audienceVersion":audience}),
    );
    assert!(sent["result"]["receipt"].is_object(), "{sent}");
    let (first, _) = requests(&mut p, &handle);
    assert_eq!(first.len(), 1, "{first:?}");
    assert_eq!(first[0]["requestId"], request_id(&h, "ask-2", &bots[0]));
    p.kill();
    assert!(pending(dir.path(), "ask-2").is_some());
    // The next list records the second only; the first is as it was.
    let mut p = Pipe::start(dir.path());
    enter(&mut p);
    let (both, _) = requests(&mut p, &handle);
    assert_eq!(both.len(), 2, "{both:?}");
    assert!(both.contains(&first[0]), "{both:?}");
    assert!(both
        .iter()
        .any(|r| r["requestId"] == request_id(&h, "ask-2", &bots[1])));
    p.kill();
    assert_eq!(pending(dir.path(), "ask-2"), None);
    stop.send(()).ok();
    task.await.ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_ask_of_a_removed_person_is_dropped_not_recorded() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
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
    let general = hex::encode(g.general);
    let (e, stop, task) = serve(store).await;
    // Mina's list signs the genesis; her bot is in the Group.
    let mina_dir = folder();
    provision(mina_dir.path(), &e, 8, g.group, 3);
    let mut mina = Pipe::start(mina_dir.path());
    let mina_handle = enter(&mut mina);
    let info = mina.call("groups.info", &json!({"groupId":mina_handle}))["result"].clone();
    let bot = mina.call(
        "groups.bots.register",
        &json!({"groupId":mina_handle,"opId":"bot-1","expectedRevision":info["revision"],
            "name":"Helper"}),
    )["result"]["botId"]
        .clone();
    // Jo starts a conversation with it, asking it; the ask is lost.
    let jo_dir = folder();
    provision(jo_dir.path(), &e, 9, g.group, 4);
    let mut p = Pipe::start_with(jo_dir.path(), &[LOSE_ASKS]);
    let handle = enter(&mut p);
    let started = p.call(
        "groups.private.start",
        &json!({"groupId":handle,"channelId":general,"memberIds":[],"botIds":[bot],
            "clientMessageId":"start-jo","text":"Helper?","mentions":[bot],
            "audienceVersion":1}),
    );
    assert!(started["result"]["receipt"].is_object(), "{started}");
    p.kill();
    assert!(pending(jo_dir.path(), "start-jo").is_some());
    // Jo is removed while the app is closed.
    let owner_key = key(3);
    let mut owner = e.open(&owner_key, g.group).await.unwrap();
    owner
        .command([9; 16], spaces_core::wire::Action::RemoveMember(jo))
        .await
        .unwrap();
    drop(owner);
    // Next time, the watch checks afresh: nothing recorded, the mark dropped.
    let mut p = Pipe::start(jo_dir.path());
    let watched = p.call(
        "groups.watch",
        &json!({"groupId":handle,"channelIds":[general]}),
    );
    assert!(watched.get("error").is_some(), "{watched}");
    p.kill();
    assert_eq!(pending(jo_dir.path(), "start-jo"), None);
    mina.kill();
    stop.send(()).ok();
    task.await.ok();
}
