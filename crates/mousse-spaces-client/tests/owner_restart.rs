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
//!   the member's own requests stream, and nothing natively records one yet.
//!   So here, before and after the restart, a record is refused, nothing is
//!   stored, and a lookup stays `absent`: never a made-up row.
mod common;

use common::{key, serve};
use serde_json::{json, Value};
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
        let child = std::process::Command::new(env!("CARGO_BIN_EXE_mousse-spaces-client"))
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

/// List the Group and announce this device's seal key, so its owner stream
/// opens. Returns the Group's handle in this profile.
fn enter(p: &mut Pipe) -> Value {
    let list = p.call("groups.list", &json!({}));
    let handle = list["result"]["groups"][0]["groupId"].clone();
    assert!(handle.is_string(), "{list}");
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
    let mut owner = e.open(&key(3), g.group).await.unwrap();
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
