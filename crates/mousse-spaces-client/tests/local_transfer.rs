//! Local authority across an ownership transfer, against a real loopback
//! server and the `mousse-spaces-client stdio` binary
//! (spec/local-owner-transfer.md in mousse-spaces).
//!
//! Private work (starting a private conversation) is what Local authority
//! gives on one server: it works for the new owner after the store's own
//! authenticated transfer, and not when the evidence doesn't hold: a
//! receipt that doesn't match the recorded transfer, a transfer with no
//! recorded evidence, or a genesis naming another writer. A Group with no
//! transfer works exactly as before.
mod common;

use common::{key, serve};
use serde_json::{json, Value};
use spaces_client::Trust;
use spaces_core::{wire::genesis::GenesisRecord, Command, Id};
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
            if reply.get("re") == Some(&json!(self.1)) {
                return reply;
            }
        }
    }
    fn kill(mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

fn provision(dir: &Path, e: &spaces_client::Endpoint, profile: u8, group: Id, n: u8) {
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

/// List (the owner's first list sends the local genesis), watch the general
/// channel and announce the seal key; nothing asserted past the list, so a
/// fenced Group can be probed. Returns the handle.
fn enter(p: &mut Pipe, general: &str) -> Value {
    let list = p.call("groups.list", &json!({}));
    let handle = list["result"]["groups"][0]["groupId"].clone();
    assert!(handle.is_string(), "{list}");
    p.call(
        "groups.watch",
        &json!({"groupId":handle,"channelIds":[general]}),
    );
    p.call("groups.private.channels", &json!({"groupId":handle}));
    handle
}

/// Start a private conversation with `member`: Local authority's work.
fn start_private(p: &mut Pipe, handle: &Value, general: &str, member: Id, op: &str) -> Value {
    p.call(
        "groups.private.start",
        &json!({"groupId":handle,"channelId":general,"memberIds":[hex::encode(member)],
            "botIds":[],"clientMessageId":op,"text":"Between us","mentions":[],
            "audienceVersion":1}),
    )
}

struct Handed {
    e: spaces_client::Endpoint,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
    root: &'static tempfile::TempDir,
    group: Id,
    general: String,
    mina: Id,
    ada: Id,
    mina_dir: tempfile::TempDir,
    ada_dir: tempfile::TempDir,
}

/// Mina's Group with Ada; both clients have entered once (the local genesis
/// sent, seal keys announced). With `transfer`, Mina then hands the Group to
/// Ada with the store's authenticated TransferOwner.
async fn group(transfer: bool) -> Handed {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let ada = store
        .session(g.group, &key(3))
        .unwrap()
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Ada".into(),
                key: key(5).public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    let general = hex::encode(g.general);
    let (e, stop, task) = serve(store).await;
    let (mina_dir, ada_dir) = (folder(), folder());
    provision(mina_dir.path(), &e, 8, g.group, 3);
    provision(ada_dir.path(), &e, 9, g.group, 5);
    let mut m = Pipe::start(mina_dir.path());
    enter(&mut m, &general);
    m.kill();
    let mut a = Pipe::start(ada_dir.path());
    enter(&mut a, &general);
    a.kill();
    if transfer {
        let op = [42; 16];
        let successor_key = key(5);
        let mut successor = e.open(&successor_key, g.group).await.unwrap();
        let acceptance = successor.accept_ownership(op).await.unwrap();
        drop(successor);
        let owner_key = key(3);
        let mut owner = e.open(&owner_key, g.group).await.unwrap();
        owner
            .command(
                op,
                spaces_core::wire::Action::TransferOwner {
                    successor: ada,
                    acceptance,
                },
            )
            .await
            .unwrap();
    }
    Handed {
        e,
        stop,
        task,
        root,
        group: g.group,
        general,
        mina: g.owner,
        ada,
        mina_dir,
        ada_dir,
    }
}

/// Change the Group's store directly, as a damaged or forged history would.
fn tamper(h: &Handed, sql: &str) {
    let path = h
        .root
        .path()
        .join("spaces")
        .join(hex::encode(h.group))
        .join("space.sqlite");
    let db = rusqlite::Connection::open(path).unwrap();
    db.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
    db.execute_batch(sql).unwrap();
}

async fn end(h: Handed) {
    let _ = &h.e;
    h.stop.send(()).ok();
    h.task.await.ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_new_owner_keeps_private_work_after_an_authenticated_transfer() {
    let h = group(true).await;
    let mut a = Pipe::start(h.ada_dir.path());
    let handle = enter(&mut a, &h.general);
    let started = start_private(&mut a, &handle, &h.general, h.mina, "after-transfer");
    assert!(started["result"]["receipt"].is_object(), "{started}");
    a.kill();
    end(h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transfer_receipt_that_does_not_match_gives_no_authority() {
    let h = group(true).await;
    // The receipt at the transfer's revision now names another successor.
    tamper(
        &h,
        "UPDATE receipts SET result=x'09090909090909090909090909090909'
         WHERE revision=(SELECT revision FROM owner_transfers);",
    );
    let mut a = Pipe::start(h.ada_dir.path());
    let handle = enter(&mut a, &h.general);
    let refused = start_private(&mut a, &handle, &h.general, h.mina, "mismatched");
    assert!(refused.get("result").is_none(), "{refused}");
    assert!(refused.get("error").is_some(), "{refused}");
    a.kill();
    end(h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_transfer_without_recorded_evidence_stays_fenced() {
    let h = group(true).await;
    // As a transfer from before transfers were recorded: the owner moved and
    // the term is set, but no evidence is kept.
    tamper(&h, "DELETE FROM owner_transfers;");
    let mut a = Pipe::start(h.ada_dir.path());
    let handle = enter(&mut a, &h.general);
    let refused = start_private(&mut a, &handle, &h.general, h.mina, "unrecorded");
    assert!(refused.get("result").is_none(), "{refused}");
    a.kill();
    end(h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_genesis_naming_another_writer_gives_no_authority() {
    let root = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let ada = store
        .session(g.group, &key(3))
        .unwrap()
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Ada".into(),
                key: key(5).public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    // Signed by the founder, local, but naming a writer that isn't this server.
    let record = GenesisRecord {
        group: g.group,
        owner_device: key(3).public_key(),
        owner_stay: g.owner,
        writer: key(77).public_key().fingerprint(),
        created_at: 1,
        keepers: None,
        local: true,
    };
    store
        .session(g.group, &key(3))
        .unwrap()
        .submit_genesis(&record.signed_with(&key(3)).unwrap())
        .unwrap();
    let general = hex::encode(g.general);
    let (e, stop, task) = serve(store).await;
    let dir = folder();
    provision(dir.path(), &e, 8, g.group, 3);
    let mut m = Pipe::start(dir.path());
    let handle = enter(&mut m, &general);
    let refused = start_private(&mut m, &handle, &general, ada, "wrong-writer");
    assert!(refused.get("result").is_none(), "{refused}");
    m.kill();
    stop.send(()).ok();
    task.await.ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ordinary_access_without_a_transfer_is_unchanged() {
    let h = group(false).await;
    let mut m = Pipe::start(h.mina_dir.path());
    let handle = enter(&mut m, &h.general);
    let opened = m.call(
        "groups.open",
        &json!({"groupId":handle,"channelId":h.general}),
    );
    assert!(opened.get("result").is_some(), "{opened}");
    let sent = m.call(
        "groups.send",
        &json!({"groupId":handle,"channelId":h.general,"clientMessageId":"m-1",
            "text":"Hello","mentions":[]}),
    );
    assert!(sent["result"]["sequence"].is_string(), "{sent}");
    let started = start_private(&mut m, &handle, &h.general, h.ada, "no-transfer");
    assert!(started["result"]["receipt"].is_object(), "{started}");
    m.kill();
    end(h).await;
}
