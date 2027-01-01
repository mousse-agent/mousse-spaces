//! One profile with Groups on several private servers: each Group talks to its
//! own server only, through reopens, outages and lost replies.
mod common;

use common::{key, Loopback};
use mousse_spaces_client::{Endpoint, Enrollment, Id, Operation, PrivateServer, Profile, Trust};
use rusqlite::Connection;
use serde_json::{json, Value};
use spaces_client::messages::Text;
use spaces_core::wire::messages::List;
use spaces_store::Service;
use std::path::Path;

const PROFILE: Id = [7; 16];

async fn call(p: &mut Profile, op: Operation, input: Value) -> Result<Value, &'static str> {
    p.request(op, &input.to_string())
        .await
        .map_err(|e| e.code())
}

fn folder() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(root.path(), 0o700);
    root
}

fn on(endpoint: &Endpoint, groups: &[(Id, u8)]) -> PrivateServer {
    let enrollments = groups.iter().map(|&(group, n)| Enrollment {
        group,
        signer: Box::new(key(n)),
    });
    PrivateServer {
        endpoint: endpoint.clone(),
        enrollments: enrollments.collect(),
    }
}

/// Every entry of the list, whatever its page.
async fn listed(p: &mut Profile) -> Vec<Value> {
    let (mut rows, mut input) = (Vec::new(), json!({}));
    loop {
        let page = call(p, Operation::List, input).await.unwrap();
        rows.extend(page["groups"].as_array().unwrap().iter().cloned());
        let Some(next) = page.get("next") else {
            return rows;
        };
        input = json!({ "cursor": next });
    }
}

/// What a server itself holds, read past the profile.
async fn posted(endpoint: &Endpoint, group: Id, channel: Id) -> Vec<String> {
    let owner = key(3);
    let mut direct = endpoint.open(&owner, group).await.unwrap();
    let page = direct.list(&List::newest(channel, 100)).await.unwrap();
    let texts = page.posts.into_iter().map(|p| match p.said.unwrap().text {
        Text::Whole(text) => text,
        Text::Long { .. } => panic!("expected short words"),
    });
    texts.collect()
}

fn copy(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            std::fs::create_dir_all(&target).unwrap();
            copy(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// The hardest case to tell apart: the second server holds a copy of the first,
/// so Group ID, channel and member key are the same on both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_stays_on_its_server_through_reopens_and_an_outage() {
    let (data_a, data_b, root) = (folder(), folder(), folder());
    let mut store = Service::open(data_a.path()).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    drop(store);
    copy(data_a.path(), data_b.path());
    let (cert_a, cert_b) = (Loopback::new(), Loopback::signing_as(11));
    let any = "127.0.0.1:0".parse().unwrap();
    let serve = |data: &tempfile::TempDir| Service::open(data.path()).unwrap();
    let creator = key(2).public_key();
    let (a, stop_a, task_a) = cert_a.serve(any, serve(&data_a), creator).await;
    let (b, stop_b, task_b) = cert_b.serve(any, serve(&data_b), creator).await;
    let send = |handle: &Value, token: &str, text: &str| {
        json!({"groupId":handle,"channelId":hex::encode(g.general),
            "text":text,"clientMessageId":token,"mentions":[]})
    };
    let info = |handle: &Value| json!({"groupId":handle,"channelId":hex::encode(g.general)});

    // A profile from before, with its one server. It read one message, and
    // stopped before it saved the receipt of the next.
    let one = |e: &Endpoint| {
        let enrolled = vec![Enrollment {
            group: g.group,
            signer: Box::new(key(3)),
        }];
        Profile::open(root.path(), PROFILE, e.clone(), enrolled).unwrap()
    };
    let mut p = one(&a);
    let first = listed(&mut p).await[0]["groupId"].clone();
    call(&mut p, Operation::Send, send(&first, "t-1", "one"))
        .await
        .unwrap();
    call(&mut p, Operation::Open, info(&first)).await.unwrap();
    drop(p);
    let db = root.path().join("client.sqlite");
    let sql = |text: &str| Connection::open(&db).unwrap().execute_batch(text).unwrap();
    sql("CREATE TRIGGER cut BEFORE UPDATE OF seq ON drafts
         BEGIN SELECT RAISE(ABORT,'cut'); END;");
    let mut p = one(&a);
    assert_eq!(
        call(&mut p, Operation::Send, send(&first, "t-2", "two")).await,
        Err("storage_unavailable")
    );
    drop(p);
    sql("DROP TRIGGER cut");

    // The second server joins the profile. The first Group keeps its handle, its
    // read position and its unfinished message.
    let both = || {
        let servers = vec![on(&b, &[(g.group, 3)]), on(&a, &[(g.group, 3)])];
        Profile::open_servers(root.path(), PROFILE, servers).unwrap()
    };
    let mut p = both();
    let rows = listed(&mut p).await;
    assert_eq!(rows.len(), 2);
    let second = rows.iter().find(|r| r["groupId"] != first).unwrap()["groupId"].clone();
    let unread = |rows: &[Value], handle: &Value| {
        let row = rows.iter().find(|r| r["groupId"] == *handle).unwrap();
        row["channels"][0]["unread"].clone()
    };
    // The cut send has no receipt here, but the server knows it is the
    // member's own.
    assert_eq!(unread(&rows, &first), 0);
    assert_eq!(unread(&rows, &second), 0);
    let retried = call(&mut p, Operation::Send, send(&first, "t-2", "two"))
        .await
        .unwrap();
    assert_eq!(retried["sequence"], "2");
    // The same token in the other Group is another message.
    let other = call(&mut p, Operation::Send, send(&second, "t-2", "other"))
        .await
        .unwrap();
    assert_eq!(other["sequence"], "1");
    assert_eq!(posted(&a, g.group, g.general).await, ["one", "two"]);
    assert_eq!(posted(&b, g.group, g.general).await, ["other"]);

    // The second server goes down. Its Group fails, and nothing meant for it
    // goes to the first, which goes on as before.
    let at = match b.address {
        spaces_client::Address::Socket(at) => at,
        _ => unreachable!(),
    };
    stop_b.send(()).unwrap();
    task_b.await.unwrap().unwrap();
    for _ in 0..2 {
        assert_eq!(
            call(&mut p, Operation::Send, send(&second, "t-3", "later")).await,
            Err("unavailable")
        );
        let rows = listed(&mut p).await;
        let down = rows.iter().find(|r| r["groupId"] == second).unwrap();
        assert_eq!(
            (&down["unreachable"], &down["name"]),
            (&json!("unavailable"), &json!("Atlas"))
        );
        let up = rows.iter().find(|r| r["groupId"] == first).unwrap();
        assert!(up.get("unreachable").is_none());
        // The same after a restart in the middle of the outage.
        drop(p);
        p = both();
    }
    call(&mut p, Operation::Send, send(&first, "t-3", "three"))
        .await
        .unwrap();
    assert_eq!(
        posted(&a, g.group, g.general).await,
        ["one", "two", "three"]
    );

    // It comes back: the message goes there, once.
    let (_, stop_b, task_b) = cert_b.serve(at, serve(&data_b), creator).await;
    let late = call(&mut p, Operation::Send, send(&second, "t-3", "later"))
        .await
        .unwrap();
    let again = call(&mut p, Operation::Send, send(&second, "t-3", "later"))
        .await
        .unwrap();
    assert_eq!(late, again);
    assert_eq!(posted(&b, g.group, g.general).await, ["other", "later"]);
    assert_eq!(posted(&a, g.group, g.general).await.len(), 3);

    // Without the second server its Group is gone from view, never moved to the
    // first. With it, everything is there again.
    drop(p);
    let mut p = one(&a);
    assert_eq!(listed(&mut p).await.len(), 1);
    assert_eq!(
        call(&mut p, Operation::Open, info(&second)).await,
        Err("access_denied")
    );
    drop(p);
    let mut p = both();
    let page = call(&mut p, Operation::Open, info(&second)).await.unwrap();
    assert_eq!(page["head"], "2");
    let again = call(&mut p, Operation::Send, send(&second, "t-3", "later"))
        .await
        .unwrap();
    assert_eq!(late, again);
    drop(p);
    for (stop, task) in [(stop_a, task_a), (stop_b, task_b)] {
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    }
}

/// Each takes ten seconds to give up on, and their Groups take turns in the list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_silent_server_is_waited_for_once_in_a_listing() {
    let root = folder();
    // A real server's trust, at an address where nobody ever answers.
    let mut silent = Vec::new();
    for n in [1, 11] {
        let data = folder();
        let store = Service::open(data.path()).unwrap();
        let any = "127.0.0.1:0".parse().unwrap();
        let (mut endpoint, stop, task) = Loopback::signing_as(n)
            .serve(any, store, key(2).public_key())
            .await;
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        endpoint.address = server.local_addr().unwrap().into();
        silent.push((server, endpoint));
    }
    // The first digit of a Group ID says which server it is on.
    let groups = |n: u8| [n, n + 1, n + 2].map(|g| ([g; 16], 3));
    let servers = vec![
        on(&silent[0].1, &groups(0x10)),
        on(&silent[1].1, &groups(0x20)),
    ];
    let mut p = Profile::open_servers(root.path(), PROFILE, servers).unwrap();
    let rows = listed(&mut p).await;
    assert_eq!(rows.len(), 6);
    assert!(rows.iter().all(|r| r["unreachable"] == "unavailable"));
    // "Group 101010" is what a Group without a known name is called.
    let mut turns: Vec<u8> = rows
        .iter()
        .map(|r| r["name"].as_str().unwrap().as_bytes()[6])
        .collect();
    turns.dedup();
    assert!(turns.len() > 2, "{turns:?}");
    for (server, _) in &silent {
        let asked = std::iter::from_fn(|| server.accept().ok()).count();
        assert_eq!(asked, 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_server_is_trusted_by_its_own_pins() {
    let (data_a, data_b, root) = (folder(), folder(), folder());
    let any = "127.0.0.1:0".parse().unwrap();
    let mut store = Service::open(data_a.path()).unwrap();
    let ours = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (a, stop_a, task_a) = Loopback::new().serve(any, store, key(2).public_key()).await;
    let mut store = Service::open(data_b.path()).unwrap();
    let theirs = store.create(&key(4), [2; 16], "Borealis", "Mina").unwrap();
    let (b, stop_b, task_b) = Loopback::signing_as(11)
        .serve(any, store, key(2).public_key())
        .await;
    let open = |b: &Endpoint| {
        let servers = vec![on(&a, &[(ours.group, 3)]), on(b, &[(theirs.group, 4)])];
        Profile::open_servers(root.path(), PROFILE, servers)
    };
    // The first server's TLS trust, or its signing key, does not cover the second.
    let mut tls = b.clone();
    tls.trust = a.trust.clone();
    let mut signing = b.clone();
    signing.server = key(12).public_key();
    for wrong in [tls, signing] {
        let mut p = open(&wrong).unwrap();
        let rows = listed(&mut p).await;
        assert_eq!(rows.len(), 2);
        let failed = |r: &&Value| r["unreachable"] == "trust_failed";
        assert_eq!(rows.iter().filter(failed).count(), 1);
        assert!(rows.iter().any(|r| r["name"] == "Atlas"));
    }
    // One signing key is one server, and none is taken without a pin.
    let mut twice = b.clone();
    twice.server = a.server;
    let mut bare = b.clone();
    bare.trust = Trust::WebPki {
        spki: None,
        roots: None,
    };
    for refused in [twice, bare] {
        assert!(open(&refused).is_err());
    }
    let names: Vec<Value> = listed(&mut open(&b).unwrap())
        .await
        .iter()
        .map(|r| r["name"].clone())
        .collect();
    assert!(names.contains(&json!("Atlas")) && names.contains(&json!("Borealis")));
    for (stop, task) in [(stop_a, task_a), (stop_b, task_b)] {
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn creations_and_new_devices_go_to_the_server_they_name() {
    let (data_a, data_b, data_c) = (folder(), folder(), folder());
    let (root, laptop) = (folder(), folder());
    let store = |data: &tempfile::TempDir| Service::open(data.path()).unwrap();
    let (code_a, (a, stop_a, task_a)) = Loopback::new().serve_unclaimed(store(&data_a)).await;
    let (code_b, (b, stop_b, task_b)) = Loopback::signing_as(11)
        .serve_unclaimed(store(&data_b))
        .await;
    let (code_c, (_, stop_c, task_c)) = Loopback::signing_as(12)
        .serve_unclaimed(store(&data_c))
        .await;
    let open = |root: &tempfile::TempDir, id: u8, servers: &[&Endpoint]| {
        let servers = servers.iter().map(|e| on(e, &[])).collect();
        Profile::open_servers(root.path(), [id; 16], servers).unwrap()
    };
    let mut p = open(&root, 1, &[&a, &b]);

    let mut created = Vec::new();
    for (n, code) in [("1", &code_a), ("2", &code_b)] {
        let link = json!({"value":format!("{} {}", code.link, &*code.code)});
        let held = call(&mut p, Operation::Protect, link).await.unwrap();
        let c = call(
            &mut p,
            Operation::Connect,
            json!({"intent":"create","locator":"server_link","codeHandle":held["codeHandle"]}),
        )
        .await
        .unwrap();
        assert_eq!(c["trust"], "verified");
        let confirm = json!({"operationId":format!("pair-{n}"),"decision":"connect",
            "candidateId":c["candidateId"]});
        let ready = call(&mut p, Operation::Confirm, confirm.clone())
            .await
            .unwrap();
        assert_eq!(ready["state"], "ready");
        // After a restart the operation still finds its own server.
        drop(p);
        p = open(&root, 1, &[&a, &b]);
        assert_eq!(
            call(&mut p, Operation::Confirm, confirm).await.unwrap(),
            ready
        );
        let create = json!({"opId":format!("create-{n}"),"name":format!("Group {n}"),
            "target":{"serverHandle":ready["serverHandle"]},"displayName":"Mina"});
        let made = call(&mut p, Operation::Create, create.clone())
            .await
            .unwrap();
        assert_eq!(made["state"], "created");
        created.push((create, made));
    }
    // A third server's link is no reason to use one of the two.
    let link = json!({"value":format!("{} {}", code_c.link, &*code_c.code)});
    let held = call(&mut p, Operation::Protect, link).await.unwrap();
    let c = call(
        &mut p,
        Operation::Connect,
        json!({"intent":"create","locator":"server_link","codeHandle":held["codeHandle"]}),
    )
    .await
    .unwrap();
    // Not a saved server: new, and confirming it still claims nothing.
    assert_eq!(c["trust"], "new");
    let confirm = json!({"operationId":"pair-3","decision":"connect",
        "candidateId":c["candidateId"]});
    assert_eq!(
        call(&mut p, Operation::Confirm, confirm).await.unwrap(),
        json!({"state":"failed","errorCode":"trust_failed"})
    );

    // Each is on its own server, also after a restart.
    drop(p);
    let mut p = open(&root, 1, &[&b, &a]);
    let mut names: Vec<String> = listed(&mut p)
        .await
        .iter()
        .map(|r| r["name"].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["Group 1", "Group 2"]);
    drop(p);
    let mut p = open(&root, 1, &[&a]);
    let rows = listed(&mut p).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["groupId"], created[0].1["groupId"]);
    // The other server is not there: nothing meant for it goes to this one.
    let (create, made) = &created[1];
    assert_eq!(
        call(&mut p, Operation::Create, create.clone()).await,
        Err("access_denied")
    );
    assert_eq!(
        call(&mut p, Operation::Status, json!({"operationId":"create-2"})).await,
        Err("trust_failed")
    );
    drop(p);
    let mut p = open(&root, 1, &[&a, &b]);
    assert_eq!(
        call(&mut p, Operation::Create, create.clone())
            .await
            .unwrap(),
        *made
    );

    // A second device names the server, and only that one hears of the Group.
    let own = call(
        &mut p,
        Operation::Devices,
        json!({"action":"list","groupId":made["groupId"]}),
    )
    .await
    .unwrap();
    // The list names it. A profile with one server says so only when asked, as
    // its parent may not know the field.
    assert_eq!(own["server"], hex::encode(b.server.fingerprint()));
    drop(p);
    let mut p = open(&root, 1, &[&b]);
    for (asked, named) in [(false, None), (true, own.get("server"))] {
        let mut list = json!({"action":"list","groupId":made["groupId"]});
        if asked {
            list["includeServer"] = json!(true);
        }
        let same = call(&mut p, Operation::Devices, list).await.unwrap();
        assert_eq!(same["devices"], own["devices"]);
        assert_eq!(same.get("server"), named);
    }
    drop(p);
    let mut p = open(&root, 1, &[&a, &b]);
    let mut second = open(&laptop, 2, &[&a, &b]);
    let mut add = json!({"action":"add","operationId":"add-1","group":own["group"],
        "memberId":own["memberId"]});
    assert_eq!(
        call(&mut second, Operation::Devices, add.clone()).await,
        Err("invalid_request")
    );
    add["server"] = json!(hex::encode(key(12).public_key().fingerprint()));
    assert_eq!(
        call(&mut second, Operation::Devices, add.clone()).await,
        Err("trust_failed")
    );
    add["server"] = own["server"].clone();
    let pending = call(&mut second, Operation::Devices, add.clone())
        .await
        .unwrap();
    assert_eq!(pending["state"], "pending");
    let approve = json!({"action":"approve","groupId":made["groupId"],"opId":"approve-1",
        "expectedRevision":"1","requestId":pending["requestId"]});
    call(&mut p, Operation::Devices, approve).await.unwrap();
    let added = call(&mut second, Operation::Devices, add).await.unwrap();
    assert_eq!(added["state"], "added");
    drop(second);
    let mut second = open(&laptop, 2, &[&a, &b]);
    let rows = listed(&mut second).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (&rows[0]["groupId"], &rows[0]["name"]),
        (&added["groupId"], &json!("Group 2"))
    );
    drop((p, second));
    for (stop, task) in [(stop_a, task_a), (stop_b, task_b), (stop_c, task_c)] {
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    }
}

/// 60 on each of five servers: every one is there, also after a restart. Every
/// tenth takes a message and still has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_profile_holds_300_private_groups() {
    let root = folder();
    let mut servers = Vec::new();
    for n in 11..=15 {
        let data = folder();
        let mut store = Service::open(data.path()).unwrap();
        let groups: Vec<_> = (0..60)
            .map(|g| {
                let name = format!("Group {n}-{g}");
                store.create(&key(3), [g; 16], &name, "Mina").unwrap()
            })
            .collect();
        let any = "127.0.0.1:0".parse().unwrap();
        let (endpoint, stop, task) = Loopback::signing_as(n)
            .serve(any, store, key(2).public_key())
            .await;
        servers.push((endpoint, groups, stop, task, data));
    }
    let open = || {
        let servers = servers.iter().map(|(endpoint, groups, ..)| {
            let groups: Vec<_> = groups.iter().map(|g| (g.group, 3)).collect();
            on(endpoint, &groups)
        });
        Profile::open_servers(root.path(), PROFILE, servers.collect()).unwrap()
    };
    let mut p = open();
    let rows = listed(&mut p).await;
    let names: std::collections::HashSet<_> = rows.iter().map(|r| r["name"].to_string()).collect();
    assert_eq!((rows.len(), names.len()), (300, 300));
    let send = |row: &Value| {
        json!({"groupId":row["groupId"],"channelId":row["channels"][0]["channelId"],
            "text":row["name"],"clientMessageId":"hi","mentions":[]})
    };
    assert!(rows.iter().all(|r| r.get("unreachable").is_none()));
    for row in rows.iter().step_by(10) {
        let sent = call(&mut p, Operation::Send, send(row)).await.unwrap();
        assert_eq!(sent["sequence"], "1");
    }
    drop(p);
    let mut p = open();
    let after = listed(&mut p).await;
    let handles =
        |rows: &[Value]| -> Vec<Value> { rows.iter().map(|r| r["groupId"].clone()).collect() };
    assert_eq!(handles(&after), handles(&rows));
    assert!(after.iter().all(|r| r.get("unreachable").is_none()));
    for row in rows.iter().step_by(10) {
        let page = json!({"groupId":row["groupId"],"channelId":row["channels"][0]["channelId"]});
        let page = call(&mut p, Operation::Open, page).await.unwrap();
        assert_eq!(page["messages"].as_array().unwrap().len(), 1);
        assert_eq!(page["messages"][0]["text"], row["name"]);
    }
    drop(p);
    for (_, _, stop, task, _data) in servers {
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    }
}
