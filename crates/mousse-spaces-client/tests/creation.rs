//! Pair as creator, create a Group, then add, approve and revoke a second
//! device through the profile operations the desktop uses.
mod common;

use common::{key, serve_unclaimed, Loopback};
use mousse_spaces_client::{Operation, Profile};
use serde_json::{json, Value};
use spaces_store::{Service, SoftwareKey};
use std::path::Path;
use tokio::io::AsyncReadExt;

async fn call(p: &mut Profile, op: Operation, input: Value) -> Result<Value, &'static str> {
    p.request(op, &input.to_string())
        .await
        .map_err(|e| e.code())
}

fn open(root: &Path, id: u8, endpoint: &mousse_spaces_client::Endpoint) -> Profile {
    Profile::open(root, [id; 16], endpoint.clone(), vec![]).unwrap()
}

async fn candidate(p: &mut Profile, value: &str) -> Value {
    let handle = call(p, Operation::Protect, json!({"value":value}))
        .await
        .unwrap();
    call(
        p,
        Operation::Connect,
        json!({"intent":"create","locator":"server_link","codeHandle":handle["codeHandle"]}),
    )
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pair_create_and_manage_devices_over_profile_operations() {
    let data = tempfile::tempdir().unwrap();
    let (first, second, third) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    #[cfg(unix)]
    for root in [&first, &second, &third] {
        common::protect(root.path(), 0o700);
    }
    let (endpoint, code, stop, task) = serve_unclaimed(Service::open(data.path()).unwrap()).await;
    let mut a = open(first.path(), 1, &endpoint);

    // A link for another server key at a saved address is reviewed as
    // changed and never claimed.
    let mut other = endpoint.clone();
    other.server = key(9).public_key();
    let mut stranger = open(third.path(), 3, &other);
    let wrong = candidate(&mut stranger, &format!("{} {}", code.link, &*code.code)).await;
    assert_eq!(wrong["trust"], "changed");
    let confirmed = call(
        &mut stranger,
        Operation::Confirm,
        json!({"operationId":"pair-x","decision":"connect","candidateId":wrong["candidateId"]}),
    )
    .await
    .unwrap();
    assert_eq!(
        confirmed,
        json!({"state":"failed","errorCode":"trust_failed"})
    );
    drop(stranger);

    // A handle is one use.
    let handle = call(&mut a, Operation::Protect, json!({"value":"x"}))
        .await
        .unwrap();
    let connect =
        json!({"intent":"create","locator":"server_link","codeHandle":handle["codeHandle"]});
    assert_eq!(
        call(&mut a, Operation::Connect, connect.clone()).await,
        Err("invalid_request")
    );
    assert_eq!(
        call(&mut a, Operation::Connect, connect).await,
        Err("invalid_request")
    );

    let c = candidate(&mut a, &format!("{}\n{}", code.link, &*code.code)).await;
    assert_eq!(c["trust"], "verified");
    assert_eq!(c["capabilities"], json!(["create"]));
    let confirm =
        json!({"operationId":"pair-1","decision":"connect","candidateId":c["candidateId"]});
    let ready = call(&mut a, Operation::Confirm, confirm.clone())
        .await
        .unwrap();
    assert_eq!(ready["state"], "ready");
    let server = ready["serverHandle"].clone();
    // Confirming the same operation again returns the same handle.
    assert_eq!(
        call(&mut a, Operation::Confirm, confirm.clone())
            .await
            .unwrap(),
        ready
    );
    // A stop after the key was journaled but before the reply resolves
    // through the server's claim status.
    let db = first.path().join("client.sqlite");
    drop(a);
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute("UPDATE servers SET state='finishing'", [])
        .unwrap();
    let mut a = open(first.path(), 1, &endpoint);
    assert_eq!(
        call(&mut a, Operation::Confirm, confirm).await.unwrap(),
        ready
    );
    // The dialog closed and reopened: a new confirmation with a new opId
    // resumes the saved claim for this server instead of claiming again.
    let link = format!("{} {}", code.link, &*code.code);
    for (op, state) in [("pair-2", "ready"), ("pair-3", "finishing")] {
        drop(a);
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute("UPDATE servers SET state=?", [state])
            .unwrap();
        a = open(first.path(), 1, &endpoint);
        let c = candidate(&mut a, &link).await;
        let reopened =
            json!({"operationId":op,"decision":"connect","candidateId":c["candidateId"]});
        assert_eq!(
            call(&mut a, Operation::Confirm, reopened).await.unwrap(),
            ready
        );
    }

    let create = json!({"opId":"create-1","target":{"serverHandle":server},
        "name":"Atlas","displayName":"Mina"});
    let status = |op: &str| json!({ "operationId": op });
    // Nothing was journaled, so nothing can have committed.
    assert_eq!(
        call(&mut a, Operation::Status, status("create-1"))
            .await
            .unwrap(),
        json!({"state":"retry"})
    );
    // However many Groups were created before.
    drop(a);
    many(
        &db,
        "creations(op_id,request,secret,state,destination)
         SELECT 'old-'||n,'{}',zeroblob(32),'new','x'",
    );
    let mut a = open(first.path(), 1, &endpoint);
    let created = call(&mut a, Operation::Create, create.clone())
        .await
        .unwrap();
    assert_eq!(created["state"], "created");
    assert_eq!(
        call(&mut a, Operation::Status, status("create-1"))
            .await
            .unwrap(),
        created
    );
    // A lost create reply resolves through the server's dedupe.
    drop(a);
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute("UPDATE creations SET state='new',grp=NULL", [])
        .unwrap();
    let mut a = open(first.path(), 1, &endpoint);
    assert_eq!(
        call(&mut a, Operation::Status, status("create-1"))
            .await
            .unwrap(),
        created
    );
    // A create journaled but never sent: status only looks, so it reports
    // retry and creates nothing. Only an explicit create sends it.
    drop(a);
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute(
            "INSERT INTO creations(op_id,request,secret,state,destination)
             SELECT 'create-x',replace(request,'Atlas','Never'),secret,'new',destination
             FROM creations WHERE op_id='create-1'",
            [],
        )
        .unwrap();
    let mut a = open(first.path(), 1, &endpoint);
    for _ in 0..2 {
        assert_eq!(
            call(&mut a, Operation::Status, status("create-x"))
                .await
                .unwrap(),
            json!({"state":"retry"})
        );
    }
    // Still only the one Group: the list has no second page.
    let groups = call(&mut a, Operation::List, json!({})).await.unwrap();
    assert!(groups["next"].is_null());
    let never = json!({"opId":"create-x","target":{"serverHandle":server},
        "name":"Never","displayName":"Mina"});
    let sent = call(&mut a, Operation::Create, never).await.unwrap();
    assert_eq!(sent["state"], "created");
    assert_ne!(sent["groupId"], created["groupId"]);
    assert_eq!(
        call(&mut a, Operation::Status, status("create-x"))
            .await
            .unwrap(),
        sent
    );
    let group = created["groupId"].clone();
    // A retry returns the same Group.
    assert_eq!(
        call(&mut a, Operation::Create, create).await.unwrap(),
        created
    );
    // A string target is routed to hosted creation, never to a private server.
    let hosted = json!({"opId":"create-2","target":"hosted","name":"A","displayName":"M"});
    assert!(call(&mut a, Operation::Create, hosted).await.is_err());

    // Add a second device for the same member.
    let listed = call(
        &mut a,
        Operation::Devices,
        json!({"action":"list","groupId":group}),
    )
    .await
    .unwrap();
    assert_eq!(listed["devices"].as_array().unwrap().len(), 1);
    let add = json!({"action":"add","operationId":"add-1","group":listed["group"],
        "memberId":listed["memberId"]});
    drop(open(second.path(), 2, &endpoint));
    many(
        &second.path().join("client.sqlite"),
        "device_adds(op_id,request,grp,member,secret,state,destination)
         SELECT 'old-'||n,'{}',zeroblob(16),zeroblob(16),zeroblob(32),'new','x'",
    );
    let mut b = open(second.path(), 2, &endpoint);
    let pending = call(&mut b, Operation::Devices, add.clone()).await.unwrap();
    assert_eq!(pending["state"], "pending");
    assert_eq!(
        call(&mut b, Operation::List, json!({})).await.unwrap()["groups"],
        json!([])
    );

    let listed = call(
        &mut a,
        Operation::Devices,
        json!({"action":"list","groupId":group}),
    )
    .await
    .unwrap();
    let request = &listed["requests"][0];
    assert_eq!(request["comparison"], pending["comparison"]);
    let approved = call(
        &mut a,
        Operation::Devices,
        json!({"action":"approve","groupId":group,"opId":"approve-1",
            "expectedRevision":"1","requestId":request["requestId"]}),
    )
    .await
    .unwrap();
    assert_eq!(approved["revision"], "2");
    // Repeating the approval returns its journaled receipt.
    let again = call(
        &mut a,
        Operation::Devices,
        json!({"action":"approve","groupId":group,"opId":"approve-1",
            "expectedRevision":"1","requestId":request["requestId"]}),
    )
    .await
    .unwrap();
    assert_eq!(again, approved);
    let device = approved["deviceId"].clone();

    let added = call(&mut b, Operation::Devices, add.clone()).await.unwrap();
    assert_eq!(added["state"], "added");
    let b_group = added["groupId"].clone();
    let info = call(&mut b, Operation::Info, json!({"groupId":b_group}))
        .await
        .unwrap();
    assert_eq!(info["name"], "Atlas");

    let revoked = call(
        &mut a,
        Operation::Devices,
        json!({"action":"revoke","groupId":group,"opId":"revoke-1",
            "expectedRevision":"2","deviceId":device}),
    )
    .await
    .unwrap();
    assert_eq!(revoked["revision"], "3");
    assert_eq!(
        call(&mut b, Operation::Info, json!({"groupId":b_group})).await,
        Err("access_denied")
    );
    // A revoked device never comes back through the same operation.
    assert_eq!(
        call(&mut b, Operation::Devices, add).await,
        Err("access_denied")
    );

    // The created Group is enrolled again after a restart.
    drop(a);
    let mut a = open(first.path(), 1, &endpoint);
    let mut handles = Vec::new();
    let mut page = call(&mut a, Operation::List, json!({})).await.unwrap();
    loop {
        handles.push(page["groups"][0]["groupId"].clone());
        let Some(next) = page["next"].as_str().map(str::to_owned) else {
            break;
        };
        page = call(&mut a, Operation::List, json!({ "cursor": next }))
            .await
            .unwrap();
    }
    assert_eq!(handles.len(), 2);
    assert!(handles.contains(&group));

    drop((a, b));
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Cutting the TLS handshake leaves a create open to try again. Only a server
/// that fails verification ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_cut_during_the_tls_handshake_can_be_tried_again() {
    let data = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(root.path(), 0o700);
    let store = || Service::open(data.path()).unwrap();
    let server = Loopback::new();
    let (code, (endpoint, stop, task)) = server.serve_unclaimed(store()).await;
    let addr = endpoint.address.loopback().unwrap();
    let mut p = open(root.path(), 1, &endpoint);
    let c = candidate(&mut p, &format!("{} {}", code.link, &*code.code)).await;
    let confirm =
        json!({"operationId":"pair-1","decision":"connect","candidateId":c["candidateId"]});
    let ready = call(&mut p, Operation::Confirm, confirm).await.unwrap();
    assert_eq!(ready["state"], "ready");
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();

    // Something at that address takes the ClientHello and hangs up.
    let cut = tokio::net::TcpListener::bind(addr).await.unwrap();
    let cut = tokio::spawn(async move {
        loop {
            let (mut stream, _) = cut.accept().await.unwrap();
            let mut record = [0; 5];
            stream.read_exact(&mut record).await.unwrap();
            let len = usize::from(u16::from_be_bytes([record[3], record[4]]));
            stream.read_exact(&mut vec![0; len]).await.unwrap();
        }
    });
    let request = |op: &str| {
        json!({"opId":op,"target":{"serverHandle":ready["serverHandle"]},
            "name":"Atlas","displayName":"Mina"})
    };
    let status = json!({"operationId":"create-1"});
    let pending = json!({"state":"pending"});
    assert_eq!(
        call(&mut p, Operation::Create, request("create-1")).await,
        Ok(pending.clone())
    );
    assert_eq!(
        call(&mut p, Operation::Status, status.clone()).await,
        Ok(pending)
    );
    cut.abort();
    assert!(cut.await.unwrap_err().is_cancelled());

    // Another server at that address is refused, not waited for.
    drop(p);
    let creator: [u8; 32] = rusqlite::Connection::open(root.path().join("client.sqlite"))
        .unwrap()
        .query_row("SELECT creator FROM servers", [], |r| r.get(0))
        .unwrap();
    let creator = SoftwareKey::from_secret_bytes(&creator)
        .unwrap()
        .public_key();
    let mut p = open(root.path(), 1, &endpoint);
    let (_, stop, task) = Loopback::new().serve(addr, store(), creator).await;
    assert_eq!(
        call(&mut p, Operation::Create, request("create-2")).await,
        Ok(json!({"state":"failed","errorCode":"trust_failed"}))
    );
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();

    // The server is back: nothing was created, and the same operation works.
    let (_, stop, task) = server.serve(addr, store(), creator).await;
    assert_eq!(
        call(&mut p, Operation::Status, status).await,
        Ok(json!({"state":"retry"}))
    );
    let created = call(&mut p, Operation::Create, request("create-1"))
        .await
        .unwrap();
    assert_eq!(created["state"], "created");
    drop(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_code_fails_pairing_and_spends_the_candidate() {
    let data = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(root.path(), 0o700);
    let (endpoint, code, stop, task) = serve_unclaimed(Service::open(data.path()).unwrap()).await;
    let mut p = open(root.path(), 1, &endpoint);
    let mut bad = code.code.to_string();
    let last = bad.pop().unwrap();
    bad.push(if last == 'A' { 'B' } else { 'A' });
    let c = candidate(&mut p, &format!("{} {bad}", code.link)).await;
    let confirm =
        json!({"operationId":"pair-1","decision":"connect","candidateId":c["candidateId"]});
    let failed = call(&mut p, Operation::Confirm, confirm.clone())
        .await
        .unwrap();
    assert_eq!(
        failed,
        json!({"state":"failed","errorCode":"pairing_failed"})
    );
    assert_eq!(
        call(&mut p, Operation::Confirm, confirm).await,
        Err("invalid_request")
    );
    let create = json!({"opId":"c","target":{"serverHandle":"00"},"name":"A","displayName":"M"});
    assert_eq!(
        call(&mut p, Operation::Create, create).await,
        Err("access_denied")
    );
    // A wrong code never sent a finish, so a fresh claim with the right code works.
    let c = candidate(&mut p, &format!("{} {}", code.link, &*code.code)).await;
    let ok = json!({"operationId":"pair-2","decision":"connect","candidateId":c["candidateId"]});
    assert_eq!(
        call(&mut p, Operation::Confirm, ok).await.unwrap()["state"],
        "ready"
    );

    // A saved claim the server has not installed yet is kept while a delayed
    // finish could still commit, and dropped only once that window is over.
    let db = root.path().join("client.sqlite");
    let rows = || -> i64 {
        rusqlite::Connection::open(&db)
            .unwrap()
            .query_row("SELECT count(*) FROM servers", [], |r| r.get(0))
            .unwrap()
    };
    drop(p);
    let now = spaces_client::now().unwrap() as i64;
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute(
            "UPDATE servers SET creator=?,state='finishing',started=?",
            rusqlite::params![[7u8; 32], now],
        )
        .unwrap();
    let mut p = open(root.path(), 1, &endpoint);
    let again = json!({"operationId":"pair-3","decision":"connect"});
    assert_eq!(
        call(&mut p, Operation::Confirm, again.clone())
            .await
            .unwrap(),
        json!({"state":"failed","errorCode":"pairing_pending"})
    );
    drop(p);
    assert_eq!(rows(), 1);
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute("UPDATE servers SET started=0", [])
        .unwrap();
    let mut p = open(root.path(), 1, &endpoint);
    assert_eq!(
        call(&mut p, Operation::Confirm, again).await.unwrap(),
        json!({"state":"failed","errorCode":"pairing_failed"})
    );
    drop(p);
    assert_eq!(rows(), 0);
    let p = open(root.path(), 1, &endpoint);
    drop(p);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_profile_without_a_private_server_can_begin_setup() {
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(root.path(), 0o700);
    let mut p = Profile::open_hosted(root.path(), [9; 16]).unwrap();
    let advertised = p.capabilities();
    assert!(advertised.contains(&"groups.devices"));
    assert!(advertised.contains(&"groups.create"));
    // Setup is advertised before the first trusted server, so a cached
    // hello stays right after it; each step still needs explicit trust.
    for op in [
        "groups.protect",
        "groups.connect",
        "groups.confirm",
        "groups.status",
    ] {
        assert!(advertised.contains(&op), "{op} not advertised");
    }
    for (op, input) in [
        (
            Operation::Connect,
            json!({"intent":"create","locator":"server_link","codeHandle":"00"}),
        ),
        (
            Operation::Confirm,
            json!({"operationId":"p","decision":"connect"}),
        ),
    ] {
        // They reach their own checks: nothing is refused as unsupported,
        // and nothing unknown is accepted.
        let answer = call(&mut p, op, input).await;
        assert!(answer.is_err(), "{op:?} accepted {answer:?}");
        assert_ne!(answer, Err("unsupported"), "{op:?}");
    }
    // Status of an operation never started is not refused either: it says
    // to retry, and creates nothing.
    let status = call(&mut p, Operation::Status, json!({"operationId":"c"})).await;
    assert_ne!(status, Err("unsupported"));
    // Bot setup still needs a private server.
    assert_eq!(
        call(&mut p, Operation::BotsPrepare, json!({"groupId":"x"})).await,
        Err("unsupported")
    );
}

/// 256 more rows, the number at which these journals once stopped.
fn many(db: &std::path::Path, rows: &str) {
    rusqlite::Connection::open(db)
        .unwrap()
        .execute_batch(&format!(
            "WITH RECURSIVE s(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM s WHERE n<256)
             INSERT INTO {rows} FROM s"
        ))
        .unwrap();
}
